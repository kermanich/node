//! How this machine became a node, the key that it proves, and which core it listens to.
use crate::{log, net, node::Node, settings::Settings, sys, tunnel, vault};
use kermanich_hold::plan::{read_json, write_json};
use kermanich_proto::disk::COPIES;
use kermanich_proto::{
    backup::BACKS_UP,
    cluster::node_code,
    join::*,
    node::*,
    tls::{Dialer, PublicKey, Purpose, SecretKey},
    version::Program,
    wire::Link,
};
use serde::{Deserialize, Serialize};
use std::{
    fs, io,
    net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket},
    path::Path,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    net::{TcpStream, UnixListener},
    time::sleep,
};

pub fn joined(data: &Path) -> Result<Option<Accepted>, String> {
    read_json(&data.join("joined")).map_err(|e| format!("{}/joined: {e}", data.display()))
}

/// Where the cores are, and which leader is the newest that this node has heard of.
pub struct Cores {
    file: std::path::PathBuf,
    list: Mutex<Vec<CoreAt>>,
    leader: Mutex<Leader>,
    /// Who we are, or why nobody can tell: then no other machine listens to us, and the rest goes on.
    pub key: Result<SecretKey, String>,
}
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
struct Leader {
    term: u64,
    history: String,
}
impl Cores {
    pub fn new(data: &Path) -> io::Result<Cores> {
        let list = match read_json::<Vec<CoreAt>>(&data.join("cores")) {
            Ok(Some(l)) => l,
            Ok(None) => vec![],
            Err(e) => {
                log!("the list of cores cannot be read, so the one from joining is used: {e}");
                vec![]
            }
        };
        let first = || joined(data).ok().flatten().map(|j| j.cores).unwrap_or_default();
        let list = if list.is_empty() { first() } else { list };
        Ok(Cores {
            file: data.join("cores"),
            list: Mutex::new(list),
            // Unreadable counts as never seen: a node that takes orders from nobody helps nobody.
            leader: Mutex::new(read_json(&data.join("leader")).ok().flatten().unwrap_or_default()),
            key: identity_key(data),
        })
    }
    pub fn all(&self) -> Vec<CoreAt> {
        self.list.lock().unwrap().clone()
    }
    pub fn set(&self, l: Vec<CoreAt>) {
        if l.is_empty() || *self.list.lock().unwrap() == l {
            return;
        }
        if let Err(e) = write_json(&self.file, &l, 0o600) {
            log!("cannot write down where the cores are: {e}");
        }
        *self.list.lock().unwrap() = l;
    }
    /// Refuses a leader that was replaced. After a restore the count begins again.
    pub fn listen_to(&self, term: u64, history: &str) -> Result<(), String> {
        let mut known = self.leader.lock().unwrap();
        if history == known.history && term < known.term {
            return Err(format!("this core leads in term {term}, but term {} has begun", known.term));
        }
        let new = Leader { term, history: history.into() };
        if *known != new {
            if !known.history.is_empty() && known.history != new.history {
                log!("the core's store was restored from a backup. Everything here goes on");
            }
            write_json(&self.file.with_file_name("leader"), &new, 0o600)
                .map_err(|e| format!("cannot write down the term: {e}"))?;
            *known = new;
        }
        Ok(())
    }
}

/// Connections to the courier on a core's machine, behind the same kind of local socket as there.
pub async fn lead_to_courier(n: Arc<Node>) -> io::Result<()> {
    let at = n.s.run.join("courier.sock");
    let _ = fs::remove_file(&at);
    let l = UnixListener::bind(&at)?;
    fs::set_permissions(&at, std::os::unix::fs::PermissionsExt::from_mode(0o600))?;
    // `wait_for_keys` has said why, and ends this program when there is one.
    let Ok(key) = &n.cores.key else { return std::future::pending().await };
    let dialer = Dialer::new(key)?;
    loop {
        let (mut near, _) = l.accept().await?;
        let (cores, dialer) = (n.cores.all(), dialer.clone());
        tokio::spawn(async move {
            for c in cores {
                if let Ok(mut far) = dialer.dial(&c.address.to_string(), &[c.key], Purpose::Courier).await {
                    let _ = tokio::io::copy_bidirectional(&mut near, &mut far).await;
                    return;
                }
            }
        });
    }
}

/// An address of this machine under which others reach it: the one that leads to `to`.
pub fn own_address(to: Option<SocketAddr>) -> Option<Ipv4Addr> {
    let s = UdpSocket::bind("0.0.0.0:0").ok()?;
    // Nothing is sent. The kernel only chooses a route.
    s.connect(to.unwrap_or_else(|| SocketAddr::from(([192, 0, 2, 1], 9)))).ok()?;
    match s.local_addr().ok()?.ip() {
        IpAddr::V4(a) if !a.is_loopback() && !net::is_ours(a) => Some(a),
        _ => None,
    }
}
/// Packet size of the interface that has this address.
fn link_size(a: Ipv4Addr) -> Option<u32> {
    let v: serde_json::Value = serde_json::from_str(&sys::run("ip", &["-j", "-4", "address"]).ok()?).ok()?;
    let has = |l: &&serde_json::Value| {
        l["addr_info"].as_array().is_some_and(|i| i.iter().any(|i| i["local"] == a.to_string()))
    };
    v.as_array()?.iter().find(has)?["mtu"].as_u64().map(|m| m as u32)
}
/// What WireGuard adds, with IPv6 outside.
const TUNNEL_COST: u32 = 80;
const SMALLEST: u32 = 1280;

/// Facts about this machine that the core has to know.
pub fn hello(s: &Settings, key: Option<&SecretKey>, locked: Option<&str>) -> Hello {
    let text = |p: &str| fs::read_to_string(p).unwrap_or_default().trim().to_owned();
    let room = crate::reserve::room(s);
    let core = joined(&s.data).ok().flatten().and_then(|j| j.cores.first().map(|c| c.address));
    let own = s.address.or_else(|| own_address(core));
    Hello {
        node: s.node.clone(),
        name: s.name.clone(),
        boot: text("/proc/sys/kernel/random/boot_id"),
        agent_version: kermanich_proto::version::NAME.into(),
        protocol_min: PROTOCOL,
        protocol_max: PROTOCOL_MAX,
        platform: if cfg!(target_arch = "aarch64") { "linux/arm64" } else { "linux/amd64" }.into(),
        kernel: text("/proc/sys/kernel/osrelease"),
        cpu_milli: room.offered.cpu,
        memory_bytes: room.offered.memory,
        slots: 252,
        address: net::node_address(),
        key: key.map(SecretKey::public),
        features: crate::bundle::ABLE
            .into_iter()
            .chain([SNAPSHOTS, ANEW, EBS, MOVES, SPEAKS_BGP, WAYS_OUT, LOOKED_AFTER, CONNECTS, PROVES])
            .chain(s.mode.is_test().then_some(COPIES))
            .chain(crate::luks::can_encrypt().then_some(ENCRYPTS))
            .chain(crate::rbd::can_use().then_some(CEPH))
            .chain(crate::backups::can().then_some(BACKS_UP))
            .map(String::from)
            .collect(),
        tunnel_key: tunnel::public_key(&s.data).unwrap_or_else(|e| {
            log!("no tunnel to other nodes: {e}");
            String::new()
        }),
        endpoint: own.map(|a| SocketAddr::from((a, tunnel::PORT))),
        packet_size: own.and_then(link_size).map_or(0, |m| m - m.min(TUNNEL_COST)),
        whole: Some((room.whole.cpu, room.whole.memory)),
        closed: s.closed,
        program: Program::this(),
        // Only root can read it, and the agent is root.
        hardware: text("/sys/class/dmi/id/product_uuid"),
        networks: crate::moving::networks(),
        macs: crate::moving::macs(),
        locked: locked.unwrap_or_default().to_owned(),
        mode: s.mode.word().into(),
        unknown: s.unknown.iter().take(10).map(|t| t.chars().take(300).collect()).collect(),
    }
}

/// Destinations that the machine already reaches some other way.
fn routes() -> Result<Vec<String>, String> {
    let t = sys::run("ip", &["-4", "route", "show", "table", "all"])?;
    Ok(t.lines().map(|l| l.trim().to_owned()).filter(|l| !l.contains("dev k") && !l.is_empty()).collect())
}
/// The first route that leads into our ranges, as the kernel shows it.
fn overlap(routes: &[String]) -> Option<&String> {
    routes.iter().find(|r| {
        let words =
            r.split_whitespace().filter(|w| !["local", "broadcast", "unreachable", "blackhole"].contains(w));
        let Some(to) = words.take(1).next() else { return false };
        let (a, n) = to.split_once('/').unwrap_or((to, "32"));
        let (Ok(a), Ok(n)) = (a.parse::<Ipv4Addr>(), n.parse::<u32>()) else { return false };
        // A wide route, such as the one to everywhere, is not a use of our ranges.
        net::RANGES.iter().any(|(b, m)| n >= *m && net::within(a, (*b, *m)))
            || net::RANGES.iter().any(|(b, m)| n > 8 && n < *m && net::within(*b, (a, n)))
    })
}

/// Who this node is. Sealed by the TPM where there is one (`vault.rs`).
pub fn identity_key(data: &Path) -> Result<SecretKey, String> {
    let k =
        vault::key(&data.join(vault::IDENTITY), vault::random).map_err(|e| format!("the node's key: {e}"))?;
    let seed = <[u8; 32]>::try_from(k.reveal()).map_err(|_| "the node's key: it holds no key".to_owned())?;
    Ok(SecretKey::from_seed(seed))
}
/// `kermanich-node join <token>`. Asks again with the same key until a person has said yes or no.
pub async fn join(token: &str) -> Result<(), String> {
    let t = JoinToken::read(token).ok_or("this is not a token, or part of it is missing")?;
    let data = Settings::data();
    fs::create_dir_all(&data).map_err(|e| format!("{}: {e}", data.display()))?;
    if let Some(j) = joined(&data)? {
        return Err(format!("this machine is already node `{}` of `{}`", j.name, j.installation));
    }
    let routes = routes_or_why()?;
    let a = ask_to_join(&data, t, routes).await?;
    accept(&data, a)
}
/// The routes of this machine, if none of them is in our way.
pub fn routes_or_why() -> Result<Vec<String>, String> {
    let routes = routes()?;
    match overlap(&routes) {
        Some(r) => Err(format!("the machine already uses addresses that the nodes need: route `{r}`")),
        None => Ok(routes),
    }
}
/// Who this machine is, with the keys in this folder, and what it can do.
pub fn facts(data: &Path, name: &str, to: Option<SocketAddr>) -> Result<(SecretKey, Hello), String> {
    let key = identity_key(data)?;
    let mut s = Settings::unjoined(name);
    s.address = s.address.or_else(|| own_address(to));
    s.data = data.into();
    let facts = hello(&s, Some(&key), None);
    if facts.packet_size < SMALLEST {
        let n = facts.packet_size + TUNNEL_COST;
        return Err(format!("the network of this machine carries packets of {n} bytes, 1360 are needed"));
    }
    if facts.tunnel_key.is_empty() {
        return Err("WireGuard is missing: apt install wireguard-tools".into());
    }
    Ok((key, facts))
}
/// With the keys in this folder.
async fn ask_to_join(data: &Path, t: JoinToken, routes: Vec<String>) -> Result<Accepted, String> {
    let me = facts(data, &t.name, t.cores.first().map(|c| c.address))?;
    ask_as(me, t, routes).await
}
async fn ask_as(
    (key, facts): (SecretKey, Hello),
    t: JoinToken,
    routes: Vec<String>,
) -> Result<Accepted, String> {
    let q = JoinRequest { secret: t.secret, name: t.name, facts, routes, proof: None };
    let dialer = Dialer::new(&key).map_err(|e| e.to_string())?;
    let mut last = String::new();
    loop {
        for c in &t.cores {
            let r = ask(&dialer, &key.public(), c, &q).await;
            match r {
                Ok(JoinAnswer::Accepted(a)) => return Ok(*a),
                Ok(JoinAnswer::Refused { why }) => return Err(format!("the core said no: {why}")),
                Ok(JoinAnswer::Pending { .. }) => {}
                Err(e) if e == last => {}
                Err(e) => {
                    eprintln!("{}: {e}", c.address);
                    last = e;
                }
            }
        }
        sleep(Duration::from_secs(2)).await;
    }
}
/// What a person says after looking at the old core.
const GONE: &str = "--old-core-is-gone";
/// The token, and whether that word is there. `None`: something that nobody knows, so nothing begins.
pub fn words<'a>(more: &[&'a str]) -> Option<(Option<&'a str>, bool)> {
    match *more {
        [] => Some((None, false)),
        [t] if !t.starts_with('-') => Some((Some(t), false)),
        [t, GONE] | [GONE, t] if !t.starts_with('-') => Some((Some(t), true)),
        _ => None,
    }
}
/// `kermanich-node new-core <token> [--old-core-is-gone]`: the core was restored from a backup, and this machine has run on. The restored core
/// has another key than the one that this machine knows, so it listens to it only on the word of its administrator, who
/// brings that key here in a token of `kermanich node replace-key`. The machine keeps its own keys, and with them all
/// that they open. The core knows it by them.
pub async fn new_core(token: &str, gone: bool) -> Result<(), String> {
    let a = bring_core(&Settings::data(), token, gone, facts).await?;
    println!(
        "Node `{}` listens to the restored core of `{}` now. Its programs and disks go on.",
        a.name, a.installation
    );
    sys::run("systemctl", &["try-restart", "kermanich-node"]).map(drop)
}
/// What a machine says about itself, with the keys in a folder. Tests have no network for it.
type Facts = fn(&Path, &str, Option<SocketAddr>) -> Result<(SecretKey, Hello), String>;
async fn bring_core(data: &Path, token: &str, gone: bool, facts: Facts) -> Result<Accepted, String> {
    let is = joined(data)?.ok_or("this machine did not join a core, so it needs no other one")?;
    let t = token_for(token, &is)?;
    if let Some(why) = locked(data) {
        return Err(format!("{why}. New keys bring the new core with them: kermanich-node new-keys <token>"));
    }
    if !is_another(data, &t, gone, "new-core").await? {
        return Err("this machine knows that core already. Nothing was changed".into());
    }
    let a = listen_to_another(data, t, &is, facts).await?;
    take_over(data, &a).map_err(|e| format!("cannot write down who the core is: {e}"))?;
    Ok(a)
}
fn token_for(token: &str, is: &Accepted) -> Result<JoinToken, String> {
    let t = JoinToken::read(token).ok_or("this is not a token, or part of it is missing")?;
    if t.name != is.name {
        return Err(format!("this token is for `{}`, and this node is `{}`", t.name, is.name));
    }
    Ok(t)
}
/// None of them has a key that this machine knows.
fn strange(theirs: &[CoreAt], known: &[CoreAt]) -> bool {
    !theirs.iter().any(|t| known.iter().any(|k| k.key == t.key))
}
fn known_cores(data: &Path) -> Result<Vec<CoreAt>, String> {
    Cores::new(data).map(|c| c.all()).map_err(|e| e.to_string())
}
/// Whether the token is of a core that this machine does not know. Then its own ones have to be gone, and only a person
/// can say that: a drill on another machine makes tokens for the same names, and to this machine a core that is lost and
/// a network that is down look the same. Two cores would give orders to one disk.
async fn is_another(data: &Path, t: &JoinToken, gone: bool, command: &str) -> Result<bool, String> {
    let known = known_cores(data)?;
    if !strange(&t.cores, &known) {
        return Ok(false);
    }
    // Nobody has to know who asks.
    let dialer = Dialer::new(&SecretKey::fresh()).map_err(|e| e.to_string())?;
    let mut tried = vec![];
    for c in &known {
        if dialer.dial(&c.address.to_string(), &[c.key], Purpose::Node).await.is_ok() {
            return Err(format!(
                "the core that this machine belongs to answers at {}, so nothing was changed. This token is of \
                 another one. If that one is to take its place, switch the old one off for good first",
                c.address
            ));
        }
        tried.push(c.address.to_string());
    }
    if gone {
        return Ok(true);
    }
    Err(format!(
        "nothing was changed yet. The core that this machine belongs to does not answer at {}. That looks the same \
         when only the network is down, and two cores that give orders to one disk destroy it. Look at that machine. \
         If the old core is gone for good: kermanich-node {command} <token> {GONE}",
        tried.join(", ")
    ))
}
/// Asks the core of the token, which proves the key that the token names before it hears anything. Writes nothing.
/// `keys` is the folder with the keys of this node that it is to know.
async fn listen_to_another(
    keys: &Path,
    t: JoinToken,
    is: &Accepted,
    facts: Facts,
) -> Result<Accepted, String> {
    let theirs = t.cores.clone();
    let me = facts(keys, &t.name, t.cores.first().map(|c| c.address))?;
    // The routes of this machine are those of a node, so there is nothing to look for.
    let a = ask_as(me, t, vec![]).await?;
    fits(&a, is, &theirs)?;
    Ok(a)
}
/// The answer is for this node, and names the core that gave it.
fn fits(a: &Accepted, is: &Accepted, theirs: &[CoreAt]) -> Result<(), String> {
    same_node(a, is)?;
    // One for tests may delete what this one has to ask for.
    if a.mode != is.mode {
        return Err(
            "one of the two is an installation for tests, and the other is not. Nothing was changed".into()
        );
    }
    match strange(theirs, &a.cores) {
        true => Err("the core does not say how it can be reached, so nothing was changed".into()),
        false => Ok(()),
    }
}
fn same_node(a: &Accepted, is: &Accepted) -> Result<(), String> {
    match (&a.node, &a.installation) == (&is.node, &is.installation) {
        true => Ok(()),
        false => Err(format!("this token is for `{}` of `{}`, not for this node", a.name, a.installation)),
    }
}
/// `cores` decides whom this machine listens to, and is written last and in one step. After a power cut before that it
/// listens to the old ones, and the same command goes on.
fn take_over(data: &Path, a: &Accepted) -> io::Result<()> {
    write_json(&data.join("joined"), a, 0o600)?;
    write_json(&data.join("cores"), &a.cores, 0o600)
}
/// `kermanich-node new-keys [<token>]`: for a node whose keys are lost with their TPM, or known to somebody.
/// It stays the same node, and the courier encrypts for the new key what the old one opened, so nothing
/// that is on its disks is lost. A machine that joined needs a token of `kermanich node replace-key`. On one
/// with a core of its own, whoever is root there may do it.
///
/// The old keys stay in force until the new ones are accepted, and are kept beside them afterwards.
pub async fn new_keys(token: Option<&str>, gone: bool) -> Result<(), String> {
    let data = Settings::data();
    let (new, done) = (data.join("new-keys"), data.join("new-keys/accepted"));
    let err = |e: io::Error| format!("the new keys: {e}");
    if !done.exists() {
        let is = joined(&data)?;
        let t = match (&is, token) {
            (Some(j), Some(t)) => Some(token_for(t, j)?),
            _ => None,
        };
        let other = match &t {
            Some(t) => with_new_keys(&data, t, gone).await?,
            None => false,
        };
        let mut answer = vec![];
        // The keys of a try that broke off are used again: the core may have accepted them meanwhile.
        fs::create_dir_all(&new).map_err(err)?;
        fs::set_permissions(&new, std::os::unix::fs::PermissionsExt::from_mode(0o700)).map_err(err)?;
        for f in [vault::IDENTITY, vault::ENVELOPES] {
            vault::key(&new.join(f), vault::random)?;
        }
        tunnel::public_key(&new)?;
        match (is, t) {
            (Some(j), Some(t)) if other => {
                let a = listen_to_another(&new, t, &j, facts).await?;
                answer = serde_json::to_vec(&a).map_err(|e| e.to_string())?;
            }
            (Some(j), Some(t)) => {
                // The routes of this machine are those of a node, so there is nothing to look for.
                let a = ask_to_join(&new, t, vec![]).await?;
                if let Err(why) = same_node(&a, &j) {
                    // These keys belong to the other one now.
                    fs::remove_dir_all(&new).map_err(err)?;
                    return Err(why);
                }
            }
            (Some(j), None) => {
                let n = j.name;
                return Err(format!("a token is needed: kermanich node replace-key {n}, where the core is"));
            }
            (None, _) if token.is_some() => {
                return Err("this machine did not join, so it needs no token".into());
            }
            (None, _) => drop(Settings::load()?),
        }
        kermanich_hold::plan::write_file(&done, &answer, 0o600).map_err(err)?;
    }
    let old = finish_new_keys(&data)?.unwrap_or_default();
    println!(
        "This node has new keys: {}\nThe old ones are in {}. Delete them when everything works.",
        identity_key(&data)?.public(),
        old.display()
    );
    sys::run("systemctl", &["try-restart", "kermanich-node"]).map(drop)
}
/// Whether another core comes with the new keys. Only if those of this node are lost, and its core as well.
async fn with_new_keys(data: &Path, t: &JoinToken, gone: bool) -> Result<bool, String> {
    if strange(&t.cores, &known_cores(data)?) && locked(data).is_none() {
        return Err(
            "this token is of a core that this machine does not know, so nothing was changed. Was the core \
                    restored from a backup? Then: kermanich-node new-core <token>"
                .into(),
        );
    }
    is_another(data, t, gone, "new-keys").await
}
/// Puts new keys that were accepted in their place. Gives where the old ones are. If the core was lost too, the restored
/// one that has accepted them comes with them.
pub fn finish_new_keys(data: &Path) -> Result<Option<std::path::PathBuf>, String> {
    let (new, old) = (data.join("new-keys"), data.join("old-keys"));
    if !new.join("accepted").exists() {
        return Ok(None);
    }
    let work = || {
        // Empty: the cores are those that this node knows.
        let answer = fs::read(new.join("accepted"))?;
        if !answer.is_empty() {
            take_over(data, &serde_json::from_slice(&answer)?)?;
        }
        // Those of an earlier time are not overwritten: `new-keys/old` says which folder is meant.
        let at = match read_json::<u64>(&new.join("old"))? {
            Some(at) => at,
            None => {
                let at = std::time::UNIX_EPOCH.elapsed().map_or(0, |d| d.as_secs());
                write_json(&new.join("old"), &at, 0o600)?;
                at
            }
        };
        let old = old.join(at.to_string());
        vault::swap(&new, data, &old)?;
        fs::remove_dir_all(&new)?;
        Ok(old)
    };
    work().map(Some).map_err(|e: io::Error| format!("the new keys cannot take their place: {e}"))
}
/// Why this node cannot use one of its keys now. Those that open are kept in memory from then on.
pub fn locked(data: &Path) -> Option<String> {
    let envelopes = || crate::secrets::usable(&data.join(vault::ENVELOPES)).err();
    identity_key(data).err().or_else(envelopes).or_else(|| vault::locked(data))
}
/// While a key does not open: a TPM that comes late or fails for a moment is asked again. Then the agent
/// starts anew, which stops no program. `why` is what it began with and has told the core. Also when the keys
/// opened a moment later, the agent holds what it could not read then.
pub async fn wait_for_keys(data: std::path::PathBuf, why: Option<String>) {
    let Some(why) = why else { return };
    log!("ALERT a key of this node does not open, and what needs it stands still: {why}");
    loop {
        sleep(Duration::from_secs(30)).await;
        let d = data.clone();
        if sys::blocking(move || locked(&d)).await.is_none() {
            log!("the keys of this node open again. The agent starts anew");
            std::process::exit(0);
        }
    }
}
/// One question. With a proof there is one answer, otherwise it waits for a person.
pub async fn ask(d: &Dialer, key: &PublicKey, c: &CoreAt, q: &JoinRequest) -> Result<JoinAnswer, String> {
    let s = d.dial(&c.address.to_string(), &[c.key], Purpose::Node).await.map_err(|e| e.to_string())?;
    give_up_in_time(s.get_ref().0);
    let mut l: Link<FromNode, ToNode> = Link::new(s);
    let gone = "the core closed the connection";
    l.out.send(FromNode::Join(Box::new(q.clone()))).await.map_err(|_| gone)?;
    loop {
        match l.inn.recv().await.ok_or(gone)? {
            ToNode::Joining(JoinAnswer::Pending { fingerprint, .. }) if q.proof.is_none() => {
                let (name, code) = (&q.name, node_code(&q.name, key));
                println!(
                    "The code of this machine: {code}\n  Type it where `kermanich node add` waits. If nothing \
                     waits, on a machine of the core:\n    kermanich node accept {name} {code}\n  (its key, for a \
                     core of an older release: {fingerprint})"
                );
            }
            ToNode::Joining(a) => return Ok(a),
            // Any member answers, or names the one that does. All of them are in the token.
            ToNode::NotLeader { .. } => return Err("this core does not lead, asking the next".into()),
            ToNode::Refused { why } => return Ok(JoinAnswer::Refused { why }),
            _ => {}
        }
    }
}
pub fn accept(data: &Path, a: Accepted) -> Result<(), String> {
    let err = |e: io::Error| format!("cannot write down that the node has joined: {e}");
    write_json(&data.join("cores"), &a.cores, 0o600).map_err(err)?;
    write_json(&data.join("joined"), &a, 0o600).map_err(err)?;
    println!("Accepted: node `{}` of `{}`, addresses {}/24", a.name, a.installation, a.address);
    Ok(())
}
/// A cable that was pulled sends no farewell. Without an answer for this long the connection ends.
pub fn give_up_in_time(s: &TcpStream) {
    if let Err(e) = rustix::net::sockopt::set_tcp_user_timeout(s, 15_000) {
        log!("the connection may hang for long: {e}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kermanich_model::Id;
    #[test]
    fn finds_routes_in_the_way() {
        let found = |r: &str| overlap(&[r.to_owned()]).is_some();
        for free in [
            "default via 192.168.1.1 dev eth0",
            "0.0.0.0/1 via 10.8.0.1 dev tun0",
            "192.168.1.0/24 dev eth0",
            "local 127.0.0.0/8 dev lo table local",
            "100.96.0.0/13 dev tail0",
        ] {
            assert!(!found(free), "{free}");
        }
        for taken in [
            "100.64.0.0/10 dev tailscale0",
            "100.64.7.0/24 via 10.0.0.1 dev eth0",
            "100.104.3.4 dev tun1",
            "local 100.113.0.1 dev wan0 table local",
        ] {
            assert!(found(taken), "{taken}");
        }
    }
    #[test]
    fn an_older_leader_is_not_heard() {
        let d = std::env::temp_dir().join(format!("kerm-cores-{}", std::process::id()));
        fs::create_dir_all(&d).unwrap();
        let c = Cores::new(&d).unwrap();
        assert!(c.listen_to(5, "a").is_ok() && c.listen_to(5, "a").is_ok());
        assert!(c.listen_to(4, "a").is_err());
        let c = Cores::new(&d).unwrap();
        assert!(c.listen_to(4, "a").is_err(), "also after a restart");
        assert!(c.listen_to(1, "b").is_ok(), "the store was restored");
        assert!(c.listen_to(6, "a").is_ok());
        fs::remove_dir_all(d).unwrap();
    }
    /// A core that takes in whoever asks, with this answer. It counts the questions.
    async fn core(answer: impl Fn(&CoreAt) -> Accepted) -> (CoreAt, Arc<std::sync::atomic::AtomicU32>) {
        let key = SecretKey::fresh();
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let at = CoreAt { address: l.local_addr().unwrap(), key: key.public() };
        let (a, asked) = (answer(&at), Arc::new(std::sync::atomic::AtomicU32::new(0)));
        let n = asked.clone();
        tokio::spawn(async move {
            let t = kermanich_proto::tls::Answerer::new(&key, &[Purpose::Node]).unwrap();
            while let Ok((s, _)) = l.accept().await {
                let Ok((s, ..)) = t.accept(s).await else { continue };
                let mut link: Link<ToNode, FromNode> = Link::new(s);
                if let Some(FromNode::Join(_)) = link.inn.recv().await {
                    n.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    let yes = JoinAnswer::Accepted(Box::new(a.clone()));
                    let _ = link.out.send(ToNode::Joining(yes)).await;
                    let _ = tokio::time::timeout(Duration::from_secs(2), link.inn.recv()).await;
                }
            }
        });
        (at, asked)
    }
    fn is_m2(cores: Vec<CoreAt>) -> Accepted {
        Accepted {
            node: Id::from_parts(1, 1),
            name: "m2".into(),
            installation: "e2e".into(),
            cores,
            address: Ipv4Addr::new(100, 64, 2, 1),
            packet_size: 0,
            mode: String::new(),
        }
    }
    fn token(name: &str, c: &CoreAt) -> String {
        JoinToken { cores: vec![c.clone()], name: name.into(), secret: "s".into() }.write().unwrap()
    }
    /// After somebody has said that the old core is gone.
    async fn bring(data: &Path, token: &str) -> Result<Accepted, String> {
        bring_with(data, token, true).await
    }
    async fn bring_with(data: &Path, token: &str, gone: bool) -> Result<Accepted, String> {
        bring_core(data, token, gone, |d, name, _| {
            let key = identity_key(d)?;
            let h = hello(&Settings::unjoined(name), Some(&key), None);
            Ok((key, h))
        })
        .await
    }
    /// A machine that knows one core, which is gone.
    fn left_alone(name: &str) -> (std::path::PathBuf, CoreAt) {
        crate::tls();
        let d = std::env::temp_dir().join(format!("kerm-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        let gone = CoreAt { address: "127.0.0.1:9".parse().unwrap(), key: SecretKey::fresh().public() };
        assert_eq!(locked(&d), None);
        accept(&d, is_m2(vec![gone.clone()])).unwrap();
        Cores::new(&d).unwrap().listen_to(7, "a").unwrap();
        (d, gone)
    }
    /// Everything that says who this node is and whom it listens to.
    fn all_of(d: &Path) -> Vec<Vec<u8>> {
        let own = [vault::IDENTITY, vault::ENVELOPES];
        ["joined", "cores", "leader"].iter().chain(&own).map(|f| fs::read(d.join(f)).unwrap()).collect()
    }
    #[tokio::test]
    async fn a_restored_core_is_heard_on_the_word_of_its_token() {
        let (d, gone) = left_alone("new-core");
        let before = all_of(&d);
        let (now, _) = core(|me| is_m2(vec![me.clone()])).await;
        assert_eq!(bring(&d, &token("m2", &now)).await.unwrap().cores, vec![now.clone()]);
        let c = Cores::new(&d).unwrap();
        assert_eq!((c.all(), joined(&d).unwrap().unwrap().cores), (vec![now.clone()], vec![now.clone()]));
        assert_eq!(all_of(&d)[3..], before[3..], "its own keys stay, and what they open");
        assert!(c.listen_to(1, "b").is_ok(), "the count of a restored store begins again");
        // A second time, it is not strange any more.
        let after = all_of(&d);
        assert!(bring(&d, &token("m2", &now)).await.unwrap_err().contains("knows that core already"));
        assert_eq!(all_of(&d), after);

        // The power goes between the two files: it listens to the old one, and the same command goes on.
        fs::write(d.join("cores"), serde_json::to_vec(&vec![gone.clone()]).unwrap()).unwrap();
        assert_eq!(Cores::new(&d).unwrap().all(), vec![gone]);
        bring(&d, &token("m2", &now)).await.unwrap();
        assert_eq!(Cores::new(&d).unwrap().all(), vec![now]);
        fs::remove_dir_all(d).unwrap();
    }
    #[tokio::test]
    async fn a_mistaken_token_takes_no_machine_from_its_core() {
        let (d, gone) = left_alone("wrong-core");
        let before = all_of(&d);
        let same = |what: &str| assert_eq!(all_of(&d), before, "{what}");
        let refuses = async |t: String, part: &str| {
            let why = bring(&d, &t).await.unwrap_err();
            assert!(why.contains(part), "{why}");
            same(part);
        };
        let (good, asked) = core(|me| is_m2(vec![me.clone()])).await;
        refuses("kj1.x".into(), "not a token").await;
        refuses(token("m3", &good), "this token is for `m3`").await;
        refuses(token("m2", &gone), "knows that core already").await;
        // Another one at that address: it hears nothing, and is asked again for ever.
        let other = CoreAt { key: SecretKey::fresh().public(), ..good.clone() };
        let t = token("m2", &other);
        assert!(tokio::time::timeout(Duration::from_secs(3), bring(&d, &t)).await.is_err());
        same("another key than that of the token");
        assert_eq!(asked.load(std::sync::atomic::Ordering::SeqCst), 0);
        type Change = fn(&mut Accepted);
        let wrong: [(Change, &str); 4] = [
            (|a| a.node = Id::from_parts(1, 2), "not for this node"),
            (|a| a.installation = "drill".into(), "of `drill`, not for this node"),
            (|a| a.mode = "test".into(), "for tests"),
            (|a| a.cores = vec![], "does not say how it can be reached"),
        ];
        for (change, part) in wrong {
            let (c, _) = core(|me| {
                let mut a = is_m2(vec![me.clone()]);
                change(&mut a);
                a
            })
            .await;
            refuses(token("m2", &c), part).await;
        }
        // Nobody has said that its own one is gone. It names whom it has tried, and how to go on.
        let why = bring_with(&d, &token("m2", &good), false).await.unwrap_err();
        assert!(why.contains(&format!("does not answer at {}", gone.address)), "{why}");
        assert!(why.ends_with("kermanich-node new-core <token> --old-core-is-gone"), "{why}");
        same("nobody has said that the core is gone");
        // Its own core is there, whatever somebody says. The other one is not even asked.
        let (own, _) = core(|me| is_m2(vec![me.clone()])).await;
        write_json(&d.join("cores"), &vec![gone, own], 0o600).unwrap();
        let before = all_of(&d);
        let why = bring(&d, &token("m2", &good)).await.unwrap_err();
        assert!(why.contains("the core that this machine belongs to answers"), "{why}");
        assert_eq!(all_of(&d), before);
        assert_eq!(asked.load(std::sync::atomic::Ordering::SeqCst), 0);
        fs::remove_dir_all(d).unwrap();
    }
    #[test]
    fn a_word_that_nobody_knows_begins_nothing() {
        assert_eq!(words(&[]), Some((None, false)));
        assert_eq!(words(&["kj1.a"]), Some((Some("kj1.a"), false)));
        assert_eq!(words(&["kj1.a", GONE]), Some((Some("kj1.a"), true)));
        assert_eq!(words(&[GONE, "kj1.a"]), Some((Some("kj1.a"), true)));
        for no in
            [&["--old-core"][..], &[GONE], &["kj1.a", "--gone"], &["kj1.a", "kj1.b"], &["kj1.a", GONE, GONE]]
        {
            assert_eq!(words(no), None, "{no:?}");
        }
    }
    /// The same three cases for `new-keys`.
    #[tokio::test]
    async fn new_keys_leave_the_core_only_when_it_is_gone() {
        let (d, gone) = left_alone("keys-and-core");
        let other = CoreAt { address: "192.0.2.1:14610".parse().unwrap(), key: SecretKey::fresh().public() };
        let of = |c: &CoreAt| JoinToken { cores: vec![c.clone()], name: "m2".into(), secret: "s".into() };
        // Its keys open, so it needs no new ones.
        let why = with_new_keys(&d, &of(&other), true).await.unwrap_err();
        assert!(why.ends_with("kermanich-node new-core <token>"), "{why}");
        fs::rename(d.join(vault::IDENTITY), d.join("aside")).unwrap();
        fs::write(d.join(format!("{}.cred", vault::IDENTITY)), b"not for this machine").unwrap();
        assert!(!with_new_keys(&d, &of(&gone), false).await.unwrap(), "its own core, as always");
        let why = with_new_keys(&d, &of(&other), false).await.unwrap_err();
        assert!(why.ends_with("kermanich-node new-keys <token> --old-core-is-gone"), "{why}");
        assert!(with_new_keys(&d, &of(&other), true).await.unwrap());
        let (own, _) = core(|me| is_m2(vec![me.clone()])).await;
        write_json(&d.join("cores"), &vec![gone, own], 0o600).unwrap();
        let why = with_new_keys(&d, &of(&other), true).await.unwrap_err();
        assert!(why.contains("the core that this machine belongs to answers"), "{why}");
        fs::remove_dir_all(d).unwrap();
    }
    /// The keys and the core are lost together. A power cut at any place is carried on by the next start.
    #[test]
    fn new_keys_bring_the_restored_core_with_them() {
        let (d, gone) = left_alone("new-keys-and-core");
        let now = CoreAt { address: "192.0.2.1:14610".parse().unwrap(), key: SecretKey::fresh().public() };
        let begin = |accepted: &[u8]| {
            fs::create_dir_all(d.join("new-keys")).unwrap();
            for f in [vault::IDENTITY, vault::ENVELOPES] {
                vault::key(&d.join("new-keys").join(f), vault::random).unwrap();
            }
            fs::write(d.join("new-keys/accepted"), accepted).unwrap();
        };
        let first = identity_key(&d).unwrap().public();
        // With a core that this node knows, and from an agent of an older version: only the keys.
        begin(b"");
        finish_new_keys(&d).unwrap().unwrap();
        assert_eq!(Cores::new(&d).unwrap().all(), vec![gone]);
        let second = identity_key(&d).unwrap().public();
        assert_ne!(first, second);

        let answer = is_m2(vec![now.clone()]);
        begin(&serde_json::to_vec(&answer).unwrap());
        // It broke off after the cores and before the keys.
        take_over(&d, &answer).unwrap();
        assert_eq!(identity_key(&d).unwrap().public(), second);
        let old = finish_new_keys(&d).unwrap().unwrap();
        assert_eq!(Cores::new(&d).unwrap().all(), vec![now]);
        assert_ne!(identity_key(&d).unwrap().public(), second);
        assert!(old.join(vault::ENVELOPES).exists(), "the old ones are kept");
        assert!(finish_new_keys(&d).unwrap().is_none());
        fs::remove_dir_all(d).unwrap();
    }
    /// Each of the three keys counts, and what the core hears is the reason itself.
    #[test]
    fn the_core_hears_that_a_key_does_not_open() {
        let d = std::env::temp_dir().join(format!("kerm-locked-{}", std::process::id()));
        fs::create_dir_all(&d).unwrap();
        assert_eq!(locked(&d), None, "the first two are made, and a tunnel without a key is no trouble");
        let s = Settings::unjoined("x");
        let key = identity_key(&d).unwrap();
        assert_eq!(hello(&s, Some(&key), None).locked, "");
        for name in vault::ALL {
            // Sealed by a TPM that does not open it now.
            let (plain, aside) = (d.join(name), d.join("aside"));
            let sealed = d.join(format!("{name}.cred"));
            let was = plain.exists();
            if was {
                fs::rename(&plain, &aside).unwrap();
            }
            fs::write(&sealed, b"not for this machine").unwrap();
            let why = locked(&d).unwrap_or_else(|| panic!("{name} does not open"));
            assert!(why.contains(name), "{why}");
            assert_eq!(hello(&s, None, Some(&why)).locked, why);
            assert!(sealed.exists() && !plain.exists(), "it is never replaced");
            fs::remove_file(&sealed).unwrap();
            if was {
                fs::rename(&aside, &plain).unwrap();
            }
            assert_eq!(locked(&d), None, "it opens again");
        }
        fs::remove_dir_all(d).unwrap();
    }
}
