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
    let (key, facts) = facts(data, &t.name, t.cores.first().map(|c| c.address))?;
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
/// `kermanich-node new-keys [<token>]`: for a node whose keys are lost with their TPM, or known to somebody.
/// It stays the same node, and the courier encrypts for the new key what the old one opened, so nothing
/// that is on its disks is lost. A machine that joined needs a token of `kermanich node replace-key`. On one
/// with a core of its own, whoever is root there may do it.
///
/// The old keys stay in force until the new ones are accepted, and are kept beside them afterwards.
pub async fn new_keys(token: Option<&str>) -> Result<(), String> {
    let data = Settings::data();
    let (new, done) = (data.join("new-keys"), data.join("new-keys/accepted"));
    let err = |e: io::Error| format!("the new keys: {e}");
    if !done.exists() {
        let is = joined(&data)?;
        // The keys of a try that broke off are used again: the core may have accepted them meanwhile.
        fs::create_dir_all(&new).map_err(err)?;
        fs::set_permissions(&new, std::os::unix::fs::PermissionsExt::from_mode(0o700)).map_err(err)?;
        for f in [vault::IDENTITY, vault::ENVELOPES] {
            vault::key(&new.join(f), vault::random)?;
        }
        tunnel::public_key(&new)?;
        match (is, token) {
            (Some(j), Some(t)) => {
                let t = JoinToken::read(t).ok_or("this is not a token, or part of it is missing")?;
                if t.name != j.name {
                    return Err(format!("this token is for `{}`, and this node is `{}`", t.name, j.name));
                }
                // The routes of this machine are those of a node, so there is nothing to look for.
                let a = ask_to_join(&new, t, vec![]).await?;
                if (&a.node, &a.installation) != (&j.node, &j.installation) {
                    // These keys belong to the other one now.
                    fs::remove_dir_all(&new).map_err(err)?;
                    return Err(format!(
                        "this token is for `{}` of `{}`, not for this node",
                        a.name, a.installation
                    ));
                }
            }
            (Some(j), None) => {
                let n = j.name;
                return Err(format!("a token is needed: kermanich node replace-key {n}, where the core is"));
            }
            (None, Some(_)) => return Err("this machine did not join, so it needs no token".into()),
            (None, None) => drop(Settings::load()?),
        }
        kermanich_hold::plan::write_file(&done, b"", 0o600).map_err(err)?;
    }
    let old = finish_new_keys(&data)?.unwrap_or_default();
    println!(
        "This node has new keys: {}\nThe old ones are in {}. Delete them when everything works.",
        identity_key(&data)?.public(),
        old.display()
    );
    sys::run("systemctl", &["try-restart", "kermanich-node"]).map(drop)
}
/// Puts new keys that were accepted in their place. Gives where the old ones are.
pub fn finish_new_keys(data: &Path) -> Result<Option<std::path::PathBuf>, String> {
    let (new, old) = (data.join("new-keys"), data.join("old-keys"));
    if !new.join("accepted").exists() {
        return Ok(None);
    }
    let work = || {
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
