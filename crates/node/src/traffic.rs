//! Service addresses: which copies they lead to, as one nftables table of our own.
//!
//! The table carries the flags `owner` and `persist`. A long-running `nft -i` holds it, so nobody
//! else can change or flush it, and it stays when we stop. Every change replaces the whole table in
//! one transaction and is read back.
use crate::{
    changes::{Change, Done},
    closed, edge, log,
    moving::Speakers,
    neighbours::{Far, Here, Standing},
    net, sys, tunnel,
    ways::{self, Answer, Doors, Noted},
};
use kermanich_hold::plan::{read_json, write_file, write_json};
use kermanich_model::Id;
use kermanich_proto::{
    network::{NetworkState, Peer},
    node::{Service, Services, Target},
};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    fmt::Write as _,
    fs, io,
    io::Write as _,
    net::Ipv4Addr,
    path::PathBuf,
    process::{Child, Command, Stdio},
    sync::{Arc, Mutex, RwLock},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

/// Names that the resolver answers. Shared with it.
pub type Names = Arc<RwLock<HashMap<String, Vec<Ipv4Addr>>>>;

/// What the node itself knows about a copy and applies at once, before the core does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Local {
    /// Gets no traffic, whatever else is true.
    Leaving,
    /// Gets none while another copy is ready. When nobody is, the check is probably wrong.
    NotReady,
}
/// Where traffic for the machine's ports 80 and 443 goes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EdgePorts {
    pub address: Ipv4Addr,
    pub http: u16,
    pub https: u16,
}

pub struct Traffic {
    file: PathBuf,
    rules: PathBuf,
    hosts: PathBuf,
    names: Names,
    services: Option<Services>,
    /// The file could not be read, so nobody knows what the rules in the kernel should be.
    damaged: bool,
    local: BTreeMap<Id, Local>,
    /// Other nodes, as they say themselves.
    far: BTreeMap<Id, Far>,
    /// Copies on this node. Nobody has to tell us who they are.
    own: Own,
    network: NetworkState,
    /// Addresses in it, while it is enforced.
    known: Option<BTreeSet<Ipv4Addr>>,
    /// The last network that came did not fit, and why. New copies wait.
    pub stuck: Option<String>,
    /// The state that did not fit. Tried again, because the reason may pass.
    pub wanted: Option<Wanted>,
    /// Nobody knows what the network permits, so `network` is a closed one that we made up.
    pub blind: bool,
    /// The kernel may not have what is noted here.
    behind: bool,
    /// Stands for a kernel that takes no rules.
    #[cfg(test)]
    refuses: bool,
    pub front: Arc<Mutex<Front>>,
    /// Which names copies here may go to. For the resolver.
    pub doors: Arc<Doors>,
    /// What the resolver told them.
    noted: Noted,
    edge: Option<EdgePorts>,
    speakers: Speakers,
    node: Id,
    proxied: Proxied,
    nft: Option<Child>,
    serial: u64,
    now: String,
}

pub struct Wanted {
    pub state: NetworkState,
    pub tries: u32,
    pub next: Instant,
}
impl Wanted {
    /// 10 s, 20 s and so on, up to about 5 minutes.
    pub fn new(state: NetworkState, tries: u32) -> Wanted {
        Wanted { state, tries, next: Instant::now() + Duration::from_secs(10 << tries.min(5)) }
    }
}
/// What others ask for all the time. They must not wait for `Traffic`, which is held while the kernel takes
/// rules: the node would look dead to its neighbours.
#[derive(Default)]
pub struct Front {
    pub standings: Here,
    pub peers: Vec<Peer>,
    /// Revisions in force.
    pub services: u64,
    pub network: u64,
}

/// Takes the new list, except where it looks like an accident. Returns what was kept.
pub fn accept(old: Option<&Services>, new: Services) -> (Option<Services>, Vec<String>) {
    let mut kept = Vec::new();
    if new.services.is_empty() && !new.on_purpose_empty {
        kept.push("an empty list that does not say it is meant".into());
        return (old.cloned(), kept);
    }
    let mut new = new;
    for s in &mut new.services {
        let before = old.and_then(|o| o.services.iter().find(|x| x.id == s.id));
        if s.ports.iter().all(|p| p.targets.is_empty())
            && s.no_targets_because.is_none()
            && let Some(b) = before.filter(|b| b.ports.iter().any(|p| !p.targets.is_empty()))
        {
            kept.push(format!("{} without copies and without a reason", s.names.first().map_or("", |n| n)));
            s.ports = b.ports.clone();
        }
    }
    (Some(new), kept)
}
/// Address and workload of each copy here.
pub type Own = BTreeMap<Id, (Ipv4Addr, Id)>;
/// What is known about copies beyond the list of services.
#[derive(Clone, Copy)]
pub struct View<'a> {
    pub local: &'a BTreeMap<Id, Local>,
    pub far: &'a BTreeMap<Id, Far>,
    pub node: &'a Id,
    /// While permissions count: copies whose program is known. Calls to others would be refused here.
    pub known: Option<&'a BTreeSet<Ipv4Addr>>,
}
impl View<'_> {
    fn of(&self, t: &Target) -> Option<Local> {
        match &t.node {
            Some(n) if n != self.node => match self.known {
                Some(k) if !k.contains(&t.address) => Some(Local::NotReady),
                _ => self.far.get(n).and_then(|f| f.local(&t.copy)),
            },
            _ => self.local.get(&t.copy).copied(),
        }
    }
}
/// One version of a service and the part of the traffic that it gets.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Share {
    pub version: String,
    pub weight: u64,
    pub copies: Vec<(Ipv4Addr, u16)>,
}
/// Who gets traffic, after what the node knows itself. Versions without a usable copy are left out,
/// so their share goes to the others. Never a share without copies or with weight 0.
pub fn shares(s: &Service, port: usize, v: View) -> Vec<Share> {
    let here = |t: &&Target| !s.same_node_only || t.node.as_ref().is_none_or(|n| n == v.node);
    let stays = |t: &&Target| v.of(t) != Some(Local::Leaving);
    let all: Vec<&Target> = s.ports[port].targets.iter().filter(here).filter(stays).collect();
    let ready: Vec<&Target> = all.iter().copied().filter(|t| v.of(t).is_none()).collect();
    let mut by: BTreeMap<&str, Vec<(Ipv4Addr, u16)>> = BTreeMap::new();
    for t in if ready.is_empty() { all } else { ready } {
        by.entry(&t.version).or_default().push((t.address, t.port));
    }
    for l in by.values_mut() {
        l.sort();
        l.dedup();
    }
    let weight = |v: &str, copies: usize| match s.split.is_empty() {
        true => copies as u64,
        false => s.split.iter().filter(|p| p.version == v).map(|p| u64::from(p.weight)).sum(),
    };
    by.into_iter()
        .map(|(v, copies)| Share { version: v.into(), weight: weight(v, copies.len()), copies })
        .filter(|s| s.weight > 0)
        .collect()
}
/// Divides `SLOTS` places by weight, the largest remainders first, and at least one for each.
const SLOTS: u64 = 128;
fn places(shares: &[Share]) -> Vec<(Ipv4Addr, u16)> {
    // All copies weigh the same: one place for each is exact.
    if shares.iter().all(|s| s.weight == s.copies.len() as u64) {
        return shares.iter().flat_map(|s| s.copies.clone()).collect();
    }
    let sum: u64 = shares.iter().map(|s| s.weight).sum();
    let mut n: Vec<u64> = shares.iter().map(|s| (SLOTS * s.weight / sum).max(1)).collect();
    while n.iter().sum::<u64>() != SLOTS {
        let given: u64 = n.iter().sum();
        // How much each still lacks, times `sum`.
        let lack = |i: &usize| (SLOTS * shares[*i].weight) as i128 - (n[*i] * sum) as i128;
        let all = 0..shares.len();
        if given < SLOTS {
            let i = all.max_by_key(lack).unwrap_or(0);
            n[i] += 1;
        } else {
            let Some(i) = all.filter(|i| n[*i] > 1).min_by_key(lack) else { break };
            n[i] -= 1;
        }
    }
    let one =
        |(s, n): (&Share, u64)| (0..n as usize).map(|i| s.copies[i % s.copies.len()]).collect::<Vec<_>>();
    shares.iter().zip(n).flat_map(one).collect()
}

/// Everything that the rules are made of.
pub struct Picture<'a> {
    pub services: &'a [Service],
    pub view: View<'a>,
    pub network: &'a NetworkState,
    pub own: &'a Own,
    pub edge: Option<EdgePorts>,
    /// Machines and routers that may send VRRP and BFD to this one.
    pub speakers: &'a Speakers,
    /// Ports of services that Envoy serves now, and where it listens for them.
    pub proxied: &'a Proxied,
    pub noted: &'a Noted,
}
pub type Proxied = BTreeMap<(Id, u16), u16>;

/// The complete table as text. The same input gives the same text.
pub fn ruleset(p: &Picture, comment: &str) -> String {
    let (mut map, mut chains, mut own) = (Vec::new(), String::new(), BTreeSet::new());
    // The same for IPv6: each address is replaced by its image (`net::six`).
    let (mut map6, mut own6) = (Vec::new(), BTreeSet::new());
    let proxy = edge::address();
    for s in p.services {
        for (i, port) in s.ports.iter().enumerate() {
            let to = places(&shares(s, i, p.view));
            if to.is_empty() {
                continue;
            }
            let proto = if port.udp { "udp" } else { "tcp" };
            let chain = format!("s{}", map.len());
            map.push(format!("{} . {proto} . {} : goto {chain}", s.address, port.port));
            own.extend(to.iter().map(|t| format!("{} . {}", t.0, t.0)));
            if let Some(at) = p.proxied.get(&(s.id.clone(), port.port)).filter(|_| !port.udp) {
                // The proxy speaks with the caller's address to copies that have IPv4, so it cannot
                // take callers over IPv6. Such a port is refused there (`nobody`).
                let _ = writeln!(chains, "\tchain {chain} {{ meta l4proto tcp dnat ip to {proxy}:{at}; }}");
                continue;
            }
            let (Some(address6), Some(to6)) = (
                net::six(s.address),
                to.iter().map(|(a, p)| Some((net::six(*a)?, *p))).collect::<Option<Vec<_>>>(),
            ) else {
                continue;
            };
            map6.push(format!("{address6} . {proto} . {} : goto {chain}6", port.port));
            own6.extend(to6.iter().map(|t| format!("{} . {}", t.0, t.0)));
            let list: Vec<String> =
                to6.iter().enumerate().map(|(i, (a, p))| format!("{i} : {a} . {p}")).collect();
            let _ = writeln!(
                chains,
                "\tchain {chain}6 {{ meta l4proto {proto} dnat ip6 to numgen random mod {} map {{ {} }}; }}",
                to6.len(),
                list.join(", ")
            );
            let list: Vec<String> =
                to.iter().enumerate().map(|(i, (a, p))| format!("{i} : {a} . {p}")).collect();
            let _ = writeln!(
                chains,
                "\tchain {chain} {{ meta l4proto {proto} dnat ip to numgen random mod {} map {{ {} }}; }}",
                to.len(),
                list.join(", ")
            );
        }
    }
    let elements = |l: Vec<String>| match l.is_empty() {
        true => String::new(),
        false => format!("elements = {{ {} }};", l.join(", ")),
    };
    let edge = p.edge.map_or(String::new(), |e| {
        let one = |from: u16, to: u16| {
            let mut t = format!(
                "\t\tfib daddr type local ip daddr != {} tcp dport {from} dnat ip to {}:{to}\n",
                net::RESOLVER,
                e.address
            );
            // `::1` cannot be led elsewhere: IPv6 has nothing like `route_localnet`.
            if let Some(a) = net::six(e.address) {
                let _ = writeln!(
                    t,
                    "\t\tfib daddr type local ip6 daddr != {{ ::1, fe80::/10, {} }} tcp dport {from} dnat ip6 to [{a}]:{to}",
                    net::ours6()
                );
            }
            t
        };
        let mut s = String::new();
        if e.http > 0 {
            s += &one(e.http, edge::HTTP);
        }
        if e.https > 0 {
            s += &one(e.https, edge::HTTPS);
        }
        s
    });
    let (map, own) = (elements(map), elements(own.into_iter().collect()));
    let (map6, own6) = (elements(map6), elements(own6.into_iter().collect()));
    let (ours6, services6) = (net::ours6(), net::services6());
    let (proxy6, outsider6, me6) =
        (net::six_of(proxy), net::six_of(net::machine_address()), net::six_of(net::node_address()));
    let (copies, services) = (net::COPIES, net::SERVICES);
    let (me, outsider, link, mark) = (net::node_address(), net::machine_address(), edge::link(), net::MARK);
    let first = crate::mesh::FIRST_PORT;
    let (tunnel, lasting) = (tunnel::LINK, net::LASTING);
    let ours = format!("{copies}, {lasting}, {services}");
    let closed::Rules { sets, allowed, host } = closed::rules(p);
    let select = "ip daddr . meta l4proto . th dport vmap @ports\n\t\tip6 daddr . meta l4proto . th dport vmap @ports6";
    format!(
        "destroy table inet kermanich
table inet kermanich {{
	flags owner, persist
	comment \"{comment}\"
	map ports {{ type ipv4_addr . inet_proto . inet_service : verdict; {map} }}
	set self {{ type ipv4_addr . ipv4_addr; {own} }}
	map ports6 {{ type ipv6_addr . inet_proto . inet_service : verdict; {map6} }}
	set self6 {{ type ipv6_addr . ipv6_addr; {own6} }}
{sets}{chains}	chain guard {{
		type filter hook prerouting priority raw; policy accept;
		iifname \"{link}\" ip saddr {{ {proxy}, {outsider} }} accept
		iifname \"{link}\" fib saddr oifname != \"kc*\" drop
		iifname \"kc*\" iifname != \"{link}\" fib saddr . iif oif missing drop
		iifname != {{ \"lo\", \"kc*\", \"{tunnel}\" }} ip saddr {{ {ours} }} drop
		iifname != {{ \"lo\", \"kc*\", \"{tunnel}\" }} ip daddr {{ {ours} }} drop
		iifname \"{link}\" ip6 saddr {{ {proxy6}, {outsider6} }} accept
		iifname != {{ \"lo\", \"kc*\", \"{tunnel}\" }} ip6 saddr {ours6} drop
		iifname != {{ \"lo\", \"kc*\", \"{tunnel}\" }} ip6 daddr {ours6} drop
		iifname {{ \"kc*\", \"{tunnel}\" }} icmpv6 type {{ nd-router-advert, nd-redirect }} drop
	}}
	chain returns {{
		type filter hook prerouting priority mangle; policy accept;
		iifname \"{link}\" ip saddr != {proxy} ct state new ct mark set {mark}
		iifname \"{link}\" ip6 saddr != {proxy6} ip6 saddr != fe80::/10 ct state new ct mark set {mark}
		iifname != \"{link}\" ct direction reply ct mark {mark} meta mark set {mark}
	}}
	chain from_outside {{
		type nat hook prerouting priority dstnat - 5; policy accept;
		{select}
{edge}	}}
	chain from_here {{
		type nat hook output priority -105; policy accept;
		{select}
{edge}	}}
	chain leaving {{
		type nat hook postrouting priority srcnat - 5; policy accept;
		ip saddr . ip daddr @self snat ip to {me}
		ip saddr 127.0.0.0/8 oifname \"kc*\" snat ip to {me}
		ip saddr {me} oifname \"{link}\" tcp dport >= {first} snat ip to {outsider}
		ip saddr {{ {copies}, {lasting} }} ip daddr != 100.64.0.0/10 masquerade
		ip6 saddr . ip6 daddr @self6 snat ip6 to {me6}
		ip6 saddr ::1 oifname \"kc*\" snat ip6 to {me6}
		ip6 saddr {me6} oifname \"{link}\" tcp dport >= {first} snat ip6 to {outsider6}
	}}
	chain nobody {{
		meta l4proto tcp reject with tcp reset
		reject with icmpx port-unreachable
	}}
	chain forward {{
		type filter hook forward priority filter; policy accept;
		ip daddr {services} goto nobody
		ip6 daddr {services6} goto nobody
		iifname \"kc*\" ip daddr 169.254.0.0/16 goto nobody
		tcp flags & (syn | rst) == syn tcp option maxseg size set rt mtu
{allowed}		meta nfproto ipv6 iifname {{ \"kc*\", \"{tunnel}\" }} ip6 daddr != {ours6} goto nobody
		meta nfproto ipv6 oifname {{ \"kc*\", \"{tunnel}\" }} ip6 saddr != {ours6} goto nobody
	}}
	chain output {{
		type filter hook output priority filter; policy accept;
		ip daddr {services} goto nobody
		ip6 daddr {services6} goto nobody
	}}
	chain input {{
		type filter hook input priority filter; policy accept;
		iifname \"kc*\" ip daddr 127.0.0.0/8 ct state != {{ established, related }} drop
{host}	}}
}}
"
    )
}

/// Counts connections by service port and copy. A table of its own, because the other one is
/// replaced with each change, and counts that begin again say nothing. The kernel fills the sets
/// itself, so they never have to follow the services.
fn counting() -> String {
    let services = net::SERVICES;
    let key = |copy: &str| {
        format!("{{ ct original ip daddr . meta l4proto . ct original proto-dst . {copy} counter }}")
    };
    let set = |n: &str| {
        format!(
            "add set inet {COUNTS} {n} {{ type ipv4_addr . inet_proto . inet_service . ipv4_addr; size 65536; flags dynamic,timeout; timeout 1d; }}\n"
        )
    };
    let ours = format!("ct original ip daddr {services}");
    format!(
        "add table inet {COUNTS} {{ flags owner, persist; }}
{}{}{}add chain inet {COUNTS} opening {{ type nat hook postrouting priority srcnat - 10; policy accept; }}
add chain inet {COUNTS} answers {{ type filter hook prerouting priority mangle + 5; policy accept; }}
flush chain inet {COUNTS} opening
flush chain inet {COUNTS} answers
add rule inet {COUNTS} opening {ours} update @opened {}
add rule inet {COUNTS} answers ct direction original accept
add rule inet {COUNTS} answers {ours} tcp flags & (syn | ack) == syn | ack update @answered {}
add rule inet {COUNTS} answers {ours} tcp flags & rst == rst ct status & assured == 0 update @refused {}
",
        set("opened"),
        set("answered"),
        set("refused"),
        key("ip daddr"),
        key("ct reply ip saddr"),
        key("ct reply ip saddr"),
    )
}
/// The name changes with the layout, because a set cannot change its type.
pub const COUNTS: &str = "kermanich_counts_1";
/// Service address, port, copy.
pub type Way = (Ipv4Addr, bool, u16, Ipv4Addr);
/// What the kernel has counted: opened, answered, refused.
pub fn counted() -> Result<BTreeMap<Way, [u64; 3]>, String> {
    let text = sys::run("nft", &["-j", "list", "table", "inet", COUNTS])?;
    read_counts(&text).ok_or_else(|| "nft gave no readable list".into())
}
fn read_counts(text: &str) -> Option<BTreeMap<Way, [u64; 3]>> {
    let v: serde_json::Value = serde_json::from_str(text).ok()?;
    let mut out: BTreeMap<Way, [u64; 3]> = BTreeMap::new();
    let mut sets = 0;
    for s in v.get("nftables")?.as_array()?.iter().filter_map(|o| o.get("set")) {
        let Some(i) = ["opened", "answered", "refused"].iter().position(|n| s["name"] == *n) else {
            continue;
        };
        sets += 1;
        for e in s.get("elem").and_then(|e| e.as_array()).into_iter().flatten() {
            let e = &e["elem"];
            let key = e["val"]["concat"].as_array()?;
            let [to, proto, port, copy] = &key[..] else { return None };
            let udp = proto == "udp" || *proto == 17;
            let ip = |v: &serde_json::Value| v.as_str()?.parse::<Ipv4Addr>().ok();
            let way = (ip(to)?, udp, u16::try_from(port.as_u64()?).ok()?, ip(copy)?);
            out.entry(way).or_default()[i] = e["counter"]["packets"].as_u64()?;
        }
    }
    // Sets that are not there are not the same as empty ones.
    (sets == 3).then_some(out)
}

#[derive(Default, Serialize, Deserialize)]
struct Saved {
    services: Option<Services>,
}

impl Traffic {
    pub fn new(
        data: &std::path::Path,
        run: &std::path::Path,
        hosts: PathBuf,
        names: Names,
        node: Id,
    ) -> io::Result<Traffic> {
        let file = data.join("services");
        // With a damaged file the rules in the kernel stay as they are until the core sends a list.
        let (saved, damaged): (Saved, bool) = match read_json(&file) {
            Ok(s) => (s.unwrap_or_default(), false),
            Err(e) => {
                log!("services: the last list cannot be read: {e}");
                (Saved::default(), true)
            }
        };
        let there = fs::read_dir(data.join("copies")).is_ok_and(|mut l| l.next().is_some());
        let network = match read_json(&data.join("network")) {
            Ok(None) if there => Err("it is not there".to_owned()),
            Ok(n) => Ok(n.unwrap_or_default()),
            Err(e) => Err(e.to_string()),
        };
        let blind = network.is_err();
        let network = network.unwrap_or_else(|e| {
            // The rules in the kernel stay, see `blind`. After a start of the machine there are none, and
            // not to know what is permitted must not mean that everything is. New copies may start: they
            // too are closed until a core says more.
            log!("ALERT network: the last state cannot be read: {e}. Without a core nothing is let through");
            NetworkState { enforce: true, ..Default::default() }
        });
        let t = Traffic {
            file,
            rules: run.join("rules.nft"),
            hosts,
            names,
            services: saved.services,
            damaged,
            local: BTreeMap::new(),
            far: BTreeMap::new(),
            own: Own::new(),
            network,
            known: None,
            stuck: None,
            wanted: None,
            blind,
            behind: true,
            #[cfg(test)]
            refuses: false,
            edge: None,
            speakers: Speakers::default(),
            node,
            proxied: Proxied::new(),
            nft: None,
            serial: std::process::id().into(),
            now: String::new(),
            front: Arc::default(),
            doors: Arc::default(),
            // For uploads that go on while this agent starts anew. Not to know it opens nothing.
            noted: read_json(&run.join("ways-out")).unwrap_or_else(|e| {
                log!("what copies were told about names outside cannot be read: {e}. They have to ask again");
                None
            }).unwrap_or_default(),
        };
        t.show();
        Ok(t)
    }
    fn show(&self) {
        *self.front.lock().unwrap() = Front {
            standings: self.standings(),
            peers: self.network.peers.clone(),
            services: self.revision(),
            network: self.network.revision,
        };
        // Without a state that we can read nobody may learn a new way.
        let (known, nothing) = (!self.damaged && !self.blind, NetworkState::default());
        self.doors.set(if known { &self.network } else { &nothing }, &self.own);
    }
    /// The resolver is about to give these answers. Ends when the ways are open.
    pub fn told(&mut self, answers: &[Answer]) -> Result<(), String> {
        if self.damaged || self.blind {
            return Ok(());
        }
        let now = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
        let before = self.noted.open(&self.network, &self.own);
        let even = !self.behind && self.ruleset("") == self.now;
        let mut news = false;
        for a in answers {
            // It may have changed since the question.
            let Some((_, program)) = self.own.values().find(|o| o.0 == a.copy).cloned() else { continue };
            if self.network.ways_out.iter().any(|w| w.from == program && w.host == a.host) {
                news |= self.noted.learn(&program, a, now);
            }
        }
        let after = self.noted.open(&self.network, &self.own);
        if news && let Err(e) = write_json(&self.rules.with_file_name("ways-out"), &self.noted, 0o600) {
            log!("cannot write down what copies were told about names outside: {e}");
        }
        if after == before {
            return Ok(());
        }
        // One more in the set costs little. The whole table takes its time, so it is only for the rest.
        let new: Vec<String> = after.difference(&before).map(ways::element).collect();
        if even && before.is_subset(&after) && self.add(&new) {
            self.now = self.ruleset("");
            return Ok(());
        }
        self.apply()
    }
    /// Whether the kernel has them now.
    fn add(&mut self, new: &[String]) -> bool {
        let l = format!("inet kermanich asked {{ {} }}", new.join(", "));
        self.line(&format!("add element {l}\n")).is_ok()
            && (0..20).any(|n| {
                std::thread::sleep(Duration::from_millis(n));
                sys::run("nft", &["get", "element", &l]).is_ok()
            })
    }
    pub fn revision(&self) -> u64 {
        self.services.as_ref().map_or(0, |s| s.revision)
    }
    pub fn services(&self) -> &[Service] {
        self.services.as_ref().map_or(&[], |s| &s.services)
    }
    /// Who gets traffic of this port right now, for the proxy.
    pub fn shares(&self, s: &Service, port: usize) -> Vec<Share> {
        shares(s, port, self.view())
    }
    pub fn set_proxied(&mut self, p: Proxied) -> Result<(), String> {
        if self.proxied == p && !self.behind {
            return Ok(());
        }
        self.proxied = p;
        self.apply()
    }
    /// A copy that nobody asks about any more.
    pub fn forget(&mut self, copy: &Id) {
        if !self.own.contains_key(copy) {
            self.local.remove(copy);
        }
    }
    /// Before the first `apply`.
    pub fn set_proxied_quietly(&mut self, p: Proxied) {
        self.proxied = p;
    }
    pub fn set_services(&mut self, new: Services) -> Result<(), String> {
        if self.damaged && new.services.is_empty() && !new.on_purpose_empty {
            log!("services: an empty list without a reason is not taken");
            return Ok(());
        }
        let (s, kept) = accept(self.services.as_ref(), new);
        for k in kept {
            log!("services: kept the previous list instead of {k}");
        }
        let saved = Saved { services: s };
        write_json(&self.file, &saved, 0o600).map_err(|e| format!("cannot write down the services: {e}"))?;
        self.services = saved.services;
        self.damaged = false;
        self.apply()
    }
    /// After a refusal: the list as it was before, so that the proxy and the kernel stay alike.
    pub fn list(&self) -> (Option<Services>, bool) {
        (self.services.clone(), self.damaged)
    }
    pub fn take_back(&mut self, (old, damaged): (Option<Services>, bool)) -> Result<(), String> {
        let saved = Saved { services: old };
        write_json(&self.file, &saved, 0o600).map_err(|e| format!("cannot write down the services: {e}"))?;
        (self.services, self.damaged) = (saved.services, damaged);
        self.apply()
    }
    fn view(&self) -> View<'_> {
        View { local: &self.local, far: &self.far, node: &self.node, known: self.known.as_ref() }
    }
    pub fn network(&self) -> &NetworkState {
        &self.network
    }
    /// Written down first. After a refusal the old state is in force.
    pub fn set_network(&mut self, new: NetworkState) -> Result<(), String> {
        let r = self.take_network(new);
        self.stuck = r.as_ref().err().cloned();
        r
    }
    fn take_network(&mut self, new: NetworkState) -> Result<(), String> {
        if new.is_empty() && !new.on_purpose_empty {
            return Err("the state is empty and does not say that it is meant".into());
        }
        closed::check(&new)?;
        let file = self.file.with_file_name("network");
        let keep =
            |s: &NetworkState| write_json(&file, s, 0o600).map_err(|e| format!("cannot write it down: {e}"));
        keep(&new)?;
        self.far.retain(|n, _| new.peers.iter().any(|p| p.node == *n));
        let old = std::mem::replace(&mut self.network, new);
        let blind = std::mem::take(&mut self.blind);
        if let Err(e) = self.apply() {
            (self.network, self.blind) = (old, blind);
            // Our guess of a closed network is nothing to write down.
            if blind {
                let _ = fs::remove_file(&file);
            } else {
                keep(&self.network)?;
            }
            let _ = self.apply();
            return Err(e);
        }
        Ok(())
    }
    pub fn set_own_quietly(&mut self, copy: &Id, who: (Ipv4Addr, Id)) {
        self.own.insert(copy.clone(), who);
        self.show();
    }
    /// Takes one change in. The caller applies, after as many of them as there are.
    pub fn note(&mut self, c: Change) -> Done {
        let d = self.take_in(c);
        self.behind |= !d.known;
        d
    }
    /// Something was noted that the kernel does not know yet, perhaps because it refused.
    pub fn behind(&self) -> bool {
        self.behind
    }
    fn take_in(&mut self, c: Change) -> Done {
        let (mut known, mut address) = (false, None);
        match c {
            Change::Local(copy, what) => {
                let before = match what {
                    Some(w) => self.local.insert(copy, w),
                    None => self.local.remove(&copy),
                };
                known = before == what;
            }
            Change::Own(copy, who) => {
                let before = match who.clone() {
                    Some(w) => self.own.insert(copy, w),
                    None => self.own.remove(&copy),
                };
                known = before == who;
            }
            Change::Far(node, f) => {
                let all = self.services();
                let all = all.iter().flat_map(|s| &s.ports).flat_map(|p| &p.targets);
                let there = all.filter(|t| t.node.as_ref() == Some(&node)).map(|t| t.copy.clone());
                let f = f.after(self.far.get(&node), there);
                self.far.insert(node, f);
            }
            Change::FarLeaves(node, copy) => {
                let mut all = self.services().iter().flat_map(|s| &s.ports).flat_map(|p| &p.targets);
                // So that flows to it can be forgotten.
                address = all.find(|t| t.copy == copy).map(|t| t.address);
                match self.far.get_mut(&node) {
                    Some(Far::Here(l)) => drop(l.insert(copy, Standing::Leaving)),
                    _ => drop(self.far.insert(node, Far::Here([(copy, Standing::Leaving)].into()))),
                }
            }
        }
        Done { known, address }
    }
    /// What other nodes may know about the copies here.
    pub fn standings(&self) -> Here {
        let of = |c: &Id| match self.local.get(c) {
            None => Standing::Ready,
            Some(Local::NotReady) => Standing::NotReady,
            Some(Local::Leaving) => Standing::Leaving,
        };
        self.own.keys().map(|c| (c.clone(), of(c))).collect()
    }
    /// For copies that had gone before the start. The first `apply` takes it in.
    pub fn set_local_quietly(&mut self, copy: &Id, what: Local) {
        self.local.insert(copy.clone(), what);
        self.show();
    }
    pub fn set_edge(&mut self, e: Option<EdgePorts>) -> Result<(), String> {
        if self.edge == e && !self.behind {
            return Ok(());
        }
        self.edge = e;
        self.apply()
    }

    pub fn set_speakers(&mut self, s: Speakers) -> Result<(), String> {
        if self.speakers == s && !self.behind {
            return Ok(());
        }
        self.speakers = s;
        self.apply()
    }
    /// Before the first `apply`.
    pub fn set_speakers_quietly(&mut self, s: Speakers) {
        self.speakers = s;
    }

    /// Puts everything in force, read back from the kernel.
    pub fn apply(&mut self) -> Result<(), String> {
        let r = self.bring();
        self.behind = r.is_err();
        self.show();
        r
    }
    fn bring(&mut self) -> Result<(), String> {
        #[cfg(test)]
        if self.refuses {
            return Err("refused".into());
        }
        let all = self.network.copies.iter().map(|c| c.address);
        self.known = self.network.enforce.then(|| all.collect());
        if (self.damaged || self.blind)
            && sys::run("nft", &["--terse", "list", "table", "inet", "kermanich"]).is_ok()
        {
            return Ok(());
        }
        let mut names: HashMap<String, Vec<Ipv4Addr>> = HashMap::new();
        for s in self.services() {
            names.extend(s.names.iter().map(|n| (n.to_ascii_lowercase(), vec![s.address])));
        }
        for n in &self.network.names {
            names.insert(n.name.to_ascii_lowercase(), n.addresses.clone());
        }
        if let Err(e) = write_hosts(&self.hosts, &names) {
            log!("cannot write names to {}: {e}", self.hosts.display());
        }
        *self.names.write().unwrap() = names;
        self.count();
        let plain = self.ruleset("");
        if plain == self.now && self.in_force() {
            return Ok(());
        }
        self.serial += 1;
        let text = self.ruleset(&self.mark());
        fs::write(&self.rules, text).map_err(|e| format!("{}: {e}", self.rules.display()))?;
        for attempt in 0..2 {
            self.send(&self.rules.clone())?;
            for round in 0..100 {
                if self.in_force() {
                    self.now = plain;
                    return Ok(());
                }
                // Whoever holds the rules makes others wait, so a refusal shall be known soon.
                if round == 10
                    && let Err(why) = sys::run("nft", &["--check", "--file", &self.rules.to_string_lossy()])
                {
                    self.now.clear();
                    return Err(format!("the kernel did not take the rules: {why}"));
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            if attempt == 0 {
                self.drop_nft();
            }
        }
        self.now.clear();
        let check = sys::run("nft", &["--check", "--file", &self.rules.to_string_lossy()]);
        Err(format!("the kernel did not take the rules: {}", check.err().unwrap_or_default()))
    }
    fn ruleset(&self, comment: &str) -> String {
        let p = Picture {
            services: self.services(),
            view: self.view(),
            network: &self.network,
            own: &self.own,
            edge: self.edge,
            speakers: &self.speakers,
            proxied: &self.proxied,
            noted: &self.noted,
        };
        ruleset(&p, comment)
    }
    /// Without it only the numbers are missing, so a failure stops nothing.
    fn count(&mut self) {
        let there =
            self.nft.is_some() && sys::run("nft", &["--terse", "list", "table", "inet", COUNTS]).is_ok();
        if there {
            return;
        }
        let file = self.rules.with_file_name("counts.nft");
        if let Err(e) =
            fs::write(&file, counting()).map_err(|e| e.to_string()).and_then(|()| self.send(&file))
        {
            log!("counting connections: {e}");
        }
    }
    fn mark(&self) -> String {
        format!("kermanich {}", self.serial)
    }
    fn in_force(&self) -> bool {
        let mark = format!("comment \"{}\"", self.mark());
        sys::run("nft", &["--terse", "list", "table", "inet", "kermanich"]).is_ok_and(|t| t.contains(&mark))
    }
    fn send(&mut self, file: &std::path::Path) -> Result<(), String> {
        self.line(&format!("include \"{}\"\n", file.display()))
    }
    fn line(&mut self, line: &str) -> Result<(), String> {
        if self.nft.as_mut().is_none_or(|c| !matches!(c.try_wait(), Ok(None))) {
            let c = Command::new("nft")
                .arg("-i")
                .env("TERM", "dumb")
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .map_err(|e| format!("cannot run nft: {e}"))?;
            self.nft = Some(c);
        }
        let to = self.nft.as_mut().and_then(|c| c.stdin.as_mut()).ok_or("nft has no input")?;
        to.write_all(line.as_bytes()).map_err(|e| format!("nft: {e}"))
    }
    /// The table stays: it has the flag `persist`.
    fn drop_nft(&mut self) {
        if let Some(mut c) = self.nft.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

const BEGIN: &str = "# kermanich begin: written by kermanich-node, do not edit";
const END: &str = "# kermanich end";
/// Programs on the machine itself find services through a block in `/etc/hosts`. It works with
/// every C library and also while the agent is down.
fn write_hosts(file: &std::path::Path, names: &HashMap<String, Vec<Ipv4Addr>>) -> io::Result<()> {
    let old = fs::read_to_string(file)?;
    let new = hosts_text(&old, names);
    if new == old { Ok(()) } else { write_file(file, new.as_bytes(), 0o644) }
}
fn hosts_text(old: &str, names: &HashMap<String, Vec<Ipv4Addr>>) -> String {
    let mut inside = false;
    let mut out = String::new();
    for l in old.lines() {
        match l {
            BEGIN => inside = true,
            END if inside => inside = false,
            _ if inside => {}
            l => {
                out += l;
                out.push('\n');
            }
        }
    }
    if !names.is_empty() {
        let sorted: BTreeMap<_, _> = names.iter().collect();
        let _ = writeln!(out, "{BEGIN}");
        for (n, a) in sorted.into_iter().flat_map(|(n, l)| l.iter().map(move |a| (n, a))) {
            let _ = writeln!(out, "{a} {n}");
        }
        let _ = writeln!(out, "{END}");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use kermanich_proto::node::{Part, ServicePort};

    fn id(n: u128) -> Id {
        Id::from_parts(9, n)
    }
    fn service(n: u8, targets: &[u8]) -> Service {
        let target = |t: &u8| Target {
            copy: id((*t).into()),
            address: Ipv4Addr::new(100, 64, 0, *t),
            port: 8080,
            version: "v1".into(),
            node: None,
        };
        Service {
            id: id(u128::from(n) + 1000),
            names: vec![format!("s{n}.laptop.internal")],
            address: Ipv4Addr::new(100, 112, 0, n),
            ports: vec![ServicePort {
                port: 80,
                udp: false,
                protocol: "http".into(),
                targets: targets.iter().map(target).collect(),
            }],
            no_targets_because: None,
            split: vec![],
            same_node_only: false,
        }
    }
    fn services(revision: u64, services: Vec<Service>) -> Services {
        Services { revision, services, on_purpose_empty: false }
    }

    #[test]
    fn empty_lists_need_a_reason() {
        let old = services(1, vec![service(1, &[5, 6]), service(2, &[7])]);
        let (s, kept) = accept(Some(&old), services(2, vec![]));
        assert_eq!((s, kept.len()), (Some(old.clone()), 1));
        let mut on_purpose = services(2, vec![]);
        on_purpose.on_purpose_empty = true;
        assert_eq!(accept(Some(&old), on_purpose.clone()), (Some(on_purpose), vec![]));
        // One service lost its copies without a reason, the other with one.
        let mut zero = service(2, &[]);
        zero.no_targets_because = Some("scaled to zero".into());
        let (s, kept) = accept(Some(&old), services(3, vec![service(1, &[]), zero]));
        let s = s.unwrap();
        assert_eq!((s.revision, kept.len()), (3, 1));
        assert_eq!(s.services[0].ports[0].targets.len(), 2);
        assert!(s.services[1].ports[0].targets.is_empty());
    }
    /// Whoever reaches the metadata service of a cloud can take the role of the machine, and with it speak for the
    /// machine. Copies must not, over neither address. Needs root, for networks of its own.
    #[test]
    fn copies_do_not_reach_the_metadata_of_a_cloud() {
        use crate::moving::tests::Host;
        use std::net::{SocketAddr, TcpListener, TcpStream};
        if !rustix::process::geteuid().is_root() || sys::run("nft", &["--version"]).is_err() {
            return;
        }
        let (cloud, node, copy) = (Host::new(), Host::new(), Host::new());
        let [me, its] = [1, 5].map(|n| Ipv4Addr::new(100, 64, 0, n));
        let [me6, its6] = [me, its].map(net::six_of);
        node.on(|| {
            for f in ["ipv4/ip_forward", "ipv6/conf/all/forwarding"] {
                fs::write(format!("/proc/sys/net/{f}"), "1").unwrap();
            }
        });
        node.ip(&format!("link add kc5 type veth peer name eth0 netns {}", copy.net()));
        node.ip(&format!("link add eth0 type veth peer name eth0 netns {}", cloud.net()));
        let (outside, meta, meta6) = ("198.51.100.1", "169.254.169.254", "fd00:ec2::254");
        for (h, link, all) in [
            (&cloud, "eth0", vec!["10.0.0.1/24", "2001:db8::1/64"]),
            (&cloud, "lo", vec!["198.51.100.1/32", "169.254.169.254/32", "fd00:ec2::254/128"]),
            (&node, "eth0", vec!["10.0.0.2/24", "2001:db8::2/64"]),
            (&node, "kc5", vec!["100.64.0.1/24", &format!("{me6}/72")]),
            (&copy, "eth0", vec!["100.64.0.5/24", &format!("{its6}/72")]),
        ] {
            h.ip(&format!("link set {link} up"));
            for a in all {
                let nodad = if a.contains("::") { " nodad" } else { "" };
                h.ip(&format!("address add {a} dev {link}{nodad}"));
            }
        }
        node.ip("route add default via 10.0.0.1");
        node.ip("-6 route add default via 2001:db8::1");
        copy.ip("route add default via 100.64.0.1");
        copy.ip(&format!("-6 route add default via {me6}"));
        // The way back also without any translation, so that only our rules can be what stops it.
        cloud.ip("route add 100.64.0.0/10 via 10.0.0.2");
        cloud.ip(&format!("-6 route add {} via 2001:db8::2", net::ours6()));
        let _service = cloud.on(|| TcpListener::bind("[::]:80").unwrap());
        let reaches = |h: &Host, a: &str| {
            let to = SocketAddr::new(a.parse().unwrap(), 80);
            h.on(move || TcpStream::connect_timeout(&to, std::time::Duration::from_secs(3)).map(drop))
        };
        let rules = |enforce: bool| {
            let (local, far, id, own) = (BTreeMap::new(), BTreeMap::new(), id(1), Own::new());
            let view = View { local: &local, far: &far, node: &id, known: None };
            let (network, speakers) =
                (NetworkState { enforce, ..NetworkState::default() }, &Speakers::default());
            let proxied = &Proxied::new();
            let p = Picture {
                services: &[],
                view,
                network: &network,
                own: &own,
                edge: None,
                speakers,
                proxied,
                noted: &Noted::default(),
            };
            ruleset(&p, "x")
        };
        for a in [outside, meta, meta6] {
            assert!(reaches(&copy, a).is_ok(), "without rules {a} is there: {:?}", reaches(&copy, a));
        }
        for enforce in [false, true] {
            let file = std::env::temp_dir().join(format!("kerm-metadata-{}", std::process::id()));
            fs::write(&file, rules(enforce)).unwrap();
            node.on(move || {
                sys::run("nft", &["--file", &file.to_string_lossy()]).unwrap();
                fs::remove_file(file).unwrap();
            });
            for a in [meta, meta6] {
                assert!(reaches(&copy, a).is_err(), "a copy reaches {a}, enforce: {enforce}");
                let r = reaches(&node, a);
                assert!(r.is_ok(), "the machine itself has to reach {a} to join: {r:?}");
            }
            if !enforce {
                let r = reaches(&copy, outside);
                assert!(r.is_ok(), "a copy reaches the rest of the world: {r:?}");
            }
        }
    }
    #[test]
    fn rules_follow_targets_and_local_knowledge() {
        let l = [service(1, &[5, 6]), service(2, &[])];
        let none = Proxied::new();
        let me = id(1);
        let (network, own) = (NetworkState::default(), Own::new());
        let rules = |local: &BTreeMap<Id, Local>, proxied: &Proxied| {
            let view = View { local, far: &BTreeMap::new(), node: &me, known: None };
            let speakers = &Speakers::default();
            let p = Picture {
                services: &l,
                view,
                network: &network,
                own: &own,
                edge: None,
                speakers,
                proxied,
                noted: &Noted::default(),
            };
            ruleset(&p, "x")
        };
        let r = rules(&BTreeMap::new(), &none);
        assert!(r.contains("100.112.0.1 . tcp . 80 : goto s0"));
        assert!(r.contains("mod 2 map { 0 : 100.64.0.5 . 8080, 1 : 100.64.0.6 . 8080 }"));
        assert!(!r.contains("100.112.0.2"), "a service without copies is refused by the general rule");
        assert!(r.contains("100.64.0.5 . 100.64.0.5"));
        let leaving = BTreeMap::from([(id(5), Local::Leaving)]);
        assert!(rules(&leaving, &none).contains("mod 1 map { 0 : 100.64.0.6 . 8080 }"));
        let both = BTreeMap::from([(id(5), Local::NotReady), (id(6), Local::NotReady)]);
        assert!(rules(&both, &none).contains("mod 2"), "all not ready: the check is wrong");
        let gone = BTreeMap::from([(id(5), Local::Leaving), (id(6), Local::Leaving)]);
        assert!(!rules(&gone, &none).contains("goto s0"));
        let proxied = Proxied::from([((l[0].id.clone(), 80), 10_003)]);
        assert!(rules(&BTreeMap::new(), &proxied).contains("dnat ip to 100.64.0.2:10003"));
        assert!(!rules(&gone, &proxied).contains("goto s0"), "nobody is there: refused, not proxied");
    }
    #[test]
    fn weights_become_places() {
        let part = |v: &str, weight| Part { version: v.into(), weight };
        let mut s = service(1, &[5, 6, 7]);
        s.ports[0].targets[2].version = "v2".into();
        let me = id(1);
        let of = |s: &Service, local: &BTreeMap<Id, Local>| {
            shares(s, 0, View { local, far: &BTreeMap::new(), node: &me, known: None })
        };
        let count = |s: &Service, last: u8| {
            places(&of(s, &BTreeMap::new())).iter().filter(|t| t.0.octets()[3] == last).count()
        };
        assert_eq!([5, 6, 7].map(|n| count(&s, n)), [1, 1, 1], "no split: all copies the same");
        for (old, new, want) in [(95, 5, 6), (75, 25, 32), (1, 1, 64), (999, 1, 1), (1, 0, 0)] {
            s.split = vec![part("v1", old), part("v2", new)];
            let n = [5, 6, 7].map(|n| count(&s, n));
            assert_eq!(n[2], want, "{old}:{new}");
            assert!(n[0].abs_diff(n[1]) <= 1 && (n.iter().sum::<usize>() == 128), "{n:?}");
        }
        s.split = vec![part("v1", 0), part("v2", 7)];
        assert_eq!([5, 6, 7].map(|n| count(&s, n) > 0), [false, false, true]);
        // The share of a version without a copy goes to the other one, and not to one without a name.
        s.split = vec![part("v1", 95), part("v2", 5)];
        let away = BTreeMap::from([(id(7), Local::NotReady)]);
        assert_eq!(of(&s, &away).iter().map(|s| s.version.as_str()).collect::<Vec<_>>(), ["v1"]);
        s.split = vec![part("v1", 100)];
        assert_eq!(of(&s, &BTreeMap::new()).len(), 1);
        // Many versions, some with almost nothing.
        let many: Vec<Share> = (0..100u8)
            .map(|n| Share {
                version: n.to_string(),
                weight: if n == 0 { 1_000_000 } else { 1 },
                copies: vec![(Ipv4Addr::new(1, 1, 1, n), 1)],
            })
            .collect();
        assert_eq!(places(&many).len(), 128);
    }
    #[test]
    fn same_node_only_stays_here() {
        let mut s = service(1, &[5, 6]);
        s.same_node_only = true;
        s.ports[0].targets[0].node = Some(id(1));
        s.ports[0].targets[1].node = Some(id(2));
        let at = |n| {
            shares(&s, 0, View { local: &BTreeMap::new(), far: &BTreeMap::new(), node: &id(n), known: None })
        };
        assert_eq!(at(1)[0].copies.len(), 1);
        assert_eq!(at(3), []);
    }
    #[test]
    fn another_node_speaks_for_its_copies() {
        let mut s = service(1, &[5, 6, 7]);
        s.ports[0].targets[1].node = Some(id(2));
        s.ports[0].targets[2].node = Some(id(2));
        let of = |f: Far| {
            let far = BTreeMap::from([(id(2), f)]);
            let l = shares(&s, 0, View { local: &BTreeMap::new(), far: &far, node: &id(1), known: None });
            l[0].copies.iter().map(|c| c.0.octets()[3]).collect::<Vec<_>>()
        };
        assert_eq!(of(Far::Unknown(BTreeSet::new())), [5, 6, 7], "only its agent is away");
        assert_eq!(of(Far::Silent(BTreeSet::new())), [5]);
        let here = |a, b| Far::Here([(id(6), a), (id(7), b)].into());
        assert_eq!(of(here(Standing::Ready, Standing::NotReady)), [5, 6]);
        assert_eq!(of(Far::Here([(id(6), Standing::Ready)].into())), [5, 6], "not in its list: it has gone");
        s.ports[0].targets.remove(0);
        let far = BTreeMap::from([(id(2), Far::Silent(BTreeSet::new()))]);
        let l = shares(&s, 0, View { local: &BTreeMap::new(), far: &far, node: &id(1), known: None });
        assert_eq!(l[0].copies.len(), 2, "nobody else is left, so they are tried");
        let (far, only) = (BTreeMap::new(), BTreeSet::from([s.ports[0].targets[0].address]));
        let l = shares(&s, 0, View { local: &BTreeMap::new(), far: &far, node: &id(1), known: Some(&only) });
        assert_eq!(l[0].copies.len(), 1, "the rules do not know the other one yet");
    }
    /// Falling silent, or losing its agent, brings no copy back that had gone.
    #[test]
    fn what_has_gone_stays_gone() {
        let mut s = service(1, &[6, 7, 8]);
        s.ports[0].targets.iter_mut().for_each(|t| t.node = Some(id(2)));
        let there = || s.ports[0].targets.iter().map(|t| t.copy.clone());
        // 6 is ready, 7 leaves, 8 is not in its list.
        let last = Far::Here([(id(6), Standing::Ready), (id(7), Standing::Leaving)].into());
        let silent = Far::Silent(BTreeSet::new()).after(Some(&last), there());
        let no_agent = Far::Unknown(BTreeSet::new()).after(Some(&silent), there());
        let again = Far::Silent(BTreeSet::new()).after(Some(&no_agent), there());
        for f in [&silent, &no_agent, &again] {
            assert_eq!(f.local(&id(7)), Some(Local::Leaving));
            assert_eq!(f.local(&id(8)), Some(Local::Leaving));
            assert_ne!(f.local(&id(6)), Some(Local::Leaving), "it was ready");
            assert_ne!(f.local(&id(9)), Some(Local::Leaving), "it came later, nobody said that it has gone");
        }
        // Nobody else is left: only the one that may still be there is tried.
        let far = BTreeMap::from([(id(2), silent)]);
        let l = shares(&s, 0, View { local: &BTreeMap::new(), far: &far, node: &id(1), known: None });
        assert_eq!(l[0].copies, [(Ipv4Addr::new(100, 64, 0, 6), 8080)]);
        // Its next list is all that counts.
        let back = Far::Here([(id(8), Standing::Ready)].into()).after(far.get(&id(2)), there());
        assert_eq!(back.local(&id(8)), None);
    }
    #[test]
    fn counts_of_the_kernel() {
        let e = |n: u64| {
            format!(
                r#"{{"elem":{{"val":{{"concat":["100.112.0.1","tcp",80,"100.64.0.5"]}},"timeout":86400,"expires":1,"counter":{{"packets":{n},"bytes":1}}}}}}"#
            )
        };
        let set = |n: &str, e: &str| format!(r#"{{"set":{{"family":"inet","name":"{n}","elem":[{e}]}}}}"#);
        let all = format!(
            r#"{{"nftables":[{{"metainfo":{{}}}},{},{},{}]}}"#,
            set("opened", &e(7)),
            set("answered", &e(5)),
            r#"{"set":{"name":"refused"}}"#
        );
        let c = read_counts(&all).unwrap();
        let way = (Ipv4Addr::new(100, 112, 0, 1), false, 80, Ipv4Addr::new(100, 64, 0, 5));
        assert_eq!(c, BTreeMap::from([(way, [7, 5, 0])]));
        assert_eq!(read_counts(r#"{"nftables":[]}"#), None, "no table is not the same as no traffic");
    }
    #[test]
    fn hosts_block_is_replaced_and_the_rest_stays() {
        let names = HashMap::from([("b.internal".to_owned(), vec![Ipv4Addr::new(1, 1, 1, 1)])]);
        let one = hosts_text("127.0.0.1 localhost\n", &names);
        assert!(one.starts_with("127.0.0.1 localhost\n# kermanich") && one.contains("1.1.1.1 b.internal"));
        assert_eq!(hosts_text(&one, &names), one);
        assert_eq!(hosts_text(&one, &HashMap::new()), "127.0.0.1 localhost\n");
    }
    fn on_disk(name: &str) -> (PathBuf, impl Fn() -> Traffic) {
        let d = std::env::temp_dir().join(format!("kerm-traffic-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(d.join("copies")).unwrap();
        let at = d.clone();
        let open = move || Traffic::new(&at, &at, at.join("hosts"), Names::default(), id(1)).unwrap();
        (d, open)
    }
    /// After a start of the machine the kernel has no rules, so what is loaded then is all there is.
    #[test]
    fn a_network_that_cannot_be_read_is_closed() {
        let (d, open) = on_disk("blind");
        let t = open();
        assert!(!t.network.enforce && t.stuck.is_none(), "a new machine");
        fs::create_dir(d.join("copies/one")).unwrap();
        let closed = |t: &Traffic| t.network.enforce && t.blind && t.stuck.is_none();
        assert!(closed(&open()), "copies, but no file");
        fs::write(d.join("network"), "{").unwrap();
        assert!(closed(&open()), "half a file");
        let fine = NetworkState { revision: 5, ..Default::default() };
        write_json(&d.join("network"), &fine, 0o600).unwrap();
        let t = open();
        assert!(t.network == fine && t.stuck.is_none() && !t.blind);
        fs::remove_dir_all(d).unwrap();
    }
    /// Here no kernel takes rules, because the test has no rights to change them.
    #[test]
    fn what_the_kernel_refused_is_not_known() {
        let (d, open) = on_disk("refused");
        let mut t = open();
        t.refuses = true;
        let t = Arc::new(Mutex::new(t));
        let c = crate::changes::Changes::new(t.clone());
        let own = || Change::Own(id(7), Some((Ipv4Addr::new(100, 64, 0, 7), id(70))));
        for round in 0..2 {
            assert!(c.put_now(own()).is_err(), "round {round}");
        }
        assert!(t.lock().unwrap().set_edge(None).is_err());
        fs::remove_dir_all(d).unwrap();
    }
}
