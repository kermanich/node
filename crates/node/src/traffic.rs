//! Service addresses: which copies they lead to, as one nftables table of our own.
//!
//! The table carries the flags `owner` and `persist`. A long-running `nft -i` holds it, so nobody
//! else can change or flush it, and it stays when we stop. Every change replaces the whole table in
//! one transaction and is read back.
use crate::{log, net, sys};
use kermanich_hold::plan::{read_json, write_file, write_json};
use kermanich_model::Id;
use kermanich_proto::node::{Service, Services};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    fmt::Write as _,
    fs, io,
    io::Write as _,
    net::Ipv4Addr,
    path::PathBuf,
    process::{Child, Command, Stdio},
    sync::{Arc, RwLock},
    time::Duration,
};

/// Names that the resolver answers. Shared with it.
pub type Names = Arc<RwLock<HashMap<String, Ipv4Addr>>>;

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
    edge: Option<EdgePorts>,
    nft: Option<Child>,
    serial: u64,
    now: String,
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
/// The copies that get traffic, after what the node knows itself.
fn targets(s: &Service, port: usize, local: &BTreeMap<Id, Local>) -> Vec<(Ipv4Addr, u16)> {
    let all = || s.ports[port].targets.iter().filter(|t| local.get(&t.copy) != Some(&Local::Leaving));
    let mut l: Vec<_> = all().filter(|t| !local.contains_key(&t.copy)).map(|t| (t.address, t.port)).collect();
    if l.is_empty() {
        l = all().map(|t| (t.address, t.port)).collect();
    }
    l.sort();
    l.dedup();
    l
}

/// The complete table as text. The same input gives the same text.
pub fn ruleset(
    services: &[Service],
    local: &BTreeMap<Id, Local>,
    edge: Option<EdgePorts>,
    comment: &str,
) -> String {
    let (mut map, mut chains, mut own) = (Vec::new(), String::new(), BTreeSet::new());
    for s in services {
        for (i, p) in s.ports.iter().enumerate() {
            let to = targets(s, i, local);
            if to.is_empty() {
                continue;
            }
            let proto = if p.udp { "udp" } else { "tcp" };
            let chain = format!("s{}", map.len());
            map.push(format!("{} . {proto} . {} : goto {chain}", s.address, p.port));
            own.extend(to.iter().map(|t| format!("{} . {}", t.0, t.0)));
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
    let edge = edge.map_or(String::new(), |e| {
        let one = |from: u16, to: u16| {
            format!(
                "\t\tfib daddr type local ip daddr != {} tcp dport {from} dnat ip to {}:{to}\n",
                net::RESOLVER,
                e.address
            )
        };
        let mut s = String::new();
        if e.http > 0 {
            s += &one(e.http, crate::edge::HTTP);
        }
        if e.https > 0 {
            s += &one(e.https, crate::edge::HTTPS);
        }
        s
    });
    let (map, own) = (elements(map), elements(own.into_iter().collect()));
    let (copies, services) = (net::COPIES, net::SERVICES);
    let select = "ip daddr . meta l4proto . th dport vmap @ports";
    format!(
        "add table inet kermanich {{ flags owner, persist; }}
delete table inet kermanich
table inet kermanich {{
	flags owner, persist
	comment \"{comment}\"
	map ports {{ type ipv4_addr . inet_proto . inet_service : verdict; {map} }}
	set self {{ type ipv4_addr . ipv4_addr; {own} }}
{chains}	chain guard {{
		type filter hook prerouting priority raw; policy accept;
		iifname \"kc*\" fib saddr . iif oif missing drop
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
		ip saddr . ip daddr @self masquerade
		ip saddr 127.0.0.0/8 oifname \"kc*\" masquerade
		ip saddr {copies} ip daddr != 100.64.0.0/10 masquerade
	}}
	chain nobody {{
		meta l4proto tcp reject with tcp reset
		reject with icmp port-unreachable
	}}
	chain forward {{
		type filter hook forward priority filter; policy accept;
		ip daddr {services} goto nobody
	}}
	chain output {{
		type filter hook output priority filter; policy accept;
		ip daddr {services} goto nobody
	}}
	chain input {{
		type filter hook input priority filter; policy accept;
		iifname \"kc*\" ip daddr 127.0.0.0/8 ct state != {{ established, related }} drop
	}}
}}
"
    )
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
        Ok(Traffic {
            file,
            rules: run.join("rules.nft"),
            hosts,
            names,
            services: saved.services,
            damaged,
            local: BTreeMap::new(),
            edge: None,
            nft: None,
            serial: std::process::id().into(),
            now: String::new(),
        })
    }
    pub fn revision(&self) -> u64 {
        self.services.as_ref().map_or(0, |s| s.revision)
    }
    pub fn services(&self) -> &[Service] {
        self.services.as_ref().map_or(&[], |s| &s.services)
    }
    /// Addresses of a service's copies right now, for the edge proxy.
    pub fn targets(&self, service: &Id, port: u16) -> Vec<(Ipv4Addr, u16)> {
        let Some(s) = self.services().iter().find(|s| s.id == *service) else { return vec![] };
        s.ports.iter().position(|p| p.port == port && !p.udp).map_or(vec![], |i| targets(s, i, &self.local))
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
    /// True when something changed.
    pub fn set_local(&mut self, copy: &Id, what: Option<Local>) -> Result<bool, String> {
        let before = match what {
            Some(w) => self.local.insert(copy.clone(), w),
            None => self.local.remove(copy),
        };
        if before == what { Ok(false) } else { self.apply().map(|()| true) }
    }
    /// For copies that had gone before the start. The first `apply` takes it in.
    pub fn set_local_quietly(&mut self, copy: &Id, what: Local) {
        self.local.insert(copy.clone(), what);
    }
    pub fn set_edge(&mut self, e: Option<EdgePorts>) -> Result<(), String> {
        if self.edge == e {
            return Ok(());
        }
        self.edge = e;
        self.apply()
    }

    /// Puts everything in force, read back from the kernel.
    pub fn apply(&mut self) -> Result<(), String> {
        if self.damaged && sys::run("nft", &["--terse", "list", "table", "inet", "kermanich"]).is_ok() {
            return Ok(());
        }
        let mut names: HashMap<String, Ipv4Addr> = HashMap::new();
        for s in self.services() {
            names.extend(s.names.iter().map(|n| (n.to_ascii_lowercase(), s.address)));
        }
        if let Err(e) = write_hosts(&self.hosts, &names) {
            log!("cannot write names to {}: {e}", self.hosts.display());
        }
        *self.names.write().unwrap() = names;
        let plain = ruleset(self.services(), &self.local, self.edge, "");
        if plain == self.now && self.in_force() {
            return Ok(());
        }
        self.serial += 1;
        let text = ruleset(self.services(), &self.local, self.edge, &self.mark());
        fs::write(&self.rules, text).map_err(|e| format!("{}: {e}", self.rules.display()))?;
        for attempt in 0..2 {
            self.send()?;
            for _ in 0..100 {
                if self.in_force() {
                    self.now = plain;
                    return Ok(());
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
    fn mark(&self) -> String {
        format!("kermanich {}", self.serial)
    }
    fn in_force(&self) -> bool {
        let mark = format!("comment \"{}\"", self.mark());
        sys::run("nft", &["--terse", "list", "table", "inet", "kermanich"]).is_ok_and(|t| t.contains(&mark))
    }
    fn send(&mut self) -> Result<(), String> {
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
        let line = format!("include \"{}\"\n", self.rules.display());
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
fn write_hosts(file: &std::path::Path, names: &HashMap<String, Ipv4Addr>) -> io::Result<()> {
    let old = fs::read_to_string(file)?;
    let new = hosts_text(&old, names);
    if new == old { Ok(()) } else { write_file(file, new.as_bytes(), 0o644) }
}
fn hosts_text(old: &str, names: &HashMap<String, Ipv4Addr>) -> String {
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
        for (n, a) in sorted {
            let _ = writeln!(out, "{a} {n}");
        }
        let _ = writeln!(out, "{END}");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use kermanich_proto::node::{ServicePort, Target};

    fn id(n: u128) -> Id {
        Id::from_parts(9, n)
    }
    fn service(n: u8, targets: &[u8]) -> Service {
        let target =
            |t: &u8| Target { copy: id((*t).into()), address: Ipv4Addr::new(100, 64, 0, *t), port: 8080 };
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
    #[test]
    fn rules_follow_targets_and_local_knowledge() {
        let l = [service(1, &[5, 6]), service(2, &[])];
        let r = ruleset(&l, &BTreeMap::new(), None, "x");
        assert!(r.contains("100.112.0.1 . tcp . 80 : goto s0"));
        assert!(r.contains("mod 2 map { 0 : 100.64.0.5 . 8080, 1 : 100.64.0.6 . 8080 }"));
        assert!(!r.contains("100.112.0.2"), "a service without copies is refused by the general rule");
        assert!(r.contains("100.64.0.5 . 100.64.0.5"));
        let leaving = BTreeMap::from([(id(5), Local::Leaving)]);
        assert!(ruleset(&l, &leaving, None, "x").contains("mod 1 map { 0 : 100.64.0.6 . 8080 }"));
        let both = BTreeMap::from([(id(5), Local::NotReady), (id(6), Local::NotReady)]);
        assert!(ruleset(&l, &both, None, "x").contains("mod 2"), "all not ready: the check is wrong");
        let none = BTreeMap::from([(id(5), Local::Leaving), (id(6), Local::Leaving)]);
        assert!(!ruleset(&l, &none, None, "x").contains("goto s0"));
    }
    #[test]
    fn hosts_block_is_replaced_and_the_rest_stays() {
        let names = HashMap::from([("b.internal".to_owned(), Ipv4Addr::new(1, 1, 1, 1))]);
        let one = hosts_text("127.0.0.1 localhost\n", &names);
        assert!(one.starts_with("127.0.0.1 localhost\n# kermanich") && one.contains("1.1.1.1 b.internal"));
        assert_eq!(hosts_text(&one, &names), one);
        assert_eq!(hosts_text(&one, &HashMap::new()), "127.0.0.1 localhost\n");
    }
}
