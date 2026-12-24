//! Who may talk to whom, as rules for the kernel. The same state is checked twice: on the node of the
//! caller and on the node of the copy that is called. Both know their own copies without being told.
//!
//! Packets of a permitted direction are looked up one by one, so a permission that is taken back also
//! ends open connections. Only answers rest on the connection.
use crate::{
    edge,
    moving::Speakers,
    net,
    traffic::{Picture, View, shares},
    tunnel, ways,
};
use kermanich_model::Id;
use kermanich_proto::network::{Allow, End, HostPort, NetworkState, is_host};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt::Write as _,
    net::{IpAddr, Ipv4Addr},
};

/// Parts of the table in `traffic.rs`. All empty while nothing is enforced.
#[derive(Default)]
pub struct Rules {
    pub sets: String,
    pub allowed: String,
    pub host: String,
}

fn block(t: &str) -> Result<(Ipv4Addr, u32), String> {
    let (a, n) = t.split_once('/').unwrap_or((t, "32"));
    let no = || format!("`{t}` is not a block of IPv4 addresses");
    let (a, n) = (a.parse().map_err(|_| no())?, n.parse::<u32>().map_err(|_| no())?);
    if n > 32 || !net::within(a, (a, n)) { Err(no()) } else { Ok((a, n)) }
}
/// Everything that becomes part of a rule or of the tunnel's settings is read strictly.
pub fn check(s: &NetworkState) -> Result<(), String> {
    for p in &s.peers {
        let copies = net::RANGES[0];
        if p.address.octets()[3] != 1 || !net::within(p.address, copies) {
            return Err(format!("node `{}` has the address {}", p.name, p.address));
        }
        if p.address == net::node_address() {
            return Err(format!("node `{}` has the addresses of this node", p.name));
        }
        if p.key.len() != 44 || !p.key.bytes().all(|b| b.is_ascii_alphanumeric() || b"+/=".contains(&b)) {
            return Err(format!("node `{}` has no usable tunnel key", p.name));
        }
        if let Some(a) = p.lasting.iter().find(|a| !net::within(**a, net::RANGES[1])) {
            return Err(format!("{a} is no lasting address"));
        }
    }
    if s.packet_size != 0 && !(1280..=65_000).contains(&s.packet_size) {
        return Err(format!("packets of {} bytes are not possible", s.packet_size));
    }
    for e in s.allows.iter().flat_map(|a| [&a.from, &a.to]) {
        if let End::Addresses(t) = e {
            block(t)?;
        }
    }
    for t in s.host.iter().flatten().flat_map(|h| &h.from) {
        block(t)?;
    }
    if let Some(w) = s.ways_out.iter().find(|w| !is_host(&w.host) || w.port == 0) {
        return Err(format!("`{}` port {} is no server outside", w.host.escape_default(), w.port));
    }
    Ok(())
}

fn elements(l: &BTreeSet<String>) -> String {
    if l.is_empty() {
        return String::new();
    }
    format!("elements = {{ {} }};", l.iter().map(String::as_str).collect::<Vec<_>>().join(", "))
}
fn set(name: &str, kind: &str, l: &BTreeSet<String>) -> String {
    format!("\tset {name} {{ type {kind}; {} }}\n", elements(l))
}
/// Addresses of each workload and the workload of each address. What this node knows itself wins.
struct Who {
    of: BTreeMap<Id, BTreeSet<Ipv4Addr>>,
    is: BTreeMap<Ipv4Addr, Id>,
}
fn who(p: &Picture) -> Who {
    let far = p.network.copies.iter().filter(|c| c.node != *p.view.node);
    let mut is: BTreeMap<Ipv4Addr, Id> = far.map(|c| (c.address, c.workload.clone())).collect();
    is.extend(p.own.values().cloned());
    let mut of: BTreeMap<Id, BTreeSet<Ipv4Addr>> = BTreeMap::new();
    for (a, w) in &is {
        of.entry(w.clone()).or_default().insert(*a);
    }
    Who { of, is }
}
fn is_workload(e: &End, w: &Id) -> bool {
    matches!(e, End::AnyWorkload) || matches!(e, End::Workload(x) if x == w)
}
/// Calls of services that go through the proxy: who may call which address and port. One permitted
/// copy behind the port is enough; the proxy's own connection is checked again, as the caller's.
fn calls(p: &Picture, w: &Who) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for s in p.services {
        for (i, port) in s.ports.iter().enumerate() {
            if !p.proxied.contains_key(&(s.id.clone(), port.port)) {
                continue;
            }
            let v = View { ..p.view };
            let to: BTreeSet<(Ipv4Addr, u16)> = shares(s, i, v).into_iter().flat_map(|s| s.copies).collect();
            let opens = |a: &&Allow| {
                let port = |at: u16| a.port.is_none_or(|x| x == at);
                !a.udp
                    && to.iter().any(|t| port(t.1) && w.is.get(&t.0).is_some_and(|w| is_workload(&a.to, w)))
            };
            let open: Vec<&Allow> = p.network.allows.iter().filter(opens).collect();
            for (address, me) in p.own.values() {
                if open.iter().any(|a| is_workload(&a.from, me)) || to.iter().any(|t| t.0 == *address) {
                    out.insert(format!("{address} . {} . {}", s.address, port.port));
                }
            }
        }
    }
    out
}

/// Everything that is not ours.
fn outside(p: &Picture, ours: &str, side: &str) -> String {
    // Other nodes count as ours, also under the addresses of their own network.
    let mut not = format!("{ours}, 169.254.0.0/16, 168.63.129.16, 127.0.0.0/8");
    for e in p.network.peers.iter().filter_map(|p| p.endpoint) {
        if let IpAddr::V4(a) = e.ip() {
            let _ = write!(not, ", {a}");
        }
    }
    // This machine is nobody's peer, so its own addresses are not in the list.
    let me = if side == "daddr" { " fib daddr type != local" } else { "" };
    format!("ip {side} != {{ {not} }}{me}")
}

pub fn rules(p: &Picture) -> Rules {
    if !p.network.enforce {
        return Rules::default();
    }
    let w = who(p);
    let nodes: Vec<Ipv4Addr> =
        std::iter::once(net::node_address()).chain(p.network.peers.iter().map(|p| p.address)).collect();
    let at = |last: u8| -> BTreeSet<String> {
        let one = |a: &Ipv4Addr| Ipv4Addr::from_bits(net::first_of(*a).to_bits() + u32::from(last));
        nodes.iter().map(|a| one(a).to_string()).collect()
    };
    let here: BTreeSet<Ipv4Addr> = p.own.values().map(|o| o.0).collect();
    let (mut ways, mut open) = (BTreeSet::new(), BTreeSet::new());
    let (mut ways6, mut open6) = (BTreeSet::new(), BTreeSet::new());
    let six = |a: &Ipv4Addr| net::six(*a).map_or(String::new(), |a| a.to_string());
    let mut lines = String::new();
    let ours = format!("{}, {}, {}", net::COPIES, net::LASTING, net::SERVICES);
    for a in &p.network.allows {
        let proto = if a.udp { "udp" } else { "tcp" };
        if let (End::Workload(from), End::Workload(to)) = (&a.from, &a.to) {
            let (Some(from), Some(to)) = (w.of.get(from), w.of.get(to)) else { continue };
            for f in from {
                for t in to.iter().filter(|t| here.contains(f) || here.contains(t)) {
                    let (f6, t6) = (six(f), six(t));
                    match a.port {
                        Some(n) => {
                            ways.insert(format!("{f} . {t} . {proto} . {n}"));
                            ways6.insert(format!("{f6} . {t6} . {proto} . {n}"))
                        }
                        None => {
                            open.insert(format!("{f} . {t} . {proto}"));
                            open6.insert(format!("{f6} . {t6} . {proto}"))
                        }
                    };
                }
            }
            continue;
        }
        // The same permission for IPv6, with images of the same addresses. Nothing outside is reached
        // over IPv6 yet, so ends outside have no rule there.
        let end6 = |e: &End, side: &str| -> Option<String> {
            Some(match e {
                End::Workload(x) => {
                    let l: Vec<String> = w.of.get(x)?.iter().map(six).collect();
                    format!("ip6 {side} {{ {} }}", l.join(", "))
                }
                End::AnyWorkload => format!(
                    "ip6 {side} {} ip6 {side} != {} ip6 {side} != @nodes6 ip6 {side} != @edges6",
                    net::ours6(),
                    net::services6()
                ),
                End::Outside | End::Addresses(_) => return None,
                End::Nodes => format!("ip6 {side} @nodes6"),
                End::Edge => format!("ip6 {side} @edges6"),
            })
        };
        let end = |e: &End, side: &str| -> Option<String> {
            Some(match e {
                End::Workload(x) => {
                    let l: Vec<String> = w.of.get(x)?.iter().map(Ipv4Addr::to_string).collect();
                    format!("ip {side} {{ {} }}", l.join(", "))
                }
                End::AnyWorkload => format!(
                    "ip {side} {{ {}, {} }} ip {side} != @nodes ip {side} != @edges",
                    net::COPIES,
                    net::LASTING
                ),
                End::Outside => outside(p, &ours, side),
                End::Addresses(b) => format!("ip {side} {b} ip {side} != {{ {ours}, 169.254.0.0/16 }}"),
                End::Nodes => format!("ip {side} @nodes"),
                End::Edge => format!("ip {side} @edges"),
            })
        };
        let port = a.port.map_or(format!("meta l4proto {proto}"), |n| format!("{proto} dport {n}"));
        if let (Some(from), Some(to)) = (end6(&a.from, "saddr"), end6(&a.to, "daddr")) {
            let _ = writeln!(lines, "\t\t{from} {to} {port} accept");
        }
        let (Some(from), Some(to)) = (end(&a.from, "saddr"), end(&a.to, "daddr")) else { continue };
        let _ = writeln!(lines, "\t\t{from} {to} {port} accept");
    }
    // Whatever a name says: nothing that is ours, and no address of the cloud for its machines.
    let to = outside(p, &ours, "daddr");
    let _ = writeln!(lines, "\t\tip saddr . ip daddr . tcp dport @asked {to} accept");
    let asked: BTreeSet<String> = p.noted.open(p.network, p.own).iter().map(ways::element).collect();
    let known: BTreeSet<String> = w.is.keys().map(Ipv4Addr::to_string).collect();
    let nodes: BTreeSet<String> = at(0).into_iter().chain(at(1)).collect();
    let pair = "ipv4_addr . ipv4_addr . inet_proto";
    let pair6 = "ipv6_addr . ipv6_addr . inet_proto";
    let images = |l: &BTreeSet<String>| -> BTreeSet<String> {
        l.iter().filter_map(|a| a.parse().ok()).filter_map(net::six).map(|a| a.to_string()).collect()
    };
    let sets = [
        set("known6", "ipv6_addr", &images(&known)),
        set("nodes6", "ipv6_addr", &images(&nodes)),
        set("edges6", "ipv6_addr", &images(&at(2))),
        set("ways6", &format!("{pair6} . inet_service"), &ways6),
        set("open6", pair6, &open6),
        set("known", "ipv4_addr", &known),
        set("nodes", "ipv4_addr", &nodes),
        set("edges", "ipv4_addr", &at(2)),
        set("ways", &format!("{pair} . inet_service"), &ways),
        set("open", pair, &open),
        set("asked", "ipv4_addr . ipv4_addr . inet_service", &asked),
        set("calls", "ipv4_addr . ipv4_addr . inet_service", &calls(p, &w)),
        "\tcounter refused { }\n\tcounter unknown { }\n".into(),
        format!(
            "\tchain permitted {{\n\t\tip saddr . ip daddr . meta l4proto . th dport @ways accept\n\
             \t\tip saddr . ip daddr . meta l4proto @open accept\n\
             \t\tip6 saddr . ip6 daddr . meta l4proto . th dport @ways6 accept\n\
             \t\tip6 saddr . ip6 daddr . meta l4proto @open6 accept\n{lines}\t}}\n"
        ),
        "\tchain refuse {\n\t\tcounter name refused\n\t\tmeta l4proto tcp reject with tcp reset\n\
         \t\treject with icmpx admin-prohibited\n\t}\n"
            .into(),
    ];
    let (proxy, link, tunnel) = (edge::address(), edge::link(), tunnel::LINK);
    let answers = "ct direction reply ct state { established, related } accept\n\t\tct state related accept";
    let stranger = format!(
        "iifname \"{tunnel}\" ip saddr != @known ip saddr != @nodes ip saddr != @edges counter name unknown drop\n\
         \t\tiifname \"{tunnel}\" ip6 saddr != @known6 ip6 saddr != @nodes6 ip6 saddr != @edges6 counter name unknown drop"
    );
    // Copies do not call the proxy over IPv6: it serves them with their IPv4 address (`traffic.rs`).
    let (ours6, proxy6) = (net::ours6(), net::six_of(proxy));
    let (outsider, outsider6, http, https) =
        (net::machine_address(), net::six_of(net::machine_address()), edge::HTTP, edge::HTTPS);
    let allowed = format!(
        "\t\t{answers}
\t\tip saddr . ip daddr @self accept
\t\tip6 saddr . ip6 daddr @self6 accept
\t\tiifname \"{link}\" ip saddr {outsider} accept
\t\tiifname \"{link}\" ip6 saddr {outsider6} accept
\t\tiifname \"kc*\" iifname != \"{link}\" ip daddr {proxy} ip saddr . ct original ip daddr . ct original proto-dst @calls accept
\t\tiifname \"kc*\" iifname != \"{link}\" ip daddr {proxy} goto refuse
\t\tiifname \"kc*\" iifname != \"{link}\" ip6 daddr {proxy6} goto refuse
\t\tiifname != {{ \"kc*\", \"{tunnel}\" }} ip daddr {proxy} tcp dport {{ {http}, {https} }} accept
\t\tiifname != {{ \"kc*\", \"{tunnel}\" }} ip6 daddr {proxy6} tcp dport {{ {http}, {https} }} accept
\t\tjump permitted
\t\t{stranger}
\t\tip saddr {{ {ours} }} goto refuse
\t\tip daddr {{ {ours} }} goto refuse
\t\tip6 saddr {ours6} goto refuse
\t\tip6 daddr {ours6} goto refuse
"
    );
    let me = net::node_address();
    let mut host = format!(
        "\t\tiifname \"kc*\" ip daddr {} meta l4proto {{ tcp, udp }} th dport 53 accept
\t\tiifname \"kc*\" ip6 daddr {} meta l4proto {{ tcp, udp }} th dport 53 accept
\t\tiifname {{ \"kc*\", \"{tunnel}\" }} ct direction reply ct state {{ established, related }} accept
\t\tiifname {{ \"kc*\", \"{tunnel}\" }} ct state related accept
\t\tiifname \"{tunnel}\" ip saddr @nodes ip daddr {me} tcp dport {} accept
\t\tiifname \"{tunnel}\" ip saddr @nodes ip daddr {me} icmp type echo-request accept
\t\tiifname {{ \"kc*\", \"{tunnel}\" }} jump permitted
\t\t{stranger}
\t\tiifname {{ \"kc*\", \"{tunnel}\" }} goto refuse
",
        net::RESOLVER,
        net::resolver6(),
        crate::neighbours::PORT,
    );
    if let Some(open) = &p.network.host {
        host += &machine(open, p.speakers);
    }
    Rules { sets: sets.concat(), allowed, host }
}
/// Machines that share addresses hear each other, and routers may say that they are there (BFD, RFC 5881). Nobody
/// else is heard. This stands before everything that lets answers in, because these messages belong to no
/// connection.
fn vrrp(speakers: &Speakers) -> String {
    let mut t = String::new();
    let list = |of: &BTreeSet<IpAddr>, six: bool| {
        let l: Vec<String> = of.iter().filter(|a| a.is_ipv6() == six).map(IpAddr::to_string).collect();
        (!l.is_empty()).then(|| l.join(", "))
    };
    let n = crate::vrrp::PROTOCOL;
    if let Some(l) = list(&speakers.machines, false) {
        let to = crate::vrrp::GROUP;
        let _ = writeln!(t, "\t\tip saddr {{ {l} }} ip daddr {to} ip protocol {n} ip ttl 255 accept");
    }
    if let Some(l) = list(&speakers.machines, true) {
        let to = crate::vrrp::GROUP6;
        let _ = writeln!(t, "\t\tip6 saddr {{ {l} }} ip6 daddr {to} ip6 nexthdr {n} ip6 hoplimit 255 accept");
    }
    let port = crate::bgp::BFD;
    if let Some(l) = list(&speakers.routers, false) {
        let _ = writeln!(t, "\t\tip saddr {{ {l} }} udp dport {port} ip ttl 255 accept");
    }
    if let Some(l) = list(&speakers.routers, true) {
        let _ = writeln!(t, "\t\tip6 saddr {{ {l} }} udp dport {port} ip6 hoplimit 255 accept");
    }
    t + &format!("\t\tmeta l4proto {n} counter name refused drop\n")
}
/// The machine itself: closed for everything that comes in, except what keeps it on the network.
fn machine(open: &[HostPort], speakers: &Speakers) -> String {
    let mut t = vrrp(speakers);
    let _ = write!(
        t,
        "\t\tiifname \"lo\" accept
\t\tct state {{ established, related }} accept
\t\tmeta l4proto {{ icmp, ipv6-icmp }} accept
\t\tudp dport {{ 68, 546, {} }} accept
",
        tunnel::PORT
    );
    for h in open {
        let proto = if h.udp { "udp" } else { "tcp" };
        let from = match h.from.is_empty() {
            true => String::new(),
            false => format!("ip saddr {{ {} }} ", h.from.join(", ")),
        };
        let _ = writeln!(t, "\t\t{from}{proto} dport {} accept", h.port);
    }
    t + "\t\tcounter name refused drop\n"
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        neighbours::Far,
        traffic::{Local, Own, Proxied, ruleset},
    };
    use kermanich_proto::network::{CopyAt, Peer, WayOut};

    fn id(n: u128) -> Id {
        Id::from_parts(9, n)
    }
    fn allow(from: End, to: End, port: Option<u16>) -> Allow {
        Allow { from, to, port, udp: false, because: "a.yaml:1".into() }
    }
    fn state(allows: Vec<Allow>) -> NetworkState {
        let far = |n: u8, w| CopyAt {
            copy: id(n.into()),
            node: id(2),
            address: Ipv4Addr::new(100, 64, 1, n),
            workload: id(w),
        };
        NetworkState {
            enforce: true,
            copies: vec![far(5, 100), far(6, 200)],
            allows,
            peers: vec![Peer {
                node: id(2),
                name: "n2".into(),
                key: "a".repeat(43) + "=",
                endpoint: Some("10.0.0.2:14600".parse().unwrap()),
                address: Ipv4Addr::new(100, 64, 1, 1),
                lasting: vec![],
            }],
            ..Default::default()
        }
    }
    fn text(s: &NetworkState) -> String {
        let own = Own::from([(id(50), (Ipv4Addr::new(100, 64, 0, 5), id(100)))]);
        let (local, far) = (BTreeMap::<Id, Local>::new(), BTreeMap::<Id, Far>::new());
        let view = View { local: &local, far: &far, node: &id(1), known: None };
        let proxied = Proxied::new();
        let all = |l: &[&str]| l.iter().map(|a| a.parse().unwrap()).collect();
        let speakers = &Speakers {
            machines: all(&["10.0.0.2", "10.0.0.3", "fe80::2"]),
            routers: all(&["10.0.0.254", "fd00::1"]),
        };
        let p = Picture {
            services: &[],
            view,
            network: s,
            own: &own,
            edge: None,
            speakers,
            proxied: &proxied,
            noted: &ways::Noted::default(),
        };
        ruleset(&p, "x")
    }
    /// The rule for other machines comes before those that let answers in: a stranger must not get in as one.
    #[test]
    fn vrrp_only_between_the_machines_that_share_addresses() {
        let t = text(&NetworkState { host: Some(vec![]), ..state(vec![]) });
        let at = |what: &str| t.find(what).unwrap_or_else(|| panic!("{what}: {t}"));
        let four =
            at("ip saddr { 10.0.0.2, 10.0.0.3 } ip daddr 224.0.0.18 ip protocol 112 ip ttl 255 accept");
        let six = at("ip6 saddr { fe80::2 } ip6 daddr ff02::12 ip6 nexthdr 112 ip6 hoplimit 255 accept");
        let nobody = at("meta l4proto 112 counter name refused drop");
        assert!(four < six && six < nobody && nobody < at("iifname \"lo\" accept"));
        assert_eq!(t.matches(" 112 ").count(), 3, "{t}");
        let router = at("ip saddr { 10.0.0.254 } udp dport 3784 ip ttl 255 accept");
        assert!(router.max(at("ip6 saddr { fd00::1 } udp dport 3784 ip6 hoplimit 255 accept")) < nobody);
        assert_eq!(t.matches("3784").count(), 2, "{t}");
        let open = text(&NetworkState { host: None, ..state(vec![]) });
        assert!(!open.contains(" 112 "), "the machine's own firewall is left alone");
    }
    #[test]
    fn only_pairs_with_an_end_here() {
        let t = text(&state(vec![
            allow(End::Workload(id(100)), End::Workload(id(200)), Some(8080)),
            allow(End::Workload(id(200)), End::Workload(id(200)), None),
        ]));
        assert!(t.contains("{ type ipv4_addr . ipv4_addr . inet_proto . inet_service; elements = { 100.64.0.5 . 100.64.1.6 . tcp . 8080 }; }"), "{t}");
        assert!(!t.contains("100.64.1.5 . 100.64.1.6"), "both ends are elsewhere");
        let open = NetworkState { enforce: false, ..state(vec![]) };
        assert!(!text(&open).contains("refuse"));
    }
    #[test]
    fn a_way_out_opens_one_port_of_one_server() {
        let way =
            |host: &str, port| WayOut { from: id(100), host: host.into(), port, because: "a.yaml:1".into() };
        let s = |w: WayOut| NetworkState { ways_out: vec![w], ..state(vec![]) };
        let t = text(&s(way("192.0.2.7", 7443)));
        assert!(t.contains("elements = { 100.64.0.5 . 192.0.2.7 . 7443 }"), "{t}");
        let rule = t.lines().find(|l| l.contains("@asked")).expect("a rule");
        for never in [
            "100.64.0.0/",
            "169.254.0.0/16",
            "168.63.129.16",
            "127.0.0.0/8",
            "10.0.0.2",
            "daddr type != local",
        ] {
            assert!(rule.contains(never), "{never} stays closed, whatever a name says: {rule}");
        }
        assert!(!text(&s(way("backup.example.com", 7443))).contains(". 7443"), "nobody has asked yet");
        assert!(check(&s(way("backup.example.com", 7443))).is_ok());
        for (host, port) in
            [("*.example.com", 443), ("", 443), ("192.0.2.0/24", 443), ("a } accept", 443), ("a.b", 0)]
        {
            assert!(check(&s(way(host, port))).is_err(), "{host}");
        }
    }
    /// Closed by default holds for IPv6 too: each IPv6 permission is the image of an IPv4 one, nothing
    /// outside is reached over IPv6, and whatever is left is refused.
    #[test]
    fn ipv6_permits_no_more_than_ipv4() {
        let six = |a: [u8; 4]| net::six_of(Ipv4Addr::from(a)).to_string();
        let t = text(&state(vec![
            allow(End::Workload(id(100)), End::Workload(id(200)), Some(8080)),
            allow(End::AnyWorkload, End::Outside, Some(443)),
            allow(End::Workload(id(100)), End::Addresses("203.0.113.0/24".into()), Some(25)),
            allow(End::Workload(id(100)), End::Nodes, Some(9100)),
        ]));
        let want = format!("{} . {} . tcp . 8080", six([100, 64, 0, 5]), six([100, 64, 1, 6]));
        assert!(t.contains(&format!("set ways6 {{ type ipv6_addr . ipv6_addr . inet_proto . inet_service; elements = {{ {want} }}; }}")), "{t}");
        let v6 = |port: &str| t.lines().filter(|l| l.contains("ip6 ") && l.contains(port)).count();
        assert_eq!((v6("dport 443"), v6("dport 25")), (0, 0), "nothing outside over IPv6: {t}");
        assert_eq!(v6("dport 9100"), 1, "{t}");
        let ours6 = net::ours6();
        for end in [format!("ip6 saddr {ours6} goto refuse"), format!("ip6 daddr {ours6} goto refuse")] {
            assert!(t.contains(&end), "{end}: {t}");
        }
        assert!(t.contains("icmpv6 type { nd-router-advert, nd-redirect } drop"), "CVE-2020-10749");
        assert!(!t.contains("reject with icmp "), "a reject for IPv4 only lets IPv6 pass on: {t}");
        // Not enforced: copies still reach only ours over IPv6.
        let open = text(&NetworkState { enforce: false, ..state(vec![]) });
        assert!(
            open.contains(&format!(
                "meta nfproto ipv6 iifname {{ \"kc*\", \"kermw\" }} ip6 daddr != {ours6} goto nobody"
            )),
            "{open}"
        );
    }
    /// The kernel takes both families' rules. Needs root and `nft`, so it says nothing elsewhere.
    #[test]
    fn the_kernel_takes_the_rules() {
        use crate::sys;
        if !rustix::process::geteuid().is_root() || sys::run("nft", &["--version"]).is_err() {
            return;
        }
        let file = std::env::temp_dir().join(format!("kerm-rules-{}.nft", std::process::id()));
        for enforce in [true, false] {
            let s = NetworkState {
                enforce,
                host: Some(vec![]),
                ..state(vec![
                    allow(End::Workload(id(100)), End::Workload(id(200)), Some(8080)),
                    allow(End::AnyWorkload, End::Outside, Some(443)),
                    allow(End::Workload(id(100)), End::Nodes, None),
                    allow(End::Edge, End::AnyWorkload, Some(80)),
                ])
            };
            std::fs::write(&file, text(&s)).unwrap();
            let r = sys::run("nft", &["--check", "--file", &file.to_string_lossy()]);
            let _ = std::fs::remove_file(&file);
            assert!(r.is_ok(), "enforce {enforce}: {r:?}");
        }
    }
    #[test]
    fn outside_is_never_us() {
        let t = text(&state(vec![allow(End::AnyWorkload, End::Outside, Some(443))]));
        let line = t.lines().find(|l| l.contains("dport 443")).unwrap();
        for no in ["100.64.0.0/11", "100.104.0.0/13", "169.254.0.0/16", "10.0.0.2"] {
            assert!(line.contains(no), "{no}: {line}");
        }
        assert!(line.contains("fib daddr type != local"), "the machine itself: {line}");
    }
    #[test]
    fn nothing_unexpected_gets_into_a_rule() {
        let with = |t: &str| check(&state(vec![allow(End::AnyWorkload, End::Addresses(t.into()), None)]));
        assert!(with("203.0.113.0/24").is_ok() && with("1.2.3.4").is_ok());
        for bad in ["", "1.2.3.4/33", "::/0", "1.2.3.4 } accept", "a.example"] {
            assert!(with(bad).is_err(), "{bad}");
        }
        let mut s = state(vec![]);
        s.peers[0].address = Ipv4Addr::new(100, 64, 0, 1);
        assert!(check(&s).is_err(), "our own range");
        let mut s = state(vec![]);
        s.peers[0].lasting = vec![Ipv4Addr::new(100, 64, 0, 9)];
        assert!(check(&s).is_err(), "a lasting address from somebody's range");
        let mut s = state(vec![]);
        s.peers[0].key = format!("{}\n[Peer]", "a".repeat(37));
        assert!(check(&s).is_err());
    }
}
