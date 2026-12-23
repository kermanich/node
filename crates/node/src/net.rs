//! Addresses and links. One network namespace per copy, a `veth` pair and a routed address. There
//! is no bridge, and neighbours are fixed, so there is nothing to spoof on.
use crate::{sandbox::Slot, sys};
use rustix::thread::{LinkNameSpaceType, move_into_link_name_space};
use std::{
    fs::File,
    io::Write,
    net::{Ipv4Addr, Ipv6Addr},
    os::fd::AsFd,
    path::Path,
    process::{Command, Stdio},
};

static NODE: std::sync::OnceLock<Ipv4Addr> = std::sync::OnceLock::new();
/// First address of this node's range of 256 for copies. `100.64.0.1` on a machine that never joined.
pub fn node_address() -> Ipv4Addr {
    *NODE.get().unwrap_or(&Ipv4Addr::new(100, 64, 0, 1))
}
/// Once, before anything else.
pub fn set_node_address(a: Ipv4Addr) {
    let _ = NODE.set(a);
}
/// The installation's private IPv6 block, a /48 (RFC 4193): `fd` and 40 bits of SHA-256 of the
/// installation's name. Every node computes it alike, so nothing has to be stored or sent for it.
static PREFIX: std::sync::OnceLock<u128> = std::sync::OnceLock::new();
/// Once, before anything else.
pub fn set_installation(name: &str) {
    use sha2::Digest;
    let h = sha2::Sha256::digest(format!("kermanich ipv6 {name}").as_bytes());
    let mut b = [0u8; 16];
    b[0] = 0xfd;
    b[1..6].copy_from_slice(&h[..5]);
    let _ = PREFIX.set(u128::from_be_bytes(b));
}
fn prefix() -> u128 {
    *PREFIX.get_or_init(|| {
        let mut b = [0u8; 16];
        b[..6].copy_from_slice(&[0xfd, 0x6b, 0, 0, 0, 0]);
        u128::from_be_bytes(b)
    })
}
/// Node numbers of the IPv6 layout that are not nodes (`design/base-resources/node-network.md`).
const LASTING_NODE: u128 = 0xfffe;
const SERVICES_NODE: u128 = 0xffff;
/// The IPv6 address of one of our IPv4 addresses. Layout: 48 bits installation, 8 cell, 16 node, 32
/// workload, 24 copy. Each address has exactly one image and each image one address, so a rule for
/// IPv6 is always the image of a rule for IPv4. Cell and workload are 0 until something stores them.
/// `None` for addresses that are not ours.
pub fn six(a: Ipv4Addr) -> Option<Ipv6Addr> {
    let b = u128::from(a.to_bits());
    let (node, copy) = if within(a, RANGES[0]) {
        ((b >> 8) & 0x1fff, b & 0xff)
    } else if within(a, RANGES[1]) {
        (LASTING_NODE, b & 0x7_ffff)
    } else if within(a, RANGES[2]) {
        (SERVICES_NODE, b & 0x3_ffff)
    } else {
        return None;
    };
    Some(Ipv6Addr::from_bits(prefix() | node << 56 | copy))
}
/// `six` for addresses that are surely ours.
pub fn six_of(a: Ipv4Addr) -> Ipv6Addr {
    six(a).unwrap_or_else(|| panic!("{a} is not ours"))
}
/// Every IPv6 address of the installation.
pub fn ours6() -> String {
    format!("{}/48", Ipv6Addr::from_bits(prefix()))
}
/// All addresses of the copies of the node that has this IPv4 address, or all lasting or service
/// addresses: one block of the layout's node number.
pub fn block6(a: Ipv4Addr) -> String {
    let n = six_of(a).to_bits() & !((1u128 << 56) - 1);
    format!("{}/72", Ipv6Addr::from_bits(n))
}
pub fn services6() -> String {
    block6(RANGES[2].0)
}
#[cfg(test)]
fn lasting6() -> String {
    block6(RANGES[1].0)
}
/// Some kernels start without IPv6 (`ipv6.disable=1`). Copies have IPv4 only there.
pub fn has_ipv6() -> bool {
    Path::new("/proc/sys/net/ipv6").exists()
}
/// The resolver's IPv6 address: the image of the node's own address.
pub fn resolver6() -> Ipv6Addr {
    six_of(node_address())
}
/// Next hop of every copy for IPv6, on the node's end of each link. Its hardware address is fixed, so
/// nobody has to answer for it.
pub const ROUTER6: &str = "fe80::1";
/// Stands for programs of the machine when they call through the proxy. No interface has it, so
/// answers can be led back to the proxy.
pub fn machine_address() -> Ipv4Addr {
    first_of(node_address())
}
/// Connections that the proxy makes in the name of a caller. Their answers belong to the proxy, not
/// to the caller.
pub const MARK: &str = "0x6b01";
const MARK_TABLE: &str = "1403";
/// So that the proxy's link has an address. Without one the kernel drops senders that are not ours,
/// also with the loose check (`fib_validate_source`, "no_addr").
const PROXY_LINK: &str = "169.254.53.9";
pub const COPIES: &str = "100.64.0.0/11";
pub const SERVICES: &str = "100.112.0.0/14";
/// Addresses that a copy keeps wherever it runs.
pub const LASTING: &str = "100.104.0.0/13";
pub const RANGES: [(Ipv4Addr, u32); 3] = [
    (Ipv4Addr::new(100, 64, 0, 0), 11),
    (Ipv4Addr::new(100, 104, 0, 0), 13),
    (Ipv4Addr::new(100, 112, 0, 0), 14),
];
pub fn within(a: Ipv4Addr, (b, bits): (Ipv4Addr, u32)) -> bool {
    let mask = u32::MAX.checked_shl(32 - bits).unwrap_or(0);
    a.to_bits() & mask == b.to_bits() & mask
}
pub fn is_ours(a: Ipv4Addr) -> bool {
    RANGES.iter().any(|r| within(a, *r))
}
/// `100.64.3.0` for any address of that node's range.
pub fn first_of(a: Ipv4Addr) -> Ipv4Addr {
    Ipv4Addr::from_bits(a.to_bits() & !255)
}
/// The resolver, and the next hop of every copy.
pub const RESOLVER: Ipv4Addr = Ipv4Addr::new(169, 254, 53, 1);
const DUMMY: &str = "kerm0";
/// Hardware address of the node's end of every link.
const NODE_MAC: &str = "02:6b:00:00:00:01";

fn batch(lines: &str) -> Result<(), String> {
    batch_of(&["-batch", "-"], lines)
}
/// The same for IPv6. Options such as `-6` count for the whole batch, not for one line.
fn batch6(lines: &str) -> Result<(), String> {
    batch_of(&["-6", "-batch", "-"], lines)
}
fn batch_of(args: &[&str], lines: &str) -> Result<(), String> {
    let mut c = Command::new("ip")
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("cannot run ip: {e}"))?;
    let sent = c.stdin.take().expect("piped").write_all(lines.as_bytes());
    let out = c.wait_with_output().map_err(|e| e.to_string())?;
    if out.status.success() && sent.is_ok() {
        return Ok(());
    }
    Err(format!("ip: {}", String::from_utf8_lossy(&out.stderr).trim()))
}

/// The device that carries the resolver's address and the route to service addresses. Repeating
/// it changes nothing.
pub fn prepare_host() -> Result<(), String> {
    if !Path::new("/sys/class/net").join(DUMMY).exists() {
        sys::run("ip", &["link", "add", DUMMY, "type", "dummy"])?;
    }
    let node = node_address();
    batch(&format!(
        "address replace {RESOLVER}/32 dev {DUMMY}\n\
         address replace {node}/32 dev {DUMMY}\n\
         link set {DUMMY} up\n\
         route replace {SERVICES} dev {DUMMY} src {node}\n"
    ))?;
    if !sys::run("ip", &["rule", "show", "fwmark", MARK])?.contains(MARK_TABLE) {
        sys::run("ip", &["rule", "add", "fwmark", MARK, "lookup", MARK_TABLE, "pref", "99"])?;
    }
    // A proxy that an earlier agent started goes on, with what this agent needs.
    let proxy = Slot(crate::edge::SLOT).link();
    if Path::new("/sys/class/net").join(&proxy).exists() {
        for_callers(&proxy)?;
    }
    sys::sysctl("net/ipv4/ip_forward", "1").map_err(|e| format!("ip_forward: {e}"))?;
    if has_ipv6() { prepare_host6() } else { Ok(()) }
}
/// The resolver and the node's own IPv6 address, and forwarding. A machine that forwards ignores
/// router advertisements on interfaces that take them with `accept_ra = 1`, and loses the default
/// route that came from them when it runs out. Those interfaces get `2` first, so the machine keeps
/// its own IPv6. Docker turns forwarding on without this, and machines lost their IPv6 default route
/// (Red Hat bug 1065001, docker/for-linux#1373).
fn prepare_host6() -> Result<(), String> {
    let me = six_of(node_address());
    sys::sysctl(&format!("net/ipv6/conf/{DUMMY}/disable_ipv6"), "0").map_err(|e| format!("{DUMMY}: {e}"))?;
    batch6(&format!(
        "address replace {me}/128 dev {DUMMY} nodad\n\
         route replace {} dev {DUMMY} src {me}\n",
        services6()
    ))?;
    if !sys::run("ip", &["-6", "rule", "show", "fwmark", MARK])?.contains(MARK_TABLE) {
        sys::run("ip", &["-6", "rule", "add", "fwmark", MARK, "lookup", MARK_TABLE, "pref", "99"])?;
    }
    for e in std::fs::read_dir("/proc/sys/net/ipv6/conf").map_err(|e| e.to_string())?.flatten() {
        let name = e.file_name().to_string_lossy().into_owned();
        let ra = format!("net/ipv6/conf/{name}/accept_ra");
        if name != "all"
            && std::fs::read_to_string(Path::new("/proc/sys").join(&ra)).is_ok_and(|v| v.trim() == "1")
        {
            sys::sysctl(&ra, "2").map_err(|e| format!("{ra}: {e}"))?;
        }
    }
    sys::sysctl("net/ipv6/conf/all/forwarding", "1").map_err(|e| format!("IPv6 forwarding: {e}"))
}
/// Whether a link was made by us: `kerm0`, `kermw`, and `kc7` for a copy.
fn is_our_link(name: &str) -> bool {
    let number = |n: &str| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit());
    name.starts_with("kerm") || name.strip_prefix("kc").is_some_and(number)
}
/// Links, rules and routes of ours. Forwarding stays on: something else may need it by now.
pub fn take_down() -> Result<(), String> {
    for e in std::fs::read_dir("/sys/class/net").map_err(|e| format!("/sys/class/net: {e}"))?.flatten() {
        let name = e.file_name().to_string_lossy().into_owned();
        // The two ends of a pair go together.
        if is_our_link(&name) && e.path().exists() {
            sys::run("ip", &["link", "delete", &name])?;
        }
    }
    let ours = |net: &str| {
        let address = net.split('/').next().unwrap_or(net);
        address.parse().is_ok_and(is_ours)
            || address.parse::<Ipv6Addr>().is_ok_and(|a| a.to_bits() >> 80 == prefix() >> 80)
    };
    for family in ["-4", "-6"].into_iter().filter(|f| *f == "-4" || has_ipv6()) {
        while sys::run("ip", &[family, "rule", "show", "fwmark", MARK])?.contains(MARK_TABLE) {
            sys::run("ip", &[family, "rule", "delete", "fwmark", MARK, "lookup", MARK_TABLE])?;
        }
        let there = sys::run("ip", &[family, "route", "show", "type", "unreachable"])?;
        for net in there.lines().filter_map(|l| l.split_whitespace().nth(1)).filter(|n| ours(n)) {
            sys::run("ip", &[family, "route", "delete", "unreachable", net])?;
        }
    }
    Ok(())
}
const CONNECTIONS: &str = "/proc/sys/net/netfilter/nf_conntrack_";
/// How many connections the kernel should be able to remember. One that has ended counts for two
/// more minutes, and one through the proxy counts twice.
fn connections_wanted(cpus: usize) -> u64 {
    (cpus as u64 * 32_768).max(131_072)
}
/// How many seconds the kernel keeps the way of a connection that was refused, never answered, or
/// whose last packet is missing because the copy has gone. A caller frees its port at once then. If
/// it takes the same port again, the kernel leads it the old way, to an address that nobody has:
/// Linux v6.12, `net/netfilter/nf_conntrack_proto_tcp.c:996-1029` starts anew only from `TIME_WAIT`.
/// The kernel's own values are 30, 10 and 120. Both sides send again within these times as long as
/// they live, which starts the time again.
const ENDED: [(&str, u64); 3] = [("last_ack", 2), ("close", 1), ("syn_sent", 5)];
/// The kernel drops packets of new connections when its table is full. Raises a limit that is too
/// low, leaves a higher one, and returns how many percent are in use.
pub fn room_for_connections() -> Result<u64, String> {
    let number = |f: &str| {
        let t = std::fs::read_to_string(f).map_err(|e| format!("{f}: {e}"))?;
        t.trim().parse::<u64>().map_err(|e| format!("{f}: {e}"))
    };
    let max = format!("{CONNECTIONS}max");
    let want = connections_wanted(std::thread::available_parallelism().map_or(1, |n| n.get()));
    if number(&max)? < want {
        std::fs::write(&max, want.to_string()).map_err(|e| format!("{max}: {e}"))?;
        // Without more buckets each lookup would walk longer lists.
        let buckets = "/sys/module/nf_conntrack/parameters/hashsize";
        if number(buckets)? < want / 4 {
            std::fs::write(buckets, (want / 4).to_string()).map_err(|e| format!("{buckets}: {e}"))?;
        }
    }
    for (state, seconds) in ENDED {
        let f = format!("{CONNECTIONS}tcp_timeout_{state}");
        if number(&f)? > seconds {
            std::fs::write(&f, seconds.to_string()).map_err(|e| format!("{f}: {e}"))?;
        }
    }
    Ok(number(&format!("{CONNECTIONS}count"))? * 100 / number(&max)?.max(1))
}
/// The proxy speaks with the addresses of its callers. On the machine the answers are led to its
/// link, and inside everything that arrives counts as its own.
fn for_callers(link: &str) -> Result<(), String> {
    sys::sysctl(&format!("net/ipv4/conf/{link}/rp_filter"), "2").map_err(|e| e.to_string())?;
    batch(&format!(
        "address replace {PROXY_LINK}/32 dev {link}\n\
         route replace {}/32 dev {link}\n\
         route replace default dev {link} table {MARK_TABLE}\n",
        // The kernel drops a sender that it has no way back to.
        machine_address()
    ))?;
    if !has_ipv6() {
        return Ok(());
    }
    batch6(&format!(
        "route replace {}/128 dev {link}\n\
         route replace default dev {link} table {MARK_TABLE}\n",
        six_of(machine_address())
    ))
}

/// Addresses of other nodes lead into the tunnel. Ours that nobody has are refused at once.
pub fn lead_into(tunnel: &str, size: u32) -> Result<(), String> {
    let node = node_address();
    let six = has_ipv6();
    sys::sysctl(&format!("net/ipv6/conf/{tunnel}/disable_ipv6"), if six { "0" } else { "1" })
        .map_err(|e| e.to_string())?;
    batch(&format!(
        "link set {tunnel} mtu {size} up\n\
         route replace {COPIES} dev {tunnel} src {node}\n\
         route replace {LASTING} dev {tunnel} src {node}\n\
         route replace unreachable {}/24\n",
        machine_address()
    ))?;
    if !six {
        return Ok(());
    }
    // Only our block goes in. Without router advertisements on the tunnel, nothing else can.
    sys::sysctl(&format!("net/ipv6/conf/{tunnel}/accept_ra"), "0").map_err(|e| e.to_string())?;
    batch6(&format!(
        "route replace {} dev {tunnel} src {}\n\
         route replace unreachable {}\n",
        ours6(),
        six_of(node),
        block6(node)
    ))
}

/// `lasting`: the address that programs use instead of the one of this place. `size`: largest packet, 0
/// for the usual one.
pub fn connect(slot: Slot, net_ns: &Path, lasting: Option<Ipv4Addr>, size: u32) -> Result<(), String> {
    let node = node_address();
    let proxy = slot.0 == crate::edge::SLOT;
    let (link, address) = (slot.link(), slot.address());
    let mac = format!("02:6b:01:00:00:{:02x}", slot.0);
    let err = |e: std::io::Error| e.to_string();
    // Both addresses are given at creation. udev replaces one that the kernel made up, at any
    // moment later, also after we have set ours.
    let ns = net_ns.to_string_lossy();
    let size = if size > 0 { size } else { 1500 }.to_string();
    let near = ["link", "add", &link, "address", NODE_MAC, "mtu", &size, "type", "veth"];
    let far = ["peer", "name", "eth0", "address", &mac, "mtu", &size, "netns", &ns];
    sys::run("ip", &[near, far].concat())?;
    let conf = |k: &str| format!("net/ipv4/conf/{link}/{k}");
    let six = has_ipv6();
    if six {
        // A copy that sends router advertisements must not steer the machine (CVE-2020-10749).
        sys::sysctl(&format!("net/ipv6/conf/{link}/accept_ra"), "0").map_err(err)?;
        sys::sysctl(&format!("net/ipv6/conf/{link}/autoconf"), "0").map_err(err)?;
    }
    sys::sysctl(&format!("net/ipv6/conf/{link}/disable_ipv6"), if six { "0" } else { "1" }).map_err(err)?;
    // Needed for programs on the machine that call the edge proxy on `localhost`.
    sys::sysctl(&conf("route_localnet"), "1").map_err(err)?;
    batch(&format!(
        "link set {link} up\n\
         neigh replace {address} lladdr {mac} dev {link} nud permanent\n\
         route replace {address}/32 dev {link} src {node}\n"
    ))?;
    if let Some(a) = lasting {
        batch(&format!(
            "neigh replace {a} lladdr {mac} dev {link} nud permanent\n\
             route replace {a}/32 dev {link} src {node}\n"
        ))?;
    }
    if six {
        let me = six_of(node);
        for a in std::iter::once(address).chain(lasting).map(six_of) {
            batch6(&format!(
                "neigh replace {a} lladdr {mac} dev {link} nud permanent\n\
                 route replace {a}/128 dev {link} src {me}\n"
            ))?;
        }
    }
    if proxy {
        for_callers(&link)?;
    }
    let ns = File::open(net_ns).map_err(err)?;
    // Only this thread enters the copy's namespace, and it ends afterwards.
    std::thread::spawn(move || {
        move_into_link_name_space(ns.as_fd(), Some(LinkNameSpaceType::Network))
            .map_err(|e| format!("cannot enter the network namespace: {e}"))?;
        let off = if six { "0" } else { "1" };
        // No capability is needed for port 80, because nobody else uses these ports.
        let mut settings = vec![("net/ipv4/ip_unprivileged_port_start".to_owned(), "0")];
        // `eth0` is there already, so `default` does not reach it.
        for at in ["all", "default", "eth0"] {
            if six {
                // Addresses come only from us: no router advertisements, no addresses made from them.
                for k in ["accept_ra", "autoconf", "accept_redirects"] {
                    settings.push((format!("net/ipv6/conf/{at}/{k}"), "0"));
                }
            }
            if at != "eth0" {
                settings.push((format!("net/ipv6/conf/{at}/disable_ipv6"), off));
            }
        }
        for (k, v) in settings {
            sys::sysctl(&k, v).map_err(|e| format!("{k}: {e}"))?;
        }
        let from = lasting.unwrap_or(address);
        let more = lasting.map(|a| format!("address add {a}/32 dev eth0\n")).unwrap_or_default();
        batch(&format!(
            "link set lo up\n\
             link set eth0 up\n\
             address add {address}/32 dev eth0\n{more}\
             neigh replace {RESOLVER} lladdr {NODE_MAC} dev eth0 nud permanent\n\
             route add {RESOLVER}/32 dev eth0 scope link src {from}\n\
             route add default via {RESOLVER} dev eth0 src {from}\n"
        ))?;
        if six {
            let (address, from) = (six_of(address), six_of(from));
            let more = lasting
                .map(|a| format!("address add {}/128 dev eth0 nodad\n", six_of(a)))
                .unwrap_or_default();
            batch6(&format!(
                "address add {address}/128 dev eth0 nodad\n{more}\
                 neigh replace {ROUTER6} lladdr {NODE_MAC} dev eth0 nud permanent\n\
                 route add default via {ROUTER6} dev eth0 src {from}\n"
            ))?;
        }
        if proxy {
            batch("rule add iif eth0 lookup 100\nroute add local default dev lo table 100\n")?;
            if six {
                batch6("rule add iif eth0 lookup 100\nroute add local default dev lo table 100\n")?;
            }
        }
        Ok(())
    })
    .join()
    .map_err(|_| "the network thread failed".to_owned())?
}
/// Removing one end removes both, with the routes. UDP flows to the address are forgotten, so they
/// do not go on to a copy that has gone.
pub fn disconnect(slot: Slot) {
    let link = slot.link();
    if Path::new("/sys/class/net").join(&link).exists() {
        let _ = sys::run("ip", &["link", "delete", &link]);
    }
    forget_udp(slot.address());
}
/// A connection that was refused, or never answered, stays in the kernel's table with the place that
/// it was led to. Whoever takes the same port again soon would be led there again, past the new
/// rules: Linux v6.12, `net/netfilter/nf_conntrack_proto_tcp.c:996-1029`.
/// Reads the whole table, so it is for rare cases and not for every copy that stops.
pub fn forget_refused(address: Ipv4Addr) {
    let a = address.to_string();
    for state in ["CLOSE", "SYN_SENT"] {
        // Fails when there is none.
        let _ = sys::run("conntrack", &["-D", "-p", "tcp", "--state", state, "--reply-src", &a]);
    }
}
pub fn forget_udp(address: Ipv4Addr) {
    let a = address.to_string();
    // Fails when there is no such flow.
    let _ = sys::run("conntrack", &["-D", "-p", "udp", "--reply-src", &a]);
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_our_links_are_taken_away() {
        for ours in ["kerm0", "kermw", "kc7", "kc254"] {
            assert!(is_our_link(ours), "{ours}");
        }
        for other in ["eth0", "kc", "kcard0", "docker0", "wg0", "lo", "ker0"] {
            assert!(!is_our_link(other), "{other}");
        }
    }
    #[test]
    fn each_address_has_one_image() {
        let p = Ipv6Addr::from_bits(prefix()).segments();
        assert_eq!(p[0] & 0xff00, 0xfd00, "private block of RFC 4193");
        let a = |s: &str| six(s.parse().unwrap()).unwrap();
        // Node 100.64.3.0/24 is node number 3, copy 7.
        assert_eq!(a("100.64.3.7").to_bits() & ((1 << 80) - 1), 3 << 56 | 7);
        assert_eq!(a("100.104.0.9").to_bits() & ((1 << 80) - 1), 0xfffe << 56 | 9);
        assert_eq!(a("100.112.1.2").to_bits() & ((1 << 80) - 1), 0xffff << 56 | 0x102);
        assert_eq!(six("10.0.0.1".parse().unwrap()), None);
        assert_eq!(six("169.254.53.1".parse().unwrap()), None);
        let mut seen = std::collections::BTreeSet::new();
        for (base, bits) in RANGES {
            for i in (0..1u32 << (32 - bits)).step_by(97) {
                assert!(seen.insert(six_of(Ipv4Addr::from_bits(base.to_bits() + i))));
            }
        }
        assert!(block6(a_v4("100.64.3.7")).ends_with("/72"));
        assert_ne!(services6(), lasting6());
    }
    fn a_v4(s: &str) -> Ipv4Addr {
        s.parse().unwrap()
    }
}
