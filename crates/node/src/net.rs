//! Addresses and links. One network namespace per copy, a `veth` pair and a routed address. There
//! is no bridge, and neighbours are fixed, so there is nothing to spoof on.
use crate::{sandbox::Slot, sys};
use rustix::thread::{LinkNameSpaceType, move_into_link_name_space};
use std::{
    fs::File,
    io::Write,
    net::Ipv4Addr,
    os::fd::AsFd,
    path::Path,
    process::{Command, Stdio},
};

/// First address of this node's range for copies, `100.64.0.0/24` in build 1.
pub const NODE_ADDRESS: Ipv4Addr = Ipv4Addr::new(100, 64, 0, 1);
pub const COPIES: &str = "100.64.0.0/11";
pub const SERVICES: &str = "100.112.0.0/14";
/// The resolver, and the next hop of every copy.
pub const RESOLVER: Ipv4Addr = Ipv4Addr::new(169, 254, 53, 1);
const DUMMY: &str = "kerm0";
/// Hardware address of the node's end of every link.
const NODE_MAC: &str = "02:6b:00:00:00:01";

fn batch(lines: &str) -> Result<(), String> {
    let mut c = Command::new("ip")
        .args(["-batch", "-"])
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
    batch(&format!(
        "address replace {RESOLVER}/32 dev {DUMMY}\n\
         address replace {NODE_ADDRESS}/32 dev {DUMMY}\n\
         link set {DUMMY} up\n\
         route replace {SERVICES} dev {DUMMY} src {NODE_ADDRESS}\n"
    ))?;
    sys::sysctl("net/ipv4/ip_forward", "1").map_err(|e| format!("ip_forward: {e}"))
}

pub fn connect(slot: Slot, net_ns: &Path) -> Result<(), String> {
    let (link, address) = (slot.link(), slot.address());
    let mac = format!("02:6b:01:00:00:{:02x}", slot.0);
    let err = |e: std::io::Error| e.to_string();
    // Both addresses are given at creation. udev replaces one that the kernel made up, at any
    // moment later, also after we have set ours.
    let ns = net_ns.to_string_lossy();
    let near = ["link", "add", &link, "address", NODE_MAC, "type", "veth"];
    let far = ["peer", "name", "eth0", "address", &mac, "netns", &ns];
    sys::run("ip", &[near, far].concat())?;
    let conf = |k: &str| format!("net/ipv4/conf/{link}/{k}");
    sys::sysctl(&format!("net/ipv6/conf/{link}/disable_ipv6"), "1").map_err(err)?;
    // Needed for programs on the machine that call the edge proxy on `localhost`.
    sys::sysctl(&conf("route_localnet"), "1").map_err(err)?;
    batch(&format!(
        "link set {link} up\n\
         neigh replace {address} lladdr {mac} dev {link} nud permanent\n\
         route replace {address}/32 dev {link} src {NODE_ADDRESS}\n"
    ))?;
    let ns = File::open(net_ns).map_err(err)?;
    // Only this thread enters the copy's namespace, and it ends afterwards.
    std::thread::spawn(move || {
        move_into_link_name_space(ns.as_fd(), Some(LinkNameSpaceType::Network))
            .map_err(|e| format!("cannot enter the network namespace: {e}"))?;
        for (k, v) in [
            ("net/ipv6/conf/all/disable_ipv6", "1"),
            ("net/ipv6/conf/default/disable_ipv6", "1"),
            // No capability is needed for port 80, because nobody else uses these ports.
            ("net/ipv4/ip_unprivileged_port_start", "0"),
        ] {
            sys::sysctl(k, v).map_err(|e| format!("{k}: {e}"))?;
        }
        batch(&format!(
            "link set lo up\n\
             link set eth0 up\n\
             address add {address}/32 dev eth0\n\
             neigh replace {RESOLVER} lladdr {NODE_MAC} dev eth0 nud permanent\n\
             route add {RESOLVER}/32 dev eth0 scope link src {address}\n\
             route add default via {RESOLVER} dev eth0 src {address}\n"
        ))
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
pub fn forget_udp(address: Ipv4Addr) {
    let a = address.to_string();
    // Fails when there is no such flow.
    let _ = sys::run("conntrack", &["-D", "-p", "udp", "--reply-src", &a]);
}
