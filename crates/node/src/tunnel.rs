//! WireGuard to every other node, in the kernel. A packet is taken only from the node that its
//! sender's address belongs to, which is what the rules of the receiving side rest on.
use crate::{log, net, sys};
use kermanich_hold::plan::write_file;
use kermanich_proto::network::{NetworkState, Peer, is_tunnel_key};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt::Write as _,
    fs, io,
    io::Write as _,
    net::Ipv4Addr,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::Mutex,
};

pub const PORT: u16 = 14600;
pub const LINK: &str = "kermw";

/// The key stays the same over reboots, so that a node can return while the core is away. One that
/// cannot be read is never replaced: the others would not know the new one.
fn private_key(data: &Path) -> Result<String, String> {
    let file = data.join("tunnel.key");
    match fs::read_to_string(&file) {
        Ok(k) => Ok(k.trim().to_owned()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            let k = sys::run("wg", &["genkey"])?.trim().to_owned();
            write_file(&file, k.as_bytes(), 0o600).map_err(|e| format!("{}: {e}", file.display()))?;
            Ok(k)
        }
        Err(e) => Err(format!("{}: {e}", file.display())),
    }
}
pub fn public_key(data: &Path) -> Result<String, String> {
    let key = private_key(data)?;
    let mut c = Command::new("wg")
        .arg("pubkey")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .map_err(|e| format!("cannot run wg: {e}"))?;
    c.stdin.take().expect("piped").write_all(key.as_bytes()).map_err(|e| e.to_string())?;
    let o = c.wait_with_output().map_err(|e| e.to_string())?;
    if !o.status.success() {
        return Err("the tunnel's key is damaged".into());
    }
    Ok(String::from_utf8_lossy(&o.stdout).trim().to_owned())
}

pub struct Tunnel {
    data: PathBuf,
    file: PathBuf,
    /// What was set last.
    now: Mutex<Option<(Vec<Peer>, u32)>>,
}
/// What a peer may send and receives, for both families. The IPv6 ranges are the images of the IPv4
/// ones (`net::six`), so the tunnel lets through the same copies over both.
fn ranges(p: &Peer) -> Vec<String> {
    let own = std::iter::once(format!("{}/24", net::first_of(p.address)));
    let mut l: Vec<String> = own.chain(p.lasting.iter().map(|a| format!("{a}/32"))).collect();
    if net::has_ipv6() {
        l.push(net::block6(p.address));
        l.extend(p.lasting.iter().filter_map(|a| net::six(*a)).map(|a| format!("{a}/128")));
    }
    l
}
impl Tunnel {
    pub fn new(data: &Path, run: &Path) -> Tunnel {
        Tunnel { data: data.into(), file: run.join("tunnel.conf"), now: Mutex::new(None) }
    }
    /// Puts the peers of this state in force and reads them back. Without any peer there never was a
    /// tunnel, and none is made.
    pub fn set(&self, s: &NetworkState) -> Result<(), String> {
        let want = (s.peers.clone(), s.packet_size);
        let mut now = self.now.lock().unwrap();
        let there = Path::new("/sys/class/net").join(LINK).exists();
        if s.peers.is_empty() && !there {
            return Ok(());
        }
        if there && now.as_ref() == Some(&want) && self.routed() {
            return Ok(());
        }
        if !there {
            sys::run("ip", &["link", "add", LINK, "type", "wireguard"])?;
        }
        let mut t = format!("[Interface]\nPrivateKey = {}\nListenPort = {PORT}\n", private_key(&self.data)?);
        let peers: Vec<Peer> = s.peers.iter().filter(|p| is_tunnel_key(&p.key)).cloned().collect();
        if peers.len() < s.peers.len() {
            log!("the tunnel leaves out {} nodes whose keys are not keys", s.peers.len() - peers.len());
        }
        for p in &peers {
            let _ = write!(t, "[Peer]\nPublicKey = {}\nAllowedIPs = {}\n", p.key, ranges(p).join(", "));
            if let Some(e) = p.endpoint {
                let _ = writeln!(t, "Endpoint = {e}");
            }
        }
        // In memory only, because it contains the key.
        write_file(&self.file, t.as_bytes(), 0o600).map_err(|e| format!("{}: {e}", self.file.display()))?;
        let set = sys::run("wg", &["syncconf", LINK, &self.file.to_string_lossy()]);
        let _ = fs::remove_file(&self.file);
        set?;
        self.check(&peers)?;
        let size = if s.packet_size > 0 { s.packet_size } else { 1420 };
        net::lead_into(LINK, size)?;
        *now = Some(want);
        Ok(())
    }
    /// Others may remove routes, which the kernel does not protect.
    fn routed(&self) -> bool {
        let t = fs::read_to_string("/proc/net/route").unwrap_or_default();
        is_routed(&t, net::machine_address())
    }
    fn check(&self, peers: &[Peer]) -> Result<(), String> {
        let t = sys::run("wg", &["show", LINK, "allowed-ips"])?;
        let real: BTreeMap<&str, BTreeSet<&str>> =
            t.lines().filter_map(|l| l.split_once('\t')).map(|(k, r)| (k, r.split(' ').collect())).collect();
        if real.len() != peers.len() {
            return Err(format!("the tunnel has {} peers instead of {}", real.len(), peers.len()));
        }
        for p in peers {
            let want = ranges(p);
            if real.get(p.key.as_str()) != Some(&want.iter().map(String::as_str).collect()) {
                return Err(format!("the tunnel did not take node `{}`", p.name));
            }
        }
        Ok(())
    }
    /// From time to time, because others may change it.
    pub fn look(&self, peers: &[Peer]) {
        let mut now = self.now.lock().unwrap();
        if now.is_some()
            && let Err(e) = self.check(peers)
        {
            log!("tunnel: {e}, set again");
            *now = None;
        }
    }
}

/// The two ways into the tunnel, and the one that refuses our addresses that nobody has. systemd's
/// network service takes the last one away when it starts, because it belongs to no link.
fn is_routed(table: &str, ours: Ipv4Addr) -> bool {
    let first = |range: &str| range.split('/').next().and_then(|a| a.parse().ok()).expect("a constant");
    let there = |link: &str, a: Ipv4Addr| {
        // Addresses are written there as the bytes lie in memory.
        let hex = format!("{:08X}", u32::from_ne_bytes(a.octets()));
        table.lines().any(|l| l.split_whitespace().take(2).eq([link, hex.as_str()]))
    };
    there(LINK, first(net::COPIES)) && there(LINK, first(net::LASTING)) && there("*", ours)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_missing_route_is_seen() {
        let lines = [
            "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask",
            "kermw\t00004064\t00000000\t0001\t0\t0\t0\t0000E0FF",
            "*\t00024064\t00000000\t0201\t0\t0\t0\t00FFFFFF",
            "kermw\t00006864\t00000000\t0001\t0\t0\t0\t0000F8FF",
        ];
        let ours = Ipv4Addr::new(100, 64, 2, 0);
        assert!(is_routed(&lines.join("\n"), ours));
        assert!(!is_routed(&lines.join("\n"), Ipv4Addr::new(100, 64, 3, 0)));
        for i in 1..4 {
            let mut l = lines.to_vec();
            l.remove(i);
            assert!(!is_routed(&l.join("\n"), ours), "{i}");
        }
    }
}
