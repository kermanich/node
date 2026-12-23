//! Does the kernel of each other machine still answer? Asked five times a second inside the tunnel, with the echo of
//! ICMP. After three questions without an answer no new call goes there (`neighbours.rs`), until the first answer.
//!
//! The kernel answers, not the agent. So a machine that has so much to do that its agent comes late is not taken for
//! a dead one, just when it is needed most. For everything that cannot be taken back at once, 3 s stay the rule.
use crate::{log, net, node::Node};
use kermanich_model::Id;
use std::{
    collections::{BTreeMap, BTreeSet},
    io,
    net::Ipv4Addr,
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
    sync::Arc,
    time::Duration,
};
use tokio::time::{Instant, sleep};

const EVERY: Duration = Duration::from_millis(200);
/// Unanswered questions. With `EVERY`: 0.6 to 0.8 s after a machine has lost its power.
const MOST: u32 = 3;
/// More machines than this are asked less often, so that one machine never asks more than 1,500 times a second.
const MANY: usize = 300;
fn pause(peers: usize) -> Duration {
    EVERY * peers.div_ceil(MANY).max(1) as u32
}

#[derive(Default)]
struct Beat {
    /// It has answered before. One whose firewall lets no question in, such as an agent from before, is never quiet.
    answers: bool,
    open: u32,
    /// Since when it is taken for quiet.
    quiet: Option<Instant>,
}
#[derive(Default)]
struct Beats(BTreeMap<Id, Beat>);
impl Beats {
    /// One round: who has answered since the last one, and whom the agents have heard, and when. Returns who is quiet.
    fn round(
        &mut self,
        there: &BTreeSet<Id>,
        answered: &BTreeSet<Id>,
        heard: &BTreeMap<Id, Instant>,
        now: Instant,
    ) -> BTreeSet<Id> {
        self.0.retain(|n, _| there.contains(n));
        for n in there {
            let b = self.0.entry(n.clone()).or_default();
            if answered.contains(n) {
                *b = Beat { answers: true, open: 0, quiet: None };
            } else if b.quiet.is_some_and(|q| heard.get(n).is_some_and(|h| *h > q)) {
                // Its agent speaks, so only our questions do not get through.
                *b = Beat::default();
            } else if b.answers && b.open >= MOST && b.quiet.is_none() {
                b.quiet = Some(now);
            }
            // Asked now. A round that comes late has not asked meanwhile, so it proves nothing about others.
            b.open += 1;
        }
        let quiet: BTreeSet<Id> =
            self.0.iter().filter(|b| b.1.quiet.is_some()).map(|b| b.0.clone()).collect();
        // More than half at once: then the fault is rather here. Envoy calls it panic, also at a half. The rule of
        // 3 s goes on, so this never takes all copies out.
        let judged = self.0.values().filter(|b| b.answers).count();
        if quiet.len() > 1 && quiet.len() * 2 > judged { BTreeSet::new() } else { quiet }
    }
}

/// A question or an answer: type, code, checksum, whose it is, number (RFC 792).
fn message(kind: u8, id: u16, number: u16) -> [u8; 8] {
    let mut m = [kind, 0, 0, 0, 0, 0, 0, 0];
    m[4..6].copy_from_slice(&id.to_be_bytes());
    m[6..8].copy_from_slice(&number.to_be_bytes());
    let sum: u32 = m.chunks(2).map(|c| u32::from(u16::from_be_bytes([c[0], c[1]]))).sum();
    let sum = (sum & 0xffff) + (sum >> 16);
    m[2..4].copy_from_slice(&(!(sum as u16 + (sum >> 16) as u16)).to_be_bytes());
    m
}
struct Socket(OwnedFd, u16);
impl Socket {
    /// Answers of all machines may wait at once: 4 MiB have room for thousands, the normal size for about 250.
    /// `me`: the questions leave with this address, so they go through the tunnel.
    fn open(me: Ipv4Addr) -> io::Result<Socket> {
        let ok = |r: libc::c_int| if r < 0 { Err(io::Error::last_os_error()) } else { Ok(r) };
        let kind = libc::SOCK_RAW | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK;
        // Only answers. A bit that is set keeps this type out.
        let only: u32 = !1;
        const ICMP_FILTER: libc::c_int = 1;
        let at = address(me);
        // SAFETY: a number that is not negative is a new open file, and each address is that of a value that lives
        // until the call returns, with its size.
        unsafe {
            let s = OwnedFd::from_raw_fd(ok(libc::socket(libc::AF_INET, kind, libc::IPPROTO_ICMP))?);
            let (o, size) = ((&raw const only).cast(), size_of::<u32>() as libc::socklen_t);
            ok(libc::setsockopt(s.as_raw_fd(), libc::SOL_RAW, ICMP_FILTER, o, size))?;
            let room: libc::c_int = 4 << 20;
            let (o, size) = ((&raw const room).cast(), size_of::<libc::c_int>() as libc::socklen_t);
            ok(libc::setsockopt(s.as_raw_fd(), libc::SOL_SOCKET, libc::SO_RCVBUFFORCE, o, size))?;
            let size = size_of::<libc::sockaddr_in>() as libc::socklen_t;
            ok(libc::bind(s.as_raw_fd(), (&raw const at).cast(), size))?;
            Ok(Socket(s, std::process::id() as u16))
        }
    }
    fn ask(&self, to: Ipv4Addr, number: u16) {
        let (m, to) = (message(8, self.1, number), address(to));
        // One that cannot be sent has no answer, and that is what counts.
        // SAFETY: as above.
        unsafe {
            let size = size_of::<libc::sockaddr_in>() as libc::socklen_t;
            libc::sendto(self.0.as_raw_fd(), m.as_ptr().cast(), m.len(), 0, (&raw const to).cast(), size);
        }
    }
    /// Who has answered since the last time.
    fn answers(&self) -> BTreeSet<Ipv4Addr> {
        let (mut all, mut b) = (BTreeSet::new(), [0u8; 256]);
        loop {
            // SAFETY: the kernel writes at most the size of the buffer.
            let n = unsafe { libc::recv(self.0.as_raw_fd(), b.as_mut_ptr().cast(), b.len(), 0) };
            let Ok(n) = usize::try_from(n) else {
                if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return all;
            };
            // The kernel gives the header of IP with it.
            let head = usize::from(b[0] & 15) * 4;
            let id = |m: &[u8]| m[0] == 0 && m[4..6] == self.1.to_be_bytes();
            if b[..n].get(head..head + 8).is_some_and(id) {
                all.insert(Ipv4Addr::new(b[12], b[13], b[14], b[15]));
            }
        }
    }
}
fn address(a: Ipv4Addr) -> libc::sockaddr_in {
    // SAFETY: all zeros is a valid value.
    let mut s: libc::sockaddr_in = unsafe { std::mem::zeroed() };
    s.sin_family = libc::AF_INET as _;
    s.sin_addr.s_addr = u32::from_ne_bytes(a.octets());
    s
}

/// Asks all others, for as long as the agent lives.
pub async fn beat(n: Arc<Node>) {
    let mut said = false;
    let socket = loop {
        match Socket::open(net::node_address()) {
            Ok(s) => break s,
            Err(e) if !said => {
                said = true;
                log!(
                    "other machines: a silent one is noticed after 3 s and not sooner, no socket for ICMP: {e}"
                );
            }
            Err(_) => {}
        }
        sleep(Duration::from_secs(5)).await;
    };
    let (mut beats, mut number) = (Beats::default(), 0u16);
    loop {
        let peers: BTreeMap<Ipv4Addr, Id> =
            n.front.lock().unwrap().peers.iter().map(|p| (p.address, p.node.clone())).collect();
        let there = peers.values().cloned().collect();
        let answered = socket.answers().iter().filter_map(|a| peers.get(a).cloned()).collect();
        let heard = n.neighbours.heard();
        let quiet = beats.round(&there, &answered, &heard, Instant::now());
        n.neighbours.are_quiet(quiet);
        number = number.wrapping_add(1);
        peers.keys().for_each(|a| socket.ask(*a, number));
        sleep(pause(peers.len())).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn who_is_quiet() {
        let (a, b) = (Id::from_parts(1, 1), Id::from_parts(1, 2));
        let both: BTreeSet<Id> = [a.clone(), b.clone()].into();
        let (none, mut heard) = (BTreeSet::new(), BTreeMap::new());
        let (mut beats, mut now) = (Beats::default(), Instant::now());
        let mut round = |answered: &BTreeSet<Id>, heard: &BTreeMap<Id, Instant>| {
            now += EVERY;
            (beats.round(&both, answered, heard, now), now)
        };
        // `b` has never answered: its firewall may be older than this question.
        let only: BTreeSet<Id> = [a.clone()].into();
        for _ in 0..3 {
            assert!(round(&only, &heard).0.is_empty());
        }
        assert!(round(&none, &heard).0.is_empty() && round(&none, &heard).0.is_empty(), "two may get lost");
        assert_eq!(round(&none, &heard).0, only);
        assert_eq!(round(&none, &heard).0, only);
        assert!(round(&only, &heard).0.is_empty(), "the first answer is enough");
        for _ in 0..2 {
            round(&none, &heard);
        }
        let (quiet, at) = round(&none, &heard);
        assert_eq!(quiet, only);
        // Its agent goes on speaking: somebody lets no question through. Then 3 s are the rule again.
        heard.insert(a, at + Duration::from_millis(1));
        for _ in 0..10 {
            assert!(round(&none, &heard).0.is_empty());
        }
    }
    /// The real kernel. Needs root, as the agent has it.
    #[test]
    fn a_kernel_answers() {
        // SAFETY: only reads.
        if unsafe { libc::geteuid() } != 0 {
            return eprintln!("skipped: needs root");
        }
        let s = Socket::open(Ipv4Addr::LOCALHOST).unwrap();
        let (here, nobody) = (Ipv4Addr::new(127, 0, 0, 9), Ipv4Addr::new(192, 0, 2, 1));
        for number in 0..3 {
            s.ask(here, number);
            s.ask(nobody, number);
        }
        std::thread::sleep(Duration::from_millis(100));
        assert_eq!(s.answers(), [here].into());
        assert!(s.answers().is_empty());
    }
    /// Two machines with a cable, as the agent asks them.
    #[test]
    fn a_cut_cable_is_noticed_before_a_second_and_a_short_pause_is_not() {
        use crate::moving::tests::Host;
        // SAFETY: only reads.
        if unsafe { libc::geteuid() } != 0 {
            return eprintln!("skipped: needs root");
        }
        let (one, two) = (Host::new(), Host::new());
        one.ip(&format!("link add w0 type veth peer name w0 netns {}", two.net()));
        for (h, a) in [(&one, 1), (&two, 2)] {
            h.ip(&format!("address add 192.0.2.{a}/24 dev w0"));
            h.ip("link set w0 up");
        }
        let (me, other) = (Ipv4Addr::new(192, 0, 2, 1), Ipv4Addr::new(192, 0, 2, 2));
        let socket = one.on(move || Socket::open(me)).unwrap();
        let (id, mut beats, mut number) = (Id::from_parts(1, 1), Beats::default(), 0);
        let there: BTreeSet<Id> = [id.clone()].into();
        let mut quiet_within = |ms: u64, quiet: bool| {
            let begin = Instant::now();
            while begin.elapsed() < Duration::from_millis(ms) {
                let answered =
                    if socket.answers().contains(&other) { there.clone() } else { BTreeSet::new() };
                let q = beats.round(&there, &answered, &BTreeMap::new(), Instant::now());
                number += 1;
                socket.ask(other, number);
                if q.is_empty() != quiet {
                    return Some(begin.elapsed());
                }
                std::thread::sleep(EVERY);
            }
            None
        };
        assert_eq!(quiet_within(1000, true), None);
        let hush = |on: &'static str| {
            two.on(move || std::fs::write("/proc/sys/net/ipv4/icmp_echo_ignore_all", on)).unwrap();
        };
        hush("1");
        assert_eq!(quiet_within(300, true), None);
        hush("0");
        assert_eq!(quiet_within(1000, true), None, "a pause of 0.3 s");
        two.ip("link set w0 down");
        let took = quiet_within(3000, true).expect("it is quiet");
        assert!(took < Duration::from_millis(900), "{took:?}");
        two.ip("link set w0 up");
        println!("noticed after {took:?}, back after {:?}", quiet_within(3000, false).expect("it is back"));
    }
    /// A fault of our own must not take all copies out.
    #[test]
    fn most_at_once_are_not_believed() {
        let all: Vec<Id> = (1..=4).map(|i| Id::from_parts(1, i)).collect();
        let set = |n: usize| all[..n].iter().cloned().collect::<BTreeSet<Id>>();
        let quiet_of = |there: usize, answer: usize| {
            let (mut beats, heard, now) = (Beats::default(), BTreeMap::new(), Instant::now());
            beats.round(&set(there), &set(there), &heard, now);
            (0..5).map(|_| beats.round(&set(there), &set(answer), &heard, now)).last().unwrap().len()
        };
        assert_eq!([3, 2, 1, 0].map(|answer| quiet_of(4, answer)), [1, 2, 0, 0]);
        assert_eq!([quiet_of(2, 1), quiet_of(2, 0), quiet_of(1, 0)], [1, 0, 1]);
        assert_eq!([1, 300, 301, 500, 1000].map(|n| pause(n).as_millis()), [200, 200, 400, 400, 800]);
    }
    /// Two machines with a tunnel between them. The second one has the address 100.64.1.1.
    fn tunnel() -> (crate::moving::tests::Host, crate::moving::tests::Host) {
        use crate::{moving::tests::Host, sys};
        let pair = (Host::new(), Host::new());
        pair.0.ip(&format!("link add w0 type veth peer name w0 netns {}", pair.1.net()));
        let dir = std::env::temp_dir().join(format!("kerm-pulse-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let sh = |c: String| sys::run("sh", &["-c", &c]).unwrap().trim().to_owned();
        let keys = [1, 2].map(|i| {
            let f = format!("{}/{i}", dir.display());
            (sh(format!("umask 077; wg genkey > {f}; wg pubkey < {f}")), f)
        });
        for (h, me, other) in [(&pair.0, 1, 2), (&pair.1, 2, 1)] {
            for c in ["address add 192.0.2.ME/24 dev w0", "link set w0 up", "link add t0 type wireguard"] {
                h.ip(&c.replace("ME", &me.to_string()));
            }
            let c = format!(
                "wg set t0 private-key {} listen-port 51820 peer {} allowed-ips 100.64.{}.0/24 endpoint 192.0.2.{other}:51820",
                keys[me - 1].1,
                keys[other - 1].0,
                other - 1
            );
            h.on(move || sys::run("sh", &["-c", &c]).unwrap());
            h.ip(&format!("address add 100.64.{}.1/10 dev t0", me - 1));
            h.ip("link set t0 up mtu 1420");
        }
        std::fs::remove_dir_all(dir).unwrap();
        pair
    }
    const FAR: Ipv4Addr = Ipv4Addr::new(100, 64, 1, 1);
    /// Busy and idle time of all processors, in ticks of 10 ms.
    fn ticks() -> [u64; 2] {
        let t = std::fs::read_to_string("/proc/stat").unwrap();
        let all: Vec<u64> = t.lines().next().unwrap().split(' ').filter_map(|n| n.parse().ok()).collect();
        let idle = all[3] + all[4];
        [all[..8].iter().sum::<u64>() - idle, idle]
    }
    /// What a question costs, on both machines together. For a machine with nothing else to do.
    #[test]
    #[ignore = "measures, for a machine of its own"]
    fn pulse_real_cost() {
        let (one, _two) = tunnel();
        let s = one.on(|| Socket::open(Ipv4Addr::new(100, 64, 0, 1))).unwrap();
        s.ask(FAR, 0);
        std::thread::sleep(Duration::from_secs(1));
        assert_eq!(s.answers(), [FAR].into());
        let quiet = ticks();
        std::thread::sleep(Duration::from_secs(10));
        let quiet = ticks()[0] - quiet[0];
        // As one machine among 100, 300 and 500 others asks: all at once, then a pause.
        for peers in [100, 300, 500, 1000] {
            let (begin, before) = (std::time::Instant::now(), ticks());
            let (mut asked, mut number) = (0u64, 0);
            while begin.elapsed() < Duration::from_secs(10) {
                s.answers();
                number += 1;
                (0..peers).for_each(|_| s.ask(FAR, number));
                asked += peers as u64;
                std::thread::sleep(pause(peers));
            }
            let busy = (ticks()[0] - before[0]).saturating_sub(quiet);
            println!(
                "{peers} others: {} questions a second, {:.2} % of one processor for both ends, {:.1} us each",
                asked / 10,
                busy as f64 / 10.0,
                busy as f64 * 10_000.0 / asked as f64
            );
        }
    }
    /// Both machines have far more to do than they can. Nobody is taken for dead.
    #[test]
    #[ignore = "loads the machine for minutes"]
    fn pulse_real_load() {
        use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
        let (one, two) = tunnel();
        let s = one.on(|| Socket::open(Ipv4Addr::new(100, 64, 0, 1))).unwrap();
        let id = Id::from_parts(1, 1);
        let there: BTreeSet<Id> = [id].into();
        let cpus = std::thread::available_parallelism().unwrap().get();
        static STOP: AtomicBool = AtomicBool::new(false);
        // Programs that only count, ten for each processor, and four that fill the tunnel with packets.
        let mut hogs = Vec::new();
        for (what, burn, flood) in [("idle", 0, 0), ("processors", cpus * 10, 0), ("both", cpus * 10, 4)] {
            STOP.store(false, Relaxed);
            hogs.extend((0..burn).map(|_| {
                std::thread::spawn(|| {
                    while !STOP.load(Relaxed) {
                        std::hint::spin_loop();
                    }
                })
            }));
            for i in 0..flood {
                let (h, to) = if i % 2 == 0 { (&one, "100.64.1.1:9") } else { (&two, "100.64.0.1:9") };
                let u = h.on(|| std::net::UdpSocket::bind("0.0.0.0:0")).unwrap();
                hogs.push(std::thread::spawn(move || {
                    while !STOP.load(Relaxed) {
                        let _ = u.send_to(&[0; 1300], to);
                    }
                }));
            }
            let (mut beats, mut number, mut rounds, mut out) = (Beats::default(), 0, 0, 0);
            let (mut open, mut worst, mut late) = (0, 0, Duration::ZERO);
            let begin = std::time::Instant::now();
            while begin.elapsed() < Duration::from_secs(60) {
                let answered = if s.answers().contains(&FAR) { there.clone() } else { BTreeSet::new() };
                open = if answered.is_empty() { open + 1 } else { 0 };
                worst = worst.max(open);
                out += beats.round(&there, &answered, &BTreeMap::new(), Instant::now()).len();
                (rounds, number) = (rounds + 1, number + 1);
                s.ask(FAR, number);
                let slept = std::time::Instant::now();
                std::thread::sleep(EVERY);
                late = late.max(slept.elapsed() - EVERY);
            }
            STOP.store(true, Relaxed);
            hogs.drain(..).for_each(|h| h.join().unwrap());
            println!(
                "{what}: {rounds} rounds, at most {worst} without an answer, we came up to {late:?} late, out {out}"
            );
            assert_eq!(out, 0, "{what}");
        }
    }
}
