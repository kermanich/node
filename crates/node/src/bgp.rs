//! Addresses that every machine has and announces to the routers with BGP (`Entry.announce.bgp`). The routers
//! spread the callers over the machines, and leave out one that does not announce any more.
//!
//! GoBGP (Apache-2.0) does the protocol, unmodified and as a program of its own. This file decides what it
//! announces, reads back what it does, and makes sure that it never announces without us:
//! - The kernel has the address only for three seconds at a time, as with VRRP (`moving.rs`).
//! - A guard stands between the agent and GoBGP: it ends GoBGP when the agent ends, or says nothing for three
//!   seconds. A router takes the end of the connection for the end of the route.
//!
//! GoBGP knows nothing of the kernel's routes, takes no route from a router, and nobody can connect to it: it only
//! calls the routers itself.
use crate::{
    log,
    moving::{Card, kernel},
    sys, vrrp,
};
use kermanich_hold::plan::write_file;
use kermanich_proto::node::{Bgp, Moving, MovingHere, contains};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt::Write as _,
    fs,
    io::{self, Read, Write},
    net::{IpAddr, Ipv4Addr},
    os::{
        fd::{AsFd, AsRawFd},
        unix::{fs::PermissionsExt, process::CommandExt},
    },
    path::{Path, PathBuf},
    process::{Child, ChildStdin, Command, Stdio},
    time::{Duration, Instant},
};

/// The programs of <https://github.com/osrg/gobgp/releases/tag/v4.12.0>, commit `04c27f1fa3e4`.
const VERSION: &str = "4.12.0";
const SOURCE: &str = "https://github.com/osrg/gobgp/releases/download/v4.12.0";
/// SHA-256 of the archive for one processor, and of the two programs in it.
struct Release {
    cpu: &'static str,
    name: &'static str,
    archive: &'static str,
    programs: [(&'static str, &'static str); 2],
}
const RELEASES: [Release; 2] = [
    Release {
        cpu: "aarch64",
        name: "arm64",
        archive: "f9709506edff175f91afada711b680fafb24cb44717b5fd384ff905c5eddaa81",
        programs: [
            ("gobgp", "99789236645ecfd99c7bff3f680b633582967659266fd5bfc9d83f7031ac067c"),
            ("gobgpd", "baa6ed392d6431faf39d20ddf125b6f31151ccca38bb69ccdf6e7f01fddc8822"),
        ],
    },
    Release {
        cpu: "x86_64",
        name: "amd64",
        archive: "d8c13378acab82f2c962b1dc865b431f0c3f111cd027099f3b8da3f0a5ec6e8c",
        programs: [
            ("gobgp", "5b7f14a7c4f70ccb77f2e253ee95e002f30f2c94aa819b3251b9d34be618792c"),
            ("gobgpd", "cb0cf8fcc7876f3194f5e20af976276581f8e2fad32b33e83039235b03efd898"),
        ],
    },
];
/// RFC 5881.
pub const BFD: u16 = 3784;
/// GoBGP runs as nobody else does. The number is outside of all ranges that systemd or Debian give out.
const USER: u32 = 61_179;
/// The loopback card, in every network of the kernel.
const LO: u32 = 1;
const SECOND: u64 = 1000;
/// Between two looks at what GoBGP does.
const LOOK: u64 = 2 * SECOND;
/// It has to answer this long after its start.
const STARTS: u64 = 10 * SECOND;
/// One question to it may take so long. The guard waits longer.
const ANSWER: Duration = Duration::from_secs(1);

// ---- where it comes from ----

/// Of this version alone, so that a new one never replaces a program that runs.
pub fn folder(data: &Path) -> PathBuf {
    data.join(format!("gobgp-{VERSION}"))
}
/// Gets GoBGP when this machine needs it for the first time, as the proxy's image comes, pinned by checksum. A
/// machine without a way out gets the archive by hand, into the same folder. It has to be `Ok` before anything of
/// it runs.
pub async fn fetch(data: &Path) -> Result<(), String> {
    let cpu = std::env::consts::ARCH;
    let r = RELEASES.iter().find(|r| r.cpu == cpu);
    fetch_from(&folder(data), SOURCE, r.ok_or_else(|| format!("there is none for the processor {cpu}"))?)
        .await
}
fn sum(b: &[u8]) -> String {
    use sha2::Digest;
    sha2::Sha256::digest(b).iter().map(|b| format!("{b:02x}")).collect()
}
async fn fetch_from(dir: &Path, source: &str, r: &'static Release) -> Result<(), String> {
    let there = {
        let dir = dir.to_owned();
        move || r.programs.iter().all(|(p, s)| fs::read(dir.join(p)).is_ok_and(|b| sum(&b) == *s))
    };
    if sys::blocking(there).await {
        return Ok(());
    }
    let name = format!("gobgp_{VERSION}_linux_{}.tar.gz", r.name);
    let (dir, given) = (dir.to_owned(), dir.join(&name));
    let bytes = match fs::read(&given) {
        Ok(b) => b,
        Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(format!("{}: {e}", given.display())),
        Err(_) => {
            log!("GoBGP {VERSION} is downloaded");
            download(&format!("{source}/{name}"))
                .await
                .map_err(|e| format!("{e}. Without a way out, put {name} into {}", dir.display()))?
        }
    };
    sys::blocking(move || unpack(&dir, &name, &bytes, r)).await
}
async fn download(url: &str) -> Result<Vec<u8>, String> {
    // Without what is behind it: an address of a download carries a signature.
    let e = |e: reqwest::Error| format!("{url}: {}", e.without_url());
    let b = reqwest::Client::builder().user_agent("kermanich-node").https_only(url.starts_with("https:"));
    let b = b.connect_timeout(Duration::from_secs(10)).read_timeout(Duration::from_secs(60));
    let mut answer = b.build().map_err(e)?.get(url).send().await.map_err(e)?;
    answer.error_for_status_ref().map_err(e)?;
    let mut all = vec![];
    while let Some(b) = answer.chunk().await.map_err(e)? {
        all.extend_from_slice(&b);
        if all.len() > 64 << 20 {
            return Err(format!("{url}: it is much larger than it should be"));
        }
    }
    Ok(all)
}
fn unpack(dir: &Path, name: &str, bytes: &[u8], r: &Release) -> Result<(), String> {
    let odd =
        |what: &str| format!("{what} does not have the checksum that kermanich expects. It is not used");
    if sum(bytes) != r.archive {
        return Err(odd(name));
    }
    let new = dir.join("new");
    let e = |e: io::Error| format!("{}: {e}", new.display());
    let _ = fs::remove_dir_all(&new);
    fs::create_dir_all(&new).map_err(e)?;
    fs::set_permissions(dir, fs::Permissions::from_mode(0o755)).map_err(e)?;
    // The checked bytes are unpacked, not whatever is in the file now.
    let archive = new.join("checked.tar.gz");
    fs::write(&archive, bytes).map_err(e)?;
    let (archive, to) = (archive.to_string_lossy(), new.to_string_lossy());
    let mut args = vec!["-xzf", &*archive, "-C", &*to, "--no-same-owner"];
    args.extend(r.programs.iter().map(|p| p.0));
    sys::run("tar", &args)?;
    for (p, s) in r.programs {
        let b = fs::read(new.join(p)).map_err(e)?;
        if sum(&b) != s {
            return Err(odd(p));
        }
        write_file(&dir.join(p), &b, 0o755).map_err(e)?;
    }
    fs::remove_dir_all(&new).map_err(e)?;
    log!("GoBGP {VERSION} is there, checksum verified");
    Ok(())
}

// ---- what it is told ----

/// The routers in a network of this machine, with our own address there and the name of the card.
type Reach = BTreeMap<IpAddr, (IpAddr, String)>;

fn reach(b: &Bgp, cards: &[Card]) -> Reach {
    let near = |r: IpAddr| {
        let all = cards.iter().flat_map(|c| c.has.iter().map(move |o| (o, &c.name)));
        all.filter(|(o, _)| o.left.is_none() && contains((o.address, o.bits), r))
            .map(|(o, n)| (o.address, n.clone()))
            .min()
    };
    b.routers.iter().filter_map(|r| Some((r.address, near(r.address)?))).collect()
}
/// The file for GoBGP. Everything in it is a number, an address or a word of ours.
fn config(b: &Bgp, reach: &Reach, id: Ipv4Addr) -> String {
    let all: Vec<String> = reach.keys().map(|r| format!("\"{r}\"")).collect();
    // `import` also concerns our own routes, so the rule names the routers and is no default.
    let mut t = format!(
        "[global.config]
  as = {}
  router-id = \"{id}\"
  port = -1
[global.apply-policy.config]
  import-policy-list = [\"nothing-from-routers\"]
  default-import-policy = \"accept-route\"
  default-export-policy = \"accept-route\"
[[defined-sets.neighbor-sets]]
  neighbor-set-name = \"routers\"
  neighbor-info-list = [{}]
[[policy-definitions]]
  name = \"nothing-from-routers\"
  [[policy-definitions.statements]]
    name = \"nothing\"
    [policy-definitions.statements.conditions.match-neighbor-set]
      neighbor-set = \"routers\"
    [policy-definitions.statements.actions]
      route-disposition = \"reject-route\"
",
        b.asn,
        all.join(", ")
    );
    for r in &b.routers {
        let Some((me, _)) = reach.get(&r.address) else { continue };
        let kind = if r.address.is_ipv4() { "ipv4" } else { "ipv6" };
        let _ = write!(
            t,
            "[[neighbors]]
  [neighbors.config]
    neighbor-address = \"{}\"
    peer-as = {}
  [neighbors.timers.config]
    connect-retry = 5
    hold-time = 9
    keepalive-interval = 3
    idle-hold-time-after-reset = 2
  [neighbors.transport.config]
    local-address = \"{me}\"
  [[neighbors.afi-safis]]
    [neighbors.afi-safis.config]
      afi-safi-name = \"{kind}-unicast\"
",
            r.address, r.asn
        );
        if b.bfd {
            t += "  [neighbors.bfd.config]
    enabled = true
    desired-minimum-tx-interval = 300000
    required-minimum-receive = 300000
    detection-multiplier = 3
";
        }
    }
    t
}

// ---- what it says ----

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Session {
    up: bool,
    bfd: bool,
}
/// From `gobgp -j neighbor`. Its words for states are numbers in one release and names in another.
fn sessions(json: &str) -> Option<BTreeMap<IpAddr, Session>> {
    let v: serde_json::Value = serde_json::from_str(json).ok()?;
    let is = |v: &serde_json::Value, number: u64, name: &str| v.as_u64() == Some(number) || v == name;
    let one = |p: &serde_json::Value| {
        let s = &p["state"];
        let up = is(&s["session_state"], 6, "SESSION_STATE_ESTABLISHED");
        let bfd = is(&s["bfd_state"]["session_state"], 1, "BFD_SESSION_STATE_UP");
        Some((p["conf"]["neighbor_address"].as_str()?.parse().ok()?, Session { up, bfd }))
    };
    Some(v.as_array()?.iter().filter_map(one).collect())
}
/// From `gobgp -j global rib`: an object with one entry for each route.
fn routes(json: &str) -> Option<BTreeSet<IpAddr>> {
    let v: serde_json::Value = serde_json::from_str(json).ok()?;
    let single = |k: &String| {
        let (a, bits) = k.split_once('/')?;
        let a: IpAddr = a.parse().ok()?;
        (bits == if a.is_ipv4() { "32" } else { "128" }).then_some(a)
    };
    Some(v.as_object()?.keys().filter_map(single).collect())
}

// ---- the program ----

struct Running {
    guard: Child,
    to: ChildStdin,
    asn: u32,
    id: Ipv4Addr,
    config: String,
    since: u64,
    /// When it answered last, and what.
    looked: Option<u64>,
    routes: BTreeSet<IpAddr>,
    sessions: BTreeMap<IpAddr, Session>,
}
impl Running {
    /// The guard must hear something every three seconds. `h`: GoBGP reads its file again.
    fn say(&mut self, word: u8) {
        // A pipe that is full has enough words in it.
        let _ = self.to.write(&[word]);
    }
}
pub struct Speaker {
    dir: PathBuf,
    programs: PathBuf,
    /// Begins the guard. Another one in tests, where this program is not ours.
    guard: fn() -> io::Result<Command>,
    /// Whether the right one is there.
    pub program: Result<(), String>,
    run: Option<Running>,
    /// Ends, and has to be gone before another one begins.
    ends: Option<(Child, Instant)>,
    again: u64,
    /// Why it does not run.
    why: String,
    /// When the kernel got each address for the last time, while it is wanted.
    renewed: BTreeMap<IpAddr, u64>,
    /// What was logged last, by address.
    told: BTreeMap<IpAddr, bool>,
}
fn guard_of_ours() -> io::Result<Command> {
    let mut c = Command::new(std::env::current_exe()?);
    c.arg("guard");
    Ok(c)
}
impl Speaker {
    pub fn new(data: &Path) -> Speaker {
        Speaker::with(data.join("bgp"), folder(data), guard_of_ours)
    }
    pub fn with(dir: PathBuf, programs: PathBuf, guard: fn() -> io::Result<Command>) -> Speaker {
        let (run, ends, told, program) = (None, None, BTreeMap::new(), Err("it is looked for".into()));
        Speaker {
            dir,
            programs,
            guard,
            program,
            run,
            ends,
            again: 0,
            why: String::new(),
            renewed: BTreeMap::new(),
            told,
        }
    }
    fn target(&self) -> String {
        format!("unix://{}/api.sock", self.dir.display())
    }
    fn start(&mut self, b: &Bgp, id: Ipv4Addr, config: String, now: u64) -> Result<(), String> {
        let daemon = self.programs.join("gobgpd");
        self.program.clone().map_err(|why| format!("GoBGP is not there: {why}"))?;
        let e = |e: io::Error| format!("GoBGP: {}: {e}", self.dir.display());
        fs::create_dir_all(&self.dir).map_err(e)?;
        fs::set_permissions(&self.dir, fs::Permissions::from_mode(0o700)).map_err(e)?;
        if rustix::process::geteuid().is_root() {
            std::os::unix::fs::chown(&self.dir, Some(USER), Some(USER)).map_err(e)?;
        }
        let file = self.dir.join("gobgpd.toml");
        write_file(&file, config.as_bytes(), 0o644).map_err(e)?;
        // Of one that was killed. GoBGP would not begin with it.
        match fs::remove_file(self.dir.join("api.sock")) {
            Err(x) if x.kind() != io::ErrorKind::NotFound => return Err(e(x)),
            _ => {}
        }
        let mut c = (self.guard)().map_err(e)?;
        c.arg(&daemon).arg("-f").arg(&file).args(["--log-plain", "--pprof-disable", "--metrics-path="]);
        c.arg(format!("--api-hosts={}", self.target())).stdin(Stdio::piped());
        let mut guard = c.spawn().map_err(e)?;
        let to = guard.stdin.take().expect("piped");
        rustix::io::ioctl_fionbio(&to, true).map_err(|x| e(x.into()))?;
        let (routes, sessions, looked) = (BTreeSet::new(), BTreeMap::new(), None);
        self.run = Some(Running { guard, to, asn: b.asn, id, config, since: now, looked, routes, sessions });
        Ok(())
    }
    /// GoBGP says goodbye to the routers, and they take its routes away at once.
    fn stop(&mut self, now: u64, why: String) {
        if let Some(r) = self.run.take() {
            log!("GoBGP is ended: {why}");
            self.ends = Some((r.guard, Instant::now()));
            self.again = now + SECOND;
        }
        self.why = why;
    }
    fn ask(&mut self, args: &[&str]) -> Result<String, String> {
        if let Some(r) = &mut self.run {
            r.say(b'.');
        }
        let (program, target) = (self.programs.join("gobgp"), format!("--target={}", self.target()));
        let all: Vec<&str> = [&target[..]].into_iter().chain(args.iter().copied()).collect();
        sys::run_for(ANSWER, &program.to_string_lossy(), &all)
    }
    fn change(&mut self, word: &str, a: IpAddr) -> Result<(), String> {
        let (kind, bits) = if a.is_ipv4() { ("ipv4", 32) } else { ("ipv6", 128) };
        self.ask(&["global", "rib", word, &format!("{a}/{bits}"), "-a", kind]).map(drop)
    }
    /// Has to be called at least every second. `can`: whether this machine could serve callers.
    pub fn turn(
        &mut self,
        now: u64,
        row: &Moving,
        b: &Bgp,
        cards: &[Card],
        can: &Result<(), String>,
    ) -> Vec<MovingHere> {
        let reach = reach(b, cards);
        self.keep(now, b, &reach);
        // What this machine has to announce, or why not.
        let mut want: BTreeMap<IpAddr, Result<(), String>> = BTreeMap::new();
        for a in row.addresses.iter().map(|a| a.address) {
            let near = reach.keys().any(|r| r.is_ipv4() == a.is_ipv4());
            let near =
                near.then_some(()).ok_or_else(|| "no router is in a network of this machine".to_owned());
            want.insert(a, can.clone().and(near));
        }
        // First the address, then the route, so that nobody is sent here in vain. The other way round after
        // the end: the kernel keeps it for up to three seconds, for what is on its way.
        self.renewed.retain(|a, _| want.get(a).is_some_and(Result::is_ok));
        for (a, w) in want.iter_mut().filter(|w| w.1.is_ok()) {
            if self.renewed.get(a).is_none_or(|t| now >= t + SECOND) {
                *w = kernel(true, LO, *a, (vrrp::LIFE / SECOND) as u32)
                    .map_err(|e| format!("the kernel: {e}"));
                match w {
                    Ok(()) => drop(self.renewed.insert(*a, now)),
                    Err(_) => drop(self.renewed.remove(a)),
                }
            }
        }
        let good: BTreeSet<IpAddr> = want.iter().filter(|w| w.1.is_ok()).map(|w| *w.0).collect();
        if let Err(why) = self.announce(now, &good) {
            // Whoever cannot take a route back must not go on announcing it.
            self.stop(now, why);
        }
        self.report(b, &reach, &want)
    }
    /// Starts it, starts it again, and gives it another file.
    fn keep(&mut self, now: u64, b: &Bgp, reach: &Reach) {
        if let Some((child, since)) = &mut self.ends {
            match child.try_wait() {
                Ok(None) if since.elapsed() < Duration::from_secs(5) => return,
                Ok(None) => drop((child.kill(), child.wait())),
                _ => {}
            }
            self.ends = None;
        }
        if let Some(r) = &mut self.run {
            r.say(b'.');
            if let Ok(Some(s)) = r.guard.try_wait() {
                self.why = format!("GoBGP has ended by itself ({s})");
                log!("{}. It starts again", self.why);
                (self.run, self.again) = (None, now + 2 * SECOND);
            }
        }
        let Some((me, _)) = reach.values().filter(|r| r.0.is_ipv4()).min() else {
            // A name for this machine that no other one has: its own address among the nodes.
            return self.keep_as(now, b, reach, crate::net::node_address());
        };
        let IpAddr::V4(me) = *me else { return };
        self.keep_as(now, b, reach, me);
    }
    fn keep_as(&mut self, now: u64, b: &Bgp, reach: &Reach, id: Ipv4Addr) {
        if reach.is_empty() {
            return self.stop(now, "no router is in a network of this machine".into());
        }
        let config = config(b, reach, id);
        match &mut self.run {
            Some(r) if (r.asn, r.id) != (b.asn, id) => {
                self.stop(now, "it gets another number or name".into())
            }
            Some(r) if r.config != config => {
                // Only the routers that have changed notice.
                match write_file(&self.dir.join("gobgpd.toml"), config.as_bytes(), 0o644) {
                    Ok(()) => {
                        r.config = config;
                        r.looked = None;
                        r.since = now;
                        r.say(b'h');
                    }
                    Err(e) => self.why = format!("GoBGP: its file cannot be written: {e}"),
                }
            }
            None if now >= self.again => {
                // The machine answers only for addresses of the card that was asked, and these are on none.
                for (k, v) in [("arp_ignore", "1"), ("arp_announce", "2")] {
                    for (_, card) in reach.values() {
                        if let Err(e) = sys::sysctl(&format!("net/ipv4/conf/{card}/{k}"), v) {
                            log!("{card}: {k}: {e}");
                        }
                    }
                }
                self.again = now + 5 * SECOND;
                match self.start(b, id, config, now) {
                    Ok(()) => self.why = "GoBGP starts".into(),
                    Err(why) => {
                        if self.why != why {
                            log!("ALERT addresses are not announced: {why}");
                        }
                        (self.why, self.again) = (why, now + 2 * SECOND);
                    }
                }
            }
            _ => {}
        }
    }
    /// Brings GoBGP to announce exactly these. An error: it does not do what it is told.
    fn announce(&mut self, now: u64, good: &BTreeSet<IpAddr>) -> Result<(), String> {
        let Some(r) = &self.run else { return Ok(()) };
        // What has to go goes before any question.
        let gone: Vec<IpAddr> = r.routes.difference(good).copied().collect();
        for a in &gone {
            self.change("del", *a)?;
        }
        let Some(r) = &mut self.run else { return Ok(()) };
        r.routes.retain(|a| good.contains(a));
        let due = r.looked.is_none_or(|l| now >= l + LOOK);
        if !due && gone.is_empty() && *good == r.routes {
            return Ok(());
        }
        let since = r.looked.unwrap_or(r.since);
        match self.look() {
            Ok((there, sessions)) => {
                for a in there.difference(good) {
                    self.change("del", *a)?;
                }
                let mut now_there: BTreeSet<IpAddr> = there.intersection(good).copied().collect();
                for a in good.difference(&there) {
                    match self.change("add", *a) {
                        Ok(()) => drop(now_there.insert(*a)),
                        Err(e) => {
                            // Each may take a second, and the addresses have to be renewed meanwhile.
                            log!("{a}: {e}");
                            break;
                        }
                    }
                }
                if let Some(r) = &mut self.run {
                    (r.looked, r.routes, r.sessions) = (Some(now), now_there, sessions);
                }
                Ok(())
            }
            // It begins, or is busy for a moment.
            Err(_) if now < since + STARTS => Ok(()),
            Err(why) => Err(format!("GoBGP does not answer: {why}")),
        }
    }
    fn look(&mut self) -> Result<(BTreeSet<IpAddr>, BTreeMap<IpAddr, Session>), String> {
        let odd = |what: &str| format!("its answer about {what} cannot be read");
        let mut there = BTreeSet::new();
        for kind in ["ipv4", "ipv6"] {
            let t = self.ask(&["-j", "global", "rib", "-a", kind])?;
            there.extend(routes(&t).ok_or_else(|| odd("routes"))?);
        }
        let t = self.ask(&["-j", "neighbor"])?;
        Ok((there, sessions(&t).ok_or_else(|| odd("routers"))?))
    }
    fn report(
        &mut self,
        b: &Bgp,
        reach: &Reach,
        want: &BTreeMap<IpAddr, Result<(), String>>,
    ) -> Vec<MovingHere> {
        let mut out = vec![];
        for (a, w) in want {
            let mut up = 0;
            let mut bad = vec![];
            for r in b.routers.iter().map(|r| r.address).filter(|r| r.is_ipv4() == a.is_ipv4()) {
                let s = self.run.as_ref().and_then(|x| x.sessions.get(&r)).copied().unwrap_or_default();
                match s {
                    _ if !reach.contains_key(&r) => bad.push(format!("the router {r} is in no network here")),
                    Session { up: false, .. } => bad.push(format!("no session with the router {r}")),
                    Session { bfd: false, .. } if b.bfd => {
                        up += 1;
                        bad.push(format!("the router {r} does no BFD, so a loss is noticed after 9 s"));
                    }
                    _ => up += 1,
                }
            }
            let there = self.run.as_ref().is_some_and(|r| r.routes.contains(a));
            let holds = w.is_ok() && there && up > 0;
            let why = match w {
                _ if holds => String::new(),
                Err(why) => why.clone(),
                Ok(()) if self.run.is_none() => self.why.clone(),
                Ok(()) if !there => "GoBGP does not have the route yet".into(),
                Ok(()) => bad.join(", "),
            };
            if self.told.insert(*a, holds).unwrap_or(false) != holds {
                match holds {
                    true => log!("{a} is announced to {up} routers"),
                    false => log!("{a} is not announced any more: {why}"),
                }
            }
            let but = if holds { bad.join(", ") } else { String::new() };
            out.push(MovingHere { address: *a, holds, why, stranger: None, but });
        }
        self.told.retain(|a, _| want.contains_key(a));
        out
    }
    /// Takes everything back. Returns when the routers have been told, or after a second.
    pub fn leave(&mut self, why: &str) {
        let Some(r) = &self.run else { return };
        for a in r.routes.clone() {
            if let Err(e) = self.change("del", a) {
                log!("{a}: {e}");
                break;
            }
        }
        self.stop(0, why.into());
        self.told.clear();
        self.renewed.clear();
        if let Some((child, _)) = &mut self.ends {
            let begin = Instant::now();
            while matches!(child.try_wait(), Ok(None)) && begin.elapsed() < Duration::from_millis(700) {
                std::thread::sleep(Duration::from_millis(5));
            }
        }
    }
}

// ---- the guard ----

/// `kermanich-node guard <program> <arguments>`: runs GoBGP for as long as the agent says something on the standard
/// input. A program of its own, because an agent that hangs cannot end anything.
pub fn guard(args: &[&str]) -> Result<(), String> {
    let (program, args) = args.split_first().ok_or("which program?")?;
    let mut c = Command::new(program);
    c.args(args).stdin(Stdio::null()).env_clear().env("GOMEMLIMIT", "128MiB");
    let root = rustix::process::geteuid().is_root();
    // SAFETY: only calls that are allowed between fork and exec, and no memory is made.
    unsafe {
        c.pre_exec(move || {
            let done = |r: libc::c_int| if r < 0 { Err(io::Error::last_os_error()) } else { Ok(()) };
            if root {
                done(libc::setgroups(0, std::ptr::null()))?;
                done(libc::setresgid(USER, USER, USER))?;
                done(libc::setresuid(USER, USER, USER))?;
            }
            done(libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0))?;
            // After the change of the user, which resets it. It must not outlive the guard.
            done(libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0))
        });
    }
    let mut child = c.spawn().map_err(|e| format!("{program}: {e}"))?;
    // When memory runs out, for example because a router sends all routes of the internet, this one goes first.
    let _ = fs::write(format!("/proc/{}/oom_score_adj", child.id()), "900");
    let tell = |child: &Child, signal| {
        if let Some(p) = rustix::process::Pid::from_raw(child.id() as i32) {
            let _ = rustix::process::kill_process(p, signal);
        }
    };
    let (mut input, mut heard) = (io::stdin(), Instant::now());
    let why = loop {
        if let Some(s) = child.try_wait().map_err(|e| e.to_string())? {
            return Err(format!("{program} has ended: {s}"));
        }
        let mut one = libc::pollfd { fd: input.as_fd().as_raw_fd(), events: libc::POLLIN, revents: 0 };
        // SAFETY: the place lives as long as the call.
        let n = unsafe { libc::poll(&raw mut one, 1, 100) };
        if n > 0 {
            let mut b = [0; 512];
            match input.read(&mut b) {
                Ok(0) => break None,
                Ok(n) => {
                    heard = Instant::now();
                    if b[..n].contains(&b'h') {
                        tell(&child, rustix::process::Signal::HUP);
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => break Some(e.to_string()),
            }
        } else if heard.elapsed() > Duration::from_millis(vrrp::LIFE) {
            break Some("the agent has said nothing for three seconds".into());
        }
    };
    // It says goodbye to the routers, but not for long.
    tell(&child, rustix::process::Signal::TERM);
    let begin = Instant::now();
    while matches!(child.try_wait(), Ok(None)) {
        if begin.elapsed() > Duration::from_millis(500) {
            let _ = child.kill();
            let _ = child.wait();
            break;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    why.map_or(Ok(()), |w| Err(format!("{program} was ended: {w}")))
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use crate::moving::Own;
    use kermanich_proto::node::{MovingAddress, Router};

    fn ip(a: &str) -> IpAddr {
        a.parse().unwrap()
    }
    fn card(index: u32) -> Card {
        let own = |a: &str, bits, left| Own { address: ip(a), bits, left };
        let has = vec![
            own("10.0.0.1", 24, None),
            own("10.0.0.80", 32, Some(2)),
            own("fd00::1", 64, None),
            own("fe80::1", 64, None),
        ];
        Card { index, name: "lan0".into(), mac: [2, 0, 0, 0, 0, 1], has }
    }
    fn bgp(routers: &[(&str, u32)]) -> Bgp {
        let routers = routers.iter().map(|(a, asn)| Router { address: ip(a), asn: *asn }).collect();
        Bgp { asn: 64_512, routers, bfd: true }
    }
    #[test]
    fn the_file_names_only_routers_that_are_near() {
        let b = bgp(&[("10.0.0.254", 64_601), ("fd00::fe", 64_601), ("10.9.9.9", 64_601)]);
        let r = reach(&b, &[card(2)]);
        assert_eq!(r[&ip("10.0.0.254")], (ip("10.0.0.1"), "lan0".into()));
        assert_eq!(r[&ip("fd00::fe")].0, ip("fd00::1"));
        let t = config(&b, &r, Ipv4Addr::new(10, 0, 0, 1));
        assert!(!t.contains("10.9.9.9"), "{t}");
        assert!(t.contains("neighbor-info-list = [\"10.0.0.254\", \"fd00::fe\"]"), "{t}");
        assert_eq!(t.matches("[[neighbors]]").count(), 2);
        assert_eq!(t.matches("[neighbors.bfd.config]").count(), 2);
        assert!(!config(&Bgp { bfd: false, ..b }, &r, Ipv4Addr::LOCALHOST).contains("bfd"));
    }
    #[test]
    fn answers_of_two_releases_and_nonsense() {
        let one = r#"[{"conf":{"neighbor_address":"10.0.0.254"},"state":{"session_state":6,
            "bfd_state":{"session_state":1}}},{"conf":{"neighbor_address":"fd00::fe"},
            "state":{"session_state":"SESSION_STATE_ESTABLISHED"}},
            {"conf":{"neighbor_address":"10.0.0.9"},"state":{"session_state":3}}]"#;
        let s = sessions(one).unwrap();
        assert_eq!(s[&ip("10.0.0.254")], Session { up: true, bfd: true });
        assert_eq!(s[&ip("fd00::fe")], Session { up: true, bfd: false });
        assert_eq!(s[&ip("10.0.0.9")], Session::default());
        let r = routes(r#"{"10.0.0.80/32":[{}],"fd00::80/128":[{}],"10.1.0.0/16":[{}]}"#).unwrap();
        assert_eq!(r, [ip("10.0.0.80"), ip("fd00::80")].into());
        assert_eq!(routes("{}").unwrap().len(), 0);
        for bad in ["", "null", "Network not in table"] {
            assert!(
                routes(bad).is_none() && sessions(bad).is_none(),
                "nothing readable is not nothing: {bad}"
            );
        }
    }

    #[tokio::test]
    async fn only_the_program_that_was_meant_is_used() {
        use std::net::TcpListener;
        let dir = std::env::temp_dir().join(format!("kerm-gobgp-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        for p in ["gobgp", "gobgpd"] {
            fs::write(dir.join(p), format!("this is {p}")).unwrap();
        }
        let file = dir.join("a.tar.gz").to_string_lossy().into_owned();
        sys::run("tar", &["-czf", &file, "-C", &dir.to_string_lossy(), "gobgp", "gobgpd"]).unwrap();
        let good = fs::read(&file).unwrap();
        let keep = |s: String| -> &'static str { s.leak() };
        let programs = ["gobgp", "gobgpd"].map(|p| (p, keep(sum(format!("this is {p}").as_bytes()))));
        let r = |archive: &[u8], programs| -> &'static Release {
            Box::leak(Box::new(Release { cpu: "x", name: "x", archive: keep(sum(archive)), programs }))
        };
        // A server that gives the archive once, then something else.
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let from = format!("http://{}", l.local_addr().unwrap());
        let bodies = [(200, b"something else".to_vec()), (404, good.clone()), (200, good.clone())];
        std::thread::spawn(move || {
            for (code, b) in bodies {
                let (mut c, _) = l.accept().unwrap();
                let _ = c.read(&mut [0; 4096]);
                let head =
                    format!("HTTP/1.1 {code} x\r\ncontent-length: {}\r\nconnection: close\r\n\r\n", b.len());
                c.write_all(head.as_bytes()).and_then(|()| c.write_all(&b)).unwrap();
            }
        });
        crate::tls();
        let to = dir.join("to");
        let why = fetch_from(&to, &from, r(&good, programs)).await.unwrap_err();
        assert!(why.contains("checksum"), "{why}");
        let why = fetch_from(&to, &from, r(&good, programs)).await.unwrap_err();
        assert!(why.contains("404") && why.contains("put gobgp_"), "{why}");
        assert!(!to.join("gobgpd").exists());
        fetch_from(&to, &from, r(&good, programs)).await.unwrap();
        assert_eq!(fs::read(to.join("gobgpd")).unwrap(), b"this is gobgpd");
        // It is there, and nobody asks the server, which has gone.
        fetch_from(&to, &from, r(&good, programs)).await.unwrap();
        // Somebody has changed it. The archive lies there, so nothing is downloaded.
        fs::write(to.join("gobgpd"), "another").unwrap();
        fs::write(to.join(format!("gobgp_{VERSION}_linux_x.tar.gz")), &good).unwrap();
        fetch_from(&to, &from, r(&good, programs)).await.unwrap();
        assert_eq!(fs::read(to.join("gobgpd")).unwrap(), b"this is gobgpd");
        // The right archive with a program that is not the right one.
        let other = [programs[0], ("gobgpd", keep(sum(b"x")))];
        assert!(fetch_from(&to, &from, r(&good, other)).await.unwrap_err().contains("gobgpd does not"));
        fs::remove_dir_all(dir).unwrap();
    }

    // ---- with programs that stand for GoBGP ----

    const DAEMON: &str = r#"#!/bin/sh
for a in "$@"; do case "$a" in --api-hosts=*) s=${a#--api-hosts=unix://};; esac; done
d=${s%/api.sock}
mkdir -p $d/routes; rm -f $d/routes/*
echo $$ > $d/pid
trap 'echo hup >> $d/log' HUP
trap 'echo term >> $d/log; exit 0' TERM
echo start >> $d/log
: > $s
while :; do sleep 0.02; done
"#;
    const CLIENT: &str = r#"#!/bin/sh
for a in "$@"; do case "$a" in --target=*) s=${a#--target=unix://};; esac; done
d=${s%/api.sock}
kill -0 "$(cat $d/pid 2>/dev/null)" 2>/dev/null || { echo "no connection" >&2; exit 1; }
[ -e $d/hangs ] && exec sleep 5
shift
case "$*" in
  "global rib add "*) a=${4%/*}
    ip -o address show dev lo | grep -q " $a/" || echo "early $a" >> $d/log
    : > $d/routes/$a;;
  "global rib del "*) rm -f $d/routes/${4%/*};;
  "-j neighbor") cat $d/../neighbours;;
  "-j global rib -a ipv4") echo '{'; n=; for f in $(ls $d/routes | grep -v :); do echo "$n\"$f/32\":[{}]"; n=,; done; echo '}';;
  "-j global rib -a ipv6") echo '{'; n=; for f in $(ls $d/routes | grep :); do echo "$n\"$f/128\":[{}]"; n=,; done; echo '}';;
  *) echo "what is $*" >&2; exit 2;;
esac
"#;
    /// Not a test: the test program starts itself with this as the guard.
    #[test]
    fn as_guard() {
        if std::env::var_os("KERM_TEST_GUARD").is_none() {
            return;
        }
        let args: Vec<String> = std::env::args().skip_while(|a| a != "--").skip(1).collect();
        let r = guard(&args.iter().map(String::as_str).collect::<Vec<_>>());
        eprintln!("guard: {r:?}");
    }
    pub fn guard_of_tests() -> io::Result<Command> {
        let mut c = Command::new(std::env::current_exe()?);
        c.args(["--exact", "bgp::tests::as_guard", "--nocapture", "--"]).env("KERM_TEST_GUARD", "1");
        Ok(c)
    }
    struct Stage {
        dir: PathBuf,
        begin: Instant,
        s: Speaker,
        b: Bgp,
        can: Result<(), String>,
        row: Moving,
    }
    impl Stage {
        fn turn(&mut self) -> Vec<MovingHere> {
            let now = self.begin.elapsed().as_millis() as u64 + 1_000_000;
            self.s.turn(now, &self.row, &self.b, &[card(2)], &self.can)
        }
        /// Turns until it is so, as the thread of the agent does.
        fn until(&mut self, seconds: u64, what: &str, f: impl Fn(&Stage, &[MovingHere]) -> bool) -> Duration {
            let begin = Instant::now();
            loop {
                let r = self.turn();
                if f(self, &r) {
                    eprintln!("{what}: {} ms", begin.elapsed().as_millis());
                    return begin.elapsed();
                }
                assert!(
                    begin.elapsed().as_secs() < seconds,
                    "{what}: not within {seconds} s: {r:?}\n{}",
                    self.log()
                );
                std::thread::sleep(Duration::from_millis(50));
            }
        }
        fn log(&self) -> String {
            fs::read_to_string(self.dir.join("bgp/log")).unwrap_or_default()
        }
        fn pid(&self) -> Option<String> {
            let p = fs::read_to_string(self.dir.join("bgp/pid")).ok()?.trim().to_owned();
            let state = fs::read_to_string(format!("/proc/{p}/stat")).ok()?;
            (!state.contains(") Z ")).then_some(p)
        }
        /// What a router would know.
        fn announced(&self) -> usize {
            self.pid().map_or(0, |_| fs::read_dir(self.dir.join("bgp/routes")).map_or(0, Iterator::count))
        }
    }
    fn on_lo(a: &str) -> bool {
        sys::run("ip", &["-o", "address", "show", "dev", "lo"]).unwrap().contains(&format!(" {a}/"))
    }
    /// Needs root, for a network of its own.
    #[test]
    fn nothing_is_announced_that_is_not_served() {
        if !rustix::process::geteuid().is_root() || sys::run("ip", &["-V"]).is_err() {
            return;
        }
        // SAFETY: it only concerns this thread and what it starts.
        assert_eq!(unsafe { libc::unshare(libc::CLONE_NEWNET) }, 0);
        for args in ["link set lo up", "link add lan0 type dummy", "link set lan0 up"] {
            sys::run("ip", &args.split(' ').collect::<Vec<_>>()).unwrap();
        }
        let dir = std::env::temp_dir().join(format!("kerm-bgp-{}", std::process::id()));
        let programs = dir.join("programs");
        fs::create_dir_all(&programs).unwrap();
        let all = [&dir, &programs];
        all.iter().for_each(|d| fs::set_permissions(d, fs::Permissions::from_mode(0o755)).unwrap());
        let neighbour = |a: &str, state: u32| {
            format!(
                r#"{{"conf":{{"neighbor_address":"{a}"}},"state":{{"session_state":{state},"bfd_state":{{"session_state":1}}}}}}"#
            )
        };
        let routers = |state: u32| {
            let l = [neighbour("10.0.0.254", state), neighbour("fd00::fe", 6)].join(",");
            fs::write(dir.join("neighbours"), format!("[{l}]")).unwrap();
        };
        routers(6);
        let address = |(i, a): (usize, &str)| MovingAddress { address: ip(a), number: 200 + i as u8 };
        let row = Moving {
            addresses: ["10.0.0.80", "fd00::80"].into_iter().enumerate().map(address).collect(),
            ..Default::default()
        };
        let mut t = Stage {
            s: Speaker::with(dir.join("bgp"), programs.clone(), guard_of_tests),
            dir: dir.clone(),
            begin: Instant::now(),
            b: bgp(&[("10.0.0.254", 64_601), ("fd00::fe", 64_601)]),
            can: Ok(()),
            row,
        };
        let r = t.turn();
        assert!(r.iter().all(|r| !r.holds && r.why.contains("GoBGP is not there")), "{r:?}");
        for (name, text) in [("gobgpd", DAEMON), ("gobgp", CLIENT)] {
            write_file(&programs.join(name), text.as_bytes(), 0o755).unwrap();
        }
        t.s.program = Ok(());
        let holds = |r: &[MovingHere]| r.len() == 2 && r.iter().all(|r| r.holds && r.but.is_empty());
        t.until(20, "it is announced", |t, r| holds(r) && t.announced() == 2);
        let ignore = fs::read_to_string("/proc/sys/net/ipv4/conf/lan0/arp_ignore");
        assert_eq!(ignore.unwrap().trim(), "1", "the machine does not answer for it in the network");
        let uid = fs::read_to_string(format!("/proc/{}/status", t.pid().unwrap())).unwrap();
        assert!(uid.contains(&format!("Uid:\t{USER}\t{USER}\t{USER}")), "{uid}");

        // Another number for a router: the program goes on.
        let pid = t.pid();
        t.b.routers[1].asn = 64_602;
        t.until(5, "it reads its file again", |t, _| t.log().contains("hup"));
        assert_eq!(t.pid(), pid);
        assert!(fs::read_to_string(dir.join("bgp/gobgpd.toml")).unwrap().contains("64602"));

        // One session is lost. The address with the other one stays.
        routers(3);
        t.until(5, "a session is lost", |_, r| !r[0].holds && r[0].why.contains("no session") && r[1].holds);
        routers(6);
        t.until(5, "and comes back", |_, r| holds(r));

        // The proxy fails.
        t.can = Err("it broke".into());
        let took = t.until(3, "the proxy fails, and nothing is announced", |t, _| t.announced() == 0);
        assert!(took.as_millis() < 700, "{took:?}");
        assert!(t.turn().iter().all(|r| !r.holds && r.why == "it broke"));
        assert!(on_lo("10.0.0.80"), "what is on its way still gets here");
        t.until(5, "then the kernel forgets it", |_, _| !on_lo("10.0.0.80"));
        t.can = Ok(());
        t.until(5, "it works again", |t, r| holds(r) && t.announced() == 2);

        // It dies.
        sys::run("kill", &["-9", &t.pid().unwrap()]).unwrap();
        t.until(10, "it is started again", |t, r| holds(r) && t.announced() == 2 && t.pid() != pid);

        // It hangs just when a route has to go.
        fs::write(dir.join("bgp/hangs"), "").unwrap();
        t.can = Err("it broke".into());
        let took = t.until(5, "it hangs and is ended", |t, _| t.announced() == 0);
        assert!(took.as_millis() < 2_500, "{took:?}");
        fs::remove_file(dir.join("bgp/hangs")).unwrap();
        t.can = Ok(());
        t.until(15, "a new one works", |t, r| holds(r) && t.announced() == 2);

        // The agent hangs: nobody calls `turn`.
        let begin = Instant::now();
        while t.announced() > 0 {
            assert!(begin.elapsed().as_secs() < 5, "the guard does not end it");
            std::thread::sleep(Duration::from_millis(20));
        }
        eprintln!("the agent hangs, and nothing is announced: {} ms", begin.elapsed().as_millis());
        assert!(begin.elapsed().as_millis() > 2_000, "not for a short pause");
        t.until(15, "the agent goes on", |t, r| holds(r) && t.announced() == 2);

        // Another number for ourselves needs a new start.
        let pid = t.pid();
        t.b.asn = 64_513;
        t.until(15, "it has another number", |t, r| holds(r) && t.announced() == 2 && t.pid() != pid);

        // The agent ends in order.
        t.s.leave("the test ends");
        assert_eq!((t.announced(), t.pid()), (0, None));
        t.until(15, "once more", |t, r| holds(r) && t.announced() == 2);
        // The agent dies: its end of the pipe is closed.
        drop(t.s.run.take());
        let begin = Instant::now();
        while t.pid().is_some() {
            assert!(begin.elapsed().as_secs() < 2, "it outlives the agent");
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(!t.log().contains("early"), "a route before its address: {}", t.log());
        fs::remove_dir_all(dir).unwrap();
    }
}
