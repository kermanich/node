//! The proxy: Envoy as a container of ours, with the same safety as any copy. It serves routes from
//! outside and, since build 2, calls of `http` and `grpc` services by programs of this node.
//!
//! It reads its configuration from files that are replaced by rename, so it goes on without the
//! agent, and it can start again without it. Every change is read back from its statistics. While it
//! does not answer, the kernel leads calls to the copies directly.
use crate::{
    log, mesh,
    mesh::{INSIDE, Port},
    net,
    node::Node,
    sandbox::Slot,
    settings::Settings,
    sys,
    traffic::{EdgePorts, Proxied, Traffic},
    unpack::hex,
};
use kermanich_hold::{
    logs::now_ms,
    plan::{read_json, write_file, write_json},
};
use kermanich_model::Id;
use kermanich_proto::node::*;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs, io,
    net::Ipv4Addr,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::UnixStream,
    time::{Instant, sleep},
};

pub const SLOT: u8 = 2;
pub const HTTP: u16 = 8080;
pub const HTTPS: u16 = 8443;
/// User of the official image.
const USER: u32 = 101;
/// A change that Envoy does not confirm within this time counts as not made.
const CONFIRM: Duration = Duration::from_secs(10);
/// After a failure the kernel serves until Envoy has been healthy for this long.
const PROBATION: Duration = Duration::from_secs(30);
/// Two checks that fail within this time are enough to leave it.
const STEADY: Duration = Duration::from_secs(5);
/// Requests of a version that gets no more may still run. Its cluster stays this long.
const REST_MS: u64 = 600_000;

/// IDs without a time are reserved for our proxy. The core never hears of these copies.
pub fn is_proxy(copy: &Id) -> bool {
    copy.as_str().starts_with("0000000000")
}
pub fn address() -> Ipv4Addr {
    Slot(SLOT).address()
}
pub fn link() -> String {
    Slot(SLOT).link()
}

pub struct EdgeProxy {
    /// Configuration that Envoy reads, and its admin socket.
    config: PathBuf,
    admin: PathBuf,
    /// Keys, certificates and the last accepted configuration.
    keep: PathBuf,
    ca: PathBuf,
    /// The proxy as a copy. Another image or other settings of ours give it another ID, and then it
    /// replaces the one before.
    assignment: Assignment,
    one: tokio::sync::Mutex<State>,
    /// What the core has sent and is not in force yet.
    wanted: Mutex<Option<Edge>>,
    /// Connections from outside at the same time, for each of the two ports.
    most: u32,
    /// Where people reach the port for https, if that is another number than here.
    outside: Option<u16>,
    /// How many Envoy had turned away at the last look.
    turned_away: AtomicU64,
    /// The image of a new proxy is on its way, while the old one still works.
    coming: Mutex<Option<tokio::task::JoinHandle<()>>>,
    /// Of the accepted configuration, readable while the next one is tried.
    revision: AtomicU64,
    left: Mutex<Left>,
    /// Ports of the machine lead to it.
    open: AtomicBool,
    /// Something here needs the proxy, so it has to run.
    needed: AtomicBool,
    /// Calls of `follow`, and how many of them the last round has covered, with its result.
    asked: AtomicU64,
    answered: Mutex<(u64, Result<(), String>)>,
    /// Whether calls between programs go through it.
    carries: Mutex<ProxyState>,
    /// Which version each cluster stands for, for the numbers.
    pub ways: Mutex<BTreeMap<String, (Id, u16, String)>>,
}
/// Why a configuration is not in force.
pub enum Not {
    /// It is wrong. The same one will be refused again.
    Refused(String),
    /// The proxy starts or is busy. `look_after` tries again.
    Yet(String),
    /// Another one came meanwhile.
    Wanted,
}
impl From<String> for Not {
    fn from(why: String) -> Not {
        Not::Refused(why)
    }
}
#[derive(Default)]
struct State {
    /// What was in force cannot be read. Envoy has it in its own files, so they are left alone until the core
    /// sends something.
    damaged: bool,
    accepted: Option<Edge>,
    loaded: bool,
    /// Files as last written, to leave unchanged ones alone.
    files: BTreeMap<String, Vec<u8>>,
    /// Where Envoy listens for each port of a service. Stays the same as long as the port exists.
    ports: BTreeMap<String, u16>,
    last_port: u16,
    /// Clusters that nothing leads to any more, and since when.
    resting: BTreeMap<String, u64>,
}
/// Everything that Envoy should have now.
#[derive(Default)]
struct Drawing {
    files: BTreeMap<String, Vec<u8>>,
    /// File, its name in Envoy's statistics, and its version.
    want: Vec<(String, String, String)>,
    /// Files of clusters that nothing leads to any more. They lose their copies last.
    resting: BTreeSet<String>,
    proxied: Proxied,
    ways: BTreeMap<String, (Id, u16, String)>,
}
/// Files are written in this order, so that no route ever leads to nobody.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
enum Turn {
    Copies,
    Clusters,
    Routes,
    Listeners,
    /// Clusters that no route names any more lose their copies.
    Empty,
}
impl Drawing {
    fn turn(&self, file: &str) -> Turn {
        match file {
            "cds.json" => Turn::Clusters,
            "lds.json" => Turn::Listeners,
            f if f.starts_with("r-") || f.starts_with("e-") => Turn::Routes,
            f if self.resting.contains(f) => Turn::Empty,
            _ => Turn::Copies,
        }
    }
    fn put(&mut self, name: &str, stat: String, resources: Value) {
        let (version, bytes) = mesh::file(resources);
        self.want.push((format!("{name}.json"), stat, version));
        self.files.insert(format!("{name}.json"), bytes);
    }
}
enum Said {
    InForce,
    Refused(String),
    /// No answer, so nobody knows. The kernel has to serve.
    Silent(String),
}

impl EdgeProxy {
    pub fn new(s: &Settings) -> io::Result<EdgeProxy> {
        let run = s.run.join("edge");
        let (config, admin) = (run.join("config"), run.join("admin"));
        fs::create_dir_all(&config)?;
        fs::create_dir_all(&admin)?;
        let owner = Slot(SLOT).first_id() + USER;
        for d in [&config, &admin] {
            sys::chown(d, owner, owner)?;
        }
        Ok(EdgeProxy {
            config,
            admin,
            keep: s.data.join("edge"),
            ca: s.data.join("edge-ca.pem"),
            assignment: assignment(&s.envoy),
            one: Default::default(),
            wanted: Mutex::default(),
            most: s.edge_connections,
            outside: s.https_outside,
            turned_away: AtomicU64::new(0),
            coming: Mutex::default(),
            revision: AtomicU64::new(0),
            left: Mutex::default(),
            open: AtomicBool::new(false),
            needed: AtomicBool::new(false),
            asked: AtomicU64::new(0),
            answered: Mutex::new((0, Ok(()))),
            carries: Mutex::new(ProxyState { serves: false, why: "not needed".into(), at: now_ms() }),
            ways: Mutex::default(),
        })
    }
    pub fn folders(&self) -> Vec<(PathBuf, String, bool)> {
        vec![(self.config.clone(), INSIDE.into(), true), (self.admin.clone(), "/run/edge".into(), false)]
    }
    /// Reads what was in force before the restart and writes the files again, because they are in
    /// memory. Called before the copies start.
    pub async fn recover(&self, n: &Arc<Node>) {
        let mut st = self.one.lock().await;
        st.loaded = true;
        st.ports = read_json(&self.keep.join("ports")).ok().flatten().unwrap_or_default();
        match read_json::<Edge>(&self.keep.join("accepted")) {
            Ok(None) => {}
            Ok(Some(e)) => {
                self.revision.store(e.revision, Ordering::Relaxed);
                st.accepted = Some(e);
            }
            Err(e) => {
                log!("ALERT edge proxy: its last configuration cannot be read, so it stays as it is: {e}");
                st.damaged = true;
                self.needed.store(true, Ordering::Relaxed);
                let ports = read_json::<EdgePorts>(&self.keep.join("outside")).ok().flatten();
                if let Some(p) = ports {
                    match give_ports(&n.traffic, Some(p)).await {
                        Ok(()) => self.open.store(true, Ordering::Relaxed),
                        Err(e) => log!("edge proxy: {e}"),
                    }
                }
                return;
            }
        }
        let e = self.accepted(&st);
        let d = match self.draw(&mut st, &e, n) {
            Ok(d) => d,
            Err(e) => return log!("edge proxy: {e}"),
        };
        if d.proxied.is_empty() && idle(&e) {
            return;
        }
        // A proxy that went on without us keeps its work. Nothing changes for callers.
        let proxied = d.proxied.clone();
        if matches!(self.write(&mut st, n, d).await, Said::InForce) && !proxied.is_empty() {
            n.traffic.lock().unwrap().set_proxied_quietly(proxied);
            *self.carries.lock().unwrap() = ProxyState { serves: true, why: String::new(), at: now_ms() };
        }
        if let Err(e) = self.set_ports(&n.traffic, &e).await {
            log!("edge proxy: {e}");
        }
    }
    fn accepted(&self, st: &State) -> Edge {
        st.accepted.clone().unwrap_or(Edge { revision: 0, http_port: 0, https_port: 0, ..Edge::default() })
    }

    /// A new configuration from the core. An error means that the previous one is in force.
    pub async fn set(&self, n: &Arc<Node>, new: Edge) -> Result<(), Not> {
        *self.wanted.lock().unwrap() = Some(new.clone());
        let r = self.try_to(n, new.clone()).await;
        if !matches!(r, Err(Not::Yet(_))) {
            self.no_more(&new);
        }
        r
    }
    fn no_more(&self, e: &Edge) {
        let mut w = self.wanted.lock().unwrap();
        if w.as_ref() == Some(e) {
            *w = None;
        }
    }
    /// What the core had sent while the proxy was not there yet or too busy. True when it is in force now.
    async fn again(&self, n: &Arc<Node>) -> bool {
        let Some(e) = self.wanted.lock().unwrap().clone() else { return false };
        if self.admin("/ready").await.is_err() {
            return false;
        }
        let revision = e.revision;
        let r = self.try_to(n, e.clone()).await;
        if !matches!(r, Err(Not::Yet(_))) {
            self.no_more(&e);
        }
        if let Err(Not::Refused(why)) = &r {
            log!("edge proxy: refused: {why}");
            n.out.send(FromNode::EdgeRefused { revision, why: why.clone() });
        }
        r.is_ok()
    }
    async fn try_to(&self, n: &Arc<Node>, sent: Edge) -> Result<(), Not> {
        let (new, mut left) = {
            let st = self.one.lock().await;
            let (new, left) = sort_out(sent.clone(), &self.accepted(&st));
            if idle(&new) && st.accepted.is_none() && !st.damaged {
                // Nothing to serve and nothing to take back, so no proxy is needed.
                let why: Vec<String> = left.iter().map(|(r, why)| format!("{r}: {why}")).collect();
                return if why.is_empty() { Ok(()) } else { Err(Not::Refused(why.join("; "))) };
            }
            (new, left)
        };
        self.needed.store(true, Ordering::Relaxed);
        crate::public::gather(&self.keep, &new, &n.secrets).await;
        {
            // The first files, so that it can start.
            let mut st = self.one.lock().await;
            if st.files.is_empty() && !st.damaged {
                let d = self.draw(&mut st, &Edge { hosts: vec![], proofs: vec![], ..new.clone() }, n)?;
                self.put(&mut st, &d, |_| true)?;
            }
        }
        // The first start includes getting the image.
        let begin = Instant::now();
        while self.admin("/ready").await.is_err() {
            if begin.elapsed() > Duration::from_secs(60) {
                return Err(Not::Yet("the proxy is still starting".into()));
            }
            sleep(Duration::from_millis(100)).await;
        }
        let mut st = self.one.lock().await;
        if self.wanted.lock().unwrap().as_ref() != Some(&sent) {
            return Err(Not::Wanted);
        }
        let (new, said) = match self.serve(&mut st, n, &new).await {
            Said::Refused(why) if !st.damaged => self.narrow(&mut st, n, new, why, &mut left).await,
            said => (new, said),
        };
        let r = match said {
            // The kernel may take the same rules the next time.
            Said::InForce => self.set_ports(&n.traffic, &new).await.map_err(Not::Yet),
            Said::Refused(why) => Err(Not::Refused(why)),
            Said::Silent(why) => Err(Not::Yet(why)),
        };
        if let Err(why) = r {
            if st.damaged {
                return Err(why);
            }
            let back = self.accepted(&st);
            let d = self.draw(&mut st, &back, n)?;
            let _ = self.write(&mut st, n, d).await;
            return Err(why);
        }
        write_json(&self.keep.join("accepted"), &new, 0o600).map_err(|e| e.to_string())?;
        self.revision.store(new.revision, Ordering::Relaxed);
        st.accepted = Some(new);
        st.damaged = false;
        for (r, why) in &left {
            log!("ALERT edge proxy: {r} is left out, and what it served before goes on: {why}");
        }
        *self.left.lock().unwrap() = left;
        Ok(())
    }
    async fn serve(&self, st: &mut State, n: &Node, e: &Edge) -> Said {
        match self.draw(st, e, n) {
            Ok(d) => self.write(st, n, d).await,
            Err(why) => Said::Refused(why),
        }
    }
    /// All of it together was refused. Finds out by halves which hosts are the reason, so that the others come into
    /// force. When it is not a host, the answer is the one that was there.
    async fn narrow(
        &self,
        st: &mut State,
        n: &Node,
        new: Edge,
        why: String,
        left: &mut Left,
    ) -> (Edge, Said) {
        let old = self.accepted(st);
        let changed: Vec<String> =
            new.hosts.iter().filter(|h| !old.hosts.contains(h)).map(|h| h.route.clone()).collect();
        let mut out: BTreeSet<String> = changed.iter().cloned().collect();
        match self.serve(st, n, &mix(&new, &old, &out)).await {
            Said::InForce if !changed.is_empty() => {}
            Said::Silent(why) => return (new, Said::Silent(why)),
            _ => return (new, Said::Refused(why)),
        }
        let (mut groups, mut tries) = (vec![(changed, why)], 0);
        while let Some((mut group, why)) = groups.pop() {
            if group.len() == 1 || tries >= MOST_TRIES {
                left.extend(group.into_iter().map(|r| (r, why.clone())));
                continue;
            }
            for half in [group.split_off(group.len() / 2), group] {
                tries += 1;
                let less = out.iter().filter(|r| !half.contains(r)).cloned().collect();
                match self.serve(st, n, &mix(&new, &old, &less)).await {
                    Said::InForce => out = less,
                    Said::Refused(why) => groups.push((half, why)),
                    Said::Silent(why) => return (new, Said::Silent(why)),
                }
            }
        }
        let e = mix(&new, &old, &out);
        let said = self.serve(st, n, &e).await;
        (e, said)
    }
    /// Hosts that are not served as the core says.
    pub fn left(&self) -> Left {
        self.left.lock().unwrap().clone()
    }
    async fn set_ports(&self, traffic: &Arc<Mutex<Traffic>>, e: &Edge) -> Result<(), String> {
        let ports =
            (!idle(e)).then(|| EdgePorts { address: address(), http: e.http_port, https: e.https_port });
        write_json(&self.keep.join("outside"), &ports, 0o600).map_err(|e| e.to_string())?;
        give_ports(traffic, ports).await?;
        self.open.store(ports.is_some(), Ordering::Relaxed);
        Ok(())
    }
    /// Takes over changed services and copies, and returns when Envoy uses them. Fine as well when
    /// the kernel serves instead. An error means that Envoy refused and goes on as before.
    pub async fn follow(&self, n: &Node) -> Result<(), String> {
        let mine = self.asked.fetch_add(1, Ordering::SeqCst) + 1;
        let mut st = self.one.lock().await;
        {
            // Whoever had the lock has looked after this call was made.
            let last = self.answered.lock().unwrap();
            if last.0 >= mine {
                return last.1.clone();
            }
        }
        if !st.loaded {
            return Ok(());
        }
        let covers = self.asked.load(Ordering::SeqCst);
        let r = self.bring(&mut st, n, false).await;
        *self.answered.lock().unwrap() = (covers, r.clone());
        r
    }
    async fn bring(&self, st: &mut State, n: &Node, turn_on: bool) -> Result<(), String> {
        if st.damaged {
            return Ok(());
        }
        let e = self.accepted(st);
        let d = self.draw(st, &e, n)?;
        if !d.proxied.is_empty() {
            self.needed.store(true, Ordering::Relaxed);
        }
        if !self.needed.load(Ordering::Relaxed) {
            return Ok(());
        }
        let proxied = d.proxied.clone();
        let on = turn_on || self.carries.lock().unwrap().serves;
        match self.write(st, n, d).await {
            Said::InForce if on => {
                lead(n, proxied).await?;
                self.say(n, true, "");
                Ok(())
            }
            Said::InForce => Ok(()),
            Said::Silent(why) => {
                if on {
                    lead(n, Proxied::new()).await?;
                    self.say(n, false, &why);
                }
                Ok(())
            }
            Said::Refused(why) => Err(why),
        }
    }
    fn say(&self, n: &Node, serves: bool, why: &str) {
        let mut c = self.carries.lock().unwrap();
        if c.serves != serves || c.why != why {
            log!("proxy: {}", if serves { "serves calls between programs" } else { why });
            *c = ProxyState { serves, why: why.into(), at: now_ms() };
            n.out.send(FromNode::Proxy(c.clone()));
        }
    }
    pub fn state(&self) -> ProxyState {
        self.carries.lock().unwrap().clone()
    }
    /// Whether callers from outside get an answer here.
    pub async fn serves_callers(&self) -> Result<(), String> {
        if !self.open.load(Ordering::Relaxed) {
            return Err("there is no route to serve".into());
        }
        self.admin("/ready").await.map(drop).map_err(|e| format!("the proxy does not answer: {e}"))
    }
    /// Looks at the proxy all the time. If it does not answer, the kernel takes over.
    pub async fn watch(&self, n: Arc<Node>) {
        let (mut failed, mut healthy_since, mut broke) = (0, None, false);
        loop {
            sleep(Duration::from_millis(250)).await;
            if !self.needed.load(Ordering::Relaxed) {
                continue;
            }
            let old = n.other_proxies(&self.assignment.copy);
            let here = n.images.ready(&self.assignment.containers[0].image).is_some();
            if !old.is_empty() && !here {
                // The old one works on until everything for the new one is here. That may take minutes, or
                // never happen when the registry is away.
                self.fetch(&n);
            } else if !old.is_empty() {
                // Only one can have the address. The kernel serves meanwhile.
                if let Err(e) = lead(&n, Proxied::new()).await {
                    log!("proxy: {e}");
                    continue;
                }
                self.say(&n, false, "Envoy is replaced");
                for c in old {
                    n.stop(c, "another proxy takes its place".into()).await;
                }
                sleep(Duration::from_secs(1)).await;
                continue;
            } else {
                n.assign(self.assignment.clone()).await;
            }
            if self.admin("/ready").await.is_ok() {
                let since = *healthy_since.get_or_insert_with(Instant::now);
                // One that falls over again and again answers in between.
                if since.elapsed() > STEADY {
                    failed = 0;
                }
                if !self.state().serves && (!broke || since.elapsed() > PROBATION) {
                    let mut st = self.one.lock().await;
                    if let Err(why) = self.bring(&mut st, &n, true).await {
                        self.say(&n, false, &format!("refused: {why}"));
                        drop(st);
                        sleep(Duration::from_secs(5)).await;
                    }
                }
                continue;
            }
            failed += 1;
            healthy_since = None;
            if failed < 2 {
                continue;
            }
            if self.state().serves {
                broke = true;
                let why = "Envoy does not answer, the kernel leads connections until it is healthy again";
                // Not behind the lock: whoever has it waits for the same proxy.
                match lead(&n, Proxied::new()).await {
                    Ok(()) => self.say(&n, false, why),
                    Err(e) => log!("proxy: {e}"),
                }
            } else if !broke {
                self.say(&n, false, "Envoy is starting");
            }
        }
    }
    fn fetch(&self, n: &Arc<Node>) {
        let mut coming = self.coming.lock().unwrap();
        if coming.as_ref().is_some_and(|t| !t.is_finished()) {
            return;
        }
        let (n, image) = (n.clone(), self.assignment.containers[0].image.clone());
        *coming = Some(tokio::spawn(async move {
            if let Err((_, why)) = n.images.get(&image, None).await {
                log!("proxy: the old one goes on, because the new one cannot be fetched: {why}");
                sleep(Duration::from_secs(30)).await;
            }
        }));
    }
    /// A full house looks healthy from inside, so somebody has to say it.
    async fn count_turned_away(&self) {
        let Ok(t) = self.admin("/stats?filter=downstream_cx_overflow").await else { return };
        let all = t.lines().filter_map(|l| l.rsplit_once(": ")?.1.trim().parse::<u64>().ok()).sum();
        let before = self.turned_away.swap(all, Ordering::Relaxed);
        if all > before {
            log!(
                "ALERT the proxy turned away {} connections from outside, because {} are open at a port. \
                 `edgeConnections` in node.yaml permits more",
                all - before,
                self.most
            );
        }
    }
    pub fn revision(&self) -> u64 {
        self.revision.load(Ordering::Relaxed)
    }
    /// True when a configuration is in force now that was not before.
    pub async fn look_after(&self, n: &Arc<Node>) -> bool {
        let new = self.again(n).await;
        let accepted = self.one.lock().await.accepted.clone();
        if let Some(e) = accepted {
            crate::public::gather(&self.keep, &e, &n.secrets).await;
        }
        // Certificates that get old are made again, and clusters that rested long enough go.
        if let Err(e) = self.follow(n).await {
            log!("proxy: {e}");
        }
        if self.needed.load(Ordering::Relaxed) && !n.load_kept(&self.assignment.copy).is_some_and(|k| k.ready)
        {
            log!("proxy: not ready");
        }
        if self.needed.load(Ordering::Relaxed) {
            self.count_turned_away().await;
        }
        new
    }

    /// What the proxy has counted for each address. `None` while nothing needs it.
    pub async fn counters(&self) -> Option<String> {
        if !self.needed.load(Ordering::Relaxed) {
            return None;
        }
        self.admin("/clusters").await.ok()
    }
    /// What it has counted for each cluster, and for how long it runs, in seconds.
    pub async fn counts(&self) -> Result<(BTreeMap<String, HttpCounts>, u64), String> {
        if !self.needed.load(Ordering::Relaxed) {
            return Err("the proxy has not been needed yet".into());
        }
        let no = |e: io::Error| format!("the proxy gives no numbers: {e}");
        let up = self.admin("/stats?filter=%5Eserver.uptime%24").await.map_err(no)?;
        let up = up.trim().strip_prefix("server.uptime: ").and_then(|n| n.parse().ok());
        let mut c = mesh::counts(&self.admin("/stats/prometheus?filter=%5Ekerm%5C.").await.map_err(no)?);
        for (name, n) in mesh::active(&self.admin("/stats?filter=upstream_rq_active").await.map_err(no)?) {
            c.entry(name).or_default().active = n;
        }
        Ok((c, up.ok_or("the proxy does not say how long it runs")?))
    }
    async fn admin(&self, path: &str) -> io::Result<String> {
        let ask = async {
            let mut s = UnixStream::connect(self.admin.join("admin.sock")).await?;
            s.write_all(format!("GET {path} HTTP/1.1\r\nHost: edge\r\nConnection: close\r\n\r\n").as_bytes())
                .await?;
            let mut t = Vec::new();
            s.read_to_end(&mut t).await?;
            Ok::<_, io::Error>(t)
        };
        body(&tokio::time::timeout(Duration::from_secs(1), ask).await??)
            .ok_or_else(|| io::Error::other("the proxy gave no readable answer"))
    }

    // ---- what it should have ----

    fn draw(&self, st: &mut State, e: &Edge, n: &Node) -> Result<Drawing, String> {
        let mut d = Drawing::default();
        d.files.insert("envoy.json".into(), bootstrap(self.most).to_string().into_bytes());
        let (mut ports, mut listeners, mut names) = (BTreeMap::new(), vec![], BTreeMap::new());
        {
            let t = n.traffic.lock().unwrap();
            let routed: BTreeSet<(&Id, u16)> =
                e.hosts.iter().flat_map(|h| &h.rules).map(|r| (&r.service, r.port)).collect();
            for s in t.services() {
                for (i, p) in s.ports.iter().enumerate().filter(|p| !p.1.udp) {
                    let ours = mesh::is_ours(s, i);
                    if ours || routed.contains(&(&s.id, p.port)) {
                        let grpc = p.protocol == "grpc";
                        let shares = t.shares(s, i);
                        let one = Port { service: s.id.clone(), port: p.port, grpc, shares };
                        if ours {
                            names.insert(one.key(), s.names.first().cloned().unwrap_or_default());
                            listeners.push(one.key());
                        }
                        ports.insert(one.key(), one);
                    }
                }
            }
        }
        // Clusters and who is in them.
        let mut clusters: BTreeSet<String> = BTreeSet::new();
        for p in ports.values() {
            for s in &p.shares {
                let c = p.cluster(&s.version);
                d.put(&c, format!("cluster.{c}"), mesh::endpoints(&c, &s.copies));
                d.ways.insert(c.clone(), (p.service.clone(), p.port, s.version.clone()));
                clusters.insert(c);
            }
        }
        let now = now_ms();
        st.resting.retain(|c, since| !clusters.contains(c) && now.abs_diff(*since) < REST_MS);
        let before: Vec<String> = self.ways.lock().unwrap().keys().cloned().collect();
        for c in before.into_iter().filter(|c| !clusters.contains(c)) {
            if st.files.contains_key(&format!("{c}.json")) {
                st.resting.entry(c).or_insert(now);
            }
        }
        for c in st.resting.keys() {
            d.put(c, format!("cluster.{c}"), mesh::endpoints(c, &[]));
            d.resting.insert(format!("{c}.json"));
            clusters.insert(c.clone());
        }
        let cds = clusters.iter().map(|c| mesh::cluster(c));
        let cds = cds.chain(e.tracing.iter().map(mesh::spans_cluster)).collect();
        d.put("cds", "cluster_manager.cds".into(), Value::Array(cds));
        // Routes and listeners of services.
        self.give_ports(st, &listeners)?;
        let mut all = Vec::new();
        for (k, p) in ports.iter().filter(|p| listeners.contains(p.0)) {
            let (table, at) = (format!("r-{k}"), st.ports[k]);
            d.put(&table, format!("http.{table}.rds.{table}"), mesh::route_table(&table, &mesh::routes(p)));
            let spans = e.tracing.as_ref().map(|t| (t, n.s.name.as_str(), names[k].as_str()));
            all.push(mesh::listener(p, at, spans));
            d.proxied.insert((p.service.clone(), p.port), at);
        }
        // Routes from outside.
        let mut certificates = Vec::new();
        for h in &e.hosts {
            let (mut chains, mut rest) = (vec![], h.hosts.clone());
            for c in &h.certificates {
                // Better one of ours than nobody who answers.
                if let Some(one) = crate::public::best(&self.keep, &n.secrets, c) {
                    rest.retain(|h| !c.hosts.contains(h));
                    chains.push((c.hosts.clone(), one));
                }
            }
            if !rest.is_empty() {
                let one = self.certificate(&rest)?;
                chains.push((rest, one));
            }
            let mut names = vec![];
            for (hosts, (name, cert, key)) in chains {
                d.files.insert(format!("{name}.crt"), cert);
                d.files.insert(format!("{name}.key"), key);
                names.push((hosts, name));
            }
            certificates.push(names);
        }
        for (table, hosts) in tables(e, &ports, self.outside) {
            let stat = if table == PLAIN { "http" } else { "https" };
            d.put(&table, format!("http.{stat}.rds.{table}"), mesh::route_table(&table, &hosts));
        }
        all.extend(edge_listeners(e, &certificates, &n.s.name));
        d.put("lds", "listener_manager.lds".into(), Value::Array(all));
        self.tell_roots(e);
        Ok(d)
    }
    fn give_ports(&self, st: &mut State, keys: &[String]) -> Result<(), String> {
        let before = st.ports.clone();
        st.ports.retain(|k, _| keys.contains(k));
        for k in keys {
            if st.ports.contains_key(k) {
                continue;
            }
            let used: BTreeSet<u16> = st.ports.values().chain(before.values()).copied().collect();
            // One after the other, so that a port rests as long as possible.
            let last = st.last_port.max(before.values().copied().max().unwrap_or(0)).max(mesh::FIRST_PORT);
            let free =
                (last + 1..=mesh::LAST_PORT).chain(mesh::FIRST_PORT..=last).find(|p| !used.contains(p));
            st.last_port = free.ok_or("the proxy has no port left for another service")?;
            st.ports.insert(k.clone(), st.last_port);
        }
        if st.ports != before {
            write_json(&self.keep.join("ports"), &st.ports, 0o600).map_err(|e| e.to_string())?;
        }
        Ok(())
    }

    /// Writes the files that changed and that `which` names.
    fn put(&self, st: &mut State, d: &Drawing, which: impl Fn(&str) -> bool) -> Result<bool, String> {
        let owner = Slot(SLOT).first_id() + USER;
        let mut changed = false;
        for (n, b) in d.files.iter().filter(|f| which(f.0)) {
            if st.files.get(n) == Some(b) {
                continue;
            }
            // Prepared elsewhere, so that Envoy only ever sees the finished file appear.
            let tmp = self.admin.parent().unwrap_or(&self.admin).join("new");
            fs::write(&tmp, b)
                .and_then(|()| fs::set_permissions(&tmp, std::os::unix::fs::PermissionsExt::from_mode(0o400)))
                .and_then(|()| sys::chown(&tmp, owner, owner))
                .and_then(|()| fs::rename(&tmp, self.config.join(n)))
                .map_err(|e| format!("cannot write {n}: {e}"))?;
            st.files.insert(n.clone(), b.clone());
            changed = true;
        }
        Ok(changed)
    }
    /// Copies first, then clusters, then the routes that name them, then listeners. Reads back, and
    /// last takes the copies out of clusters that no route names any more.
    async fn write(&self, st: &mut State, n: &Node, d: Drawing) -> Said {
        let up = self.statistics().await.ok();
        let rejected = up.as_ref().map(|t| rejections(t));
        let (before, since) = (st.files.clone(), timestamp());
        let until = |last: Turn| {
            let mut w = d.want.clone();
            w.retain(|w| d.turn(&w.0) <= last);
            w
        };
        let steps = async {
            self.put(st, &d, |f| d.turn(f) == Turn::Copies)?;
            if self.put(st, &d, |f| d.turn(f) == Turn::Clusters)? && up.is_some() {
                // A route must not lead to a cluster before its copies are known there. A proxy that
                // refuses says so below, with all the rest.
                let _ = self.confirm(&until(Turn::Clusters), None, &since, Duration::from_secs(2)).await;
            }
            self.put(st, &d, |f| d.turn(f) == Turn::Routes)?;
            self.put(st, &d, |f| d.turn(f) == Turn::Listeners)
        };
        if let Err(e) = steps.await {
            return Said::Refused(e);
        }
        *self.ways.lock().unwrap() = {
            let resting = st.resting.keys();
            let mut old = self.ways.lock().unwrap().clone();
            old.retain(|c, _| resting.clone().any(|r| r == c));
            old.extend(d.ways.clone());
            old
        };
        let said = match up {
            None => Said::Silent("Envoy does not run".into()),
            Some(_) => self.confirm(&until(Turn::Listeners), rejected, &since, CONFIRM).await,
        };
        // Only now: as long as a route led there, a request would have found nobody.
        let said = match said {
            Said::Refused(why) => Said::Refused(why),
            said => match (self.put(st, &d, |f| d.turn(f) == Turn::Empty), &said) {
                (Err(e), _) => Said::Refused(e),
                (Ok(true), Said::InForce) => self.confirm(&d.want, rejected, &since, CONFIRM).await,
                _ => said,
            },
        };
        if let Said::Refused(mut why) = said {
            // Not every kind of file has its reason in the dump. The log has it, and we may read it a moment later.
            for _ in 0..20 {
                if !why.is_empty() {
                    break;
                }
                match reason(&n.output(&self.assignment.copy, "main", 1000), &since) {
                    Some(r) => why = format!("Envoy refused it: {r}"),
                    None => sleep(Duration::from_millis(50)).await,
                }
            }
            // What it did not take is put back, so that it also starts again with what works.
            let now = self.statistics().await.unwrap_or_default();
            for (f, stat, version) in &d.want {
                if let Some(b) = before.get(f).filter(|_| !uses(&now, stat, version)) {
                    let old = Drawing { files: [(f.clone(), b.clone())].into(), ..Default::default() };
                    let _ = self.put(st, &old, |_| true);
                }
            }
            let none = "Envoy refused it, and does not say why".into();
            return Said::Refused(if why.is_empty() { none } else { why });
        }
        for f in fs::read_dir(&self.config).into_iter().flatten().flatten() {
            let name = f.file_name().to_string_lossy().into_owned();
            if !d.files.contains_key(&name) {
                let _ = fs::remove_file(f.path());
                st.files.remove(&name);
            }
        }
        said
    }
    async fn statistics(&self) -> io::Result<String> {
        self.admin("/stats?filter=version_text%7Cupdate_rejected").await
    }
    /// Waits until Envoy says that it uses all of this, or that it refused some of it.
    async fn confirm(
        &self,
        want: &[(String, String, String)],
        rejected: Option<u64>,
        since: &str,
        limit: Duration,
    ) -> Said {
        let begin = Instant::now();
        loop {
            let t = match self.statistics().await {
                Ok(t) => t,
                Err(e) => return Said::Silent(format!("Envoy does not answer: {e}")),
            };
            let lacks = want.iter().find(|w| !uses(&t, &w.1, &w.2));
            let Some(lacks) = lacks else {
                // Its main thread has it. The others get it through their queues, within a moment.
                sleep(Duration::from_millis(20)).await;
                return Said::InForce;
            };
            if rejected.is_some_and(|r| rejections(&t) > r) {
                let dump = self.admin("/config_dump").await.unwrap_or_default();
                return Said::Refused(refusal(&dump, since).unwrap_or_default());
            }
            if begin.elapsed() > limit {
                return Said::Silent(format!(
                    "Envoy did not confirm {} within {} s",
                    lacks.0,
                    limit.as_secs()
                ));
            }
            sleep(Duration::from_millis(10)).await;
        }
    }

    // ---- certificates ----

    /// What somebody has to trust who calls a page of this machine: the authorities of the installation, then its
    /// own, if it has signed anything.
    fn tell_roots(&self, e: &Edge) {
        if let Err(why) = own_root(&self.keep, &self.ca).and_then(|own| {
            let all = format!("{}{own}", e.roots);
            if all.is_empty() || fs::read_to_string(&self.ca).ok().as_ref() == Some(&all) {
                return Ok(());
            }
            write_file(&self.ca, all.as_bytes(), 0o644)
        }) {
            log!("proxy: {}: {why}", self.ca.display());
        }
    }
    /// Name, certificate and key for these hosts, kept on disk and made again after 60 days.
    fn certificate(&self, hosts: &[String]) -> Result<(String, Vec<u8>, Vec<u8>), String> {
        let id = &hex(&Sha256::digest(hosts.join(" ")))[..16];
        let (c, k) = (self.keep.join(format!("{id}.crt")), self.keep.join(format!("{id}.key")));
        let age = fs::metadata(&c).and_then(|m| m.modified()).ok().and_then(|t| t.elapsed().ok());
        if age.is_none_or(|a| a > Duration::from_secs(60 * 86_400)) || !k.exists() {
            let (cert, key) =
                self.sign(hosts).map_err(|e| format!("certificate for {}: {e}", hosts.join(", ")))?;
            write_file(&k, key.as_bytes(), 0o600).map_err(|e| e.to_string())?;
            write_file(&c, cert.as_bytes(), 0o600).map_err(|e| e.to_string())?;
        }
        let (cert, key) =
            (fs::read(&c).map_err(|e| e.to_string())?, fs::read(&k).map_err(|e| e.to_string())?);
        // Envoy reads the files once, so another content needs another name.
        Ok((format!("cert-{}", &hex(&Sha256::digest(&cert))[..16]), cert, key))
    }
    fn sign(&self, hosts: &[String]) -> Result<(String, String), Box<dyn std::error::Error>> {
        use rcgen::{CertificateParams, DnType, IsCa, Issuer, KeyPair, KeyUsagePurpose};
        use time::{Duration as Days, OffsetDateTime};
        let now = OffsetDateTime::now_utc();
        let key_file = self.keep.join("ca.key");
        let mut p = CertificateParams::default();
        p.distinguished_name.push(DnType::CommonName, "kermanich local CA");
        p.is_ca = IsCa::Ca(rcgen::BasicConstraints::Constrained(0));
        p.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        p.not_before = now - Days::days(1);
        p.not_after = now + Days::days(3650);
        let key = if key_file.exists() {
            KeyPair::from_pem(&fs::read_to_string(&key_file)?)?
        } else {
            let k = KeyPair::generate()?;
            write_file(&key_file, k.serialize_pem().as_bytes(), 0o600)?;
            k
        };
        let own = self.keep.join("ca.crt");
        if own_root(&self.keep, &self.ca)?.is_empty() {
            // The same key and name as before, so whoever trusts an older copy of it goes on.
            write_file(&own, p.self_signed(&key)?.pem().as_bytes(), 0o600)?;
        }
        let ca = Issuer::new(p, key);
        let mut leaf = CertificateParams::new(hosts.to_vec())?;
        leaf.distinguished_name.push(DnType::CommonName, hosts.first().map_or("", |h| h.as_str()));
        leaf.use_authority_key_identifier_extension = true;
        leaf.not_before = now - Days::days(1);
        leaf.not_after = now + Days::days(90);
        let key = KeyPair::generate()?;
        Ok((leaf.signed_by(&key, &ca)?.pem(), key.serialize_pem()))
    }
}

/// The root of this machine alone, or nothing if it has not signed yet. Releases before the common root had it only in
/// the file for people. It is taken from there once, before that file gets the common one: pages from before are
/// signed by it, and after the way back to such a release all of them are.
fn own_root(keep: &Path, people: &Path) -> io::Result<String> {
    let own = keep.join("ca.crt");
    match fs::read_to_string(&own) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        r => return r,
    }
    if !keep.join("ca.key").exists() {
        return Ok(String::new());
    }
    match fs::read_to_string(people) {
        Ok(root) => {
            write_file(&own, root.as_bytes(), 0o600)?;
            Ok(root)
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(String::new()),
        Err(e) => Err(e),
    }
}

fn assignment(image: &str) -> Assignment {
    let check = Check {
        probe: Probe::Tcp { port: HTTP },
        every_ms: 1000,
        timeout_ms: 1000,
        failures: 3,
        within_ms: 300_000,
    };
    let main = Container {
        name: "main".into(),
        role: Role::Main,
        after: vec![],
        image: image.into(),
        command: Some(
            ["envoy", "-c", "/etc/edge/envoy.json", "--log-level", "warn"].map(String::from).into(),
        ),
        args: None,
        workdir: None,
        user: Some((USER, USER)),
        env: vec![],
        files: vec![],
        ports: vec![],
        scratch: vec![],
        cpu_milli: 500,
        cpu_max_milli: None,
        memory_bytes: 768 << 20,
        processes: 256,
        started: Some(check.clone()),
        ready: Some(check),
        stuck: None,
        stop_signal: None,
        relax: vec![crate::bundle::CALLERS.into()],
    };
    let mut a = Assignment {
        copy: Id::from_parts(0, 0),
        revision: 1,
        workload: "System/edge".into(),
        workload_id: Id::from_parts(0, 0),
        namespace_path: "/".into(),
        version: image.into(),
        restart: Restart::Always,
        containers: vec![main],
        volumes: vec![],
        shared: vec![],
        secrets: vec![],
        search_domain: "internal".into(),
        grace_seconds: 10,
        needs: vec![],
        name: None,
        lasting_address: None,
        host: None,
        certificate: false,
        tokens: vec![],
        logins: vec![],
    };
    let all = Sha256::digest(kermanich_proto::wire::encode(&a).expect("an assignment can be written"));
    a.copy = Id::from_parts(0, u128::from_be_bytes(all[..16].try_into().expect("16 bytes")) >> 48);
    a
}
/// Changes which services the kernel leads to the proxy.
async fn lead(n: &Node, p: Proxied) -> Result<(), String> {
    let t = n.traffic.clone();
    sys::blocking(move || {
        let none = p.is_empty();
        t.lock().unwrap().set_proxied(p)?;
        if none {
            net::forget_refused(address());
        }
        Ok(())
    })
    .await
}
async fn give_ports(traffic: &Arc<Mutex<Traffic>>, ports: Option<EdgePorts>) -> Result<(), String> {
    let t = traffic.clone();
    sys::blocking(move || t.lock().unwrap().set_edge(ports)).await
}
/// Nothing to serve to the outside.
fn idle(e: &Edge) -> bool {
    e.hosts.is_empty() && e.proofs.is_empty()
}
/// What Envoy would refuse, or what no caller could reach.
fn wrong(h: &EdgeHost) -> Option<String> {
    if h.hosts.is_empty() {
        return Some("it names no host".into());
    }
    if let Some(r) = h.rules.iter().find(|r| !is_path(&r.path)) {
        return Some(format!("`{}` is not a path", r.path));
    }
    let mut seen = BTreeSet::new();
    for n in &h.hosts {
        if !is_host(n) {
            return Some(format!("`{n}` is not a host name"));
        }
        if !seen.insert(n.to_ascii_lowercase()) {
            return Some(format!("it names the host `{n}` twice"));
        }
    }
    // Two chains for one name would make Envoy refuse all of it.
    let mut named = BTreeSet::new();
    let mut names = h.certificates.iter().flat_map(|c| &c.hosts);
    names
        .find(|n| !h.hosts.contains(n) || !named.insert(*n))
        .map(|n| format!("the certificate for `{n}` does not fit"))
}
/// How often `narrow` asks Envoy at most. Each takes a moment, and all others wait meanwhile.
const MOST_TRIES: usize = 40;
/// `route` of each host that is not served as the core says, and why.
pub type Left = BTreeMap<String, String>;
/// Takes out what cannot be served, so that one mistake never stops the changes of all others. What stood in its
/// place in `old` goes on, as far as nobody else has its hosts now.
fn sort_out(mut new: Edge, old: &Edge) -> (Edge, Left) {
    let mut left = Left::new();
    if let Some(Err(why)) = new.tracing.as_ref().map(Tracing::check) {
        left.insert("Telemetry".into(), format!("the place for spans {why}"));
        new.tracing.clone_from(&old.tracing);
    }
    let plain = |t: &str| {
        (1..=500).contains(&t.len()) && t.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
    };
    let named = |h: &str| is_host(h) && !h.starts_with("*.");
    new.proofs.retain(|p| {
        let good = named(&p.host) && plain(&p.token) && plain(&p.text);
        if !good {
            left.insert(format!("proof for {}", p.host.escape_default()), "it is none".into());
        }
        good
    });
    let (mut seen, mut out) = (BTreeMap::<String, String>::new(), BTreeSet::new());
    let list = new.allow.clone();
    new.hosts.retain_mut(|h| {
        // The core has done the same. This is for the day on which it makes a mistake.
        let all = h.rules.len();
        let named = |r: &EdgeRule, l: &[String]| r.namespace.as_ref().is_some_and(|n| lets_in(l, n));
        h.rules.retain(|r| list.as_ref().is_none_or(|l| named(r, l)));
        if h.rules.len() < all {
            left.insert(h.route.clone(), "the Entry does not let its namespace in".into());
            if h.rules.is_empty() {
                return false;
            }
        }
        let taken = || {
            let (n, by) = h.hosts.iter().find_map(|n| Some((n, seen.get(&n.to_ascii_lowercase())?)))?;
            Some(format!("the host `{n}` is already served by another route, {by}"))
        };
        match wrong(h).or_else(taken) {
            Some(why) => {
                left.insert(h.route.clone(), why);
                out.insert(h.route.clone());
            }
            None => seen.extend(h.hosts.iter().map(|n| (n.to_ascii_lowercase(), h.route.clone()))),
        }
        true
    });
    (mix(&new, old, &out), left)
}
/// `new`, but these `out` as `old` had them. Whatever is new has its hosts first.
fn mix(new: &Edge, old: &Edge, out: &BTreeSet<String>) -> Edge {
    let mut e = new.clone();
    e.hosts.retain(|h| !out.contains(&h.route));
    let taken: BTreeSet<String> =
        e.hosts.iter().flat_map(|h| &h.hosts).map(|n| n.to_ascii_lowercase()).collect();
    let free = |n: &String| !taken.contains(&n.to_ascii_lowercase());
    for h in old.hosts.iter().filter(|h| out.contains(&h.route)) {
        let mut h = h.clone();
        h.hosts.retain(free);
        h.certificates.iter_mut().for_each(|c| c.hosts.retain(free));
        h.certificates.retain(|c| !c.hosts.is_empty());
        h.rules.retain(|r| e.lets_in(r));
        if !h.hosts.is_empty() && !h.rules.is_empty() {
            e.hosts.push(h);
        }
    }
    e
}
/// Body of a complete answer with code 200, also when it came in chunks.
fn body(answer: &[u8]) -> Option<String> {
    let end = answer.windows(4).position(|w| w == b"\r\n\r\n")?;
    let head = String::from_utf8_lossy(&answer[..end]).to_ascii_lowercase();
    let mut rest = &answer[end + 4..];
    if head.split(' ').nth(1) != Some("200") {
        return None;
    }
    if !head.contains("transfer-encoding: chunked") {
        return Some(String::from_utf8_lossy(rest).into_owned());
    }
    let mut out = Vec::new();
    loop {
        let n = rest.windows(2).position(|w| w == b"\r\n")?;
        let size = usize::from_str_radix(std::str::from_utf8(&rest[..n]).ok()?.trim(), 16).ok()?;
        rest = &rest[n + 2..];
        if size == 0 {
            return Some(String::from_utf8_lossy(&out).into_owned());
        }
        out.extend_from_slice(rest.get(..size)?);
        rest = rest.get(size + 2..)?;
    }
}
/// Whether Envoy's statistics name this version as the one in use.
fn uses(stats: &str, what: &str, version: &str) -> bool {
    let name = format!("{what}.version_text: \"");
    stats.lines().any(|l| l.strip_prefix(&name).and_then(|v| v.strip_suffix('"')) == Some(version))
}
fn rejections(stats: &str) -> u64 {
    let n = |l: &str| l.split_once(".update_rejected: ")?.1.trim().parse::<u64>().ok();
    stats.lines().filter_map(n).sum()
}
/// Now, as Envoy writes it, without the `Z`. Such texts sort by time.
fn timestamp() -> String {
    let t = time::OffsetDateTime::now_utc();
    let (h, m, s, ms) = t.time().as_hms_milli();
    format!("{}T{h:02}:{m:02}:{s:02}.{ms:03}", t.date())
}
/// The reasons in `/config_dump` for everything that was refused since then. For files Envoy does
/// not say which version it refused, only when.
fn refusal(dump: &str, since: &str) -> Option<String> {
    fn find(v: &Value, since: &str, out: &mut Vec<String>) {
        match v {
            Value::Object(m) => {
                if let Some(e) = m.get("error_state")
                    && e.get("last_update_attempt")
                        .and_then(Value::as_str)
                        .is_some_and(|t| t.trim_end_matches('Z') >= since)
                {
                    out.extend(e.get("details").and_then(Value::as_str).map(str::to_owned));
                }
                m.values().for_each(|v| find(v, since, out));
            }
            Value::Array(l) => l.iter().for_each(|v| find(v, since, out)),
            _ => {}
        }
    }
    let mut out = Vec::new();
    find(&serde_json::from_str(dump).ok()?, since, &mut out);
    // Envoy prints the whole configuration first and the reason last.
    out.iter_mut()
        .for_each(|t| *t = t.split_once(": Proto constraint").map_or(t.clone(), |p| p.1.trim().to_owned()));
    (!out.is_empty()).then(|| out.join("; "))
}
/// The last reason in the log since then. One entry has many lines: the whole configuration, and the reason at the end.
fn reason(log: &str, since: &str) -> Option<String> {
    let mut entries: Vec<String> = vec![];
    for l in log.lines() {
        match entries.last_mut() {
            Some(e) if !l.starts_with("[20") => {
                e.push('\n');
                e.push_str(l);
            }
            _ => entries.push(l.into()),
        }
    }
    let after = |e: &&String| e.get(1..24).is_some_and(|t| t.replace(' ', "T").as_str() >= since);
    let last = entries.iter().rev().filter(after).find_map(|e| Some(e.split_once("rejected: ")?.1))?;
    let short = last.rsplit_once(": Proto constraint validation failed ").map_or(last, |p| p.1);
    let short = short.trim();
    let short = short.strip_prefix('(').and_then(|s| s.strip_suffix(')')).unwrap_or(short);
    Some(short.lines().next().unwrap_or_default().chars().take(500).collect())
}

fn bootstrap(most: u32) -> Value {
    json!({
        "node": {"id": "edge", "cluster": "edge"},
        "admin": {"address": {"pipe": {"path": "/run/edge/admin.sock", "mode": 384}}},
        "dynamic_resources": {"lds_config": mesh::source("lds"), "cds_config": mesh::source("cds")},
        // The two listeners for outside together may take less than half, so a flood leaves room for
        // calls between programs.
        "layered_runtime": {"layers": [{"name": "limits", "static_layer": {
            "envoy.resource_limits.listener.http.connection_limit": most,
            "envoy.resource_limits.listener.https.connection_limit": most,
        }}]},
        "overload_manager": {"resource_monitors": [{
            "name": "envoy.resource_monitors.global_downstream_max_connections",
            "typed_config": {
                "@type": "type.googleapis.com/envoy.extensions.resource_monitors.downstream_connections.v3.DownstreamConnectionsConfig",
                "max_active_downstream_connections": most.saturating_mul(2) + 12000
            }
        }]},
    })
}
fn routes(h: &EdgeHost, ports: &BTreeMap<String, Port>) -> Value {
    let mut rules: Vec<&EdgeRule> = h.rules.iter().collect();
    // An exact path wins over a prefix, a longer prefix over a shorter one.
    rules.sort_by_key(|r| (r.path.ends_with('/'), std::cmp::Reverse(r.path.len())));
    let both = |r: &&EdgeRule| {
        let m = match r.path.strip_suffix('/') {
            Some("") => json!({"prefix": "/"}),
            Some(p) => json!({"path_separated_prefix": p}),
            None => json!({"path": r.path}),
        };
        let nobody = Port { service: r.service.clone(), port: r.port, grpc: false, shares: vec![] };
        let to = ports.get(&nobody.key()).unwrap_or(&nobody);
        let timeout = format!("{}.{:03}s", r.timeout_ms / 1000, r.timeout_ms % 1000);
        mesh::both_ways(&m, &to.to(json!({"timeout": timeout})))
    };
    Value::Array(rules.iter().flat_map(both).collect())
}
/// Name of the route table for requests without TLS. Each host with TLS has its own.
const PLAIN: &str = "e-http";
fn table(h: &EdgeHost) -> String {
    format!("e-{}", &hex(&Sha256::digest(h.hosts.join(" ")))[..16])
}
fn tables(e: &Edge, ports: &BTreeMap<String, Port>, outside: Option<u16>) -> Vec<(String, Value)> {
    let https = outside.unwrap_or(e.https_port);
    let plain = |h: &EdgeHost| {
        let routes = match h.http {
            HttpMode::Redirect => {
                let mut to = json!({"https_redirect": true});
                if https != 443 {
                    to["port_redirect"] = https.into();
                }
                json!([{"match": {"prefix": "/"}, "redirect": to}])
            }
            _ => routes(h, ports),
        };
        json!({"name": h.route, "domains": h.hosts, "routes": routes})
    };
    let mut served: Vec<Value> = e.hosts.iter().filter(|h| h.http != HttpMode::Off).map(plain).collect();
    for p in &e.proofs {
        prove(&mut served, p);
    }
    let secure =
        |h: &EdgeHost| (table(h), json!([{"name": h.route, "domains": h.hosts, "routes": routes(h, ports)}]));
    std::iter::once((PLAIN.into(), Value::Array(served))).chain(e.hosts.iter().map(secure)).collect()
}
/// Puts the answer for an authority before everything else that port 80 says for this name.
fn prove(served: &mut Vec<Value>, p: &EdgeProof) {
    let answer = json!({
        "match": {"path": p.path()},
        "direct_response": {"status": 200, "body": {"inline_string": p.text}},
    });
    let host = p.host.to_ascii_lowercase();
    // How well a domain fits, as Envoy sees it: the name itself, then the longest `*.`.
    let fits = |v: &Value| {
        let all = v["domains"].as_array().into_iter().flatten().filter_map(Value::as_str);
        let one = |d: &str| {
            let d = d.to_ascii_lowercase();
            match d.strip_prefix('*') {
                Some(end) => host.ends_with(end).then_some(end.len()),
                None => (d == host).then_some(usize::MAX),
            }
        };
        all.filter_map(one).max()
    };
    let best = served.iter().enumerate().filter_map(|(i, v)| Some((fits(v)?, i))).max();
    let mut routes = vec![answer];
    match best {
        Some((usize::MAX, i)) => {
            if let Some(r) = served[i]["routes"].as_array_mut() {
                r.splice(0..0, routes);
            }
            return;
        }
        // A host of its own takes every request from the one with the `*.`, so it has to answer the same.
        Some((_, i)) => routes.extend(served[i]["routes"].as_array().cloned().unwrap_or_default()),
        None => {}
    }
    served.push(json!({"name": format!("proof-{host}"), "domains": [host], "routes": routes}));
}
fn manager(table: &str, https: bool) -> Value {
    let stat = if https { "https" } else { "http" };
    let more = json!({
        "stat_prefix": stat,
        "use_remote_address": true,
        "strip_any_host_port": true,
        "normalize_path": true,
        "merge_slashes": true,
        "path_with_escaped_slashes_action": "REJECT_REQUEST",
        "server_name": "kermanich",
        "common_http_protocol_options": {"idle_timeout": "60s", "headers_with_underscores_action": "REJECT_REQUEST"},
        "request_headers_timeout": "10s",
        "upgrade_configs": [{"upgrade_type": "websocket"}],
        "codec_type": if https { "AUTO" } else { "HTTP1" },
    });
    mesh::manager(table, true, more)
}
/// `certificates`: for each route its hosts and the name of the certificate for them.
fn edge_listeners(e: &Edge, certificates: &[Vec<(Vec<String>, String)>], node: &str) -> Vec<Value> {
    let manager = |table: &str, https: bool| {
        let mut m = manager(table, https);
        if let Some(t) = &e.tracing {
            mesh::traced(&mut m, t, node, None);
        }
        m
    };
    let chains: Vec<Value> = e
        .hosts
        .iter()
        .zip(certificates)
        .flat_map(|(h, all)| all.iter().map(move |(hosts, c)| (h, hosts, c)))
        .map(|(h, hosts, c)| {
            json!({
                "filter_chain_match": {"server_names": hosts},
                "transport_socket": {"name": "tls", "typed_config": {
                    "@type": "type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.DownstreamTlsContext",
                    "common_tls_context": {
                        "alpn_protocols": ["h2", "http/1.1"],
                        "tls_params": {"tls_minimum_protocol_version": "TLSv1_2"},
                        "tls_certificates": [{
                            "certificate_chain": {"filename": format!("{INSIDE}/{c}.crt")},
                            "private_key": {"filename": format!("{INSIDE}/{c}.key")},
                        }],
                    },
                }},
                "filters": [manager(&table(h), true)],
            })
        })
        .collect();
    let listener = |name: &str, port: u16, chains: Value, tls: bool| {
        let mut l = json!({
            "@type": "type.googleapis.com/envoy.config.listener.v3.Listener",
            "name": name,
            "address": {"socket_address": {"address": "0.0.0.0", "port_value": port}},
            "per_connection_buffer_limit_bytes": 32768,
            "filter_chains": chains,
        });
        // The same port over IPv6, on a socket of its own (`ipv4_compat` false sets `IPV6_V6ONLY`),
        // so that callers over IPv4 keep their plain addresses.
        if net::has_ipv6() {
            l["additional_addresses"] = json!([{"address": {"socket_address": {"address": "::", "port_value": port, "ipv4_compat": false}}}]);
        }
        if tls {
            l["listener_filters"] = json!([{"name": "tls", "typed_config": {
                "@type": "type.googleapis.com/envoy.extensions.filters.listener.tls_inspector.v3.TlsInspector"}}]);
        }
        l
    };
    let mut all = vec![listener("http", HTTP, json!([{"filters": [manager(PLAIN, false)]}]), false)];
    if !chains.is_empty() {
        all.push(listener("https", HTTPS, Value::Array(chains), true));
    }
    all
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(path: &str) -> EdgeRule {
        EdgeRule {
            path: path.into(),
            service: Id::from_parts(1, 1),
            port: 80,
            timeout_ms: 1500,
            namespace: None,
        }
    }
    fn host(route: &str, hosts: &[&str], rules: &[&str]) -> EdgeHost {
        EdgeHost {
            route: route.into(),
            hosts: hosts.iter().map(|h| (*h).to_string()).collect(),
            http: HttpMode::Redirect,
            rules: rules.iter().map(|p| rule(p)).collect(),
            certificates: vec![],
        }
    }
    fn edge(hosts: Vec<EdgeHost>) -> Edge {
        Edge { revision: 1, http_port: 80, https_port: 8444, hosts, tracing: None, ..Edge::default() }
    }
    #[test]
    fn the_root_from_before_an_upgrade_is_kept() {
        let d = std::env::temp_dir().join(format!("kermanich-own-root-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        let people = d.join("edge-ca.pem");
        assert_eq!(own_root(&d, &people).unwrap(), "", "it has signed nothing");
        fs::write(&people, "common").unwrap();
        assert_eq!(own_root(&d, &people).unwrap(), "", "what is there is not its own");
        // As the release before left it.
        fs::write(d.join("ca.key"), "key").unwrap();
        fs::write(&people, "machine").unwrap();
        assert_eq!(own_root(&d, &people).unwrap(), "machine");
        fs::write(&people, "common machine").unwrap();
        assert_eq!(own_root(&d, &people).unwrap(), "machine", "taken once, and never again");
        fs::remove_dir_all(&d).unwrap();
    }
    #[test]
    fn a_redirect_leads_to_the_port_that_people_can_reach() {
        let e = edge(vec![host("a", &["a.y"], &["/"])]);
        let port = |e: &Edge, outside| {
            let all = tables(e, &BTreeMap::new(), outside);
            let plain = &all.iter().find(|t| t.0 == PLAIN).unwrap().1;
            plain[0]["routes"][0]["redirect"]["port_redirect"].as_u64()
        };
        assert_eq!(port(&e, None), Some(8444));
        assert_eq!(port(&e, Some(8443)), Some(8443));
        // 443 is what everybody expects, so nothing is said.
        assert_eq!(port(&e, Some(443)), None);
        assert_eq!(port(&Edge { https_port: 443, ..e }, None), None);
    }
    #[test]
    fn one_mistake_costs_only_its_own_route() {
        let names = |e: &Edge| e.hosts.iter().map(|h| h.route.clone()).collect::<Vec<_>>();
        let none = Edge::default();
        let twice = |n: &str| EdgeCertificate {
            hosts: vec![n.into()],
            what: kermanich_proto::secrets::VersionRef {
                namespace: Id::from_parts(1, 1),
                secret: Id::from_parts(1, 2),
                version: 1,
            },
            chain: String::new(),
            holder: None,
        };
        let mut chain = host("bad", &["m.y"], &["/"]);
        chain.certificates = vec![twice("m.y"), twice("m.y")];
        let mut foreign = host("bad", &["m.y"], &["/"]);
        foreign.certificates = vec![twice("other.y")];
        for (bad, why) in [
            (host("bad", &[], &["/"]), "names no host"),
            (host("bad", &["A.y"], &["/other"]), "`A.y` is already served by another route, a"),
            (host("bad", &["m.y", "M.y"], &["/"]), "`M.y` twice"),
            (host("bad", &["m.y"], &["/ok", "wrong"]), "`wrong` is not a path"),
            (host("bad", &["m.y"], &["/a?b"]), "is not a path"),
            (host("bad", &["m.y"], &["/a#b"]), "is not a path"),
            (host("bad", &[""], &["/"]), "`` is not a host name"),
            (host("bad", &["*"], &["/"]), "is not a host name"),
            (host("bad", &["a..b"], &["/"]), "is not a host name"),
            (host("bad", &["a b"], &["/"]), "is not a host name"),
            (host("bad", &["shop_1.y"], &["/"]), "is not a host name"),
            (host("bad", &["*.*.b"], &["/"]), "is not a host name"),
            (chain, "certificate for `m.y` does not fit"),
            (foreign, "certificate for `other.y` does not fit"),
        ] {
            let new = edge(vec![host("a", &["a.y"], &["/"]), bad, host("b", &["*.b.y"], &["/"])]);
            let (e, left) = sort_out(new.clone(), &none);
            assert_eq!(names(&e), ["a", "b"], "{why}");
            assert!(left.len() == 1 && left["bad"].contains(why), "{why}: {left:?}");
            // What it served before goes on, but takes no host from anybody.
            let before = host("bad", &["old.y", "a.y"], &["/"]);
            let (e, _) = sort_out(new, &edge(vec![before]));
            assert_eq!(names(&e), ["a", "b", "bad"], "{why}");
            assert_eq!(e.hosts[2].hosts, ["old.y"]);
        }
        // Whoever is not in the list any more is not kept.
        let (e, left) =
            sort_out(edge(vec![host("a", &["a.y"], &["/"])]), &edge(vec![host("b", &["b.y"], &["/"])]));
        assert!(names(&e) == ["a"] && left.is_empty());
    }
    #[test]
    fn who_is_not_let_in_is_left_out() {
        let from = |route: &str, namespaces: &[Option<&str>]| {
            let rules = namespaces.iter().map(|n| EdgeRule { namespace: n.map(str::to_owned), ..rule("/") });
            EdgeHost { rules: rules.collect(), ..host(route, &[&format!("{route}.y")], &[]) }
        };
        let hosts = vec![
            from("a", &[Some("/shop/eu")]),
            from("b", &[Some("/shopping")]),
            from("c", &[None]),
            from("d", &[Some("/shop"), Some("/pay")]),
        ];
        let served = |allow: Option<&[&str]>| {
            let allow = allow.map(|l| l.iter().map(|a| (*a).to_owned()).collect());
            let new = Edge { allow, ..edge(hosts.clone()) };
            // It was served before the list came. That is no reason to go on.
            let (e, left) = sort_out(new, &edge(hosts.clone()));
            let all: Vec<_> = e.hosts.iter().map(|h| format!("{} {}", h.route, h.rules.len())).collect();
            (all.join(", "), left.into_keys().collect::<String>())
        };
        let is = |a: &str, b: &str| (a.to_owned(), b.to_owned());
        assert_eq!(served(None), is("a 1, b 1, c 1, d 2", ""));
        assert_eq!(served(Some(&["/shop"])), is("a 1, d 1", "bcd"));
        assert_eq!(served(Some(&["/"])), is("a 1, b 1, d 2", "c"));
        assert_eq!(served(Some(&[])), is("", "abcd"));
    }
    #[test]
    fn a_proof_comes_before_everything_and_takes_nothing_else() {
        let proof = |host: &str, token: &str| EdgeProof {
            host: host.into(),
            token: token.into(),
            text: format!("{token}.thumb"),
        };
        let mut e = edge(vec![
            host("exact", &["shop.example.com"], &["/"]),
            host("wild", &["*.example.com"], &["/", "/api/"]),
            EdgeHost { http: HttpMode::Off, ..host("off", &["quiet.example.com"], &["/"]) },
        ]);
        e.hosts[1].http = HttpMode::Serve;
        let of = |e: &Edge| match tables(e, &BTreeMap::new(), None).swap_remove(0) {
            (name, Value::Array(all)) if name == PLAIN => all,
            x => panic!("{x:?}"),
        };
        let before = of(&e);
        e.proofs = vec![
            proof("shop.example.com", "a"),
            proof("Shop.example.com", "b"),
            proof("other.example.com", "c"),
            proof("quiet.example.com", "d"),
            proof("example.net", "e"),
        ];
        assert_eq!(sort_out(e.clone(), &Edge::default()), (e.clone(), Left::new()));
        let after = of(&e);
        let named = |d: &str| after.iter().find(|v| v["domains"][0] == d).unwrap_or_else(|| panic!("{d}"));
        let routes = |d: &str| named(d)["routes"].as_array().unwrap().clone();
        let shop = routes("shop.example.com");
        assert_eq!(shop.len(), 3, "two orders for one name, and what was there");
        assert_eq!(shop[0]["match"], json!({"path": "/.well-known/acme-challenge/b"}));
        assert_eq!(shop[0]["direct_response"]["body"]["inline_string"], "b.thumb");
        assert!(shop[2]["redirect"].is_object());
        // The name goes on with what the `*.` answers.
        let wild = before[1]["routes"].as_array().unwrap();
        assert_eq!(routes("other.example.com")[1..], wild[..]);
        assert_eq!(routes("*.example.com"), *wild);
        // Nothing but the proof where port 80 is closed, and where there is no route. The first one also fits the
        // `*.`, which answers for it on port 80 already.
        assert_eq!(routes("quiet.example.com").len(), 1 + wild.len());
        assert_eq!(routes("example.net").len(), 1);
        for (host, token) in [("a b", "a"), ("a.example", "../a"), ("*.example.com", "a"), ("a.example", "")]
        {
            // Only the wrong one is left out.
            let proofs = vec![proof("example.net", "e"), proof(host, token)];
            let (kept, left) = sort_out(Edge { proofs, ..e.clone() }, &Edge::default());
            assert_eq!((kept.proofs, left.len()), (vec![proof("example.net", "e")], 1), "{host} {token}");
        }
        assert!(!idle(&Edge { hosts: vec![], ..e }));
    }
    #[test]
    fn copies_come_first_and_go_last() {
        let d = Drawing { resting: ["s-old.json".to_owned()].into(), ..Default::default() };
        let files = ["s-new.json", "cds.json", "r-1.json", "lds.json", "s-old.json"];
        assert!(files.is_sorted_by(|a, b| d.turn(a) < d.turn(b)));
        assert_eq!((d.turn("cert-1.crt"), d.turn("e-http.json")), (Turn::Copies, Turn::Routes));
    }
    #[test]
    fn exact_before_long_before_short() {
        let r = routes(&host("a", &["x"], &["/", "/api/", "/api/v2/", "/health"]), &BTreeMap::new());
        // Each comes twice: first for requests that only read.
        let m: Vec<_> = r.as_array().unwrap().iter().skip(1).step_by(2).map(|r| r["match"].clone()).collect();
        assert_eq!(
            m,
            [
                json!({"path": "/health"}),
                json!({"path_separated_prefix": "/api/v2"}),
                json!({"path_separated_prefix": "/api"}),
                json!({"prefix": "/"}),
            ]
        );
        assert_eq!(r[0]["route"]["timeout"], "1.500s");
    }
    #[test]
    fn reads_what_envoy_says() {
        let whole = b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n3\r\nabc\r\n2\r\nde\r\n0\r\n\r\n";
        assert_eq!(body(whole).as_deref(), Some("abcde"));
        assert_eq!(body(&whole[..whole.len() - 12]), None);
        assert_eq!(body(b"HTTP/1.1 426 Upgrade\r\n\r\nx"), None);
        let d = r#"{"configs":[{"dynamic_listeners":[{"name":"http","error_state":{"last_update_attempt":"2026-12-19T19:46:04.680Z","details":"no"}}]}]}"#;
        assert_eq!(refusal(d, "2026-12-19T19:46:04.679"), Some("no".into()));
        assert_eq!(refusal(d, "2026-12-19T19:46:04.681"), None);

        // Envoy 1.40, for a file with routes.
        let log = "[2026-12-19 19:46:04.500][1][warning][config] [f.cc:81] Filesystem config update rejected: old\n\
            [2026-12-19 19:46:04.680][1][warning][config] [f.cc:81] Filesystem config update rejected: name: \"r\"\n\
            virtual_hosts {\n  name: \"a\"\n}\n: Proto constraint validation failed (Route.Prefix: no match)\n\
            [2026-12-19 19:46:04.700][1][warning][main] something else";
        assert_eq!(reason(log, "2026-12-19T19:46:04.679").as_deref(), Some("Route.Prefix: no match"));
        assert_eq!(reason(log, "2026-12-19T19:46:04.681"), None);
        assert_eq!(
            reason(log.split_once('\n').unwrap().0, "2026-12-19T00:00:00.000").as_deref(),
            Some("old")
        );
        assert!(timestamp().as_str() > "2026-01-01T" && timestamp().len() == 23);
        assert!(uses("a.version_text: \"12\"\n", "a", "12") && !uses("a.version_text: \"123\"\n", "a", "12"));
        assert_eq!(rejections("a.update_rejected: 2\nb.update_rejected: 1\na.version_text: \"x\"\n"), 3);
    }
}
