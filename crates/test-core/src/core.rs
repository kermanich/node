//! Plays the core and the courier for one node: keeps what is wanted, replays it after each
//! connection, and remembers what the node says.
use hpke::{
    Deserializable, Serializable, aead::ChaCha20Poly1305, kdf::HkdfSha256, kem::X25519HkdfSha256 as Kem,
};
use kermanich_model::Id;
use kermanich_proto::{
    Fault,
    network::{List, NetworkState},
    node::*,
    secrets::{Certificate as Issued, Hidden, Opened, Reply, Request, Sealed, Token, VersionRef},
    wire::{self, Link},
};
use std::{
    collections::BTreeMap,
    path::Path,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tokio::{net::UnixListener, sync::mpsc};

pub const INSTALLATION: &str = "laptop";

/// Exit code and reason.
type End = (Option<i32>, String);
#[derive(Default)]
pub struct Seen {
    pub copies: BTreeMap<Id, CopyState>,
    /// Every phase that was reported, in order.
    pub phases: Vec<(Id, Phase)>,
    pub volumes: BTreeMap<Id, VolumeState>,
    pub holding: Option<Vec<Held>>,
    pub hellos: u32,
    pub hello: Option<Hello>,
    pub network_refused: BTreeMap<u64, String>,
    pub answers: BTreeMap<(u64, Id), bool>,
    pub asked_for_whole: Vec<List>,
    pub applied: (u64, u64),
    pub network: u64,
    pub refused: BTreeMap<u64, String>,
    /// Hosts of the last `Edge` that are not served.
    pub left_out: BTreeMap<String, String>,
    /// Output, how it ended, and bytes of input that the program took.
    pub output: BTreeMap<Id, (Vec<u8>, Option<End>, u64)>,
    pub pulse: Option<Pulse>,
    pub services_refused: BTreeMap<u64, String>,
    pub proxy: Option<ProxyState>,
    pub numbers: Option<Numbers>,
}
impl Wanted {
    /// A core always says what the network is; without rules it is open, and says that on purpose.
    fn network_or_open(&self) -> NetworkState {
        self.network.clone().unwrap_or(NetworkState { on_purpose_empty: true, ..Default::default() })
    }
}
#[derive(Default)]
pub struct Wanted {
    pub copies: BTreeMap<Id, Assignment>,
    volumes: BTreeMap<Id, VolumeOrder>,
    pub services: Option<Services>,
    /// How long certificates live. None: the courier gives none.
    pub certificates: Option<std::time::Duration>,
    edge: Option<Edge>,
    pub network: Option<NetworkState>,
    node_key: Option<Vec<u8>>,
    secrets: BTreeMap<VersionRef, Vec<(String, String)>>,
}
#[derive(Default)]
pub struct Core {
    pub seen: Mutex<Seen>,
    pub wanted: Mutex<Wanted>,
    out: Mutex<Option<mpsc::UnboundedSender<ToNode>>>,
    /// What it says about itself in `Welcome`.
    pub term: std::sync::atomic::AtomicU64,
    /// Confirms no output, like somebody who does not read.
    pub slow: std::sync::atomic::AtomicBool,
}

/// Signs like the real courier: one name, taken from the placement and not from the request.
fn certificate(workload: &Id, csr: Vec<u8>, life: std::time::Duration) -> Issued {
    use rcgen::*;
    let key = KeyPair::generate().unwrap();
    let mut p = CertificateParams::default();
    p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    p.distinguished_name.push(DnType::CommonName, "test authority");
    let ca = p.self_signed(&key).unwrap();
    let mut q = CertificateSigningRequestParams::from_der(&csr.into()).unwrap();
    let name = format!("spiffe://laptop.internal/w/{workload}");
    q.params.subject_alt_names = vec![SanType::URI(name.try_into().unwrap())];
    let now = std::time::SystemTime::now();
    (q.params.not_before, q.params.not_after) =
        (now.into(), (now + std::time::Duration::from_secs(86_400)).into());
    let cert = q.signed_by(&Issuer::new(p, key)).unwrap();
    let from = kermanich_hold::logs::now_ms();
    Issued { chain: cert.pem(), ca: ca.pem(), from, until: from + life.as_millis() as u64 }
}

/// Only its form is right: nobody here checks a signature.
fn token(workload: &Id, audience: &str, life: std::time::Duration) -> Token {
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    let from = kermanich_hold::logs::now_ms() / 1000;
    let until = from + life.as_secs();
    let name = format!("spiffe://laptop.internal/w/{workload}");
    let claims = serde_json::json!({"sub": name, "aud": audience, "iat": from, "exp": until});
    let jwt = format!("e30.{}.c2ln", URL_SAFE_NO_PAD.encode(claims.to_string()));
    Token { jwt: Hidden::new(jwt.into_bytes()), from: from * 1000, until: until * 1000 }
}

impl Core {
    pub async fn start() -> Arc<Core> {
        let c = Arc::new(Core::default());
        let run = Path::new("/run/kermanich");
        std::fs::create_dir_all(run).unwrap();
        let listen = |n: &str| {
            let _ = std::fs::remove_file(run.join(n));
            UnixListener::bind(run.join(n)).unwrap()
        };
        let (nodes, courier) = (listen("node.sock"), listen("courier.sock"));
        let me = c.clone();
        tokio::spawn(async move {
            while let Ok((s, _)) = nodes.accept().await {
                me.talk(Link::new(s)).await;
            }
        });
        c.serve_courier(courier);
        c
    }
    pub fn serve_courier(self: &Arc<Self>, l: UnixListener) {
        let me = self.clone();
        tokio::spawn(wire::serve(l, move |_, q: Request, _| {
            let me = me.clone();
            async move { me.courier(q) }
        }));
    }
    pub async fn talk(&self, l: Link<ToNode, FromNode>) {
        self.talk_until(l).await;
        *self.out.lock().unwrap() = None;
    }
    async fn talk_until(&self, mut l: Link<ToNode, FromNode>) {
        let now = std::time::SystemTime::UNIX_EPOCH.elapsed().unwrap().as_millis() as u64;
        let (to, mut from) = mpsc::unbounded_channel();
        let installation = INSTALLATION.into();
        let term = self.term.load(std::sync::atomic::Ordering::Relaxed);
        let history = "h".into();
        to.send(ToNode::Welcome {
            protocol: PROTOCOL_MAX,
            installation,
            now,
            term,
            history,
            program: Default::default(),
            format: 1,
            identity: String::new(),
        })
        .unwrap();
        {
            let w = self.wanted.lock().unwrap();
            to.send(ToNode::Network(Box::new(w.network_or_open()))).unwrap();
            w.volumes.values().for_each(|v| to.send(ToNode::Volume(v.clone())).unwrap());
            w.copies.values().for_each(|a| to.send(ToNode::Assign(Box::new(a.clone()))).unwrap());
            w.services.iter().for_each(|s| to.send(ToNode::Services(s.clone())).unwrap());
            w.edge.iter().for_each(|e| to.send(ToNode::Edge(e.clone())).unwrap());
            to.send(ToNode::AllSent { revision: 1 }).unwrap();
            *self.out.lock().unwrap() = Some(to);
        }
        loop {
            tokio::select! {
                Some(m) = from.recv() => if l.out.send(m).await.is_err() { return },
                m = l.inn.recv() => match m {
                    Some(m) => self.heard(m),
                    None => return,
                },
            }
        }
    }
    fn heard(&self, m: FromNode) {
        let mut s = self.seen.lock().unwrap();
        match m {
            FromNode::Hello(h) => {
                assert!(h.protocol_min <= PROTOCOL && PROTOCOL <= h.protocol_max);
                s.hellos += 1;
                s.hello = Some(h);
            }
            FromNode::Holding(h) => {
                s.holding = Some(h.clone());
                let stale: Vec<Id> = {
                    let w = self.wanted.lock().unwrap();
                    h.into_iter().map(|h| h.copy).filter(|c| !w.copies.contains_key(c)).collect()
                };
                // What was stopped while the node was away is stopped again.
                for c in stale {
                    let was_ours = s.copies.contains_key(&c);
                    if was_ours && let Some(o) = &*self.out.lock().unwrap() {
                        let _ = o.send(ToNode::Stop { copy: c, reason: "repeated".into() });
                    }
                }
            }
            FromNode::Copy(c) => {
                if s.copies.get(&c.copy).map(|o| o.phase) != Some(c.phase) {
                    s.phases.push((c.copy.clone(), c.phase));
                }
                s.copies.insert(c.copy.clone(), c);
            }
            FromNode::Volume(v) => drop(s.volumes.insert(v.volume.clone(), v)),
            FromNode::Pulse(p) => s.pulse = Some(p),
            FromNode::Applied { services, edge, network, left_out } => {
                (s.applied, s.network, s.left_out) = ((services, edge), network, left_out)
            }
            FromNode::EdgeRefused { revision, why } => drop(s.refused.insert(revision, why)),
            FromNode::ServicesRefused { revision, why } => drop(s.services_refused.insert(revision, why)),
            FromNode::Proxy(p) => s.proxy = Some(p),
            FromNode::Numbers(n) => s.numbers = Some(*n),
            FromNode::NetworkRefused { revision, why } => drop(s.network_refused.insert(revision, why)),
            FromNode::Seen { question, node, seen } => drop(s.answers.insert((question, node), seen)),
            FromNode::SendWhole(l) => {
                s.asked_for_whole.push(l);
                let w = self.wanted.lock().unwrap();
                match l {
                    List::Services => w.services.iter().for_each(|s| self.send(ToNode::Services(s.clone()))),
                    List::Network => self.send(ToNode::Network(Box::new(w.network_or_open()))),
                }
            }
            FromNode::Join(_) => panic!("a node that joined asks to join"),
            // Nobody orders one here.
            FromNode::Backup(b) => panic!("a backup that nobody has ordered: {b:?}"),
            FromNode::BackupTested(b) => panic!("a test that nobody has ordered: {b:?}"),
            FromNode::BackupMoves { run, .. } => panic!("a backup that nobody has ordered: {run}"),
            FromNode::Filling { volume, .. } => panic!("no disk here begins with a backup: {volume}"),
            FromNode::Session { session, event } => {
                let o = s.output.entry(session.clone()).or_default();
                match event {
                    SessionEvent::Output { bytes, .. } => {
                        // A caller who reads nothing for a while is played by `slow`.
                        if !self.slow.load(std::sync::atomic::Ordering::Relaxed) {
                            let order = SessionOrder::Taken(cost(bytes.len()));
                            self.send(ToNode::Session { session: session.clone(), order });
                        }
                        o.0.extend(bytes)
                    }
                    SessionEvent::Taken(n) => o.2 += n,
                    SessionEvent::Ended { exit_code, why } => o.1 = Some((exit_code, why)),
                }
            }
        }
    }
    fn courier(&self, q: Request) -> Result<Reply, Fault> {
        let mut w = self.wanted.lock().unwrap();
        match q {
            Request::NodeKey { public, .. } => match &w.node_key {
                Some(k) if *k != public => Err(Fault::new("OtherKey", "another key is known")),
                _ => {
                    w.node_key = Some(public);
                    Ok(Reply::Ok)
                }
            },
            Request::Envelope { copy, node } => {
                let of_disk = |o: &VolumeOrder| match &o.want {
                    VolumeWant::Exists { key, .. } => key.iter().cloned().collect(),
                    VolumeWant::Attached { key, .. } => vec![key.clone()],
                    _ => vec![],
                };
                let wanted = (w.copies.get(&copy).map(|a| a.secrets.clone()))
                    .or_else(|| w.volumes.get(&copy).map(of_disk))
                    .ok_or_else(|| Fault::new("Unknown", "no such copy"))?;
                if let Some(v) = wanted.iter().find(|v| !w.secrets.contains_key(v)) {
                    return Err(Fault::new("NotStored", format!("{} has no value", v.secret)));
                }
                let key =
                    w.node_key.as_ref().ok_or_else(|| Fault::new("NoKey", "the node has no key yet"))?;
                let hide = |v: &VersionRef| {
                    let l =
                        w.secrets[v].iter().map(|(k, v)| (k.clone(), Hidden::new(v.clone().into_bytes())));
                    (v.clone(), l.collect())
                };
                let o = Opened { values: wanted.iter().map(hide).collect() };
                Ok(Reply::Envelope(seal(key, &(INSTALLATION.into(), copy.clone(), node), &o)))
            }
            Request::Token { copy, audience, .. } => {
                let a = w.copies.get(&copy).ok_or_else(|| Fault::new("Unknown", "no such copy"))?;
                if !a.tokens.iter().any(|t| t.audience == audience) {
                    return Err(Fault::new("NotAllowed", "no such audience"));
                }
                let life = w.certificates.ok_or_else(|| Fault::new("Sealed", "the courier is sealed"))?;
                Ok(Reply::Token(token(&a.workload_id, &audience, life)))
            }
            Request::Certificate { copy, csr, .. } => {
                let a = w.copies.get(&copy).ok_or_else(|| Fault::new("Unknown", "no such copy"))?;
                let life = w.certificates.ok_or_else(|| Fault::new("Sealed", "the courier is sealed"))?;
                Ok(Reply::Certificate(certificate(&a.workload_id, csr, life)))
            }
            _ => Err(Fault::new("NotHere", "the test courier does not do this")),
        }
    }

    pub fn send(&self, m: ToNode) {
        if let Some(o) = &*self.out.lock().unwrap() {
            let _ = o.send(m);
        }
    }
    pub fn assign(&self, a: &Assignment) {
        self.wanted.lock().unwrap().copies.insert(a.copy.clone(), a.clone());
        self.send(ToNode::Assign(Box::new(a.clone())));
    }
    pub fn stop(&self, copy: &Id) {
        self.wanted.lock().unwrap().copies.remove(copy);
        self.send(ToNode::Stop { copy: copy.clone(), reason: "test".into() });
    }
    pub fn volume(&self, o: VolumeOrder) {
        self.wanted.lock().unwrap().volumes.insert(o.volume.clone(), o.clone());
        self.send(ToNode::Volume(o));
    }
    pub fn services(&self, s: Services) {
        self.wanted.lock().unwrap().services = Some(s.clone());
        self.send(ToNode::Services(s));
    }
    /// The same, but only what has changed.
    pub fn services_change(&self, s: Services) {
        let old = self.wanted.lock().unwrap().services.replace(s.clone()).unwrap_or_default();
        self.send(ToNode::ServicesChange(Box::new(old.change_to(&s))));
    }
    pub fn network_change(&self, s: NetworkState) {
        let old = self.wanted.lock().unwrap().network.replace(s.clone()).unwrap_or_default();
        self.send(ToNode::NetworkChange(Box::new(old.change_to(&s))));
    }
    pub fn edge(&self, e: Edge) {
        self.wanted.lock().unwrap().edge = Some(e.clone());
        self.send(ToNode::Edge(e));
    }
    pub fn forget_services(&self) {
        self.wanted.lock().unwrap().services = None;
    }
    pub fn forget_edge(&self) {
        self.wanted.lock().unwrap().edge = None;
    }
    pub fn secret(&self, v: &VersionRef, values: &[(&str, &str)]) {
        let values = values.iter().map(|(k, v)| ((*k).to_string(), (*v).to_string())).collect();
        self.wanted.lock().unwrap().secrets.insert(v.clone(), values);
    }

    /// Waits until `f` gives something, or ends the test.
    pub async fn until<T>(&self, what: &str, seconds: u64, mut f: impl FnMut(&Seen) -> Option<T>) -> T {
        let begin = Instant::now();
        loop {
            if let Some(t) = f(&self.seen.lock().unwrap()) {
                return t;
            }
            if begin.elapsed() > Duration::from_secs(seconds) {
                let s = self.seen.lock().unwrap();
                for c in s.copies.values().filter(|c| c.phase != Phase::Gone) {
                    eprintln!("  {} {:?} ready={} {} {}", c.copy, c.phase, c.ready, c.reason, c.text);
                }
                panic!("did not happen within {seconds} s: {what}");
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }
    pub async fn ready(&self, copy: &Id) -> CopyState {
        self.until("the copy is ready", 120, |s| s.copies.get(copy).filter(|c| c.ready).cloned()).await
    }
    pub async fn gone(&self, copy: &Id) -> CopyState {
        self.until("the copy is gone", 90, |s| s.copies.get(copy).filter(|c| c.phase == Phase::Gone).cloned())
            .await
    }
    pub async fn connected(&self) {
        self.until("the node says what it holds", 60, |s| s.holding.as_ref().map(|_| ())).await;
    }
    /// Runs a command in a copy and gives its output and exit code.
    pub async fn exec(
        &self,
        copy: &Id,
        command: &[&str],
        input: Option<&[u8]>,
        terminal: bool,
    ) -> (String, Option<i32>) {
        let session = Id::fresh();
        let command = command.iter().map(|s| (*s).to_string()).collect();
        let order = SessionOrder::Exec {
            copy: copy.clone(),
            container: "main".into(),
            command,
            terminal,
            size: None,
        };
        self.send(ToNode::Session { session: session.clone(), order });
        if let Some(i) = input {
            for order in [SessionOrder::Input(i.to_vec()), SessionOrder::EndOfInput] {
                self.send(ToNode::Session { session: session.clone(), order });
            }
        }
        self.ended(&session).await
    }
    pub fn session(&self, session: &Id, order: SessionOrder) {
        self.send(ToNode::Session { session: session.clone(), order });
    }
    pub async fn logs(&self, copy: &Id, container: &str, tail: u32) -> String {
        let session = Id::fresh();
        let order =
            SessionOrder::Logs { copy: copy.clone(), container: container.into(), tail, follow: false };
        self.send(ToNode::Session { session: session.clone(), order });
        self.ended(&session).await.0
    }
    async fn ended(&self, session: &Id) -> (String, Option<i32>) {
        self.until("the session ends", 240, |s| {
            let (out, end, _) = s.output.get(session)?;
            let (code, why) = end.clone()?;
            Some((format!("{}{why}", String::from_utf8_lossy(out)), code))
        })
        .await
    }
}

fn seal(public: &[u8], bound: &(String, Id, Id), o: &Opened) -> Sealed {
    let bound_to = wire::encode(bound).unwrap();
    let pk = <Kem as hpke::Kem>::PublicKey::from_bytes(public).unwrap();
    let plain = wire::encode(o).unwrap();
    let info = b"kermanich envelope 1";
    let sealed = hpke::single_shot_seal::<ChaCha20Poly1305, HkdfSha256, Kem>(
        &hpke::OpModeS::Base,
        &pk,
        info,
        &plain,
        &bound_to,
    );
    let (e, ciphertext) = sealed.unwrap();
    Sealed { encapsulated: e.to_bytes().to_vec(), ciphertext, bound_to }
}
