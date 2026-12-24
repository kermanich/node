//! Several machines: this one is the core's, the others join over the network. A `probe hand` runs on
//! each of them, so that the test can cut cables and look at the kernel.
use crate::{
    core::{Core, Seen},
    make::*,
    mesh::{count, no_failure, probe, probe_image_at, shop},
    sh,
};
use kermanich_model::Id;
use kermanich_proto::{
    join::*,
    network::*,
    node::*,
    tls::{Answerer, PublicKey, Purpose, SecretKey},
    wire::Link,
};
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet},
    net::{Ipv4Addr, Ipv6Addr},
    path::Path,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering::Relaxed},
    },
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UnixListener, UnixStream},
    time::{Instant, sleep},
};

const SECRET: &str = "only-for-tests";
/// Numbers that look random and are the same for the same seed.
pub struct Dice(u64);
impl Dice {
    pub fn new() -> Dice {
        let seed = std::env::var("SEED").ok().and_then(|s| s.parse().ok());
        let seed = seed.unwrap_or_else(|| kermanich_hold::logs::now_ms() % 1_000_000);
        println!("SEED={seed}");
        Dice(seed)
    }
    pub fn roll(&mut self, n: u64) -> u64 {
        self.0 = self.0.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
        (self.0 >> 33) % n
    }
}

pub struct Machine {
    pub core: Arc<Core>,
    pub node: Id,
    pub name: String,
    /// In the network that the machines share.
    pub at: Ipv4Addr,
    /// First address of its range.
    pub address: Ipv4Addr,
    pub key: PublicKey,
}
impl Machine {
    /// Runs a line as root on this machine.
    pub async fn sh(&self, line: &str) -> String {
        let mut s =
            TcpStream::connect((self.at, 5001)).await.unwrap_or_else(|e| panic!("{}: {e}", self.name));
        s.write_all(format!("{SECRET}\n{line}").as_bytes()).await.unwrap();
        s.shutdown().await.unwrap();
        let mut t = String::new();
        s.read_to_string(&mut t).await.unwrap();
        t.trim().to_owned()
    }
}
#[derive(Default)]
struct Waiting {
    /// What the operator decided: the key, and the node that it becomes.
    accepted: BTreeMap<PublicKey, Accepted>,
    asked: Vec<(PublicKey, JoinRequest)>,
}
pub struct Many {
    key: SecretKey,
    waiting: Mutex<Waiting>,
    nodes: Mutex<BTreeMap<PublicKey, Arc<Core>>>,
    revision: AtomicU64,
}
impl Many {
    fn start() -> Arc<Many> {
        let key = SecretKey::load_or_create(Path::new("/var/lib/kermanich-test.key")).unwrap();
        let m = Arc::new(Many {
            key,
            waiting: Mutex::default(),
            nodes: Mutex::default(),
            revision: AtomicU64::new(kermanich_hold::logs::now_ms()),
        });
        let me = m.clone();
        tokio::spawn(async move {
            let l = TcpListener::bind(("0.0.0.0", CORE_PORT)).await.unwrap();
            let a = Answerer::new(&me.key, &[Purpose::Node, Purpose::Courier]).unwrap();
            while let Ok((s, _)) = l.accept().await {
                let (me, a) = (me.clone(), a.clone());
                tokio::spawn(async move {
                    let Ok((mut s, key, purpose)) = a.accept(s).await else { return };
                    let node = me.nodes.lock().unwrap().get(&key).cloned();
                    match (purpose, node) {
                        (Purpose::Node, Some(n)) => n.talk(Link::new(s)).await,
                        (Purpose::Node, None) => me.ask_to_join(Link::new(s), key).await,
                        (Purpose::Courier, Some(_)) => {
                            let at = format!("/run/kermanich/courier-{}.sock", &key.fingerprint()[7..20]);
                            let mut to = UnixStream::connect(at).await.unwrap();
                            let _ = tokio::io::copy_bidirectional(&mut s, &mut to).await;
                        }
                        _ => {}
                    }
                });
            }
        });
        m
    }
    async fn ask_to_join(&self, mut l: Link<ToNode, FromNode>, key: PublicKey) {
        let Some(FromNode::Join(q)) = l.inn.recv().await else {
            let _ = l.out.send(ToNode::Refused { why: "this node is not known".into() }).await;
            sleep(Duration::from_millis(100)).await;
            return;
        };
        self.waiting.lock().unwrap().asked.push((key, *q));
        let pending = JoinAnswer::Pending { fingerprint: key.fingerprint(), why: String::new(), now: 0 };
        let _ = l.out.send(ToNode::Joining(pending)).await;
        loop {
            let a = self.waiting.lock().unwrap().accepted.get(&key).cloned();
            if let Some(a) = a {
                let _ = l.out.send(ToNode::Joining(JoinAnswer::Accepted(Box::new(a)))).await;
                sleep(Duration::from_millis(200)).await;
                return;
            }
            sleep(Duration::from_millis(50)).await;
        }
    }
    pub fn next(&self) -> u64 {
        self.revision.fetch_add(1, Relaxed) + 1
    }
}

/// This machine and all the others, joined and connected.
pub struct Cluster {
    pub many: Arc<Many>,
    pub m: Vec<Machine>,
    pub image: String,
}
fn own_address() -> Ipv4Addr {
    sh("ip -4 -o address show eth0 | awk '{print $4}' | cut -d/ -f1").parse().unwrap()
}
impl Cluster {
    pub async fn open(c: &Arc<Core>) -> Cluster {
        let many = Many::start();
        let me = own_address();
        let image = probe_image_at(&format!("{me}:5555")).await;
        let first = c.seen.lock().unwrap().hello.clone().unwrap();
        let mut m = vec![Machine {
            core: c.clone(),
            node: first.node.clone(),
            name: "n1".into(),
            at: me,
            address: first.address,
            key: first.key.unwrap(),
        }];
        let others = std::env::var("OTHERS").expect("OTHERS=192.168.104.5,…");
        for (i, at) in others.split(',').enumerate() {
            m.push(many.join(i as u8 + 1, at.parse().unwrap(), me).await);
        }
        let cluster = Cluster { many, m, image };
        for m in &cluster.m {
            m.core.connected().await;
        }
        cluster
    }
    pub async fn until(&self, what: &str, seconds: u64, f: impl Fn(&Machine, &Seen) -> bool) {
        for m in &self.m {
            m.core.until(&format!("{}: {what}", m.name), seconds, |s| f(m, s).then_some(())).await;
        }
    }
    /// What each node has to know: everybody else, and who may talk to whom.
    pub fn network(&self, allows: &[Allow], enforce: bool) -> Vec<NetworkState> {
        let revision = self.many.next();
        let hello = |m: &Machine| m.core.seen.lock().unwrap().hello.clone().unwrap();
        let mut copies = vec![];
        let mut lasting: BTreeMap<Id, Vec<Ipv4Addr>> = BTreeMap::new();
        for m in &self.m {
            let wanted = m.core.wanted.lock().unwrap();
            let seen = m.core.seen.lock().unwrap();
            for a in wanted.copies.values() {
                let Some(address) = seen.copies.get(&a.copy).and_then(|s| s.address) else { continue };
                copies.push(CopyAt {
                    copy: a.copy.clone(),
                    node: m.node.clone(),
                    address,
                    workload: a.workload_id.clone(),
                });
                if a.lasting_address.is_some() {
                    lasting.entry(m.node.clone()).or_default().push(address);
                }
            }
        }
        let size = self.m.iter().map(|m| hello(m).packet_size).min().unwrap();
        let one = |m: &Machine| NetworkState {
            revision,
            enforce,
            packet_size: size,
            peers: self
                .m
                .iter()
                .filter(|o| o.node != m.node)
                .map(|o| Peer {
                    node: o.node.clone(),
                    name: o.name.clone(),
                    key: hello(o).tunnel_key,
                    endpoint: hello(o).endpoint,
                    address: o.address,
                    lasting: lasting.get(&o.node).cloned().unwrap_or_default(),
                })
                .collect(),
            copies: copies.clone(),
            allows: allows.to_vec(),
            ways_out: vec![],
            names: vec![],
            host: None,
            on_purpose_empty: false,
        };
        self.m.iter().map(one).collect()
    }
    /// Sends it as a change and waits until every kernel has it.
    pub async fn put(&self, states: Vec<NetworkState>) {
        let revision = states[0].revision;
        for (m, s) in self.m.iter().zip(states) {
            m.core.network_change(s);
        }
        self.until("the network is in force", 30, |_, s| s.network >= revision).await;
    }
    pub async fn open_network(&self) {
        self.put(self.network(&[], false)).await;
    }
    pub async fn services(&self, l: &[Service]) {
        let revision = self.many.next();
        for m in &self.m {
            m.core.services_change(services(revision, l.to_vec()));
        }
        self.until("the services are in force", 60, |_, s| s.applied.0 >= revision).await;
    }
    /// One copy of the test program on each machine, ready.
    pub async fn copies(&self, name: &str, version: &str) -> Vec<(usize, CopyState)> {
        let l: Vec<Assignment> = self.m.iter().map(|_| probe(&self.image, name, version)).collect();
        self.m.iter().zip(&l).for_each(|(m, a)| m.core.assign(a));
        let mut out = vec![];
        for (i, a) in l.iter().enumerate() {
            out.push((i, self.m[i].core.ready(&a.copy).await));
        }
        out
    }
    pub async fn probe(&self, from: &(usize, CopyState), args: &str) -> Value {
        self.m[from.0].core.probe(&from.1.copy, args).await
    }
    /// What the copy can reach, as `kind:address:port` with the answer.
    pub async fn reach(
        &self,
        from: &(usize, CopyState),
        to: &[String],
    ) -> BTreeMap<String, Result<String, String>> {
        let line: Vec<&str> = ["/probe", "try"].into_iter().chain(to.iter().map(String::as_str)).collect();
        let (out, code) = self.m[from.0].core.exec(&from.1.copy, &line, None, false).await;
        assert_eq!(code, Some(0), "{out}");
        out.lines()
            .map(|l| {
                let mut w = l.splitn(3, ' ');
                let (to, how, rest) =
                    (w.next().unwrap(), w.next().unwrap(), w.next().unwrap_or("").to_owned());
                (to.to_owned(), if how == "ok" { Ok(rest) } else { Err(rest) })
            })
            .collect()
    }
    pub async fn clean(&self) {
        for m in &self.m {
            let held: Vec<Id> = m.core.wanted.lock().unwrap().copies.keys().cloned().collect();
            held.iter().for_each(|c| m.core.stop(c));
            for c in held {
                m.core.gone(&c).await;
            }
        }
    }
}
impl Many {
    async fn join(&self, n: u8, at: Ipv4Addr, me: Ipv4Addr) -> Machine {
        let name = format!("n{}", n + 1);
        let (node, address) = (Id::from_parts(7, n.into()), Ipv4Addr::new(100, 64, n, 1));
        let core = Arc::new(Core::default());
        // Nodes remember the term, also between two runs.
        core.term.store(self.next(), Relaxed);
        let unknown = PublicKey([0; 32]);
        let mut m = Machine { core, node, name: name.clone(), at, address, key: unknown };
        let here = vec![CoreAt { address: (me, CORE_PORT).into(), key: self.key.public() }];
        // A machine of an earlier run still knows who it is.
        let known = m.sh("cat /var/lib/kermanich-node/joined 2>/dev/null").await;
        if known.is_empty() {
            let token = |cores: Vec<CoreAt>| {
                JoinToken { cores, name: name.clone(), secret: "once".into() }.write().unwrap()
            };
            let join = |t: String| format!("timeout 3 kermanich-node join {t}; echo code $?");
            let other = vec![CoreAt { key: SecretKey::fresh().public(), ..here[0].clone() }];
            let r = m.sh(&join(token(other))).await;
            assert!(r.contains("code 124") && !r.contains("Type it where"), "a false core gets nothing: {r}");
            assert!(self.waiting.lock().unwrap().asked.iter().all(|a| a.1.name != name));
            m.sh("ip route add 100.64.77.0/24 dev eth0").await;
            let r = m.sh(&join(token(here.clone()))).await;
            assert!(r.contains("code 1") && r.contains("100.64.77.0/24"), "a route is in the way: {r}");
            m.sh("ip route del 100.64.77.0/24 dev eth0").await;
            let r = m.sh(&join(token(here.clone()))).await;
            assert!(r.contains("code 124") && r.contains("Type it where `kermanich node add` waits"), "{r}");
            let (key, q) = {
                let w = self.waiting.lock().unwrap();
                w.asked.iter().find(|a| a.1.name == name).cloned().unwrap()
            };
            assert!(r.contains(&key.fingerprint()) && q.secret == "once" && q.facts.key == Some(key));
            let a = Accepted {
                node: m.node.clone(),
                name: name.clone(),
                installation: crate::core::INSTALLATION.into(),
                cores: here,
                address,
                packet_size: q.facts.packet_size,
                mode: String::new(),
            };
            self.waiting.lock().unwrap().accepted.insert(key, a);
            let r = m.sh(&join(token(self.cores(me)))).await;
            assert!(r.contains("code 0") && r.contains("Accepted"), "the same key again: {r}");
            let r = m.sh("kermanich-node join x; kermanich-node join kj1.AAAA").await;
            assert!(r.contains("not a token"), "{r}");
        }
        // Its key, as it proves it.
        let seed = m.sh("base64 -w0 /var/lib/kermanich-node/tls.key").await;
        let key = {
            let dir = std::env::temp_dir().join(format!("key-{name}"));
            let _ = std::fs::remove_file(&dir);
            sh(&format!("(umask 077; echo {seed} | base64 -d > {})", dir.display()));
            SecretKey::load_or_create(&dir).unwrap().public()
        };
        m.key = key;
        let courier = format!("/run/kermanich/courier-{}.sock", &key.fingerprint()[7..20]);
        let _ = std::fs::remove_file(&courier);
        m.core.serve_courier(UnixListener::bind(courier).unwrap());
        self.nodes.lock().unwrap().insert(key, m.core.clone());
        m.sh("systemctl restart kermanich-node").await;
        // What an earlier run left there.
        m.core.connected().await;
        let held = m.core.seen.lock().unwrap().holding.clone().unwrap();
        held.iter().for_each(|h| m.core.stop(&h.copy));
        for h in &held {
            m.core.gone(&h.copy).await;
        }
        m
    }
    fn cores(&self, me: Ipv4Addr) -> Vec<CoreAt> {
        vec![CoreAt { address: (me, CORE_PORT).into(), key: self.key.public() }]
    }
}
fn at(c: &CopyState) -> Ipv4Addr {
    c.address.unwrap()
}
/// The IPv6 image of one of our addresses, made here as the layout in `design/base-resources/node-network.md`
/// says, not with the agent's code: 48 bits installation (read from the machine), 8 cell, 16 node,
/// 32 workload, 24 copy.
fn six(a: Ipv4Addr) -> Option<Ipv6Addr> {
    static PREFIX: std::sync::OnceLock<u128> = std::sync::OnceLock::new();
    let prefix = *PREFIX.get_or_init(|| {
        let t = sh("ip -6 -o address show dev kerm0 scope global");
        let a: Ipv6Addr = t
            .split_whitespace()
            .nth(3)
            .and_then(|a| a.split('/').next()?.parse().ok())
            .unwrap_or_else(|| panic!("no IPv6 on kerm0: {t}"));
        a.to_bits() & !((1u128 << 80) - 1)
    });
    let b = u128::from(a.to_bits());
    let [x, y, ..] = a.octets();
    let (node, copy) = match (x, y) {
        (100, 64..=95) => ((b >> 8) & 0x1fff, b & 0xff),
        (100, 104..=111) => (0xfffe, b & 0x7_ffff),
        (100, 112..=115) => (0xffff, b & 0x3_ffff),
        _ => return None,
    };
    Some(Ipv6Addr::from_bits(prefix | node << 56 | copy))
}
/// `tcp:100.64.1.5:9000` over IPv6: `tcp:[fd…]:9000`.
fn way6(way: &str) -> Option<String> {
    let (kind, rest) = way.split_once(':')?;
    let (a, port) = rest.rsplit_once(':')?;
    Some(format!("{kind}:[{}]:{port}", six(a.parse().ok()?)?))
}
fn everywhere(to: &[(usize, CopyState)]) -> Vec<String> {
    let one = |c: &(usize, CopyState)| {
        let a = at(&c.1);
        [format!("tcp:{a}:9000"), format!("udp:{a}:9001"), format!("http:{a}:8080")]
    };
    to.iter().flat_map(one).collect()
}

/// Three machines talk.
pub async fn talk(c: &Arc<Core>) {
    let cl = Cluster::open(c).await;
    cl.open_network().await;
    let all = cl.copies("shop", "v1").await;
    cl.open_network().await;

    // Every pair, directly, with the caller's own address.
    for from in &all {
        for (to, r) in cl.reach(from, &everywhere(&all)).await {
            let r = r.unwrap_or_else(|e| panic!("{} → {to}: {e}", cl.m[from.0].name));
            if to.starts_with("http") {
                assert_eq!(r, format!("200 v1 {}", at(&from.1)), "the caller's address arrives");
            }
        }
        for to in &all {
            let r = cl.probe(from, &format!("http {}:8080 /size/3000000 2 6 0", at(&to.1))).await;
            no_failure(&r);
        }
    }
    println!("every pair of {} copies talks, also with 3 MB answers", all.len());

    // One service over all machines: by name, through the kernel and through Envoy.
    let id = Id::fresh();
    let targets: Vec<(&CopyState, &str)> = all.iter().map(|c| (&c.1, "v1")).collect();
    let mut s = shop(&id, &targets, vec![]);
    for p in &mut s.ports {
        p.targets.iter_mut().zip(&all).for_each(|(t, c)| t.node = Some(cl.m[c.0].node.clone()));
    }
    cl.services(&[s.clone()]).await;
    cl.until("the proxy serves", 180, |_, s| s.proxy.as_ref().is_some_and(|p| p.serves)).await;
    for from in &all {
        let r = cl.probe(from, "http shop.shop.laptop.internal:80 / 10 3000 0").await;
        no_failure(&r);
        assert_eq!(count(&r, "v1 200"), 3000);
        // A copy that calls itself through the service sees its machine instead.
        let callers = [at(&from.1).to_string(), cl.m[from.0].address.to_string()];
        assert!(r["seen"].as_object().unwrap().keys().all(|k| callers.contains(k)), "{r}");
        let r = cl.probe(from, "tcp shop.shop.laptop.internal:90 300").await;
        no_failure(&r);
        let r = cl.probe(from, "udp shop.shop.laptop.internal:91 300").await;
        no_failure(&r);
    }
    let r = cl.m[1].sh("node-test-probe http shop.shop.laptop.internal:80 / 5 300 0").await;
    let r: Value = serde_json::from_str(&r).unwrap_or_else(|_| panic!("{r}"));
    no_failure(&r);
    // A target that cannot answer this caller would only show as a wait.
    assert!(r["worst"].as_u64().unwrap() < 1_000, "{r}");
    println!("a service with copies on {} machines: http, tcp, udp, and from a machine itself", cl.m.len());

    // A helper on each machine: callers only get their own.
    let mut own = s.clone();
    (own.id, own.address) = (Id::fresh(), Ipv4Addr::new(100, 112, 0, 21));
    (own.names, own.same_node_only) = (strings(&["own.shop.laptop.internal"]), true);
    let missing = {
        let mut l = own.clone();
        (l.id, l.address) = (Id::fresh(), Ipv4Addr::new(100, 112, 0, 22));
        l.names = strings(&["missing.shop.laptop.internal"]);
        l.ports.iter_mut().for_each(|p| p.targets.retain(|t| t.copy != all[0].1.copy));
        l
    };
    cl.services(&[s.clone(), own, missing]).await;
    for from in &all {
        let before = count_at(&cl, from).await;
        let r = cl.probe(from, "http own.shop.laptop.internal:80 / 5 60 0").await;
        no_failure(&r);
        let r = cl.probe(from, "tcp own.shop.laptop.internal:90 60").await;
        no_failure(&r);
        assert_eq!(count_at(&cl, from).await - before, 60, "every http call came here");
    }
    let t = Instant::now();
    let r = cl.probe(&all[0], "tcp missing.shop.laptop.internal:90 5").await;
    assert!(r["failed"] == 5 && t.elapsed() < Duration::from_secs(2), "no helper here: {r}");
    println!("a helper on each machine is only called from its own machine");
    cl.services(&[s.clone()]).await;

    // `PART=cuts` runs only that one.
    let part = std::env::var("PART").unwrap_or_default();
    let run = |name: &str| part.is_empty() || part == name;
    if run("forged") {
        forged(&cl, &all).await;
    }
    if run("flushed") {
        flushed(&cl, &all).await;
    }
    if run("terms") {
        terms(&cl).await;
    }
    if run("changes") {
        changes(&cl, &s).await;
    }
    if run("cuts") {
        cuts(&cl, &all).await;
    }
    if run("small") {
        small_packets(&cl, &all).await;
    }
    cl.services(&[]).await;
    cl.clean().await;
}

/// Packets with an address that is not the sender's.
async fn forged(cl: &Cluster, all: &[(usize, CopyState)]) {
    let (a, b, c) = (&all[0], &all[1], &all[2]);
    let (victim, target) = (at(&c.1), at(&a.1));
    let pid = |copy: &Id| format!("$(head -1 /sys/fs/cgroup/kermanich/{copy}/main/cgroup.procs)");
    // As root in the namespace of a copy on machine 2: more than any program in it can do.
    let inside = |from: Ipv4Addr| {
        format!(
            "nsenter -t {} -n bash -c 'ip address add {from}/32 dev lo 2>/dev/null; curl -q -s -m 2 --interface {from} http://{target}:8080/; echo \" code $?\"; [ {from} = {} ] || ip address del {from}/32 dev lo'",
            pid(&b.1.copy),
            at(&b.1)
        )
    };
    let before = count_at(cl, a).await;
    let r = cl.m[1].sh(&inside(at(&b.1))).await;
    assert!(r.contains("code 0"), "the same way works with its own address: {r}");
    let r = cl.m[1].sh(&inside(victim)).await;
    assert!(!r.contains("code 0"), "{r}");
    // One-way packets count as well, so the target's own machine is asked what arrived.
    let watch = "timeout 6 tcpdump -nl -i any udp port 9001 2>/dev/null | grep -c ";
    let seen = |from: Ipv4Addr| {
        let line = format!("{watch} '{from}.* > {target}.9001'");
        let m = &cl.m[0];
        async move { m.sh(&line).await }
    };
    // The same from inside, with one that the tunnel would let through: that of its proxy.
    let quiet = |from: Ipv4Addr| {
        let sent =
            format!("for i in 1 2 3 4 5; do echo x | socat -u - UDP4-SENDTO:{target}:9001,bind={from}; done");
        let (add, own) = (format!("ip address add {from}/32 dev lo"), at(&b.1));
        let (add, del) = match from == own {
            true => ("true".into(), "true".into()),
            false => (add, format!("ip address del {from}/32 dev lo")),
        };
        format!("sleep 1; nsenter -t {} -n bash -c '{add}; {sent}; {del}'", pid(&b.1.copy))
    };
    let (good, bad) = (quiet(at(&b.1)), quiet(Ipv4Addr::new(100, 64, 1, 2)));
    let (n, _) = tokio::join!(seen(at(&b.1)), cl.m[1].sh(&good));
    assert!(n.parse::<u32>().unwrap() >= 5, "its own address gets through and is seen: {n}");
    // Most distributions let the kernel drop this as well. Our rule has to do without.
    cl.m[1]
        .sh("for l in /proc/sys/net/ipv4/conf/kc*; do [ ${l##*/} = kc2 ] || echo 0 > $l/rp_filter; done")
        .await;
    let (n, _) = tokio::join!(seen(Ipv4Addr::new(100, 64, 1, 2)), cl.m[1].sh(&bad));
    assert_eq!(n, "0", "a copy with the address of its proxy");
    // As root on machine 2, past every rule for copies, straight into the tunnel.
    let outside = |from: Ipv4Addr| {
        format!(
            "sleep 1; ip address add {from}/32 dev kerm0; for i in 1 2 3 4 5; do echo x | socat -u - UDP4-SENDTO:{target}:9001,bind={from}; done; ip address del {from}/32 dev kerm0"
        )
    };
    let own = Ipv4Addr::new(100, 64, 1, 200);
    let (good, bad) = (outside(own), outside(victim));
    let (n, _) = tokio::join!(seen(own), cl.m[1].sh(&good));
    assert!(n.parse::<u32>().unwrap() >= 5, "an address of its own range gets through and is seen: {n}");
    let (n, _) = tokio::join!(seen(victim), cl.m[1].sh(&bad));
    assert_eq!(n, "0", "an address of another machine");
    let after = count_at(cl, a).await;
    assert_eq!(after - before, 1, "only the honest request arrived");
    println!("forged senders: refused from a copy and from a machine");
}
async fn count_at(cl: &Cluster, c: &(usize, CopyState)) -> u64 {
    let r = cl.probe(c, "http 127.0.0.1:8080 /count 1 1 0").await;
    let t = r["answers"].as_object().unwrap().keys().next().unwrap().trim_end_matches(" 200").to_owned();
    serde_json::from_str::<Value>(&t).unwrap()["requests"].as_u64().unwrap()
}
/// Another program on the machine flushes its firewall. Routes go as well.
async fn flushed(cl: &Cluster, all: &[(usize, CopyState)]) {
    let m = &cl.m[1];
    m.sh("nft add table inet foreign").await;
    let r = m.sh("nft flush ruleset; nft list tables").await;
    assert!(
        !r.contains("foreign") && r.lines().any(|l| l == "table inet kermanich"),
        "theirs has gone, ours stays: {r}"
    );
    m.sh("ip route del 100.64.0.0/11 dev kermw; ip route del 100.104.0.0/13 dev kermw").await;
    let begin = Instant::now();
    loop {
        let r = cl.reach(&all[1], &everywhere(&all[..1])).await;
        if r.values().all(Result::is_ok) {
            break;
        }
        assert!(begin.elapsed() < Duration::from_secs(15), "{r:?}");
    }
    println!("flushed rules stay, removed routes are back after {} ms", begin.elapsed().as_millis());
    // The network service of the machine removes routes that it does not know when it starts.
    let refused = async || m.sh("ip route show type unreachable").await.contains("100.64.");
    assert!(refused().await, "addresses that nobody has are refused at once");
    m.sh("systemctl restart systemd-networkd; sleep 1; ip route del $(ip route show type unreachable | grep 100.64. | head -1); true").await;
    assert!(!refused().await, "it can be missing");
    let begin = Instant::now();
    while !refused().await {
        assert!(begin.elapsed() < Duration::from_secs(15), "the refusing route does not come back");
        sleep(Duration::from_millis(200)).await;
    }
    let r = cl.reach(&all[1], &everywhere(&all[..1])).await;
    assert!(r.values().all(Result::is_ok), "{r:?}");
}
/// An old leader, and a core that is another one.
async fn terms(cl: &Cluster) {
    let m = &cl.m[2];
    let hellos = || m.core.seen.lock().unwrap().hellos;
    let term = cl.many.next() + 1;
    m.core.term.store(term, Relaxed);
    m.sh("systemctl restart kermanich-node").await;
    let n = hellos();
    m.core.until("the new leader is heard", 30, |s| (s.hellos > n).then_some(())).await;
    sleep(Duration::from_secs(1)).await;
    assert_eq!(hellos(), n + 1, "and stays connected");
    m.core.term.store(term - 1, Relaxed);
    m.sh("systemctl restart kermanich-node").await;
    sleep(Duration::from_secs(4)).await;
    let r = m.sh("journalctl -u kermanich-node -n 30 -o cat").await;
    let left = r.matches(&format!("term {term} has begun")).count();
    assert!(left >= 3, "a replaced leader is left again and again: {r}");
    m.core.term.store(term + 1, Relaxed);
    let n = hellos();
    m.core.until("the next leader is heard", 30, |s| (s.hellos > n).then_some(())).await;
    println!("an older term is refused");
}
/// A change that does not fit to what the node has.
async fn changes(cl: &Cluster, s: &Service) {
    let m = &cl.m[2];
    let revision = cl.many.next();
    let new = services(revision, vec![s.clone()]);
    let wrong = services(revision - 1, vec![]);
    m.core.wanted.lock().unwrap().services = Some(new.clone());
    m.core.send(ToNode::ServicesChange(Box::new(wrong.change_to(&new))));
    m.core
        .until("asks for the whole list", 10, |s| s.asked_for_whole.contains(&List::Services).then_some(()))
        .await;
    m.core.until("has the whole list", 10, |s| (s.applied.0 == revision).then_some(())).await;
    let mut empty = NetworkState { revision: cl.many.next(), ..Default::default() };
    empty.packet_size = 1420;
    m.core.send(ToNode::Network(Box::new(empty.clone())));
    let why = m.core.until("refuses it", 10, |s| s.network_refused.get(&empty.revision).cloned()).await;
    assert!(why.contains("empty"), "{why}");
    cl.open_network().await;
    println!("changes that do not fit are asked for in full, an empty network is refused");
}
async fn sees(cl: &Cluster, who: usize, whom: usize) -> bool {
    let (q, node) = (cl.many.next(), cl.m[whom].node.clone());
    cl.m[who].core.send(ToNode::DoYouSee { question: q, node: node.clone() });
    cl.m[who].core.until("an answer", 5, |s| s.answers.get(&(q, node.clone())).copied()).await
}
fn cut(from: Ipv4Addr) -> String {
    format!(
        "nft add table inet cut; nft 'add chain inet cut in {{ type filter hook prerouting priority -400; }}'; nft add rule inet cut in ip saddr {from} drop"
    )
}
/// Cables that carry nothing, in one direction or both, and what traffic does meanwhile.
async fn cuts(cl: &Cluster, all: &[(usize, CopyState)]) {
    assert!(sees(cl, 0, 2).await && sees(cl, 1, 2).await && sees(cl, 2, 1).await);
    // Machine 2 hears nothing from machine 3. Machine 1 hears both.
    cl.m[1].sh(&cut(cl.m[2].at)).await;
    sleep(Duration::from_secs(6)).await;
    assert!(!sees(cl, 1, 2).await, "nothing arrives there");
    assert!(sees(cl, 0, 2).await, "machine 1 still sees machine 3, so it is not lost");
    assert!(sees(cl, 0, 1).await);
    let r = cl.probe(&all[1], "http shop.shop.laptop.internal:80 / 10 1000 0").await;
    no_failure(&r);
    let r = cl.probe(&all[0], "http shop.shop.laptop.internal:80 / 10 1000 0").await;
    no_failure(&r);
    cl.m[1].sh("nft delete table inet cut").await;
    sleep(Duration::from_secs(4)).await;
    assert!(sees(cl, 1, 2).await);
    println!("cut in one direction: the third machine still sees it, and calls go elsewhere");

    // Machine 3 disappears under load, and comes back.
    let load = {
        let (core, copy) = (cl.m[0].core.clone(), all[0].1.copy.clone());
        tokio::spawn(async move {
            core.probe(&copy, "http shop.shop.laptop.internal:80 / 50 20000 1000 fresh").await
        })
    };
    sleep(Duration::from_secs(5)).await;
    for m in &cl.m[..2] {
        m.sh(&cut(cl.m[2].at)).await;
    }
    sleep(Duration::from_secs(8)).await;
    assert!(!sees(cl, 0, 2).await && !sees(cl, 1, 2).await);
    for m in &cl.m[..2] {
        m.sh("nft delete table inet cut").await;
    }
    let r = load.await.unwrap();
    let window = r["failed_to"].as_u64().unwrap() - r["failed_from"].as_u64().unwrap();
    println!(
        "a machine disappeared: {} of 20,000 failed within {window} ms, slowest {} ms",
        r["failed"], r["worst"]
    );
    assert!(window < 5_000 && r["failed"].as_u64().unwrap() < 1500, "{r}");
    let running = |s: &Seen| all.iter().filter(|c| s.copies.get(&c.1.copy).is_some_and(|x| x.ready)).count();
    let m = &cl.m[2];
    m.core.until("connected again", 40, |s| (running(s) == 1).then_some(())).await;
    assert!(
        m.sh(&format!("cat /sys/fs/cgroup/kermanich/{}/main/cgroup.procs | wc -l", all[2].1.copy)).await
            != "0"
    );
    let begin = Instant::now();
    while !(sees(cl, 0, 2).await && sees(cl, 2, 1).await) {
        assert!(begin.elapsed() < Duration::from_secs(20));
        sleep(Duration::from_millis(200)).await;
    }

    // Only the agent of machine 3 is away. Its copies work and go on getting calls.
    let before = count_at(cl, &all[2]).await;
    m.sh("systemctl stop kermanich-node").await;
    sleep(Duration::from_secs(5)).await;
    let r = cl.probe(&all[0], "http shop.shop.laptop.internal:80 / 10 3000 1000").await;
    no_failure(&r);
    let hellos = m.core.seen.lock().unwrap().hellos;
    m.sh("systemctl start kermanich-node").await;
    m.core.until("the agent is back", 30, |s| (s.hellos > hellos).then_some(())).await;
    let got = count_at(cl, &all[2]).await - before;
    assert!(got > 500, "machine 3 got {got} of 3,000");
    println!("without its agent, machine 3 still got {got} of 3,000 requests");
}
/// A cable that carries less than the others.
async fn small_packets(cl: &Cluster, all: &[(usize, CopyState)]) {
    cl.m[2].sh("ip link set eth0 mtu 1400").await;
    let hellos = cl.m[2].core.seen.lock().unwrap().hellos;
    cl.m[2].sh("systemctl restart kermanich-node").await;
    let size = |s: &Seen| (s.hellos > hellos).then(|| s.hello.as_ref().unwrap().packet_size);
    assert_eq!(cl.m[2].core.until("connected", 30, size).await, 1320);
    cl.open_network().await;
    for m in &cl.m {
        assert!(m.sh("cat /sys/class/net/kermw/mtu").await == "1320");
    }
    // The largest packet that may not be split, seen on the cable.
    for (from, to) in [(0, 2), (2, 0), (1, 2)] {
        let r = cl.probe(&all[from], &format!("http {}:8080 /size/5000000 4 12 0", at(&all[to].1))).await;
        no_failure(&r);
    }
    let r = cl.m[0].sh(&format!("ping -M do -c 1 -W 2 -s 1292 {}", cl.m[2].address)).await;
    assert!(r.contains(" 0% packet loss"), "{r}");
    let r = cl.m[0].sh(&format!("ping -M do -c 1 -W 2 -s 1293 {}", cl.m[2].address)).await;
    assert!(!r.contains(" 0% packet loss"), "one byte more does not fit: {r}");
    cl.m[2].sh("ip link set eth0 mtu 1500; systemctl restart kermanich-node").await;
    println!("1,400 bytes on one cable: 5 MB answers arrive");
}

/// They may not all talk.
pub async fn closed(c: &Arc<Core>) {
    let cl = Cluster::open(c).await;
    let mut dice = Dice::new();
    cl.open_network().await;
    // Five workloads, each with a copy on every machine, and one service for each.
    let mut l = vec![];
    for w in 0..5 {
        let id = Id::fresh();
        for (i, m) in cl.m.iter().enumerate() {
            let mut a = probe(&cl.image, &format!("w{w}"), &format!("w{w}"));
            a.workload_id = id.clone();
            m.core.assign(&a);
            l.push((w, i, a));
        }
    }
    let mut copies = vec![];
    for (w, i, a) in &l {
        copies.push((*w, a.workload_id.clone(), (*i, cl.m[*i].core.ready(&a.copy).await)));
    }
    let mut all = vec![];
    for w in 0..5u8 {
        let to: Vec<(&CopyState, &str)> = copies
            .iter()
            .filter(|c| c.0 == w)
            .map(|c| (&c.2.1, ["w0", "w1", "w2", "w3", "w4"][w as usize]))
            .collect();
        let mut s = shop(&Id::from_parts(8, w.into()), &to, vec![]);
        s.address = Ipv4Addr::new(100, 112, 0, 30 + w);
        s.names = vec![format!("w{w}.shop.laptop.internal")];
        for p in &mut s.ports {
            for t in &mut p.targets {
                let m = copies.iter().find(|c| c.2.1.copy == t.copy).unwrap().2.0;
                t.node = Some(cl.m[m].node.clone());
            }
        }
        all.push(s);
    }
    cl.services(&all).await;
    cl.until("the proxy serves", 180, |_, s| s.proxy.as_ref().is_some_and(|p| p.serves)).await;
    // While it is open, everybody reaches everybody. So a refusal later is one of ours.
    let mut tried = pairs(&cl, &copies, &all, |_, _, _, _| true).await;
    println!("open: {tried} ways work");
    for round in 0..3 {
        // Any workload may reach another one on some of the three ports.
        let mut may = BTreeSet::new();
        let mut allows = vec![];
        for from in 0..5u8 {
            for to in 0..5u8 {
                for (port, udp) in [(9000u16, false), (9001, true), (8080, false)] {
                    if dice.roll(3) == 0 {
                        may.insert((from, to, port));
                        let id = |w| copies.iter().find(|c| c.0 == w).unwrap().1.clone();
                        allows.push(Allow {
                            from: End::Workload(id(from)),
                            to: End::Workload(id(to)),
                            port: Some(port),
                            udp,
                            because: format!("w{from}.yaml:{port}"),
                        });
                    }
                }
            }
        }
        cl.put(cl.network(&allows, true)).await;
        let n =
            pairs(&cl, &copies, &all, |from, to, port, same| same || may.contains(&(from, to, port))).await;
        tried += n;
        println!("round {round}: {} permissions, {n} ways tried, each as the policy says", allows.len());
    }
    println!("{tried} ways in all");
    borders(&cl, &copies).await;
    taken_back(&cl, &copies).await;
    forged_closed(&cl, &copies).await;
    own_firewall(&cl).await;
    cl.open_network().await;
    cl.services(&[]).await;
    cl.clean().await;
}
type Placed = (u8, Id, (usize, CopyState));
/// Tries every copy to every copy and every service, and gives how many ways that were.
async fn pairs(
    cl: &Cluster,
    copies: &[Placed],
    services: &[Service],
    may: impl Fn(u8, u8, u16, bool) -> bool,
) -> usize {
    let mut wrong = vec![];
    let mut tried = 0;
    let mut to: BTreeMap<String, (u8, u16, Option<Id>)> = BTreeMap::new();
    for (w, _, (_, c)) in copies {
        for (kind, port) in [("tcp", 9000), ("udp", 9001), ("http", 8080)] {
            to.insert(format!("{kind}:{}:{port}", at(c)), (*w, port, Some(c.copy.clone())));
        }
    }
    for (w, s) in services.iter().enumerate() {
        for (kind, at, port) in [("http", 80, 8080), ("tcp", 90, 9000), ("udp", 91, 9001)] {
            to.insert(format!("{kind}:{}:{at}", s.address), (w as u8, port, None));
        }
    }
    let targets: Vec<String> = to.keys().cloned().collect();
    let targets6: Vec<String> = targets.iter().filter_map(|w| way6(w)).collect();
    let mut six_ok = 0;
    for (w, _, c) in copies {
        let t = Instant::now();
        let got = cl.reach(c, &targets).await;
        // Closed by default holds for IPv6 as well: nothing works there that does not over IPv4, and
        // between copies the same works.
        let got6 = cl.reach(c, &targets6).await;
        for (way, r) in &got {
            let Some(r6) = way6(way).and_then(|w6| got6.get(&w6)) else { continue };
            let direct = to[way].2.is_some();
            // A service of the caller's own workload may lead to the caller, which it always reaches. Each
            // family picks its copy by itself, so one may reach the caller and the other a refused sibling.
            let own = !direct && to[way].0 == *w;
            if (r6.is_ok() && r.is_err() && !own) || (direct && r6.is_ok() != r.is_ok()) {
                wrong.push(format!("w{w} on {}: {way} {r:?}, over IPv6 {r6:?}", cl.m[c.0].name));
            }
            six_ok += usize::from(r6.is_ok());
        }
        for (way, r) in got {
            let (target, port, copy) = &to[&way];
            tried += 1;
            // A copy always reaches itself. A service that also leads to the caller may lead there.
            let itself = copy.as_ref() == Some(&c.1.copy);
            let want = may(*w, *target, *port, itself);
            if copy.is_none() && target == w && !want {
                continue;
            }
            if r.is_ok() != want {
                wrong.push(format!("w{w} on {} → w{target} {way}: {r:?}, wanted {want}", cl.m[c.0].name));
            }
        }
        assert!(t.elapsed() < Duration::from_secs(5), "refused at once, not after a wait");
    }
    assert!(wrong.is_empty(), "{} of {tried} ways are wrong:\n{}", wrong.len(), wrong.join("\n"));
    println!("over IPv6 as well: {six_ok} ways work, none that does not over IPv4");
    tried
}
/// A way out to one server by its name: `backup.test`. In the world of `borders`.
async fn by_name(cl: &Cluster, copies: &[Placed]) {
    let m = &cl.m[0];
    let from = &copies[0];
    let other =
        copies.iter().find(|c| c.2.0 == 0 && c.0 != from.0).expect("another program on the first machine");
    m.sh("ip netns exec world ip address add 10.99.0.3/24 dev eth0; cp /etc/resolv.conf /root/resolv.before; rm -f /etc/resolv.conf; echo nameserver 127.0.0.77 > /etc/resolv.conf; systemd-run --quiet --unit kermanich-test-names node-test-probe names 127.0.0.77:53 /root/names").await;
    let is = async |line: &str| m.sh(&format!("echo '{line}' > /root/names")).await;
    let put = async |host: &str, port| {
        let way = WayOut { from: from.1.clone(), host: host.into(), port, because: "x.yaml:1".into() };
        let mut all = cl.network(&[], true);
        all.iter_mut().for_each(|s| s.ways_out = vec![way.clone()]);
        cl.put(all).await;
    };
    let may = async |c: &Placed, to: &str| {
        let r = cl.reach(&c.2, &[format!("tcp:{to}")]).await;
        r.values().all(Result::is_ok)
    };
    is("backup.test 10.99.0.2").await;
    put("backup.test", 9000).await;
    assert!(!may(from, "10.99.0.2:9000").await, "nobody has asked for the name yet");
    let t = Instant::now();
    assert!(may(from, "backup.test:9000").await, "the first packet comes through");
    println!("a name outside opened within {:?}", t.elapsed());
    assert!(may(from, "10.99.0.2:9000").await && !may(from, "10.99.0.2:9001").await, "one port");
    assert!(!may(from, "10.99.0.3:9000").await, "one server");
    assert!(!may(other, "backup.test:9000").await, "only this program");
    assert!(!may(from, "other.test:9000").await);
    // The service moves. An upload to the old address goes on.
    is("backup.test 10.99.0.3").await;
    sleep(Duration::from_secs(1)).await;
    assert!(
        may(from, "backup.test:9000").await && may(from, "10.99.0.2:9000").await,
        "the new and the old one"
    );
    // Other rules come, and the agent starts anew.
    put("backup.test", 9000).await;
    assert!(may(from, "10.99.0.2:9000").await, "after new rules");
    let before = m.core.seen.lock().unwrap().hellos;
    m.sh("systemctl restart kermanich-node").await;
    m.core.until("the agent is back", 60, |s| (s.hellos > before).then_some(())).await;
    sleep(Duration::from_secs(3)).await;
    assert!(may(from, "10.99.0.2:9000").await, "after a restart of the agent");
    // Whoever owns the name says that it is something of ours.
    for (inside, port) in [
        ("169.254.169.254", 80),
        (&*m.at.to_string(), 5001),
        (&*cl.m[1].at.to_string(), 5001),
        (&*m.address.to_string(), 14620),
    ] {
        put("evil.test", port).await;
        is(&format!("evil.test {inside}")).await;
        assert!(!may(from, &format!("evil.test:{port}")).await, "{inside}");
    }
    put("backup.test", 9000).await;
    cl.put(cl.network(&[], true)).await;
    assert!(!may(from, "10.99.0.2:9000").await && !may(from, "backup.test:9000").await, "taken back");
    // An address needs no question.
    put("10.99.0.2", 9000).await;
    assert!(may(from, "10.99.0.2:9000").await && !may(other, "10.99.0.2:9000").await);
    // Another copy asks with the address of this one. The same question from the right place opens the way.
    put("asked.test", 9000).await;
    is("asked.test 10.99.0.3").await;
    let (me, liar) = (at(&from.2.1), at(&other.2.1));
    for (place, opens) in [(&liar, false), (&me, true)] {
        let line = format!(
            r#"cat > /root/ask.py <<'Y'
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(2); s.bind((sys.argv[1], 0))
s.sendto(b"\x00\x07\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x05asked\x04test\x00\x00\x01\x00\x01", ("169.254.53.1", 53))
try: s.recv(500); print("answered")
except OSError as e: print("nothing", e)
Y
for p in $(pgrep -f "probe serve"); do nsenter -t $p -n ip -4 -o address 2>/dev/null | grep -q " {place}/" && echo found && break; done
nsenter -t $p -n ip address add {me}/32 dev lo 2>/dev/null
nsenter -t $p -n python3 -I /root/ask.py {me}
nsenter -t $p -n ip address del {me}/32 dev lo 2>/dev/null
nft list set inet kermanich asked | grep -c "{me} . 10.99.0.3 . 9000""#
        );
        let r = m.sh(&line).await;
        assert!(r.contains("found"), "{place}: {r}");
        assert_eq!(r.contains("answered"), opens, "{place}: {r}");
        assert_eq!(r.lines().last() == Some("1"), opens, "{place}: {r}");
    }
    m.sh("systemctl stop kermanich-test-names; rm -f /etc/resolv.conf; cp /root/resolv.before /etc/resolv.conf").await;
    cl.put(cl.network(&[], true)).await;
    println!("a way out by name opens one port of one server, for one program");
}
/// The world, the machines, the metadata address, strangers.
async fn borders(cl: &Cluster, copies: &[Placed]) {
    let from = &copies[0].2;
    let machine = cl.m[1].at;
    let to = vec![
        format!("tcp:{}:5001", cl.m[0].at),
        format!("tcp:{machine}:5001"),
        format!("tcp:{}:14620", cl.m[0].address),
        format!("tcp:{}:14620", cl.m[1].address),
        "tcp:169.254.169.254:80".into(),
        "tcp:[fd00:ec2::254]:80".into(),
        format!("tcp:[{}]:14620", six(cl.m[0].address).unwrap()),
        format!("tcp:[{}]:14620", six(cl.m[1].address).unwrap()),
    ];
    let all =
        |to: End, port| Allow { from: End::AnyWorkload, to, port, udp: false, because: "x.yaml:1".into() };
    cl.put(cl.network(&[], true)).await;
    for (w, r) in cl.reach(from, &to).await {
        assert!(r.is_err(), "{w}: {r:?}");
    }
    let name = sh("getent hosts shop.shop.laptop.internal w0.shop.laptop.internal | wc -l");
    assert_eq!(name, "1", "names are answered");
    // `Outside` opens the world and nothing that is ours.
    cl.put(cl.network(&[all(End::Outside, None)], true)).await;
    for (w, r) in cl.reach(from, &to).await {
        assert!(r.is_err(), "outside: {w}: {r:?}");
    }
    // Others are other people's machines, so the test has one of its own: a namespace behind machine 1.
    sh(
        "ip netns add world; ip link add world type veth peer name eth0 netns world; ip address add 10.99.0.1/24 dev world; ip link set world up; ip netns exec world ip address add 10.99.0.2/24 dev eth0; ip netns exec world ip link set eth0 up; ip netns exec world ip route add default via 10.99.0.1; (ip netns exec world node-test-probe serve world >/dev/null 2>&1 &)",
    );
    sleep(Duration::from_secs(1)).await;
    let world = vec!["tcp:10.99.0.2:9000".to_owned()];
    let r = cl.reach(from, &world).await;
    assert!(r.values().all(Result::is_ok), "the world is open: {r:?}");
    // Not over IPv6: copies reach nothing outside there yet.
    sh(
        "ip -6 address add fd99::1/64 dev world nodad; ip netns exec world ip -6 address add fd99::2/64 dev eth0 nodad; ip netns exec world ip -6 route add default via fd99::1",
    );
    sleep(Duration::from_secs(1)).await;
    let r = cl.reach(from, &["tcp:[fd99::2]:9000".to_owned()]).await;
    assert!(r.values().all(Result::is_err), "the world over IPv6: {r:?}");
    cl.put(cl.network(&[all(End::Addresses("10.99.0.0/24".into()), Some(9001))], true)).await;
    assert!(cl.reach(from, &world).await.values().all(Result::is_err), "another port");
    cl.put(cl.network(&[all(End::Addresses("10.99.0.0/24".into()), Some(9000))], true)).await;
    assert!(cl.reach(from, &world).await.values().all(Result::is_ok));
    by_name(cl, copies).await;
    // A stranger next door calls a copy by its address.
    let line = format!("ip netns exec world curl -q -s -m 2 http://{}:8080/; echo code $?", at(&from.1));
    assert!(!sh(&line).contains("code 0"));
    sh("kill $(ip netns pids world); ip netns del world");
    println!("machines, metadata and strangers stay out; the world and single addresses open when asked");
}
/// A permission that is taken back ends the open connection.
async fn taken_back(cl: &Cluster, copies: &[Placed]) {
    let (a, b) = (&copies[0], copies.iter().find(|c| c.0 == 1 && c.2.0 == 2).unwrap());
    let allow = Allow {
        from: End::Workload(a.1.clone()),
        to: End::Workload(b.1.clone()),
        port: Some(8080),
        udp: false,
        because: "a.yaml:3".into(),
    };
    cl.put(cl.network(&[allow], true)).await;
    let (core, copy) = (cl.m[a.2.0].core.clone(), a.2.1.copy.clone());
    let line = format!("http {}:8080 / 1 400 100", at(&b.2.1));
    let t = tokio::spawn(async move { core.probe(&copy, &line).await });
    sleep(Duration::from_millis(1500)).await;
    cl.put(cl.network(&[], true)).await;
    let r = t.await.unwrap();
    let good = count(&r, "w1 200");
    assert!((100..300).contains(&good) && r["failed"].as_u64().unwrap() == 400 - good, "{r}");
    println!("a permission taken back ends a connection that was open ({good} of 400 requests)");
}
/// With both ends checked: an unknown sender of the right machine is dropped without a word.
async fn forged_closed(cl: &Cluster, copies: &[Placed]) {
    let target = copies.iter().find(|c| c.2.0 == 0).unwrap();
    let any = Allow {
        from: End::Workload(target.1.clone()),
        to: End::Workload(target.1.clone()),
        port: None,
        udp: false,
        because: "x:1".into(),
    };
    cl.put(cl.network(&[any], true)).await;
    let n = || {
        sh("nft list counter inet kermanich unknown | grep -o 'packets [0-9]*' | cut -d' ' -f2")
            .parse::<u64>()
            .unwrap()
    };
    let before = n();
    let r = cl.m[1].sh(&format!("ip address add 100.64.1.222/32 dev kerm0; curl -q -s -m 2 --interface 100.64.1.222 http://{}:8080/; echo code $?; ip address del 100.64.1.222/32 dev kerm0", at(&target.2.1))).await;
    assert!(r.contains("code 28"), "no answer at all: {r}");
    assert!(n() > before);
    println!("an unknown sender gets no answer");
}
/// The machine's own firewall, and its undo.
async fn own_firewall(cl: &Cluster) {
    let m = &cl.m[2];
    let open = |p: u16| format!("timeout 2 bash -c '</dev/tcp/{}/{p}' && echo open", m.at);
    m.sh("(node-test-probe serve x >/dev/null 2>&1 &) ; true").await;
    sleep(Duration::from_millis(500)).await;
    assert_eq!(sh(&open(9000)), "open");
    let host = |ports: Vec<HostPort>| {
        let mut s = cl.network(&[], true);
        s[2].host = Some(ports);
        s
    };
    let port = |port, from: &[&str]| HostPort {
        port,
        udp: false,
        from: strings(from),
        because: "node.yaml:1".into(),
    };
    cl.put(host(vec![port(5001, &[]), port(8080, &["10.0.0.0/8"])])).await;
    assert_ne!(sh(&open(9000)), "open", "nobody has opened it");
    assert_ne!(sh(&open(8080)), "open", "open for others only");
    assert_eq!(m.sh("echo here").await, "here");
    let net = format!("{}/32", cl.m[0].at);
    cl.put(host(vec![port(5001, &[]), port(8080, &[&net])])).await;
    assert_eq!(sh(&open(8080)), "open");
    // Neighbours and the tunnel go on.
    sleep(Duration::from_secs(4)).await;
    assert!(sees(cl, 0, 2).await && sees(cl, 2, 0).await);
    // A firewall after which no core can be reached does not stay.
    m.sh("nft add table inet cut; nft 'add chain inet cut out { type filter hook output priority 0; }'; nft add rule inet cut out tcp dport 14610 ct state new drop").await;
    cl.put(host(vec![])).await;
    assert_ne!(sh(&open(8080)), "open", "closed for now");
    let begin = Instant::now();
    m.core
        .until("the old firewall is back", 90, |s| {
            s.network_refused.values().find(|w| w.contains("old one is back")).cloned()
        })
        .await;
    assert_eq!(sh(&open(8080)), "open");
    println!("a firewall that locks the core out is taken back after {} s", begin.elapsed().as_secs());
    m.sh("pkill -f 'node-test-probe serve [x]'").await;
    m.sh("nft delete table inet cut").await;
    cl.put(cl.network(&[], true)).await;
    println!("the machine's own firewall opens what is asked for");
}

/// Copies move between machines under load.
pub async fn moves(c: &Arc<Core>) {
    let cl = Cluster::open(c).await;
    let mut dice = Dice::new();
    cl.open_network().await;
    let client = cl.copies("client", "c").await.remove(0);
    let workload = Id::fresh();
    let copy = || {
        let mut a = probe(&cl.image, "shop", "v1");
        a.workload_id = workload.clone();
        a
    };
    let mut shop_copies = vec![];
    for (i, m) in cl.m.iter().enumerate() {
        let a = copy();
        m.core.assign(&a);
        shop_copies.push((i, m.core.ready(&a.copy).await));
    }
    // Closed, with the one permission that is needed. Each new copy has to become known in time.
    let caller = cl.m[client.0].core.wanted.lock().unwrap().copies[&client.1.copy].workload_id.clone();
    let allow = |udp| Allow {
        from: End::Workload(caller.clone()),
        to: End::Workload(workload.clone()),
        port: None,
        udp,
        because: "client.yaml:1".into(),
    };
    let allows = [allow(false), allow(true)];
    cl.put(cl.network(&allows, true)).await;
    let id = Id::fresh();
    let service = |l: &[(usize, CopyState)]| {
        let to: Vec<(&CopyState, &str)> = l.iter().map(|c| (&c.1, "v1")).collect();
        let mut s = shop(&id, &to, vec![]);
        for p in &mut s.ports {
            p.targets.iter_mut().zip(l).for_each(|(t, c)| t.node = Some(cl.m[c.0].node.clone()));
        }
        s
    };
    cl.services(&[service(&shop_copies)]).await;
    cl.until("the proxy serves", 180, |_, s| s.proxy.as_ref().is_some_and(|p| p.serves)).await;
    let core = cl.m[0].core.clone();
    let load = |line: &str| {
        let (core, copy, line) = (core.clone(), client.1.copy.clone(), line.to_owned());
        tokio::spawn(async move { core.probe(&copy, &line).await })
    };
    let replacements: u64 = std::env::var("MOVES").ok().and_then(|n| n.parse().ok()).unwrap_or(200);
    // As long as the replacements take.
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let (me, done) = (load("http shop.shop.laptop.internal:80 /slow/20 100 1 1"), stop.clone());
    no_failure(&me.await.unwrap());
    let one = {
        let (core, copy) = (core.clone(), client.1.copy.clone());
        tokio::spawn(async move {
            let mut all = vec![];
            while !done.load(Relaxed) {
                let line = "http shop.shop.laptop.internal:80 /slow/20 100 5000 1000";
                let direct = "tcp shop.shop.laptop.internal:90 500";
                let (a, b) = tokio::join!(core.probe(&copy, line), core.probe(&copy, direct));
                all.extend([a, b]);
            }
            all
        })
    };
    let begin = Instant::now();
    for _ in 0..replacements {
        // A new copy somewhere, then an old one goes. The order to stop comes at once.
        let m = dice.roll(cl.m.len() as u64) as usize;
        let a = copy();
        cl.m[m].core.assign(&a);
        shop_copies.push((m, cl.m[m].core.ready(&a.copy).await));
        let news = cl.network(&allows, true);
        let services_first = dice.roll(2) == 0;
        let tell = || cl.m.iter().zip(news).for_each(|(m, s)| m.core.network_change(s));
        let mut tell = Some(tell);
        if !services_first {
            tell.take().unwrap()();
        }
        let old = shop_copies.remove(dice.roll(3) as usize);
        let revision = cl.many.next();
        for m in &cl.m {
            m.core.services_change(services(revision, vec![service(&shop_copies)]));
        }
        if let Some(tell) = tell {
            sleep(Duration::from_millis(dice.roll(100))).await;
            tell();
        }
        // Sometimes the others hear of it only from the machine itself.
        if dice.roll(2) == 0 {
            cl.until("in force", 30, |_, s| s.applied.0 >= revision).await;
        }
        cl.m[old.0].core.stop(&old.1.copy);
        cl.m[old.0].core.gone(&old.1.copy).await;
    }
    let took = begin.elapsed();
    stop.store(true, Relaxed);
    let all = one.await.unwrap();
    let sum = |what: &str| all.iter().map(|r| r[what].as_u64().unwrap()).sum::<u64>();
    let good: u64 = all.iter().map(|r| count(r, "v1 200") + count(r, "v1 ok")).sum();
    let worst = all.iter().map(|r| r["worst"].as_u64().unwrap()).max().unwrap();
    println!(
        "{replacements} replacements in {} s: {good} good, {} failed, slowest {worst} ms",
        took.as_secs(),
        sum("failed")
    );
    let bad: Vec<_> = all.iter().filter(|r| r["failed"] != 0).collect();
    assert!(bad.is_empty(), "{bad:?}");

    cl.open_network().await;
    slow_neighbours(&cl, &client, &mut shop_copies, &service).await;
    lasting(&cl, &client).await;
    secrets(&cl).await;
    cl.services(&[]).await;
    cl.clean().await;
}
/// The order to stop goes to one machine. The others hear of it 150 ms later, and the kernel does not try
/// a second copy: only waiting for them keeps every connection good.
async fn slow_neighbours(
    cl: &Cluster,
    client: &(usize, CopyState),
    all: &mut Vec<(usize, CopyState)>,
    service: &impl Fn(&[(usize, CopyState)]) -> Service,
) {
    let direct = |l: &[(usize, CopyState)]| {
        let mut s = service(l);
        for p in s.ports.iter_mut().filter(|p| p.port == 90) {
            p.targets.iter_mut().for_each(|t| t.port = 8080);
        }
        s
    };
    all.clear();
    for m in [1, 2, 1, 2, 1, 2] {
        let a = probe(&cl.image, "shop", "v1");
        cl.m[m].core.assign(&a);
        all.push((m, cl.m[m].core.ready(&a.copy).await));
    }
    cl.services(&[direct(all)]).await;
    for m in &cl.m[1..] {
        m.sh("tc qdisc add dev kermw root netem delay 150ms").await;
    }
    let (core, copy) = (cl.m[0].core.clone(), client.1.copy.clone());
    let load = tokio::spawn(async move {
        core.probe(&copy, "http shop.shop.laptop.internal:90 / 400 6000 600 fresh").await
    });
    sleep(Duration::from_secs(2)).await;
    for _ in 0..4 {
        let old = all.remove(0);
        cl.m[old.0].core.stop(&old.1.copy);
        cl.m[old.0].core.gone(&old.1.copy).await;
    }
    let r = load.await.unwrap();
    for m in &cl.m[1..] {
        m.sh("tc qdisc del dev kermw root").await;
    }
    println!("4 copies stopped while the others hear of it 150 ms later: {} of 6,000 failed", r["failed"]);
    no_failure(&r);
}
/// A copy keeps its address and its name on another machine.
async fn lasting(cl: &Cluster, client: &(usize, CopyState)) {
    let address = Ipv4Addr::new(100, 104, 0, 7);
    let copy = || {
        let mut a = probe(&cl.image, "pg", "v1");
        (a.lasting_address, a.name) = (Some(address), Some("pg-0".into()));
        a.needs = strings(&["lasting-address"]);
        a
    };
    let name = |mut l: Vec<NetworkState>| {
        for s in &mut l {
            s.names =
                vec![NameEntry { name: "pg-0.pg.shop.laptop.internal".into(), addresses: vec![address] }];
        }
        l
    };
    let reach = async |m: usize, a: &Assignment| {
        cl.m[m].core.assign(a);
        let s = cl.m[m].core.ready(&a.copy).await;
        assert_eq!(s.address, Some(address));
        cl.put(name(cl.network(&[], false))).await;
        let me = cl.m[m]
            .core
            .exec(
                &a.copy,
                &["/probe", "http", &format!("{}:8080", at(&client.1)), "/", "1", "1", "0"],
                None,
                false,
            )
            .await
            .0;
        assert!(me.contains(&format!("\"{address}\":1")), "it also calls others under this address: {me}");
        let r = cl.probe(client, "http pg-0.pg.shop.laptop.internal:8080 / 2 100 0").await;
        no_failure(&r);
    };
    let (one, two) = (copy(), copy());
    reach(1, &one).await;
    cl.m[1].core.stop(&one.copy);
    cl.m[1].core.gone(&one.copy).await;
    let t = Instant::now();
    reach(2, &two).await;
    println!("pg-0 moved to another machine and kept its address, {} ms", t.elapsed().as_millis());
    let mut odd = copy();
    odd.needs.push("teleport".into());
    cl.m[1].core.assign(&odd);
    cl.m[1]
        .core
        .until("refused", 20, |s| s.copies.get(&odd.copy).filter(|c| c.text.contains("teleport")).cloned())
        .await;
}
/// The envelope reaches a joined machine.
async fn secrets(cl: &Cluster) {
    let m = &cl.m[2];
    let v = kermanich_proto::secrets::VersionRef { namespace: Id::fresh(), secret: Id::fresh(), version: 1 };
    m.core.secret(&v, &[("password", "from afar")]);
    let mut a = probe(&cl.image, "withsecret", "v1");
    a.secrets = vec![v.clone()];
    a.containers[0].files = vec![File {
        path: "/etc/password".into(),
        content: FileContent::Secret { what: v, key: "password".into() },
    }];
    m.core.assign(&a);
    m.core.ready(&a.copy).await;
    let f = m.sh(&format!("cat /run/kermanich-node/copies/{}/c/main/files/0", a.copy)).await;
    assert_eq!(f, "from afar");
    println!("a secret arrived on a joined machine");
}
