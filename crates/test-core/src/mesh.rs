//! Calls between programs: weights, numbers, and what happens when the proxy has gone.
use crate::{core::Core, make::*, sh};
use kermanich_model::Id;
use kermanich_proto::node::*;
use serde_json::Value;
use std::{net::Ipv4Addr, sync::Arc, time::Duration};
use tokio::time::{Instant, sleep};

const SHOP: &str = "shop.shop.laptop.internal";

/// An image with our own test program and the libraries that it needs. Serves it from this machine.
pub async fn probe_image() -> String {
    probe_image_at("127.0.0.1:5555").await
}
pub async fn probe_image_at(at: &str) -> String {
    let mut b = tar::Builder::new(Vec::new());
    let mut add = |name: &str, from: &str| {
        raw_entry(
            &mut b,
            name.trim_start_matches('/'),
            tar::EntryType::Regular,
            "",
            &std::fs::read(from).unwrap(),
        );
    };
    add("probe", "/usr/local/bin/node-test-probe");
    for l in sh("ldd /usr/local/bin/node-test-probe | grep -o '/[^ ]*'").lines() {
        add(l, l);
    }
    let mut r = Registry::default();
    let image = r.image(at, vec![b.into_inner().unwrap()]);
    r.serve(at).await;
    image
}
pub fn probe(image: &str, name: &str, version: &str) -> Assignment {
    let mut c = container("main", Role::Main, &["/probe", "serve", version]);
    c.image = image.into();
    c.ports = vec![Port { name: "http".into(), number: 8080, udp: false }];
    c.ready = Some(http_check("/ready"));
    c.processes = 256;
    c.memory_bytes = 128 << 20;
    c.cpu_milli = 500;
    let mut a = assignment(name, vec![c]);
    (a.version, a.grace_seconds) = (version.into(), 15);
    a
}
pub fn part(version: &str, weight: u32) -> Part {
    Part { version: version.into(), weight }
}
/// `http` on 80, `grpc` on 81, `tcp` on 90, `udp` on 91, all to the same copies.
pub fn shop(id: &Id, to: &[(&CopyState, &str)], split: Vec<Part>) -> Service {
    let port = |port, protocol: &str, at| ServicePort {
        port,
        udp: protocol == "udp",
        protocol: protocol.into(),
        targets: to
            .iter()
            .map(|(c, v)| Target {
                copy: c.copy.clone(),
                address: c.address.unwrap(),
                port: at,
                version: (*v).into(),
                node: None,
            })
            .collect(),
    };
    Service {
        id: id.clone(),
        names: vec![SHOP.into()],
        address: Ipv4Addr::new(100, 112, 0, 20),
        ports: vec![
            port(80, "http", 8080),
            port(81, "grpc", 8080),
            port(90, "tcp", 9000),
            port(91, "udp", 9001),
        ],
        no_targets_because: to.is_empty().then(|| "scaled to zero".into()),
        split,
        same_node_only: false,
    }
}
impl Core {
    /// Runs the test program in a copy.
    pub async fn probe(&self, copy: &Id, args: &str) -> Value {
        let line: Vec<&str> = std::iter::once("/probe").chain(args.split(' ')).collect();
        let (out, code) = self.exec(copy, &line, None, false).await;
        assert_eq!(code, Some(0), "{args}: {out}");
        serde_json::from_str(out.lines().next().unwrap()).unwrap_or_else(|e| panic!("{e}: {out}"))
    }
    pub async fn in_force(&self, revision: u64) {
        self.until("the services are in force", 60, |s| (s.applied.0 >= revision).then_some(())).await;
    }
    pub async fn proxy_serves(&self, yes: bool, seconds: u64) -> Duration {
        let t = Instant::now();
        let f = |s: &crate::core::Seen| s.proxy.as_ref().filter(|p| p.serves == yes).map(|_| ());
        self.until(if yes { "the proxy serves" } else { "the kernel serves" }, seconds, f).await;
        t.elapsed()
    }
    /// Numbers that were read after this call.
    pub async fn numbers(&self, service: &Id, port: u16, version: &str) -> VersionNumbers {
        let now = kermanich_hold::logs::now_ms();
        // Envoy collects what its threads counted every 5 s.
        self.until("new numbers", 30, |s| {
            let n = s.numbers.as_ref().filter(|n| n.at > now + 6_000)?;
            let one = n
                .versions
                .iter()
                .find(|v| (&v.service, v.port, v.version.as_str()) == (service, port, version));
            one.cloned()
        })
        .await
    }
}
pub fn count(v: &Value, what: &str) -> u64 {
    v["answers"][what].as_u64().unwrap_or(0)
}
pub fn no_failure(v: &Value) {
    let still = v["stood_still"].as_u64().unwrap();
    assert_eq!(v["failed"], 0, "the caller's machine stood still for up to {still} ms: {v}");
}
fn percent(part: u64, all: u64) -> f64 {
    part as f64 * 100.0 / all as f64
}
struct Shop {
    id: Id,
    client: CopyState,
    v1: Vec<CopyState>,
    v2: CopyState,
}
impl Shop {
    async fn open(c: &Arc<Core>) -> Shop {
        let image = probe_image().await;
        let all = [("shop", "v1"), ("shop", "v1"), ("shop", "v2"), ("client", "c")]
            .map(|(n, v)| probe(&image, n, v));
        all.iter().for_each(|a| c.assign(a));
        let mut s = vec![];
        for a in &all {
            s.push(c.ready(&a.copy).await);
        }
        let client = s.pop().unwrap();
        let v2 = s.pop().unwrap();
        Shop { id: Id::fresh(), client, v1: s, v2 }
    }
    fn services(&self, revision: u64, v1: u32, v2: u32) -> Services {
        let to = [(&self.v1[0], "v1"), (&self.v1[1], "v1"), (&self.v2, "v2")];
        services(revision, vec![shop(&self.id, &to, vec![part("v1", v1), part("v2", v2)])])
    }
}
fn http(n: &VersionNumbers) -> &HttpCounts {
    n.http.known().unwrap_or_else(|| panic!("{n:?}"))
}
fn connections(n: &VersionNumbers) -> &ConnectionCounts {
    n.connections.known().unwrap_or_else(|| panic!("{n:?}"))
}

/// Calls that come in through the edge, of both kinds on the same listener. A plain answer has no
/// grpc-status, and that must not count as an error.
pub async fn edge_numbers(c: &Arc<Core>) {
    let s = Shop::open(c).await;
    c.services(s.services(1, 1, 0));
    c.in_force(1).await;
    let rule = |path: &str, port| EdgeRule {
        path: path.into(),
        service: s.id.clone(),
        port,
        timeout_ms: 5000,
        namespace: None,
    };
    let host = EdgeHost {
        route: "Route/shop".into(),
        hosts: vec!["shop.example.test".into()],
        http: HttpMode::Serve,
        rules: vec![rule("/", 80), rule("/t.Shop/", 81)],
        certificates: vec![],
    };
    c.edge(Edge {
        revision: 1,
        http_port: 80,
        https_port: 443,
        hosts: vec![host],
        tracing: None,
        ..Edge::default()
    });
    c.until("the edge is in force", 200, |s| (s.applied.1 == 1).then_some(())).await;
    c.proxy_serves(true, 120).await;
    std::fs::write("/tmp/grpc-empty", [0u8; 5]).unwrap();
    let call = |path: &str, more: &str| {
        sh(&format!(
            "curl -q -s -m 5 -o /dev/null -w '%{{http_code}}' --cacert /var/lib/kermanich-node/edge-ca.pem --resolve shop.example.test:443:127.0.0.1 {more} https://shop.example.test{path}"
        ))
    };
    let grpc = "--http2 -H 'content-type: application/grpc' -H 'te: trailers' --data-binary @/tmp/grpc-empty";
    for (path, more, times, code) in [
        ("/", "", 10, "200"),
        ("/", "--http2", 5, "200"),
        ("/500", "", 4, "500"),
        ("/404", "", 3, "404"),
        ("/t.Shop/Good", grpc, 6, "200"),
        ("/t.Shop/Fault", grpc, 2, "200"),
        ("/t.Shop/NotFound", grpc, 1, "200"),
    ] {
        for _ in 0..times {
            assert_eq!(call(path, more), code, "{path} {more}");
        }
    }
    let (plain, g) = (c.numbers(&s.id, 80, "v1").await, c.numbers(&s.id, 81, "v1").await);
    let of = |n: &VersionNumbers| (http(n).requests, http(n).errors, http(n).client_errors);
    println!(
        "through the edge: http {:?}, grpc {:?} (requests, errors, the caller's errors)",
        of(&plain),
        of(&g)
    );
    assert_eq!(of(&plain), (22, 4, 3));
    assert_eq!(of(&g), (9, 2, 1));
    c.edge(Edge {
        revision: 2,
        http_port: 80,
        https_port: 443,
        hosts: vec![],
        tracing: None,
        ..Edge::default()
    });
    c.until("no routes", 60, |s| (s.applied.1 == 2).then_some(())).await;
    c.forget_edge();
}
pub async fn weights(c: &Arc<Core>) {
    let s = Shop::open(c).await;
    c.services(s.services(1, 95, 5));
    c.in_force(1).await;
    c.proxy_serves(true, 120).await;
    let client = &s.client.copy;
    let me = s.client.address.unwrap().to_string();
    // The proxy is new, so these are the first numbers.
    let before = [c.numbers(&s.id, 80, "v1").await, c.numbers(&s.id, 80, "v2").await];
    assert_eq!(before.map(|n| http(&n).requests), [0, 0], "no traffic is a number, and it is 0");

    let r = c.probe(client, &format!("http {SHOP}:80 / 50 100000 0")).await;
    no_failure(&r);
    let (v1, v2) = (count(&r, "v1 200"), count(&r, "v2 200"));
    let share = percent(v2, 100_000);
    println!("http: {share:.2} % of 100,000 requests in {} ms, slowest {} ms", r["millis"], r["worst"]);
    assert_eq!(v1 + v2, 100_000);
    assert!((4.5..=5.5).contains(&share), "{share}");
    assert_eq!(r["seen"].as_object().unwrap().keys().collect::<Vec<_>>(), [&me], "the copy sees its caller");

    let r = c.probe(client, &format!("tcp {SHOP}:90 10000")).await;
    no_failure(&r);
    let tcp = [count(&r, "v1 ok"), count(&r, "v2 ok")];
    println!("tcp: {:.2} % of 10,000 connections", percent(tcp[1], 10_000));
    assert!((4.0..=6.0).contains(&percent(tcp[1], 10_000)), "{r}");
    let r = c.probe(client, &format!("udp {SHOP}:91 10000")).await;
    let udp = [count(&r, "v1 ok"), count(&r, "v2 ok")];
    println!("udp: {:.2} % of 10,000 flows, {} without an answer", percent(udp[1], 10_000), r["failed"]);
    assert!((4.0..=6.0).contains(&percent(udp[1], 10_000)), "{r}");

    let r = c.probe(client, &format!("grpc {SHOP}:81 /t.Shop/Good 10000")).await;
    no_failure(&r);
    let grpc = [count(&r, "v1 0"), count(&r, "v2 0")];
    println!("grpc: {:.2} % of 10,000 calls over one connection", percent(grpc[1], 10_000));
    assert!((4.0..=6.0).contains(&percent(grpc[1], 10_000)), "{r}");

    // Errors of each kind, all to one version.
    c.services(s.services(2, 0, 1));
    c.in_force(2).await;
    for (path, n, want) in [("/500", 30, "v2 500"), ("/404", 20, "v2 404")] {
        let r = c.probe(client, &format!("http {SHOP}:80 {path} 5 {n} 0")).await;
        assert_eq!(count(&r, want), n, "{r}");
    }
    let r = c.probe(client, &format!("http {SHOP}:80 /cut 5 10 0")).await;
    assert_eq!(r["failed"], 10, "{r}");
    let r = c.probe(client, &format!("grpc {SHOP}:81 /t.Shop/Fault 7")).await;
    assert_eq!(count(&r, "v2 13"), 7, "{r}");
    let r = c.probe(client, &format!("grpc {SHOP}:81 /t.Shop/NotFound 3")).await;
    assert_eq!(count(&r, "v2 5"), 3, "{r}");

    // Every number against what the client and the programs counted.
    let n = [c.numbers(&s.id, 80, "v1").await, c.numbers(&s.id, 80, "v2").await];
    let h = [http(&n[0]), http(&n[1])];
    assert_eq!((h[0].requests, h[0].errors, h[0].client_errors), (v1, 0, 0));
    assert_eq!((h[1].requests, h[1].errors, h[1].client_errors), (v2 + 60, 40, 20));
    for x in h {
        let all = x.millis.last().unwrap().1;
        assert!(x.requests - all <= 1 && x.active == 0, "{x:?}");
    }
    let g = [c.numbers(&s.id, 81, "v1").await, c.numbers(&s.id, 81, "v2").await];
    let g = g.each_ref().map(http);
    assert_eq!((g[0].requests, g[0].errors), (grpc[0], 0));
    assert_eq!((g[1].requests, g[1].errors, g[1].client_errors), (grpc[1] + 10, 7, 3));
    for (i, v) in ["v1", "v2"].into_iter().enumerate() {
        let t = c.numbers(&s.id, 90, v).await;
        assert!(matches!(t.http, Measured::Missing(_)));
        let t = connections(&t);
        assert_eq!((t.opened, t.refused), (tcp[i], Some(0)), "{v} {t:?}");
        assert!(t.answered.unwrap().abs_diff(tcp[i]) <= tcp[i] / 1000, "{t:?}");
        let u = c.numbers(&s.id, 91, v).await;
        let u = connections(&u);
        assert!(
            u.opened >= udp[i] && u.opened - udp[i] <= r["failed"].as_u64().unwrap_or(0) + 20,
            "{u:?} {udp:?}"
        );
        assert_eq!(u.answered, None);
    }
    let mut own = 0;
    for x in &s.v1 {
        let r = c
            .exec(&x.copy, &["/probe", "http", "127.0.0.1:8080", "/count", "1", "1", "0"], None, false)
            .await
            .0;
        // The answer itself is JSON, so it stands as a name.
        let r: Value = serde_json::from_str(r.lines().next().unwrap()).unwrap();
        let t = r["answers"].as_object().unwrap().keys().next().unwrap().trim_end_matches(" 200").to_owned();
        own += serde_json::from_str::<Value>(&t).unwrap()["requests"].as_u64().unwrap();
    }
    assert_eq!(own, v1 + grpc[0], "what the programs counted");

    // Connections that a copy refuses.
    let mut l = s.services(3, 0, 1);
    l.services[0].ports[2].targets.iter_mut().for_each(|t| t.port = 9999);
    c.services(l);
    c.in_force(3).await;
    let r = c.probe(client, &format!("tcp {SHOP}:90 25")).await;
    assert_eq!(r["failed"], 25);
    let t = c.numbers(&s.id, 90, "v2").await;
    assert_eq!((connections(&t).opened, connections(&t).refused), (tcp[1] + 25, Some(25)));

    // Programs on the machine itself, and a copy that calls its own service.
    let r = sh(&format!("node-test-probe http {SHOP}:80 / 5 100 0"));
    let r: Value = serde_json::from_str(&r).unwrap_or_else(|_| panic!("{r}"));
    no_failure(&r);
    assert_eq!(r["seen"].as_object().unwrap().keys().collect::<Vec<_>>(), ["100.64.0.0"]);
    let r = c.probe(&s.v2.copy, &format!("http {SHOP}:80 / 5 100 0")).await;
    no_failure(&r);
    assert_eq!(count(&r, "v2 200"), 100);

    // The agent starts again: the proxy keeps its work, and the numbers show the gap.
    let begin = c.seen.lock().unwrap().numbers.clone().unwrap().agent_started;
    let load = {
        let (c, client) = (c.clone(), client.clone());
        tokio::spawn(async move { c.probe(&client, &format!("http {SHOP}:80 / 10 5000 1000 fresh")).await })
    };
    sleep(Duration::from_secs(1)).await;
    let hellos = c.seen.lock().unwrap().hellos;
    sh("systemctl kill -s KILL kermanich-node");
    c.until("back", 60, |s| (s.hellos > hellos).then_some(())).await;
    // The answer of a session is lost with the agent, so the service is asked again.
    load.abort();
    let r = c.probe(client, &format!("http {SHOP}:80 / 10 2000 1000 fresh")).await;
    no_failure(&r);
    let n = c.numbers(&s.id, 80, "v2").await;
    assert!(http(&n).requests > h[1].requests, "Envoy went on counting: {n:?}");
    let later = c.seen.lock().unwrap().numbers.clone().unwrap().agent_started;
    assert!(later > begin);
    assert!(matches!(n.connections.known(), Some(k) if k.since == later));
}

/// Envoy is killed, then frozen, under load.
pub async fn proxy_dies(c: &Arc<Core>) {
    let s = Shop::open(c).await;
    c.services(s.services(1, 1, 1));
    c.in_force(1).await;
    c.proxy_serves(true, 120).await;
    let envoy = "pgrep -x envoy | head -1";
    for (how, seconds) in [("KILL", 0), ("STOP", 6)] {
        let (me, client) = (c.clone(), s.client.copy.clone());
        let load =
            tokio::spawn(
                async move { me.probe(&client, &format!("http {SHOP}:80 / 100 10000 500 fresh")).await },
            );
        let (me, client) = (c.clone(), s.client.copy.clone());
        let same = tokio::spawn(async move { me.probe(&client, &format!("ports {SHOP}:80 20")).await });
        sleep(Duration::from_secs(4)).await;
        if how == "KILL" {
            // Also the next ones, so that it really is away for a while.
            sh("for i in $(seq 20); do kill -KILL $(pgrep -x envoy); sleep 0.2; done");
        } else {
            sh(&format!("kill -{how} $({envoy})"));
        }
        let took = c.proxy_serves(false, 10).await;
        let missing = c.until("no number while nobody can read it", 20, |s| {
            let n = s.numbers.as_ref()?.versions.iter().find(|v| v.port == 80)?.http.clone();
            match n {
                Measured::Missing(why) => Some(why),
                Measured::Known(_) => None,
            }
        });
        println!("{how}: the kernel serves after {} ms; {}", took.as_millis(), missing.await);
        if seconds > 0 {
            sleep(Duration::from_secs(seconds)).await;
            sh(&format!("kill -CONT $({envoy})"));
        }
        let r = load.await.unwrap();
        let window = r["failed_to"].as_u64().unwrap() - r["failed_from"].as_u64().unwrap();
        println!("{how}: {} of 10,000 failed within {window} ms: {}", r["failed"], r["errors"]);
        assert!(window <= 2_000, "{r}");
        assert!(count(&r, "v1 200") > 3_000 && count(&r, "v2 200") > 3_000, "the weights hold as well: {r}");
        let r = same.await.unwrap();
        let window = r["failed_to"].as_u64().unwrap() - r["failed_from"].as_u64().unwrap();
        println!("{how}: from the same ports, {} failed within {window} ms: {}", r["failed"], r["errors"]);
        assert!(r["failed"].as_u64().unwrap() > 0 || how == "STOP", "the proxy was away: {r}");
        assert!(window <= 4_000, "a port that was refused once works again: {r}");
        let back = c.proxy_serves(true, 90).await;
        println!("{how}: the proxy serves again after {} s", back.as_secs());
        let r = c.probe(&s.client.copy, &format!("http {SHOP}:80 / 10 1000 0")).await;
        no_failure(&r);
        let n = c.numbers(&s.id, 80, "v1").await;
        assert!(http(&n).requests >= 400, "{n:?}");
    }
}

/// 100 other weights under 1,000 requests a second, copies that come and go, and a refusal.
pub async fn weight_changes(c: &Arc<Core>) {
    let mut s = Shop::open(c).await;
    c.services(s.services(1, 95, 5));
    c.in_force(1).await;
    c.proxy_serves(true, 120).await;
    let load = |requests: u64, how: &'static str| {
        let (me, client) = (c.clone(), s.client.copy.clone());
        tokio::spawn(async move {
            me.probe(&client, &format!("http {SHOP}:80 /slow/20 100 {requests} 1000{how}")).await
        })
    };
    let (one, two) = (load(20_000, ""), load(20_000, " fresh"));
    let begin = Instant::now();
    let mut slowest = Duration::ZERO;
    for i in 2..102u32 {
        let t = Instant::now();
        c.services(s.services(i.into(), 100 - i % 100, i % 100));
        c.in_force(i.into()).await;
        slowest = slowest.max(t.elapsed());
        sleep(Duration::from_millis(100)).await;
    }
    println!(
        "100 changes in {} ms, the slowest took {} ms",
        begin.elapsed().as_millis(),
        slowest.as_millis()
    );
    for r in [one.await.unwrap(), two.await.unwrap()] {
        no_failure(&r);
        assert!(count(&r, "v1 200") > 1_000 && count(&r, "v2 200") > 1_000, "{r}");
    }
    // A copy is replaced again and again. The order to stop comes without any other word.
    let image = s_image(c, &s.v2.copy);
    let load = load(20_000, "");
    let mut revision = 200;
    let begin = Instant::now();
    let mut n = 0;
    while begin.elapsed() < Duration::from_secs(16) {
        let a = probe(&image, "shop", "v2");
        c.assign(&a);
        let new = c.ready(&a.copy).await;
        let old = std::mem::replace(&mut s.v2, new);
        revision += 1;
        c.services(s.services(revision, 50, 50));
        c.stop(&old.copy);
        c.gone(&old.copy).await;
        n += 1;
    }
    let r = load.await.unwrap();
    println!("{n} copies replaced: {r}");
    no_failure(&r);
    assert!(n >= 5);

    // Envoy takes at most 2^32 - 1 as the sum of weights.
    revision += 1;
    c.services(s.services(revision, u32::MAX, u32::MAX));
    let why = c.until("refused", 30, |s| s.services_refused.get(&revision).cloned()).await;
    println!("Envoy says: {why}");
    assert!(!why.is_empty() && c.seen.lock().unwrap().applied.0 < revision);
    let r = c.probe(&s.client.copy, &format!("http {SHOP}:80 / 10 1000 0")).await;
    no_failure(&r);
    let r = c.probe(&s.client.copy, &format!("tcp {SHOP}:90 1000")).await;
    no_failure(&r);
    assert!(count(&r, "v2 ok") > 300, "the kernel also goes on with the previous weights: {r}");
    c.services(s.services(revision + 1, 1, 0));
    c.in_force(revision + 1).await;
    let r = c.probe(&s.client.copy, &format!("http {SHOP}:80 / 10 1000 0")).await;
    assert_eq!(count(&r, "v1 200"), 1000, "{r}");
}
fn s_image(c: &Core, copy: &Id) -> String {
    c.wanted.lock().unwrap().copies[copy].containers[0].image.clone()
}
