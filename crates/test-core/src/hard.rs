//! What must hold when things go wrong.
use crate::{core::Core, load::*, make::*, sh};
use kermanich_hold::plan::{read_json, write_json};
use kermanich_model::Id;
use kermanich_proto::{node::*, secrets::VersionRef};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, net::Ipv4Addr, path::Path, sync::Arc, time::Duration};
use tokio::time::sleep;

const VIP: Ipv4Addr = Ipv4Addr::new(100, 112, 0, 10);
const DATA: &str = "/var/lib/kermanich-node";

/// A 32-bit program for x86: `socketcall(SYS_SOCKET, [AF_ALG, SOCK_SEQPACKET, 0])`. It ends with 0 if it got the
/// socket, else with the error. Assembled from ten lines, without its section table.
const SOCKETCALL: &str = "7f454c46010101000000000000000000020003000100000054800408340000000000000000000000340020000100000000000000010000005400000054800408548004083900000039000000070000000100000083ec0cc7042426000000c744240405000000c744240800000000b866000000bb0100000089e1cd8031db85c0790489c3f7dbb801000000cd80";

pub async fn containment(c: &Arc<Core>) {
    let mut a = web("prison", "x");
    a.containers[0].scratch =
        vec![Scratch { path: "/tmp".into(), name: "t".into(), bytes: 1 << 20, memory: true }];
    // 64 processes at once need more on amd64 than what `web` has.
    a.containers[0].memory_bytes = 96 << 20;
    let neighbour = web("neighbour", "x");
    c.assign(&a);
    c.assign(&neighbour);
    c.ready(&a.copy).await;
    c.ready(&neighbour.copy).await;
    let run = async |line: &str| c.exec(&a.copy, &["sh", "-c", line], None, false).await;
    let status = run("cat /proc/1/status /proc/self/status").await.0;
    let values = |k: &str| -> Vec<String> {
        status
            .lines()
            .filter_map(|l| l.strip_prefix(k))
            .map(|v| v.split_whitespace().next().unwrap().to_owned())
            .collect()
    };
    // Both the program and a session.
    for k in ["CapInh:", "CapPrm:", "CapEff:", "CapBnd:", "CapAmb:"] {
        assert_eq!(values(k), ["0000000000000000"; 2], "{k}");
    }
    assert_eq!(values("NoNewPrivs:"), ["1"; 2]);
    assert_eq!(values("Seccomp:"), ["2"; 2]);
    assert_eq!(values("Uid:"), ["10001"; 2]);
    let must_fail = [
        "echo x > /evil",
        "echo x > /etc/passwd",
        "echo x > /proc/sys/kernel/hostname",
        "echo x > /proc/sys/kernel/core_pattern",
        "echo x > /proc/sys/net/ipv4/ip_forward",
        // Covered by `/dev/null`.
        "test ! -c /proc/sysrq-trigger",
        "echo 1 > /sys/fs/cgroup/cgroup.procs",
        "echo max > /sys/fs/cgroup/memory.max",
        "mkdir /sys/fs/cgroup/x",
        "cat /proc/kcore | head -c 1 | grep .",
        "dmesg | grep .",
        "ping -c 1 -W 1 127.0.0.1",
        "arping -c 1 -I eth0 169.254.53.1",
        "ip link set eth0 address 02:00:00:00:00:01",
        "ip addr add 100.64.0.1/32 dev eth0",
        "mount -t tmpfs none /tmp",
        "mount -o remount,rw /",
        "umount /proc",
        "unshare -U true",
        "unshare -n true",
        "unshare -m true",
        "mknod /tmp/disk b 254 1",
        "chroot /tmp true",
        "nsenter -t 1 -m true",
        "hostname evil",
        "date -s 2001-01-01; test $(date +%Y) = 2001",
        "su -c true",
        "kill -9 1 && sleep 1 && ! kill -0 1",
        "ls /run/kermanich-node /run/kermanich",
        "ls /var/lib/kermanich-node",
        "ls /dev/vda /dev/mem /dev/kmsg /dev/fuse /dev/loop-control /dev/mapper",
        "ls -d /proc/[0-9]* | grep -E '/[0-9]{4,}$'",
        "find / -name '*.sock' 2>/dev/null | grep .",
    ];
    for line in must_fail {
        let (out, code) = run(line).await;
        assert!(code.is_some_and(|n| n != 0), "`{line}` worked: {out} {code:?}");
    }
    // The old entrance for 32-bit programs has calls of its own, such as `socketcall`, which hides the address
    // family behind a pointer. So the filter cannot look at it, and no 32-bit program may run at all.
    if cfg!(target_arch = "x86_64") {
        let escaped: String = SOCKETCALL
            .as_bytes()
            .chunks(2)
            .fold(String::new(), |s, b| s + "\\x" + std::str::from_utf8(b).unwrap());
        let line = format!("printf '{escaped}' > /tmp/old; chmod +x /tmp/old; /tmp/old");
        let (out, code) = run(&line).await;
        println!("a 32-bit program that asks for the crypto code of the kernel: {code:?} {out}");
        assert!(code.is_some_and(|n| n > 128), "a 32-bit program ran: {out} {code:?}");
    }
    // Files whose owner has more rights do not give them.
    let (out, _) = run("cp /bin/busybox /tmp/b && chmod 4755 /tmp/b && /tmp/b id -u").await;
    assert!(!out.lines().any(|l| l == "0"), "{out}");
    // At most the processes it may have, and they end with the copy.
    run("for i in $(seq 200); do sleep 300 & done 2>/dev/null; true").await;
    let g = format!("/sys/fs/cgroup/kermanich/{}/main", a.copy);
    let n: u32 = sh(&format!("cat {g}/pids.peak")).parse().unwrap();
    assert!(n <= 64, "{n} processes");
    // As the machine sees it.
    let pid = sh(&format!("head -1 {g}/cgroup.procs"));
    let uid: u32 = sh(&format!("awk '/^Uid/{{print $2}}' /proc/{pid}/status")).parse().unwrap();
    let other = sh(&format!("head -1 /sys/fs/cgroup/kermanich/{}/main/cgroup.procs", neighbour.copy));
    let other: u32 = sh(&format!("awk '/^Uid/{{print $2}}' /proc/{other}/status")).parse().unwrap();
    assert!(uid > 1_000_000_000 && uid.abs_diff(other) >= 65_536, "{uid} {other}");
    assert_eq!(sh("cat /proc/sys/kernel/hostname"), sh("hostname"));
    c.stop(&a.copy);
    c.gone(&a.copy).await;
    assert_eq!(sh(&format!("ps -eo uid | grep -c {uid}")), "0");
    println!("{} ways out are closed", must_fail.len());
}

pub async fn hostile(c: &Arc<Core>) {
    use sha2::Digest;
    use tar::EntryType as E;
    let layer = |entries: &[(&str, E, &str, &[u8])]| {
        let mut b = tar::Builder::new(Vec::new());
        // The program is there, so a copy that starts shows that the layer was taken.
        raw_entry(&mut b, "bin/busybox", E::Regular, "", &std::fs::read("/bin/busybox").unwrap());
        entries.iter().for_each(|(n, k, l, body)| raw_entry(&mut b, n, *k, l, body));
        b.into_inner().unwrap()
    };
    let at = "127.0.0.1:5555";
    let mut r = Registry::default();
    let good = r.image(at, vec![layer(&[])]);
    let mut refused = vec![
        ("leads out", r.image(at, vec![layer(&[("../../../../../../etc/evil-a", E::Regular, "", b"x")])])),
        (
            "leads out",
            r.image(at, vec![layer(&[("a/../../../../../../../etc/evil-a", E::Regular, "", b"x")])]),
        ),
    ];
    // These may be taken, but only ever touch the image itself.
    let inside = vec![
        r.image(at, vec![layer(&[("/etc/evil-b", E::Regular, "", b"x")])]),
        r.image(at, vec![layer(&[("l", E::Symlink, "/etc", b""), ("l/evil-c", E::Regular, "", b"x")])]),
        r.image(
            at,
            vec![layer(&[
                ("up", E::Symlink, "../../../../../../../../etc", b""),
                ("up/evil-d", E::Regular, "", b"x"),
            ])],
        ),
        r.image(at, vec![layer(&[("shadow", E::Link, "/etc/shadow", b"")])]),
        r.image(at, vec![layer(&[("shadow", E::Link, "../../../../../../../etc/shadow", b"")])]),
        r.image(at, vec![layer(&[("disk", E::Block, "", b"")])]),
        r.image(
            at,
            vec![layer(&[("l", E::Symlink, "/etc", b"")]), layer(&[("l/evil-e", E::Regular, "", b"x")])],
        ),
        r.image(
            at,
            vec![layer(&[("l", E::Symlink, "/etc", b"")]), layer(&[("l/.wh.hostname", E::Regular, "", b"")])],
        ),
    ];
    let spoiled = r.image(at, vec![layer(&[("spoiled", E::Regular, "", b"x")])]);
    r.spoil(&spoiled);
    // A registry that is allowed sends us to one that is not.
    let mut open = Registry::default();
    let content = layer(&[("sent-away", E::Regular, "", b"x")]);
    let away = r.image(at, vec![content.clone()]);
    open.image("x", vec![content.clone()]);
    let digest = sha2::Sha256::digest(&content).iter().map(|b| format!("{b:02x}")).collect::<String>();
    r.away.insert(format!("sha256:{digest}"), "http://127.0.0.1:5556/v2/test/image/blobs/".into());
    refused.push(("digest", spoiled));
    refused.push(("redirect", away));
    r.serve(at).await;
    // It would give the right image to anyone who asks without TLS.
    refused.push(("", open.image("127.0.0.1:5556", vec![layer(&[("only-here", E::Regular, "", b"")])])));
    open.serve("127.0.0.1:5556").await;

    let before = sh("ls -laR /etc | sha256sum; sha256sum /etc/shadow /etc/hostname");
    let start = |image: &str| {
        let mut m = container("main", Role::Main, &["/bin/busybox", "sleep", "1000"]);
        m.image = image.into();
        let a = assignment("hostile", vec![m]);
        c.assign(&a);
        a
    };
    c.ready(&start(&good).copy).await;
    for (why, image) in &refused {
        let a = start(image);
        let s = c.until("the image is refused", 60, |s| {
            s.copies.get(&a.copy).filter(|c| c.reason.starts_with("Image")).cloned()
        });
        let s = s.await;
        println!("refused: {} {}", s.reason, s.text.chars().take(160).collect::<String>());
        assert!(s.text.contains(why), "{}", s.text);
        c.stop(&a.copy);
        c.gone(&a.copy).await;
        assert_eq!(
            c.seen.lock().unwrap().phases.iter().filter(|p| p.0 == a.copy && p.1 == Phase::Running).count(),
            0
        );
    }
    for image in &inside {
        let a = start(image);
        let s = c.until("the image is refused or runs", 60, |s| {
            s.copies
                .get(&a.copy)
                .filter(|c| c.ready || c.phase == Phase::Waiting && !c.reason.is_empty())
                .cloned()
        });
        let s = s.await;
        println!("{:?} {} {}", s.phase, s.reason, s.text.chars().take(160).collect::<String>());
        if s.ready {
            let (out, _) = c.exec(&a.copy, &["/bin/busybox", "cat", "/shadow", "/disk"], None, false).await;
            assert!(!out.contains("root:"), "{out}");
        }
        c.stop(&a.copy);
        c.gone(&a.copy).await;
    }
    assert_eq!(
        before,
        sh("ls -laR /etc | sha256sum; sha256sum /etc/shadow /etc/hostname"),
        "nothing in /etc changed"
    );
    assert_eq!(sh(&format!("ls {DATA}/images/part | wc -l")), "0");
}

/// Process and start time of the main program of each copy.
fn programs(of: &BTreeMap<Id, Assignment>) -> BTreeMap<Id, String> {
    let one = |id: &Id| {
        let line = format!(
            "p=$(head -1 /sys/fs/cgroup/kermanich/{id}/main/cgroup.procs); cut -d' ' -f1,22 /proc/$p/stat"
        );
        (id.clone(), sh(&line))
    };
    of.keys().map(one).collect()
}
/// What is on the machine must be exactly what is wanted.
fn nothing_left(want: usize) {
    let edge = usize::from(
        Path::new(DATA).join("edge/accepted").exists() || sh("ip link show kc2").contains("kc2@"),
    );
    let count = |line: &str| sh(line).parse::<usize>().unwrap() - edge;
    assert_eq!(count("ls -d /sys/fs/cgroup/kermanich/*/ | wc -l"), want, "control groups");
    assert_eq!(count("ls /run/kermanich-node/copies | wc -l"), want, "folders");
    assert_eq!(count(&format!("ls {DATA}/copies | wc -l")), want, "folders on disk");
    assert_eq!(count("ip -br link | grep -c '^kc'"), want, "links");
    assert_eq!(count("pgrep -cx kermanich-hold"), want, "holders");
    assert_eq!(count("grep -c ' /run/kermanich-node/copies/[^/]* ' /proc/self/mountinfo"), want, "mounts");
}

/// The kernel's table of connections gets room, and somebody's higher limit stays.
pub async fn connections(c: &Arc<Core>) {
    let max = || sh("cat /proc/sys/net/netfilter/nf_conntrack_max").parse::<u64>().unwrap();
    sh("echo 5000 > /proc/sys/net/netfilter/nf_conntrack_max");
    sleep(Duration::from_secs(15)).await;
    let raised = max();
    assert!(raised >= 131_072, "{raised}");
    sh("echo 3000000 > /proc/sys/net/netfilter/nf_conntrack_max");
    sleep(Duration::from_secs(15)).await;
    assert_eq!(max(), 3_000_000, "not ours to lower");
    sh(&format!("echo {raised} > /proc/sys/net/netfilter/nf_conntrack_max"));

    // More new connections than the table had room for before. A caller has about 28,000 ports for
    // each address that it calls and takes some of them again, so they go to several.
    let image = crate::mesh::probe_image().await;
    let all = ["client", "s1", "s2", "s3", "s4", "s5", "s6", "s7", "s8"]
        .map(|n| crate::mesh::probe(&image, n, "v1"));
    all.iter().for_each(|a| c.assign(a));
    let mut there = vec![];
    for a in &all {
        there.push(c.ready(&a.copy).await);
    }
    for to in &there[1..] {
        let to = to.address.unwrap();
        let r = c.probe(&there[0].copy, &format!("http {to}:8080 / 50 15000 0 fresh")).await;
        crate::mesh::no_failure(&r);
    }
    let used = sh("cat /proc/sys/net/netfilter/nf_conntrack_count").parse::<u64>().unwrap();
    println!("120,000 new connections without a failure, {used} of {raised} places in use");
    assert!(used > 65_536, "more than the kernel's own limit, or this shows nothing: {used}");
}
/// A hundred copies come and go together, behind one service that Envoy serves.
pub async fn crowd(c: &Arc<Core>) {
    let all: Vec<Assignment> = (0..100).map(|i| web(&format!("crowd{i}"), "x")).collect();
    let begin = std::time::Instant::now();
    all.iter().for_each(|a| c.assign(a));
    let mut there = vec![];
    for a in &all {
        there.push(c.ready(&a.copy).await);
    }
    println!("100 copies ready after {:.1} s", begin.elapsed().as_secs_f32());
    let id = Id::fresh();
    c.services(services(1, vec![service(&id, "web", 10, 80, &there.iter().collect::<Vec<_>>())]));
    c.until("services in force", 10, |s| (s.applied.0 == 1).then_some(())).await;
    c.until("the proxy serves", 90, |s| s.proxy.as_ref().is_some_and(|p| p.serves).then_some(())).await;
    let load = Load::start((VIP, 80), "x", 200);
    sleep(Duration::from_secs(2)).await;
    let begin = std::time::Instant::now();
    all[..95].iter().for_each(|a| c.stop(&a.copy));
    for a in &all[..95] {
        c.gone(&a.copy).await;
    }
    let took = begin.elapsed();
    let (good, bad) = load.end().await;
    // Growing from round to round would be a leak. Staying at one height is what the peak left.
    let rss = sh(&format!("awk '/^VmRSS/{{print $2}}' /proc/{}/status", crate::agent_pid()));
    println!("the agent takes {rss} KiB");
    println!("95 of them gone after {:.1} s, {good} requests good, {bad} failed", took.as_secs_f32());
    assert_eq!(bad, 0);
    assert!(took < Duration::from_secs(20));
    for a in &all[95..] {
        c.stop(&a.copy);
        c.gone(&a.copy).await;
    }
}
pub async fn thirty(c: &Arc<Core>) {
    let mut want: BTreeMap<Id, Assignment> = BTreeMap::new();
    let begin = std::time::Instant::now();
    for i in 0..30 {
        let a = web(&format!("copy{i}"), &format!("{i}"));
        c.assign(&a);
        want.insert(a.copy.clone(), a);
    }
    for id in want.keys() {
        c.ready(id).await;
    }
    println!("30 copies ready after {:.1} s", begin.elapsed().as_secs_f32());
    let stable: BTreeMap<Id, Assignment> = want.iter().take(6).map(|(k, v)| (k.clone(), v.clone())).collect();
    let targets: Vec<CopyState> = {
        let s = c.seen.lock().unwrap();
        stable.keys().map(|k| s.copies[k].clone()).collect()
    };
    let id = Id::fresh();
    c.services(services(1, vec![service(&id, "web", 10, 80, &targets.iter().collect::<Vec<_>>())]));
    c.until("services in force", 10, |s| (s.applied.0 == 1).then_some(())).await;
    sleep(Duration::from_secs(20)).await;
    memory("30 copies at rest");
    let before = programs(&stable);
    let load = Load::start((VIP, 80), "x", 50);
    let mut kills = 0;
    // A fixed sequence that looks random.
    let mut dice = 7u64;
    let mut roll = |n: u64| {
        dice = dice.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
        (dice >> 33) % n
    };
    for i in 0..100 {
        // One or two copies are replaced, and the agent is killed somewhere in the middle of it.
        for _ in 0..=roll(2) {
            let old = want.keys().filter(|k| !stable.contains_key(k)).nth(roll(24) as usize).unwrap().clone();
            want.remove(&old);
            c.stop(&old);
            let a = web(&format!("new{i}"), "new");
            c.assign(&a);
            want.insert(a.copy.clone(), a);
        }
        sleep(Duration::from_millis(roll(700))).await;
        let pid = crate::agent_pid();
        if pid != "0" {
            sh(&format!("kill -9 {pid}"));
            kills += 1;
        }
        sleep(Duration::from_millis(250 + roll(300))).await;
    }
    for id in want.keys() {
        c.ready(id).await;
    }
    let stopped: Vec<Id> =
        c.seen.lock().unwrap().copies.keys().filter(|k| !want.contains_key(k)).cloned().collect();
    for id in &stopped {
        c.gone(id).await;
    }
    let (good, bad) = load.end().await;
    let hellos = c.seen.lock().unwrap().hellos;
    println!(
        "{kills} kills, {hellos} connections, {} copies stopped, {good} requests good, {bad} failed",
        stopped.len()
    );
    assert_eq!(before, programs(&stable), "programs that nobody stopped are still the same processes");
    assert_eq!(bad, 0);
    assert!(kills >= 95);
    nothing_left(want.len());
    memory("30 copies after the kills");
}
fn memory(when: &str) {
    let of = |pid: &str| {
        sh(&format!("awk '/^Pss:/{{print $2}}' /proc/{pid}/smaps_rollup")).parse::<u64>().unwrap_or(0)
    };
    let rss = sh(&format!("awk '/^VmRSS/{{print $2}}' /proc/{}/status", crate::agent_pid()));
    let holders: Vec<u64> = sh("pgrep -x kermanich-hold").lines().map(of).collect();
    let private = sh(
        "for p in $(pgrep -x kermanich-hold); do awk '/^Private/{s+=$2} END{print s}' /proc/$p/smaps_rollup; done | sort -n | tail -1",
    );
    println!(
        "{when}: agent {rss} KiB; {} holders, own memory at most {private} KiB each, with their share of the program file {} KiB on average",
        holders.len(),
        holders.iter().sum::<u64>() / holders.len().max(1) as u64
    );
    assert!(rss.parse::<u64>().unwrap() < 40 << 10, "the agent is too large");
}

pub async fn holders(c: &Arc<Core>) {
    let mut want = BTreeMap::new();
    for i in 0..6 {
        let a = web(&format!("copy{i}"), "x");
        c.assign(&a);
        want.insert(a.copy.clone(), a);
    }
    for id in want.keys() {
        c.ready(id).await;
    }
    let before = programs(&want);
    let kill = |id: &Id| sh(&format!("kill -9 $(cat /sys/fs/cgroup/kermanich/{id}/hold/cgroup.procs)"));
    let ids: Vec<&Id> = want.keys().collect();
    // With the agent there, and without it.
    kill(ids[0]);
    kill(ids[1]);
    sh("systemctl stop kermanich-node");
    kill(ids[2]);
    sleep(Duration::from_secs(1)).await;
    let now = programs(&want);
    assert_eq!(now[ids[2]], before[ids[2]], "a program goes on without its holder");
    sh("systemctl start kermanich-node");
    c.until("back", 30, |s| (s.hellos >= 2).then_some(())).await;
    sleep(Duration::from_secs(3)).await;
    for id in &ids {
        c.ready(id).await;
    }
    let after = programs(&want);
    for (i, id) in ids.iter().enumerate() {
        assert_eq!(before[*id] == after[*id], i > 2, "only copies without a holder start again");
        let n = sh(&format!("cat /sys/fs/cgroup/kermanich/{id}/main/cgroup.procs | wc -l"));
        assert_eq!(n, "1", "the old program is gone");
    }
    nothing_left(6);
}

pub async fn rolling(c: &Arc<Core>) {
    let id = Id::fresh();
    let edge = |service: &Id| {
        let rules = vec![EdgeRule {
            path: "/".into(),
            service: service.clone(),
            port: 80,
            timeout_ms: 5000,
            namespace: None,
        }];
        let hosts = vec!["shop.example.test".into()];
        Edge {
            revision: 1,
            http_port: 80,
            https_port: 443,
            hosts: vec![EdgeHost {
                route: "Route/shop".into(),
                hosts,
                http: HttpMode::Serve,
                rules,
                certificates: vec![],
            }],
            tracing: None,
            ..Edge::default()
        }
    };
    let mut live = Vec::new();
    for i in 0..3 {
        let a = nginx("shop", &format!("v{i}"));
        c.assign(&a);
        live.push(a);
    }
    let mut states = Vec::new();
    for a in &live {
        states.push(c.ready(&a.copy).await);
    }
    let mut revision = 1;
    c.services(services(revision, vec![service(&id, "shop", 10, 80, &states.iter().collect::<Vec<_>>())]));
    c.until("services in force", 10, |s| (s.applied.0 == 1).then_some(())).await;
    c.edge(edge(&id));
    c.until("the edge is in force", 200, |s| (s.applied.1 == 1).then_some(())).await;
    let direct = Load::start((VIP, 80), "x", 200);
    let ip: Ipv4Addr = sh("ip -4 -o addr show eth0 | awk '{print $4}' | cut -d/ -f1").parse().unwrap();
    let through = Load::start((ip, 80), "shop.example.test", 200);
    sleep(Duration::from_secs(1)).await;
    let begin = std::time::Instant::now();
    for i in 0..20 {
        let a = nginx("shop", &format!("r{i}"));
        c.assign(&a);
        states.push(c.ready(&a.copy).await);
        let old = states.remove(0);
        revision += 1;
        // Half of the time the new list comes only after the stop, as when the core is slow.
        let list = services(revision, vec![service(&id, "shop", 10, 80, &states.iter().collect::<Vec<_>>())]);
        if i % 2 == 0 {
            c.services(list);
            c.until("the list is in force", 10, |s| (s.applied.0 == revision).then_some(())).await;
            c.stop(&old.copy);
        } else {
            let mut both = states.clone();
            both.push(old.clone());
            c.services(services(
                revision,
                vec![service(&id, "shop", 10, 80, &both.iter().collect::<Vec<_>>())],
            ));
            c.until("the list is in force", 10, |s| (s.applied.0 == revision).then_some(())).await;
            c.stop(&old.copy);
            c.gone(&old.copy).await;
            revision += 1;
            c.services(services(revision, list.services));
        }
        c.gone(&old.copy).await;
    }
    let took = begin.elapsed().as_secs_f32();
    let ((g1, b1), (g2, b2)) = (direct.end().await, through.end().await);
    println!(
        "20 replacements in {took:.1} s. Service address: {g1} good, {b1} failed. Edge: {g2} good, {b2} failed"
    );
    assert_eq!((b1, b2), (0, 0));
    assert!(g1 as f32 > took * 180.0 && g2 as f32 > took * 180.0);
    c.edge(Edge { revision: 2, hosts: vec![], ..edge(&id) });
    c.until("no routes", 60, |s| (s.applied.1 == 2).then_some(())).await;
    c.forget_edge();
}

/// Files that nobody can read any more. Each costs only what it was for.
pub async fn damaged(c: &Arc<Core>) {
    let (a, b) = (web("a", "a"), web("b", "b"));
    c.assign(&a);
    c.assign(&b);
    let (sa, sb) = (c.ready(&a.copy).await, c.ready(&b.copy).await);
    let id = Id::fresh();
    let list = |revision| services(revision, vec![service(&id, "web", 10, 80, &[&sa, &sb])]);
    c.services(list(1));
    c.until("services in force", 10, |s| (s.applied.0 == 1).then_some(())).await;
    let both = BTreeMap::from([(a.copy.clone(), a.clone()), (b.copy.clone(), b.clone())]);
    let before = programs(&both);
    c.forget_services();
    let key = sh(&format!("sha256sum {DATA}/node.key"));
    sh(&format!(
        "systemctl stop kermanich-node; cd {DATA}; cp node.key /run/key-kept; echo broken | tee node.key services copies/{}/state; \
         systemctl start kermanich-node",
        a.copy
    ));
    c.until("the agent starts", 30, |s| (s.hellos >= 2).then_some(())).await;
    sleep(Duration::from_secs(3)).await;
    assert_eq!(before, programs(&both), "every program goes on");
    for _ in 0..10 {
        get((VIP, 80), "x", "/").await.unwrap();
    }
    let s = c
        .until("the damaged copy is known again", 20, |s| s.copies.get(&a.copy).filter(|s| s.ready).cloned())
        .await;
    assert_eq!(s.address, sa.address);
    // An address is not given away while its copy still runs.
    for i in 0..5 {
        let n = web(&format!("n{i}"), "n");
        c.assign(&n);
        assert_ne!(c.ready(&n.copy).await.address, sa.address);
    }
    assert_eq!(get((sa.address.unwrap(), 8080), "x", "/").await.unwrap(), "a");
    c.services(list(2));
    c.until("services in force again", 10, |s| (s.applied.0 == 2).then_some(())).await;
    sh(&format!(
        "systemctl stop kermanich-node; mv /run/key-kept {DATA}/node.key; systemctl start kermanich-node"
    ));
    assert_eq!(key, sh(&format!("sha256sum {DATA}/node.key")));
    c.until("the agent starts", 30, |s| (s.hellos >= 3).then_some(())).await;
    c.stop(&a.copy);
    c.gone(&a.copy).await;
}

pub async fn full_disk(c: &Arc<Core>) {
    let a = web("before", "still here");
    c.assign(&a);
    let s = c.ready(&a.copy).await;
    let before = programs(&BTreeMap::from([(a.copy.clone(), a.clone())]));
    let fill = format!("{DATA}/fill");
    sh(&format!(
        "fallocate -l $(df -B1 --output=avail {DATA} | tail -1) {fill}; dd if=/dev/zero of={fill}2 bs=4k; sync"
    ));
    println!("{}", sh(&format!("df {DATA} | tail -1")));
    let b = web("while-full", "x");
    c.assign(&b);
    sleep(Duration::from_secs(3)).await;
    get((s.address.unwrap(), 8080), "x", "/").await.unwrap();
    assert!(!c.seen.lock().unwrap().copies.get(&b.copy).is_some_and(|s| s.phase == Phase::Gone));
    sh(&format!("dd if=/dev/zero of={fill}3 bs=4k; sync"));
    let pid = crate::agent_pid();
    sh(&format!("kill -9 {pid}"));
    c.until("the agent starts on a full disk", 30, |s| (s.hellos >= 2).then_some(())).await;
    sleep(Duration::from_secs(2)).await;
    assert!(c.seen.lock().unwrap().copies[&a.copy].ready);
    assert_eq!(before, programs(&BTreeMap::from([(a.copy.clone(), a.clone())])));
    get((s.address.unwrap(), 8080), "x", "/").await.unwrap();
    // Stopping works without space.
    c.stop(&a.copy);
    c.gone(&a.copy).await;
    sh(&format!("rm {fill} {fill}2 {fill}3"));
    // The rest comes by itself.
    c.ready(&b.copy).await;
}

/// One copy fills whatever it can. It ends at its own share, and nobody else notices.
pub async fn full_scratch(c: &Arc<Core>) {
    let home = format!("{DATA}/scratch");
    let free =
        |at: &str| sh(&format!("df -BM --output=avail {at} | tail -1 | tr -dc 0-9")).trim().parse::<u64>();
    let (under, inside) = (free(DATA).unwrap(), free(&home).unwrap());
    let fill = "cd /tmp; busybox dd if=/dev/zero of=a bs=1M 2>&1; cp a b 2>&1; echo ended; sleep 1000";
    let a = assignment("greedy", vec![container("main", Role::Main, &["sh", "-c", fill])]);
    c.assign(&a);
    let neighbour = web("neighbour", "fine");
    c.assign(&neighbour);
    c.ready(&neighbour.copy).await;
    let used = || inside.saturating_sub(free(&home).unwrap());
    let end = std::time::Instant::now() + Duration::from_secs(120);
    while used() < 1000 {
        assert!(std::time::Instant::now() < end, "only {} MiB were written", used());
        sleep(Duration::from_secs(1)).await;
    }
    sleep(Duration::from_secs(5)).await;
    println!("one copy filled {} MiB of {inside}, and the disk below lost {}", used(), {
        under.saturating_sub(free(DATA).unwrap())
    });
    assert!(used() <= 1100, "more than its share");
    assert!(under.saturating_sub(free(DATA).unwrap()) < 100);
    let b = web("later", "x");
    c.assign(&b);
    c.ready(&b.copy).await;
    c.stop(&a.copy);
    c.gone(&a.copy).await;
    sleep(Duration::from_secs(3)).await;
    assert!(used() < 100, "{} MiB stayed", used());
}

#[derive(Serialize, Deserialize)]
struct Before {
    copy: Id,
    job: Id,
    address: Ipv4Addr,
}
const NOTE: &str = "/var/lib/kermanich-node-test.json";

pub async fn before_reboot(c: &Arc<Core>) {
    let v = Id::fresh();
    let first = VolumeWant::Exists {
        bytes: 64 << 20,
        filesystem: "ext4".into(),
        first: true,
        key: None,
        snapshots: None,
        take: 0,
        from: None,
        backup: None,
        anew: None,
    };
    c.volume(VolumeOrder { volume: v.clone(), revision: 1, want: first, closed_for: None });
    let what = VersionRef { namespace: Id::fresh(), secret: Id::fresh(), version: 1 };
    c.secret(&what, &[("word", "opened-after-reboot")]);
    let mut a = web("survivor", "survivor");
    let mount = |c: &str| Mount {
        volume: v.clone(),
        container: c.into(),
        path: "/www/data".into(),
        read_only: false,
    };
    a.volumes = vec![mount("main"), mount("witness")];
    // Is told to end only when the machine goes down.
    let script = "trap 'echo in order > /www/data/end; sync; exit 0' TERM; while :; do sleep 0.1; done";
    a.containers.push(container("witness", Role::Sidecar, &["sh", "-c", script]));
    a.secrets = vec![what.clone()];
    a.containers[0]
        .files
        .push(File { path: "/www/word".into(), content: FileContent::Secret { what, key: "word".into() } });
    c.assign(&a);
    let s = c.ready(&a.copy).await;
    let (_, code) = c.exec(&a.copy, &["sh", "-c", "echo on disk > /www/data/f"], None, false).await;
    assert_eq!(code, Some(0));
    let mut job = assignment("job", vec![container("main", Role::Main, &["sh", "-c", "exit 6"])]);
    job.restart = Restart::Never { deadline_seconds: 0 };
    c.assign(&job);
    c.until("the job ended", 30, |s| {
        s.copies.get(&job.copy).filter(|c| c.phase == Phase::Finished).map(|_| ())
    })
    .await;
    let id = Id::fresh();
    c.services(services(1, vec![service(&id, "survivor", 10, 80, &[&s])]));
    let rules = vec![EdgeRule { path: "/".into(), service: id, port: 80, timeout_ms: 5000, namespace: None }];
    let hosts = vec!["shop.example.test".into()];
    let host =
        EdgeHost { route: "Route/shop".into(), hosts, http: HttpMode::Redirect, rules, certificates: vec![] };
    c.edge(Edge {
        revision: 1,
        http_port: 80,
        https_port: 443,
        hosts: vec![host],
        tracing: None,
        ..Edge::default()
    });
    c.until("the edge is in force", 200, |s| (s.applied == (1, 1)).then_some(())).await;
    write_json(Path::new(NOTE), &Before { copy: a.copy, job: job.copy, address: s.address.unwrap() }, 0o600)
        .unwrap();
    sh("sync");
    println!("ready for the reboot");
}
pub async fn rebooted_without_core() {
    assert!(!Path::new("/run/kermanich/node.sock").exists(), "no core may be here");
    let b: Before = read_json(Path::new(NOTE)).unwrap().unwrap();
    let up = || sh("cut -d' ' -f1 /proc/uptime");
    let began = std::time::Instant::now();
    let asked = |path: &'static str, want: &'static str| async move {
        while get((VIP, 80), "x", path).await.ok().as_deref() != Some(want) {
            assert!(began.elapsed() < Duration::from_secs(90), "`{path}` does not come back");
            sleep(Duration::from_millis(50)).await;
        }
    };
    asked("/index.html", "survivor").await;
    println!("the service answers {} s after the start of the machine", up());
    asked("/data/f", "on disk\n").await;
    asked("/data/end", "in order\n").await;
    asked("/word", "opened-after-reboot").await;
    let curl = "curl -q -s -m 2 --cacert /var/lib/kermanich-node/edge-ca.pem --resolve shop.example.test:443:127.0.0.1 https://shop.example.test/";
    while sh(curl) != "survivor" {
        assert!(began.elapsed() < Duration::from_secs(90), "the edge does not come back");
        sleep(Duration::from_millis(100)).await;
    }
    println!("the edge answers over HTTPS {} s after the start of the machine", up());
    assert_eq!(get((b.address, 8080), "x", "/").await.unwrap(), "survivor", "same address");
    println!("ok: rebooted-without-core");
}
/// The core comes back and knows nothing. Everything goes on until it says `Stop`.
pub async fn rebooted(c: &Arc<Core>) {
    let b: Before = read_json(Path::new(NOTE)).unwrap().unwrap();
    let held = c.seen.lock().unwrap().holding.clone().unwrap();
    assert!(held.iter().any(|h| h.copy == b.copy) && held.iter().any(|h| h.copy == b.job), "{held:?}");
    sleep(Duration::from_secs(5)).await;
    assert_eq!(get((VIP, 80), "x", "/").await.unwrap(), "survivor");
    let s = c.seen.lock().unwrap().copies.clone();
    assert!(s[&b.copy].ready);
    assert_eq!(
        (s[&b.job].phase, s[&b.job].exit_code),
        (Phase::Finished, Some(6)),
        "the job did not run twice"
    );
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
    std::fs::remove_file(NOTE).unwrap();
}

/// The kernel refuses new rules for a while. The node says so, takes no new copies, and tries again although
/// nobody sends anything. Otherwise a permission that was taken back would stay open.
pub async fn network_heals(c: &Arc<Core>) {
    let a = web("before", "x");
    c.assign(&a);
    c.ready(&a.copy).await;
    let (program, real) = ("/usr/sbin/nft", "/usr/sbin/nft.real");
    sh(&format!("cp {program} {real}; mount --bind /bin/false {program}; pkill -x nft; true"));
    let mut s = c.wanted.lock().unwrap().network.clone().unwrap_or_default();
    (s.revision, s.enforce, s.on_purpose_empty) = (s.revision + 1000, true, true);
    c.seen.lock().unwrap().network_refused.clear();
    c.wanted.lock().unwrap().network = Some(s.clone());
    c.send(ToNode::Network(Box::new(s.clone())));
    let why = c.until("a refusal", 30, |x| x.network_refused.get(&s.revision).cloned()).await;
    println!("refused: {why}");
    let b = web("meanwhile", "x");
    c.assign(&b);
    c.until("no new copies", 30, |x| {
        x.copies.get(&b.copy).filter(|s| s.reason == "RulesNotLoaded").map(drop)
    })
    .await;
    sh(&format!("umount {program}"));
    let begin = std::time::Instant::now();
    c.until("the rules come by themselves", 90, |x| (x.network == s.revision).then_some(())).await;
    println!("in force {:.1} s after the reason had passed", begin.elapsed().as_secs_f32());
    assert!(sh("nft list table inet kermanich").contains("chain permitted"));
    c.ready(&b.copy).await;
    for x in [&a, &b] {
        c.stop(&x.copy);
        c.gone(&x.copy).await;
    }
    (s.revision, s.enforce) = (s.revision + 1, false);
    c.wanted.lock().unwrap().network = Some(s.clone());
    c.send(ToNode::Network(Box::new(s.clone())));
    c.until("open again", 30, |x| (x.network == s.revision).then_some(())).await;
}
