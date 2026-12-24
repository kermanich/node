//! One thing after the other: what each part promises.
use crate::{core::Core, load::get, make::*, sh};
use kermanich_model::Id;
use kermanich_proto::{node::*, secrets::VersionRef};
use std::{net::Ipv4Addr, sync::Arc, time::Duration};
use tokio::time::sleep;

const VIP: Ipv4Addr = Ipv4Addr::new(100, 112, 0, 10);

pub async fn basic(c: &Arc<Core>) {
    let (a, b) = (web("web", "one"), web("web", "two"));
    c.assign(&a);
    c.assign(&b);
    let (sa, sb) = (c.ready(&a.copy).await, c.ready(&b.copy).await);
    let direct = get((sa.address.unwrap(), 8080), "x", "/").await.unwrap();
    assert_eq!(direct, "one");

    let id = Id::fresh();
    c.services(services(1, vec![service(&id, "web", 10, 80, &[&sa, &sb])]));
    c.until("services in force", 10, |s| (s.applied.0 == 1).then_some(())).await;
    let mut seen = std::collections::BTreeSet::new();
    for _ in 0..40 {
        seen.insert(get((VIP, 80), "x", "/").await.unwrap());
    }
    assert_eq!(seen.len(), 2, "both copies get requests");
    assert!(
        ["one", "two"].contains(&sh("curl -q -s http://web.shop.laptop.internal/").as_str()),
        "name on the machine"
    );
    // From inside: short name, full name, itself through the service, and the world.
    for _ in 0..6 {
        let (out, code) = c.exec(&a.copy, &["wget", "-qO-", "-T", "3", "http://web/"], None, false).await;
        assert!(code == Some(0) && ["one", "two"].contains(&out.as_str()), "{out}");
    }
    let (out, _) = c.exec(&a.copy, &["nslookup", "nobody.shop.laptop.internal"], None, false).await;
    assert!(out.contains("NXDOMAIN"), "{out}");
    let (out, code) = c.exec(&a.copy, &["wget", "-qO-", "-T", "8", "http://example.com/"], None, false).await;
    assert!(code == Some(0) && out.contains("Example Domain"), "the world: {out}");

    // Sessions.
    let (out, code) = c.exec(&a.copy, &["sh", "-c", "cat; exit 7"], Some(b"typed"), false).await;
    assert_eq!((out.as_str(), code), ("typed", Some(7)));
    let (out, code) = c.exec(&a.copy, &["sh", "-c", "tty; stty size"], None, true).await;
    assert!(out.contains("/dev/pts/0") && out.contains("24 80") && code == Some(0), "{out} {code:?}");
    let log = c.logs(&a.copy, "main", 5).await;
    assert!(log.contains("response:200") && log.lines().count() == 5, "{log}");

    // Empty lists.
    let before = sh("nft list table inet kermanich | grep -c 8080");
    c.send(ToNode::Services(Services { revision: 2, services: vec![], on_purpose_empty: false }));
    let mut silent = service(&id, "web", 10, 80, &[]);
    silent.no_targets_because = None;
    c.send(ToNode::Services(services(3, vec![silent])));
    c.until("services 3 in force", 10, |s| (s.applied.0 == 3).then_some(())).await;
    assert_eq!(before, sh("nft list table inet kermanich | grep -c 8080"));
    get((VIP, 80), "x", "/").await.unwrap();
    c.services(services(4, vec![service(&id, "web", 10, 80, &[])]));
    c.until("services 4 in force", 10, |s| (s.applied.0 == 4).then_some(())).await;
    let begin = std::time::Instant::now();
    let e = get((VIP, 80), "x", "/").await.unwrap_err();
    assert_eq!(e.kind(), std::io::ErrorKind::ConnectionRefused);
    assert!(begin.elapsed() < Duration::from_millis(500), "refused at once");
    let (out, code) = c.exec(&b.copy, &["wget", "-qO-", "-T", "3", "http://web/"], None, false).await;
    assert!(code != Some(0) && out.contains("refused"), "{out}");

    // Nobody else can take our rules away.
    sh("nft flush ruleset; nft delete table inet kermanich");
    assert!(sh("nft list tables").contains("inet kermanich"));

    let file = format!("/sys/fs/cgroup/kermanich/{}", a.copy);
    assert!(std::path::Path::new(&file).exists());
    c.stop(&a.copy);
    c.gone(&a.copy).await;
    assert!(!std::path::Path::new(&file).exists());
    assert_eq!(sh(&format!("grep -c {} /proc/self/mountinfo", a.copy)), "0");
    // A stop for something unknown is answered too.
    let unknown = Id::fresh();
    c.send(ToNode::Stop { copy: unknown.clone(), reason: "test".into() });
    c.gone(&unknown).await;
    // An ID that has gone never comes back.
    c.assign(&a);
    sleep(Duration::from_secs(1)).await;
    assert_eq!(c.seen.lock().unwrap().copies[&a.copy].phase, Phase::Gone);
    c.stop(&a.copy);
}

/// Each container writes when it starts and when it is told to end.
fn speaker(name: &str, role: Role, after: &[&str]) -> Container {
    let end = format!("echo {name} end $(cut -d' ' -f1 /proc/uptime) >> /s/log; exit 0");
    let body = match role {
        Role::Setup => format!("echo {name} run >> /s/log"),
        _ => format!("echo {name} up >> /s/log; trap \"{end}\" TERM; while :; do sleep 0.05; done"),
    };
    let mut c = container(name, role, &["sh", "-c", &body]);
    c.after = strings(after);
    c.scratch = vec![Scratch { path: "/s".into(), name: "s".into(), bytes: 1 << 20, memory: false }];
    c
}
pub async fn order(c: &Arc<Core>) {
    let a = assignment(
        "order",
        vec![
            speaker("main", Role::Main, &[]),
            speaker("second", Role::Sidecar, &["first", "fetch"]),
            speaker("fetch", Role::Setup, &["first"]),
            speaker("first", Role::Sidecar, &[]),
        ],
    );
    c.assign(&a);
    c.ready(&a.copy).await;
    let file = format!("/var/lib/kermanich-node/scratch/{}/scratch/s/log", a.copy);
    assert_eq!(sh(&format!("cat {file}")), "first up\nfetch run\nsecond up\nmain up");
    // The folder goes away with the copy, so a second name for the file is kept.
    sh(&format!("ln -f {file} /var/lib/kermanich-node/scratch/order.log"));
    c.stop(&a.copy);
    c.gone(&a.copy).await;
    let log =
        sh("cat /var/lib/kermanich-node/scratch/order.log; rm /var/lib/kermanich-node/scratch/order.log");
    let ends: Vec<&str> =
        log.lines().filter(|l| l.contains(" end ")).map(|l| l.split(' ').next().unwrap()).collect();
    assert_eq!(ends, ["main", "second", "first"], "{log}");
    let phases = c.seen.lock().unwrap().phases.clone();
    let mine: Vec<Phase> = phases.into_iter().filter(|p| p.0 == a.copy).map(|p| p.1).collect();
    assert!(mine.ends_with(&[Phase::Running, Phase::Leaving, Phase::Gone]), "{mine:?}");

    // A program that ignores the signal is killed when its time is over.
    let mut a = assignment(
        "deaf",
        vec![container("main", Role::Main, &["sh", "-c", "trap '' TERM; while :; do sleep 1; done"])],
    );
    a.grace_seconds = 2;
    c.assign(&a);
    c.ready(&a.copy).await;
    let begin = std::time::Instant::now();
    c.stop(&a.copy);
    c.gone(&a.copy).await;
    let took = begin.elapsed().as_millis();
    assert!((1900..4000).contains(&took), "took {took} ms");
}

pub async fn failures(c: &Arc<Core>) {
    let until = async |a: &Assignment, reason: &str| {
        c.until(reason, 60, |s| s.copies.get(&a.copy).filter(|c| c.reason == reason).cloned()).await
    };
    // Crash: the holder starts it again, and the last output is kept.
    let a = assignment(
        "crash",
        vec![container("main", Role::Main, &["sh", "-c", "echo last words; sleep 1; exit 3"])],
    );
    c.assign(&a);
    let s = until(&a, "Crashed").await;
    assert_eq!((s.exit_code, s.last_output.as_str()), (Some(3), "last words\n"));
    c.until("a restart", 10, |s| (s.copies[&a.copy].restarts >= 2).then_some(())).await;
    c.stop(&a.copy);
    // Memory.
    let a = assignment(
        "hungry",
        vec![container("main", Role::Main, &["sh", "-c", "sleep 1; x=a; while :; do x=$x$x; done"])],
    );
    c.assign(&a);
    until(&a, "OutOfMemory").await;
    c.stop(&a.copy);
    // Slowly, with files beside it. The softer limit is for programs that write. It must not keep this one alive:
    // 64 MiB at 4 MiB in a second, and then some seconds more.
    let line = "(while :; do cat /bin/busybox > /dev/null; done) & \
                awk 'BEGIN { while (1) { a[i++] = sprintf(\"%1048576s\", \"\"); system(\"sleep 0.25\") } }'";
    let mut a = assignment("leaks", vec![container("main", Role::Main, &["sh", "-c", line])]);
    a.containers[0].memory_bytes = 64 << 20;
    c.assign(&a);
    let begin = std::time::Instant::now();
    until(&a, "OutOfMemory").await;
    let took = begin.elapsed().as_secs();
    assert!((10..40).contains(&took), "it ended after {took} s");
    c.stop(&a.copy);
    // A check that fails takes readiness away and restarts nothing.
    let mut a = web("sick", "x");
    a.containers[0].scratch =
        vec![Scratch { path: "/s".into(), name: "s".into(), bytes: 1 << 20, memory: true }];
    let probe = Probe::Exec { command: strings(&["sh", "-c", "test ! -e /s/sick"]) };
    a.containers[0].ready = Some(Check { probe, every_ms: 200, timeout_ms: 2000, failures: 2, within_ms: 0 });
    c.assign(&a);
    c.ready(&a.copy).await;
    c.exec(&a.copy, &["touch", "/s/sick"], None, false).await;
    let s = until(&a, "CheckFailed").await;
    assert!(!s.ready && s.phase == Phase::Running && s.restarts == 0);
    c.exec(&a.copy, &["rm", "/s/sick"], None, false).await;
    c.ready(&a.copy).await;
    // Stuck restarts the container.
    let mut b = a.clone();
    b.copy = Id::fresh();
    b.containers[0].stuck = b.containers[0].ready.take();
    c.assign(&b);
    c.ready(&b.copy).await;
    c.exec(&b.copy, &["touch", "/s/sick"], None, false).await;
    c.until("a restart for a stuck program", 20, |s| (s.copies[&b.copy].restarts == 1).then_some(())).await;
    // Things that cannot work say so and go on trying.
    let mut x = web("root", "x");
    x.containers[0].user = None;
    c.assign(&x);
    until(&x, "RunsAsRoot").await;
    let mut y = web("relaxed", "x");
    y.containers[0].relax = strings(&["host-network"]);
    c.assign(&y);
    until(&y, "AssignmentInvalid").await;
    let mut z = web("noprogram", "x");
    z.containers[0].command = Some(strings(&["/does/not/exist"]));
    c.assign(&z);
    until(&z, "CannotStart").await;
    for a in [&a, &b, &x, &y, &z] {
        c.stop(&a.copy);
        c.gone(&a.copy).await;
    }
}

pub async fn jobs(c: &Arc<Core>) {
    let job = |script: &str, deadline_seconds| {
        let mut a = assignment("job", vec![container("main", Role::Main, &["sh", "-c", script])]);
        a.restart = Restart::Never { deadline_seconds };
        c.assign(&a);
        a
    };
    let end = async |a: &Assignment| {
        c.until("the job ended", 60, |s| {
            s.copies.get(&a.copy).filter(|c| c.phase == Phase::Finished).cloned()
        })
        .await
    };
    let a = job("echo done", 0);
    let s = end(&a).await;
    assert_eq!((s.exit_code, s.reason.as_str()), (Some(0), "Completed"));
    assert_eq!(c.logs(&a.copy, "main", 10).await, "done\n");
    let a = job("echo why; exit 4", 0);
    let s = end(&a).await;
    assert_eq!((s.exit_code, s.reason.as_str(), s.last_output.as_str()), (Some(4), "Failed", "why\n"));
    let a = job("sleep 100", 2);
    assert_eq!(end(&a).await.reason, "DeadlineExceeded");
    // Ends while the agent is down.
    let a = job("sleep 3; exit 5", 0);
    c.ready(&a.copy).await;
    sh("systemctl stop kermanich-node; sleep 4; systemctl start kermanich-node");
    let s = end(&a).await;
    assert_eq!((s.exit_code, s.restarts), (Some(5), 0));
    // Its holder is killed: nobody saw the end, so it does not run twice.
    let a = job("sleep 100", 0);
    c.ready(&a.copy).await;
    sh(&format!("kill -9 $(cat /sys/fs/cgroup/kermanich/{}/hold/cgroup.procs)", a.copy));
    assert_eq!(end(&a).await.reason, "Interrupted");
}

pub async fn volumes(c: &Arc<Core>) {
    let v = Id::fresh();
    let exists = |revision, bytes, first| VolumeOrder {
        volume: v.clone(),
        revision,
        closed_for: None,
        want: VolumeWant::Exists {
            bytes,
            filesystem: "ext4".into(),
            first,
            key: None,
            snapshots: None,
            take: 0,
            from: None,
            backup: None,
            anew: None,
        },
    };
    let is = async |state: VolumeIs, revision: u64| {
        c.until(&format!("volume {state:?}"), 60, |s| {
            s.volumes.get(&v).filter(|x| x.state == state && x.revision == revision).cloned()
        })
        .await
    };
    let with_volume = |name: &str| {
        let mut a = web(name, "x");
        a.volumes = vec![Mount {
            volume: v.clone(),
            container: "main".into(),
            path: "/data".into(),
            read_only: false,
        }];
        a
    };
    // The copy arrives before its volume exists, and waits.
    let a = with_volume("first");
    c.assign(&a);
    c.until("the copy waits", 60, |s| {
        s.copies.get(&a.copy).filter(|c| c.reason == "VolumeMissing").map(|_| ())
    })
    .await;
    c.volume(exists(1, 64 << 20, true));
    is(VolumeIs::Ready, 1).await;
    c.ready(&a.copy).await;
    let (out, code) =
        c.exec(&a.copy, &["sh", "-c", "echo kept > /data/f; ls -ln /data/f; sync"], None, false).await;
    assert!(code == Some(0) && out.contains("10001"), "{out}");
    // A second copy may not write at the same time.
    let b = with_volume("second");
    c.assign(&b);
    c.until("the second waits", 30, |s| {
        s.copies.get(&b.copy).filter(|c| c.reason == "VolumeInUse").map(|_| ())
    })
    .await;
    c.stop(&a.copy);
    c.gone(&a.copy).await;
    c.ready(&b.copy).await;
    // Another address means another range of user IDs, and the owner is still right.
    let (out, _) =
        c.exec(&b.copy, &["sh", "-c", "cat /data/f; echo more >> /data/f; cat /data/f"], None, false).await;
    assert_eq!(out, "kept\nkept\nmore\n");
    // Larger, while it is used.
    c.volume(exists(2, 128 << 20, false));
    is(VolumeIs::Ready, 2).await;
    let (out, _) = c.exec(&b.copy, &["df", "-Pm", "/data"], None, false).await;
    let size: u64 = out.lines().last().unwrap().split_whitespace().nth(1).unwrap().parse().unwrap();
    assert!(size > 100, "{out}");
    // Into the trash only when nobody uses it, and back.
    c.volume(VolumeOrder { volume: v.clone(), revision: 3, want: VolumeWant::Trashed, closed_for: None });
    assert!(is(VolumeIs::Failed, 3).await.text.contains("still uses it"));
    c.stop(&b.copy);
    c.gone(&b.copy).await;
    is(VolumeIs::Trashed, 3).await;
    assert!(sh("lvs").contains(&format!("trash-{v}")));
    c.volume(exists(4, 128 << 20, false));
    is(VolumeIs::Ready, 4).await;
    let b = with_volume("third");
    c.assign(&b);
    c.ready(&b.copy).await;
    assert_eq!(c.exec(&b.copy, &["cat", "/data/f"], None, false).await.0, "kept\nmore\n");
    c.stop(&b.copy);
    c.gone(&b.copy).await;
    // Somebody removes it behind our back: reported, and never made again.
    sh(&format!("lvremove -y $(vgs --noheadings -o vg_name | tr -d ' ' | grep kerm)/vol-{v}"));
    c.volume(exists(5, 128 << 20, false));
    is(VolumeIs::Missing, 5).await;
    c.volume(exists(6, 128 << 20, true));
    is(VolumeIs::Missing, 6).await;
    assert!(!sh("lvs").contains(v.as_str()));
    let b = with_volume("fourth");
    c.assign(&b);
    c.until("it waits for a person", 30, |s| {
        s.copies.get(&b.copy).filter(|c| c.reason == "VolumeMissing").map(|_| ())
    })
    .await;
    // Destroyed for good.
    let w = Id::fresh();
    let order = |revision, want| VolumeOrder { volume: w.clone(), revision, want, closed_for: None };
    c.volume(order(
        1,
        VolumeWant::Exists {
            bytes: 32 << 20,
            filesystem: "ext4".into(),
            first: true,
            key: None,
            snapshots: None,
            take: 0,
            from: None,
            backup: None,
            anew: None,
        },
    ));
    c.until("second volume", 30, |s| s.volumes.get(&w).filter(|x| x.state == VolumeIs::Ready).map(|_| ()))
        .await;
    c.volume(order(2, VolumeWant::Destroyed));
    c.until("destroyed", 30, |s| s.volumes.get(&w).filter(|x| x.state == VolumeIs::Destroyed).map(|_| ()))
        .await;
    assert!(!sh("lvs").contains(w.as_str()));
}

/// Encrypted, waits for its key, and is left alone when something is wrong with it.
pub async fn encrypted(c: &Arc<Core>) {
    let v = Id::fresh();
    let what = VersionRef { namespace: Id::fresh(), secret: v.clone(), version: 1 };
    let order = |revision, bytes| {
        let key = Some(what.clone());
        let want = VolumeWant::Exists {
            bytes,
            filesystem: "ext4".into(),
            first: true,
            key,
            snapshots: None,
            take: 0,
            from: None,
            backup: None,
            anew: None,
        };
        VolumeOrder { volume: v.clone(), revision, want, closed_for: None }
    };
    let is = async |state: VolumeIs, revision: u64| {
        c.until(&format!("volume {state:?}"), 60, |s| {
            s.volumes.get(&v).filter(|x| x.state == state && x.revision == revision).cloned()
        })
        .await
    };
    c.volume(order(1, 64 << 20));
    let s = is(VolumeIs::Failed, 1).await;
    assert!(s.text.contains("its key is not on this machine"), "{}", s.text);
    assert!(!sh("lvs").contains(v.as_str()), "nothing is made without the key");
    // The values of this courier are text, so the key is as well.
    let key = sh("head -c 32 /dev/urandom | od -An -v -tx1 | tr -d ' \\n'");
    c.secret(&what, &[("key", &key)]);
    assert_eq!(is(VolumeIs::Ready, 1).await.encrypted, Some(true));
    let dev = format!("/dev/$(vgs --noheadings -o vg_name | tr -d ' ' | grep kerm)/vol-{v}");
    assert_eq!(sh(&format!("blkid -p -o value -s TYPE {dev}")), "crypto_LUKS");
    let header = sh(&format!("cryptsetup luksDump {dev}"));
    assert!(header.contains(&format!("vol-{v}")) && header.contains("offset: 16777216"), "{header}");
    let with_volume = |name: &str| {
        let mut a = web(name, "x");
        let m = Mount { volume: v.clone(), container: "main".into(), path: "/data".into(), read_only: false };
        a.volumes = vec![m];
        a
    };
    let a = with_volume("first");
    c.assign(&a);
    c.ready(&a.copy).await;
    let (_, code) = c.exec(&a.copy, &["sh", "-c", "echo kept > /data/f; sync"], None, false).await;
    assert_eq!(code, Some(0));
    c.volume(order(2, 128 << 20));
    is(VolumeIs::Ready, 2).await;
    let (out, _) = c.exec(&a.copy, &["df", "-Pm", "/data"], None, false).await;
    let size: u64 = out.lines().last().unwrap().split_whitespace().nth(1).unwrap().parse().unwrap();
    assert!((101..=128).contains(&size), "{out}");
    assert!(!sh("ps axww -o args; journalctl -u kermanich-node --no-pager").contains(&key));
    c.stop(&a.copy);
    c.gone(&a.copy).await;
    assert_eq!(sh(&format!("ls /dev/mapper | grep -c kermanich-vol-{v} || true")), "0", "closed again");

    // The header is damaged: nobody makes a new one.
    let zero = "dd if=/dev/zero bs=1M count=16 conv=fsync status=none";
    sh(&format!("lvchange -ay -K {dev} && dd if={dev} of=/root/header bs=1M count=16 status=none"));
    sh(&format!("{zero} of={dev}"));
    let b = with_volume("second");
    c.assign(&b);
    c.until("it says what is wrong", 60, |s| {
        s.copies
            .get(&b.copy)
            .filter(|c| c.reason == "VolumeProblem")
            .filter(|c| c.text.contains("neither LUKS"))
            .map(|_| ())
    })
    .await;
    tokio::time::sleep(std::time::Duration::from_secs(12)).await;
    let empty = sh(&format!("dd if={dev} bs=1M count=16 status=none | tr -d '\\0' | wc -c"));
    assert_eq!(empty, "0", "nothing was written");
    sh(&format!("dd if=/root/header of={dev} bs=1M conv=fsync status=none"));
    c.ready(&b.copy).await;
    assert_eq!(c.exec(&b.copy, &["cat", "/data/f"], None, false).await.0, "kept\n");
    c.stop(&b.copy);
    c.gone(&b.copy).await;
    c.volume(VolumeOrder { volume: v.clone(), revision: 3, want: VolumeWant::Destroyed, closed_for: None });
    is(VolumeIs::Destroyed, 3).await;
    assert!(!std::path::Path::new("/var/lib/kermanich-node/volume-keys").join(v.as_str()).exists());
}

pub async fn secrets(c: &Arc<Core>) {
    const VALUE: &str = "marker-5up3r-s3cret";
    let what = VersionRef { namespace: Id::fresh(), secret: Id::fresh(), version: 1 };
    c.secret(&what, &[("password", VALUE), ("user", "orders")]);
    let mut a = web("secret", "x");
    let m = &mut a.containers[0];
    let from = |key: &str| FileContent::Secret { what: what.clone(), key: key.into() };
    m.env = vec![
        ("DB_PASSWORD".into(), EnvValue::Secret { what: what.clone(), key: "password".into() }),
        ("DB_USER".into(), EnvValue::Secret { what: what.clone(), key: "user".into() }),
        ("ME".into(), EnvValue::Own("address".into())),
    ];
    m.files.push(File { path: "/secrets/db/password".into(), content: from("password") });
    a.secrets = vec![what.clone()];
    c.assign(&a);
    let s = c.ready(&a.copy).await;
    let show = "echo $DB_PASSWORD $DB_USER $ME; cat /secrets/db/password; echo; ls -ln /secrets/db/password";
    let (out, _) = c.exec(&a.copy, &["sh", "-c", show], None, false).await;
    let address = s.address.unwrap();
    assert!(out.starts_with(&format!("{VALUE} orders {address}\n{VALUE}\n-r--------    1 10001")), "{out}");
    let (_, code) = c.exec(&a.copy, &["sh", "-c", "echo x > /secrets/db/password"], None, false).await;
    assert_ne!(code, Some(0));
    // Not on disk, not in the log, and in memory only where nothing is swapped.
    assert_eq!(sh(&format!("grep -rl {VALUE} /var/lib/kermanich-node /etc/kermanich")), "");
    assert_eq!(sh(&format!("journalctl -u kermanich-node --no-pager | grep -c {VALUE}")), "0");
    let found = sh(&format!(
        "grep -rl {VALUE} /run --include='*' 2>/dev/null | xargs -r -n1 findmnt -no FSTYPE,OPTIONS -T | sort -u"
    ));
    assert!(
        !found.is_empty() && found.lines().all(|l| l.contains("tmpfs") && l.contains("noswap")),
        "{found}"
    );
    // After a restart of everything the courier is not needed.
    let boot = format!(
        "systemctl kill -s KILL kermanich-node; echo 1 > /sys/fs/cgroup/kermanich/{}/cgroup.kill",
        a.copy
    );
    sh(&boot);
    c.until("started again", 60, |s| (s.hellos >= 2).then_some(())).await;
    c.ready(&a.copy).await;
    // A key that does not exist keeps the copy waiting and says which.
    let mut b = web("wrong", "x");
    b.secrets = vec![what.clone()];
    b.containers[0].env = vec![("X".into(), EnvValue::Secret { what: what.clone(), key: "nothing".into() })];
    c.assign(&b);
    let s = c
        .until("no such key", 60, |s| {
            s.copies.get(&b.copy).filter(|c| c.reason == "SecretsUnavailable").cloned()
        })
        .await;
    assert!(s.text.contains("`nothing`"), "{}", s.text);
}

pub async fn edge(c: &Arc<Core>) {
    let (a, b) = (web("shop", "shop"), web("api", "api"));
    c.assign(&a);
    c.assign(&b);
    let (sa, sb) = (c.ready(&a.copy).await, c.ready(&b.copy).await);
    let (ia, ib) = (Id::fresh(), Id::fresh());
    c.services(services(1, vec![service(&ia, "shop", 10, 80, &[&sa]), service(&ib, "api", 11, 80, &[&sb])]));
    let rule = |path: &str, service: &Id| EdgeRule {
        path: path.into(),
        service: service.clone(),
        port: 80,
        timeout_ms: 5000,
        namespace: None,
    };
    let host = |route: &str, name: &str, http, rules| EdgeHost {
        route: route.into(),
        hosts: vec![name.into()],
        http,
        rules,
        certificates: vec![],
    };
    let config = |revision, hosts| Edge {
        revision,
        http_port: 80,
        https_port: 443,
        hosts,
        tracing: None,
        ..Edge::default()
    };
    let good = vec![
        host("Route/shop", "shop.example.test", HttpMode::Redirect, vec![rule("/", &ia), rule("/api/", &ib)]),
        host("Route/plain", "plain.example.test", HttpMode::Serve, vec![rule("/", &ia)]),
    ];
    c.edge(config(1, good.clone()));
    c.until("the edge is in force", 200, |s| (s.applied.1 == 1).then_some(())).await;
    let ip = sh("ip -4 -o addr show eth0 | awk '{print $4}' | cut -d/ -f1");
    let curl = |to: &str, url: &str, more: &str| {
        let hosts = ["shop", "plain"]
            .map(|h| format!("--resolve {h}.example.test:443:{to} --resolve {h}.example.test:80:{to}"));
        sh(&format!(
            "curl -q -s -m 5 --cacert /var/lib/kermanich-node/edge-ca.pem {} {more} {url}",
            hosts.join(" ")
        ))
    };
    for to in [ip.as_str(), "127.0.0.1"] {
        assert_eq!(curl(to, "https://shop.example.test/", ""), "shop", "through {to}");
        assert_eq!(curl(to, "https://plain.example.test/", ""), "shop", "through {to}");
    }
    // The prefix goes by whole segments. The program has no such file, so 404 comes from it.
    let code = "-o /dev/null -w '%{http_code} %{redirect_url}'";
    assert_eq!(curl(&ip, "http://plain.example.test/", ""), "shop");
    assert_eq!(curl(&ip, "http://shop.example.test/x", code), "301 https://shop.example.test/x");
    assert_eq!(curl(&ip, "https://shop.example.test/api/none", code), "404");
    assert!(c.logs(&b.copy, "main", 100).await.contains("/api/none"), "the rule leads to the other service");
    let ca = sh(
        "stat -c '%a' /var/lib/kermanich-node/edge-ca.pem; ls /var/lib/kermanich-node/edge/*.key | xargs stat -c %a | sort -u",
    );
    assert_eq!(ca, "644\n600");
    // One that we refuse, and then one that only Envoy refuses. Each costs only itself: it goes on as it was, and what
    // came with it is in force.
    let left = async |revision| {
        let l = c
            .until("the rest is in force", 90, |s| (s.applied.1 == revision).then(|| s.left_out.clone()))
            .await;
        assert_eq!(l.keys().collect::<Vec<_>>(), ["Route/plain"], "{l:?}");
        assert_eq!(curl(&ip, "http://plain.example.test/", ""), "shop", "as before");
        l["Route/plain"].clone()
    };
    let mut bad = good.clone();
    bad[0].http = HttpMode::Serve;
    bad[1].hosts = vec!["shop.example.test".into()];
    c.edge(config(2, bad.clone()));
    assert!(left(2).await.contains("already served by another route"));
    assert_eq!(curl(&ip, "http://shop.example.test/", ""), "shop", "no redirect any more");
    bad = good.clone();
    bad[1].rules = vec![rule("/a//", &ia)];
    for i in 0..5 {
        bad.push(host(
            &format!("Route/more{i}"),
            &format!("more{i}.example.test"),
            HttpMode::Serve,
            vec![rule("/", &ia)],
        ));
    }
    c.edge(config(3, bad));
    let why = left(3).await;
    assert!(why.contains("Envoy refused it: ") && why.len() > 40, "{why}");
    println!("{why}");
    assert_eq!(curl(&ip, "http://shop.example.test/x", code), "301 https://shop.example.test/x");
    for i in 0..5 {
        let more = format!("--resolve more{i}.example.test:80:{ip}");
        assert_eq!(curl(&ip, &format!("http://more{i}.example.test/"), &more), "shop");
    }
    c.edge(config(4, good.clone()));
    c.until("accepted again", 60, |s| (s.applied.1 == 4 && s.left_out.is_empty()).then_some(())).await;
    // The agent is killed: the proxy goes on, and is taken over.
    sh("systemctl kill -s KILL kermanich-node");
    assert_eq!(curl(&ip, "https://shop.example.test/", ""), "shop");
    c.until("back", 60, |s| (s.hellos >= 2).then_some(())).await;
    sleep(Duration::from_secs(2)).await;
    assert_eq!(curl(&ip, "https://shop.example.test/", ""), "shop");
    // No route is left: the ports are free again.
    c.edge(config(5, vec![]));
    c.until("no routes", 60, |s| (s.applied.1 == 5).then_some(())).await;
    assert_eq!(curl(&ip, "https://shop.example.test/", code), "000");
    c.forget_edge();
}

/// A person at a terminal: types, changes the window, stops reading, and leaves.
pub async fn sessions(c: &Arc<Core>) {
    use std::sync::atomic::Ordering::Relaxed;
    let a = web("shop", "shop");
    c.assign(&a);
    c.ready(&a.copy).await;
    let open = |command: &[&str]| {
        let session = Id::fresh();
        let command = command.iter().map(|s| (*s).to_string()).collect();
        let (copy, container) = (a.copy.clone(), "main".to_string());
        let size = Some(Size { rows: 31, cols: 97 });
        c.session(&session, SessionOrder::Exec { copy, container, command, terminal: true, size });
        session
    };
    let says = async |s: &Id, what: &str| {
        c.until(what, 20, |x| {
            let out = String::from_utf8_lossy(&x.output.get(s)?.0).into_owned();
            out.contains(what).then_some(out)
        })
        .await
    };
    let s = open(&["sh"]);
    c.session(&s, SessionOrder::Input(b"stty size\r".to_vec()));
    says(&s, "31 97").await;
    c.session(&s, SessionOrder::Size(Size { rows: 12, cols: 44 }));
    sleep(Duration::from_millis(300)).await;
    c.session(&s, SessionOrder::Input(b"stty size\r".to_vec()));
    says(&s, "12 44").await;
    // Ctrl-C reaches the program, and the shell goes on.
    c.session(&s, SessionOrder::Input(b"sleep 1000\r".to_vec()));
    sleep(Duration::from_millis(500)).await;
    c.session(&s, SessionOrder::Input(b"\x03".to_vec()));
    c.session(&s, SessionOrder::Input(b"echo still-$((40 + 2))\r".to_vec()));
    says(&s, "still-42").await;
    // Somebody who leaves takes everything along that they started.
    c.session(&s, SessionOrder::Input(b"sleep 4321 & sleep 4321\r".to_vec()));
    let count = || sh("pgrep -fc '^sleep 4321'");
    for _ in 0..50 {
        if count() == "2" {
            break;
        }
        sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(count(), "2");
    c.session(&s, SessionOrder::Close);
    for _ in 0..100 {
        if count() == "0" {
            break;
        }
        sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(count(), "0", "nothing stays behind");

    // A program that writes without end to somebody who does not read.
    c.slow.store(true, Relaxed);
    let y = open(&["yes"]);
    sleep(Duration::from_secs(3)).await;
    let got = c.seen.lock().unwrap().output[&y].0.len() as u64;
    assert!(got > 0 && got <= WINDOW, "{got} bytes were sent to somebody who does not read");
    // Meanwhile the node still hears its orders.
    let b = web("other", "x");
    c.assign(&b);
    c.ready(&b.copy).await;
    c.session(&y, SessionOrder::Close);
    c.slow.store(false, Relaxed);

    // One that takes no input does not hold up anything either.
    let d = open(&["sleep", "1000"]);
    for _ in 0..40 {
        c.session(&d, SessionOrder::Input(vec![b'x'; 16 << 10]));
    }
    let (out, _) = c.exec(&a.copy, &["echo", "fine"], None, false).await;
    assert_eq!(out, "fine\n");
    c.session(&d, SessionOrder::Close);

    // What it costs, from the control groups.
    let p = c
        .until("usage of the copy", 30, |x| {
            x.pulse.clone().filter(|p| p.copies.iter().any(|u| u.copy == a.copy))
        })
        .await;
    let u = p.copies.iter().find(|u| u.copy == a.copy).unwrap();
    assert!(u.memory > 10_000 && u.memory < 200 << 20 && u.cpu_usec > 0, "{u:?}");
    assert!(p.cpu_usec > 1_000_000 && p.memory_free > 0);
}
