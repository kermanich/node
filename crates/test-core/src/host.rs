//! Copies that may use the machine, and everything that they still may not.
use crate::{core::Core, make::*, sh};
use kermanich_proto::node::*;
use std::{sync::Arc, time::Duration};
use tokio::time::{Instant, sleep};

pub async fn host(c: &Arc<Core>) {
    sh(
        "mkdir -p /srv/shown; echo of the machine > /srv/shown/a; chmod 755 /srv/shown; chmod 644 /srv/shown/a",
    );
    let access = HostAccess {
        network: true,
        folders: vec![HostFolder {
            container: "main".into(),
            from: "/srv/shown".into(),
            path: "/shown".into(),
            read_only: true,
        }],
        devices: strings(&["/dev/fuse"]),
        capabilities: strings(&["CAP_NET_ADMIN"]),
        grant: "HostAccessGrant/test".into(),
    };
    let with = |h: Option<HostAccess>| {
        let mut a = web("agent", "x");
        a.needs = strings(&["host-access"]);
        a.host = h;
        a
    };
    let (yes, no) = (with(Some(access.clone())), with(None));
    c.assign(&yes);
    c.assign(&no);
    let (y, _) = (c.ready(&yes.copy).await, c.ready(&no.copy).await);
    assert_eq!(y.address.unwrap().to_string(), "100.64.0.1", "the address of its machine");
    // What it asked for works, and the same lines fail without the permission.
    for line in [
        "ip address show kerm0",
        "cat /shown/a",
        "exec 3<>/dev/fuse",
        "ip link add probe0 type dummy && ip link del probe0",
    ] {
        let (out, code) = c.exec(&yes.copy, &["sh", "-c", line], None, false).await;
        assert_eq!(code, Some(0), "{line}: {out}");
        let (out, code) = c.exec(&no.copy, &["sh", "-c", line], None, false).await;
        assert_ne!(code, Some(0), "{line}: {out}");
    }
    // Nothing that it did not ask for.
    for line in [
        "echo x > /shown/b",
        "exec 3</dev/kmsg",
        "mknod /tmp/m c 1 11 && exec 3</tmp/m",
        "mount -t tmpfs x /mnt",
        "chroot / true",
        "echo 1 > /proc/sys/kernel/panic",
        "kill -0 2",
        "ls /var/lib/kermanich-node",
    ] {
        let (out, code) = c.exec(&yes.copy, &["sh", "-c", line], None, false).await;
        assert_ne!(code, Some(0), "{line} must fail: {out}");
    }
    // What would open the agent itself is refused.
    let folder = |from: &str| {
        let mut h = access.clone();
        h.folders[0].from = from.into();
        h
    };
    let device = |d: &str| HostAccess { devices: strings(&[d]), ..access.clone() };
    for (h, why) in [
        (folder("/"), "own files"),
        (folder("/var/lib"), "own files"),
        (folder("/run/kermanich-node/copies"), "own files"),
        (folder("/srv/../var/lib/kermanich-node"), "cannot be used"),
        (folder("/srv/none"), "does not exist"),
        (device("/dev/none"), "/dev/none"),
        (device("/etc/passwd"), "not a device"),
        (HostAccess { capabilities: strings(&["ALL"]), ..access.clone() }, "not a capability"),
        (HostAccess { grant: String::new(), ..access.clone() }, "no grant"),
    ] {
        let a = with(Some(h));
        c.assign(&a);
        let said = |s: &crate::core::Seen| s.copies.get(&a.copy).filter(|s| s.text.contains(why)).cloned();
        c.until(why, 20, said).await;
        c.stop(&a.copy);
        c.gone(&a.copy).await;
    }
    for a in [&yes, &no] {
        c.stop(&a.copy);
        c.gone(&a.copy).await;
    }
    assert_eq!(sh("cat /srv/shown/a"), "of the machine");
}

/// Certificates that name the workload, and change while the program runs.
pub async fn certificates(c: &Arc<Core>) {
    let set = |life: Option<u64>| {
        c.wanted.lock().unwrap().certificates = life.map(Duration::from_secs);
    };
    let with = |yes: bool| {
        let mut a = web("named", "x");
        a.certificate = yes;
        a.needs = strings(&["certificates"]);
        a
    };
    let (a, plain) = (with(true), with(false));
    // Without a certificate it does not start, and says why.
    set(None);
    c.assign(&a);
    c.assign(&plain);
    let waits = |s: &crate::core::Seen| s.copies.get(&a.copy).filter(|s| s.text.contains("sealed")).cloned();
    c.until("waits for the courier", 20, waits).await;
    set(Some(30));
    c.ready(&a.copy).await;
    c.ready(&plain.copy).await;
    let read = async |f: &str| c.exec(&a.copy, &["cat", &format!("/run/identity/{f}")], None, false).await;
    let all = async || {
        let mut l = vec![];
        for f in ["tls.crt", "tls.key", "ca.crt"] {
            let (t, code) = read(f).await;
            assert_eq!(code, Some(0), "{f}: {t}");
            l.push(t);
        }
        l
    };
    let fits = |l: &[String]| {
        for (f, t) in ["crt", "key", "ca"].iter().zip(l) {
            std::fs::write(format!("/tmp/identity.{f}"), t).unwrap();
        }
        let r = sh(
            "cd /tmp; openssl verify -CAfile identity.ca identity.crt; openssl x509 -in identity.crt -noout -ext subjectAltName; \
                    [ \"$(openssl x509 -in identity.crt -noout -pubkey)\" = \"$(openssl pkey -in identity.key -pubout)\" ] && echo same key; rm identity.*",
        );
        let name = format!("URI:spiffe://laptop.internal/w/{}", a.workload_id);
        assert!(r.contains("identity.crt: OK") && r.contains(&name) && r.contains("same key"), "{r}");
    };
    let first = all().await;
    fits(&first);
    let (t, code) = c.exec(&plain.copy, &["ls", "/run/identity"], None, false).await;
    assert_ne!(code, Some(0), "only who asks gets one: {t}");
    let (t, code) = c.exec(&a.copy, &["sh", "-c", "echo x > /run/identity/tls.crt"], None, false).await;
    assert_ne!(code, Some(0), "{t}");
    // Renewed at half of its life, also after the agent was away. The program goes on.
    let started = |s: &crate::core::Seen| s.copies.get(&a.copy).map(|c| c.restarts);
    let before = c.until("state", 5, started).await;
    let hellos = c.seen.lock().unwrap().hellos;
    sh("systemctl restart kermanich-node");
    c.until("the agent is back", 20, |s| (s.hellos > hellos).then_some(())).await;
    let changed = async |old: &[String], seconds: u64| {
        let begin = Instant::now();
        while begin.elapsed() < Duration::from_secs(seconds) {
            let now = all().await;
            if now != old {
                return Some((now, begin.elapsed()));
            }
            sleep(Duration::from_millis(500)).await;
        }
        None
    };
    let (second, after) = changed(&first, 25).await.expect("a new one");
    fits(&second);
    println!("renewed after {} s of 30 s", after.as_secs());
    // No new one: the old one stays, nothing stops, and somebody hears of it.
    set(None);
    assert!(changed(&second, 35).await.is_none(), "the old one stays, even when it has ended");
    assert!(c.ready(&a.copy).await.ready);
    let log = sh("journalctl -u kermanich-node -n 40 -o cat");
    assert_eq!(log.matches(&format!("ALERT copy {}", a.copy)).count(), 1, "said once: {log}");
    set(Some(30));
    let (third, _) = changed(&second, 15).await.expect("after the courier is back");
    fits(&third);
    assert_eq!(c.until("state", 5, started).await, before, "the program was never stopped");
    for a in [&a, &plain] {
        c.stop(&a.copy);
        c.gone(&a.copy).await;
    }
}

/// Tokens for two audiences, each in a file that changes in its own time while the program runs.
pub async fn tokens(c: &Arc<Core>) {
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    let set = |life: Option<u64>| {
        c.wanted.lock().unwrap().certificates = life.map(Duration::from_secs);
    };
    let file = |audience: &str, file: &str| TokenFile { audience: audience.into(), file: file.into() };
    let mut a = web("tokens", "x");
    a.tokens = vec![file("sts.amazonaws.com", "aws"), file("https://vault.example.com", "vault.jwt")];
    a.needs = strings(&["tokens"]);
    // A name that leads elsewhere is refused before anything starts.
    let mut bad = web("tokens-bad", "x");
    bad.tokens = vec![file("a", "../../x")];
    bad.needs = strings(&["tokens"]);
    c.assign(&bad);
    let said =
        |s: &crate::core::Seen| s.copies.get(&bad.copy).filter(|s| s.text.contains("not a name")).cloned();
    c.until("refused", 20, said).await;
    c.stop(&bad.copy);
    c.gone(&bad.copy).await;
    // Without a token it does not start, and says why.
    set(None);
    c.assign(&a);
    let waits = |s: &crate::core::Seen| s.copies.get(&a.copy).filter(|s| s.text.contains("sealed")).cloned();
    c.until("waits for the courier", 20, waits).await;
    set(Some(30));
    c.ready(&a.copy).await;
    let read = async |f: &str| {
        let (t, code) = c.exec(&a.copy, &["cat", &format!("/run/identity/{f}")], None, false).await;
        assert_eq!(code, Some(0), "{f}: {t}");
        let claims = URL_SAFE_NO_PAD.decode(t.trim().split('.').nth(1).unwrap()).unwrap();
        let claims: serde_json::Value = serde_json::from_slice(&claims).unwrap();
        assert_eq!(claims["sub"], format!("spiffe://laptop.internal/w/{}", a.workload_id));
        (claims["aud"].as_str().unwrap().to_owned(), claims["iat"].as_u64().unwrap())
    };
    let first = read("aws").await;
    assert_eq!(
        (first.0.as_str(), read("vault.jwt").await.0.as_str()),
        ("sts.amazonaws.com", "https://vault.example.com")
    );
    let (t, code) = c.exec(&a.copy, &["ls", "/run/identity"], None, false).await;
    assert_eq!((t.split_whitespace().collect::<Vec<_>>(), code), (vec!["aws", "vault.jwt"], Some(0)));
    let (t, code) = c.exec(&a.copy, &["sh", "-c", "echo x > /run/identity/aws"], None, false).await;
    assert_ne!(code, Some(0), "{t}");
    let started = |s: &crate::core::Seen| s.copies.get(&a.copy).map(|c| c.restarts);
    let before = c.until("state", 5, started).await;
    // Renewed at half of its life, also after the agent was away.
    let hellos = c.seen.lock().unwrap().hellos;
    sh("systemctl restart kermanich-node");
    c.until("the agent is back", 20, |s| (s.hellos > hellos).then_some(())).await;
    let changed = async |file: &str, old: u64, seconds: u64| {
        let begin = Instant::now();
        while begin.elapsed() < Duration::from_secs(seconds) {
            let now = read(file).await.1;
            if now != old {
                return Some(now);
            }
            sleep(Duration::from_millis(500)).await;
        }
        None
    };
    let second = changed("aws", first.1, 25).await.expect("a new one");
    changed("vault.jwt", first.1, 10).await.expect("the other one as well");
    println!("renewed {} s after the first of 30 s", second - first.1);
    // No new one: the old one stays, nothing stops, and somebody hears of it once.
    set(None);
    let kept = read("aws").await.1;
    assert!(changed("aws", kept, 35).await.is_none(), "the old one stays, even when it has ended");
    assert!(c.ready(&a.copy).await.ready);
    let log = sh("journalctl -u kermanich-node -n 60 -o cat");
    assert_eq!(
        log.matches(&format!("ALERT copy {}: no new token aws", a.copy)).count(),
        1,
        "said once: {log}"
    );
    set(Some(3600));
    changed("aws", kept, 75).await.expect("after the courier is back");
    assert_eq!(c.until("state", 5, started).await, before, "the program was never stopped");
    c.stop(&a.copy);
    c.gone(&a.copy).await;
}
