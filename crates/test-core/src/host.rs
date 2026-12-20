//! Copies that may use the machine, and everything that they still may not.
use crate::{core::Core, make::*, sh};
use kermanich_proto::node::*;
use std::sync::Arc;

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
