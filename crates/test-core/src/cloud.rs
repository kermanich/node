//! Disks of the cloud. The kernel plays them: an NVMe target over a file, in this machine (`nvmet`,
//! `nvme-loop`), with the model and the serial number that EBS gives its disks.
use crate::{core::Core, make::web, sh};
use kermanich_model::Id;
use kermanich_proto::{
    node::{Mount, VolumeIs, VolumeOrder, VolumeWant},
    secrets::VersionRef,
};
use std::sync::Arc;

const TARGET: &str = "/sys/kernel/config/nvmet";
/// Puts what is at `from`, a file or a device, into this machine as the disk `vol-<serial>`.
fn plug(serial: &str, from: &str) {
    sh(&format!(
        "set -e; modprobe nvme-loop; mountpoint -q /sys/kernel/config || mount -t configfs none /sys/kernel/config
        cd {TARGET}; mkdir -p subsystems/{serial}; echo 1 > subsystems/{serial}/attr_allow_any_host
        printf 'Amazon Elastic Block Store' > subsystems/{serial}/attr_model
        printf 'vol{serial}' > subsystems/{serial}/attr_serial
        mkdir subsystems/{serial}/namespaces/1; printf {from} > subsystems/{serial}/namespaces/1/device_path
        echo 1 > subsystems/{serial}/namespaces/1/enable
        [ -d ports/7 ] || {{ mkdir ports/7; echo loop > ports/7/addr_trtype; }}
        ln -s {TARGET}/subsystems/{serial} ports/7/subsystems/{serial}
        echo transport=loop,nqn={serial} > /dev/nvme-fabrics; udevadm settle"
    ));
}
fn pull(serial: &str) {
    sh(&format!(
        "for c in /sys/class/nvme/nvme*; do
            [ \"$(cat $c/subsysnqn)\" = {serial} ] && echo 1 > $c/delete_controller
        done
        cd {TARGET}; rm -f ports/7/subsystems/{serial}; rmdir subsystems/{serial}/namespaces/1 subsystems/{serial}
        udevadm settle"
    ));
}
fn at(serial: &str) -> String {
    let d = sh(&format!("lsblk -dno NAME,SERIAL | awk '$2 == \"vol{serial}\" {{print \"/dev/\" $1}}'"));
    assert!(d.starts_with("/dev/nvme"), "the kernel does not show {serial}: {d}");
    d
}
fn sum(file: &str) -> String {
    sh(&format!("sync; sha256sum < {file}"))
}

pub async fn disk(c: &Arc<Core>) {
    let v = Id::fresh();
    let what = VersionRef { namespace: Id::fresh(), secret: v.clone(), version: 1 };
    let key = sh("head -c 32 /dev/urandom | od -An -v -tx1 | tr -d ' \\n'");
    c.secret(&what, &[("key", &key)]);
    let order = |volume: &Id, revision, disk: &str, mib: u64, first| {
        let want = VolumeWant::Attached {
            disk: format!("vol-{disk}"),
            bytes: mib << 20,
            filesystem: "ext4".into(),
            first,
            key: VersionRef { secret: volume.clone(), ..what.clone() },
            anew: None,
        };
        VolumeOrder { volume: volume.clone(), revision, want, closed_for: None }
    };
    let is = async |v: &Id, state: VolumeIs, revision: u64| {
        c.until(&format!("volume {state:?} {revision}"), 60, |s| {
            s.volumes.get(v).filter(|x| x.state == state && x.revision == revision).cloned()
        })
        .await
    };
    let with_volume = |name: &str| {
        let mut a = web(name, "x");
        let m = Mount { volume: v.clone(), container: "main".into(), path: "/data".into(), read_only: false };
        a.volumes = vec![m];
        a
    };
    let one = "0123456789abcdef0";
    sh("mkdir -p /root/disks; rm -f /root/disks/*; truncate -s 1G /root/disks/one");
    c.volume(order(&v, 1, one, 900, true));
    let s = is(&v, VolumeIs::Failed, 1).await;
    assert!(s.text.contains("is not attached to this machine"), "{}", s.text);
    plug(one, "/root/disks/one");
    assert_eq!(is(&v, VolumeIs::Ready, 1).await.encrypted, Some(true));
    let dev = at(one);
    assert_eq!(sh(&format!("blkid -p -o value -s TYPE -s LABEL {dev}")), format!("vol-{v}\ncrypto_LUKS"));

    let a = with_volume("first");
    c.assign(&a);
    c.ready(&a.copy).await;
    let (_, code) = c.exec(&a.copy, &["sh", "-c", "echo kept > /data/f; sync"], None, false).await;
    assert_eq!(code, Some(0));
    // The disk grows under the running program.
    c.volume(order(&v, 2, one, 1400, true));
    let s = is(&v, VolumeIs::Failed, 2).await;
    assert!(s.text.contains("are needed"), "{}", s.text);
    let grow = format!("echo 1 > {TARGET}/subsystems/{one}/namespaces/1/revalidate_size");
    sh(&format!("truncate -s 1500M /root/disks/one; {grow}"));
    is(&v, VolumeIs::Ready, 2).await;
    let (out, _) = c.exec(&a.copy, &["df", "-Pm", "/data"], None, false).await;
    let size: u64 = out.lines().last().unwrap().split_whitespace().nth(1).unwrap().parse().unwrap();
    assert!((1300..=1484).contains(&size), "{out}");

    // It is let go of only when the program has ended.
    let release =
        |revision| VolumeOrder { volume: v.clone(), revision, want: VolumeWant::Released, closed_for: None };
    c.volume(release(3));
    let s = is(&v, VolumeIs::Failed, 3).await;
    assert!(s.text.contains("still uses it"), "{}", s.text);
    let (out, _) = c.exec(&a.copy, &["cat", "/data/f"], None, false).await;
    assert_eq!(out, "kept\n");
    c.stop(&a.copy);
    c.gone(&a.copy).await;
    is(&v, VolumeIs::Released, 3).await;
    assert_eq!(
        sh(&format!("ls /dev/mapper | grep -c {v} || true; grep -c {v} /proc/self/mountinfo || true")),
        "0\n0"
    );
    assert!(!std::path::Path::new("/var/lib/kermanich-node/volume-keys").join(v.as_str()).exists());
    // Nothing brings it back here, also not a restart of the agent.
    let before = sum(&dev);
    sh("systemctl restart kermanich-node");
    c.connected().await;
    let b = with_volume("second");
    c.assign(&b);
    c.until("it says why", 60, |s| s.copies.get(&b.copy).filter(|c| c.reason == "VolumeProblem").map(|_| ()))
        .await;
    assert_eq!(sum(&dev), before);
    pull(one);

    // Another machine gets it, with everything on it.
    plug(one, "/root/disks/one");
    c.volume(order(&v, 4, one, 1400, false));
    c.ready(&b.copy).await;
    assert_eq!(c.exec(&b.copy, &["cat", "/data/f"], None, false).await.0, "kept\n");
    c.stop(&b.copy);
    c.gone(&b.copy).await;
    c.volume(release(5));
    is(&v, VolumeIs::Released, 5).await;

    // Its header is lost: that is not a new disk.
    let dev = at(one);
    sh(&format!("dd if=/dev/zero of={dev} bs=1M count=16 conv=fsync status=none"));
    let before = sum(&dev);
    for (revision, first) in [(6, false), (7, true)] {
        c.volume(order(&v, revision, one, 1400, first));
        let s = is(&v, VolumeIs::Failed, revision).await;
        assert!(s.text.contains("left as it is"), "{}", s.text);
    }
    assert_eq!(sum(&dev), before, "nothing was written");
    c.volume(release(8));
    is(&v, VolumeIs::Released, 8).await;
    pull(one);

    // Disks that are not ours, that are blank although they had content, and that cannot be read.
    sh("cd /root/disks; for f in ext4 parts blank bad; do truncate -s 1G $f; done; mkfs.ext4 -q ext4
        echo 'type=linux' | sfdisk -q parts
        l=$(losetup -f --show bad)
        printf '0 4096 linear %s 0\\n4096 8 error\\n4104 2093048 linear %s 4104\\n' $l $l | dmsetup create bad");
    for (serial, from, first, state, text) in [
        ("0000000000000000a", "/root/disks/ext4", true, VolumeIs::Failed, "ext4 without encryption"),
        ("0000000000000000b", "/root/disks/parts", true, VolumeIs::Failed, "partitions"),
        ("0000000000000000c", "/root/disks/blank", false, VolumeIs::Missing, "had content"),
        ("0000000000000000d", "/dev/mapper/bad", true, VolumeIs::Failed, "cannot be read"),
    ] {
        let v = Id::fresh();
        c.secret(&VersionRef { secret: v.clone(), ..what.clone() }, &[("key", &key)]);
        let read = if first && text == "cannot be read" { "/root/disks/bad" } else { from };
        let before = sum(read);
        plug(serial, from);
        c.volume(order(&v, 1, serial, 900, first));
        let s = is(&v, state, 1).await;
        assert!(s.text.contains(text), "{}", s.text);
        tokio::time::sleep(std::time::Duration::from_secs(12)).await;
        c.volume(VolumeOrder {
            volume: v.clone(),
            revision: 2,
            want: VolumeWant::Released,
            closed_for: None,
        });
        is(&v, VolumeIs::Released, 2).await;
        pull(serial);
        assert_eq!(sum(read), before, "{from} was changed");
    }
    sh("dmsetup remove bad; losetup -D; rm -r /root/disks");
}
