use super::*;

struct Box_ {
    dir: PathBuf,
}
impl Box_ {
    fn new(name: &str) -> Box_ {
        let dir = std::env::temp_dir().join(format!("kerm-hardware-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("data")).unwrap();
        let b = Box_ { dir };
        b.put("proc/sys/kernel/random/boot_id", "one");
        b.put("proc/meminfo", "MemTotal: 1 kB\nHardwareCorrupted:     0 kB\n");
        b
    }
    fn put(&self, p: &str, t: &str) {
        let p = self.dir.join(p);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, t).unwrap();
    }
    fn eyes(&self) -> Eyes {
        Eyes {
            smartctl: self.dir.join("smartctl").display().to_string(),
            ..Eyes::new(&self.dir, &self.dir.join("data"))
        }
    }
    /// A program in place of `smartctl`.
    fn smartctl(&self, exit: i32, json: &str) {
        use std::os::unix::fs::PermissionsExt;
        self.put("answer", json);
        let p = self.dir.join("smartctl");
        self.put("smartctl", &format!("#!/bin/sh\ncat {}/answer\nexit {exit}\n", self.dir.display()));
        fs::set_permissions(p, fs::Permissions::from_mode(0o755)).unwrap();
    }
}
impl Drop for Box_ {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}
fn known<T: Clone>(m: &Measured<T>) -> T {
    m.known().expect("known").clone()
}
const T: u64 = 500_000 * HOUR;

#[test]
fn lines_of_the_kernel() {
    use Line::*;
    let one = |t: &str| line(t).and_then(|l| l.1);
    assert_eq!(one("0,1,5,-;[Hardware Error]: Corrected error, no action required."), Some(Corrected));
    assert_eq!(one("0,1,5,-;mce: [Hardware Error]: Machine check events logged"), Some(Check));
    assert_eq!(one("2,9,5,-;{1}[Hardware Error]: event severity: recoverable"), Some(Uncorrected));
    assert_eq!(one("2,9,5,-;{1}[Hardware Error]:  Error 0, type: corrected"), None, "one error is one line");
    assert_eq!(one("0,1,5,-;[Hardware Error]: Deferred error, no action required."), Some(Uncorrected));
    let medium =
        "critical medium error, dev sda, sector 4660 op 0x0:(READ) flags 0x0 phys_seg 1 prio class 2";
    assert_eq!(one(&format!("3,7,5,-;{medium}\n SUBSYSTEM=block\n")), Some(Disk("sda".into())));
    // The same from a program, which has the facility "user".
    assert_eq!(line(&format!("11,8,5,-;{medium}")), Some((8, None)));
    assert_eq!((line("garbage"), line(";"), line("a,b;c")), (None, None, None));
}

#[test]
fn memory_that_nobody_counts_is_unknown() {
    let b = Box_::new("no-ecc");
    let m = known(&b.eyes().look(T).memory);
    assert!(matches!(&m.corrected, Measured::Missing(w) if w.contains("no ECC")), "{m:?}");
    // The kernel took a page away, whoever told it.
    b.put("proc/meminfo", "HardwareCorrupted:     4 kB\n");
    let m = known(&b.eyes().look(T).memory);
    assert_eq!((m.uncorrected, m.lost), (1, 4096));
}

#[test]
fn errors_of_a_day_live_longer_than_a_boot() {
    let b = Box_::new("ecc");
    let mc = "sys/devices/system/edac/mc/mc0";
    let set = |a: u64, second: u64, ue: u64| {
        for (d, n) in [("dimm0", a), ("dimm1", second)] {
            b.put(&format!("{mc}/{d}/dimm_ce_count"), &n.to_string());
            b.put(
                &format!("{mc}/{d}/dimm_ue_count"),
                if d == "dimm1" { "0" } else { &*ue.to_string().leak() },
            );
        }
        b.put(&format!("{mc}/dimm1/dimm_label"), "DIMM_B2\n");
        b.put(&format!("{mc}/ce_noinfo_count"), "0");
        b.put(&format!("{mc}/ue_noinfo_count"), "0");
    };
    set(1, 5, 0);
    let mut e = b.eyes();
    let c = |e: &mut Eyes, t| {
        let m = known(&e.look(t).memory);
        (known(&m.corrected), m.uncorrected)
    };
    assert_eq!(c(&mut e, T), (Corrected { all: 6, module: "DIMM_B2".into(), most: 5 }, 0));
    set(1, 9, 0);
    assert_eq!(c(&mut e, T + HOUR).0.most, 9, "a counter is not added twice");
    // The agent starts again, then the machine.
    assert_eq!(c(&mut b.eyes(), T + 2 * HOUR).0.most, 9);
    b.put("proc/sys/kernel/random/boot_id", "two");
    set(0, 2, 1);
    let mut e = b.eyes();
    let (now, bad) = c(&mut e, T + 3 * HOUR);
    assert_eq!((now.all, now.most, bad), (12, 11, 1));
    // 24 hours after the first five.
    assert_eq!(c(&mut e, T + 24 * HOUR).0.most, 6);
    assert_eq!(
        c(&mut e, T + 40 * HOUR),
        (Corrected { all: 0, module: "no module is named".into(), most: 0 }, 0)
    );
    // A counter that is gone says nothing, and does not say "no errors".
    fs::remove_file(b.dir.join(mc).join("ue_noinfo_count")).unwrap();
    assert!(matches!(known(&e.look(T + 41 * HOUR).memory).corrected, Measured::Missing(_)));
}

const NVME: &str = r#"{"model_name":"FAST 1TB","serial_number":"S1","smart_status":{"passed":true},
  "nvme_smart_health_information_log":{"critical_warning":0,"available_spare":100,"available_spare_threshold":10,
  "percentage_used":3,"media_errors":7},"temperature":{"current":41}}"#;

#[test]
fn disks_and_what_they_do_not_say() {
    let b = Box_::new("disks");
    b.put("sys/devices/pci0/nvme/nvme0n1/size", "1");
    b.put("sys/devices/virtual/block/dm-0/size", "1");
    b.put("sys/devices/rbd/0/block/rbd0/size", "1");
    fs::create_dir_all(b.dir.join("sys/block")).unwrap();
    for (n, to) in [
        ("nvme0n1", "../devices/pci0/nvme/nvme0n1"),
        ("dm-0", "../devices/virtual/block/dm-0"),
        ("rbd0", "../devices/rbd/0/block/rbd0"),
    ] {
        std::os::unix::fs::symlink(to, b.dir.join("sys/block").join(n)).unwrap();
    }
    let mut e = b.eyes();
    let d = e.look(T).disks;
    assert_eq!(d.len(), 1, "a volume of LVM is no disk, and an image of Ceph none of this machine: {d:?}");
    assert!(matches!(&d[0].state, Measured::Missing(w) if w.contains("cannot run")) && !d[0].known, "{d:?}");

    b.smartctl(0, NVME);
    let d = e.look(T + DISKS_EVERY).disks.remove(0);
    let s = known(&d.state);
    assert_eq!((d.model.as_str(), d.serial.as_str(), d.known, d.errors), ("FAST 1TB", "S1", true, 0));
    assert_eq!((s.worn, s.spare, s.celsius, s.failing.len()), (Some(3), Some((100, 10)), Some(41), 0));
    // Seven errors are older than we are, and two are new.
    b.smartctl(0, &NVME.replace("\"media_errors\":7", "\"media_errors\":9"));
    assert_eq!(e.look(T + DISKS_EVERY + 1).disks[0].errors, 0, "it is not asked all the time");
    assert_eq!(e.look(T + 2 * DISKS_EVERY).disks[0].errors, 2);
    // Asleep: what it said still holds, and is not made younger.
    b.smartctl(ASLEEP, "{}");
    let d = e.look(T + 3 * DISKS_EVERY).disks.remove(0);
    assert_eq!(known(&d.state).at, T + 2 * DISKS_EVERY);
    // It fails, also in the exit status.
    let bad = NVME.replace("true", "false").replace("\"critical_warning\":0", "\"critical_warning\":9");
    b.smartctl(8, &bad);
    let s = known(&e.look(T + 4 * DISKS_EVERY).disks[0].state);
    assert_eq!(s.failing, ["its spare room is used up", "it can only be read"]);
    // A disk of a cloud, as EBS answers: it knows no spare room, and that is not "none is left".
    let cloud = NVME.replace("\"available_spare\":100", "\"available_spare\":0");
    let cloud = cloud.replace("\"available_spare_threshold\":10", "\"available_spare_threshold\":0");
    b.smartctl(0, &cloud);
    let s = known(&e.look(T + 5 * DISKS_EVERY).disks[0].state);
    assert_eq!((s.spare, s.failing.len()), (None, 0));
    // Bits 0 to 2 are no answer. It was known before, so somebody should hear of it.
    b.smartctl(2, r#"{"smartctl":{"messages":[{"string":"Smartctl open device failed: No such device"}]}}"#);
    let d = e.look(T + 6 * DISKS_EVERY).disks.remove(0);
    assert!(matches!(&d.state, Measured::Missing(w) if w.contains("No such device")) && d.known, "{d:?}");
    assert_eq!(d.serial, "S1", "whoever looks for it needs that now");
    // A dead disk leaves the bus. It is not well because of that, until the machine starts without it.
    fs::remove_file(b.dir.join("sys/block/nvme0n1")).unwrap();
    let d = e.look(T + 6 * DISKS_EVERY + 1).disks.remove(0);
    assert!(matches!(&d.state, Measured::Missing(w) if w.contains("no longer has it")) && d.known, "{d:?}");
    assert_eq!(d.serial, "S1");
    b.put("proc/sys/kernel/random/boot_id", "two");
    assert_eq!(e.look(T + 7 * DISKS_EVERY).disks, []);
}
#[test]
fn an_old_disk() {
    let j = |raw: u64| {
        serde_json::json!({"smart_status": {"passed": true}, "ata_smart_attributes": {"table": [
            {"id": 197, "raw": {"value": raw}}, {"id": 5, "raw": {"value": 80}}]}})
    };
    assert_eq!(said(&j(3), 64, 0).unwrap().state.bad, 3);
    assert_eq!(said(&j(0), 0, 0).unwrap().state, DiskState::default());
    assert_eq!(said(&j(0), 8, 0).unwrap().state.failing, ["it says that it fails"]);
    assert!(said(&serde_json::json!({}), 0, 0).is_err(), "nothing said is not well");
}

#[test]
fn heat_and_ports() {
    let b = Box_::new("heat");
    let mut e = b.eyes();
    assert!(matches!(e.look(T).heat, Measured::Missing(_)));
    let h = "sys/class/hwmon/hwmon0";
    b.put(&format!("{h}/name"), "k10temp");
    b.put(&format!("{h}/temp1_input"), "71000");
    b.put(&format!("{h}/temp1_crit"), "65261850");
    assert_eq!(known(&e.look(T).heat).limit, None, "a limit that no machine lives to see is none");
    b.put("sys/class/thermal/thermal_zone0/type", "cpu");
    b.put("sys/class/thermal/thermal_zone0/temp", "60000");
    b.put("sys/class/thermal/thermal_zone0/trip_point_1_type", "critical");
    b.put("sys/class/thermal/thermal_zone0/trip_point_1_temp", "100000");
    let throttled = "sys/devices/system/cpu/cpu3/thermal_throttle/core_throttle_count";
    b.put(throttled, "100");
    e.slowed.clear();
    let t = known(&e.look(T).heat);
    assert_eq!((t.sensor.as_str(), t.now, t.limit, t.slowed), ("cpu", 60_000, Some(100_000), 0));
    b.put(throttled, "130");
    assert_eq!(known(&e.look(T + 60_000).heat).slowed, 30);
    assert_eq!(known(&e.look(T + 60_000 + SLOWED_MS).heat).slowed, 0);

    let port = |n: &str, carrier: &str, flags: &str| {
        b.put(&format!("sys/class/net/{n}/device/x"), "");
        b.put(&format!("sys/class/net/{n}/carrier"), carrier);
        b.put(&format!("sys/class/net/{n}/flags"), flags);
    };
    b.put("sys/class/net/lo/flags", "0x9");
    port("eth0", "1", "0x1003");
    port("eth1", "0", "0x1003");
    let of =
        |e: &mut Eyes| e.look(T).ports.into_iter().map(|p| (p.name, p.carrier, p.known)).collect::<Vec<_>>();
    assert_eq!(of(&mut e), [("eth0".to_owned(), true, true), ("eth1".into(), false, false)]);
    port("eth0", "0", "0x1003");
    assert_eq!(of(&mut b.eyes())[0], ("eth0".into(), false, true), "also after a restart");
    port("eth0", "0", "0x1002");
    assert_eq!(of(&mut e).len(), 1, "a person has switched it off");
}
