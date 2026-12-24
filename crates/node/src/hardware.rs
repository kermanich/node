//! What the machine's own parts say about themselves: memory, disks, heat and network ports.
//!
//! Prior art: node_exporter `c6e43ff0230c` (`collector/edac_linux.go`, `cpu_linux.go`: which files),
//! node-problem-detector `e63a17cc2182` (`config/kernel-monitor.json`: which lines of the kernel),
//! smartmontools `2c2bd31b8380` (`src/smartctl.8.in`: the bits of the exit status; `src/nvmeprint.cpp`: the names
//! in the JSON). `smartctl` runs as a program of its own. Different: every part is read alone, and one that
//! cannot be read is `Missing` with the reason. Nothing here decides anything.
use crate::{log, sys};
use kermanich_hold::plan::{read_json, write_json};
use kermanich_proto::care::*;
use serde::{Deserialize, Serialize};
use serde_json::Value as Json;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::Read,
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
    time::Duration,
};

const HOUR: u64 = 3_600_000;
const SLOWED_MS: u64 = 600_000;
/// A disk is asked this often, as `smartd` does it.
pub const DISKS_EVERY: u64 = 30 * 60_000;
/// `smartctl -n standby,…`: the disk sleeps and was left alone. No bit pattern of its own statuses.
const ASLEEP: i32 = 250;

/// Kept on disk. Counters of the kernel begin anew with each boot, and the 24 hours must not.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
struct Notes {
    boot: String,
    /// Number of the last line of the kernel log that was counted.
    line: Option<u64>,
    /// Counters as last seen.
    last: BTreeMap<String, u64>,
    /// What came to each counter in each hour since 1970.
    hours: BTreeMap<String, BTreeMap<u64, u64>>,
    /// Disks that could be read, and ports that had a carrier.
    known: BTreeSet<String>,
}
impl Notes {
    fn begin(&mut self, boot: &str) {
        if self.boot != boot {
            (self.boot, self.line) = (boot.into(), None);
            // Those of a disk last longer than a boot. Its name may not, so which ones there are is asked anew.
            self.last.retain(|k, _| k.starts_with("disk/"));
            self.known.retain(|k| !k.starts_with("disk/"));
        }
    }
    fn plus(&mut self, name: &str, n: u64, now: u64) {
        if n > 0 {
            *self.hours.entry(name.into()).or_default().entry(now / HOUR).or_default() += n;
        }
    }
    /// A counter that begins at 0 with the machine.
    fn counter(&mut self, name: &str, value: u64, now: u64) {
        let last = self.last.insert(name.into(), value).filter(|l| *l <= value).unwrap_or(0);
        self.plus(name, value - last, now);
    }
    /// A counter that is older than we are: what it had before is no news.
    fn lifelong(&mut self, name: &str, value: u64, now: u64) {
        let last = self.last.insert(name.into(), value).unwrap_or(value);
        self.plus(name, value.saturating_sub(last), now);
    }
    fn day(&self, name: &str) -> u64 {
        self.hours.get(name).map_or(0, |h| h.values().sum())
    }
    fn tidy(&mut self, now: u64) {
        let from = (now / HOUR).saturating_sub(23);
        self.hours.values_mut().for_each(|h| h.retain(|at, _| *at >= from));
        self.hours.retain(|_, h| !h.is_empty());
    }
}

/// What a line of the kernel log means.
#[derive(Debug, PartialEq)]
enum Line {
    Corrected,
    Uncorrected,
    Check,
    /// A place on this disk could not be read or written.
    Disk(String),
}
/// `prio,number,time,flags;text`. The number, and what it means if the kernel itself has written it: a program
/// may write to `/dev/kmsg` too, and then its facility is not 0.
fn line(record: &str) -> Option<(u64, Option<Line>)> {
    let (head, text) = record.split_once(';')?;
    let mut head = head.split(',');
    let (prio, number) = (head.next()?.parse::<u32>().ok()?, head.next()?.parse().ok()?);
    let text = text.lines().next().unwrap_or_default();
    if prio >> 3 != 0 {
        return Some((number, None));
    }
    let hardware = text.split_once("[Hardware Error]: ").map(|t| t.1.trim());
    let meaning = match hardware {
        Some(t) if t.starts_with("Corrected error") => Some(Line::Corrected),
        // Deferred: the data is broken, and nobody has used it yet.
        Some(t)
            if ["Uncorrected", "Deferred error", "System Fatal error"].iter().any(|w| t.starts_with(w)) =>
        {
            Some(Line::Uncorrected)
        }
        Some(t) if t.starts_with("Machine check events logged") => Some(Line::Check),
        Some(t) => match t.rsplit_once("event severity: ").map(|s| s.1) {
            Some("corrected") => Some(Line::Corrected),
            Some("recoverable" | "fatal") => Some(Line::Uncorrected),
            _ => None,
        },
        None => text
            .split_once("critical medium error, dev ")
            .and_then(|t| t.1.split([',', ' ']).next())
            .map(|d| Line::Disk(d.into())),
    };
    Some((number, meaning))
}

pub struct Eyes {
    /// `/`, or a folder in tests.
    root: PathBuf,
    file: PathBuf,
    smartctl: String,
    notes: Notes,
    written: Notes,
    disks: BTreeMap<String, Asked>,
    slowed: Vec<(u64, u64)>,
    log: Option<fs::File>,
}
/// What a disk said when it was asked last.
#[derive(Clone)]
struct Asked {
    at: u64,
    state: Measured<DiskState>,
    model: String,
    serial: String,
}
fn text(p: &Path) -> Option<String> {
    fs::read_to_string(p).ok().map(|t| t.trim().to_owned())
}
fn number<T: std::str::FromStr>(p: &Path) -> Option<T> {
    text(p)?.parse().ok()
}
/// Names in a folder, in order. Nothing if there is none.
fn names(p: &Path) -> Vec<String> {
    let mut all: Vec<String> = fs::read_dir(p)
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| e.file_name().into_string().ok())
        .collect();
    all.sort();
    all
}
fn numbered(name: &str, before: &str) -> bool {
    name.strip_prefix(before).is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
}

impl Eyes {
    pub fn new(root: &Path, data: &Path) -> Eyes {
        let file = data.join("hardware");
        let notes: Notes = read_json(&file)
            .unwrap_or_else(|e| {
                log!("what is known about the hardware cannot be read, and its counts begin anew: {e}");
                None
            })
            .unwrap_or_default();
        let smartctl = std::env::var("KERMANICH_SMARTCTL").unwrap_or_else(|_| "smartctl".into());
        let written = notes.clone();
        let (disks, slowed) = Default::default();
        Eyes { root: root.into(), file, smartctl, notes, written, disks, slowed, log: None }
    }
    fn at(&self, p: &str) -> PathBuf {
        self.root.join(p)
    }
    /// Blocks: a disk may take seconds.
    pub fn look(&mut self, now: u64) -> Hardware {
        let boot = text(&self.at("proc/sys/kernel/random/boot_id")).unwrap_or_default();
        self.notes.begin(&boot);
        self.notes.tidy(now);
        self.kernel_log(now);
        let (memory, disks) = (self.memory(now), self.disks(now));
        let (heat, ports) = (self.heat(now), self.ports());
        // Every line of the log moves the number, and that alone is not worth a write: lines that count come
        // with something else that has changed.
        self.written.line = self.notes.line;
        if self.notes != self.written {
            match write_json(&self.file, &self.notes, 0o600) {
                Ok(()) => self.written = self.notes.clone(),
                Err(e) => log!("cannot write down what is known about the hardware: {e}"),
            }
        }
        Hardware { at: now, memory, disks, heat, ports }
    }

    fn kernel_log(&mut self, now: u64) {
        if self.log.is_none() {
            let nonblocking =
                fs::OpenOptions::new().read(true).custom_flags(libc::O_NONBLOCK).open(self.at("dev/kmsg"));
            self.log = nonblocking.ok();
        }
        let Some(mut log) = self.log.take() else { return };
        // One record for each read, and the largest has 8 KiB.
        let mut b = vec![0; 16 << 10];
        loop {
            match log.read(&mut b) {
                Ok(0) => break,
                Ok(n) => {
                    let Some((number, meaning)) = line(&String::from_utf8_lossy(&b[..n])) else { continue };
                    if self.notes.line.is_some_and(|l| number <= l) {
                        continue;
                    }
                    self.notes.line = Some(number);
                    let name = match meaning {
                        None => continue,
                        Some(Line::Corrected) => "log/corrected".to_owned(),
                        Some(Line::Uncorrected) => "log/uncorrected".into(),
                        Some(Line::Check) => "log/check".into(),
                        Some(Line::Disk(d)) => format!("log/disk/{d}"),
                    };
                    self.notes.plus(&name, 1, now);
                }
                // Older lines were overwritten before we came. The next read goes on with those that are left.
                Err(e) if e.raw_os_error() == Some(libc::EPIPE) => {}
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(e) => {
                    if e.kind() == std::io::ErrorKind::WouldBlock {
                        self.log = Some(log);
                    }
                    return;
                }
            }
        }
    }

    fn memory(&mut self, now: u64) -> Measured<Memory> {
        let mc = self.at("sys/devices/system/edac/mc");
        let mut modules: BTreeMap<String, String> = BTreeMap::new();
        let (mut trouble, mut controllers) = (None, 0);
        for c in names(&mc).into_iter().filter(|n| numbered(n, "mc")) {
            controllers += 1;
            let dir = mc.join(&c);
            let mut parts: Vec<(String, u64, u64, String)> = vec![];
            for d in names(&dir).into_iter().filter(|n| numbered(n, "dimm") || numbered(n, "rank")) {
                let p = dir.join(&d);
                if let (Some(ce), Some(ue)) =
                    (number(&p.join("dimm_ce_count")), number(&p.join("dimm_ue_count")))
                {
                    let label = text(&p.join("dimm_label")).filter(|l| !l.is_empty());
                    parts.push((d, ce, ue, label.unwrap_or_default()));
                }
            }
            // Errors of which nobody knows the module, or all of them where no module is named.
            let extra = if parts.is_empty() {
                ["ce_count", "ue_count"]
            } else {
                ["ce_noinfo_count", "ue_noinfo_count"]
            };
            match (number(&dir.join(extra[0])), number(&dir.join(extra[1]))) {
                (Some(ce), Some(ue)) => parts.push(("?".into(), ce, ue, String::new())),
                _ => trouble = Some(format!("the counters of the memory controller {c} cannot be read")),
            }
            for (d, ce, ue, label) in parts {
                let id = format!("{c}/{d}");
                self.notes.counter(&format!("ce/{id}"), ce, now);
                self.notes.counter(&format!("ue/{id}"), ue, now);
                let name = match (label.as_str(), d.as_str()) {
                    ("", "?") => format!("controller {c}"),
                    ("", _) => id.clone(),
                    (l, _) => l.to_owned(),
                };
                modules.insert(id, name);
            }
        }
        let lost = text(&self.at("proc/meminfo")).and_then(|t| {
            let l = t.lines().find_map(|l| l.strip_prefix("HardwareCorrupted:").map(str::to_owned))?;
            l.trim().strip_suffix("kB")?.trim().parse::<u64>().ok()
        });
        self.notes.counter("lost", lost.unwrap_or(0), now);
        let of = |kind: &str| -> Vec<(u64, &String)> {
            modules.iter().map(|(id, name)| (self.notes.day(&format!("{kind}/{id}")), name)).collect()
        };
        let corrected = match (controllers, trouble) {
            // The firmware may tell the kernel by itself, also without a driver.
            (0, _) if self.notes.day("log/corrected") == 0 => Measured::Missing(
                "this machine does not count memory errors: it has no ECC memory, or no driver for it".into(),
            ),
            (_, Some(why)) => Measured::Missing(why),
            _ => {
                let mut all = of("ce");
                // The same error may stand in both places, so they are not added up.
                all.push((self.notes.day("log/corrected"), &UNNAMED));
                let most = all.iter().max_by_key(|m| m.0).expect("not empty");
                let counted: u64 = all[..all.len() - 1].iter().map(|m| m.0).sum();
                Measured::Known(Corrected { all: counted.max(most.0), module: most.1.clone(), most: most.0 })
            }
        };
        let uncorrected: u64 = of("ue").iter().map(|m| m.0).sum();
        // A page that the kernel took away because of an error is one, also if nobody else has told of it.
        let pages = u64::from(self.notes.day("lost") > 0);
        Measured::Known(Memory {
            corrected,
            uncorrected: uncorrected.max(self.notes.day("log/uncorrected")).max(pages),
            lost: lost.unwrap_or(0) << 10,
            checks: self.notes.day("log/check"),
        })
    }

    fn disks(&mut self, now: u64) -> Vec<Disk> {
        let block = self.at("sys/block");
        let real = |n: &String| {
            let to = fs::canonicalize(block.join(n)).unwrap_or_default();
            // Behind several ways an NVMe disk counts as virtual.
            // An image of Ceph (rbd) comes and goes, and its faults are not of this machine.
            let odd = ["loop", "sr", "fd", "ram", "zram", "nbd", "rbd"].iter().any(|p| numbered(n, p));
            let stick = text(&block.join(n).join("removable")).as_deref() == Some("1");
            !odd && !stick && (n.starts_with("nvme") || !to.to_string_lossy().contains("/devices/virtual/"))
        };
        let there: Vec<String> = names(&block).into_iter().filter(real).collect();
        let mut out = vec![];
        // One that answered in this boot and is gone has not become well.
        for name in self.notes.known.iter().filter_map(|k| k.strip_prefix("disk/")) {
            if !there.iter().any(|t| t == name) {
                let was = self.disks.get(name);
                out.push(Disk {
                    name: name.into(),
                    model: was.map(|w| w.model.clone()).unwrap_or_default(),
                    serial: was.map(|w| w.serial.clone()).unwrap_or_default(),
                    state: Measured::Missing("the machine no longer has it".into()),
                    known: true,
                    errors: self.notes.day(&format!("log/disk/{name}")),
                });
            }
        }
        for name in there {
            let old = self.disks.get(&name).cloned();
            if old.as_ref().is_none_or(|d| d.at + DISKS_EVERY <= now) {
                let about = |f: &str| text(&block.join(&name).join("device").join(f)).unwrap_or_default();
                let asked = match ask(&self.smartctl, &format!("/dev/{name}"), now) {
                    Ok(Some(said)) => {
                        if let Some(n) = said.errors {
                            self.notes.lifelong(&format!("disk/{name}"), n, now);
                        }
                        self.notes.known.insert(format!("disk/{name}"));
                        let or = |s: String, f: &str| if s.is_empty() { about(f) } else { s };
                        let (model, serial) = (or(said.model, "model"), or(said.serial, "serial"));
                        Asked { at: now, state: Measured::Known(said.state), model, serial }
                    }
                    other => {
                        let (state, old) = match (other, old) {
                            // It sleeps, and what it said before still holds.
                            (Ok(_), Some(o)) => (o.state.clone(), Some(o)),
                            (Ok(_), None) => {
                                (Measured::Missing("it sleeps, and was not asked yet".into()), None)
                            }
                            (Err(why), o) => (Measured::Missing(why), o),
                        };
                        let (model, serial) =
                            old.map_or_else(|| (about("model"), about("serial")), |o| (o.model, o.serial));
                        Asked { at: now, state, model, serial }
                    }
                };
                self.disks.insert(name.clone(), asked);
            }
            let d = &self.disks[&name];
            out.push(Disk {
                model: d.model.clone(),
                serial: d.serial.clone(),
                state: d.state.clone(),
                known: self.notes.known.contains(&format!("disk/{name}")),
                errors: self
                    .notes
                    .day(&format!("disk/{name}"))
                    .max(self.notes.day(&format!("log/disk/{name}"))),
                name,
            });
        }
        out
    }

    fn heat(&mut self, now: u64) -> Measured<Heat> {
        let mut all: Vec<(String, i64, Option<i64>)> = vec![];
        let hwmon = self.at("sys/class/hwmon");
        for h in names(&hwmon) {
            let dir = hwmon.join(&h);
            let chip = text(&dir.join("name")).unwrap_or(h);
            for f in names(&dir) {
                let Some(t) = f.strip_suffix("_input").filter(|t| numbered(t, "temp")) else { continue };
                let Some(value) = number::<i64>(&dir.join(&f)) else { continue };
                let label = text(&dir.join(format!("{t}_label"))).unwrap_or_else(|| t.into());
                // Some firmware says 0 or 65261 °C.
                let limit = number(&dir.join(format!("{t}_crit"))).filter(|l| (30_000..200_000).contains(l));
                all.push((format!("{chip} {label}"), value, limit));
            }
        }
        let zones = self.at("sys/class/thermal");
        for z in names(&zones).into_iter().filter(|n| numbered(n, "thermal_zone")) {
            let dir = zones.join(&z);
            let Some(value) = number::<i64>(&dir.join("temp")) else { continue };
            let critical = (0..16)
                .find(|i| text(&dir.join(format!("trip_point_{i}_type"))).as_deref() == Some("critical"));
            let limit = critical.and_then(|i| number(&dir.join(format!("trip_point_{i}_temp"))));
            let limit = limit.filter(|l| (30_000..200_000).contains(l));
            all.push((text(&dir.join("type")).unwrap_or(z), value, limit));
        }
        let cpus = self.at("sys/devices/system/cpu");
        let mut slowed = 0;
        for c in names(&cpus).into_iter().filter(|n| numbered(n, "cpu")) {
            let count =
                |k: &str| number::<u64>(&cpus.join(&c).join(format!("thermal_throttle/{k}_throttle_count")));
            slowed += count("core").unwrap_or(0) + count("package").unwrap_or(0);
        }
        self.slowed.push((now, slowed));
        // The first one stands for the time before.
        while self.slowed.len() > 1 && self.slowed[1].0 + SLOWED_MS <= now {
            self.slowed.remove(0);
        }
        let slowed = slowed.saturating_sub(self.slowed[0].1);
        // The one with the least room. Those without a limit only count if there is no other.
        let nearest = all.into_iter().min_by_key(|s| (s.2.is_none(), s.2.map_or(-s.1, |l| l - s.1)));
        match nearest {
            Some((sensor, now, limit)) => Measured::Known(Heat { sensor, now, limit, slowed }),
            None => Measured::Missing("this machine shows no temperature".into()),
        }
    }

    fn ports(&mut self) -> Vec<Port> {
        let net = self.at("sys/class/net");
        let mut out = vec![];
        for name in names(&net) {
            let dir = net.join(&name);
            // Bit 0 of the flags: switched on.
            let on = text(&dir.join("flags"))
                .and_then(|f| u32::from_str_radix(f.trim_start_matches("0x"), 16).ok())
                .is_some_and(|f| f & 1 == 1);
            let key = format!("port/{name}");
            if !dir.join("device").exists() {
                continue;
            }
            if !on {
                // A person has switched it off, and what it was before no longer matters.
                self.notes.known.remove(&key);
                continue;
            }
            let Some(carrier) = text(&dir.join("carrier")) else { continue };
            let carrier = carrier == "1";
            if carrier {
                self.notes.known.insert(key.clone());
            }
            let master = fs::read_link(dir.join("master")).ok();
            let bond = master.and_then(|m| Some(m.file_name()?.to_string_lossy().into_owned()));
            let known = self.notes.known.contains(&key);
            out.push(Port { name, carrier, known, bond });
        }
        out
    }
}
static UNNAMED: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| "no module is named".into());

#[derive(Debug, PartialEq)]
struct Said {
    state: DiskState,
    /// Of its whole life, if it counts them.
    errors: Option<u64>,
    model: String,
    serial: String,
}
/// Asks the disk. `None`: it sleeps.
fn ask(program: &str, device: &str, now: u64) -> Result<Option<Said>, String> {
    // A broken disk may never answer.
    let args = ["--json=c", "-H", "-A", "-i", "-n", &format!("standby,{ASLEEP}"), device];
    let (exit, out, _) = sys::outcome(Duration::from_secs(60), program, &args)?;
    match exit {
        Some(ASLEEP) => Ok(None),
        _ => said(&serde_json::from_str(&out).unwrap_or_default(), exit.unwrap_or(1), now).map(Some),
    }
}
fn said(j: &Json, exit: i32, now: u64) -> Result<Said, String> {
    // Bits 0 and 1: it was not asked at all. The others say something about what it answered.
    if exit & 0b11 != 0 {
        let said = j["smartctl"]["messages"][0]["string"].as_str().unwrap_or("it gave no answer");
        return Err(said.chars().filter(|c| !c.is_control()).take(200).collect());
    }
    let passed = j["smart_status"]["passed"].as_bool();
    let nvme = &j["nvme_smart_health_information_log"];
    let Some(passed) = passed else { return Err("it does not say whether it is well".into()) };
    let mut s = DiskState { at: now, ..DiskState::default() };
    let small = |v: &Json| v.as_u64().and_then(|n| u8::try_from(n).ok());
    s.celsius = j["temperature"]["current"].as_i64();
    s.worn = nvme["percentage_used"]
        .as_u64()
        .or(j["endurance_used"]["current_percent"].as_u64())
        .map(|n| n as u32);
    let mut errors = None;
    if nvme.is_object() {
        // EBS reports 0 and 0, because it has no such thing.
        s.spare = small(&nvme["available_spare"])
            .zip(small(&nvme["available_spare_threshold"]))
            .filter(|s| *s != (0, 0));
        errors = nvme["media_errors"].as_u64();
        let w = nvme["critical_warning"].as_u64().unwrap_or(0);
        // Bit 1 is about its temperature, which passes.
        for (bit, what) in [
            (0, "its spare room is used up"),
            (2, "it is no longer reliable"),
            (3, "it can only be read"),
            (4, "its memory for a power cut has failed"),
            (5, "a part of its lasting memory is not reliable"),
        ] {
            if w & (1 << bit) != 0 {
                s.failing.push(what.into());
            }
        }
        if !passed && s.failing.is_empty() && w & !0b10 != 0 {
            s.failing.push("it says that it fails".into());
        }
    } else {
        if !passed || exit & 0b1000 != 0 {
            s.failing.push("it says that it fails".into());
        }
        let raw = |id: u64| {
            let table = j["ata_smart_attributes"]["table"].as_array().into_iter().flatten();
            let a = table.into_iter().find(|a| a["id"] == id)?;
            // Some makers put other things into the upper bytes.
            a["raw"]["value"].as_u64().map(|n| n & 0xffff_ffff)
        };
        // Places that wait to be replaced, and those that could not be.
        s.bad = raw(197).unwrap_or(0).max(raw(198).unwrap_or(0));
    }
    let word = |k: &str| j[k].as_str().unwrap_or_default().trim().to_owned();
    Ok(Said { state: s, errors, model: word("model_name"), serial: word("serial_number") })
}

/// Looks every 10 s for as long as the agent runs.
pub async fn keep_looking(n: std::sync::Arc<crate::node::Node>) {
    let mut eyes = Eyes::new(Path::new("/"), &n.s.data);
    loop {
        let look = move || {
            let h = eyes.look(kermanich_hold::logs::now_ms());
            (eyes, h)
        };
        let h;
        (eyes, h) = sys::blocking(look).await;
        n.care.lock().unwrap().hardware = Some(h);
        tokio::time::sleep(Duration::from_secs(10)).await;
    }
}

#[cfg(test)]
#[path = "hardware_tests.rs"]
mod tests;
