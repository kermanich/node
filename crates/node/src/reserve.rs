//! What this machine keeps for its system and for the core, and what is left for copies.
//!
//! Compared with Kubernetes 1218fe6f, `pkg/kubelet/cm/node_container_manager_linux.go`: the same two
//! numbers, one for the limit of the group and a smaller one that is offered (allocatable). Different: a
//! default that fits the size of the machine, because `kube-reserved` is empty unless somebody sets it, and
//! no eviction by memory. Every container has a limit, so the sum of what is offered always fits.
use crate::{log, sandbox::GROUP, settings::Settings, sys};
use kermanich_hold::runtime::cgroup;
use kermanich_proto::{node::Assignment, wire};
use std::{fs, io, os::unix::fs::MetadataExt, path::Path, sync::OnceLock};

const MIB: u64 = 1 << 20;
const GIB: u64 = 1 << 30;
/// Our Envoy and the holders run beside the copies in the same group, and nobody counts them.
const OWN: u64 = 192 * MIB;

/// Milli-CPUs and bytes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Size {
    pub cpu: u64,
    pub memory: u64,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Room {
    pub whole: Size,
    pub offered: Size,
    /// `memory.max` of the group of all copies.
    pub limit: u64,
    /// More was given away than we would offer. It stays until copies go.
    pub overfull: bool,
}

/// For the system alone, and with a core, its store and OpenBao beside it.
fn kept(whole: Size, with_core: bool) -> Size {
    let system = (whole.memory / 20).clamp(512 * MIB, 4 * GIB).min(whole.memory / 4);
    if !with_core {
        return Size { cpu: 100.min(whole.cpu / 10), memory: system };
    }
    let core = (whole.memory / 10).clamp(768 * MIB, 8 * GIB);
    Size { cpu: 500.min(whole.cpu / 8), memory: (system + core).min(whole.memory / 2) }
}
impl Room {
    /// `set` comes from `node.yaml`. `assigned` is what the copies on this machine may use already: an
    /// agent that learns to keep more must not take it from them, nor stop them from starting again.
    fn new(whole: Size, with_core: bool, set: (Option<u64>, Option<u64>), assigned: Size) -> Room {
        let keep = kept(whole, with_core);
        let keep = Size { cpu: set.0.unwrap_or(keep.cpu), memory: set.1.unwrap_or(keep.memory) };
        let limit = whole.memory.saturating_sub(keep.memory);
        let offered = Size { cpu: whole.cpu.saturating_sub(keep.cpu), memory: limit.saturating_sub(OWN) };
        // Even then something stays for the system.
        let most = whole.memory - kept(whole, false).memory;
        let overfull = assigned.memory > offered.memory || assigned.cpu > offered.cpu;
        Room {
            whole,
            offered: Size {
                cpu: offered.cpu.max(assigned.cpu).min(whole.cpu.max(offered.cpu)),
                memory: offered.memory.max(assigned.memory).min(whole.memory),
            },
            limit: limit.max((assigned.memory + OWN).min(most)),
            overfull,
        }
    }
    pub fn of(s: &Settings) -> Room {
        let cpus = std::thread::available_parallelism().map_or(1, |c| c.get() as u64);
        let whole = Size { cpu: cpus * 1000, memory: sys::meminfo("MemTotal") };
        // `setup` puts it beside this program. Whether it runs right now does not matter.
        let with_core = std::env::current_exe().is_ok_and(|p| p.with_file_name("kermanich-core").exists());
        Room::new(whole, with_core, s.keep, assigned(&s.data.join("copies")))
    }
}
/// What cannot be read is reported elsewhere, and counts as nothing here.
fn assigned(copies: &Path) -> Size {
    let all = fs::read_dir(copies).into_iter().flatten().flatten();
    let one = |a: Assignment| {
        let c = a.containers.iter();
        c.fold(Size::default(), |s, c| Size { cpu: s.cpu + c.cpu_milli, memory: s.memory + c.memory_bytes })
    };
    let read =
        |e: fs::DirEntry| wire::decode::<Assignment>(&fs::read(e.path().join("assignment")).ok()?).ok();
    all.filter_map(read)
        .filter(|a| !crate::edge::is_proxy(&a.copy))
        .map(one)
        .fold(Size::default(), |a, b| Size { cpu: a.cpu + b.cpu, memory: a.memory + b.memory })
}

/// Counted once for each start of the agent: what is offered must not change with every copy.
static ROOM: OnceLock<Room> = OnceLock::new();
pub fn room(s: &Settings) -> Room {
    *ROOM.get_or_init(|| {
        let r = Room::of(s);
        log!(
            "this machine offers {} of {} MiB and {} of {} milli-CPUs to copies{}",
            r.offered.memory / MIB,
            r.whole.memory / MIB,
            r.offered.cpu,
            r.whole.cpu,
            if r.overfull { ". Its copies have more than it would offer otherwise" } else { "" }
        );
        r
    })
}

/// The group of all copies. Whatever happens inside, the rest of the machine keeps its part.
pub fn prepare_group() -> io::Result<()> {
    const ALL: &str = "+cpu +memory +pids +io";
    let g = cgroup::path(GROUP);
    fs::write(cgroup::path("cgroup.subtree_control"), ALL)?;
    match fs::create_dir(&g) {
        Err(e) if e.kind() != io::ErrorKind::AlreadyExists => return Err(e),
        _ => {}
    }
    fs::write(g.join("cgroup.subtree_control"), ALL)?;
    if let Some(r) = ROOM.get() {
        fs::write(g.join("memory.max"), r.limit.to_string())?;
    }
    // Each container has a limit of its own, and many of them together could still use up all numbers.
    let number = |p: &str| fs::read_to_string(p).ok()?.trim().parse::<u64>().ok();
    let all =
        ["/proc/sys/kernel/pid_max", "/proc/sys/kernel/threads-max"].into_iter().filter_map(number).min();
    if let Some(n) = all {
        fs::write(g.join("pids.max"), (n / 5 * 4).to_string())?;
    }
    Ok(())
}

/// Weights for disks do nothing on most machines until the kernel counts what each request costs. Only where
/// a core runs, because only its store needs it, and the kernel guesses the numbers of the disk.
///
/// Measured on a VM beside four programs that write without end: 99 of 100 flushes of the store took 43 and
/// 60 ms instead of 174 and 93. The slowest stays above half a second, because all files share the journal
/// of one file system. Only a disk of its own for the store helps against that.
pub fn weigh_disks(data: &Path) {
    let with_core = std::env::current_exe().is_ok_and(|p| p.with_file_name("kermanich-core").exists());
    let file = cgroup::path("io.cost.qos");
    let (Ok(now), true) = (fs::read_to_string(&file), with_core) else { return };
    for d in disks(data) {
        // A person who has measured this disk knows better.
        if now.lines().any(|l| l.split(' ').next() == Some(&d)) {
            continue;
        }
        match fs::write(&file, format!("{d} enable=1 ctrl=auto")) {
            Ok(()) => log!("the store comes first on disk {d}"),
            Err(e) => log!("disk {d} cannot be shared by weight: {e}"),
        }
    }
}
/// Numbers of the whole disks under a folder, such as `254:0`.
fn disks(p: &Path) -> Vec<String> {
    fn below(d: &Path, depth: u8, out: &mut Vec<String>) {
        let parts = fs::read_dir(d.join("slaves")).into_iter().flatten().flatten();
        let parts: Vec<_> = parts.filter_map(|e| e.path().canonicalize().ok()).collect();
        if !parts.is_empty() && depth < 8 {
            parts.iter().for_each(|p| below(p, depth + 1, out));
            return;
        }
        let whole = if d.join("partition").exists() { d.parent().unwrap_or(d) } else { d };
        if let Ok(n) = fs::read_to_string(whole.join("dev")) {
            out.push(n.trim().into());
        }
    }
    let mut out = vec![];
    if let Ok(m) = fs::metadata(p) {
        let (a, b) = (rustix::fs::major(m.dev()), rustix::fs::minor(m.dev()));
        if let Ok(d) = fs::canonicalize(format!("/sys/dev/block/{a}:{b}")) {
            below(&d, 0, &mut out);
        }
    }
    out.sort();
    out.dedup();
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    const NONE: (Option<u64>, Option<u64>) = (None, None);
    fn size(cpu: u64, memory: u64) -> Size {
        Size { cpu, memory }
    }
    #[test]
    fn something_is_always_kept() {
        for gib in [1, 2, 3, 4, 8, 16, 64, 1024] {
            for core in [false, true] {
                let r = Room::new(size(4000, gib * GIB), core, NONE, Size::default());
                assert!(r.offered.memory + OWN == r.limit && !r.overfull, "{gib} {r:?}");
                let kept = r.whole.memory - r.limit;
                assert!(kept >= r.whole.memory / 256 && kept <= r.whole.memory / 2, "{gib} {r:?}");
                assert!(kept >= if core { GIB } else { 512 * MIB } || gib < 3, "{gib} {r:?}");
                assert!(r.offered.cpu < r.whole.cpu);
            }
        }
    }
    #[test]
    fn what_runs_already_keeps_its_room() {
        let whole = size(4000, 8 * GIB);
        let r = Room::new(whole, true, NONE, size(3900, 7 * GIB));
        assert!(r.overfull);
        assert_eq!(r.offered, size(3900, 7 * GIB));
        assert!(r.limit >= 7 * GIB && r.limit <= 8 * GIB - 512 * MIB, "{r:?}");
        // The first agents offered everything. Even then the system keeps what they left for it.
        let r = Room::new(whole, true, NONE, size(4000, 8 * GIB));
        assert_eq!((r.offered, r.limit), (whole, 8 * GIB - 512 * MIB));
        // Less than offered changes nothing.
        let r = Room::new(whole, true, NONE, size(100, GIB));
        assert_eq!(r, Room::new(whole, true, NONE, Size::default()));
    }
    #[test]
    fn settings_count_more_than_our_guess() {
        let r = Room::new(size(4000, 8 * GIB), true, (Some(1000), Some(3 * GIB)), Size::default());
        assert_eq!((r.offered.cpu, r.limit), (3000, 5 * GIB));
    }
}
