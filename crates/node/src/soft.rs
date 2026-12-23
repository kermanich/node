//! A softer limit just below the hard one, for programs that write much.
//!
//! What a program writes stays in its memory until it is on the disk. If the disk stands still for a moment, all of
//! the limit can be on its way there. Then the kernel does not wait: it tries a few times and kills the program, in
//! our copies with everything in it. With 64 MiB and a disk that stopped for 0.3 s, 30 of 30 were killed. With
//! `memory.high` a little lower the writer sleeps instead, and none of 60 was.
//!
//! Compared with Kubernetes, KEP-2570 (Memory QoS): it sets `memory.high` once, and since 1.37 only for those who ask,
//! because a program that really needs its memory is slowed down heavily above it. We measured that too: 0.1 s became
//! 30 s, and one that leaks lived on for half a minute. Different here: it only holds while most of the memory is
//! pages of files. When a program needs the memory for itself, it is taken away within half a second, and the hard
//! limit alone counts. Changing `memory.high` while a program runs is what `senpai` of Meta does, for another purpose.
use crate::{log, sandbox::GROUP, sys};
use kermanich_hold::runtime::cgroup;
use kermanich_model::Id;
use std::{collections::HashMap, fs, path::Path, path::PathBuf, time::Duration};

/// A write of 1 MiB and what the CPUs charge ahead have to fit in: with 2 MiB, 40 of 60 were killed.
const LEAST: u64 = 4 << 20;

fn gap(max: u64) -> u64 {
    (max / 16).max(LEAST).min(max / 2)
}
/// `memory.high` for a program with this limit.
pub fn below(max: u64) -> u64 {
    max - gap(max)
}
/// The new value, if it has to change. `None` in it: no softer limit. `own`: memory that cannot be written away.
fn change(max: u64, high: Option<u64>, own: u64) -> Option<Option<u64>> {
    let (soft, gap) = (below(max), gap(max));
    match high {
        // Taken away before it is reached, and given back only well below, so that it does not go to and fro.
        Some(_) if own > soft.saturating_sub(gap) => Some(None),
        None if own < soft.saturating_sub(2 * gap) => Some(Some(soft)),
        _ => None,
    }
}
/// From `memory.stat`: everything except pages of files that are not in use as program code, and caches of the kernel.
/// `None` when a number is missing: then nothing is changed.
fn own(stat: &str) -> Option<u64> {
    let n =
        |k: &str| stat.lines().find_map(|l| l.strip_prefix(k)?.strip_prefix(' ')?.trim().parse::<u64>().ok());
    let all = n("anon")? + n("shmem")? + n("file_mapped")? + n("sock")? + n("kernel")?;
    Some(all.saturating_sub(n("slab_reclaimable")?))
}
/// `max` or a number.
fn limit(text: &str) -> Option<Option<u64>> {
    match text.trim() {
        "max" => Some(None),
        n => n.parse().ok().map(Some),
    }
}

/// How often the softer limit was reached, when we last looked.
type Seen = HashMap<PathBuf, u64>;

fn look(top: &Path, seen: &mut Seen) {
    let below = |d: &Path| fs::read_dir(d).into_iter().flatten().flatten().map(|e| e.path());
    let copies =
        below(top).filter(|c| c.file_name().is_some_and(|n| Id::parse(&n.to_string_lossy()).is_some()));
    let mut there = Seen::new();
    for g in copies.flat_map(|c| below(&c)) {
        if let Some(reached) = one(&g, seen.get(&g).copied()) {
            there.insert(g, reached);
        }
    }
    *seen = there;
}
/// `None` when the group is gone, or has no limit.
fn one(g: &Path, before: Option<u64>) -> Option<u64> {
    let read = |f: &str| fs::read_to_string(g.join(f)).ok();
    let max = limit(&read("memory.max")?)??;
    let high = limit(&read("memory.high")?)?;
    let events = read("memory.events")?;
    let reached = events.lines().find_map(|l| l.strip_prefix("high ")?.trim().parse().ok())?;
    // Whoever did not reach it since is not slowed down, and `memory.stat` is dearer to read.
    if high.is_some() && before == Some(reached) {
        return Some(reached);
    }
    if let Some(new) = own(&read("memory.stat")?).and_then(|own| change(max, high, own)) {
        let text = new.map_or("max".into(), |n| n.to_string());
        if let Err(e) = fs::write(g.join("memory.high"), &text)
            && g.exists()
        {
            log!("{}: memory.high {text}: {e}", g.display());
        }
    }
    Some(reached)
}

pub async fn keep_looking() {
    let mut tick = tokio::time::interval(Duration::from_millis(500));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut seen = Seen::new();
    loop {
        tick.tick().await;
        seen = sys::blocking(move || {
            look(&cgroup::path(GROUP), &mut seen);
            seen
        })
        .await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const M: u64 = 1 << 20;

    #[test]
    fn the_softer_limit_leaves_room_for_a_write() {
        for (max, soft) in [(4, 2), (16, 12), (64, 60), (128, 120), (1024, 960)] {
            assert_eq!(below(max * M), soft * M, "{max}");
        }
    }
    #[test]
    fn it_holds_only_while_the_memory_is_files() {
        let c =
            |high: Option<u64>, own| change(64 * M, high.map(|h| h * M), own * M).map(|n| n.map(|n| n / M));
        assert_eq!(c(Some(60), 1), None);
        assert_eq!(c(Some(60), 56), None);
        assert_eq!(c(Some(60), 57), Some(None), "it needs the memory for itself");
        assert_eq!(c(None, 57), None);
        assert_eq!(c(None, 53), None, "not to and fro");
        assert_eq!(c(None, 51), Some(Some(60)), "also for a copy from before there was one");
    }
    #[test]
    fn a_group_is_only_changed_by_numbers_that_can_be_read() {
        let top = std::env::temp_dir().join(format!("kerm-soft-{}", std::process::id()));
        let g = top.join(Id::fresh().as_str()).join("main");
        fs::create_dir_all(&g).unwrap();
        let put = |f: &str, t: &str| fs::write(g.join(f), t).unwrap();
        let high = || fs::read_to_string(g.join("memory.high")).unwrap();
        let stat = |anon: u64| {
            format!(
                "anon {}\nfile 9\nkernel 100\nsock 0\nshmem 0\nfile_mapped 0\nslab_reclaimable 90\n",
                anon * M
            )
        };
        put("memory.max", "67108864\n");
        put("memory.high", "max\n");
        put("memory.events", "low 0\nhigh 0\nmax 0\n");
        put("memory.stat", "anon 1\n");
        let mut seen = Seen::new();
        look(&top, &mut seen);
        assert_eq!(high(), "max\n", "a number is missing");
        put("memory.stat", &stat(1));
        look(&top, &mut seen);
        assert_eq!(high(), (60 * M).to_string());
        // It needs more by now, but has not reached the limit: nobody has to look.
        put("memory.stat", &stat(58));
        look(&top, &mut seen);
        assert_eq!(high(), (60 * M).to_string());
        put("memory.events", "low 0\nhigh 7\nmax 0\n");
        look(&top, &mut seen);
        assert_eq!(high(), "max");
        // No limit at all, and a folder that is no copy.
        put("memory.max", "max\n");
        put("memory.stat", &stat(1));
        look(&top, &mut seen);
        assert_eq!((high().as_str(), seen.len()), ("max", 0));
        fs::remove_dir_all(top).unwrap();
    }
}
