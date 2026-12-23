//! Room of deleted files goes back to the pool.
//!
//! A program deletes a file, and the file system knows that its blocks are free. The pool of LVM does not: it keeps
//! them for this volume for ever. So a pool that was full once would stay full. `fstrim` tells it.
//!
//! One volume at a time on a machine, in small steps with pauses, once a week at a time that differs from machine to
//! machine, and early when a pool fills up. A volume is locked for one step only, so a program that ends or a snapshot
//! waits for seconds and not for the whole volume. Nothing here is needed for a program to work: every error is written
//! down and tried again later.
//!
//! Only volumes in a pool. Not the scratch space: its file has all its blocks from the beginning, so that it can
//! never lack them. Not disks of EBS: they cost by their size, whatever is in them.
use crate::{log, node::Node, sys, volumes::name};
use kermanich_hold::{
    logs::now_ms,
    plan::{read_json, write_json},
};
use kermanich_model::Id;
use kermanich_proto::{
    care::PowerIs,
    node::{Trimmed, VolumeIs},
};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

/// ext4 remembers which of its groups of 128 MiB it has trimmed, but only whole ones.
const STEP: u64 = 1 << 30;
/// A step that takes longer hangs with its disk. It is killed, and nobody waits for its end.
pub const HANGS: Duration = Duration::from_secs(60);
/// For one volume on one day. The next day goes on where this one stopped.
const LIMIT: Duration = Duration::from_secs(3600);
const DAY: u64 = 86_400;
const WEEK: u64 = 7 * DAY;
/// From here on, in percent, a pool is trimmed early. There are no new snapshots from here on either.
const CROWDED: u8 = 70;
/// From here on nothing waits for a trim any more.
const TOO_FULL: u8 = 90;
/// So long the oldest snapshot stays while a trim is wanted or runs.
const PATIENCE: Duration = Duration::from_secs(120);
/// A pool that stays full after a trim is full of something else. Most of all of what snapshots hold.
const AGAIN: Duration = Duration::from_secs(1800);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step {
    More,
    /// The volume ends before this part.
    End,
    /// A command works on the pool, or something of it is stopped. Nothing was done.
    Busy,
}
/// Bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Room {
    pub volume: u64,
    pub pool: u64,
}

/// What a pool of volumes can do for this. Who calls `trim` has the lock of the volume.
pub trait Trim: Send + Sync {
    /// Gives back what is free in this part of a mounted volume.
    fn trim(&self, name: &str, from: u64, bytes: u64) -> Result<Step, String>;
    /// What the volume and the pool take now.
    fn taken(&self, name: &str) -> Result<Room, String>;
    fn early(&self) -> &Early;
}

/// Of one pool: does the oldest snapshot wait for a trim?
#[derive(Default)]
pub struct Early(Mutex<Asked>);
#[derive(Default)]
struct Asked {
    since: Option<Instant>,
    done: Option<Instant>,
}
impl Early {
    /// Asked before a snapshot has to go. `true`: not yet, deleted files may give enough room. Answers at once,
    /// because whoever asks may have the lock that the trim needs.
    pub fn first(&self, used: u8) -> bool {
        self.want() && used < TOO_FULL && self.since().is_some_and(|s| s.elapsed() < PATIENCE)
    }
    /// Says that the pool is crowded. `false`: that was tried a short time ago.
    pub fn want(&self) -> bool {
        let mut a = self.0.lock().unwrap();
        if a.done.is_some_and(|d| d.elapsed() < AGAIN) {
            return false;
        }
        a.since.get_or_insert_with(Instant::now);
        true
    }
    fn since(&self) -> Option<Instant> {
        self.0.lock().unwrap().since
    }
    pub fn wanted(&self) -> bool {
        self.since().is_some()
    }
    /// All volumes of the pool had their turn, whatever came of it.
    pub fn done(&self) {
        *self.0.lock().unwrap() = Asked { since: None, done: Some(Instant::now()) };
    }
    #[cfg(test)]
    fn waits_since(&self, ago: Duration) {
        self.0.lock().unwrap().since = Instant::now().checked_sub(ago);
    }
}

/// What this machine remembers of a volume, in `trims/<id>`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
struct Note {
    /// First seen here. The first trim comes with the next turn of the machine, and not at once on all of them.
    since: u64,
    last: Trimmed,
    /// The last try, and where the next one begins.
    tried: u64,
    from: u64,
}
/// Is it the turn of this volume? `turn` is the second of the week that belongs to this machine.
fn due(n: &Note, now: u64, turn: u64) -> bool {
    let week = |t: u64| (t + WEEK - turn) / WEEK;
    match n.last.text.is_empty() {
        // Also when the clock was wrong and has gone back.
        true => week(now) != week(n.last.at.max(n.since)),
        false => now.abs_diff(n.tried) >= DAY,
    }
}
/// The same for a machine at every start, and different from one to the next (FNV-1a).
fn turn(node: &Id) -> u64 {
    let h = node
        .as_str()
        .bytes()
        .fold(0xcbf2_9ce4_8422_2325u64, |h, b| (h ^ u64::from(b)).wrapping_mul(0x100_0000_01b3));
    (h ^ (h >> 32)) % WEEK
}

pub struct Trims {
    dir: PathBuf,
    turn: u64,
    notes: Mutex<BTreeMap<Id, Note>>,
}
impl Trims {
    pub fn new(data: &Path, node: &Id) -> Trims {
        let dir = data.join("trims");
        let there = fs::read_dir(&dir).into_iter().flatten().flatten();
        let notes = there.filter_map(|e| Some((Id::parse(&e.file_name().to_string_lossy())?, e.path())));
        // One that cannot be read is begun anew: at worst a volume is trimmed twice.
        let notes = notes.filter_map(|(id, p)| Some((id, read_json(&p).ok()??))).collect();
        Trims { dir, turn: turn(node), notes: Mutex::new(notes) }
    }
    /// For the core.
    pub fn of(&self, id: &Id) -> Option<Trimmed> {
        self.notes.lock().unwrap().get(id).map(|n| n.last.clone())
    }
    fn write(&self, id: &Id, n: &Note) {
        let r =
            fs::create_dir_all(&self.dir).and_then(|()| write_json(&self.dir.join(id.as_str()), n, 0o600));
        if let Err(e) = r {
            log!("trim of volume {id}: it cannot be written down: {e}");
        }
        self.notes.lock().unwrap().insert(id.clone(), n.clone());
    }
    /// The volumes that are here now. Notes of others go.
    fn seen(&self, there: &[Id], now: u64) {
        let old: Vec<Id> = {
            let mut notes = self.notes.lock().unwrap();
            let old: Vec<Id> = notes.keys().filter(|i| !there.contains(i)).cloned().collect();
            old.iter().for_each(|i| drop(notes.remove(i)));
            old
        };
        for id in old {
            let _ = fs::remove_file(self.dir.join(id.as_str()));
        }
        for id in there {
            if self.of(id).is_none() {
                self.write(id, &Note { since: now, ..Note::default() });
            }
        }
    }
    fn due(&self, id: &Id, now: u64) -> bool {
        self.notes.lock().unwrap().get(id).is_some_and(|n| due(n, now, self.turn))
    }

    /// Trims one volume to its end, or says why not. `on` calls something with the pool while a copy uses the volume.
    /// `early`: without pauses, and from the beginning, because anything can have been deleted since.
    async fn one<P: Pool>(&self, p: &P, id: &Id, early: bool, go_on: &(dyn Fn() -> bool + Sync)) -> Trimmed {
        let mut n = self.notes.lock().unwrap().get(id).cloned().unwrap_or_default();
        let (vol, begin) = (name(id), Instant::now());
        n.tried = now_ms() / 1000;
        if early {
            n.from = 0;
        }
        let v = vol.clone();
        let taken = move |d: &dyn Trim| d.taken(&v);
        let before = p.on(id, taken.clone()).await;
        let why = loop {
            if !go_on() {
                break "the machine goes down".to_owned();
            }
            if begin.elapsed() > LIMIT {
                break format!("it takes more than an hour, and goes on tomorrow at {} GiB", n.from >> 30);
            }
            let (from, v, step) = (n.from, vol.clone(), Instant::now());
            match p.on(id, move |d| d.trim(&v, from, STEP)).await {
                None => break "no program uses it, so it is not mounted".into(),
                Some(Err(e)) => break e,
                Some(Ok(Step::End)) => break String::new(),
                Some(Ok(Step::More)) => n.from += STEP,
                Some(Ok(Step::Busy)) => tokio::time::sleep(Duration::from_secs(1)).await,
            }
            // As long as the step took, so at most half of the time belongs to this.
            let pause = if early { Duration::ZERO } else { step.elapsed() };
            tokio::time::sleep(pause.max(Duration::from_millis(1))).await;
        };
        if why.is_empty() {
            let after = p.on(id, taken).await;
            let (back, held) = match (before, after) {
                (Some(Ok(a)), Some(Ok(b))) => came_back(a, b),
                _ => (0, 0),
            };
            n.from = 0;
            n.last = Trimmed { at: now_ms() / 1000, back, held, text: String::new() };
        } else {
            n.last.text = why;
        }
        self.write(id, &n);
        n.last
    }
}
/// What the pool has more, and what the volume gave up and the pool has not. Programs write meanwhile, also in other
/// volumes, so the pool can never have got more than the volume gave up.
fn came_back(before: Room, after: Room) -> (u64, u64) {
    let up = before.volume.saturating_sub(after.volume);
    let back = before.pool.saturating_sub(after.pool).min(up);
    (back, up - back)
}

/// The disks of one pool or more, reached through the lock of a volume.
trait Pool: Sync {
    async fn on<R: Send + 'static>(
        &self,
        id: &Id,
        f: impl FnOnce(&dyn Trim) -> R + Send + 'static,
    ) -> Option<R>;
}
struct Local(Arc<Node>);
impl Pool for Local {
    async fn on<R: Send + 'static>(
        &self,
        id: &Id,
        f: impl FnOnce(&dyn Trim) -> R + Send + 'static,
    ) -> Option<R> {
        let (v, id) = (self.0.volumes.clone(), id.clone());
        sys::blocking(move || v.while_used(&id, |d| f(d))).await
    }
}

/// Beside everything else, because a disk that hangs must not keep us from looking after the rest.
pub async fn keep_trimming(n: Arc<Node>) {
    loop {
        tokio::time::sleep(Duration::from_secs(10)).await;
        // On battery, or going down: later.
        let go_on = || {
            n.care
                .lock()
                .unwrap()
                .power
                .as_ref()
                .is_none_or(|p| !matches!(p.is, PowerIs::Battery | PowerIs::Low) && p.down.is_none())
        };
        let v = n.volumes.clone();
        let there = sys::blocking(move || v.all()).await;
        n.trims.seen(&there, now_ms() / 1000);
        if !go_on() {
            continue;
        }
        let early = n.volumes.disks.early();
        // A look that found nothing says nothing: `None` is never full, and never empty.
        if n.pool.lock().unwrap().is_some_and(|p| p.used >= CROWDED) {
            early.want();
        }
        let hurry = early.wanted();
        for id in there {
            let ready = n.out.volumes.lock().unwrap().get(&id).is_some_and(|s| s.state == VolumeIs::Ready);
            if !ready || !(hurry || n.trims.due(&id, now_ms() / 1000)) {
                continue;
            }
            let old = n.trims.of(&id);
            let new = n.trims.one(&Local(n.clone()), &id, hurry, &go_on).await;
            if new.text.is_empty() {
                let (back, held) = (new.back >> 20, new.held >> 20);
                log!("trim of volume {id}: {back} MiB came back, {held} MiB are held by snapshots");
            } else if old.is_none_or(|o| o.text != new.text) {
                log!("trim of volume {id}: {}", new.text);
            }
            n.say_again(&id);
        }
        if hurry {
            early.done();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    fn id_of(n: u128) -> Id {
        Id::from_parts(3, n)
    }

    #[test]
    fn once_a_week_and_not_all_machines_at_once() {
        let turn = 3 * DAY;
        let begin = 1000 * WEEK + turn;
        let n = Note { since: begin - DAY, ..Note::default() };
        assert!(!due(&n, begin - 1, turn), "a new volume waits for the turn");
        assert!(due(&n, begin, turn));
        let done = Note { last: Trimmed { at: begin + 100, ..Trimmed::default() }, ..n.clone() };
        assert!(!due(&done, begin + 200, turn) && !due(&done, begin + WEEK - 1, turn));
        assert!(due(&done, begin + WEEK, turn));
        assert!(due(&done, begin + 5 * WEEK, turn), "the machine was off");
        let last = Trimmed { at: begin, text: "why".into(), ..Trimmed::default() };
        let failed = Note { last, tried: begin + WEEK, ..n };
        assert!(!due(&failed, begin + WEEK + DAY - 1, turn) && due(&failed, begin + WEEK + DAY, turn));
        assert!(due(&failed, begin, turn), "the clock was wrong and has gone back");

        let all: std::collections::BTreeSet<u64> = (1..=50).map(|i| super::turn(&id_of(i)) / 3600).collect();
        assert!(all.len() > 35, "50 machines begin in {} different hours", all.len());
        assert_eq!(super::turn(&id_of(7)), super::turn(&id_of(7)));
    }
    #[test]
    fn a_snapshot_waits_for_a_trim_and_not_for_ever() {
        let e = Early::default();
        assert!(!e.wanted() && e.first(80) && e.wanted());
        assert!(e.first(89) && !e.first(90), "a pool that is so full has no time");
        e.waits_since(PATIENCE);
        assert!(!e.first(80), "the trim hangs or never began");
        assert!(e.wanted(), "and it is still wanted");
        e.done();
        assert!(!e.first(80) && !e.wanted() && !e.want(), "what is still there is held by something else");
    }
    #[test]
    fn what_came_back() {
        let r = |volume, pool| Room { volume, pool };
        assert_eq!(came_back(r(100, 500), r(60, 460)), (40, 0));
        assert_eq!(came_back(r(100, 500), r(60, 500)), (0, 40), "a snapshot holds it");
        assert_eq!(came_back(r(100, 500), r(60, 100)), (40, 0), "others gave up more");
        assert_eq!(came_back(r(100, 500), r(120, 520)), (0, 0), "it was written meanwhile");
    }

    /// A volume of four steps.
    #[derive(Default)]
    struct Fake {
        calls: AtomicU64,
        busy: AtomicU64,
        /// The program has ended when so many steps were done.
        ends: Option<u64>,
        /// This step fails.
        fails: Option<u64>,
    }
    struct One(Arc<Fake>);
    impl Trim for One {
        fn trim(&self, _: &str, from: u64, bytes: u64) -> Result<Step, String> {
            assert_eq!(bytes, STEP);
            if self.0.busy.try_update(Ordering::Relaxed, Ordering::Relaxed, |b| b.checked_sub(1)).is_ok() {
                return Ok(Step::Busy);
            }
            if self.0.fails == Some(from / STEP) {
                return Err("did not end within 60 s".into());
            }
            if from >= 4 * STEP {
                return Ok(Step::End);
            }
            self.0.calls.fetch_add(1, Ordering::Relaxed);
            Ok(Step::More)
        }
        fn taken(&self, _: &str) -> Result<Room, String> {
            let done = self.0.calls.load(Ordering::Relaxed);
            Ok(Room { volume: 100 - 10 * done, pool: 1000 - 5 * done })
        }
        fn early(&self) -> &Early {
            unreachable!()
        }
    }
    impl Pool for Arc<Fake> {
        async fn on<R: Send + 'static>(
            &self,
            _: &Id,
            f: impl FnOnce(&dyn Trim) -> R + Send + 'static,
        ) -> Option<R> {
            let ended = self.ends.is_some_and(|n| self.calls.load(Ordering::Relaxed) >= n);
            (!ended).then(|| f(&One(self.clone())))
        }
    }
    #[tokio::test(start_paused = true)]
    async fn in_steps_that_can_end_and_go_on() {
        let dir = std::env::temp_dir().join(format!("trims-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let (id, node) = (id_of(1), id_of(9));
        let t = Trims::new(&dir, &node);
        t.seen(std::slice::from_ref(&id), 50);
        let f = Arc::new(Fake { busy: AtomicU64::new(3), ..Fake::default() });
        let r = t.one(&f, &id, false, &|| true).await;
        assert_eq!((r.back, r.held, r.text.as_str(), f.calls.load(Ordering::Relaxed)), (20, 20, "", 4));
        assert!(r.at > 0 && !t.due(&id, r.at + 1));

        // Its program ends in the middle. The next try goes on there, also after a new start of the agent.
        let f = Arc::new(Fake { ends: Some(2), ..Fake::default() });
        let stopped = t.one(&f, &id, false, &|| true).await;
        assert!(stopped.text.contains("no program") && stopped.at == r.at && stopped.back == 20);
        let t = Trims::new(&dir, &node);
        assert_eq!(t.of(&id), Some(stopped));
        let f = Arc::new(Fake::default());
        assert_eq!(t.one(&f, &id, false, &|| true).await.text, "");
        assert_eq!(f.calls.load(Ordering::Relaxed), 2, "only the rest");

        // A disk that hangs: said, and tried again the next day at the same place, or early from the beginning.
        let f = Arc::new(Fake { fails: Some(3), ..Fake::default() });
        let hangs = t.one(&f, &id, false, &|| true).await;
        assert!(hangs.text.contains("did not end") && !t.due(&id, now_ms() / 1000 + 60));
        let f = Arc::new(Fake::default());
        t.one(&f, &id, true, &|| true).await;
        assert_eq!(f.calls.load(Ordering::Relaxed), 4);

        let f = Arc::new(Fake::default());
        assert!(t.one(&f, &id, true, &|| false).await.text.contains("goes down"));
        assert_eq!(f.calls.load(Ordering::Relaxed), 0);
        t.seen(&[], 60);
        assert!(t.of(&id).is_none() && fs::read_dir(dir.join("trims")).unwrap().next().is_none());
        fs::remove_dir_all(&dir).unwrap();
    }
}
