//! Local disks: thin volumes of LVM, one program of one copy writes to each.
//!
//! `volumes/<id>` on disk says what was ordered and whether the volume ever existed. A volume that
//! existed and cannot be found is `Missing`. It is made again only when a person decided that, once for each
//! decision, and only while nothing of the old one is found.
//!
//! A new volume is encrypted: LVM below, then LUKS2, then the file system. The key comes from the courier. A
//! volume whose key is not here waits, and nothing is ever written to it.
//!
//! Snapshots lie in the same pool and share their blocks with the volume, until one of both changes. They are
//! no backup. When the pool fills up they go first, because a full pool stops every volume of the machine.
//!
//! An image of Ceph has a pool of its own, inside of its LUKS (`Lvm::inside`), with the same rules.
use crate::{
    log,
    luks::{self, Content},
    settings::Settings,
    sys,
    trial::Trial,
    trim::{Early, Room, Step, Trim},
};
use copies::Said;
use environment::Kind;
use kermanich_hold::plan::{read_json, write_json};
use kermanich_model::Id;
use kermanich_proto::{
    backup::BackupSource,
    disk::{CLOSED, CROWDED, Mark, NEARLY_FULL, Source},
    node::{LUKS_BYTES, Pool, SnapshotRule, SnapshotSource, VolumeIs, VolumeOrder, VolumeState, VolumeWant},
    secrets::{Hidden, VersionRef},
};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs, io,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex, OnceLock, RwLock,
        atomic::{AtomicBool, AtomicU8, Ordering},
    },
    time::Duration,
};

pub mod copies;
pub mod environment;

const POOL: &str = "pool";
const LOOP_BYTES: u64 = 50 << 30;
const LOOP_GROUP: &str = "kermanich-dev";
/// A snapshot that a person asked for stays so long when the volume has no rule: 7 days, in seconds.
const KEPT_BY_HAND: u64 = 7 * 86_400;
/// The snapshot that a backup reads has this in place of its time. So it is always the oldest, and the first to go when the
/// pool fills up. Nobody sees it as a snapshot of the volume, and no rule counts it.
const FOR_BACKUP: u64 = 0;
/// From this part of the pool in use, in percent, somebody looks every second, there are no new snapshots, and
/// the oldest ones go. New volumes stop at `CLOSED`. What is left has to last while a program writes at full speed.
const WATCHED: u8 = 60;

#[derive(Clone, Debug, Serialize, Deserialize)]
struct Known {
    order: VolumeOrder,
    /// Set once the volume was seen complete.
    existed: bool,
    trashed: bool,
    destroyed: bool,
    /// Copy that has it mounted. Cleared only when that copy's control group is empty.
    #[serde(default)]
    held_by: Option<Id>,
    /// Noted before the disk is made. One from before this field is not encrypted.
    #[serde(default)]
    encrypted: bool,
    /// The last wish for a snapshot that was dealt with.
    #[serde(default)]
    taken: u64,
    /// Its files are coming back from a backup, which can take hours, and it has no disk before they are all there. For
    /// that time `existed` is set: an older agent, or an order that names no backup, would make an empty one.
    /// The name of what was decided; for a new volume its own.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    filling: Option<Id>,
    #[serde(default)]
    kind: Kind,
    /// Of the copy that is in use. 0: this never was one, or its base was made just now.
    #[serde(default)]
    number: u64,
    /// The highest number that was once complete here.
    #[serde(default)]
    seen: u64,
    /// The decisions to begin again with an empty one (`VolumeWant::Exists::anew`) that were used, the oldest first.
    /// All of them: after a restore of its store a core can send an old one again.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    anew: Vec<Id>,
}
impl Known {
    /// The name of the disk in use. One that was a copy and is kept has its old name, because programs may be running
    /// on it.
    fn disk(&self) -> String {
        let id = &self.order.volume;
        match self.kind {
            Kind::Capture => copies::capture(id),
            _ if self.number > 0 => format!("copy-{id}-{}", self.number),
            _ => name(id),
        }
    }
    fn rule(&self) -> Option<&SnapshotRule> {
        match &self.order.want {
            VolumeWant::Exists { snapshots, .. } => snapshots.as_ref(),
            _ => None,
        }
    }
    /// What it still has to be made from.
    fn source(&self) -> Option<&SnapshotSource> {
        match &self.order.want {
            VolumeWant::Exists { from, .. } => from.as_ref().filter(|_| !self.existed),
            _ => None,
        }
    }
    fn key(&self) -> Option<&VersionRef> {
        match &self.order.want {
            VolumeWant::Exists { key, .. }
            | VolumeWant::Captured { key, .. }
            | VolumeWant::Copy { key, .. }
            | VolumeWant::Base { key, .. } => key.as_ref(),
            _ => None,
        }
    }
    /// How large the logical volume has to be for `bytes` of content.
    fn whole(&self, bytes: u64) -> u64 {
        bytes + if self.encrypted { LUKS_BYTES } else { 0 }
    }
}

/// Where the keys of volumes are. Looks only on this machine, so that it starts without the core.
pub trait Keys: Send + Sync {
    fn key(&self, volume: &Id, what: &VersionRef) -> Result<Hidden, String>;
}

/// Puts files into the folder of a new disk.
pub type Fill<'a> = Option<&'a dyn Fn(&Path) -> Result<(), String>>;
/// Brings the files of a backup. It can take hours, and ends early when the volume is not wanted any more.
pub trait Backups: Send + Sync {
    fn bring(&self, volume: &Id, from: &BackupSource, to: &Path) -> Result<(), String>;
}

/// The disk side, replaced in tests.
pub trait Disks: Trim {
    /// Usable and used room.
    fn pool(&self) -> Result<Pool, String>;
    /// Names and sizes of all volumes.
    fn list(&self) -> Result<BTreeMap<String, u64>, String>;
    /// Creates `name` with a file system in it, inside of LUKS when there is a key. Not visible under `name`
    /// before it is complete. `bytes` counts everything, here and in `grow` and `list`.
    /// `fill` puts files into it before that.
    fn create(
        &self,
        name: &str,
        bytes: u64,
        filesystem: &str,
        key: Option<&Hidden>,
        fill: Fill<'_>,
    ) -> Result<(), String>;
    /// The same, and at the end the disk goes, whatever `fill` has said.
    fn trial(
        &self,
        name: &str,
        bytes: u64,
        filesystem: &str,
        key: Option<&Hidden>,
        fill: Fill<'_>,
    ) -> Result<(), String>;
    /// Takes away what an agent before us has left of a trial.
    fn end_trial(&self, name: &str) -> Result<(), String>;
    fn grow(&self, name: &str, bytes: u64, key: Option<&Hidden>) -> Result<(), String>;
    fn rename(&self, from: &str, to: &str) -> Result<(), String>;
    fn snapshot(&self, name: &str, snapshot: &str) -> Result<(), String>;
    /// Creates `name` with the content of a snapshot, as complete as `create`. The keys: of the snapshot, and
    /// the one that opens the new volume from now on.
    fn restore(&self, snapshot: &str, name: &str, keys: Option<(&Hidden, &Hidden)>) -> Result<(), String>;
    fn remove(&self, name: &str) -> Result<(), String>;
    /// What LVM says of each disk: origin, mark, and whether it can be written to.
    fn said(&self) -> Result<Vec<Said>, String>;
    /// Creates `name` with the content of `from`, which nobody has open. Nothing can write to it.
    fn capture(&self, from: &str, name: &str, keys: Option<(&Hidden, &Hidden)>) -> Result<(), String>;
    /// Creates a copy of a capture or a base. It has its mark from the beginning.
    fn copy(&self, from: &str, mark: &Mark, keys: Option<(&Hidden, &Hidden)>) -> Result<(), String>;
    /// `create` for a copy that begins with nothing.
    fn create_marked(
        &self,
        mark: &Mark,
        bytes: u64,
        filesystem: &str,
        key: Option<&Hidden>,
    ) -> Result<(), String>;
    /// Nothing writes to copy 1 any more, and it gets the name of a base.
    fn to_base(&self, mark: &Mark) -> Result<(), String>;
    fn unmark(&self, name: &str, mark: &Mark) -> Result<(), String>;
    /// Removes it only if LVM says this mark and this origin.
    fn remove_marked(&self, name: &str, mark: &str, origin: &str) -> Result<(), String>;
    /// With a key it has to be encrypted, and without one it must not be. Anything else is left alone.
    fn mount(&self, name: &str, filesystem: &str, key: Option<&Hidden>) -> Result<PathBuf, String>;
    /// Unmounts and closes the device. The kernel refuses while anybody uses it.
    fn unmount(&self, name: &str) -> Result<(), String>;
    /// Mounts a snapshot so that its files can only be read. `unmount` ends it.
    fn show(&self, snapshot: &str, filesystem: &str, key: Option<&Hidden>) -> Result<PathBuf, String>;
    /// Switches a snapshot on to be read, and says where it is. `let_be` switches it off again.
    fn read(&self, snapshot: &str) -> Result<String, String>;
    /// Is a volume of this name, or what is in the trash of it, on a disk that is not our group? Says where.
    fn elsewhere(&self, name: &str) -> Result<Option<String>, String>;
    fn let_be(&self, snapshot: &str) -> Result<(), String>;
    /// Creates `name` with everything that can be read from `source`, as complete as `create`. It stops when
    /// `go_on` says so.
    fn fill_from(
        &self,
        name: &str,
        bytes: u64,
        source: &str,
        go_on: &dyn Fn() -> Result<(), String>,
    ) -> Result<(), String>;
}

/// Makes a disk with what fills it. With a backup that nobody here can bring, there is none.
pub fn with_files(
    backups: &Option<Arc<dyn Backups>>,
    id: &Id,
    from: Option<&BackupSource>,
    make: impl FnOnce(Fill<'_>) -> Result<(), String>,
) -> Result<(), String> {
    let Some(from) = from else { return make(None) };
    let b = backups.as_ref().ok_or("this machine cannot bring a backup back. No empty disk is made")?;
    make(Some(&|to: &Path| b.bring(id, from, to).map_err(|e| format!("its backup does not come back: {e}"))))
}

/// Each volume has a lock of its own, because work on one may take hours or hang with its disk. Copies
/// without that volume must never wait for it.
pub struct Volumes<D> {
    dir: PathBuf,
    pub disks: D,
    keys: Box<dyn Keys>,
    /// `None`: only in tests.
    pub backups: Option<Arc<dyn Backups>>,
    trial: Arc<Trial>,
    /// How full the pool was at the last look, in percent. 0 while there is no snapshot.
    used: AtomicU8,
    busy: Mutex<BTreeMap<Id, Arc<Mutex<()>>>>,
    /// Room for volumes that are being made or grow at the moment.
    coming: Mutex<BTreeMap<String, u64>>,
}
pub fn name(id: &Id) -> String {
    format!("vol-{id}")
}

pub fn snap(id: &Id, at: u64) -> String {
    format!("snap-{id}-{at}")
}
/// The volume and the time in the name of a snapshot.
fn read_snap(name: &str) -> Option<(Id, u64)> {
    let (id, at) = name.strip_prefix("snap-")?.rsplit_once('-')?;
    Some((Id::parse(id)?, at.parse().ok()?))
}
pub fn snapshots(there: &BTreeMap<String, u64>, id: &Id) -> Vec<u64> {
    let all = there.keys().filter_map(|n| read_snap(n));
    let mut l: Vec<u64> = all.filter(|s| s.0 == *id && s.1 != FOR_BACKUP).map(|s| s.1).collect();
    l.sort_unstable();
    l
}
/// Which snapshot is over, and whether the next one is due.
fn due(rule: Option<&SnapshotRule>, have: &[u64], now: u64) -> (Option<u64>, bool) {
    let keep = rule.map_or(KEPT_BY_HAND, |r| r.keep);
    let newest = have.last().copied();
    // With a rule the newest one stays, so a clock that jumps ahead cannot take them all.
    let over = have.iter().copied().find(|t| t.saturating_add(keep) <= now);
    let over = over.filter(|t| rule.is_none() || Some(*t) != newest);
    // One from the future is from a clock that was wrong, and must not stop the next ones.
    let last = have.iter().copied().rfind(|t| *t <= now);
    (over, rule.is_some_and(|r| last.is_none_or(|t| t.saturating_add(r.every) <= now)))
}

/// What a look at a pool found.
pub struct Look {
    pub there: BTreeMap<String, u64>,
    /// In percent. 0 when nobody has to know.
    pub used: u8,
    oldest: Option<(Id, u64)>,
}
impl Look {
    /// `ruled`: a volume in this pool has a rule for snapshots.
    pub fn at(disks: &impl Disks, ruled: bool) -> Result<Look, String> {
        let there = disks.list()?;
        let oldest = there.keys().filter_map(|n| read_snap(n)).min_by_key(|s| s.1);
        let used = if oldest.is_some() || ruled { disks.pool()?.used } else { 0 };
        Ok(Look { there, used, oldest })
    }
    pub fn of(&self, id: &Id) -> Vec<u64> {
        snapshots(&self.there, id)
    }
    /// How full it is, if snapshots can do something about it.
    pub fn watched(&self) -> u8 {
        if self.oldest.is_some() { self.used } else { 0 }
    }
    /// Lets the oldest snapshot go if the pool is nearly full. At most one: how much room it gave is known only
    /// afterwards.
    pub fn make_room(&self, disks: &impl Disks) -> Result<Option<Id>, String> {
        let Some((id, at)) = self.oldest.as_ref().filter(|_| self.used >= NEARLY_FULL) else {
            return Ok(None);
        };
        let used = self.used;
        if *at == FOR_BACKUP {
            // Whoever reads it sees the same and stops within a second. Then it goes, here or there.
            let gone = hide(disks, id).is_ok();
            return Ok(gone.then(|| id.clone()));
        }
        log!("ALERT the disk for volumes is {used} % full: the oldest snapshot goes, {at} of volume {id}");
        disks.remove(&snap(id, *at))?;
        Ok(Some(id.clone()))
    }
    /// Removes the snapshot of this volume that is over, and makes the one that is due. Did something change?
    /// `disk`: the name of its disk.
    pub fn tend(
        &self,
        disks: &impl Disks,
        (id, disk): (&Id, &str),
        rule: Option<&SnapshotRule>,
        now: u64,
    ) -> bool {
        let (over, next) = due(rule, &self.of(id), now);
        let next = next && self.used < CROWDED && self.there.contains_key(disk);
        let work = || {
            over.map_or(Ok(()), |at| disks.remove(&snap(id, at)))?;
            if next { disks.snapshot(disk, &snap(id, now)) } else { Ok(()) }
        };
        // One volume with a problem does not take the snapshots of the others.
        if let Err(e) = work() {
            log!("snapshots of volume {id}: {e}");
        }
        next || over.is_some()
    }
}
/// Like the name of a volume, so LVM and udev treat it as one of ours.
fn trial(id: &Id) -> String {
    format!("{}-try", name(id))
}
/// The content of this moment, mounted for a backup. `hide` takes it away again. `disk`: the name of its disk, which is
/// an old one if somebody keeps the volume of an environment.
pub fn show(
    disks: &impl Disks,
    (id, disk): (&Id, &str),
    filesystem: &str,
    key: Option<&Hidden>,
) -> Result<PathBuf, String> {
    // One that an agent before us has left.
    hide(disks, id)?;
    let used = disks.pool()?.used;
    if used >= CROWDED {
        return Err(format!("the disk for volumes is {used} % full"));
    }
    let snapshot = snap(id, FOR_BACKUP);
    disks.snapshot(disk, &snapshot)?;
    disks.show(&snapshot, filesystem, key).inspect_err(|_| {
        let _ = hide(disks, id);
    })
}
pub fn hide(disks: &impl Disks, id: &Id) -> Result<(), String> {
    let snapshot = snap(id, FOR_BACKUP);
    if !disks.list()?.contains_key(&snapshot) {
        return Ok(());
    }
    disks.unmount(&snapshot)?;
    disks.remove(&snapshot)
}
/// A person asked for a snapshot. Gives what they have to hear, and nothing when it is there.
pub fn take_one(disks: &impl Disks, id: &Id, disk: &str) -> Result<String, String> {
    let used = disks.pool()?.used;
    if used >= CROWDED {
        return Ok(format!("no snapshot was made: the disk for volumes is {used} % full"));
    }
    let at = kermanich_hold::logs::now_ms() / 1000;
    if disks.list()?.contains_key(&snap(id, at)) {
        return Ok(String::new());
    }
    let r = disks.snapshot(disk, &snap(id, at));
    Ok(r.err().map(|e| format!("no snapshot was made: {e}")).unwrap_or_default())
}
/// What a volume with a rule says about a pool that is so full.
pub fn crowded(used: u8) -> Option<String> {
    let text = "the disk for volumes is nearly full: no new snapshots, and old ones may go early";
    (used >= CROWDED).then(|| text.into())
}
/// Nothing may hold a snapshot from here on, because it has to go.
pub fn tight(used: u8) -> bool {
    used >= NEARLY_FULL
}
/// Does somebody have to look every second?
pub fn watched(used: u8) -> bool {
    used >= WATCHED
}

/// Why something waits for the next look.
const WORKS: &str = "an LVM command still works on this group";

impl<D: Disks> Volumes<D> {
    pub fn new(dir: PathBuf, disks: D, keys: Box<dyn Keys>, trial: Arc<Trial>) -> io::Result<Self> {
        fs::create_dir_all(&dir)?;
        Ok(Volumes {
            dir,
            disks,
            keys,
            backups: None,
            trial,
            used: AtomicU8::new(0),
            busy: Mutex::default(),
            coming: Mutex::default(),
        })
    }
    /// Who brings the files of a backup.
    pub fn with(self, b: Arc<dyn Backups>) -> Self {
        Self { backups: Some(b), ..self }
    }
    fn lock(&self, id: &Id) -> Arc<Mutex<()>> {
        self.busy.lock().unwrap().entry(id.clone()).or_default().clone()
    }
    /// Keeps room for `name` while `f` works. A pool that fills up stops every volume of the machine, so
    /// nothing is promised that is not there.
    fn with_room(&self, name: &str, more: u64, f: impl FnOnce() -> Result<(), String>) -> Result<(), String> {
        {
            let mut coming = self.coming.lock().unwrap();
            let p = self.disks.pool()?;
            let free = p.bytes.saturating_sub(p.promised).saturating_sub(coming.values().sum());
            if more > free {
                return Err(format!(
                    "there is no room: {} MiB are asked for, {} of {} MiB are not promised yet",
                    more >> 20,
                    free >> 20,
                    p.bytes >> 20
                ));
            }
            if p.used >= CLOSED {
                return Err(format!("there is no room: the disk for volumes is {} % full", p.used));
            }
            coming.insert(name.into(), more);
        }
        let r = f();
        self.coming.lock().unwrap().remove(name);
        r
    }
    fn known(&self, id: &Id) -> Result<Option<Known>, String> {
        read_json(&self.dir.join(id.as_str()))
            .map_err(|e| format!("cannot read what is known of the volume: {e}"))
    }
    fn write(&self, k: &Known) -> Result<(), String> {
        write_json(&self.dir.join(k.order.volume.as_str()), k, 0o600).map_err(|e| e.to_string())
    }
    pub fn all(&self) -> Vec<Id> {
        let l = fs::read_dir(&self.dir).into_iter().flatten().flatten();
        let mut l: Vec<Id> = l.filter_map(|e| Id::parse(&e.file_name().to_string_lossy())).collect();
        l.sort();
        l
    }

    /// The keys that the last order for it names.
    pub fn needs(&self, id: &Id) -> Vec<VersionRef> {
        let Ok(Some(k)) = self.known(id) else { return vec![] };
        let other = match &k.order.want {
            VolumeWant::Captured { key_of, .. } if !k.existed => key_of.clone(),
            VolumeWant::Copy { from: Source::Capture { key, .. }, .. } if !k.existed => key.clone(),
            _ => k.source().and_then(|s| s.key.clone()),
        };
        k.key().cloned().into_iter().chain(other).collect()
    }
    /// Is it so full that somebody has to look every second?
    pub fn hurry(&self) -> bool {
        watched(self.used.load(Ordering::Relaxed))
    }
    /// Lets snapshots go that are over, and makes those that are due. Gives the volumes where that changed
    /// something.
    pub fn round(&self, now: u64) -> Result<Vec<Id>, String> {
        let look = Look::at(&self.disks, self.all().iter().any(|id| self.has_rule(id)))?;
        self.used.store(look.watched(), Ordering::Relaxed);
        // Room of deleted files comes back first. Nobody waits here: this is asked again with the next look.
        let first = look.watched() >= NEARLY_FULL && self.disks.early().first(look.used);
        if !first && let Some(id) = look.make_room(&self.disks)? {
            return Ok(vec![id]);
        }
        let mut changed = vec![];
        for id in self.all() {
            let lock = self.lock(&id);
            let _one = lock.lock().unwrap();
            // One in the trash keeps what it has, so that nothing is missing when it comes back.
            let Ok(Some(k)) = self.known(&id) else { continue };
            let whole = k.existed && !k.trashed;
            if !whole || !matches!(k.order.want, VolumeWant::Exists { .. }) {
                continue;
            }
            if look.tend(&self.disks, (&id, &k.disk()), k.rule(), now) {
                changed.push(id.clone());
            }
        }
        Ok(changed)
    }
    /// Calls `f` with the disks and the name of this one while this volume cannot go away. `None`: no copy uses it, so it is not mounted.
    pub fn while_used<R>(&self, id: &Id, f: impl FnOnce(&D, &str) -> R) -> Option<R> {
        let lock = self.lock(id);
        let _one = lock.lock().unwrap();
        let k = self.known(id).ok().flatten().filter(|k| k.held_by.is_some())?;
        Some(f(&self.disks, &k.disk()))
    }
    /// Its files as they are now, for a backup.
    pub fn show(&self, id: &Id) -> Result<PathBuf, String> {
        let lock = self.lock(id);
        let _one = lock.lock().unwrap();
        let k = self.known(id)?.filter(|k| k.existed && k.filling.is_none() && !k.trashed && !k.destroyed);
        let k = k.ok_or("this volume is not on this machine")?;
        let VolumeWant::Exists { filesystem, .. } = &k.order.want else {
            return Err("it was ordered to go away".into());
        };
        show(&self.disks, (id, &k.disk()), filesystem, self.open(&k)?.as_ref())
    }
    pub fn hide(&self, id: &Id) -> Result<(), String> {
        let lock = self.lock(id);
        let _one = lock.lock().unwrap();
        hide(&self.disks, id)
    }
    /// A disk for a test of a backup of this volume, which can also be one of Ceph. Its key is known to nobody and ends
    /// with it. `files`: what will be written, so that the pool does not get crowded.
    pub fn trial(&self, id: &Id, bytes: u64, files: u64, fill: Fill<'_>) -> Result<(), String> {
        let p = self.disks.pool()?;
        let more = files.saturating_mul(100).checked_div(p.bytes).unwrap_or(100);
        if u64::from(p.used) + more >= CROWDED.into() {
            return Err(format!(
                "the disk for volumes is {} % full, and it needs {} MiB of it",
                p.used,
                files >> 20
            ));
        }
        // Without the program for it no encrypted volume is open here either.
        let key = match luks::can_encrypt() {
            true => Some(Hidden::new([crate::vault::random()?, crate::vault::random()?].concat())),
            false => None,
        };
        self.with_room(&trial(id), bytes, || self.disks.trial(&trial(id), bytes, "ext4", key.as_ref(), fill))
    }
    pub fn end_trial(&self, id: &Id) -> Result<(), String> {
        self.disks.end_trial(&trial(id))
    }
    /// Does the snapshot for a backup have to go?
    pub fn is_tight(&self) -> bool {
        tight(self.used.load(Ordering::Relaxed))
    }
    fn has_rule(&self, id: &Id) -> bool {
        matches!(self.known(id), Ok(Some(k)) if k.rule().is_some())
    }
    /// A person asked for one. It is tried once: a snapshot that comes hours later is not what they wanted.
    fn wish(&self, k: &mut Known) -> Result<String, String> {
        let take = if let VolumeWant::Exists { take, .. } = k.order.want { take } else { 0 };
        if take <= k.taken {
            return Ok(String::new());
        }
        k.taken = take;
        self.write(k)?;
        take_one(&self.disks, &k.order.volume, &k.disk())
    }
    fn open(&self, k: &Known) -> Result<Option<Hidden>, String> {
        if !k.encrypted {
            return Ok(None);
        }
        let what = k.key().ok_or("it is encrypted, and the core names no key for it")?;
        let key = self.keys.key(&k.order.volume, what);
        key.map(Some).map_err(|e| format!("its key is not on this machine: {e}. Nothing was changed on it"))
    }

    /// Writes the order down, then carries it out. Safe to repeat.
    pub fn order(&self, o: VolumeOrder) -> VolumeState {
        let lock = self.lock(&o.volume);
        let _one = lock.lock().unwrap();
        let state = |state, text: String| VolumeState {
            volume: o.volume.clone(),
            revision: o.revision,
            state,
            text,
            encrypted: None,
            snapshots: None,
            trim: None,
            closed: None,
            copies: None,
        };
        let mut k = match self.known(&o.volume) {
            Ok(Some(k)) if k.order.revision > o.revision => return self.state_now(&o.volume),
            Ok(Some(k)) => k,
            Ok(None) => Known {
                order: o.clone(),
                existed: false,
                trashed: false,
                destroyed: false,
                held_by: None,
                encrypted: matches!(&o.want, VolumeWant::Exists { key: Some(_), .. }),
                taken: 0,
                filling: None,
                kind: Kind::Volume,
                number: 0,
                seen: 0,
                anew: vec![],
            },
            Err(e) => return state(VolumeIs::Failed, e),
        };
        k.order = o.clone();
        if let Err(e) = self.write(&k) {
            return state(VolumeIs::Failed, e);
        }
        self.state_now(&o.volume)
    }
    /// Carries out the last order and reports what is really there.
    pub fn state(&self, id: &Id) -> VolumeState {
        let lock = self.lock(id);
        let _one = lock.lock().unwrap();
        self.state_now(id)
    }
    fn state_now(&self, id: &Id) -> VolumeState {
        let (mut closed, mut copies) = (None, None);
        let (revision, r, encrypted) = match self.known(id) {
            Ok(Some(mut k)) => {
                let r = self.carry_out(&mut k);
                (closed, copies) = (self.say_closed(&k), self.say_copies(&k));
                (k.order.revision, r, Some(k.encrypted))
            }
            Ok(None) => (0, Ok((VolumeIs::Missing, "this node never had an order for it".into())), None),
            Err(e) => (0, Err(e), None),
        };
        let (state, text) = r.unwrap_or_else(|e| (VolumeIs::Failed, e));
        let snapshots = self.disks.list().ok().map(|t| snapshots(&t, id));
        VolumeState {
            volume: id.clone(),
            revision,
            state,
            text,
            encrypted,
            snapshots,
            trim: None,
            closed,
            copies,
        }
    }
    fn carry_out(&self, k: &mut Known) -> Result<(VolumeIs, String), String> {
        let id = k.order.volume.clone();
        let there = self.disks.list()?;
        match &k.order.want {
            VolumeWant::Captured { .. } => return self.captured(k, &there),
            VolumeWant::Destroyed if k.kind == Kind::Capture => return self.drop_capture(k),
            _ if k.kind == Kind::Capture => {
                return Err("this is a capture, and nothing else is done with it".into());
            }
            VolumeWant::Copy { .. } => return self.copied(k, &there),
            VolumeWant::Base { .. } => return self.based(k),
            VolumeWant::CopyGone { .. } => return self.copies_go(k),
            VolumeWant::Exists { .. } => self.keep(k)?,
            _ => {}
        }
        let vol = k.disk();
        let trash = there.keys().find(|n| n.starts_with(&format!("trash-{id}-"))).cloned();
        let size = there.get(&vol).copied();
        match k.order.want.clone() {
            VolumeWant::Exists { bytes, filesystem, first, key, from, backup, anew, .. } => {
                // Counts once, also when the volume is found after all: it was given for this loss and not for the next.
                let decided = anew.filter(|a| first && !k.anew.contains(a));
                if filesystem != "ext4" {
                    return Err(format!("file system `{filesystem}` is not supported in build 1"));
                }
                let goes_on = k.filling.is_some() && backup.is_some();
                match (size, trash) {
                    (Some(n), _) if n < k.whole(bytes) && k.order.closed_for.is_none() => {
                        let (key, whole) = (self.open(k)?, k.whole(bytes));
                        self.with_room(&vol, whole - n, || self.disks.grow(&vol, whole, key.as_ref()))?;
                        log!("volume {id} is now {bytes} bytes");
                    }
                    // Says early that a key is missing, not only when a copy needs the disk.
                    (Some(_), _) => drop(self.open(k)?),
                    (None, Some(t)) if k.trashed => {
                        self.disks.rename(&t, &vol)?;
                        log!("volume {id} is back from the trash");
                    }
                    (None, _)
                        if (k.existed && !goes_on || k.trashed || k.destroyed || !first)
                            && decided.is_none() =>
                    {
                        let why = match &k.filling {
                            Some(_) => {
                                "its files did not all come back from the backup, and there is no order for that now"
                            }
                            None => "the volume existed and cannot be found on this node",
                        };
                        return Ok((VolumeIs::Missing, why.into()));
                    }
                    (None, trash) if let Some(decision) = &decided => {
                        if let Some(c) = &k.held_by {
                            return Err(format!("copy {c} still uses the volume that is lost"));
                        }
                        if let Some(why) = self.left_of(&id, trash, &there)? {
                            return Ok((VolumeIs::Missing, why));
                        }
                        self.disks.unmount(&vol)?;
                        // Written first. After a crash from here on it is made like any new one, without another
                        // question, and this decision makes no second one.
                        k.anew.push(decision.clone());
                        (k.existed, k.trashed, k.destroyed, k.taken) = (false, false, false, 0);
                        // What had come back of its files does not count for an empty one. With a backup it counts as
                        // one that existed from here on, as for a new volume.
                        k.filling = backup.is_some().then(|| decision.clone());
                        k.existed = k.filling.is_some();
                        self.write(k)?;
                        log!(
                            "volume {id} is lost, and a person decided that an empty one takes its place ({decision})"
                        );
                        return self.carry_out(k);
                    }
                    (None, _) if let Some(from) = from => {
                        self.restore(k, &from, &there, bytes)?;
                    }
                    // Its files take hours, and the old disk is newer than any backup. `create` looks once more at the end.
                    (None, _)
                        if k.filling.is_some()
                            && let Some(at) = self.disks.elsewhere(&vol)? =>
                    {
                        let why =
                            format!("the old one is there again, in {at}. Its backup was not brought back");
                        return Ok((VolumeIs::Missing, why));
                    }
                    (None, _) => {
                        k.encrypted = key.is_some();
                        if backup.is_some() {
                            k.existed = true;
                            k.filling.get_or_insert(id.clone());
                        }
                        let (key, whole) = (self.open(k)?, k.whole(bytes));
                        self.write(k)?;
                        with_files(&self.backups, &id, backup.as_ref(), |fill| {
                            self.with_room(&vol, whole, || {
                                let last = |to: &Path| {
                                    fill.map_or(Ok(()), |f| f(to))?;
                                    let back = self.disks.elsewhere(&vol)?;
                                    back.map_or(Ok(()), |at| {
                                        Err(format!("the old one is there again, in {at}"))
                                    })
                                };
                                let fill = fill.is_some().then_some(&last as &dyn Fn(&Path) -> _);
                                self.disks.create(&vol, whole, &filesystem, key.as_ref(), fill)
                            })
                        })?;
                        log!("volume {id} created{}", if k.encrypted { ", encrypted" } else { "" });
                    }
                }
                if !k.existed || k.trashed || k.filling.is_some() || decided.is_some() {
                    (k.existed, k.trashed, k.filling) = (true, false, None);
                    k.anew.extend(decided);
                    self.write(k)?;
                }
                let mut text = self.wish(k)?;
                if text.is_empty() && k.rule().is_some() {
                    text = crowded(self.used.load(Ordering::Relaxed)).unwrap_or_default();
                }
                if text.is_empty()
                    && !k.anew.is_empty()
                    && let Ok(Some(at)) = self.disks.elsewhere(&vol)
                {
                    text = format!(
                        "the disk from before is back, in {at}. It is not used, and nothing deletes it"
                    );
                }
                Ok((VolumeIs::Ready, text))
            }
            VolumeWant::Attached { .. }
            | VolumeWant::Released
            | VolumeWant::Image { .. }
            | VolumeWant::ImageGone { .. }
            | VolumeWant::Captured { .. }
            | VolumeWant::Copy { .. }
            | VolumeWant::Base { .. }
            | VolumeWant::CopyGone { .. } => {
                Err("this is an order for a disk that can go to another machine".into())
            }
            VolumeWant::Trashed => {
                if let Some(c) = &k.held_by {
                    return Err(format!("copy {c} still uses it"));
                }
                self.kept_copies(k)?;
                if size.is_some() {
                    self.disks.unmount(&vol)?;
                    let days = kermanich_hold::logs::now_ms() / 86_400_000;
                    // Written first: after a crash in between, the trash is recognised.
                    k.trashed = true;
                    self.write(k)?;
                    self.disks.rename(&vol, &format!("trash-{id}-{days}"))?;
                    log!("volume {id} is in the trash");
                } else if trash.is_none() {
                    return Ok((VolumeIs::Missing, "there is nothing to put in the trash".into()));
                }
                Ok((VolumeIs::Trashed, String::new()))
            }
            VolumeWant::Destroyed => {
                if let Some(c) = &k.held_by {
                    return Err(format!("copy {c} still uses it"));
                }
                // Those of an environment that somebody has kept.
                let kept = self.kept_copies(k)?.into_iter().filter(|n| *n != vol).collect::<Vec<_>>();
                k.destroyed = true;
                self.write(k)?;
                let snaps = there.keys().filter(|n| read_snap(n).is_some_and(|s| s.0 == id)).cloned();
                for n in size.map(|_| vol).into_iter().chain(trash).chain(snaps).chain(kept) {
                    self.disks.unmount(&n)?;
                    self.disks.remove(&n)?;
                    log!("volume {id}: {n} is removed for good");
                }
                Ok((VolumeIs::Destroyed, String::new()))
            }
        }
    }

    /// What there still is of a volume that is lost, so that no empty one takes its place.
    fn left_of(
        &self,
        id: &Id,
        trash: Option<String>,
        there: &BTreeMap<String, u64>,
    ) -> Result<Option<String>, String> {
        if let Some(t) = trash {
            return Ok(Some(format!("no new one was made, because {t} is still on this node")));
        }
        if let Some(at) = snapshots(there, id).last() {
            return Ok(Some(format!(
                "no new one was made, because its snapshots are still on this node, the last one of {at}. Make a \
                 new volume `from` it"
            )));
        }
        let at = self.disks.elsewhere(&name(id))?;
        Ok(at.map(|at| format!("no new one was made, because the old one is in {at}")))
    }

    /// A new volume with the content of a snapshot. The volume that it was made of is not touched.
    fn restore(
        &self,
        k: &mut Known,
        from: &SnapshotSource,
        there: &BTreeMap<String, u64>,
        bytes: u64,
    ) -> Result<(), String> {
        let (id, vol) = (k.order.volume.clone(), name(&k.order.volume));
        let source = snap(&from.volume, from.at);
        let Some(size) = there.get(&source).copied() else {
            return Err("the snapshot that it begins with is not on this node. No empty disk is made".into());
        };
        // What is in a snapshot of a volume without encryption stays without it.
        k.encrypted =
            self.known(&from.volume)?.ok_or("nothing is known of the volume of the snapshot")?.encrypted;
        let whole = k.whole(bytes);
        if whole < size {
            let need = (size - (whole - bytes)) >> 20;
            return Err(format!(
                "the snapshot is larger than the volume: `size` has to be at least {need}Mi"
            ));
        }
        let new = self.open(k)?;
        let old = match (&new, &from.key) {
            (None, _) => None,
            (Some(_), None) => return Err("the core names no key for the snapshot".into()),
            (Some(_), Some(what)) => Some(
                self.keys
                    .key(&id, what)
                    .map_err(|e| format!("the key of the snapshot is not on this machine: {e}"))?,
            ),
        };
        self.write(k)?;
        self.with_room(&vol, whole, || {
            self.disks.restore(&source, &vol, old.as_ref().zip(new.as_ref()))?;
            if whole > size { self.disks.grow(&vol, whole, new.as_ref()) } else { Ok(()) }
        })?;
        log!("volume {id} made from the snapshot {} of volume {}", from.at, from.volume);
        Ok(())
    }

    /// Gives a volume to one copy and mounts it.
    pub fn attach(&self, id: &Id, copy: &Id) -> Result<PathBuf, (&'static str, String)> {
        let failed = |e: String| ("VolumeProblem", format!("volume {id}: {e}"));
        let lock = self.lock(id);
        let _one = lock.lock().unwrap();
        let s = self.state_now(id);
        if s.state != VolumeIs::Ready {
            let code = if s.state == VolumeIs::Missing { "VolumeMissing" } else { "VolumeProblem" };
            return Err((code, format!("volume {id}: {}", s.text)));
        }
        let mut k = self.known(id).map_err(failed)?.ok_or_else(|| failed("unknown".into()))?;
        if let Some(other) = k.held_by.as_ref().filter(|c| *c != copy) {
            return Err(("VolumeInUse", format!("volume {id} is still used by copy {other}")));
        }
        if let Some(c) = &k.order.closed_for {
            return Err(("VolumeClosed", format!("volume {id} stays closed until {c} is over")));
        }
        let (VolumeWant::Exists { filesystem, .. } | VolumeWant::Copy { filesystem, .. }) = &k.order.want
        else {
            return Err(failed("it was ordered to go away".into()));
        };
        let filesystem = filesystem.clone();
        let key = self.open(&k).map_err(failed)?;
        k.held_by = Some(copy.clone());
        self.write(&k).map_err(failed)?;
        self.disks.mount(&k.disk(), &filesystem, key.as_ref()).map_err(failed)
    }
    /// Takes back every volume of a copy. The caller knows that its control group is empty.
    pub fn detach(&self, copy: &Id) -> Result<(), String> {
        let holds = |id: &Id| matches!(self.known(id), Ok(Some(k)) if k.held_by.as_ref() == Some(copy));
        // Looks before it waits: `copy` is the only one that writes its own name there, and it stands still.
        for id in self.all().into_iter().filter(holds) {
            let lock = self.lock(&id);
            let _one = lock.lock().unwrap();
            let Ok(Some(mut k)) = self.known(&id) else { continue };
            if k.held_by.as_ref() == Some(copy) {
                self.disks.unmount(&k.disk())?;
                k.held_by = None;
                self.write(&k)?;
            }
        }
        Ok(())
    }
}

/// LVM through its own programs, which hold the locks and write the metadata backups.
///
/// What every command is told, and why:
/// - **What it does not see.** LVM reads every disk that it sees, also the open LUKS device on a volume, and an image of
///   Ceph. If that volume is stopped, or the cluster does not answer, it waits there for ever, whatever it was asked
///   about. So commands for local volumes do not see what is ours above them, nor images (`hides`). Commands for the
///   pool in an image see only that one device (`--devices`).
/// - `--auto-repair` for `thin_check`: after a power cut the pool can count blocks as used that belong to nobody. LVM then
///   refuses the whole pool. This gives back such blocks, and nothing else: with any other error it changes nothing and
///   refuses (thin-provisioning-tools 1.1.0, `src/pdata/space_map/checker.rs`).
pub struct Lvm {
    group: Option<String>,
    inside: Option<Inside>,
    data: PathBuf,
    /// Folder where volumes are mounted.
    mounts: PathBuf,
    /// How much more than the pool may be promised, as a factor.
    promise: f64,
    /// Group and pool were checked since the start.
    checked: Mutex<bool>,
    /// Shared by the commands that make or remove something in the pool. `heal` has it alone.
    changes: RwLock<()>,
    early: Early,
    /// What the settings of LVM on this machine say, read once.
    machine: OnceLock<OfMachine>,
    /// LVM may still have a message for the pool written down that the pool has had. See `settle`.
    stale: AtomicBool,
    /// Devices of the pool that LVM does not know, as a person was told.
    lost: Mutex<Vec<u64>>,
}
#[derive(Debug)]
struct OfMachine {
    /// The two lists of what LVM may see, if a person has set them: `filter` and `global_filter`.
    filters: [Option<String>; 2],
    /// Where LVM keeps its locks.
    locks: PathBuf,
}
/// A pool for one volume, on the open device of its image.
#[derive(Clone, Debug)]
struct Inside {
    device: String,
    room: Shares,
}
/// How much of an image is for what. The pool has twice the size of the volume, so without snapshots it can never
/// be full, and a full volume leaves as much again for what they hold. Ceph takes only what is written.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Shares {
    volume: u64,
    pool: u64,
    map: u64,
}
const EXTENT: u64 = 4 << 20;
impl Shares {
    pub fn of(bytes: u64) -> Shares {
        let volume = bytes.max(1).next_multiple_of(EXTENT);
        // 16 bytes for each block of 64 KiB would do for one volume. This is enough for sixteen that share nothing.
        let map = (volume * 2 / 256).next_multiple_of(EXTENT).clamp(2 * EXTENT, 15 << 30);
        Shares { volume, pool: volume * 2, map }
    }
    pub fn volume(&self) -> u64 {
        self.volume
    }
    #[cfg(test)]
    pub fn pool(&self) -> u64 {
        self.pool
    }
    #[cfg(test)]
    pub fn map(&self) -> u64 {
        self.map
    }
    /// The whole image: LUKS, the label of LVM, the pool, its map, and the spare map that LVM repairs with.
    pub fn image(&self) -> u64 {
        LUKS_BYTES + self.pool + 2 * self.map + 4 * EXTENT
    }
}
/// The groups in images belong to this system and not to the machine. So no other LVM command here changes them or
/// switches them on, whether a person, udev or the start of the machine runs it (`man lvmsystemid`).
const SYSTEM: &str = "kermanich-volume";
/// In the data folder, while the file for volumes is taken away. Written after a look into it.
const EMPTY: &str = "volumes.empty";
/// An old disk that is back after a new one took its place under the same name. LVM then does nothing with either.
fn two_of_one_name(group: &str, why: String) -> String {
    if !why.contains("Multiple VGs found with the same name") {
        return why;
    }
    format!(
        "two disks have a volume group `{group}`. Did an old one come back? Nothing was changed on either, and volumes in \
         use go on. Take the old one out, or give it another name: `pvs -o pv_name,vg_name,vg_uuid` shows both, and \
         `vgrename <uuid of the old one> {group}-old` does it"
    )
}
/// `lvs -o vg_name,vg_uuid,lv_name` of all groups: which other one has the volume `name`, or its trash?
fn in_another(lvs: &str, group: &str, name: &str) -> Option<String> {
    let trash = name.strip_prefix("vol-").map(|id| format!("trash-{id}-"));
    lvs.lines().find_map(|l| {
        let w: Vec<&str> = l.split('|').map(str::trim).collect();
        let [of, uuid, lv] = w[..] else { return None };
        let same = lv == name || trash.as_ref().is_some_and(|t| lv.starts_with(t.as_str()));
        (same && of != group).then(|| format!("the volume group `{of}` ({uuid}) as {lv}"))
    })
}
/// `lvs -o lv_name,pool_lv`: what lies in our pool.
fn in_pool(lvs: &str) -> Vec<String> {
    let one = |l: &str| l.trim().split_once('|').filter(|(_, pool)| *pool == POOL).map(|(n, _)| n.to_owned());
    lvs.lines().filter_map(one).collect()
}
impl Lvm {
    /// The pool of the volume `name`, on `device`, which is open here and nowhere else.
    pub fn inside(name: &str, device: String, bytes: u64, mounts: PathBuf) -> Lvm {
        Lvm {
            group: Some(format!("kermanich-{name}")),
            inside: Some(Inside { device, room: Shares::of(bytes) }),
            data: PathBuf::new(),
            mounts,
            promise: 1.0,
            checked: Mutex::new(false),
            changes: RwLock::default(),
            early: Early::default(),
            stale: AtomicBool::new(true),
            lost: Mutex::default(),
            machine: OnceLock::new(),
        }
    }
    /// The one in a file.
    #[cfg(test)]
    pub fn for_tests(data: PathBuf) -> Lvm {
        let mounts = data.join("volumes");
        Lvm {
            inside: None,
            group: None,
            data,
            mounts,
            promise: 1.0,
            checked: Mutex::new(false),
            changes: RwLock::default(),
            early: Early::default(),
            stale: AtomicBool::new(true),
            lost: Mutex::default(),
            machine: OnceLock::new(),
        }
    }
    /// Is this the pool for a volume of that size?
    pub fn is_for(&self, bytes: u64) -> bool {
        self.inside.as_ref().is_some_and(|i| i.room == Shares::of(bytes))
    }
    /// Runs one of the programs of LVM.
    pub fn lvm(&self, program: &str, args: &[&str]) -> Result<String, String> {
        self.lvm_for(Duration::from_secs(120), program, args)
    }
    fn lvm_for(&self, limit: Duration, program: &str, args: &[&str]) -> Result<String, String> {
        let check = r#"global{thin_check_options=["-q","--auto-repair"]}"#;
        let Some(i) = &self.inside else {
            let config = format!(
                "{check} {}",
                hides(&self.machine().filters, &images(Path::new("/sys/bus/rbd/devices")))
            );
            let r = sys::run_for(limit, program, &[&["--config", &config], args].concat());
            return r.map_err(|e| two_of_one_name(self.group(), e));
        };
        let locks = self.locks();
        fs::create_dir_all(&locks).map_err(|e| format!("{}: {e}", locks.display()))?;
        let config = format!(
            r#"{check} global{{locking_dir="{}" system_id_source="lvmlocal"}} local{{system_id="{SYSTEM}"}} activation{{monitoring=0}} backup{{backup=0 archive=0}}"#,
            locks.display()
        );
        sys::run_for(limit, program, &[&["--devices", &i.device, "--config", &config], args].concat())
    }
    pub fn new(s: &Settings) -> Lvm {
        Lvm {
            inside: None,
            group: s.volume_group.clone(),
            data: s.data.clone(),
            mounts: s.run.join("volumes"),
            promise: s.volumes_promise,
            checked: Mutex::new(false),
            changes: RwLock::default(),
            early: Early::default(),
            stale: AtomicBool::new(true),
            lost: Mutex::default(),
            machine: OnceLock::new(),
        }
    }
    fn group(&self) -> &str {
        self.group.as_deref().unwrap_or(LOOP_GROUP)
    }
    fn device(&self, name: &str) -> String {
        // The name under which the kernel lists mounts. LVM compares exactly this one.
        format!("/dev/mapper/{}-{}", self.group().replace('-', "--"), name.replace('-', "--"))
    }
    fn machine(&self) -> &OfMachine {
        self.machine.get_or_init(|| {
            // Reads only the settings, and no disk.
            let set = |what: &str| {
                let t = sys::run("lvmconfig", &[what]).ok()?;
                Some(t.trim().split_once('=')?.1.trim().to_owned())
            };
            let dir = sys::run("lvmconfig", &["--type", "full", "global/locking_dir"]).ok();
            let dir =
                dir.as_ref().and_then(|t| t.trim().split_once('=')).map(|t| t.1.trim().trim_matches('"'));
            OfMachine {
                filters: [set("devices/filter"), set("devices/global_filter")],
                locks: dir.filter(|d| d.starts_with('/')).unwrap_or("/run/lock/lvm").into(),
            }
        })
    }
    /// The lock that LVM itself takes while it works on this group (`lib/locking/file_locking.c`). Who has it knows that
    /// no command is in the middle of something, ours or that of a person, and that one that was killed is really gone.
    fn no_command_runs(&self) -> Result<fs::File, String> {
        use std::os::unix::fs::MetadataExt;
        let dir = self.locks();
        let at = dir.join(format!("V_{}", self.group()));
        let failed = |e: io::Error| format!("{}: {e}", at.display());
        fs::create_dir_all(&dir).map_err(failed)?;
        for _ in 0..100 {
            let f = fs::File::options().create(true).append(true).read(true).open(&at).map_err(failed)?;
            // LVM deletes the file when it is done, so the lock counts only on the one that is there now.
            if rustix::fs::flock(&f, rustix::fs::FlockOperation::NonBlockingLockExclusive).is_ok()
                && let (Ok(a), Ok(b)) = (f.metadata(), fs::metadata(&at))
                && (a.dev(), a.ino()) == (b.dev(), b.ino())
            {
                return Ok(f);
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        Err(WORKS.into())
    }
    /// Lets go on what a command that was killed has stopped. Until then the program on it hangs. Only with `dmsetup`,
    /// which asks the kernel and reads no disk. Gives the names of those that LVM has to look at again.
    ///
    /// Going on is right whatever that command wanted: a stopped device has lost nothing, and all it does is to hold
    /// writes back. If the command has loaded a new table and not switched to it, that one is thrown away. The one in
    /// use is what everything on the disk was written with, and the new one may be of a change that LVM never wrote
    /// down. If it did, LVM loads it again from its own record afterwards.
    fn wake(&self) -> Result<BTreeSet<String>, String> {
        let look = || {
            let what = "name,uuid,attr";
            let t = sys::run("dmsetup", &["info", "-c", "--noheadings", "--separator", "|", "-o", what])?;
            Ok::<_, String>(stopped(&t, self.group()))
        };
        let mut again = BTreeSet::new();
        let now = look()?;
        if now.is_empty() {
            return Ok(again);
        }
        let names = now.iter().map(|s| s.device.as_str()).collect::<Vec<_>>().join(", ");
        let _lock = self.no_command_runs().map_err(|e| format!("{names} is stopped, and {e}"))?;
        for s in look()? {
            if s.loaded {
                sys::run("dmsetup", &["clear", &s.device])?;
                again.insert(s.volume);
            }
            sys::run("dmsetup", &["resume", "--noudevsync", &s.device])?;
            log!("{}: a command that did not end had stopped it. It goes on", s.device);
        }
        Ok(again)
    }
    /// The same for a command that makes or changes something in the pool. One that was killed in the middle can
    /// leave a volume stopped, and its program hangs. So after an error everything is put right again.
    fn change(&self, program: &str, args: &[&str]) -> Result<String, String> {
        self.prepare()?;
        let r = {
            let _shared = self.changes.read().unwrap();
            self.lvm(program, args)
        };
        if r.is_err() {
            *self.checked.lock().unwrap() = false;
            self.prepare()?; // What it says is wrong with the whole group explains more.
        }
        r
    }
    /// After a cut the pool and LVM can differ by the last step. LVM finishes it with its next command, but not when
    /// the pool still has a device with the number of the snapshot that LVM wants to make: from then on every command
    /// fails, also the one that lets a snapshot go.
    fn heal(&self) -> Result<(), String> {
        let _alone = self.changes.write().unwrap();
        let g = self.group();
        let pool = format!("{}-tpool", self.device(POOL).trim_start_matches("/dev/mapper/"));
        let table = || {
            let what = "lv_name,thin_id,transaction_id,pool_lv";
            // `-a`: a volume that a person has built something on can be hidden, and is known all the same.
            let t = self.lvm("lvs", &["-a", "--noheadings", "--separator", "|", "-o", what, g])?;
            read_devices(&t).ok_or_else(|| format!("lvs: cannot read `{t}`"))
        };
        if table()?.devices.is_empty() {
            return Ok(()); // The kernel does not even have a new pool under this name.
        }
        let message = |m: &str| sys::run("dmsetup", &["message", &pool, "0", m]).map(drop);
        // What the pool has is read before what LVM knows: LVM writes down a new one before the pool makes it.
        let left = || -> Result<Left, String> {
            let t = sys::run("dmsetup", &["status", &pool])?;
            // Start, length, `thin-pool`, and the number of its last step.
            let step = t.split_whitespace().nth(3).and_then(|n| n.parse().ok());
            let step = step.ok_or_else(|| format!("dmsetup: cannot read `{t}`"))?;
            // Read from a frozen copy of its map. One from an agent that was killed is still there.
            let _ = message("release_metadata_snap");
            message("reserve_metadata_snap")?;
            let map = format!("{}_tmeta", self.device(POOL));
            let l = sys::run("thin_ls", &["-m", "--no-headers", "-o", "DEV,TRANSACTION", &map]);
            message("release_metadata_snap")?;
            let l = l?;
            let there = read_pool_devices(&l).ok_or_else(|| format!("thin_ls: cannot read `{l}`"))?;
            Ok(left_over(&table()?, step, &there, self.inside.is_some()))
        };
        let now = left()?;
        for (name, id) in &now.unfinished {
            if let Some(id) = id {
                // The pool deletes nothing that is open. When a machine starts, the system switches the group on by
                // itself, and that command opens this one before it gives up. So no command may be in the middle of
                // its work, and what it has left goes. Nobody has used it: it was never complete.
                let _lock = self.no_command_runs()?;
                let _ = sys::run("dmsetup", &["remove", "--retry", &self.device(name)]);
                message(&format!("delete {id}"))?;
            }
            self.lvm("lvremove", &["--yes", &format!("{g}/{name}")])?;
            log!("{g}: {name} was not finished before a cut, and is dropped");
        }
        let now = left()?;
        for id in now.forgotten {
            message(&format!("delete {id}"))?;
            log!("{g}: device {id} of the pool was not finished before a cut, and is dropped");
        }
        let mut told = self.lost.lock().unwrap();
        if !now.lost.is_empty() && *told != now.lost {
            let ids = now.lost.iter().map(u64::to_string).collect::<Vec<_>>().join(", ");
            log!(
                "ALERT {g}: the pool has volumes that LVM does not know: {ids}. Has somebody restored the group from a \
                 backup? They can hold data, and nothing deletes them. Snapshots can fail until a person has looked"
            );
        }
        *told = now.lost;
        Ok(())
    }
    /// Has LVM a message for the pool written down?
    fn has_message(&self) -> Result<bool, String> {
        let dir = self.mounts.with_file_name("lvm");
        fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        let file = dir.join(format!("{}.vg", self.group()));
        self.lvm("vgcfgbackup", &["-f", &file.to_string_lossy(), self.group()])?;
        let t = fs::read_to_string(&file).map_err(|e| format!("{}: {e}", file.display()))?;
        Ok(messages(&t))
    }
    /// LVM changes a pool in three steps: it writes down the change with a message for the pool, sends the message,
    /// and writes the change down again without it. After a cut the last one can be missing. If the next command is
    /// `lvremove`, LVM 2.03.31 puts its message behind the old one without a new step, sees that the pool already is
    /// at this step, and sends neither (`lib/metadata/thin_manip.c`, `attach_thin_pool_message`;
    /// `libdm/libdm-deptree.c`, `_thin_pool_node_send_messages`). The volume is gone from LVM, and the pool keeps it
    /// and its room for ever. `lvcreate` clears old messages first, so one is made here, of the volume that goes
    /// anyway: nobody uses it.
    fn settle(&self, name: &str) -> Result<(), String> {
        let _alone = self.changes.write().unwrap();
        if !self.stale.load(Ordering::Relaxed) {
            return Ok(());
        }
        let (g, v) = (self.group(), format!("{}/{name}", self.group()));
        self.lvm("lvcreate", &["--yes", "-s", "-k", "y", "-n", CLEARS, &v])?;
        self.lvm("lvremove", &["--yes", &format!("{g}/{CLEARS}")])?;
        self.stale.store(false, Ordering::Relaxed);
        Ok(())
    }
    fn locks(&self) -> PathBuf {
        match self.inside {
            // A lock of its own: a command that hangs with this image stops none for another one.
            Some(_) => self.mounts.with_file_name("lvm").join(self.group()),
            None => self.machine().locks.clone(),
        }
    }
    fn prepare(&self) -> Result<(), String> {
        let mut checked = self.checked.lock().unwrap();
        if *checked {
            return Ok(());
        }
        let g = self.group().to_owned();
        let again = self.wake()?;
        if self.group.is_none() {
            self.loop_file(&g)?;
        }
        self.lvm("vgs", &[&g]).map_err(|e| format!("volume group `{g}`: {e}"))?;
        // Looked at before anything else: LVM refuses to change such a group, but the refused command can still
        // switch the pool on, from whichever of the two disks LVM likes better. If this list cannot be read,
        // `vgchange` below decides, which refuses and switches nothing on.
        let what = "pv_name,pv_uuid,pv_duplicate,vg_name";
        if let Ok(t) = self.lvm("pvs", &["-a", "--noheadings", "--separator", "|", "-o", what])
            && let Some(why) = seen_twice(&t, &g)
        {
            return Err(why);
        }
        // Volumes can be used without it. Only snapshots cannot.
        let heal = || {
            if let Err(e) = self.heal() {
                // Only a person can help if this stays. But when a machine starts, the system still switches the group
                // on, and the next look puts it right.
                let sign = if e == WORKS { "" } else { "ALERT " };
                log!("{sign}{g}: what a cut left in the pool could not be put right: {e}");
            }
        };
        // In a pool that is on, before LVM does anything: `vgchange` would finish a snapshot whose command was killed,
        // now with the program writing, and its content would be of no single moment.
        let was_on = Path::new(&format!("{}-tpool", self.device(POOL))).exists();
        if was_on {
            heal();
        }
        let pool = format!("{g}/{POOL}");
        // An error here is not the same as no pool.
        let all = self.lvm("lvs", &["--noheadings", "-o", "lv_name", &g])?;
        let has_pool = all.split_whitespace().any(|n| n == POOL);
        let switch = |program: &str, what: &str| {
            self.lvm(program, &["-ay", what]).map_err(|e| match e.contains("Manual repair") {
                true => format!(
                    "the map of its pool is damaged. Only a person can repair it, because that can lose data: `man \
                     lvmthin`, \"Metadata check and repair\". Nothing was changed: {e}"
                ),
                false => e,
            })
        };
        // The pool alone comes first, so that `heal` sees it before its volumes. A volume that LVM has written down, and
        // that the pool had not made when the power went, makes `vgchange` give up, and then none of the others is there.
        let on = || {
            if has_pool {
                switch("lvchange", &pool)?;
                if !was_on {
                    heal();
                }
            }
            switch("vgchange", &g)
        };
        if let Err(why) = on() {
            if why.contains("on duplicate devices") {
                return Err(why); // It names them.
            }
            // Killed in the middle, it leaves the parts of the pool active without the pool, and refuses from
            // then on. LVM switches off only parts that nobody uses.
            let (meta, data) = (format!("{g}/{POOL}_tmeta"), format!("{g}/{POOL}_tdata"));
            self.lvm("lvchange", &["-an", &meta, &data]).map_err(|_| why)?;
            log!("{g}: the pool was only half active");
            on()?;
        }
        if self.inside.is_none() && !has_pool {
            let free =
                self.lvm("vgs", &["--noheadings", "--units", "b", "--nosuffix", "-o", "vg_free", &g])?;
            let free: u64 = free.trim().parse().map_err(|_| "vgs gave no size".to_owned())?;
            // The rest stays free for the pool's metadata and its spare.
            let size = format!("{}b", free / 100 * 95 / (4 << 20) * (4 << 20));
            self.lvm("lvcreate", &["--yes", "--type", "thin-pool", "-L", &size, "-n", POOL, &g])?;
        }
        // One that `settle` had made when the cut came. Before it was made, everything older was cleared, so the only
        // message that can be written down now is its own, and that one LVM clears before it removes it.
        if self.lvm("lvs", &[&format!("{g}/{CLEARS}")]).is_ok() {
            self.lvm("lvremove", &["--yes", &format!("{g}/{CLEARS}")])?;
        }
        let stale = self.has_message().unwrap_or_else(|e| {
            log!(
                "{g}: cannot see whether a change was finished, so the next removal takes the long way: {e}"
            );
            true
        });
        self.stale.store(stale, Ordering::Relaxed);
        for v in again {
            if let Err(e) = self.lvm("lvchange", &["--refresh", &format!("{g}/{v}")]) {
                log!("{g}/{v} goes on as it was before a change that did not end: {e}");
            }
        }
        *checked = true;
        Ok(())
    }
    /// Makes the group and the pool in an image that is new. Nothing is in it yet.
    pub fn begin(&self) -> Result<(), String> {
        let (Some(i), g) = (&self.inside, self.group()) else { return Err("only for an image".into()) };
        self.lvm("vgcreate", &["--setautoactivation", "n", "--physicalextentsize", "4m", g, &i.device])?;
        let (pool, map) = (format!("{}b", i.room.pool), format!("{}b", i.room.map));
        let size = ["-L", &pool, "--poolmetadatasize", &map, "-n", POOL, g];
        self.lvm("lvcreate", &[&["--yes", "--type", "thin-pool"], &size[..]].concat()).map(drop)
    }
    /// Brings the pool and the volume to the size that they should have. Each step looks at what is there, so it goes on
    /// after a stop between any two of them. The device below has grown before.
    pub fn grow_inside(&self) -> Result<(), String> {
        let (Some(i), g) = (&self.inside, self.group()) else { return Err("only for an image".into()) };
        self.prepare()?;
        let all = ["--noheadings", "--units", "b", "--nosuffix", "-a", "-o", "lv_name,lv_size", g];
        let out = self.lvm("lvs", &all)?;
        let size = |name: &str| {
            let of = |l: &str| l.trim().trim_start_matches('[').replace(']', "");
            let mut l = out.lines().map(of).filter_map(|l| {
                let (n, b) = l.split_once(char::is_whitespace)?;
                (n == name).then(|| b.trim().parse::<u64>().ok())?
            });
            l.next().ok_or_else(|| format!("lvs: no {name} in `{out}`"))
        };
        let pool = format!("{g}/{POOL}");
        let (data, map) = (size(POOL)? < i.room.pool, size(&format!("{POOL}_tmeta"))? < i.room.map);
        if data || map {
            self.lvm("pvresize", &[&i.device])?;
        }
        // The map first: it has to know the blocks that come.
        if map {
            self.lvm("lvextend", &["--poolmetadatasize", &format!("{}b", i.room.map), &pool])?;
        }
        if data {
            self.lvm("lvextend", &["-L", &format!("{}b", i.room.pool), &pool])?;
        }
        for (name, bytes) in self.list()?.iter().filter(|v| v.0.starts_with("vol-")) {
            if *bytes < i.room.volume {
                self.grow(name, i.room.volume, None)?;
                log!("{g}: the volume is now {} bytes", i.room.volume);
            }
        }
        Ok(())
    }
    /// Names of all volumes and snapshots in our pool, also of those that nobody knows any more. An error when it cannot be
    /// read: that is not the same as none.
    pub fn everything(&self) -> Result<Vec<String>, String> {
        let (g, file) = (self.group(), self.data.join("volumes.img"));
        if self.group.is_none() && (!file.exists() || self.data.join(EMPTY).exists()) {
            return Ok(vec![]);
        }
        let groups = self.lvm("vgs", &["--noheadings", "-o", "vg_name"])?;
        if !groups.split_whitespace().any(|x| x == g) {
            return Err(match self.group {
                Some(_) => format!("the volume group `{g}` from node.yaml is not there. Is a disk missing?"),
                None => format!(
                    "{} is there and not in use, so nobody can see what is in it: systemctl start kermanich-node",
                    file.display()
                ),
            });
        }
        let what = "lv_name,pool_lv";
        Ok(in_pool(&self.lvm("lvs", &["--noheadings", "--separator", "|", "-o", what, g])?))
    }
    /// Removes the file that was used as a disk. A group that a person has made stays, with our empty pool. `volumes`:
    /// an approver has signed that they go too.
    pub fn take_down(&self, volumes: bool) -> Result<(), String> {
        let all = self.everything()?;
        if !all.is_empty() && !volumes {
            return Err(format!("there are still volumes: {}", all.join(", ")));
        }
        for v in &all {
            luks::lock(v)?;
            self.lvm("lvremove", &["--yes", &format!("{}/{v}", self.group())])?;
            log!("{}: the volume {v} is removed", self.group());
        }
        let (g, file, empty) = (self.group(), self.data.join("volumes.img"), self.data.join(EMPTY));
        if self.group.is_some() {
            log!("the volume group `{g}` stays. An empty pool of ours may be in it: lvremove {g}/{POOL}");
            return Ok(());
        }
        if !file.exists() {
            return Ok(());
        }
        // From here on nobody can look into it any more, and whoever goes on after a cut has to know.
        fs::write(&empty, "").map_err(|e| format!("{}: {e}", empty.display()))?;
        if self.lvm("vgs", &["--noheadings", "-o", "vg_name"])?.split_whitespace().any(|x| x == g) {
            self.lvm("vgchange", &["-an", g])?;
        }
        sys::release(&file)?;
        fs::remove_file(&file)
            .and_then(|()| fs::remove_file(&empty))
            .map_err(|e| format!("{}: {e}", file.display()))
    }
    fn loop_file(&self, g: &str) -> Result<(), String> {
        let file = self.data.join("volumes.img");
        let path = file.to_string_lossy().into_owned();
        let new = !file.exists();
        if new {
            log!("no volumeGroup in node.yaml: volumes live in {path}, which is meant for `dev` only");
            // Its blocks are taken as volumes fill up, and that must not end with a full disk for the store.
            let bytes = (sys::disk(&self.data).0 / 3 * 2).min(LOOP_BYTES) >> 20 << 20;
            let f = fs::File::create(&file).map_err(|e| format!("{path}: {e}"))?;
            f.set_len(bytes).and_then(|()| f.sync_all()).map_err(|e| format!("{path}: {e}"))?;
        }
        let device = sys::loop_device(&file)?;
        // Only a file that has just been made, or that never got a group, is formatted.
        if self.lvm("pvs", &[&device]).is_err() {
            let empty = sys::run("blkid", &["-p", &device]).is_err();
            if !empty {
                return Err(format!("{path} holds something that is not ours"));
            }
            self.lvm("vgcreate", &[g, &device])?;
        }
        Ok(())
    }
    /// Lets the file system use the whole volume. Only while mounted, where it is safe at any time;
    /// otherwise the next mount does it.
    fn fill(&self, name: &str) -> Result<(), String> {
        match sys::mounts_below(&self.at(name)).map_err(|e| e.to_string())?.is_empty() {
            true => Ok(()),
            false => sys::run_for(sys::LONG, "resize2fs", &[&self.inner(name)]).map(drop),
        }
    }
    /// The device with the file system: the open one, or the volume itself.
    fn inner(&self, name: &str) -> String {
        // The open device with the name of an image is what the pool lies on, and not what is in the volume.
        let open = if self.inside.is_some() { None } else { luks::open_device(name) };
        open.unwrap_or_else(|| self.device(name))
    }
    fn unlock(&self, name: &str, key: &Hidden) -> Result<(), String> {
        luks::unlock(&self.device(name), name, key)
    }
    /// Room for a new `name`: what an attempt before left behind goes.
    fn part(&self, name: &str) -> Result<String, String> {
        let part = format!("part-{name}");
        if self.list()?.contains_key(&part) {
            // From an agent that ended while it was filled.
            sys::unmount_below(&self.at(&part)).map_err(|e| e.to_string())?;
            if self.inside.is_none() {
                luks::lock(&part)?;
            }
            self.change("lvremove", &["--yes", &format!("{}/{part}", self.group())])?;
        }
        Ok(part)
    }
    /// Encryption and file system of a new disk. It is open afterwards.
    fn begin_files(
        &self,
        part: &str,
        name: &str,
        filesystem: &str,
        key: Option<&Hidden>,
    ) -> Result<(), String> {
        if let Some(k) = key {
            luks::format(&self.device(part), name, k)?;
            self.unlock(part, k)?;
        }
        sys::run_for(sys::LONG, &format!("mkfs.{filesystem}"), &["-q", "-m", "0", &self.inner(part)])
            .map(drop)
    }
    /// A new disk with everything in it, still under the name of one that is being made.
    fn filled(
        &self,
        name: &str,
        bytes: u64,
        filesystem: &str,
        key: Option<&Hidden>,
        fill: Fill<'_>,
    ) -> Result<String, String> {
        let g = self.group().to_owned();
        let part = self.part(name)?;
        let pool = format!("{g}/{POOL}");
        self.change("lvcreate", &["--yes", "-V", &format!("{bytes}b"), "--thinpool", &pool, "-n", &part])?;
        self.begin_files(&part, name, filesystem, key)?;
        if let Some(fill) = fill {
            let at = self.at(&part);
            fs::create_dir_all(&at).map_err(|e| e.to_string())?;
            luks::mount(&self.inner(&part), filesystem, &at)?;
            let r = fill(&at);
            // Also after a failure. This writes everything to the disk.
            sys::unmount_below(&at).map_err(|e| e.to_string())?;
            let _ = fs::remove_dir(&at);
            r?;
        }
        Ok(part)
    }
    /// Encryption and file system of a new disk, and at last its name.
    fn format(&self, part: &str, name: &str, filesystem: &str, key: Option<&Hidden>) -> Result<(), String> {
        self.begin_files(part, name, filesystem, key)?;
        luks::lock(part)?;
        self.rename(part, name)
    }
    /// `part` was made from another disk and gets a key of its own. The same key twice: it stays.
    fn new_key(&self, part: &str, name: &str, keys: Option<(&Hidden, &Hidden)>) -> Result<(), String> {
        self.lvm("lvchange", &["-ay", "-K", &format!("{}/{part}", self.group())])?;
        match (keys, luks::content(&self.device(part))?) {
            (Some((old, new)), Content::Luks) if old.reveal() == new.reveal() => Ok(()),
            (Some((old, new)), Content::Luks) => luks::change_key(&self.device(part), name, old, new),
            (None, Content::FileSystem(_)) => Ok(()),
            (_, c) => Err(format!("the disk that it begins with holds {c:?}, and that was not expected")),
        }
    }
    /// Nothing can write to it any more, and it is switched off.
    fn only_read(&self, name: &str) -> Result<(), String> {
        let v = format!("{}/{name}", self.group());
        if self.read_said()?.iter().any(|s| s.name == name && !s.read_only) {
            self.change("lvchange", &["-pr", &v])?;
        }
        self.lvm("lvchange", &["-an", &v]).map(drop)
    }
    fn widen(&self, name: &str, key: Option<&Hidden>) -> Result<(), String> {
        key.map_or(Ok(()), |k| luks::widen(name, k))
    }
    fn at(&self, name: &str) -> PathBuf {
        self.mounts.join(name)
    }
}
impl Disks for Lvm {
    fn pool(&self) -> Result<Pool, String> {
        self.prepare()?;
        let what = "lv_name,lv_size,data_percent,metadata_percent,pool_lv";
        let g = self.group();
        let t = self
            .lvm("lvs", &["--noheadings", "--units", "b", "--nosuffix", "--separator", "|", "-o", what, g])?;
        read_pool(&t, self.promise).ok_or_else(|| format!("lvs: cannot read `{t}`"))
    }
    fn list(&self) -> Result<BTreeMap<String, u64>, String> {
        self.prepare()?;
        let out = self.lvm(
            "lvs",
            &["--noheadings", "--units", "b", "--nosuffix", "-o", "lv_name,lv_size", self.group()],
        )?;
        let row = |l: &str| {
            let mut it = l.split_whitespace();
            Some((it.next()?.to_owned(), it.next()?.parse().ok()?))
        };
        out.lines().map(|l| row(l).ok_or_else(|| format!("lvs: cannot read `{l}`"))).collect()
    }
    fn create(
        &self,
        name: &str,
        bytes: u64,
        filesystem: &str,
        key: Option<&Hidden>,
        fill: Fill<'_>,
    ) -> Result<(), String> {
        let part = self.filled(name, bytes, filesystem, key, fill)?;
        luks::lock(&part)?;
        self.rename(&part, name)
    }
    fn trial(
        &self,
        name: &str,
        bytes: u64,
        filesystem: &str,
        key: Option<&Hidden>,
        fill: Fill<'_>,
    ) -> Result<(), String> {
        let r = self.filled(name, bytes, filesystem, key, fill);
        self.end_trial(name)?;
        r.map(drop)
    }
    fn end_trial(&self, name: &str) -> Result<(), String> {
        self.part(name).map(drop)
    }
    fn said(&self) -> Result<Vec<Said>, String> {
        self.read_said()
    }
    fn capture(&self, from: &str, name: &str, keys: Option<(&Hidden, &Hidden)>) -> Result<(), String> {
        let part = self.part(name)?;
        let v = format!("{}/{from}", self.group());
        self.change("lvcreate", &["--yes", "-s", "-k", "y", "-n", &part, &v])?;
        self.new_key(&part, name, keys)?;
        self.only_read(&part)?;
        self.rename(&part, name)
    }
    fn copy(&self, from: &str, mark: &Mark, keys: Option<(&Hidden, &Hidden)>) -> Result<(), String> {
        let (part, name) = (self.begin_copy(mark, copies::Of::Disk(from))?, copies::copy(mark));
        self.new_key(&part, &name, keys)?;
        self.rename(&part, &name)
    }
    fn create_marked(
        &self,
        mark: &Mark,
        bytes: u64,
        filesystem: &str,
        key: Option<&Hidden>,
    ) -> Result<(), String> {
        let part = self.begin_copy(mark, copies::Of::Nothing(bytes))?;
        self.format(&part, &copies::copy(mark), filesystem, key)
    }
    fn to_base(&self, mark: &Mark) -> Result<(), String> {
        let name = copies::copy(mark);
        self.only_read(&name)?;
        self.rename(&name, &copies::base(&mark.volume))
    }
    fn unmark(&self, name: &str, mark: &Mark) -> Result<(), String> {
        self.change("lvchange", &["--deltag", &mark.tag(), &format!("{}/{name}", self.group())]).map(drop)
    }
    fn remove_marked(&self, name: &str, mark: &str, origin: &str) -> Result<(), String> {
        self.remove_if(name, mark, origin)
    }
    fn grow(&self, name: &str, bytes: u64, key: Option<&Hidden>) -> Result<(), String> {
        let (size, v) = (format!("{bytes}b"), format!("{}/{name}", self.group()));
        self.change("lvextend", &["-L", &size, &v])?;
        self.widen(name, key)?;
        self.fill(name)
    }
    fn rename(&self, from: &str, to: &str) -> Result<(), String> {
        self.change("lvrename", &[self.group(), from, to]).map(drop)
    }
    /// LVM stops the volume below for the moment. The file system on LUKS does not know of that, so everything
    /// that programs have written goes to the disk first, and the rest is as after a power cut: ext4 repairs
    /// it from its journal.
    fn snapshot(&self, name: &str, snapshot: &str) -> Result<(), String> {
        let at = self.at(name);
        if !sys::mounts_below(&at).map_err(|e| e.to_string())?.is_empty() {
            let d = fs::File::open(&at).map_err(|e| e.to_string())?;
            rustix::fs::syncfs(d).map_err(|e| format!("what was written does not get to the disk: {e}"))?;
        }
        // Not switched on, now or when the machine starts, before somebody needs it.
        let v = format!("{}/{name}", self.group());
        self.change("lvcreate", &["--yes", "-s", "-k", "y", "-n", snapshot, &v]).map(drop)
    }
    fn show(&self, snapshot: &str, filesystem: &str, key: Option<&Hidden>) -> Result<PathBuf, String> {
        let at = self.at(snapshot);
        fs::create_dir_all(&at).map_err(|e| e.to_string())?;
        self.lvm("lvchange", &["-ay", "-K", &format!("{}/{snapshot}", self.group())])?;
        match (key, luks::content(&self.device(snapshot))?) {
            (Some(k), Content::Luks) => self.unlock(snapshot, k)?,
            (None, Content::FileSystem(t)) if t == filesystem => {}
            (_, c) => return Err(format!("the snapshot holds {c:?}, and that was not expected")),
        }
        luks::mount_to_read(&self.inner(snapshot), filesystem, &at)?;
        Ok(at)
    }
    fn elsewhere(&self, name: &str) -> Result<Option<String>, String> {
        if self.inside.is_some() {
            return Ok(None); // It sees no other disk.
        }
        let all = self.lvm("lvs", &["--noheadings", "--separator", "|", "-o", "vg_name,vg_uuid,lv_name"])?;
        Ok(in_another(&all, self.group(), name))
    }
    fn read(&self, snapshot: &str) -> Result<String, String> {
        self.lvm("lvchange", &["-ay", "-K", &format!("{}/{snapshot}", self.group())])?;
        Ok(self.device(snapshot))
    }
    fn let_be(&self, snapshot: &str) -> Result<(), String> {
        self.lvm("lvchange", &["-an", &format!("{}/{snapshot}", self.group())]).map(drop)
    }
    fn fill_from(
        &self,
        name: &str,
        bytes: u64,
        source: &str,
        go_on: &dyn Fn() -> Result<(), String>,
    ) -> Result<(), String> {
        let (g, part) = (self.group(), self.part(name)?);
        let pool = format!("{g}/{POOL}");
        self.change("lvcreate", &["--yes", "-V", &format!("{bytes}b"), "--thinpool", &pool, "-n", &part])?;
        copy(source, &self.device(&part), go_on)?;
        self.rename(&part, name)
    }
    fn restore(&self, snapshot: &str, name: &str, keys: Option<(&Hidden, &Hidden)>) -> Result<(), String> {
        let part = self.part(name)?;
        let v = format!("{}/{snapshot}", self.group());
        self.change("lvcreate", &["--yes", "-s", "-k", "n", "-n", &part, &v])?;
        self.new_key(&part, name, keys)?;
        self.rename(&part, name)
    }
    fn remove(&self, name: &str) -> Result<(), String> {
        self.prepare()?;
        if self.stale.load(Ordering::Relaxed)
            && let Err(e) = self.settle(name)
        {
            *self.checked.lock().unwrap() = false;
            return Err(e);
        }
        self.change("lvremove", &["--yes", &format!("{}/{name}", self.group())]).map(drop)
    }
    fn mount(&self, name: &str, filesystem: &str, key: Option<&Hidden>) -> Result<PathBuf, String> {
        let at = self.at(name);
        fs::create_dir_all(&at).map_err(|e| e.to_string())?;
        if sys::mounts_below(&at).map_err(|e| e.to_string())?.is_empty() {
            // `-K`: thin volumes are otherwise left out when the group is switched on.
            self.lvm("lvchange", &["-ay", "-K", &format!("{}/{name}", self.group())])?;
            match (key, luks::content(&self.device(name))?) {
                (Some(k), Content::Luks) => {
                    self.unlock(name, k)?;
                    // It grew, and we were killed before the open one was told.
                    self.widen(name, Some(k))?;
                }
                (None, Content::FileSystem(t)) if t == filesystem => {}
                (k, c) => {
                    let should = if k.is_some() { "LUKS".into() } else { format!("a plain {filesystem}") };
                    return Err(format!(
                        "there should be {should} on it, and there is {c:?}. It is left as it is"
                    ));
                }
            }
            let device = self.inner(name);
            luks::mount(&device, filesystem, &at)?;
            self.fill(name)?;
        }
        Ok(at)
    }
    fn unmount(&self, name: &str) -> Result<(), String> {
        let at = self.at(name);
        sys::unmount_below(&at).map_err(|e| e.to_string())?;
        let _ = fs::remove_dir(&at);
        if self.inside.is_some() {
            return Ok(()); // The rest goes with the image.
        }
        luks::lock(name)?;
        if Path::new(&self.device(name)).exists() {
            self.lvm("lvchange", &["-an", &format!("{}/{name}", self.group())])?;
        }
        Ok(())
    }
}
impl Trim for Lvm {
    /// A child does it, because the kernel ends a trim only when its program is killed. It gets what is left of disk
    /// and CPU.
    fn trim(&self, name: &str, from: u64, bytes: u64) -> Result<Step, String> {
        use std::os::unix::fs::MetadataExt;
        let at = self.at(name);
        // `fstrim` would take whatever lies below the folder, here the disk of the machine.
        if sys::mounts_below(&at).map_err(|e| e.to_string())?.is_empty() {
            return Err("it is not mounted".into());
        }
        if self.changes.try_write().is_err() {
            return Ok(Step::Busy); // A command makes or removes something in the pool.
        }
        // On a device that is stopped it would hang, and could not even be killed.
        let what = "name,uuid,attr";
        let t = sys::run("dmsetup", &["info", "-c", "--noheadings", "--separator", "|", "-o", what])?;
        if stopped(&t, self.group()).iter().any(|s| s.volume == name || s.volume == POOL) {
            return Ok(Step::Busy);
        }
        let m = fs::metadata(&at).map_err(|e| e.to_string())?;
        let (major, minor) = (rustix::fs::major(m.dev()), rustix::fs::minor(m.dev()));
        let size = format!("/sys/dev/block/{major}:{minor}/size");
        let size: u64 = fs::read_to_string(&size)
            .ok()
            .and_then(|t| t.trim().parse().ok())
            .ok_or_else(|| format!("{size} cannot be read"))?;
        if from >= size * 512 {
            return Ok(Step::End);
        }
        let (from, bytes, at) = (from.to_string(), bytes.to_string(), at.to_string_lossy().into_owned());
        let gently = ["-c", "3", "nice", "-n", "19", "fstrim"];
        sys::run_for(
            crate::trim::HANGS,
            "ionice",
            &[&gently[..], &["--offset", &from, "--length", &bytes, &at]].concat(),
        )
        .map(|_| Step::More)
        .map_err(|e| match e.contains("not supported") {
            true => "what lies below takes no word about free blocks (`lvs -o discards`)".into(),
            false => e,
        })
    }
    fn taken(&self, name: &str) -> Result<Room, String> {
        let of = |n: &str| self.device(n).trim_start_matches("/dev/mapper/").to_owned();
        let (volume, pool) = (of(name), format!("{}-tpool", of(POOL)));
        let ask = |what: &str, n: &str| sys::run("dmsetup", &[what, n]);
        read_room(&ask("status", &volume)?, &ask("status", &pool)?, &ask("table", &pool)?)
            .ok_or_else(|| format!("dmsetup: cannot read what {volume} takes"))
    }
    fn early(&self) -> &Early {
        &self.early
    }
}
/// `dmsetup status` of a thin volume and of its pool, and `dmsetup table` of the pool
/// (`Documentation/admin-guide/device-mapper/thin-provisioning.rst`).
fn read_room(volume: &str, pool: &str, table: &str) -> Option<Room> {
    let word = |t: &str, kind: &str, n: usize| {
        let w: Vec<&str> = t.split_whitespace().collect();
        (w.get(2) == Some(&kind)).then(|| w.get(n).map(|w| (*w).to_owned()))?
    };
    // Mapped sectors. Blocks in use of all blocks, and sectors in one of them.
    let mapped: u64 = word(volume, "thin", 3)?.parse().ok()?;
    let used: u64 = word(pool, "thin-pool", 5)?.split_once('/')?.0.parse().ok()?;
    let block: u64 = word(table, "thin-pool", 5)?.parse().ok()?;
    Some(Room { volume: mapped * 512, pool: used * block * 512 })
}

/// The devices of our images of Ceph that are mapped here. An image of a person can be a disk of LVM.
fn images(mapped: &Path) -> Vec<String> {
    let all = fs::read_dir(mapped).into_iter().flatten().flatten();
    let ours = all.filter(|e| {
        let name = fs::read_to_string(e.path().join("name")).unwrap_or_default();
        name.trim().strip_prefix("vol-").is_some_and(|id| Id::parse(id).is_some())
    });
    let mut out: Vec<_> = ours.map(|e| format!("/dev/rbd{}", e.file_name().to_string_lossy())).collect();
    out.sort();
    out
}
/// Copies a device. Parts with nothing in them are left out, because the target is new and reads as zeros there.
fn copy(from: &str, to: &str, go_on: &dyn Fn() -> Result<(), String>) -> Result<(), String> {
    use io::{Read, Write};
    let cannot = |what: &str, e: io::Error| format!("{what}: {e}");
    let mut from_ = fs::File::open(from).map_err(|e| cannot(from, e))?;
    let mut to_ = fs::OpenOptions::new().write(true).open(to).map_err(|e| cannot(to, e))?;
    let (mut b, mut at, mut asked) = (vec![0; 1 << 20], 0u64, std::time::Instant::now());
    loop {
        let mut n = 0;
        while n < b.len() {
            match from_.read(&mut b[n..]).map_err(|e| cannot(from, e))? {
                0 => break,
                more => n += more,
            }
        }
        if n == 0 {
            return to_.sync_all().map_err(|e| cannot(to, e));
        }
        if b[..n].iter().any(|x| *x != 0) {
            io::Seek::seek(&mut to_, io::SeekFrom::Start(at)).map_err(|e| cannot(to, e))?;
            to_.write_all(&b[..n]).map_err(|e| cannot(to, e))?;
        }
        at += n as u64;
        if asked.elapsed() > Duration::from_secs(1) {
            go_on()?;
            asked = std::time::Instant::now();
        }
    }
}
/// Something of ours that holds back all writes.
#[derive(Debug, PartialEq, Eq)]
struct Stopped {
    device: String,
    /// Its name in LVM.
    volume: String,
    /// It has a new table that is not in use.
    loaded: bool,
}
/// Reads name, ID and state of all devices from `dmsetup`. The pool comes first, because the volumes lie on it.
///
/// Only what we make in the group: it can belong to a person as well, who may have stopped something on purpose. A
/// device that never had a table in use is a new one, and nothing hangs on it.
fn stopped(info: &str, group: &str) -> Vec<Stopped> {
    let group = format!("{}-", group.replace('-', "--"));
    let mut out = vec![];
    for l in info.lines() {
        let w: Vec<&str> = l.split('|').map(str::trim).collect();
        let [device, id, state] = w[..] else { continue };
        let Some(name) = device.strip_prefix(&group).filter(|_| id.starts_with("LVM-")) else { continue };
        let at = match name {
            "pool_tmeta" | "pool_tdata" => 0,
            "pool-tpool" => 1,
            "pool" => 2,
            n if ["vol--", "part--", "snap--", "trash--"].iter().any(|p| n.starts_with(p)) => 3,
            _ => continue,
        };
        if state.starts_with('L') && state.contains('s') {
            let volume = if at < 3 { POOL.into() } else { name.replace("--", "-") };
            out.push((at, Stopped { device: device.into(), volume, loaded: state.contains('I') }));
        }
    }
    out.sort_by_key(|s| s.0);
    out.into_iter().map(|s| s.1).collect()
}
/// A setting that hides from LVM the open LUKS devices of our volumes, by exactly the names that we give, our images, and
/// what lies in them. A group of a person that lies on LUKS has another name and is found as before. In `[…]` the `-` has
/// to come first: at the end LVM takes `-]` for a range, and then no command works at all.
///
/// LVM has two lists, and a disk has to pass both. What a person has set stays, so ours takes the place of the one that is
/// not in use. It only refuses: with nothing that accepts, LVM leaves out a disk if any of its names is refused
/// (`lib/filters/filter-regex.c`). If both are in use, ours comes first in one of them, and then a rule of the person that
/// accepts the disk under another name still wins. (`--devices` is no way: it switches both lists off.)
fn hides(theirs: &[Option<String>; 2], images: &[String]) -> String {
    let mut ours =
        r#""r!^/dev/mapper/kermanich-(part-)?((vol|snap|cap)-[-0-9a-z]+|copy-[0-9a-z]+-[0-9]+)$!","r!^/dev/mapper/kermanich--vol--!""#.to_owned();
    for i in images {
        ours += &format!(r#","r!^{i}$!""#);
    }
    match (&theirs[0], &theirs[1]) {
        (None, _) => format!("devices{{filter=[{ours}]}}"),
        (Some(_), None) => format!("devices{{global_filter=[{ours}]}}"),
        (Some(f), Some(_)) => {
            let theirs = f.trim_start_matches('[').trim_end_matches(']').to_owned();
            format!("devices{{filter=[{ours},{theirs}]}}")
        }
    }
}
/// The same LVM label on two disks: two ways to one disk, or a copy of it. Which one is right, only a person knows.
fn seen_twice(pvs: &str, group: &str) -> Option<String> {
    let mut seen: BTreeMap<&str, (Vec<&str>, bool)> = BTreeMap::new();
    for l in pvs.lines() {
        let w: Vec<&str> = l.split('|').map(str::trim).collect();
        let [device, label, _, of] = w[..] else { continue };
        if !label.is_empty() {
            let s = seen.entry(label).or_default();
            s.0.push(device);
            s.1 |= of == group;
        }
    }
    let (label, (devices, _)) = seen.into_iter().find(|(_, (d, ours))| *ours && d.len() > 1)?;
    Some(format!(
        "volume group `{group}`: {} are the same disk for LVM (label {label}). Either they are two ways to one disk, \
         or one is a copy of the other, and with the wrong one data would be lost. Nothing was changed or switched on. \
         Take the wrong one away, or hide it from LVM with `global_filter` in /etc/lvm/lvm.conf",
        devices.iter().map(|d| format!("`{d}`")).collect::<Vec<_>>().join(" and ")
    ))
}
/// A volume or a snapshot in the pool, as LVM knows it.
#[derive(Debug)]
struct Device {
    name: String,
    /// Its number in the pool.
    id: u64,
    /// The step of the pool that makes it.
    step: u64,
}
#[derive(Debug, Default)]
struct Devices {
    /// The step that the pool should have.
    step: u64,
    devices: Vec<Device>,
}
fn read_devices(lvs: &str) -> Option<Devices> {
    let mut out = Devices::default();
    let mut found = false;
    for l in lvs.lines() {
        let w: Vec<&str> = l.split('|').map(str::trim).collect();
        let [name, id, step, pool] = w[..] else { return None };
        if name == POOL {
            (out.step, found) = (step.parse().ok()?, true);
        } else if pool == POOL {
            out.devices.push(Device { name: name.into(), id: id.parse().ok()?, step: step.parse().ok()? });
        }
    }
    found.then_some(out)
}
/// Makes LVM clear what it had written down for the pool. Never a volume of somebody.
const CLEARS: &str = "snap-clears";
/// `group`: as LVM writes it down (`lib/thin/thin.c`, `_thin_pool_text_export`).
fn messages(group: &str) -> bool {
    let begins = |l: &str| l.strip_prefix("message").and_then(|l| l.strip_suffix(" {")).map(str::to_owned);
    group.lines().filter_map(|l| begins(l.trim())).any(|n| n.parse::<u32>().is_ok())
}
/// What a cut has left.
#[derive(Debug, Default, PartialEq, Eq)]
struct Left {
    /// LVM still has to make these. With the number of a device that has to go first, because it is in the way.
    unfinished: Vec<(String, Option<u64>)>,
    /// Devices of the pool that LVM does not know, and that no command has finished.
    forgotten: Vec<u64>,
    /// Finished ones that LVM does not know. Nobody can say from here what is in them.
    lost: Vec<u64>,
}
/// A device in the pool: its number, and the step of the pool in which it was made.
type Made = (u64, u64);
fn read_pool_devices(thin_ls: &str) -> Option<Vec<Made>> {
    let row = |l: &str| {
        let mut w = l.split_whitespace().map(|n| n.parse().ok());
        Some((w.next()??, w.next()??))
    };
    thin_ls.lines().filter(|l| !l.trim().is_empty()).map(row).collect()
}
/// LVM and the pool count their steps. LVM makes a device and then moves the pool to the next step, so a device of the
/// step in which the pool still is was never finished, and was never anybody's volume (`lib/metadata/lv_manip.c`,
/// `_lv_create_an_lv`; the kernel writes the step into each device, `drivers/md/dm-thin-metadata.c`). Only such a one is
/// dropped. An older one that LVM does not know was once a volume. A cut in a removal does not leave one, see `settle`, so
/// somebody has restored the group from a backup and made the steps agree by hand, as the guides for repairs say. Or
/// somebody has run `lvremove` by hand right after a cut. It stays, whatever it costs.
///
/// If the steps differ by more than LVM being one ahead, nothing is touched.
///
/// `all`: in an image nobody else has anything, so there a lower number goes as well, because it would keep its room.
fn left_over(lvm: &Devices, pool_step: u64, pool: &[Made], all: bool) -> Left {
    let mut out = Left::default();
    if lvm.step == pool_step + 1 {
        // A volume has another name only after it was complete.
        let begun = |n: &str| n.starts_with("snap-") || n.starts_with("part-");
        for d in lvm.devices.iter().filter(|d| d.step == pool_step && begun(&d.name)) {
            // With an older step it is another device that has the same number by accident.
            out.unfinished.push((d.name.clone(), Some(d.id).filter(|id| pool.contains(&(*id, pool_step)))));
        }
    } else if lvm.step == pool_step
        && let Some(last) = lvm.devices.iter().map(|d| d.id).max()
    {
        let known = |id: &u64| lvm.devices.iter().any(|d| d.id == *id);
        let all = all && lvm.devices.iter().any(|d| d.name.starts_with("vol-"));
        let strange = pool.iter().filter(|(id, _)| *id > last || all && !known(id));
        let (new, old): (Vec<Made>, Vec<Made>) = strange.partition(|(_, made)| *made == pool_step);
        out.forgotten = new.into_iter().map(|d| d.0).collect();
        out.lost = old.into_iter().map(|d| d.0).collect();
    }
    out
}
fn read_pool(lvs: &str, promise: f64) -> Option<Pool> {
    let mut p = Pool::default();
    // Bytes in the pool, and in all volumes together. `None`: LVM does not say it of one that is switched off.
    let (mut whole, mut own, mut snapshots, mut copies) = (0.0, Some(0.0), false, false);
    for l in lvs.lines() {
        let w: Vec<&str> = l.split('|').map(str::trim).collect();
        let [name, size, data, meta, pool] = w[..] else { return None };
        let size: u64 = size.parse().ok()?;
        if name == POOL {
            p.bytes = (size as f64 * promise) as u64;
            p.used = data.parse::<f64>().ok()?.max(meta.parse().ok()?).ceil() as u8;
            whole = data.parse::<f64>().ok()? / 100.0 * size as f64;
        } else if pool == POOL && !name.starts_with("snap-") {
            // Snapshots are left out: they go when the room is needed. Copies for tests share most of theirs.
            let copy = name.starts_with("copy-") || name.starts_with("base-");
            p.promised += if copy { kermanich_proto::disk::share(size) } else { size };
            copies |= copy;
            own = own.zip(data.parse::<f64>().ok()).map(|(all, part)| all + part / 100.0 * size as f64);
        } else if pool == POOL {
            snapshots = true;
        }
    }
    // What two copies share is counted for both, so with copies nobody can say what snapshots hold.
    p.held = own.filter(|_| snapshots && !copies).map(|o| (whole - o).max(0.0) as u64);
    (p.bytes > 0).then_some(p)
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use crate::luks::usable;

    /// Makes the state after a cut in which LVM has written down a new `part`, and the pool has not made it. For tests
    /// with a real LVM. The group has to be switched off afterwards.
    pub fn half_made(d: &Lvm, part: &str, from: Option<&str>) {
        let (g, pool) = (d.group(), format!("{}-tpool", d.device(POOL)));
        let step = || {
            let t = sys::run("dmsetup", &["status", &pool]).unwrap();
            t.split_whitespace().nth(3).and_then(|n| n.parse::<u64>().ok()).unwrap()
        };
        let (v, p) = (format!("{g}/{}", from.unwrap_or_default()), format!("{g}/{POOL}"));
        let what = match from {
            Some(_) => ["-s", "-k", "n", &v],
            None => ["-V", "134217728b", "--thinpool", &p],
        };
        // Made and taken back, so that only the notes of LVM say that it is there.
        d.lvm("lvcreate", &[&["--yes", "-n", part], &what[..]].concat()).unwrap();
        let file = std::env::temp_dir().join(format!("half-{g}.vg"));
        let at = file.to_string_lossy().into_owned();
        let _ = fs::remove_file(&file);
        d.lvm("vgcfgbackup", &["-f", &at, g]).unwrap();
        let then = step();
        d.lvm("lvremove", &["--yes", &format!("{g}/{part}")]).unwrap();
        let now = step();
        let at_step = |n: u64| format!("transaction_id = {n}\n");
        let t = fs::read_to_string(&file).unwrap();
        let t = t.replace(&at_step(then), &at_step(now + 1)).replace(&at_step(then - 1), &at_step(now));
        let discards = "discards = \"passdown\"\n";
        let t = t.replacen(discards, &format!("{discards}message1 {{\ncreate = \"{part}\"\n}}\n"), 1);
        assert!(messages(&t), "(control) {t}");
        fs::write(&file, t).unwrap();
        d.lvm("vgcfgrestore", &["--force", "-y", "-f", &at, g]).unwrap();
        fs::remove_file(&file).unwrap();
    }

    /// Origin, mark, and whether nothing can write to it.
    pub type About = (String, Option<Mark>, bool);
    #[derive(Default)]
    pub struct Fake {
        all: Mutex<BTreeMap<String, u64>>,
        locked: Mutex<BTreeMap<String, Vec<u8>>>,
        /// What stands on each disk.
        pub about: Mutex<BTreeMap<String, About>>,
        /// This disk is open, whatever anybody has written down.
        pub open: Mutex<Option<String>>,
        pool: Option<u64>,
        pub used: Mutex<u8>,
        /// What is in another group.
        other: Arc<Mutex<Option<String>>>,
        /// The agent ends without a word when it asks for this.
        dies_at: Mutex<Option<&'static str>>,
        early: Early,
        /// Creating this one waits until the other side of the channel goes.
        hangs: Option<(String, Mutex<std::sync::mpsc::Receiver<()>>)>,
    }
    impl Fake {
        pub fn with(bytes: u64) -> Fake {
            Fake { pool: Some(bytes), ..Fake::default() }
        }
        pub fn that_hangs(at: String, until: std::sync::mpsc::Receiver<()>) -> Fake {
            Fake { hangs: Some((at, Mutex::new(until))), ..Fake::default() }
        }
        fn dies(&self, at: &str) {
            let now = self.dies_at.lock().unwrap().take_if(|d| *d == at);
            if now.is_some() {
                std::panic::resume_unwind(Box::new("killed"));
            }
        }
    }
    impl Disks for Fake {
        fn pool(&self) -> Result<Pool, String> {
            let all = self.all.lock().unwrap();
            let promised = all.iter().filter(|(n, _)| !n.starts_with("snap-")).map(|(_, b)| b).sum();
            let used = *self.used.lock().unwrap();
            Ok(Pool { bytes: self.pool.unwrap_or(100), promised, used, held: None })
        }
        fn list(&self) -> Result<BTreeMap<String, u64>, String> {
            Ok(self.all.lock().unwrap().clone())
        }
        fn create(
            &self,
            name: &str,
            bytes: u64,
            _: &str,
            key: Option<&Hidden>,
            fill: Fill<'_>,
        ) -> Result<(), String> {
            fill.map_or(Ok(()), |f| f(Path::new(name)))?;
            if let Some((_, end)) = self.hangs.as_ref().filter(|h| h.0 == name) {
                let _ = end.lock().unwrap().recv();
            }
            self.dies("before create");
            assert!(self.all.lock().unwrap().insert(name.into(), bytes).is_none());
            if let Some(k) = key {
                self.locked.lock().unwrap().insert(name.into(), k.reveal().to_vec());
            }
            self.dies("after create");
            Ok(())
        }
        fn trial(
            &self,
            name: &str,
            bytes: u64,
            _: &str,
            _: Option<&Hidden>,
            fill: Fill<'_>,
        ) -> Result<(), String> {
            assert!(self.all.lock().unwrap().insert(name.into(), bytes).is_none());
            let r = fill.map_or(Ok(()), |f| f(Path::new(name)));
            self.end_trial(name)?;
            r
        }
        fn end_trial(&self, name: &str) -> Result<(), String> {
            self.all.lock().unwrap().remove(name);
            Ok(())
        }
        fn grow(&self, name: &str, bytes: u64, _: Option<&Hidden>) -> Result<(), String> {
            self.all.lock().unwrap().insert(name.into(), bytes);
            Ok(())
        }
        fn rename(&self, from: &str, to: &str) -> Result<(), String> {
            let n = self.all.lock().unwrap().remove(from).ok_or("none")?;
            let mut about = self.about.lock().unwrap();
            if let Some(a) = about.remove(from) {
                about.insert(to.into(), a);
            }
            about.values_mut().filter(|a| a.0 == from).for_each(|a| a.0 = to.into());
            let mut locked = self.locked.lock().unwrap();
            if let Some(k) = locked.remove(from) {
                locked.insert(to.into(), k);
            }
            self.all.lock().unwrap().insert(to.into(), n);
            Ok(())
        }
        fn snapshot(&self, name: &str, snapshot: &str) -> Result<(), String> {
            let mut all = self.all.lock().unwrap();
            let bytes = all[name];
            assert!(all.insert(snapshot.into(), bytes).is_none());
            let mut locked = self.locked.lock().unwrap();
            if let Some(k) = locked.get(name).cloned() {
                locked.insert(snapshot.into(), k);
            }
            Ok(())
        }
        fn restore(&self, from: &str, name: &str, keys: Option<(&Hidden, &Hidden)>) -> Result<(), String> {
            self.snapshot(from, name)?;
            let mut locked = self.locked.lock().unwrap();
            assert_eq!(locked.get(name).map(|k| &k[..]), keys.map(|k| k.0.reveal()));
            if let Some((_, new)) = keys {
                locked.insert(name.into(), new.reveal().to_vec());
            }
            Ok(())
        }
        fn remove(&self, name: &str) -> Result<(), String> {
            let mut about = self.about.lock().unwrap();
            about.remove(name);
            // As LVM does it: those that were made from it say no origin any more.
            about.values_mut().filter(|a| a.0 == name).for_each(|a| a.0.clear());
            self.all.lock().unwrap().remove(name).map(drop).ok_or("none".into())
        }
        fn said(&self) -> Result<Vec<Said>, String> {
            let about = self.about.lock().unwrap();
            let one = |name: &String| {
                let (origin, mark, read_only) = about.get(name).cloned().unwrap_or_default();
                Said { name: name.clone(), origin, tags: mark.iter().map(Mark::tag).collect(), read_only }
            };
            Ok(self.all.lock().unwrap().keys().map(one).collect())
        }
        fn capture(&self, from: &str, name: &str, keys: Option<(&Hidden, &Hidden)>) -> Result<(), String> {
            self.restore(from, name, keys)?;
            self.about.lock().unwrap().insert(name.into(), (from.into(), None, true));
            Ok(())
        }
        fn copy(&self, from: &str, mark: &Mark, keys: Option<(&Hidden, &Hidden)>) -> Result<(), String> {
            self.restore(from, &copies::copy(mark), keys)?;
            let says = (from.into(), Some(mark.clone()), false);
            self.about.lock().unwrap().insert(copies::copy(mark), says);
            Ok(())
        }
        fn create_marked(&self, mark: &Mark, n: u64, f: &str, key: Option<&Hidden>) -> Result<(), String> {
            self.create(&copies::copy(mark), n, f, key, None)?;
            let says = (String::new(), Some(mark.clone()), false);
            self.about.lock().unwrap().insert(copies::copy(mark), says);
            Ok(())
        }
        fn to_base(&self, mark: &Mark) -> Result<(), String> {
            let base = copies::base(&mark.volume);
            self.rename(&copies::copy(mark), &base)?;
            self.about.lock().unwrap().get_mut(&base).ok_or("none")?.2 = true;
            Ok(())
        }
        fn unmark(&self, name: &str, _: &Mark) -> Result<(), String> {
            self.about.lock().unwrap().get_mut(name).ok_or("none")?.1 = None;
            Ok(())
        }
        fn remove_marked(&self, name: &str, mark: &str, origin: &str) -> Result<(), String> {
            copies::may_go(name, mark, origin)?;
            let says = self.about.lock().unwrap().get(name).cloned();
            match says.is_some_and(|(o, m, _)| o == origin && m.is_some_and(|m| m.tag() == mark)) {
                true => self.remove(name),
                false => Err(format!("{name} stays")),
            }
        }
        fn mount(&self, name: &str, _: &str, key: Option<&Hidden>) -> Result<PathBuf, String> {
            if self.locked.lock().unwrap().get(name).map(|k| &k[..]) != key.map(Hidden::reveal) {
                return Err("the wrong key".into());
            }
            self.all.lock().unwrap().get(name).map(|_| name.into()).ok_or("none".into())
        }
        fn unmount(&self, name: &str) -> Result<(), String> {
            self.dies("unmount");
            match self.open.lock().unwrap().as_deref() == Some(name) {
                true => Err("the kernel says that it is open".into()),
                false => Ok(()),
            }
        }
        fn show(&self, name: &str, filesystem: &str, key: Option<&Hidden>) -> Result<PathBuf, String> {
            self.mount(name, filesystem, key)
        }
        fn elsewhere(&self, name: &str) -> Result<Option<String>, String> {
            Ok(self.other.lock().unwrap().clone().filter(|o| o.contains(name)))
        }
        fn read(&self, snapshot: &str) -> Result<String, String> {
            Ok(snapshot.into())
        }
        fn let_be(&self, _: &str) -> Result<(), String> {
            Ok(())
        }
        fn fill_from(
            &self,
            name: &str,
            bytes: u64,
            _: &str,
            go_on: &dyn Fn() -> Result<(), String>,
        ) -> Result<(), String> {
            go_on()?;
            self.create(name, bytes, "ext4", None, None)
        }
    }
    impl Trim for Fake {
        fn trim(&self, _: &str, _: u64, _: u64) -> Result<Step, String> {
            Ok(Step::End)
        }
        fn taken(&self, _: &str) -> Result<Room, String> {
            Err("nobody has asked".into())
        }
        fn early(&self) -> &Early {
            &self.early
        }
    }
    #[test]
    fn volumes_of_others_in_the_same_group_are_not_ours() {
        let t = "  pool|\n  vol-01k9|pool\n  root|\n  part-vol-2|pool\n  swap|other\n";
        assert_eq!(in_pool(t), ["vol-01k9", "part-vol-2"]);
        assert!(in_pool("").is_empty());
    }
    #[test]
    fn the_disk_of_a_test_goes_whatever_was_found() {
        let v = fresh("trial");
        let v = Volumes { disks: Fake { pool: Some(100 << 30), ..v.disks }, ..v };
        let there = || v.disks.all.lock().unwrap().keys().cloned().collect::<Vec<_>>();
        for found in [Ok(()), Err("other content".to_owned())] {
            let fill = |to: &Path| {
                assert_eq!(there(), [format!("vol-{}-try", id(1))], "only while it runs");
                assert_eq!(to, Path::new(&trial(&id(1))));
                found.clone()
            };
            assert_eq!(v.trial(&id(1), 5 << 30, 1 << 30, Some(&fill)), found);
            assert!(there().is_empty());
        }
        // It would fill the pool, or there is no room for its size.
        let never = |_: &Path| -> Result<(), String> { panic!("nothing is written") };
        assert!(v.trial(&id(1), 5 << 30, 80 << 30, Some(&never)).unwrap_err().contains("% full"));
        let e = v.trial(&id(1), 200 << 30, 1 << 30, Some(&never)).unwrap_err();
        assert!(e.contains("no room"), "{e}");
    }
    #[test]
    fn when_snapshots_come_and_go() {
        let rule = SnapshotRule { every: 100, keep: 300 };
        for (have, now, want) in [
            (&[][..], 1000, (None, true)),
            (&[1000], 1099, (None, false)),
            (&[1000], 1100, (None, true)),
            (&[1000, 1100, 1200], 1299, (None, false)),
            (&[1000, 1100, 1200], 1300, (Some(1000), true)),
            // Far ahead: one at a time, and the newest stays.
            (&[1000, 1100, 1200], 99_999, (Some(1000), true)),
            (&[1200], 99_999, (None, true)),
            // The clock was ahead once. New ones come all the same.
            (&[1000, 99_999], 1100, (None, true)),
            (&[1000, 1100, 99_999], 1150, (None, false)),
        ] {
            assert_eq!(due(Some(&rule), have, now), want, "{have:?} at {now}");
        }
        // Made by hand: nothing follows, and it goes after a week.
        assert_eq!(due(None, &[1000], 1000 + KEPT_BY_HAND - 1), (None, false));
        assert_eq!(due(None, &[1000], 1000 + KEPT_BY_HAND), (Some(1000), false));
        assert_eq!(due(None, &[], 5), (None, false));
        assert_eq!(read_snap(&snap(&id(7), 5)), Some((id(7), 5)));
        for bad in ["snap-x-5", "vol-5", "snap-5", "snap-"] {
            assert_eq!(read_snap(bad), None);
        }
    }
    #[test]
    fn snapshots_go_before_the_disk_is_full() {
        let v = fresh("snapshots");
        let order = |n, revision, take| {
            let snapshots = Some(SnapshotRule { every: 100, keep: 1000 });
            let (filesystem, key, from) = ("ext4".into(), None, None);
            let (first, backup, anew) = (true, None, None);
            let want =
                VolumeWant::Exists { bytes: 10, filesystem, first, key, snapshots, take, from, backup, anew };
            v.order(VolumeOrder { volume: id(n), revision, want, closed_for: None })
        };
        let full = |n| *v.disks.used.lock().unwrap() = n;
        let have = |n| v.state(&id(n)).snapshots.unwrap();
        order(1, 1, 0);
        order(2, 1, 0);
        assert_eq!(v.round(1000).unwrap(), [id(1), id(2)]);
        assert_eq!(v.round(1050).unwrap(), []);
        assert_eq!(v.round(1100).unwrap().len(), 2);
        assert_eq!((have(1), have(2)), (vec![1000, 1100], vec![1000, 1100]));
        full(CROWDED);
        assert_eq!(v.round(1200).unwrap(), [], "no new ones");
        assert!(v.hurry() && v.state(&id(1)).text.contains("nearly full"));
        assert!(order(1, 2, 7).text.contains("no snapshot was made"));
        full(NEARLY_FULL);
        assert_eq!(
            v.round(1200).unwrap(),
            [],
            "deleted files go first, and nobody waits for that with a lock"
        );
        assert!(v.disks.early().wanted());
        full(CLOSED);
        assert_eq!(v.round(1200).unwrap().len(), 1, "from here on there is no time for that");
        full(NEARLY_FULL);
        v.disks.early().done();
        for left in (0..3).rev() {
            assert_eq!(v.round(1200).unwrap().len(), 1);
            assert_eq!(have(1).len() + have(2).len(), left, "one in each round, the oldest first");
        }
        assert_eq!(v.round(1200).unwrap(), [], "and then nothing, whatever happens");
        let all: Vec<_> = v.disks.all.lock().unwrap().keys().cloned().collect();
        assert_eq!(all, [name(&id(1)), name(&id(2))]);
        full(10);
        assert!(!v.hurry() || v.round(1200).is_ok());
        // By hand, once for each wish.
        let before = have(1).len();
        assert_eq!(order(1, 3, 7).text, "", "the old wish is over");
        assert_eq!(have(1).len(), before);
        order(1, 4, 8);
        order(1, 5, 8);
        assert_eq!(have(1).len(), before + 1);
        // They stay in the trash, and go with the volume.
        v.order(VolumeOrder { volume: id(1), revision: 6, want: VolumeWant::Trashed, closed_for: None });
        assert_eq!(v.round(99_999_999_999).unwrap(), [id(2)]);
        assert_eq!(have(1).len(), before + 1);
        v.order(VolumeOrder { volume: id(1), revision: 7, want: VolumeWant::Destroyed, closed_for: None });
        assert!(have(1).is_empty());
    }
    #[test]
    fn a_disk_from_a_backup_is_whole_or_not_there() {
        struct Place(Mutex<Vec<Result<(), String>>>);
        impl Backups for Place {
            fn bring(&self, _: &Id, from: &BackupSource, to: &Path) -> Result<(), String> {
                assert_eq!((from.number, to), (3, Path::new(&name(&id(1)))));
                self.0.lock().unwrap().pop().expect("nobody asks once more")
            }
        }
        let key = VersionRef { namespace: id(8), secret: id(9), version: 1 };
        let from = BackupSource { volume: id(5), number: 3, snapshot: "a".repeat(64), key, files: 1 };
        let mut o = secret(1, 10, true);
        if let VolumeWant::Exists { backup, .. } = &mut o.want {
            *backup = Some(from);
        }
        let there = |v: &Volumes<Fake>| v.disks.all.lock().unwrap().len();
        // One that cannot do it makes no empty disk either.
        let v = fresh("nobody");
        let v = Volumes { disks: Fake { pool: Some(1 << 30), ..v.disks }, ..v };
        let s = v.order(o.clone());
        assert!(s.state == VolumeIs::Failed && s.text.contains("No empty disk") && there(&v) == 0, "{s:?}");
        let place = Place(Mutex::new(vec![Ok(()), Err("the place is away".into())]));
        let v = fresh("bring");
        let v = Volumes { disks: Fake { pool: Some(1 << 30), ..v.disks }, ..v }.with(Arc::new(place));
        let s = v.order(o);
        assert!(s.state == VolumeIs::Failed && s.text.contains("the place is away"), "{s:?}");
        assert_eq!(there(&v), 0);
        // Until it is there, nobody makes an empty one: not an order without the backup, and not an older agent, which
        // knows neither of the two new words in the note.
        let note = v.dir.join(id(1).as_str());
        let begun = fs::read(&note).unwrap();
        assert_eq!(v.order(secret(2, 10, true)).state, VolumeIs::Missing);
        assert!(v.show(&id(1)).is_err(), "there is nothing to back up yet");
        let mut old: serde_json::Value = serde_json::from_slice(&begun).unwrap();
        assert!(old.as_object_mut().unwrap().remove("filling").is_some());
        assert!(old["order"]["want"]["Exists"].as_object_mut().unwrap().remove("backup").is_some());
        fs::write(&note, old.to_string()).unwrap();
        assert_eq!((v.state(&id(1)).state, there(&v)), (VolumeIs::Missing, 0));
        fs::write(&note, &begun).unwrap();
        // It is tried once more, and after that nobody brings it again.
        let s = v.state(&id(1));
        assert_eq!((s.state, there(&v)), (VolumeIs::Ready, 1), "{}", s.text);
        assert_eq!(v.state(&id(1)).state, VolumeIs::Ready);
        v.disks.all.lock().unwrap().clear();
        v.disks.locked.lock().unwrap().clear();
        assert_eq!(v.state(&id(1)).state, VolumeIs::Missing, "what was written since is not in the backup");
    }
    #[test]
    fn the_snapshot_for_a_backup_is_not_shown_and_goes_first() {
        let v = fresh("backup");
        let v = Volumes { disks: Fake { pool: Some(1 << 30), ..v.disks }, ..v };
        let mut o = secret(1, 10, true);
        if let VolumeWant::Exists { snapshots, .. } = &mut o.want {
            *snapshots = Some(SnapshotRule { every: 100, keep: 1000 });
        }
        assert!(v.show(&id(1)).unwrap_err().contains("not on this machine"));
        v.order(o);
        v.round(1000).unwrap();
        let there = || v.disks.all.lock().unwrap().contains_key(&snap(&id(1), FOR_BACKUP));
        let full = |n| *v.disks.used.lock().unwrap() = n;
        full(10);
        // Fake mounts only with the right key.
        assert_eq!(v.show(&id(1)).unwrap(), PathBuf::from(snap(&id(1), FOR_BACKUP)));
        assert_eq!(v.state(&id(1)).snapshots.unwrap(), [1000], "no rule and no person sees it");
        // One that was left behind is no reason to fail.
        v.show(&id(1)).unwrap();
        assert_eq!(v.round(1050).unwrap(), [], "it is not too old");
        assert!(there());
        full(NEARLY_FULL);
        v.disks.early().done();
        assert_eq!(v.round(1050).unwrap(), [id(1)]);
        assert!(!there() && v.is_tight());
        assert_eq!(v.state(&id(1)).snapshots.unwrap(), [1000], "the others stay as long as they can");
        assert!(v.show(&id(1)).unwrap_err().contains("% full") && !there());
        full(10);
        v.show(&id(1)).unwrap();
        v.hide(&id(1)).unwrap();
        v.hide(&id(1)).unwrap();
        assert!(!there());
        // It goes with its volume, also when nobody has taken it away.
        v.show(&id(1)).unwrap();
        for (revision, want) in [(8, VolumeWant::Trashed), (9, VolumeWant::Destroyed)] {
            v.order(VolumeOrder { volume: id(1), revision, want, closed_for: None });
            assert!(v.show(&id(1)).is_err());
        }
        assert!(v.disks.all.lock().unwrap().is_empty());
    }
    #[test]
    fn a_new_volume_from_a_snapshot() {
        let v = fresh("restore");
        *v.disks.used.lock().unwrap() = 1;
        let mut o = secret(1, 10, true);
        if let VolumeWant::Exists { snapshots, .. } = &mut o.want {
            *snapshots = Some(SnapshotRule { every: 100, keep: 1000 });
        }
        // Small enough for the pretended pool.
        let v = Volumes { disks: Fake { pool: Some(1 << 30), ..v.disks }, ..v };
        v.order(o);
        v.round(1000).unwrap();
        let new = |revision, bytes, at, key_of: Option<u128>| {
            let from = Some(SnapshotSource { volume: id(1), at, key: key_of.map(key) });
            let (filesystem, first, key) = ("ext4".into(), true, Some(key(2)));
            let (snapshots, take, backup, anew) = (None, 0, None, None);
            let want =
                VolumeWant::Exists { bytes, filesystem, first, key, snapshots, take, from, backup, anew };
            v.order(VolumeOrder { volume: id(2), revision, want, closed_for: None })
        };
        for (s, why) in [
            (new(1, 10, 999, Some(1)), "is not on this node"),
            (new(2, 9, 1000, Some(1)), "`size` has to be"),
            (new(3, 10, 1000, None), "names no key for the snapshot"),
        ] {
            assert!(s.state == VolumeIs::Failed && s.text.contains(why), "{why}: {}", s.text);
            assert!(!v.disks.all.lock().unwrap().contains_key(&name(&id(2))), "above all no empty one");
        }
        assert_eq!(v.needs(&id(2)).len(), 1);
        let s = new(4, 20, 1000, Some(1));
        assert_eq!((s.state, s.encrypted), (VolumeIs::Ready, Some(true)), "{}", s.text);
        assert_eq!(v.needs(&id(2)), [key(2)], "the other key is not needed any more");
        assert_eq!(v.disks.all.lock().unwrap()[&name(&id(2))], 20 + LUKS_BYTES);
        v.attach(&id(2), &id(50)).unwrap();
        // The same order again, and one for a snapshot that is gone: it is there, and stays as it is.
        assert_eq!(new(5, 20, 5, None).state, VolumeIs::Ready);
        assert_eq!(v.state(&id(1)).state, VolumeIs::Ready);
    }
    /// Has every key, until it is told that it has none.
    #[derive(Clone, Default)]
    pub struct Shelf(Arc<std::sync::atomic::AtomicBool>);
    impl Keys for Shelf {
        fn key(&self, _: &Id, what: &VersionRef) -> Result<Hidden, String> {
            match self.0.load(std::sync::atomic::Ordering::Relaxed) {
                true => Err("the courier has none".into()),
                // As long as LUKS wants it, and another one for each volume.
                false => Ok(Hidden::new(what.secret.to_string().repeat(3).into_bytes()[..64].to_vec())),
            }
        }
    }
    pub fn production() -> Trial {
        Trial::new(Default::default(), Path::new("/nowhere"))
    }
    pub fn key(n: u128) -> VersionRef {
        VersionRef { namespace: id(0), secret: id(n), version: 1 }
    }
    fn id(n: u128) -> Id {
        Id::from_parts(3, n)
    }
    fn exists(revision: u64, bytes: u64, first: bool) -> VolumeOrder {
        VolumeOrder {
            volume: id(1),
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
        }
    }
    fn secret(revision: u64, bytes: u64, first: bool) -> VolumeOrder {
        let want = VolumeWant::Exists {
            bytes,
            filesystem: "ext4".into(),
            first,
            key: Some(key(1)),
            snapshots: None,
            take: 0,
            from: None,
            backup: None,
            anew: None,
        };
        VolumeOrder { volume: id(1), revision, want, closed_for: None }
    }
    fn want(revision: u64, want: VolumeWant) -> VolumeOrder {
        VolumeOrder { volume: id(1), revision, want, closed_for: None }
    }
    fn fresh(n: &str) -> Volumes<Fake> {
        let d = std::env::temp_dir().join(format!("kerm-vol-{n}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        Volumes::new(d, Fake::default(), Box::new(Shelf::default()), Arc::new(production())).unwrap()
    }

    #[test]
    fn a_volume_without_its_key_waits() {
        let d = std::env::temp_dir().join(format!("kerm-vol-key-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        let shelf = Shelf::default();
        let gone = |x| shelf.0.store(x, std::sync::atomic::Ordering::Relaxed);
        let mut v =
            Volumes::new(d, Fake::default(), Box::new(shelf.clone()), Arc::new(production())).unwrap();
        v.disks.pool = Some(200 << 20);
        gone(true);
        let s = v.order(secret(1, 32 << 20, true));
        assert!(
            s.state == VolumeIs::Failed && s.text.contains("its key is not on this machine"),
            "{}",
            s.text
        );
        assert!(
            v.disks.all.lock().unwrap().is_empty(),
            "nothing is made without a key, and nothing without LUKS"
        );
        gone(false);
        let s = v.state(&id(1));
        assert_eq!((s.state, s.encrypted), (VolumeIs::Ready, Some(true)));
        assert_eq!(v.disks.all.lock().unwrap()[&name(&id(1))], 48 << 20, "the notes of LUKS come on top");
        v.attach(&id(1), &id(50)).unwrap();
        v.detach(&id(50)).unwrap();
        gone(true);
        for o in [secret(2, 32 << 20, false), secret(3, 64 << 20, false), secret(4, 64 << 20, true)] {
            assert_eq!(v.order(o).state, VolumeIs::Failed);
        }
        assert_eq!(v.attach(&id(1), &id(50)).unwrap_err().0, "VolumeProblem");
        assert_eq!(v.disks.all.lock().unwrap()[&name(&id(1))], 48 << 20, "it is as it was");
        // An order without a key opens nothing, and does not make it a volume without encryption.
        gone(false);
        let s = v.order(exists(5, 32 << 20, false));
        assert!(s.state == VolumeIs::Failed && s.encrypted == Some(true), "{}", s.text);
        assert_eq!(v.order(secret(6, 64 << 20, false)).state, VolumeIs::Ready);
        assert_eq!(v.disks.all.lock().unwrap()[&name(&id(1))], 80 << 20);
        v.attach(&id(1), &id(50)).unwrap();
    }
    #[test]
    fn a_volume_from_before_stays_as_it_is() {
        let v = fresh("before");
        assert_eq!(v.order(exists(1, 10, true)).encrypted, Some(false));
        // The core names a key now, as for a new disk in the place of a missing one that came back.
        let s = v.order(secret(2, 10, false));
        assert_eq!((s.state, s.encrypted), (VolumeIs::Ready, Some(false)));
        v.attach(&id(1), &id(50)).unwrap();
    }

    #[test]
    fn a_missing_volume_is_never_made_again() {
        let v = fresh("missing");
        assert_eq!(v.order(exists(1, 10, true)).state, VolumeIs::Ready);
        v.disks.all.lock().unwrap().clear();
        // Even if the core still believes that it is the first time.
        for o in [exists(1, 10, true), exists(2, 10, true), exists(3, 10, false)] {
            assert_eq!(v.order(o).state, VolumeIs::Missing);
        }
        assert!(v.disks.all.lock().unwrap().is_empty());
        assert_eq!(v.attach(&id(1), &id(50)).unwrap_err().0, "VolumeMissing");
        let v = fresh("unknown");
        assert_eq!(v.order(exists(1, 10, false)).state, VolumeIs::Missing);
        assert_eq!(v.state(&id(9)).state, VolumeIs::Missing);
    }
    /// `LUKS_BYTES` for each volume counts too.
    fn roomy(n: &str) -> Volumes<Fake> {
        let v = fresh(n);
        Volumes { disks: Fake { pool: Some(1 << 30), ..v.disks }, ..v }
    }
    /// The order of a person's answer.
    fn anew(revision: u64, decision: u128) -> VolumeOrder {
        let mut o = secret(revision, 10, true);
        if let VolumeWant::Exists { anew, .. } = &mut o.want {
            *anew = Some(id(decision));
        }
        o
    }
    fn lose(v: &Volumes<Fake>) {
        v.disks.all.lock().unwrap().clear();
        v.disks.locked.lock().unwrap().clear();
    }
    /// The same machine after its agent began again.
    fn again(v: Volumes<Fake>) -> Volumes<Fake> {
        Volumes::new(v.dir, v.disks, v.keys, v.trial).unwrap()
    }
    /// The table that also binds the stand-ins in the tests of the core.
    struct Case(Option<Volumes<Fake>>, Shelf, Id, Arc<Files>);
    /// A place that gives everything, or nothing.
    #[derive(Default)]
    pub struct Files(pub std::sync::atomic::AtomicBool);
    impl Backups for Files {
        fn bring(&self, _: &Id, _: &BackupSource, _: &Path) -> Result<(), String> {
            if self.0.load(Ordering::Relaxed) { Err("the place is away".into()) } else { Ok(()) }
        }
    }
    impl kermanich_proto::cases::Agent for Case {
        fn act(&mut self, a: &kermanich_proto::cases::Act) -> VolumeState {
            use kermanich_proto::cases::Act;
            let v = self.0.as_ref().unwrap();
            match a {
                Act::Hears(o) => {
                    self.2 = o.volume.clone();
                    return v.order(o.clone());
                }
                Act::Loses => lose(v),
                Act::LosesAndUpgrades => unreachable!("not in the table for local disks"),
                Act::Restarts => self.0 = self.0.take().map(|v| again(v).with(self.3.clone())),
                Act::Comes(is) => self.3.0.store(!*is, Ordering::Relaxed),
                Act::Returns => {
                    v.disks.all.lock().unwrap().insert(name(&self.2), 10 + LUKS_BYTES);
                }
                Act::Used(true) => drop(v.attach(&self.2, &id(50)).unwrap()),
                Act::Used(false) => v.detach(&id(50)).unwrap(),
                Act::NoKey(no) => self.1.0.store(*no, std::sync::atomic::Ordering::Relaxed),
                Act::Full(is) => *v.disks.used.lock().unwrap() = if *is { CLOSED } else { 0 },
            }
            self.0.as_ref().unwrap().state(&self.2)
        }
    }
    #[test]
    fn answers_as_the_table_says() {
        let wrong = kermanich_proto::cases::run(kermanich_proto::cases::local(), |n| {
            let (v, shelf) = (roomy(&format!("case-{}", n.replace([' ', ','], "-"))), Shelf::default());
            let (v, files) = (Volumes { keys: Box::new(shelf.clone()), ..v }, Arc::<Files>::default());
            Case(Some(v.with(files.clone())), shelf, id(1), files)
        });
        assert!(wrong.is_empty(), "{wrong:#?}");
    }
    #[test]
    fn a_person_decides_that_an_empty_one_takes_its_place() {
        let v = roomy("anew");
        assert_eq!(v.order(secret(1, 10, true)).state, VolumeIs::Ready);
        lose(&v);
        assert_eq!(v.order(secret(2, 10, true)).state, VolumeIs::Missing, "`first` alone is no decision");
        let mut late = anew(3, 70);
        if let VolumeWant::Exists { first, .. } = &mut late.want {
            *first = false;
        }
        assert_eq!(v.order(late).state, VolumeIs::Missing, "the core has seen the one of this decision");
        let s = v.order(anew(4, 70));
        assert_eq!((s.state, s.encrypted), (VolumeIs::Ready, Some(true)), "{}", s.text);
        // It counted for that loss. The report of `Ready` can be lost, the order can come again or late, the agent
        // can begin again, and a core whose store was restored can send it with a higher number.
        lose(&v);
        assert_eq!(v.order(anew(4, 70)).state, VolumeIs::Missing);
        let v = again(v);
        assert_eq!(v.state(&id(1)).state, VolumeIs::Missing);
        assert_eq!(v.order(anew(3, 71)).state, VolumeIs::Missing, "a lower number is an old order");
        assert_eq!(v.order(anew(9, 70)).state, VolumeIs::Missing);
        assert!(v.disks.all.lock().unwrap().is_empty());
        // Another answer, and then the first one once more.
        assert_eq!(v.order(anew(10, 72)).state, VolumeIs::Ready);
        lose(&v);
        assert_eq!(v.order(anew(11, 70)).state, VolumeIs::Missing);
        // Found again before anything was made: nothing is made, and the decision is used up all the same.
        v.disks.all.lock().unwrap().insert(name(&id(1)), 10 + LUKS_BYTES);
        assert_eq!(v.order(anew(12, 73)).state, VolumeIs::Ready);
        lose(&v);
        assert_eq!(v.order(anew(13, 73)).state, VolumeIs::Missing);
        // This node knew nothing of the volume. The same rules from the first one on.
        let v = roomy("anew-new");
        assert_eq!(v.order(anew(5, 70)).state, VolumeIs::Ready);
        lose(&v);
        assert_eq!(v.order(anew(6, 70)).state, VolumeIs::Missing);
    }
    #[test]
    fn no_empty_one_while_something_of_the_old_one_is_there() {
        let v = roomy("left");
        v.order(secret(1, 10, true));
        v.attach(&id(1), &id(50)).unwrap();
        lose(&v);
        let s = v.order(anew(2, 70));
        assert!(s.state == VolumeIs::Failed && s.text.contains("still uses"), "{}", s.text);
        v.detach(&id(50)).unwrap();
        let mine = id(1);
        for left in [format!("trash-{mine}-20000"), snap(&mine, 1000)] {
            v.disks.all.lock().unwrap().insert(left.clone(), 10);
            let s = v.state(&id(1));
            assert!(s.state == VolumeIs::Missing && s.text.contains("still on this node"), "{}", s.text);
            assert_eq!(v.disks.all.lock().unwrap().keys().collect::<Vec<_>>(), [&left]);
            lose(&v);
        }
        *v.disks.other.lock().unwrap() = Some(format!("the volume group `old` as {}", name(&mine)));
        let s = v.state(&id(1));
        assert!(s.state == VolumeIs::Missing && s.text.contains("`old`"), "{}", s.text);
        // Now it is really gone. When the old disk is back later, a person hears it.
        *v.disks.other.lock().unwrap() = None;
        let s = v.state(&id(1));
        assert_eq!((s.state, s.text.as_str()), (VolumeIs::Ready, ""));
        *v.disks.other.lock().unwrap() = Some(format!("the volume group `old` as {}", name(&mine)));
        let s = v.state(&id(1));
        assert!(
            s.state == VolumeIs::Ready && s.text.contains("is not used, and nothing deletes it"),
            "{}",
            s.text
        );
    }
    /// The files of a backup take hours. The disk that was lost can come back meanwhile, and it is newer.
    #[test]
    fn an_old_disk_that_comes_back_while_a_backup_comes_is_seen() {
        type Other = Arc<Mutex<Option<String>>>;
        /// The old disk is there again when the files have come.
        struct Late(Other);
        impl Backups for Late {
            fn bring(&self, _: &Id, _: &BackupSource, _: &Path) -> Result<(), String> {
                *self.0.lock().unwrap() = Some(format!("the volume group `old` as {}", name(&id(1))));
                Ok(())
            }
        }
        let v = roomy("late");
        let other = v.disks.other.clone();
        let v = v.with(Arc::new(Late(other.clone())));
        v.order(secret(1, 10, true));
        lose(&v);
        let mut o = anew(2, 70);
        if let VolumeWant::Exists { backup, .. } = &mut o.want {
            *backup = Some(BackupSource {
                volume: id(1),
                number: 1,
                snapshot: "a".repeat(64),
                key: key(9),
                files: 1,
            });
        }
        let s = v.order(o);
        assert!(s.state == VolumeIs::Failed && s.text.contains("`old`"), "{}", s.text);
        // From now on it is seen before anything is fetched, also by an agent that has begun again.
        let v = again(v);
        let s = v.state(&id(1));
        assert!(s.state == VolumeIs::Missing && s.text.contains("`old`"), "{}", s.text);
        assert!(v.disks.all.lock().unwrap().is_empty());
        // It is taken away. An older agent knows neither the decision nor the backup, and makes nothing.
        *other.lock().unwrap() = None;
        let note = v.dir.join(id(1).as_str());
        let begun = fs::read(&note).unwrap();
        let mut old: serde_json::Value = serde_json::from_slice(&begun).unwrap();
        for word in ["filling", "anew"] {
            assert!(old.as_object_mut().unwrap().remove(word).is_some());
        }
        for word in ["backup", "anew"] {
            assert!(old["order"]["want"]["Exists"].as_object_mut().unwrap().remove(word).is_some());
        }
        fs::write(&note, old.to_string()).unwrap();
        assert_eq!(v.state(&id(1)).state, VolumeIs::Missing);
        fs::write(&note, &begun).unwrap();
        #[derive(Default)]
        struct Count(AtomicU8);
        impl Backups for Count {
            fn bring(&self, _: &Id, _: &BackupSource, _: &Path) -> Result<(), String> {
                self.0.fetch_add(1, Ordering::Relaxed);
                Ok(())
            }
        }
        let count = Arc::<Count>::default();
        let v = v.with(count.clone());
        assert_eq!((v.state(&id(1)).state, v.state(&id(1)).state), (VolumeIs::Ready, VolumeIs::Ready));
        assert_eq!(count.0.load(Ordering::Relaxed), 1);
    }
    #[test]
    fn a_kill_at_any_step_of_a_new_beginning() {
        for at in ["unmount", "before create", "after create"] {
            let v = roomy(&format!("kill-{}", at.replace(' ', "-")));
            v.order(secret(1, 10, true));
            lose(&v);
            *v.disks.dies_at.lock().unwrap() = Some(at);
            let killed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| v.order(anew(2, 70))));
            assert!(killed.is_err(), "(control) {at}");
            // The locks of the one that died are gone with it.
            let d = v.disks;
            let all = Mutex::new(d.all.lock().unwrap().clone());
            let disks = Fake { all, pool: d.pool, ..Fake::default() };
            *disks.locked.lock().unwrap() = d.locked.lock().unwrap().clone();
            let v = Volumes::new(v.dir, disks, v.keys, v.trial).unwrap();
            // Without any new word of the core.
            let s = v.state(&id(1));
            assert_eq!((s.revision, s.state), (2, VolumeIs::Ready), "{at}: {}", s.text);
            lose(&v);
            assert_eq!(v.order(anew(3, 70)).state, VolumeIs::Missing, "{at}: it counted once");
        }
    }
    #[test]
    fn reads_which_other_group_has_it() {
        let t = "  data|aaa|pool\n  data|aaa|vol-01k9\n  old|bbb|trash-01k9-20000\n  root|ccc|vol-02\n";
        assert_eq!(
            in_another(t, "data", "vol-01k9").unwrap(),
            "the volume group `old` (bbb) as trash-01k9-20000"
        );
        assert_eq!(in_another(t, "root", "vol-02"), None);
        assert_eq!(in_another("", "data", "vol-02"), None);
    }
    #[test]
    fn one_copy_at_a_time() {
        let v = fresh("writer");
        v.order(exists(1, 10, true));
        v.attach(&id(1), &id(50)).unwrap();
        v.attach(&id(1), &id(50)).unwrap();
        assert_eq!(v.attach(&id(1), &id(51)).unwrap_err().0, "VolumeInUse");
        let s = v.order(want(2, VolumeWant::Trashed));
        assert_eq!(s.state, VolumeIs::Failed, "{}", s.text);
        v.detach(&id(50)).unwrap();
        assert_eq!(v.state(&id(1)).state, VolumeIs::Trashed);
        assert_eq!(v.attach(&id(1), &id(51)).unwrap_err().0, "VolumeProblem");
    }
    #[test]
    fn trash_and_back_and_destroy() {
        let v = fresh("trash");
        v.order(exists(1, 10, true));
        assert_eq!(v.order(want(2, VolumeWant::Trashed)).state, VolumeIs::Trashed);
        assert!(v.disks.all.lock().unwrap().keys().all(|n| n.starts_with("trash-")));
        assert_eq!(v.order(exists(1, 10, true)).state, VolumeIs::Trashed, "an old order changes nothing");
        assert_eq!(v.order(exists(3, 20, false)).state, VolumeIs::Ready);
        assert_eq!(v.state(&id(1)).state, VolumeIs::Ready);
        assert_eq!(v.disks.all.lock().unwrap()[&name(&id(1))], 20);
        assert_eq!(v.order(want(4, VolumeWant::Destroyed)).state, VolumeIs::Destroyed);
        assert!(
            !v.disks.all.lock().unwrap().keys().any(|n| n.starts_with("vol-") || n.starts_with("trash-"))
        );
        assert_eq!(v.order(exists(5, 20, true)).state, VolumeIs::Missing);
    }
    #[test]
    fn nothing_is_promised_that_is_not_there() {
        let v = fresh("room");
        assert_eq!(v.order(exists(1, 60, true)).state, VolumeIs::Ready);
        let second = VolumeOrder { volume: id(2), ..exists(1, 60, true) };
        let s = v.order(second.clone());
        assert!(s.state == VolumeIs::Failed && s.text.contains("no room"), "{}", s.text);
        assert_eq!(v.order(exists(2, 101, false)).state, VolumeIs::Failed);
        // A failed order changes nothing, and there is room again when the other one shrinks its wish.
        assert_eq!(v.disks.all.lock().unwrap()[&name(&id(1))], 60);
        assert_eq!(v.order(exists(3, 100, false)).state, VolumeIs::Ready);
    }
    #[test]
    fn a_volume_that_hangs_stops_nobody_else() {
        let (end, hangs) = std::sync::mpsc::channel();
        let mut v = fresh("hangs");
        v.disks.hangs = Some((name(&id(1)), Mutex::new(hangs)));
        let v = Arc::new(v);
        let (me, done) = (v.clone(), std::sync::mpsc::channel());
        let first = std::thread::spawn(move || me.order(exists(1, 10, true)));
        let me = v.clone();
        std::thread::sleep(std::time::Duration::from_millis(100));
        std::thread::spawn(move || {
            let second = VolumeOrder { volume: id(2), ..exists(1, 10, true) };
            me.order(second);
            me.attach(&id(2), &id(50)).unwrap();
            // A copy without any volume, and the one with the second.
            me.detach(&id(51)).unwrap();
            me.detach(&id(50)).unwrap();
            done.0.send(()).unwrap();
        });
        done.1.recv_timeout(std::time::Duration::from_secs(5)).expect("the others go on");
        drop(end);
        assert_eq!(first.join().unwrap().state, VolumeIs::Ready);
    }
    #[test]
    fn a_damaged_file_system_is_not_mounted() {
        assert!(usable(Some(0)).is_ok() && usable(Some(1)).is_ok());
        for c in [Some(2), Some(4), Some(5), Some(8), Some(12), None] {
            assert!(usable(c).is_err(), "{c:?}");
        }
    }
    #[test]
    fn reads_what_lvs_says() {
        let t = "  pool|1000|12.50|3.10|\n  vol-a|600|5.00||pool\n  trash-b-1|100|||pool\n  other|50|||\n";
        assert_eq!(read_pool(t, 1.0), Some(Pool { bytes: 1000, promised: 700, used: 13, held: None }));
        assert_eq!(read_pool(t, 2.0).unwrap().bytes, 2000);
        assert_eq!(read_pool("", 1.0), None);
        let t = "pool|1000|50.00|3.10|\nvol-a|600|50.00||pool\nsnap-a-1|600|||pool\n";
        assert_eq!(
            read_pool(t, 1.0).unwrap().held,
            Some(200),
            "500 in the pool, and 300 of them in the volume"
        );
        let off = t.replace("600|50.00||pool\nsnap", "600|||pool\nsnap");
        assert_eq!(read_pool(&off, 1.0).unwrap().held, None, "nobody can say");
        let (thin, pool) =
            ("0 2097152 thin 4096 2097151\n", "0 8388608 thin-pool 7 200/2048 70/65536 - rw x\n");
        let table = "0 8388608 thin-pool 252:1 252:2 128 0 0\n";
        assert_eq!(read_room(thin, pool, table), Some(Room { volume: 2 << 20, pool: 70 << 16 }));
        assert_eq!(read_room("0 2097152 thin Fail\n", pool, table), None);
        assert_eq!(read_pool("  pool|1000|||\n", 1.0), None, "unknown is not empty");
    }
    #[test]
    fn only_what_is_ours_and_in_use_goes_on_and_the_pool_first() {
        let info = "a-vol--x|LVM-1|L-sw\n a-pool-tpool|LVM-2-tpool|LIsw\na-pool_tmeta|LVM-3-tmeta|L-sw\n\
                    a-vol--run|LVM-4|L--w\na-vol--new|LVM-5|-Isw\na-root|LVM-6|L-sw\na--b-vol--x|LVM-7|L-sw\n\
                    a-vol--y|CRYPT-LUKS2-1|L-sw\nNo devices found\n";
        let l = stopped(info, "a");
        let l: Vec<_> = l.iter().map(|s| (&s.device[..], &s.volume[..], s.loaded)).collect();
        let want =
            [("a-pool_tmeta", "pool", false), ("a-pool-tpool", "pool", true), ("a-vol--x", "vol-x", false)];
        assert_eq!(l, want);
        assert_eq!(stopped(info, "a-b").len(), 1);
    }
    #[test]
    fn what_a_person_hides_from_lvm_stays_hidden() {
        let ours = r#""r!^/dev/mapper/kermanich-(part-)?((vol|snap|cap)-[-0-9a-z]+|copy-[0-9a-z]+-[0-9]+)$!","r!^/dev/mapper/kermanich--vol--!""#;
        let (a, b) =
            (|| Some(r#"["a|/dev/sda|","r|.*|"]"#.to_owned()), || Some(r#""r|/dev/sdb|""#.to_owned()));
        assert_eq!(hides(&[None, None], &[]), format!("devices{{filter=[{ours}]}}"));
        assert_eq!(hides(&[None, a()], &[]), format!("devices{{filter=[{ours}]}}"));
        assert_eq!(hides(&[a(), None], &[]), format!("devices{{global_filter=[{ours}]}}"));
        assert_eq!(hides(&[a(), b()], &[]), format!(r#"devices{{filter=[{ours},"a|/dev/sda|","r|.*|"]}}"#));
        assert_eq!(hides(&[b(), a()], &[]), format!(r#"devices{{filter=[{ours},"r|/dev/sdb|"]}}"#));
        let with = hides(&[None, None], &["/dev/rbd0".into(), "/dev/rbd12".into()]);
        assert_eq!(with, format!(r#"devices{{filter=[{ours},"r!^/dev/rbd0$!","r!^/dev/rbd12$!"]}}"#));
        // Only images of ours, and none where there is no Ceph.
        let dir = std::env::temp_dir().join(format!("kermanich-images-{}", std::process::id()));
        for (n, name) in [("0", "vol-00000000030000000000000001"), ("1", "vol-data"), ("2", "backup")] {
            fs::create_dir_all(dir.join(n)).unwrap();
            fs::write(dir.join(n).join("name"), format!("{name}\n")).unwrap();
        }
        assert_eq!(images(&dir), ["/dev/rbd0"]);
        fs::remove_dir_all(&dir).unwrap();
        assert!(images(&dir).is_empty());
    }
    #[test]
    fn a_disk_that_is_there_twice_is_named_with_both_names() {
        // As LVM 2.03.31 prints it.
        let two = "  /dev/loop0|MoOfq8-xNhn||g\n  /dev/loop1|MoOfq8-xNhn|duplicate|g\n  /dev/vdb|||\n  /dev/vda15|||\n";
        let why = seen_twice(two, "g").unwrap();
        assert!(
            why.contains("`/dev/loop0` and `/dev/loop1`") && why.contains("Nothing was changed"),
            "{why}"
        );
        // Another group is none of our business, and two disks of one group are no copy.
        assert_eq!(seen_twice(two, "other"), None);
        assert_eq!(seen_twice("  /dev/a|A||g\n  /dev/b|B||g\n  /dev/c|||\n  /dev/d|||\n", "g"), None);
        assert_eq!(seen_twice("", "g"), None);
    }
    #[test]
    fn what_a_cut_left_is_found_and_nothing_else() {
        let lvs =
            "  pool||119|\n  vol-a|1|0|pool\n  snap-a-5|3|117|pool\n  snap-a-6|4|118|pool\n  other|||\n";
        let lvm = read_devices(lvs).unwrap();
        assert_eq!((lvm.step, lvm.devices.len()), (119, 3));
        assert!(read_devices("  vol-a|1|0|pool\n").is_none(), "without a pool nothing is known");
        // As `thin_ls` says it. All were made in the step in which the pool still is.
        let now = |step: u64, ids: &[u64]| ids.iter().map(|i| (*i, step)).collect::<Vec<_>>();
        let left = |step, pool: &[u64]| {
            let l = left_over(&lvm, step, &now(step, pool), false);
            assert_eq!(l.lost, [0; 0]);
            (l.unfinished, l.forgotten)
        };
        let six = || "snap-a-6".to_owned();
        // LVM is one ahead: only what it still has to make goes, with the device that is in its way.
        assert_eq!(left(118, &[1, 2, 3, 4]), (vec![(six(), Some(4))], vec![]));
        assert_eq!(left(118, &[1, 3]), (vec![(six(), None)], vec![]));
        // Both agree: only numbers after the last one, because LVM gives those away next.
        assert_eq!(left(119, &[1, 2, 3, 4, 5, 9]), (vec![], vec![5, 9]));
        assert_eq!(left(119, &[1, 3, 4]), (vec![], vec![]));
        // Another history: a person has restored something.
        for step in [0, 117, 120, 200] {
            assert_eq!(left(step, &[1, 2, 3, 4, 5]), (vec![], vec![]), "{step}");
        }
        // A volume is never dropped, also when it seems unfinished.
        let odd = read_devices("  pool||8|\n  vol-a|1|7|pool\n").unwrap();
        assert_eq!(left_over(&odd, 7, &now(7, &[1]), true), Left::default());
        let empty = read_devices("  pool||8|\n").unwrap();
        assert_eq!(left_over(&empty, 8, &now(8, &[1, 2]), true), Left::default());
        // In an image, whatever LVM does not know. A volume that is known stays.
        assert_eq!(left_over(&lvm, 119, &now(119, &[1, 2, 3, 5]), true).forgotten, [2, 5]);
        assert_eq!(left_over(&lvm, 117, &now(117, &[1, 2, 3, 5]), true), Left::default());
        // A finished one that LVM does not know can be somebody's volume. It is named, and stays.
        let old = read_pool_devices("  1   0\n  2 90\n  3 117\n  4 118\n  5 118\n  6 119\n").unwrap();
        let l = left_over(&lvm, 119, &old, true);
        assert_eq!((l.forgotten, l.lost), (vec![6], vec![2, 5]));
        let l = left_over(&lvm, 119, &old, false);
        assert_eq!((l.forgotten, l.lost), (vec![6], vec![5]));
        // LVM still has to make number 4, and the pool has another 4 from long ago.
        assert_eq!(left_over(&lvm, 118, &[(1, 0), (4, 60)], true).unfinished, [(six(), None)]);
        assert!(read_pool_devices("1 0\n2\n").is_none() && read_pool_devices("1 x\n").is_none());
        // What LVM hides is known to it.
        let hidden = "  pool||9|\n  [pool_tdata]|||\n  [data_vdata]|7|3|pool\n  vol-a|1|0|pool\n";
        let hidden = read_devices(hidden).unwrap();
        assert_eq!(left_over(&hidden, 9, &[(1, 0), (7, 3)], true), Left::default());
    }
}

/// With LVM, LUKS and device mapper as they are: `tests/real-disks.sh`. As root, on a machine for tests only.
#[cfg(test)]
mod real_disks {
    use super::copies::{
        base, capture, copy,
        tests::{id, mark, refused},
    };
    use super::tests::{half_made, production};
    use super::*;
    use kermanich_proto::disk::Mark;
    use std::{
        process::{Child, Command},
        sync::atomic::AtomicBool,
    };

    pub fn sh(c: &str) -> String {
        let (code, out, why) = sys::outcome(sys::LONG, "sh", &["-c", c]).unwrap();
        assert_eq!(code, Some(0), "{c}: {out} {why}");
        out.trim().to_owned()
    }
    /// A disk as a file, below a layer of device mapper that can stop everything at one moment.
    pub struct Bed {
        pub dir: PathBuf,
        group: String,
    }
    impl Bed {
        pub fn new(n: &str) -> Bed {
            let b =
                Bed { dir: std::env::temp_dir().join(format!("real-{n}")), group: format!("kermtest{n}") };
            b.clean();
            fs::create_dir_all(&b.dir).unwrap();
            sh(&format!("truncate -s 4G {}", b.file()));
            b.plug();
            sh(&format!("vgcreate {} {}", b.group, b.base()));
            b
        }
        fn file(&self) -> String {
            format!("{}/disk", self.dir.display())
        }
        fn base(&self) -> String {
            format!("/dev/mapper/{}base", self.group)
        }
        /// The layer begins 1 MiB into the file. Otherwise LVM finds its label on the loop device as well, and
        /// refuses a disk that is there twice.
        pub fn plug(&self) {
            sh(&format!(
                "l=$(losetup --find --show {}) && \
                 echo 0 $(($(blockdev --getsz $l) - 2048)) linear $l 2048 | dmsetup create {}base",
                self.file(),
                self.group
            ));
        }
        /// Everything off, whatever state it is in. `false`: something is left.
        pub fn off(&self) -> bool {
            let all = format!(
                "dmsetup ls | cut -f1 | grep -E '^(kermanich-(part-)?(vol|cap|base|copy)-|{}-)'",
                self.group
            );
            for _ in 0..10 {
                let _ = sys::run(
                    "sh",
                    &["-c", &format!("for x in $({all}); do dmsetup resume $x; dmsetup remove $x; done")],
                );
            }
            for layer in ["twin", "luks", "base"] {
                let _ = sys::run("dmsetup", &["remove", "--retry", &format!("{}{layer}", self.group)]);
            }
            let loops = format!("for l in $(losetup -n -O NAME -j {}); do losetup -d $l; done", self.file());
            let _ = sys::run("sh", &["-c", &loops]);
            sys::run("sh", &["-c", &format!("{all}; dmsetup ls | grep '^{}'", self.group)]).is_err()
        }
        fn clean(&self) {
            // Nothing here may wait for a stopped device, also when a test has failed.
            let all = format!(
                "dmsetup resume --noudevsync {0}base; for x in $(dmsetup ls | cut -f1 | grep '^{0}-'); do \
                 dmsetup resume --noudevsync $x; done",
                self.group
            );
            let _ = sys::run("sh", &["-c", &all]);
            // A program that was ended just now may still hold it for a moment.
            for _ in 0..50 {
                if sys::unmount_below(&self.dir.join("volumes")).is_ok() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(100));
            }
            self.off();
            let _ = fs::remove_dir_all(&self.dir);
        }
        pub fn lvm(&self) -> Lvm {
            Lvm {
                group: Some(self.group.clone()),
                inside: None,
                data: self.dir.clone(),
                mounts: self.dir.join("volumes"),
                promise: 1.0,
                checked: Mutex::new(false),
                changes: RwLock::default(),
                early: Early::default(),
                stale: AtomicBool::new(true),
                lost: Mutex::default(),
                machine: OnceLock::new(),
            }
        }
        /// The power goes some time from now. Gives the last number that was acknowledged before.
        fn cut(&self, round: u64, w: &Writer, end: &AtomicBool) -> u64 {
            std::thread::sleep(Duration::from_millis(1000 + round * 370 % 900));
            sh(&format!("dmsetup suspend --nolockfs --noflush {}base", self.group));
            let acked = number(&self.dir.join("acked"));
            sh(&format!("cp --sparse=always {} {}/after", self.file(), self.dir.display()));
            // What happens from here on is not in the copy.
            end.store(true, Ordering::Relaxed);
            sh(&format!("kill -9 -{}; dmsetup resume {}base", w.0.id(), self.group));
            acked
        }
        fn power_on(&self, round: u64, at: &Path, mut w: Writer) {
            w.end();
            for _ in 0..50 {
                if sys::unmount_below(at).is_ok() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(100));
            }
            assert!(self.off(), "round {round}: something is left of it");
            sh(&format!("mv {}/after {}", self.dir.display(), self.file()));
            self.plug();
        }
        /// The power goes, for the pool and for the notes of the agent in `v`. The program goes on as soon as `go_on`
        /// is called, on a disk that is thrown away by `back`.
        pub fn stop<T>(&self, look: impl FnOnce() -> T) -> T {
            sh(&format!("dmsetup suspend --nolockfs --noflush {}base", self.group));
            let seen = look();
            sh(&format!(
                "cd {0} && cp --sparse=always {1} after && rm -rf after-v && cp -a v after-v",
                self.dir.display(),
                self.file()
            ));
            seen
        }
        pub fn go_on(&self) {
            sh(&format!("dmsetup resume {}base", self.group));
        }
        pub fn back(&self, round: u64) {
            assert!(self.off(), "round {round}: something is left of it");
            sh(&format!(
                "cd {0} && mv after {1} && rm -rf v && mv after-v v",
                self.dir.display(),
                self.file()
            ));
            self.plug();
        }
        fn mapped(&self, name: &str) -> String {
            format!("{}-{}", self.group, name.replace('-', "--"))
        }
    }
    impl Drop for Bed {
        fn drop(&mut self) {
            self.clean();
        }
    }
    const VOL: &str = "vol-real";
    fn key() -> Hidden {
        Hidden::new(vec![7; 64])
    }
    /// Devices for which an `ALERT` asked a person.
    fn told(d: &Lvm) -> Vec<u64> {
        d.lost.lock().unwrap().clone()
    }
    fn snaps(d: &Lvm) -> Vec<String> {
        d.list().unwrap().into_keys().filter(|n| n.starts_with("snap-")).collect()
    }
    /// A program that writes a number, waits until the disk has it, says so outside, and makes the pool work.
    /// It adds the number to `all`, and writes it over the last one in `n`. Only `all` can be held to it: a cut after
    /// `n` was emptied and before it is written leaves `n` empty, on every disk.
    struct Writer(Child);
    impl Writer {
        fn new(at: &Path, dir: &Path) -> Writer {
            use std::os::unix::process::CommandExt;
            let c = format!(
                "cd {} && i=$(tail -n 1 all 2>/dev/null || echo 0); while i=$((i+1)); echo $i > n && sync n && \
                 echo $i >> all && sync all && echo $i > {}/acked; do dd if=/dev/urandom of=f$((i%5)) bs=1M count=8 2>/dev/null; done",
                at.display(),
                dir.display()
            );
            Writer(Command::new("sh").args(["-c", &c]).process_group(0).spawn().unwrap())
        }
        fn end(&mut self) {
            let _ = sys::run("sh", &["-c", &format!("kill -9 -{}", self.0.id())]);
            let _ = self.0.wait();
            // What the shell had started ends a moment later, and until then the volume is in use.
            let gone = format!("kill -0 -{} 2>/dev/null", self.0.id());
            for _ in 0..300 {
                if sys::run("sh", &["-c", &gone]).is_err() {
                    return;
                }
                std::thread::sleep(Duration::from_millis(100));
            }
            panic!("the writer does not end");
        }
    }
    impl Drop for Writer {
        fn drop(&mut self) {
            // Not `wait`: one that hangs with its disk ends only after the bed has let it go on.
            let _ = sys::run("sh", &["-c", &format!("kill -9 -{}", self.0.id())]);
        }
    }
    /// The group as LVM writes it down in the middle of `lvremove`.
    fn half_removed(group: &str, gone: &str, id: u64, step: u64) -> String {
        let (mut out, mut pool, mut depth) = (String::new(), false, 0);
        for l in group.lines() {
            let t = l.trim();
            if depth > 0 || (!gone.is_empty() && t == format!("{gone} {{")) {
                depth += t.ends_with('{') as i32 - (t == "}") as i32;
                continue;
            }
            pool |= t == r#"type = "thin-pool""#;
            if pool && t.starts_with("transaction_id = ") {
                out += &format!("transaction_id = {step}\n");
                continue;
            }
            out += &format!("{l}\n");
            if pool && t.starts_with("discards = ") {
                out += &format!("message1 {{\ndelete = {id}\n}}\n");
                pool = false;
            }
        }
        out
    }
    #[test]
    fn a_message_that_lvm_has_written_down_is_seen() {
        let group = "g {\n\tlogical_volumes {\n\t\tpool {\n\t\t\tsegment1 {\n\t\t\t\ttype = \"thin-pool\"\n\
                     \t\t\t\ttransaction_id = 5\n\t\t\t\tdiscards = \"passdown\"\n\t\t\t}\n\t\t}\n\
                     \t\tsnap-a {\n\t\t\tsegment1 {\n\t\t\t\ttransaction_id = 4\n\t\t\t}\n\t\t}\n\t}\n}\n";
        assert!(!messages(group) && !messages("message {\n") && !messages("# message1 {\n"));
        let half = half_removed(group, "snap-a", 7, 6);
        assert!(messages(&half) && half.contains("transaction_id = 6\n") && half.contains("delete = 7\n"));
        assert!(!half.contains("snap-a") && half.matches('{').count() == half.matches('}').count(), "{half}");
        assert!(half_removed(group, "", 7, 5).contains("transaction_id = 4\n"));
    }
    fn number(p: &Path) -> u64 {
        fs::read_to_string(p).ok().and_then(|t| t.trim().parse().ok()).unwrap_or(0)
    }

    /// After a cut everything that was acknowledged is there. `n` itself may be empty, or have zero bytes in place of the
    /// next number: the cut came while it was written anew. ext4 notes the length and the room of a file before the
    /// data is there, and room without data reads as zeros. Blocks that the pool had lost would not: below LUKS they
    /// become noise. In both cases `all` has the number.
    fn nothing_lost(d: &Lvm, at: &Path, round: u64, acked: u64) {
        assert_eq!(told(d), [0; 0], "round {round}: a cut leaves nothing that a person has to look at");
        let all = fs::read_to_string(at.join("all")).unwrap_or_default();
        let was = all.lines().filter_map(|l| l.parse().ok()).max().unwrap_or(0u64);
        let n = fs::read_to_string(at.join("n")).unwrap_or_else(|e| e.to_string());
        let unfinished = n.bytes().all(|b| b == 0);
        if was < acked || (number(&at.join("n")) < acked && !unfinished) {
            sh(&format!("ls -la --full-time {0} >&2; tail -n 3 {0}/all >&2", at.display()));
            panic!("round {round}: {was} is there, {n:?} in `n`, and {acked} was acknowledged");
        }
        if round > 1 && unfinished {
            println!("round {round}: the cut came while `n` was written anew. {was} is there");
        }
    }

    /// The power goes while a program writes and snapshots come and go. `ROUNDS`: how often, 60 without it.
    #[test]
    #[ignore = "needs root and LVM"]
    fn a_power_cut_costs_nothing_that_was_acknowledged() {
        let rounds = std::env::var("ROUNDS").ok().and_then(|n| n.parse().ok()).unwrap_or(60u64);
        let (b, k) = (Bed::new("cut"), key());
        b.lvm().create(VOL, (1 << 30) + LUKS_BYTES, "ext4", Some(&k), None).unwrap();
        let mut acked = 0;
        for round in 1..=rounds {
            let d = b.lvm();
            // The first command after the start, as in the agent.
            let left = snaps(&d);
            for n in &left {
                d.remove(n).unwrap_or_else(|e| panic!("round {round}: {e}"));
            }
            // Twice, because one that fails is followed by a repair, and must not be needed here.
            for n in ["snap-probe-1", "snap-probe-2"] {
                d.snapshot(VOL, n).unwrap_or_else(|e| panic!("round {round}, no snapshot is possible: {e}"));
                d.remove(n).unwrap();
            }
            let at = d.mount(VOL, "ext4", Some(&k)).unwrap_or_else(|e| panic!("round {round}: {e}"));
            nothing_lost(&d, &at, round, acked);
            let (end, w) = (AtomicBool::new(false), Writer::new(&at, &b.dir));
            std::thread::scope(|s| {
                s.spawn(|| {
                    let name = |n: u64| format!("snap-r{round}-{n}");
                    for n in 1.. {
                        if end.load(Ordering::Relaxed) {
                            break;
                        }
                        let _ = d.snapshot(VOL, &name(n));
                        if n > 2 {
                            let _ = d.remove(&name(n - 2));
                        }
                    }
                });
                acked = b.cut(round, &w, &end);
            });
            b.power_on(round, &at, w);
            println!("round {round}: {acked} acknowledged, {} snapshots were there", left.len());
        }
    }
    /// Name, origin and mark of everything in the group.
    fn marks(d: &Lvm) -> BTreeMap<String, (String, String)> {
        d.said().unwrap().into_iter().map(|s| (s.name, (s.origin, s.tags.join(",")))).collect()
    }
    /// What LVM, the pool and the kernel know, for a test that fails. It changes nothing.
    fn picture(d: &Lvm) -> String {
        let (g, pool) = (d.group(), format!("{}-tpool", d.device(POOL)));
        let say = |r: Result<String, String>| r.unwrap_or_else(|e| format!("({e})"));
        let what = "lv_name,origin,thin_id,transaction_id,lv_active,lv_tags";
        let file = d.data.join("picture.vg");
        let written = d.lvm("vgcfgbackup", &["-f", &file.to_string_lossy(), g]);
        let written = written.and_then(|_| fs::read_to_string(&file).map_err(|e| e.to_string()));
        let map = "dmsetup message \"$0\" 0 reserve_metadata_snap; thin_ls -m -o DEV,TRANSACTION,CREATE_TIME \
                   \"$1\"; dmsetup message \"$0\" 0 release_metadata_snap";
        [
            say(d.lvm("lvs", &["-a", "-o", what, g])),
            say(sys::run("dmsetup", &["status"])),
            say(sys::run("dmsetup", &["table"])),
            say(sys::run("sh", &["-c", map, &pool, &format!("{}_tmeta", d.device(POOL))])),
            say(sys::run("sh", &["-c", "dmesg | tail -n 15"])),
            say(written),
        ]
        .join("\n---\n")
    }
    #[test]
    #[ignore = "needs root and LVM"]
    fn lvm_keeps_the_mark_and_the_origin_of_a_copy() {
        let (b, k, other) = (Bed::new("mark"), key(), Hidden::new(vec![9; 64]));
        let d = b.lvm();
        let (cap, one, two) = (capture(&id(9)), copy(&mark(1)), copy(&mark(2)));
        let bytes = (1 << 28) + LUKS_BYTES;
        d.create(VOL, bytes, "ext4", Some(&k), None).unwrap();
        let at = d.mount(VOL, "ext4", Some(&k)).unwrap();
        sh(&format!("echo first > {0}/said && sync {0}/said", at.display()));
        d.unmount(VOL).unwrap();

        // The original: a key of its own, then closed for writing.
        d.snapshot(VOL, "snap-real-1").unwrap();
        d.restore("snap-real-1", &cap, Some((&k, &other))).unwrap();
        d.change("lvchange", &["-pr", &format!("{}/{cap}", b.group)]).unwrap();
        d.lvm("lvchange", &["-an", &format!("{}/{cap}", b.group)]).unwrap();
        d.lvm("lvchange", &["-ay", "-K", &format!("{}/{cap}", b.group)]).unwrap();
        let write = format!("dd if=/dev/zero of={} bs=4096 count=1 oflag=direct", d.device(&cap));
        assert!(sys::run("sh", &["-c", &write]).is_err(), "nothing writes to the original");
        // It needs neither the snapshot nor the volume that it came from.
        d.remove("snap-real-1").unwrap();
        d.remove(VOL).unwrap();

        // Copies of it can be written to. The mark is there at once, and stays with another name.
        for (n, name) in [(1, &one), (2, &two)] {
            let part = d.begin_copy(&mark(n), copies::Of::Disk(&cap)).unwrap();
            assert_eq!(marks(&d)[&part], (cap.clone(), mark(n).tag()), "in the command that makes it");
            d.rename(&part, name).unwrap();
            assert_eq!(marks(&d)[name], (cap.clone(), mark(n).tag()));
        }
        assert_eq!(marks(&d)[&cap].1, "", "the original has none");
        let at = d.mount(&one, "ext4", Some(&other)).unwrap();
        sh(&format!("grep -q first {0}/said && echo second > {0}/said && sync {0}/said", at.display()));
        // A snapshot of a copy, also the one that `settle` makes, must not look like a copy.
        d.snapshot(&one, "snap-real-2").unwrap();
        assert_eq!(marks(&d)["snap-real-2"], (one.clone(), String::new()));
        d.remove("snap-real-2").unwrap();
        d.unmount(&one).unwrap();

        // After a start of the machine all of it still says the same.
        let before = marks(&d);
        assert!(b.off());
        b.plug();
        let d = b.lvm();
        d.list().unwrap();
        assert_eq!(marks(&d), before);

        // To LVM an empty condition is one that fits what has no mark. It took the original in the first run.
        d.snapshot(&one, "snap-real-3").unwrap();
        let before = marks(&d);
        for (name, mark, origin) in refused(&cap) {
            assert!(d.remove_marked(&name, &mark, &origin).is_err(), "{name} with {mark:?} of {origin:?}");
            assert_eq!(marks(&d), before, "{name} with {mark:?} of {origin:?}");
        }
        // And whole ones that do not fit this disk, so that LVM itself has to say no.
        let elsewhere = Mark { pool: id(8), ..mark(1) }.tag();
        for (mark, origin) in [(elsewhere, cap.clone()), (mark(1).tag(), capture(&id(8)))] {
            let e = d.remove_marked(&one, &mark, &origin).unwrap_err();
            assert!(e.contains("LVM says another"), "{e}");
            assert_eq!(marks(&d), before);
        }
        d.remove_marked(&one, &mark(1).tag(), &cap).unwrap();
        assert!(!marks(&d).contains_key(&one));

        // Kept by a person: without the mark nothing takes it.
        d.change("lvchange", &["--deltag", &mark(2).tag(), &format!("{}/{two}", b.group)]).unwrap();
        d.remove_marked(&two, &mark(2).tag(), &cap).unwrap_err();
        assert_eq!(marks(&d)[&two], (cap.clone(), String::new()));

        // The other copies have shown nothing of what one of them wrote.
        let at = d.mount(&two, "ext4", Some(&other)).unwrap();
        sh(&format!("grep -q first {}/said", at.display()));
        // LVM lets an original go under its copies. They stay whole, and say no origin any more. So we have to refuse.
        d.remove(&cap).unwrap();
        assert_eq!(marks(&d)[&two].0, "");
        sh(&format!("cat {}/said", at.display()));
        d.unmount(&two).unwrap();
        assert_eq!(told(&d), [0; 0]);
    }
    /// The power goes while copies come and go. Whatever is there afterwards has its mark, or is an original.
    #[test]
    #[ignore = "needs root and LVM"]
    fn no_power_cut_leaves_a_copy_without_a_mark() {
        let rounds = std::env::var("ROUNDS").ok().and_then(|n| n.parse().ok()).unwrap_or(60u64);
        let (b, k, from) = (Bed::new("markcut"), key(), base(&id(3)));
        b.lvm().create(VOL, (1 << 30) + LUKS_BYTES, "ext4", Some(&k), None).unwrap();
        b.lvm().snapshot(VOL, &from).unwrap();
        let (mut acked, mut n, mut seen, mut parts) = (0, 1, 0, 0);
        for round in 1..=rounds {
            let d = b.lvm();
            d.list().unwrap_or_else(|e| panic!("round {round}: {e}\n{}", picture(&d)));
            for s in d.said().unwrap() {
                let whole = s.name.trim_start_matches("part-");
                if !whole.starts_with("copy-") {
                    continue;
                }
                let m = s.mark().unwrap_or_else(|| panic!("round {round}: {s:?} has no mark"));
                assert_eq!((whole, &s.origin), (copy(&m).as_str(), &from), "round {round}");
                if whole == s.name {
                    d.remove_marked(&s.name, &m.tag(), &from).unwrap();
                } else {
                    d.part(whole).unwrap();
                    parts += 1;
                }
                seen += 1;
                assert!(!marks(&d).contains_key(&s.name), "round {round}: {}", s.name);
            }
            assert_eq!(marks(&d)[&from], (VOL.into(), String::new()), "round {round}");
            let at = d.mount(VOL, "ext4", Some(&k)).unwrap_or_else(|e| panic!("round {round}: {e}"));
            nothing_lost(&d, &at, round, acked);
            let (end, w) = (AtomicBool::new(false), Writer::new(&at, &b.dir));
            std::thread::scope(|s| {
                s.spawn(|| {
                    while !end.load(Ordering::Relaxed) {
                        n += 1;
                        let _ = d.copy(&from, &mark(n), Some((&k, &k)));
                        if n > 3 {
                            let old = mark(n - 2);
                            let _ = d.remove_marked(&copy(&old), &old.tag(), &from);
                        }
                    }
                });
                acked = b.cut(round, &w, &end);
            });
            b.power_on(round, &at, w);
        }
        println!("{n} copies were made, {seen} were there after a cut, {parts} of them unfinished");
        assert!(seen > rounds / 2, "(control) the cuts came while copies were there");
    }
    /// One pass, as the agent does it.
    fn trim(d: &Lvm) -> Result<(), String> {
        let mut from = 0;
        loop {
            match d.trim(VOL, from, 1 << 30)? {
                Step::More => from += 1 << 30,
                Step::End => return Ok(()),
                Step::Busy => std::thread::sleep(Duration::from_millis(20)),
            }
        }
    }
    const MIB: u64 = 1 << 20;
    #[test]
    #[ignore = "needs root and LVM"]
    fn a_trim_gives_back_the_room_of_deleted_files() {
        let (b, k) = (Bed::new("trim"), key());
        let d = b.lvm();
        d.create(VOL, (2 << 30) + LUKS_BYTES, "ext4", Some(&k), None).unwrap();
        let at = d.mount(VOL, "ext4", Some(&k)).unwrap();
        let fill =
            || sh(&format!("cd {} && dd if=/dev/urandom of=big bs=1M count=900 && sync", at.display()));
        let delete = || sh(&format!("cd {} && rm big && sync", at.display()));
        // After the first mount ext4 writes its tables of inodes in the background, here 32 MiB. They are no file.
        let (mut was, mut calm) = (d.taken(VOL).unwrap(), 0);
        for _ in 0..120 {
            std::thread::sleep(Duration::from_secs(1));
            let now = d.taken(VOL).unwrap();
            calm = if now.volume == was.volume { calm + 1 } else { 0 };
            was = now;
            if calm == 10 {
                break;
            }
        }
        assert_eq!(calm, 10, "(control) an empty file system comes to rest");
        let empty = d.pool().unwrap().used;
        fill();
        let full = d.taken(VOL).unwrap();
        // `used` is the higher one of data and metadata, and an empty pool begins with 12 % of its metadata.
        assert!(full.pool > was.pool + 890 * MIB && d.pool().unwrap().used > empty + 10);
        delete();
        std::thread::sleep(Duration::from_secs(6));
        assert!(d.taken(VOL).unwrap().pool + 10 * MIB > full.pool, "without a trim nothing comes back");
        trim(&d).unwrap();
        let after = d.taken(VOL).unwrap();
        println!("{} MiB before, {} full, {} after", was.pool / MIB, full.pool / MIB, after.pool / MIB);
        assert!(after.pool < was.pool + 20 * MIB && after.volume < was.volume + 20 * MIB);
        assert!(d.pool().unwrap().used <= empty + 1);

        // What a snapshot holds comes back only when it goes.
        fill();
        d.snapshot(VOL, "snap-real-1").unwrap();
        delete();
        std::thread::sleep(Duration::from_secs(6));
        let before = d.taken(VOL).unwrap();
        trim(&d).unwrap();
        let after = d.taken(VOL).unwrap();
        assert!(before.volume > after.volume + 890 * MIB && before.pool < after.pool + 20 * MIB);
        let held = d.pool().unwrap().held.expect("the volume is switched on");
        assert!((850 * MIB..1100 * MIB).contains(&held), "{} MiB are held", held / MIB);
        d.remove("snap-real-1").unwrap();
        assert!(d.taken(VOL).unwrap().pool < was.pool + 20 * MIB);
        assert_eq!(d.pool().unwrap().held, None);

        // One that is stopped is left alone.
        let dev = b.mapped(VOL);
        sh(&format!("dmsetup suspend {dev}"));
        let r = d.trim(VOL, 0, 1 << 30);
        sh(&format!("dmsetup resume {dev}"));
        assert_eq!(r, Ok(Step::Busy));
        d.unmount(VOL).unwrap();
        assert!(
            d.trim(VOL, 0, 1 << 30).unwrap_err().contains("not mounted"),
            "never the disk of the machine"
        );
    }
    /// The disk below stops answering in the middle: the kernel then does not even end the program that is killed.
    #[test]
    #[ignore = "needs root and LVM"]
    fn a_trim_that_hangs_is_left_behind() {
        let (b, k) = (Bed::new("trimhang"), key());
        let d = b.lvm();
        d.create(VOL, (1 << 30) + LUKS_BYTES, "ext4", Some(&k), None).unwrap();
        let at = d.mount(VOL, "ext4", Some(&k)).unwrap();
        sh(&format!(
            "cd {} && dd if=/dev/urandom of=big bs=1M count=500 && sync && rm big && sync",
            at.display()
        ));
        std::thread::sleep(Duration::from_secs(6));
        sh(&format!("dmsetup suspend --nolockfs --noflush {}base", b.group));
        let begin = std::time::Instant::now();
        let r = d.trim(VOL, 0, 1 << 30);
        let took = begin.elapsed();
        sh(&format!("dmsetup resume {}base", b.group));
        assert!(r.as_ref().is_err_and(|e| e.contains("did not end")), "{r:?}");
        assert!(took < crate::trim::HANGS + Duration::from_secs(5), "{took:?}");
        // It goes on as if nothing had been.
        std::thread::sleep(Duration::from_secs(2));
        trim(&d).unwrap();
        assert!(d.taken(VOL).unwrap().volume < 100 * MIB);
    }
    /// The power goes while a program writes and deletes, and a trim runs: nothing that is in use may be given away.
    /// `TRIMS`: how often, 20 without it.
    #[test]
    #[ignore = "needs root and LVM"]
    fn a_power_cut_in_a_trim_takes_nothing_that_is_used() {
        let rounds = std::env::var("TRIMS").ok().and_then(|n| n.parse().ok()).unwrap_or(20u64);
        let (b, k) = (Bed::new("trimcut"), key());
        let d = b.lvm();
        d.create(VOL, (1 << 30) + LUKS_BYTES, "ext4", Some(&k), None).unwrap();
        let at = d.mount(VOL, "ext4", Some(&k)).unwrap();
        // Files that stay, in between others that go.
        sh(&format!(
            "cd {} && for i in $(seq 60); do dd if=/dev/urandom of=keep$i bs=100K count=7; dd if=/dev/urandom \
             of=go$i bs=100K count=9; done 2>/dev/null; sha256sum keep* > sums && sync && rm go* && sync",
            at.display()
        ));
        d.unmount(VOL).unwrap();
        let (mut acked, mut all) = (0, 0);
        for round in 1..=rounds {
            let d = b.lvm();
            let at = d.mount(VOL, "ext4", Some(&k)).unwrap_or_else(|e| panic!("round {round}: {e}"));
            nothing_lost(&d, &at, round, acked);
            sh(&format!("cd {} && sha256sum --quiet -c sums", at.display()));
            let (end, w) = (AtomicBool::new(false), Writer::new(&at, &b.dir));
            let done = std::sync::atomic::AtomicU64::new(0);
            std::thread::scope(|s| {
                s.spawn(|| {
                    while !end.load(Ordering::Relaxed) {
                        if d.trim(VOL, 0, 1 << 30) == Ok(Step::More) {
                            done.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                });
                acked = b.cut(round, &w, &end);
            });
            all += done.load(Ordering::Relaxed);
            b.power_on(round, &at, w);
        }
        println!("{rounds} cuts, {all} trims");
        assert!(all > rounds, "there was a trim in most of the rounds");
        let d = b.lvm();
        let at = d.mount(VOL, "ext4", Some(&k)).unwrap();
        sh(&format!("cd {} && sha256sum --quiet -c sums", at.display()));
        sys::unmount_below(&at).unwrap();
        sh(&format!("e2fsck -fn {}", d.inner(VOL)));
    }
    fn is_stopped(device: &str) -> bool {
        let d = fs::canonicalize(format!("/dev/mapper/{device}")).unwrap();
        let of = d.file_name().unwrap().to_string_lossy().into_owned();
        fs::read_to_string(format!("/sys/class/block/{of}/dm/suspended")).unwrap().trim() == "1"
    }
    /// A volume that a program writes to.
    fn in_use(b: &Bed) -> (Lvm, Writer) {
        let d = b.lvm();
        d.create(VOL, (1 << 29) + LUKS_BYTES, "ext4", Some(&key()), None).unwrap();
        let at = d.mount(VOL, "ext4", Some(&key())).unwrap();
        let w = Writer::new(&at, &b.dir);
        assert!(goes_on(b), "(control) the program writes");
        (d, w)
    }
    fn goes_on(b: &Bed) -> bool {
        let was = number(&b.dir.join("acked"));
        (0..300).any(|_| {
            std::thread::sleep(Duration::from_millis(100));
            number(&b.dir.join("acked")) > was + 1
        })
    }
    fn ends(d: &Lvm, mut w: Writer) {
        w.end();
        d.unmount(VOL).unwrap();
        d.mount(VOL, "ext4", Some(&key())).unwrap();
        d.unmount(VOL).unwrap();
    }
    /// The process of an LVM command that works on something in this group.
    fn command_of(program: &str, group: &str) -> Option<rustix::process::Pid> {
        fs::read_dir("/proc").unwrap().flatten().find_map(|e| {
            let line = fs::read_to_string(e.path().join("cmdline")).ok()?;
            let ours = line.starts_with(program) && line.contains(group);
            ours.then(|| rustix::process::Pid::from_raw(e.file_name().to_str()?.parse().ok()?))?
        })
    }

    /// `KILLS`: how often, 60 without it.
    #[test]
    #[ignore = "needs root and LVM"]
    fn a_snapshot_command_that_is_killed_stops_no_program() {
        let kills = std::env::var("KILLS").ok().and_then(|n| n.parse().ok()).unwrap_or(60u64);
        let b = Bed::new("kill");
        let (d, w) = in_use(&b);
        let (vol, mut while_stopped, mut failed, mut kept) = (b.mapped(VOL), 0, 0, 0);
        for n in 1..=kills {
            let name = format!("snap-real-{n}");
            let end = AtomicBool::new(false);
            let (r, hit) = std::thread::scope(|s| {
                let killer = s.spawn(|| {
                    let pid = loop {
                        match command_of("lvcreate", &b.group) {
                            Some(p) => break p,
                            None if end.load(Ordering::Relaxed) => return false,
                            None => {}
                        }
                    };
                    // Two of three in the moment in which the volume is stopped, the others anywhere.
                    let anywhere = Duration::from_millis(n * 7 % 150);
                    let since = std::time::Instant::now();
                    while !end.load(Ordering::Relaxed) {
                        let now = if n % 3 == 0 { since.elapsed() > anywhere } else { is_stopped(&vol) };
                        if now {
                            let r = rustix::process::kill_process(pid, rustix::process::Signal::KILL);
                            return n % 3 != 0 && r.is_ok();
                        }
                    }
                    false
                });
                let r = d.snapshot(VOL, &name);
                end.store(true, Ordering::Relaxed);
                (r, killer.join().unwrap())
            });
            assert!(!is_stopped(&vol), "round {n}: {r:?}");
            assert!(goes_on(&b), "round {n}: the program hangs. {r:?}");
            (while_stopped, failed) = (while_stopped + u32::from(hit), failed + u32::from(r.is_err()));
            // One that is there after an error was made while the volume was stopped, so it is a good one.
            let there = snaps(&d);
            assert!(r.is_err() || there.contains(&name), "round {n}: it is not there");
            kept += u32::from(r.is_err() && there.contains(&name));
            // The next command works.
            for old in there {
                d.remove(&old).unwrap_or_else(|e| panic!("round {n}: {e}"));
            }
        }
        println!(
            "{failed} of {kills} commands failed, {while_stopped} killed with the volume stopped, {kept} were done"
        );
        assert!(while_stopped >= kills as u32 / 6, "(control) hardly any was ended at the right moment");
        d.snapshot(VOL, "snap-real-0").unwrap();
        ends(&d, w);
    }
    #[test]
    #[ignore = "needs root and LVM"]
    fn an_agent_that_starts_lets_stopped_volumes_go_on() {
        let b = Bed::new("start");
        let (_, w) = in_use(&b);
        let (vol, pool) = (b.mapped(VOL), b.mapped("pool-tpool").replace("pool--tpool", "pool-tpool"));
        let begins = std::time::Instant::now;
        for what in [vec![&vol], vec![&vol, &pool]] {
            what.iter().for_each(|x| drop(sh(&format!("dmsetup suspend --nolockfs {x}"))));
            let at = begins();
            b.lvm().list().unwrap();
            assert!(at.elapsed() < Duration::from_secs(60), "{what:?}: {:?}", at.elapsed());
            assert!(what.iter().all(|x| !is_stopped(x)) && goes_on(&b), "{what:?}");
        }
        // With a new table, which is of a change that LVM knows nothing of.
        let table = || sh(&format!("dmsetup table {vol}"));
        let was = table();
        let (start, rest) = was.split_once(' ').unwrap();
        let (length, rest) = rest.split_once(' ').unwrap();
        let more = length.parse::<u64>().unwrap() + 8192;
        sh(&format!(
            "dmsetup load {vol} --table '{start} {more} {rest}' && dmsetup suspend --nolockfs {vol}"
        ));
        b.lvm().list().unwrap();
        assert!(!is_stopped(&vol) && goes_on(&b));
        assert_eq!(table(), was);
        // While an LVM command works on the group it may be the one that has stopped it.
        let d = b.lvm();
        let lock = d.no_command_runs().unwrap();
        sh(&format!("dmsetup suspend --nolockfs {vol}"));
        let e = d.list().unwrap_err();
        assert!(e.contains("still works on this group") && is_stopped(&vol), "{e}");
        drop(lock);
        d.list().unwrap();
        assert!(goes_on(&b));
        ends(&d, w);
    }
    /// What an LVM command does that sees the LUKS device on a stopped volume, and what ours do.
    #[test]
    #[ignore = "needs root and LVM"]
    fn a_stopped_volume_holds_no_command() {
        let b = Bed::new("scan");
        let (d, w) = in_use(&b);
        d.list().unwrap();
        sh(&format!("dmsetup suspend --nolockfs {}", b.mapped(VOL)));
        let at = std::time::Instant::now();
        let hangs = sys::run_for(Duration::from_secs(8), "lvs", &[&b.group]);
        println!("lvs as the machine has it: {hangs:?} after {:?}", at.elapsed());
        // By its name, because one that is ending has no command line any more.
        let runs = || sys::run("pgrep", &["-x", "lvs"]).is_ok();
        println!(
            "after SIGKILL it is {}",
            if runs() { "still there, and waits in the kernel" } else { "gone" }
        );
        let at = std::time::Instant::now();
        d.list().unwrap();
        d.pool().unwrap();
        assert!(at.elapsed() < Duration::from_secs(30), "{:?}", at.elapsed());
        assert!(is_stopped(&b.mapped(VOL)), "(control) all of this was with a stopped volume");
        b.lvm().list().unwrap();
        assert!(goes_on(&b));
        let gone = (0..100).any(|_| {
            std::thread::sleep(Duration::from_millis(100));
            !runs()
        });
        assert!(gone, "nothing is left of the command that hung");
        ends(&d, w);
    }
    #[test]
    #[ignore = "needs root and LVM"]
    fn a_group_that_lies_on_luks_of_a_person_is_found() {
        let (b, k) = (Bed::new("luks"), key());
        let (g, base, file) = (&b.group, b.base(), b.dir.join("key"));
        fs::write(&file, k.reveal()).unwrap();
        sh(&format!(
            "vgremove -y {g} && wipefs -aq {base} && cryptsetup -q luksFormat --pbkdf pbkdf2 --pbkdf-force-iterations \
             1000 --key-file {0} {base} && cryptsetup open --key-file {0} {base} {g}luks && vgcreate {g} /dev/mapper/{g}luks",
            file.display()
        ));
        let d = b.lvm();
        d.create(VOL, (1 << 28) + LUKS_BYTES, "ext4", Some(&k), None).unwrap();
        d.mount(VOL, "ext4", Some(&k)).unwrap();
        d.snapshot(VOL, "snap-real-1").unwrap();
        assert!(b.lvm().list().unwrap().contains_key("snap-real-1"));
        d.unmount(VOL).unwrap();
    }
    #[test]
    #[ignore = "needs root and LVM"]
    fn a_device_that_lvm_has_forgotten_stops_no_snapshot() {
        let (b, k) = (Bed::new("forgot"), key());
        b.lvm().create(VOL, (1 << 28) + LUKS_BYTES, "ext4", Some(&k), None).unwrap();
        let pool = format!("{}-tpool", b.mapped("pool"));
        // Found when the agent starts, and also after the command that fails because of it.
        sh(&format!("dmsetup message {pool} 0 'create_thin 2'"));
        let d = b.lvm();
        d.snapshot(VOL, "snap-real-1").unwrap();
        sh(&format!("dmsetup message {pool} 0 'create_thin 3'"));
        assert!(d.snapshot(VOL, "snap-real-2").is_err());
        d.snapshot(VOL, "snap-real-3").unwrap();
        assert_eq!(snaps(&d), ["snap-real-1", "snap-real-3"]);
        // Both the volume and what was made before are still there.
        d.mount(VOL, "ext4", Some(&k)).unwrap();
        d.unmount(VOL).unwrap();
    }
    /// The three states between the steps of `lvremove`, written down as LVM does it.
    #[test]
    #[ignore = "needs root and LVM"]
    fn a_removal_that_was_cut_leaves_nothing_in_the_pool() {
        let (b, k) = (Bed::new("half"), key());
        b.lvm().create(VOL, (1 << 28) + LUKS_BYTES, "ext4", Some(&k), None).unwrap();
        let (g, pool) = (b.group.clone(), format!("{}-tpool", b.mapped("pool")));
        let step = || sh(&format!("dmsetup status {pool} | cut -d' ' -f4")).trim().parse::<u64>().unwrap();
        let ids = |d: &Lvm| {
            let t = d.lvm("lvs", &["-a", "--noheadings", "-o", "lv_name,thin_id", &g]).unwrap();
            let row = |l: &str| {
                Some((l.split_whitespace().next()?.into(), l.split_whitespace().nth(1)?.parse().ok()?))
            };
            t.lines().filter_map(row).collect::<BTreeMap<String, u64>>()
        };
        let in_pool = || {
            sh(&format!("dmsetup message {pool} 0 reserve_metadata_snap"));
            let t = sh(&format!("thin_ls -m --no-headers -o DEV /dev/mapper/{}_tmeta", b.mapped("pool")));
            sh(&format!("dmsetup message {pool} 0 release_metadata_snap"));
            t.split_whitespace().map(|n| n.parse().unwrap()).collect::<BTreeSet<u64>>()
        };
        let known = |d: &Lvm| ids(d).into_values().collect::<BTreeSet<u64>>();
        // `gone`: LVM has forgotten it already. `step`: where LVM thinks that the pool is.
        let write = |gone: &str, id: u64, step: u64| {
            let (old, new) = (b.dir.join("was.vg"), b.dir.join("half.vg"));
            sh(&format!("rm -f {0}; vgcfgbackup -f {0} {g}", old.display()));
            let t = half_removed(&fs::read_to_string(&old).unwrap(), gone, id, step);
            assert!(messages(&t), "(control) {t}");
            fs::write(&new, t).unwrap();
            sh(&format!("vgcfgrestore --force -y -f {} {g}", new.display()));
        };
        let d = b.lvm();
        // What LVM does without our help. If this fails, LVM is repaired, and `settle` can go.
        d.snapshot(VOL, "snap-a").unwrap();
        write("", 99, step());
        let a = ids(&d)["snap-a"];
        d.lvm("lvremove", &["--yes", &format!("{g}/snap-a")]).unwrap();
        assert!(!known(&d).contains(&a) && in_pool().contains(&a), "(control) LVM leaves {a} in the pool");
        sh(&format!("dmsetup message {pool} 0 'delete {a}'"));
        assert_eq!(known(&d), in_pool());

        for off in [false, true] {
            let stop = || {
                if off {
                    sh(&format!("vgchange -an {g}"));
                }
            };
            let d = b.lvm();
            for n in ["snap-a", "snap-b", "snap-c"] {
                d.snapshot(VOL, n).unwrap();
            }
            // Written down, and the pool has not heard of it.
            write("snap-a", ids(&d)["snap-a"], step() + 1);
            stop();
            let d = b.lvm();
            d.remove("snap-b").unwrap();
            assert_eq!(known(&d), in_pool(), "off: {off}");
            // The pool has done it, and LVM has not written that down.
            write("", 99, step());
            stop();
            let d = b.lvm();
            d.remove("snap-c").unwrap();
            assert_eq!(known(&d), in_pool(), "off: {off}");
            // The way out of that was cut as well.
            d.snapshot(VOL, "snap-a").unwrap();
            d.snapshot(VOL, CLEARS).unwrap();
            stop();
            let d = b.lvm();
            d.remove("snap-a").unwrap();
            assert_eq!(known(&d), in_pool(), "off: {off}");
            assert_eq!(d.list().unwrap().into_keys().collect::<Vec<_>>(), [POOL, VOL]);
            assert_eq!(told(&d), [0; 0]);
        }
        d.mount(VOL, "ext4", Some(&k)).unwrap();
        d.unmount(VOL).unwrap();
    }
    /// The power goes when LVM has written down a new volume and the pool has not made it yet. Its `vgchange` does not
    /// make it either, and gives up there. No volume of the machine may depend on that.
    #[test]
    #[ignore = "needs root and LVM"]
    fn a_new_volume_that_was_cut_stops_no_other() {
        let (b, k) = (Bed::new("begun"), key());
        let d = b.lvm();
        d.create(VOL, (1 << 28) + LUKS_BYTES, "ext4", Some(&k), None).unwrap();
        let at = d.mount(VOL, "ext4", Some(&k)).unwrap();
        sh(&format!("echo here > {0}/said && sync {0}/said", at.display()));
        d.unmount(VOL).unwrap();
        d.snapshot(VOL, "snap-real-1").unwrap();
        // One like a new volume, and one that begins with a snapshot.
        for from in [None, Some("snap-real-1")] {
            let (d, g) = (b.lvm(), &b.group);
            d.list().unwrap();
            half_made(&d, "part-vol-new", from);
            sh(&format!("vgchange -an {g}"));
            assert!(sys::run("vgchange", &["-ay", g]).is_err(), "(control) LVM alone gives up");
            sh(&format!("vgchange -an {g}"));

            let d = b.lvm();
            let there = d.list().unwrap_or_else(|e| panic!("{from:?}: {e}\n{}", picture(&d)));
            assert!(!there.contains_key("part-vol-new"), "it was never complete: {there:?}");
            let at = d.mount(VOL, "ext4", Some(&k)).unwrap();
            assert_eq!(sh(&format!("cat {}/said", at.display())), "here");
            d.create("vol-new", (1 << 28) + LUKS_BYTES, "ext4", Some(&k), None).unwrap();
            d.snapshot(VOL, "snap-real-2").unwrap();
            d.remove("snap-real-2").unwrap();
            d.unmount(VOL).unwrap();
            d.remove("vol-new").unwrap();
            assert_eq!(told(&d), [0; 0]);
        }
    }
    /// The same, and the pool has made the snapshot, but LVM has not written that down. So its number is in the way. At
    /// the start of a machine the system switches the group on by itself. That command opens the new volume for a
    /// moment before it gives up, and the pool deletes nothing that is open.
    #[test]
    #[ignore = "needs root and LVM"]
    fn the_system_switches_a_group_on_while_a_cut_is_put_right() {
        let (b, k) = (Bed::new("both"), key());
        let g = &b.group;
        b.lvm().create(VOL, (1 << 28) + LUKS_BYTES, "ext4", Some(&k), None).unwrap();
        b.lvm().snapshot(VOL, "snap-real-1").unwrap();
        for round in 1..=25 {
            let d = b.lvm();
            d.list().unwrap();
            half_made(&d, "part-vol-new", Some("snap-real-1"));
            let number = |v: &str| sh(&format!("lvs --noheadings -o thin_id {g}/{v}")).trim().to_owned();
            let make = format!("create_snap {} {}", number("part-vol-new"), number("snap-real-1"));
            sh(&format!("dmsetup message {}-tpool 0 '{make}'", b.mapped("pool")));
            sh(&format!("vgchange -an {g}"));
            let (end, tries) = (AtomicBool::new(false), std::sync::atomic::AtomicU64::new(0));
            std::thread::scope(|s| {
                s.spawn(|| {
                    while !end.load(Ordering::Relaxed) {
                        let _ = sys::run("vgchange", &["-aay", g]);
                        tries.fetch_add(1, Ordering::Relaxed);
                    }
                });
                while tries.load(Ordering::Relaxed) == 0 {
                    std::thread::sleep(Duration::from_millis(1));
                }
                let d = b.lvm();
                // As `prepare` does it.
                sh(&format!("lvchange -ay {g}/{POOL}"));
                let healed = d.heal();
                end.store(true, Ordering::Relaxed);
                healed.unwrap_or_else(|e| panic!("round {round}: {e}\n{}", picture(&d)));
            });
            let d = b.lvm();
            let there = d.list().unwrap_or_else(|e| panic!("round {round}: {e}\n{}", picture(&d)));
            assert!(!there.contains_key("part-vol-new"), "round {round}: {there:?}");
            d.snapshot(VOL, "snap-real-2").unwrap();
            d.remove("snap-real-2").unwrap();
            assert_eq!(told(&d), [0; 0]);
        }
    }
    /// Somebody restores the group from a backup that does not know the newest volume yet, and makes the steps agree.
    #[test]
    #[ignore = "needs root and LVM"]
    fn a_volume_that_only_the_pool_knows_is_not_deleted() {
        let (b, k) = (Bed::new("lost"), key());
        b.lvm().create(VOL, (1 << 28) + LUKS_BYTES, "ext4", Some(&k), None).unwrap();
        let (g, pool) = (&b.group, format!("{}-tpool", b.mapped("pool")));
        let (old, new) = (b.dir.join("old.vg"), b.dir.join("new.vg"));
        let step = || sh(&format!("dmsetup status {pool} | cut -d' ' -f4"));
        let before = step();
        sh(&format!("vgcfgbackup -f {} {g}", old.display()));
        b.lvm().create("vol-newer", (1 << 28) + LUKS_BYTES, "ext4", Some(&k), None).unwrap();
        let has = || {
            sh(&format!(
                "dmsetup message {pool} 0 reserve_metadata_snap; thin_ls -m --no-headers -o DEV /dev/mapper/{}_tmeta | tr -d ' ' | tr '\\n' ' '; \
             dmsetup message {pool} 0 release_metadata_snap",
                b.mapped("pool")
            ))
        };
        let (now, both) = (step(), has());
        assert!(both.split_whitespace().count() == 2, "(control) {both}");
        sh(&format!(
            "sed 's/transaction_id = {before}$/transaction_id = {now}/' {} > {} && vgcfgrestore --force -y -f {1} {g}",
            old.display(),
            new.display()
        ));
        let d = b.lvm();
        assert!(!d.list().unwrap().contains_key("vol-newer"), "(control) LVM does not know it");
        let _ = d.snapshot(VOL, "snap-real-1");
        assert_eq!(has(), both, "nothing is gone from the pool");
        assert_eq!(told(&d).len(), 1, "and a person hears of it");
        d.mount(VOL, "ext4", Some(&k)).unwrap();
        d.unmount(VOL).unwrap();
    }
    #[test]
    #[ignore = "needs root and LVM"]
    fn a_disk_that_is_there_twice_is_not_touched() {
        let (b, k) = (Bed::new("twice"), key());
        let d = b.lvm();
        d.create(VOL, (1 << 28) + LUKS_BYTES, "ext4", Some(&k), None).unwrap();
        let at = d.mount(VOL, "ext4", Some(&k)).unwrap();
        let (base, twin) = (b.base(), format!("/dev/mapper/{}twin", b.group));
        let add = || {
            sh(&format!(
                "echo 0 $(blockdev --getsz {base}) linear {base} 0 | dmsetup create {}twin; udevadm settle",
                b.group
            ))
        };
        let named = |e: String| {
            assert!(e.contains(&base) && e.contains(&twin) && e.contains("Nothing was changed"), "{e}")
        };
        // While a program runs: it goes on, and there are no snapshots.
        add();
        named(d.snapshot(VOL, "snap-real-1").unwrap_err());
        named(d.list().unwrap_err());
        fs::write(at.join("a"), "b").unwrap();
        sh(&format!("sync -f {}", at.display()));
        // After a start of the machine: nothing is switched on, by no command.
        d.unmount(VOL).unwrap_or_else(|e| panic!("{e}"));
        sh(&format!("vgchange -an {}", b.group));
        let d = b.lvm();
        named(d.list().unwrap_err());
        named(d.snapshot(VOL, "snap-real-1").unwrap_err());
        named(d.remove(VOL).unwrap_err());
        assert_eq!(sh(&format!("dmsetup ls | grep -c '^{}-' || true", b.group)), "0");
        // It goes on by itself when there is only one.
        sh(&format!("dmsetup remove --retry {}twin; udevadm settle", b.group));
        assert!(d.list().unwrap().contains_key(VOL));
        d.mount(VOL, "ext4", Some(&k)).unwrap();
        assert_eq!(fs::read_to_string(at.join("a")).unwrap(), "b");
        d.unmount(VOL).unwrap();
    }
    struct SameKey;
    impl Keys for SameKey {
        fn key(&self, _: &Id, _: &VersionRef) -> Result<Hidden, String> {
            Ok(key())
        }
    }
    /// The disk of a machine dies, a person puts a new one in with a group of the same name, and says that an empty
    /// volume may take the place of the lost one. Then the old disk is back.
    #[test]
    #[ignore = "needs root and LVM"]
    fn an_empty_volume_after_a_dead_disk() {
        let b = Bed::new("dead");
        let (one, copy) = (Id::from_parts(3, 1), Id::from_parts(3, 50));
        let agent =
            || Volumes::new(b.dir.join("notes"), b.lvm(), Box::new(SameKey), Arc::new(production())).unwrap();
        let order = |revision, first, anew: Option<u128>| VolumeOrder {
            volume: one.clone(),
            revision,
            want: VolumeWant::Exists {
                bytes: 256 << 20,
                filesystem: "ext4".into(),
                first,
                key: Some(VersionRef { namespace: one.clone(), secret: one.clone(), version: 1 }),
                snapshots: None,
                take: 0,
                from: None,
                backup: None,
                anew: anew.map(|n| Id::from_parts(3, n)),
            },
            closed_for: None,
        };
        let volumes = || sh(&format!("lvs --noheadings -o lv_name {} | grep -c vol- || true", b.group));
        let v = agent();
        let s = v.order(order(1, true, None));
        assert_eq!(s.state, VolumeIs::Ready, "{}", s.text);
        let at = v.attach(&one, &copy).unwrap();
        fs::write(at.join("said"), "old").unwrap();
        v.detach(&copy).unwrap();
        // The machine is off, and starts with another disk.
        assert!(b.off());
        let old = format!("{}/disk.old", b.dir.display());
        sh(&format!("mv {0} {old} && truncate -s 4G {0}", b.file()));
        b.plug();
        sh(&format!("vgcreate {} {}", b.group, b.base()));
        let v = agent();
        for o in [order(1, true, None), order(2, true, None), order(3, false, None)] {
            assert_eq!(v.order(o).state, VolumeIs::Missing);
        }
        assert_eq!(volumes(), "0");
        let s = v.order(order(4, true, Some(70)));
        assert_eq!((s.state, s.encrypted, s.text.as_str()), (VolumeIs::Ready, Some(true), ""));
        let at = v.attach(&one, &copy).unwrap();
        assert!(!at.join("said").exists(), "it is empty");
        fs::write(at.join("said"), "new").unwrap();
        // The old disk is back, under the same name. Nobody can say which one is meant, so nothing is done to either.
        let back = format!(
            "l=$(losetup --find --show {old}) && \
             echo 0 $(($(blockdev --getsz $l) - 2048)) linear $l 2048 | dmsetup create {}twin; udevadm settle",
            b.group
        );
        sh(&back);
        let uuids = sh(&format!("vgs --noheadings -o vg_uuid,vg_name | grep ' {}$'", b.group));
        println!("both: {uuids}");
        assert_eq!(uuids.lines().count(), 2, "(control)");
        let s = v.state(&one);
        println!("with both, the agent that runs: {:?} {}", s.state, s.text);
        assert!(s.state == VolumeIs::Failed && s.text.contains("vgrename <uuid"), "{}", s.text);
        let s = agent().state(&one);
        println!("with both, after a start: {:?} {}", s.state, s.text);
        assert!(s.state == VolumeIs::Failed && s.text.contains("vgrename <uuid"), "{}", s.text);
        // What runs goes on.
        fs::write(at.join("more"), "x").unwrap();
        sh(&format!("sync -f {}", at.display()));
        assert_eq!(fs::read_to_string(at.join("said")).unwrap(), "new");
        // A person gives the old one another name. It is seen, and left alone.
        let ours = sh(&format!("pvs --noheadings -o vg_uuid {}", b.base()));
        let theirs = uuids.lines().filter_map(|l| l.split_whitespace().next()).find(|u| *u != ours).unwrap();
        sh(&format!("vgrename {theirs} {}old", b.group));
        let s = v.state(&one);
        println!("with another name: {:?} {}", s.state, s.text);
        assert!(s.state == VolumeIs::Ready && s.text.contains("is back"), "{}", s.text);
        assert_eq!(sh(&format!("lvs --noheadings -o lv_name {}old | grep -c vol-", b.group)), "1");
        // The new one is lost as well. While the old one is there, no other empty one is made.
        v.detach(&copy).unwrap();
        v.disks.unmount(&name(&one)).unwrap();
        sh(&format!("lvremove --yes {}/{}", b.group, name(&one)));
        assert_eq!(v.order(order(5, true, Some(70))).state, VolumeIs::Missing);
        let s = v.order(order(6, true, Some(71)));
        println!("another decision with the old one there: {:?} {}", s.state, s.text);
        assert!(s.state == VolumeIs::Missing && s.text.contains("because the old one is in"), "{}", s.text);
        assert_eq!(volumes(), "0");
        // It goes away, and the same decision still counts.
        sh(&format!(
            "vgchange -an {0}old; dmsetup remove --retry {0}twin; for l in $(losetup -n -O NAME -j {old}); do \
             losetup -d $l; done; udevadm settle",
            b.group
        ));
        let s = v.state(&one);
        assert_eq!(s.state, VolumeIs::Ready, "{}", s.text);
        assert_eq!(volumes(), "1");
    }
    #[test]
    #[ignore = "needs root and LVM"]
    fn a_damaged_pool_is_left_to_a_person() {
        let (b, k) = (Bed::new("damage"), key());
        let d = b.lvm();
        d.create(VOL, (1 << 28) + LUKS_BYTES, "ext4", Some(&k), None).unwrap();
        // Where the map lies on the disk: its length and its place, in sectors.
        let t = sh(&format!("dmsetup table {}_tmeta", b.mapped("pool")));
        let w: Vec<u64> = t.split_whitespace().filter_map(|w| w.parse().ok()).collect();
        let [_, length, at] = w[..] else { panic!("{t}") };
        sh(&format!("vgchange -an {}", b.group));
        let base = b.base();
        // The root of its tree stands in byte 320 of the first block. Blocks have 4096 bytes.
        sh(&format!(
            "r=$(od -A n -t u8 -j {} -N 8 {base} | tr -d ' ') && [ $r -gt 0 ] && \
             dd if=/dev/urandom of={base} bs=512 seek=$(({at} + r * 8)) count=8 conv=notrunc,fsync",
            at * 512 + 320
        ));
        let map = || {
            sh(&format!("dd if={base} bs=512 skip={at} count={length} iflag=direct 2>/dev/null | sha256sum"))
        };
        let before = map();
        let e = b.lvm().list().unwrap_err();
        assert!(e.contains("Only a person can repair it"), "{e}");
        assert_eq!(map(), before, "nothing was changed");
    }
    #[test]
    #[ignore = "needs root and LVM"]
    fn little_memory_is_enough_to_fill_a_practice_disk() {
        let dir = std::env::temp_dir().join("real-little");
        let clean = |d: &Lvm| {
            let _ = d.unmount(VOL);
            let _ = sys::run("vgchange", &["-an", d.group()]);
            let _ = sys::release(&dir.join("volumes.img"));
            let _ = fs::remove_dir_all(&dir);
        };
        let bed = Bed { dir: dir.clone(), group: "kermtestlittle".into() };
        let new = || Lvm { group: None, ..bed.lvm() };
        clean(&new());
        fs::create_dir_all(&dir).unwrap();
        let (d, k) = (new(), key());
        d.create(VOL, (2 << 30) + LUKS_BYTES, "ext4", Some(&k), None).unwrap();
        let at = d.mount(VOL, "ext4", Some(&k)).unwrap();
        let file = dir.join("volumes.img");
        let direct = || sh(&format!("losetup --noheadings -O DIO -j {}", file.display()));
        let new_one = direct();
        // One that an older version made gets it while the volume is in use.
        sh(&format!("losetup --direct-io=off $(losetup --noheadings -O NAME -j {})", file.display()));
        let before = direct();
        sys::loop_device(&file).unwrap();
        let after = direct();
        // The disk below stands still for a moment, again and again, as a busy one does.
        let disk = d.device(VOL);
        let done = std::sync::atomic::AtomicBool::new(false);
        let write = |high: &str| {
            let limit = ["--wait", "--collect", "--quiet", "-p", "MemoryMax=64M", "-p", "MemorySwapMax=0"];
            let to = format!("of={}/big", at.display());
            let dd = ["-p", high, "dd", "if=/dev/zero", &to, "bs=1M", "count=1600"];
            sys::run("systemd-run", &[&limit[..], &dd[..]].concat()).is_ok()
        };
        let high = format!("MemoryHigh={}", crate::soft::below(64 << 20));
        let (hard, soft) = std::thread::scope(|s| {
            s.spawn(|| {
                while !done.load(std::sync::atomic::Ordering::Relaxed) {
                    std::thread::sleep(Duration::from_millis(700));
                    let _ = sys::run("dmsetup", &["suspend", "--nolockfs", "--noflush", &disk]);
                    std::thread::sleep(Duration::from_millis(300));
                    let _ = sys::run("dmsetup", &["resume", &disk]);
                }
            });
            let count = |high: &str| (0..10).filter(|_| write(high)).count();
            let both = (count("MemoryHigh=infinity"), count(&high));
            done.store(true, std::sync::atomic::Ordering::Relaxed);
            both
        });
        clean(&d);
        // A file system that has no direct access: it goes on without, and there is one device and not two.
        let ram = std::env::temp_dir().join("real-little-ram");
        fs::create_dir_all(&ram).unwrap();
        sh(&format!("mount -t ramfs none {0} && truncate -s 64M {0}/x.img", ram.display()));
        let x = ram.join("x.img");
        let (first, again) = (sys::loop_device(&x), sys::loop_device(&x));
        let all = sh(&format!("losetup --noheadings -O NAME,DIO -j {}", x.display()));
        let _ = sys::release(&x);
        sh(&format!("umount {0} && rmdir {0}", ram.display()));
        assert_eq!(first, again);
        assert_eq!(all.split_whitespace().collect::<Vec<_>>(), [first.unwrap().as_str(), "0"]);
        assert_eq!(soft, 10, "with the softer limit; without it {hard} of 10 ended well");
        assert!(hard < 10, "without the softer limit nothing was killed, so this test shows nothing");
        assert_eq!([new_one, before, after], ["1", "0", "1"], "the disk below can do it");
    }
    /// docs/operate/dead-disk.md of the core says what a person does then.
    #[test]
    #[ignore = "needs root and LVM"]
    fn the_old_disk_comes_back_beside_the_new_one_with_the_same_name() {
        let b = Bed::new("twins");
        let (d, k, g) = (b.lvm(), key(), b.group.clone());
        let size = (256 << 20) + LUKS_BYTES;
        d.create(VOL, size, "ext4", Some(&k), None).unwrap();
        let at = d.mount(VOL, "ext4", Some(&k)).unwrap();
        sh(&format!("echo old > {}/x; sync", at.display()));
        d.unmount(VOL).unwrap();
        let old = sh(&format!("vgs --noheadings -o vg_uuid {g}"));
        let new = format!("{}/new", b.dir.display());
        sh(&format!("vgchange -an {g}"));
        sh(&format!("dmsetup remove --retry {g}base; losetup -d $(losetup -n -O NAME -j {})", b.file()));
        sh(&format!(
            "truncate -s 4G {new}; l=$(losetup --find --show {new}) && \
             echo 0 $(($(blockdev --getsz $l) - 2048)) linear $l 2048 | dmsetup create {g}twin && \
             vgcreate {g} /dev/mapper/{g}twin"
        ));
        let d = b.lvm();
        let (second, third) = ("vol-real2", "vol-real3");
        d.create(second, size, "ext4", Some(&k), None).unwrap();
        let at = d.mount(second, "ext4", Some(&k)).unwrap();

        b.plug();
        eprintln!(
            "{}",
            sh("vgs -o vg_name,vg_uuid,pv_name; lvs -a -o vg_name,vg_uuid,lv_name,lv_active 2>&1")
        );
        let seen = d.list();
        eprintln!("the agent lists: {:?}", seen.as_ref().map(|l| l.len()));
        let refused = d.create(third, size, "ext4", Some(&k), None);
        eprintln!("a new one: {refused:?}");
        sh(&format!("echo goes on > {0}/x; sync; grep -q 'goes on' {0}/x", at.display()));

        let named = sh("pvs --noheadings -o pv_name,vg_name,vg_uuid");
        let renamed = sys::run("vgrename", &[&old, &format!("{g}-old")]);
        eprintln!("{named}\n{renamed:?}");
        let after = d.create(third, size, "ext4", Some(&k), None);
        let still = sh(&format!("lvs -a --noheadings -o lv_name {g}-old"));
        eprintln!("{after:?}\n{still}");
        let whole = sh(&format!("cat {}/x", at.display()));
        for v in [second, third] {
            let _ = d.unmount(v);
        }
        let _ = sys::run("vgchange", &["-an", &format!("{g}-old")]);
        let _ = sys::run("vgchange", &["-an", &g]);
        b.off();
        let _ = sys::run("sh", &["-c", &format!("losetup -d $(losetup -n -O NAME -j {new})")]);
        b.clean();
        for said in [seen.unwrap_err(), refused.unwrap_err()] {
            assert!(said.contains("two disks have a volume group") && said.contains("vgrename"), "{said}");
        }
        assert!(renamed.is_ok(), "{renamed:?}");
        assert!(after.is_ok(), "{after:?}");
        assert!(still.lines().any(|l| l.trim() == VOL), "the old volume is still there: {still}");
        assert_eq!(whole, "goes on");
    }
}
