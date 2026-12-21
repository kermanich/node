//! Local disks: thin volumes of LVM, one program of one copy writes to each.
//!
//! `volumes/<id>` on disk says what was ordered and whether the volume ever existed. A volume that
//! existed and cannot be found is `Missing`. It is never made again.
//!
//! A new volume is encrypted: LVM below, then LUKS2, then the file system. The key comes from the courier. A
//! volume whose key is not here waits, and nothing is ever written to it.
//!
//! Snapshots lie in the same pool and share their blocks with the volume, until one of both changes. They are
//! no backup. When the pool fills up they go first, because a full pool stops every volume of the machine.
use crate::{log, settings::Settings, sys};
use kermanich_hold::plan::{read_json, write_json};
use kermanich_model::Id;
use kermanich_proto::{
    node::{LUKS_BYTES, Pool, SnapshotRule, SnapshotSource, VolumeIs, VolumeOrder, VolumeState, VolumeWant},
    secrets::{Hidden, VersionRef},
};
use rustix::mount::MountAttrFlags as M;
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    fs, io,
    os::fd::{AsRawFd, OwnedFd},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicU8, Ordering},
    },
};

const POOL: &str = "pool";
/// Percent. From here on nothing new is promised, also where more was promised than there is.
const FULL: u8 = 90;
const LOOP_BYTES: u64 = 50 << 30;
const LOOP_GROUP: &str = "kermanich-dev";
const KEY_BYTES: &str = "64";
/// A snapshot that a person asked for stays so long when the volume has no rule: 7 days, in seconds.
const KEPT_BY_HAND: u64 = 7 * 86_400;
/// From this part of the pool in use, in percent, somebody looks every second, there are no new snapshots, and
/// the oldest ones go. New volumes stop at `FULL`. What is left has to last while a program writes at full speed.
const WATCHED: u8 = 60;
const CROWDED: u8 = 70;
const TIGHT: u8 = 80;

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
}
impl Known {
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
            VolumeWant::Exists { key, .. } => key.as_ref(),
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

/// The disk side, replaced in tests.
pub trait Disks: Send + Sync {
    /// Usable and used room.
    fn pool(&self) -> Result<Pool, String>;
    /// Names and sizes of all volumes.
    fn list(&self) -> Result<BTreeMap<String, u64>, String>;
    /// Creates `name` with a file system in it, inside of LUKS when there is a key. Not visible under `name`
    /// before it is complete. `bytes` counts everything, here and in `grow` and `list`.
    fn create(&self, name: &str, bytes: u64, filesystem: &str, key: Option<&Hidden>) -> Result<(), String>;
    fn grow(&self, name: &str, bytes: u64, key: Option<&Hidden>) -> Result<(), String>;
    fn rename(&self, from: &str, to: &str) -> Result<(), String>;
    fn snapshot(&self, name: &str, snapshot: &str) -> Result<(), String>;
    /// Creates `name` with the content of a snapshot, as complete as `create`. The keys: of the snapshot, and
    /// the one that opens the new volume from now on.
    fn restore(&self, snapshot: &str, name: &str, keys: Option<(&Hidden, &Hidden)>) -> Result<(), String>;
    fn remove(&self, name: &str) -> Result<(), String>;
    /// With a key it has to be encrypted, and without one it must not be. Anything else is left alone.
    fn mount(&self, name: &str, filesystem: &str, key: Option<&Hidden>) -> Result<PathBuf, String>;
    /// Unmounts and closes the device. The kernel refuses while anybody uses it.
    fn unmount(&self, name: &str) -> Result<(), String>;
}

/// Each volume has a lock of its own, because work on one may take hours or hang with its disk. Copies
/// without that volume must never wait for it.
pub struct Volumes<D> {
    dir: PathBuf,
    pub disks: D,
    keys: Box<dyn Keys>,
    /// How full the pool was at the last look, in percent. 0 while there is no snapshot.
    used: AtomicU8,
    busy: Mutex<BTreeMap<Id, Arc<Mutex<()>>>>,
    /// Room for volumes that are being made or grow at the moment.
    coming: Mutex<BTreeMap<String, u64>>,
}
fn name(id: &Id) -> String {
    format!("vol-{id}")
}

fn snap(id: &Id, at: u64) -> String {
    format!("snap-{id}-{at}")
}
/// The volume and the time in the name of a snapshot.
fn read_snap(name: &str) -> Option<(Id, u64)> {
    let (id, at) = name.strip_prefix("snap-")?.rsplit_once('-')?;
    Some((Id::parse(id)?, at.parse().ok()?))
}
fn snapshots(there: &BTreeMap<String, u64>, id: &Id) -> Vec<u64> {
    let mut l: Vec<u64> =
        there.keys().filter_map(|n| read_snap(n)).filter(|s| s.0 == *id).map(|s| s.1).collect();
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

impl<D: Disks> Volumes<D> {
    pub fn new(dir: PathBuf, disks: D, keys: Box<dyn Keys>) -> io::Result<Self> {
        fs::create_dir_all(&dir)?;
        Ok(Volumes {
            dir,
            disks,
            keys,
            used: AtomicU8::new(0),
            busy: Mutex::default(),
            coming: Mutex::default(),
        })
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
            if p.used >= FULL {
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
        k.key().cloned().into_iter().chain(k.source().and_then(|s| s.key.clone())).collect()
    }
    /// Is it so full that somebody has to look every second?
    pub fn hurry(&self) -> bool {
        self.used.load(Ordering::Relaxed) >= WATCHED
    }
    /// Lets snapshots go that are over, and makes those that are due. Gives the volumes where that changed
    /// something. At most one goes in a round: how much room it gave is known only afterwards.
    pub fn round(&self, now: u64) -> Result<Vec<Id>, String> {
        let there = self.disks.list()?;
        let oldest = there.keys().filter_map(|n| read_snap(n)).min_by_key(|s| s.1);
        let used = if oldest.is_some() || self.all().iter().any(|id| self.has_rule(id)) {
            self.disks.pool()?.used
        } else {
            0
        };
        self.used.store(if oldest.is_some() { used } else { 0 }, Ordering::Relaxed);
        if let Some((id, at)) = oldest.filter(|_| used >= TIGHT) {
            log!(
                "ALERT the disk for volumes is {used} % full: the oldest snapshot goes, {at} of volume {id}"
            );
            self.disks.remove(&snap(&id, at))?;
            return Ok(vec![id]);
        }
        let mut changed = vec![];
        for id in self.all() {
            let lock = self.lock(&id);
            let _one = lock.lock().unwrap();
            // One in the trash keeps what it has, so that nothing is missing when it comes back.
            let Ok(Some(k)) = self.known(&id) else { continue };
            if !k.existed || k.trashed || !matches!(k.order.want, VolumeWant::Exists { .. }) {
                continue;
            }
            let (over, next) = due(k.rule(), &snapshots(&there, &id), now);
            let next = next && used < CROWDED && there.contains_key(&name(&id));
            let work = || {
                over.map_or(Ok(()), |at| self.disks.remove(&snap(&id, at)))?;
                if next { self.disks.snapshot(&name(&id), &snap(&id, now)) } else { Ok(()) }
            };
            // One volume with a problem does not take the snapshots of the others.
            if let Err(e) = work() {
                log!("snapshots of volume {id}: {e}");
            }
            if next || over.is_some() {
                changed.push(id.clone());
            }
        }
        Ok(changed)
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
        let id = &k.order.volume;
        let used = self.disks.pool()?.used;
        if used >= CROWDED {
            return Ok(format!("no snapshot was made: the disk for volumes is {used} % full"));
        }
        let at = kermanich_hold::logs::now_ms() / 1000;
        if self.disks.list()?.contains_key(&snap(id, at)) {
            return Ok(String::new());
        }
        let r = self.disks.snapshot(&name(id), &snap(id, at));
        Ok(r.err().map(|e| format!("no snapshot was made: {e}")).unwrap_or_default())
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
        let (revision, r, encrypted) = match self.known(id) {
            Ok(Some(mut k)) => (k.order.revision, self.carry_out(&mut k), Some(k.encrypted)),
            Ok(None) => (0, Ok((VolumeIs::Missing, "this node never had an order for it".into())), None),
            Err(e) => (0, Err(e), None),
        };
        let (state, text) = r.unwrap_or_else(|e| (VolumeIs::Failed, e));
        let snapshots = self.disks.list().ok().map(|t| snapshots(&t, id));
        VolumeState { volume: id.clone(), revision, state, text, encrypted, snapshots }
    }
    fn carry_out(&self, k: &mut Known) -> Result<(VolumeIs, String), String> {
        let id = k.order.volume.clone();
        let vol = name(&id);
        let there = self.disks.list()?;
        let trash = there.keys().find(|n| n.starts_with(&format!("trash-{id}-"))).cloned();
        let size = there.get(&vol).copied();
        match k.order.want.clone() {
            VolumeWant::Exists { bytes, filesystem, first, key, from, .. } => {
                if filesystem != "ext4" {
                    return Err(format!("file system `{filesystem}` is not supported in build 1"));
                }
                match (size, trash) {
                    (Some(n), _) if n < k.whole(bytes) => {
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
                    (None, _) if k.existed || k.trashed || k.destroyed || !first => {
                        return Ok((
                            VolumeIs::Missing,
                            "the volume existed and cannot be found on this node".into(),
                        ));
                    }
                    (None, _) if let Some(from) = from => {
                        self.restore(k, &from, &there, bytes)?;
                    }
                    (None, _) => {
                        k.encrypted = key.is_some();
                        let (key, whole) = (self.open(k)?, k.whole(bytes));
                        self.write(k)?;
                        self.with_room(&vol, whole, || {
                            self.disks.create(&vol, whole, &filesystem, key.as_ref())
                        })?;
                        log!("volume {id} created{}", if k.encrypted { ", encrypted" } else { "" });
                    }
                }
                if !k.existed || k.trashed {
                    (k.existed, k.trashed) = (true, false);
                    self.write(k)?;
                }
                let mut text = self.wish(k)?;
                if text.is_empty() && k.rule().is_some() && self.used.load(Ordering::Relaxed) >= CROWDED {
                    text = "the disk for volumes is nearly full: no new snapshots, and old ones may go early"
                        .into();
                }
                Ok((VolumeIs::Ready, text))
            }
            VolumeWant::Trashed => {
                if let Some(c) = &k.held_by {
                    return Err(format!("copy {c} still uses it"));
                }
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
                k.destroyed = true;
                self.write(k)?;
                let snaps = snapshots(&there, &id).into_iter().map(|at| snap(&id, at));
                for n in size.map(|_| vol).into_iter().chain(trash).chain(snaps) {
                    self.disks.unmount(&n)?;
                    self.disks.remove(&n)?;
                    log!("volume {id}: {n} is removed for good");
                }
                Ok((VolumeIs::Destroyed, String::new()))
            }
        }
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
        let VolumeWant::Exists { filesystem, .. } = &k.order.want else {
            return Err(failed("it was ordered to go away".into()));
        };
        let filesystem = filesystem.clone();
        let key = self.open(&k).map_err(failed)?;
        k.held_by = Some(copy.clone());
        self.write(&k).map_err(failed)?;
        self.disks.mount(&name(id), &filesystem, key.as_ref()).map_err(failed)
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
                self.disks.unmount(&name(&id))?;
                k.held_by = None;
                self.write(&k)?;
            }
        }
        Ok(())
    }
}

/// Is the program for LUKS here? Debian has it in `cryptsetup-bin`.
pub fn can_encrypt() -> bool {
    sys::run("cryptsetup", &["--version"]).is_ok()
}
/// A key as a file for `cryptsetup` that lies in no folder and never on a disk. It goes with this value.
struct KeyFile(OwnedFd);
impl KeyFile {
    fn new(k: &Hidden) -> Result<KeyFile, String> {
        let f =
            rustix::fs::memfd_create("key", rustix::fs::MemfdFlags::CLOEXEC).map_err(|e| e.to_string())?;
        let mut f = fs::File::from(f);
        io::Write::write_all(&mut f, k.reveal()).map_err(|e| e.to_string())?;
        Ok(KeyFile(f.into()))
    }
    /// Only root and only while we run. No child inherits it.
    fn path(&self) -> String {
        format!("/proc/{}/fd/{}", std::process::id(), self.0.as_raw_fd())
    }
}
fn long_enough(key: &Hidden) -> Result<(), String> {
    let good = key.reveal().len().to_string() == KEY_BYTES;
    good.then_some(()).ok_or_else(|| "the key does not have 512 bits".into())
}
/// What is directly on a logical volume.
#[derive(Debug, PartialEq, Eq)]
enum Content {
    Luks,
    FileSystem(String),
}

/// LVM through its own programs, which hold the locks and write the metadata backups.
pub struct Lvm {
    group: Option<String>,
    data: PathBuf,
    /// Folder where volumes are mounted.
    mounts: PathBuf,
    /// How much more than the pool may be promised, as a factor.
    promise: f64,
    /// Group and pool were checked since the start.
    checked: Mutex<bool>,
}
impl Lvm {
    pub fn new(s: &Settings) -> Lvm {
        Lvm {
            group: s.volume_group.clone(),
            data: s.data.clone(),
            mounts: s.run.join("volumes"),
            promise: s.volumes_promise,
            checked: Mutex::new(false),
        }
    }
    fn group(&self) -> &str {
        self.group.as_deref().unwrap_or(LOOP_GROUP)
    }
    fn device(&self, name: &str) -> String {
        // The name under which the kernel lists mounts. LVM compares exactly this one.
        format!("/dev/mapper/{}-{}", self.group().replace('-', "--"), name.replace('-', "--"))
    }
    fn prepare(&self) -> Result<(), String> {
        let mut checked = self.checked.lock().unwrap();
        if *checked {
            return Ok(());
        }
        let g = self.group().to_owned();
        if self.group.is_none() {
            self.loop_file(&g)?;
        }
        sys::run("vgs", &[&g]).map_err(|e| format!("volume group `{g}`: {e}"))?;
        if let Err(why) = sys::run("vgchange", &["-ay", &g]) {
            // Killed in the middle, it leaves the parts of the pool active without the pool, and refuses from
            // then on. LVM switches off only parts that nobody uses.
            let (meta, data) = (format!("{g}/{POOL}_tmeta"), format!("{g}/{POOL}_tdata"));
            sys::run("lvchange", &["-an", &meta, &data]).map_err(|_| why)?;
            log!("{g}: the pool was only half active");
            sys::run("vgchange", &["-ay", &g])?;
        }
        if sys::run("lvs", &[&format!("{g}/{POOL}")]).is_err() {
            let free = sys::run("vgs", &["--noheadings", "--units", "b", "--nosuffix", "-o", "vg_free", &g])?;
            let free: u64 = free.trim().parse().map_err(|_| "vgs gave no size".to_owned())?;
            // The rest stays free for the pool's metadata and its spare.
            let size = format!("{}b", free / 100 * 95 / (4 << 20) * (4 << 20));
            sys::run("lvcreate", &["--yes", "--type", "thin-pool", "-L", &size, "-n", POOL, &g])?;
        }
        *checked = true;
        Ok(())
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
        let used = sys::run("losetup", &["--associated", &path, "--noheadings", "--output", "NAME"])?;
        let device = match used.split_whitespace().next() {
            Some(d) => d.to_owned(),
            None => sys::run("losetup", &["--find", "--show", &path])?.trim().to_owned(),
        };
        // Only a file that has just been made, or that never got a group, is formatted.
        if sys::run("pvs", &[&device]).is_err() {
            let empty = sys::run("blkid", &["-p", &device]).is_err();
            if !empty {
                return Err(format!("{path} holds something that is not ours"));
            }
            sys::run("vgcreate", &[g, &device])?;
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
    /// Name under which an encrypted volume is open.
    fn opened(name: &str) -> String {
        format!("kermanich-{name}")
    }
    /// The device with the file system: the open one, or the volume itself.
    fn inner(&self, name: &str) -> String {
        let open = format!("/dev/mapper/{}", Self::opened(name));
        if Path::new(&open).exists() { open } else { self.device(name) }
    }
    fn unlock(&self, name: &str, key: &Hidden) -> Result<(), String> {
        let key = KeyFile::new(key)?;
        let o = Self::opened(name);
        if !Path::new("/dev/mapper").join(&o).exists() {
            // Discards tell a reader of the raw disk which blocks are free. Without them, room that a program
            // gives back would never return to the pool.
            let args = ["open", "--type", "luks2", "--allow-discards", "--key-file", &key.path()];
            let dev = self.device(name);
            sys::run("cryptsetup", &[&args[..], &["--keyfile-size", KEY_BYTES, &dev, &o]].concat())
                .map_err(|e| format!("its key does not open it: {e}"))?;
        }
        Ok(())
    }
    fn lock(name: &str) -> Result<(), String> {
        let o = Self::opened(name);
        match Path::new("/dev/mapper").join(&o).exists() {
            true => sys::run("cryptsetup", &["close", &o]).map(drop),
            false => Ok(()),
        }
    }
    /// The key has 512 random bits, so the slow functions that protect short passwords would only cost time
    /// and memory: 1000 rounds are the fewest that `cryptsetup` takes.
    fn format(&self, name: &str, key: &Hidden) -> Result<(), String> {
        long_enough(key)?;
        let key = KeyFile::new(key)?;
        let offset = (LUKS_BYTES / 512).to_string();
        let label = name.trim_start_matches("part-");
        sys::run(
            "cryptsetup",
            &[
                "luksFormat",
                "--batch-mode",
                "--type",
                "luks2",
                "--cipher",
                "aes-xts-plain64",
                "--key-size",
                "512",
                "--hash",
                "sha256",
                "--pbkdf",
                "pbkdf2",
                "--pbkdf-force-iterations",
                "1000",
                "--sector-size",
                "4096",
                "--offset",
                &offset,
                "--subsystem",
                "kermanich",
                "--label",
                label,
                "--key-file",
                &key.path(),
                "--keyfile-size",
                KEY_BYTES,
                &self.device(name),
            ],
        )
        .map(drop)
    }
    /// The key of the volume opens it from now on, and the old one no longer.
    fn change_key(&self, name: &str, old: &Hidden, new: &Hidden) -> Result<(), String> {
        long_enough(new)?;
        let (old, new, dev) = (KeyFile::new(old)?, KeyFile::new(new)?, self.device(name));
        sys::run(
            "cryptsetup",
            &[
                "luksChangeKey",
                "--batch-mode",
                "--pbkdf",
                "pbkdf2",
                "--pbkdf-force-iterations",
                "1000",
                "--hash",
                "sha256",
                "--key-file",
                &old.path(),
                "--keyfile-size",
                KEY_BYTES,
                "--new-keyfile-size",
                KEY_BYTES,
                &dev,
                &new.path(),
            ],
        )
        .map_err(|e| format!("the key of the snapshot does not open it: {e}"))?;
        let label = name.trim_start_matches("part-");
        sys::run("cryptsetup", &["config", "--label", label, "--subsystem", "kermanich", &dev]).map(drop)
    }
    /// Room for a new `name`: what an attempt before left behind goes.
    fn part(&self, name: &str) -> Result<String, String> {
        let part = format!("part-{name}");
        if self.list()?.contains_key(&part) {
            Self::lock(&part)?;
            sys::run("lvremove", &["--yes", &format!("{}/{part}", self.group())])?;
        }
        Ok(part)
    }
    fn content(&self, name: &str) -> Result<Content, String> {
        let dev = self.device(name);
        let t = sys::run("blkid", &["-p", "-o", "value", "-s", "TYPE", &dev]);
        match t.as_deref().map(str::trim) {
            Ok("crypto_LUKS") => Ok(Content::Luks),
            Ok(t) if !t.is_empty() => Ok(Content::FileSystem(t.into())),
            _ => Err("neither LUKS nor a file system can be seen on it. Nothing was changed on it".into()),
        }
    }
    /// Lets an open one see that the volume below it has grown. One that is closed sees it when it opens.
    fn widen(&self, name: &str, key: Option<&Hidden>) -> Result<(), String> {
        let o = Self::opened(name);
        let Some(key) = key.filter(|_| Path::new("/dev/mapper").join(&o).exists()) else { return Ok(()) };
        let key = KeyFile::new(key)?;
        let args = ["resize", "--key-file", &key.path(), "--keyfile-size", KEY_BYTES, &o];
        sys::run("cryptsetup", &args).map(drop)
    }
    fn at(&self, name: &str) -> PathBuf {
        self.mounts.join(name)
    }
}
/// What `e2fsck -p` found. Writing to a file system with errors that are left makes them worse.
fn usable(code: Option<i32>) -> Result<(), String> {
    match code {
        // 1: there were errors, and they are repaired.
        Some(0 | 1) => Ok(()),
        Some(4) => Err("its file system has errors that only a person can repair, with `e2fsck`".into()),
        c => Err(format!("its file system could not be checked (e2fsck ended with {c:?})")),
    }
}
impl Disks for Lvm {
    fn pool(&self) -> Result<Pool, String> {
        self.prepare()?;
        let what = "lv_name,lv_size,data_percent,metadata_percent,pool_lv";
        let g = self.group();
        let t = sys::run(
            "lvs",
            &["--noheadings", "--units", "b", "--nosuffix", "--separator", "|", "-o", what, g],
        )?;
        read_pool(&t, self.promise).ok_or_else(|| format!("lvs: cannot read `{t}`"))
    }
    fn list(&self) -> Result<BTreeMap<String, u64>, String> {
        self.prepare()?;
        let out = sys::run(
            "lvs",
            &["--noheadings", "--units", "b", "--nosuffix", "-o", "lv_name,lv_size", self.group()],
        )?;
        let row = |l: &str| {
            let mut it = l.split_whitespace();
            Some((it.next()?.to_owned(), it.next()?.parse().ok()?))
        };
        out.lines().map(|l| row(l).ok_or_else(|| format!("lvs: cannot read `{l}`"))).collect()
    }
    fn create(&self, name: &str, bytes: u64, filesystem: &str, key: Option<&Hidden>) -> Result<(), String> {
        let g = self.group().to_owned();
        let part = self.part(name)?;
        let pool = format!("{g}/{POOL}");
        sys::run("lvcreate", &["--yes", "-V", &format!("{bytes}b"), "--thinpool", &pool, "-n", &part])?;
        if let Some(k) = key {
            self.format(&part, k)?;
            self.unlock(&part, k)?;
        }
        sys::run_for(sys::LONG, &format!("mkfs.{filesystem}"), &["-q", "-m", "0", &self.inner(&part)])?;
        Self::lock(&part)?;
        self.rename(&part, name)
    }
    fn grow(&self, name: &str, bytes: u64, key: Option<&Hidden>) -> Result<(), String> {
        let (size, v) = (format!("{bytes}b"), format!("{}/{name}", self.group()));
        sys::run("lvextend", &["-L", &size, &v])?;
        self.widen(name, key)?;
        self.fill(name)
    }
    fn rename(&self, from: &str, to: &str) -> Result<(), String> {
        sys::run("lvrename", &[self.group(), from, to]).map(drop)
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
        sys::run("lvcreate", &["--yes", "-s", "-k", "y", "-n", snapshot, &v]).map(drop)
    }
    fn restore(&self, snapshot: &str, name: &str, keys: Option<(&Hidden, &Hidden)>) -> Result<(), String> {
        let part = self.part(name)?;
        let v = format!("{}/{snapshot}", self.group());
        sys::run("lvcreate", &["--yes", "-s", "-k", "n", "-n", &part, &v])?;
        sys::run("lvchange", &["-ay", "-K", &format!("{}/{part}", self.group())])?;
        match (keys, self.content(&part)?) {
            (Some((old, new)), Content::Luks) => self.change_key(&part, old, new)?,
            (None, Content::FileSystem(_)) => {}
            (_, c) => return Err(format!("the snapshot holds {c:?}, and that was not expected")),
        }
        self.rename(&part, name)
    }
    fn remove(&self, name: &str) -> Result<(), String> {
        sys::run("lvremove", &["--yes", &format!("{}/{name}", self.group())]).map(drop)
    }
    fn mount(&self, name: &str, filesystem: &str, key: Option<&Hidden>) -> Result<PathBuf, String> {
        let at = self.at(name);
        fs::create_dir_all(&at).map_err(|e| e.to_string())?;
        if sys::mounts_below(&at).map_err(|e| e.to_string())?.is_empty() {
            // `-K`: thin volumes are otherwise left out when the group is switched on.
            sys::run("lvchange", &["-ay", "-K", &format!("{}/{name}", self.group())])?;
            match (key, self.content(name)?) {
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
            // Repairs what a power failure left.
            let (code, out, why) = sys::outcome(sys::LONG, "e2fsck", &["-p", &device])?;
            usable(code).map_err(|e| format!("{e}: {} {}", out.trim(), why.trim()))?;
            let o = [("source", device.as_str())];
            sys::mount_new(filesystem, &at, &o, M::MOUNT_ATTR_NOSUID | M::MOUNT_ATTR_NODEV)
                .map_err(|e| e.to_string())?;
            self.fill(name)?;
        }
        Ok(at)
    }
    fn unmount(&self, name: &str) -> Result<(), String> {
        let at = self.at(name);
        sys::unmount_below(&at).map_err(|e| e.to_string())?;
        let _ = fs::remove_dir(&at);
        Self::lock(name)?;
        if Path::new(&self.device(name)).exists() {
            sys::run("lvchange", &["-an", &format!("{}/{name}", self.group())])?;
        }
        Ok(())
    }
}

fn read_pool(lvs: &str, promise: f64) -> Option<Pool> {
    let mut p = Pool::default();
    for l in lvs.lines() {
        let w: Vec<&str> = l.split('|').map(str::trim).collect();
        let [name, size, data, meta, pool] = w[..] else { return None };
        let size: u64 = size.parse().ok()?;
        if name == POOL {
            p.bytes = (size as f64 * promise) as u64;
            p.used = data.parse::<f64>().ok()?.max(meta.parse().ok()?).ceil() as u8;
        } else if pool == POOL && !name.starts_with("snap-") {
            // Snapshots are left out: they go when the room is needed.
            p.promised += size;
        }
    }
    (p.bytes > 0).then_some(p)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Default)]
    struct Fake {
        all: Mutex<BTreeMap<String, u64>>,
        locked: Mutex<BTreeMap<String, Vec<u8>>>,
        pool: Option<u64>,
        used: Mutex<u8>,
        /// Creating this one waits until the other side of the channel goes.
        hangs: Option<(String, Mutex<std::sync::mpsc::Receiver<()>>)>,
    }
    impl Disks for Fake {
        fn pool(&self) -> Result<Pool, String> {
            let all = self.all.lock().unwrap();
            let promised = all.iter().filter(|(n, _)| !n.starts_with("snap-")).map(|(_, b)| b).sum();
            Ok(Pool { bytes: self.pool.unwrap_or(100), promised, used: *self.used.lock().unwrap() })
        }
        fn list(&self) -> Result<BTreeMap<String, u64>, String> {
            Ok(self.all.lock().unwrap().clone())
        }
        fn create(&self, name: &str, bytes: u64, _: &str, key: Option<&Hidden>) -> Result<(), String> {
            if let Some((_, end)) = self.hangs.as_ref().filter(|h| h.0 == name) {
                let _ = end.lock().unwrap().recv();
            }
            assert!(self.all.lock().unwrap().insert(name.into(), bytes).is_none());
            if let Some(k) = key {
                self.locked.lock().unwrap().insert(name.into(), k.reveal().to_vec());
            }
            Ok(())
        }
        fn grow(&self, name: &str, bytes: u64, _: Option<&Hidden>) -> Result<(), String> {
            self.all.lock().unwrap().insert(name.into(), bytes);
            Ok(())
        }
        fn rename(&self, from: &str, to: &str) -> Result<(), String> {
            let n = self.all.lock().unwrap().remove(from).ok_or("none")?;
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
            self.all.lock().unwrap().remove(name).map(drop).ok_or("none".into())
        }
        fn mount(&self, name: &str, _: &str, key: Option<&Hidden>) -> Result<PathBuf, String> {
            if self.locked.lock().unwrap().get(name).map(|k| &k[..]) != key.map(Hidden::reveal) {
                return Err("the wrong key".into());
            }
            self.all.lock().unwrap().get(name).map(|_| name.into()).ok_or("none".into())
        }
        fn unmount(&self, _: &str) -> Result<(), String> {
            Ok(())
        }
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
            let want = VolumeWant::Exists { bytes: 10, filesystem, first: true, key, snapshots, take, from };
            v.order(VolumeOrder { volume: id(n), revision, want })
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
        full(TIGHT);
        for left in (0..4).rev() {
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
        v.order(VolumeOrder { volume: id(1), revision: 6, want: VolumeWant::Trashed });
        assert_eq!(v.round(99_999_999_999).unwrap(), [id(2)]);
        assert_eq!(have(1).len(), before + 1);
        v.order(VolumeOrder { volume: id(1), revision: 7, want: VolumeWant::Destroyed });
        assert!(have(1).is_empty());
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
            let (filesystem, key) = ("ext4".into(), Some(key(2)));
            let want =
                VolumeWant::Exists { bytes, filesystem, first: true, key, snapshots: None, take: 0, from };
            v.order(VolumeOrder { volume: id(2), revision, want })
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
    struct Shelf(Arc<std::sync::atomic::AtomicBool>);
    impl Keys for Shelf {
        fn key(&self, _: &Id, what: &VersionRef) -> Result<Hidden, String> {
            match self.0.load(std::sync::atomic::Ordering::Relaxed) {
                true => Err("the courier has none".into()),
                false => Ok(Hidden::new(what.secret.to_string().into_bytes())),
            }
        }
    }
    fn key(n: u128) -> VersionRef {
        VersionRef { namespace: id(0), secret: id(n), version: 1 }
    }
    fn id(n: u128) -> Id {
        Id::from_parts(3, n)
    }
    fn exists(revision: u64, bytes: u64, first: bool) -> VolumeOrder {
        VolumeOrder {
            volume: id(1),
            revision,
            want: VolumeWant::Exists {
                bytes,
                filesystem: "ext4".into(),
                first,
                key: None,
                snapshots: None,
                take: 0,
                from: None,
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
        };
        VolumeOrder { volume: id(1), revision, want }
    }
    fn want(revision: u64, want: VolumeWant) -> VolumeOrder {
        VolumeOrder { volume: id(1), revision, want }
    }
    fn fresh(n: &str) -> Volumes<Fake> {
        let d = std::env::temp_dir().join(format!("kerm-vol-{n}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        Volumes::new(d, Fake::default(), Box::new(Shelf::default())).unwrap()
    }

    #[test]
    fn a_volume_without_its_key_waits() {
        let d = std::env::temp_dir().join(format!("kerm-vol-key-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        let shelf = Shelf::default();
        let gone = |x| shelf.0.store(x, std::sync::atomic::Ordering::Relaxed);
        let mut v = Volumes::new(d, Fake::default(), Box::new(shelf.clone())).unwrap();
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
        assert_eq!(read_pool(t, 1.0), Some(Pool { bytes: 1000, promised: 700, used: 13 }));
        assert_eq!(read_pool(t, 2.0).unwrap().bytes, 2000);
        assert_eq!(read_pool("", 1.0), None);
        assert_eq!(read_pool("  pool|1000|||\n", 1.0), None, "unknown is not empty");
    }
}
