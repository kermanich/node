//! Disks that can go to another machine: of the cloud (EBS), and images of Ceph. One for each volume.
//!
//! The core attaches and detaches those of the cloud, and one is found by its serial number. An image is mapped
//! by this machine; see `rbd.rs`. A new one gets LUKS and a file system, it is mounted for one copy, and is let go
//! of. `cloud-volumes/<id>` says what was ordered last.
//!
//! **An image has a pool of LVM between LUKS and the file system**, with the volume and its snapshots, as a machine
//! has one for its local volumes (`Lvm::inside`). LUKS is below LVM, so that nothing on the machine sees a volume
//! group there before we have the image and open it. The pool stays open as long as the image is mapped here.
//!
//! **A file system is made only on a disk that can be read and is blank, and only while the core says that the
//! volume never had content.** Once it was complete here, this machine no longer believes that: then only a decision of
//! a person makes a new one, and each decision only once (`anew`, as in `volumes.rs`). While it is made the disk has the
//! label `new-<id>`, and `vol-<id>` when it is complete. So one that was left half made is known by its label and by our
//! key, and everything else on a disk is left as it is.
use crate::{
    log,
    luks::{self, Content},
    rbd::{self, At, Ceph, Mine, Take, Taken},
    sys,
    volumes::{self, Backups, Disks, Fill, Keys, Look, Lvm, Shares, name},
};
use kermanich_hold::plan::{read_json, write_json};
use kermanich_model::Id;
use kermanich_proto::{
    node::{LUKS_BYTES, SnapshotSource, TAKEN, VolumeIs, VolumeOrder, VolumeState, VolumeWant},
    secrets::{Hidden, VersionRef},
};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    fs, io,
    os::unix::fs::FileExt,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

/// EBS user guide, "Map Amazon EBS volumes to NVMe device names": the model of every disk of EBS. Its serial
/// number is the name of the volume without the dash.
const MODEL: &str = "Amazon Elastic Block Store";
const MIB: u64 = 1 << 20;

#[derive(Clone, Debug, Serialize, Deserialize)]
struct Known {
    order: VolumeOrder,
    /// Copy that has it mounted. Cleared only when that copy's control group is empty.
    held_by: Option<Id>,
    /// Only for an image of Ceph.
    #[serde(default)]
    mine: Mine,
    /// The last wish for a snapshot that was dealt with.
    #[serde(default)]
    taken: u64,
    /// As for a local volume: its files are coming back from a backup. For that time the image counts as one that was
    /// complete (`Mine::full`), or an older agent would make an empty file system in it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    filling: Option<Id>,
    /// Only for a disk of the cloud: it was complete here. An image has `Mine::full`.
    #[serde(default)]
    full: bool,
    /// The decisions to begin again with an empty one that were used here, the oldest first.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    anew: Vec<Id>,
}
impl Known {
    /// May an empty one be made? If a person decided that and nobody uses the old one, that is written down before
    /// anything is made. `Some`: the decision, if it was not used up yet.
    fn begins(&mut self, first: bool, anew: Option<&Id>, backup: bool) -> (bool, Option<Id>) {
        let decided = anew.filter(|a| first && !self.anew.contains(a)).cloned();
        if let (Some(a), None) = (&decided, &self.held_by) {
            self.anew.push(a.clone());
            (self.full, self.mine.full, self.filling) = (false, 0, None);
        }
        // A copy can only use what was complete. The file of an older agent does not say that about a disk.
        let free = first && self.held_by.is_none();
        let new = !self.full && self.mine.full == 0;
        if free && new && backup {
            self.filling = Some(decided.clone().unwrap_or_else(|| self.order.volume.clone()));
            self.mine.full = self.order.revision;
        }
        // Half of its files are there: it goes on, but never as an empty one.
        (free && if self.filling.is_some() { backup } else { new }, decided)
    }
}
/// What is on a disk that belongs to a volume.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Holds {
    /// Read, and nothing but zeros where anything begins.
    Nothing,
    /// Our label for this volume, complete.
    Ours,
    /// Our label for this volume, from an attempt that did not end.
    Half,
    /// Anything else, in words.
    Other(String),
}
/// The disk side, replaced in tests. `name` is `vol-<id>`.
pub trait Attached: Send + Sync {
    type Pool: Disks;
    /// The device of `vol-0abc` and its size. `None`: it is not attached.
    fn find(&self, disk: &str) -> Result<Option<(String, u64)>, String>;
    /// `Err`: it cannot be read, which says nothing about what is on it.
    fn holds(&self, dev: &str, id: &Id) -> Result<Holds, String>;
    fn make(&self, dev: &str, id: &Id, filesystem: &str, key: &Hidden) -> Result<(), String>;
    /// The first and the last step for an image: LUKS that is open and has the label of an attempt, and the label of
    /// one that is complete. Between them its pool is made and filled.
    fn begin(&self, dev: &str, id: &Id, key: &Hidden) -> Result<(), String>;
    fn complete(&self, dev: &str, id: &Id) -> Result<(), String>;
    /// Opens the image and its pool for a volume of so many bytes. `Within::New` makes the pool.
    fn pool(
        &self,
        dev: &str,
        name: &str,
        key: &Hidden,
        bytes: u64,
        how: Within,
    ) -> Result<Arc<Self::Pool>, String>;
    /// The pool, if it is open. Asks no disk.
    fn opened(&self, name: &str) -> Option<Arc<Self::Pool>>;
    /// Does the key open it? Nothing changes.
    fn opens(&self, dev: &str, key: &Hidden) -> Result<(), String>;
    /// Uses the whole device, if it is open.
    fn widen(&self, name: &str, key: &Hidden) -> Result<(), String>;
    fn mount(&self, dev: &str, name: &str, filesystem: &str, key: &Hidden) -> Result<PathBuf, String>;
    /// Unmounts and closes it, and reads back that nothing is left. The kernel refuses while anybody uses it.
    fn let_go(&self, name: &str) -> Result<(), String>;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Within {
    New,
    /// The image has the room for this size, so the pool and the volume get it.
    Grows,
    /// The image is still smaller than that.
    AsItIs,
}
pub struct Cloud<D, C> {
    dir: PathBuf,
    disks: D,
    ceph: C,
    keys: Box<dyn Keys>,
    backups: Option<Arc<dyn Backups>>,
    busy: Mutex<BTreeMap<Id, Arc<Mutex<()>>>>,
    /// How full the pool of each image was at the last look, in percent.
    used: Mutex<BTreeMap<Id, u8>>,
    /// Volumes with a snapshot that is being read, for how many new ones.
    read: Mutex<BTreeMap<Id, u32>>,
}
/// Ends the reading of a snapshot.
struct Reads<'a>(&'a Mutex<BTreeMap<Id, u32>>, Id);
impl Drop for Reads<'_> {
    fn drop(&mut self) {
        let mut all = self.0.lock().unwrap();
        if let Some(n) = all.get_mut(&self.1) {
            *n -= 1;
        }
        all.retain(|_, n| *n > 0);
    }
}
impl<D: Attached, C: Ceph> Cloud<D, C> {
    pub fn new(dir: PathBuf, disks: D, ceph: C, keys: Box<dyn Keys>) -> io::Result<Self> {
        fs::create_dir_all(&dir)?;
        let (used, read) = Default::default();
        Ok(Cloud { dir, disks, ceph, keys, backups: None, busy: Mutex::default(), used, read })
    }
    /// Who brings the files of a backup.
    pub fn with(self, b: Arc<dyn Backups>) -> Self {
        Self { backups: Some(b), ..self }
    }
    fn lock(&self, id: &Id) -> Arc<Mutex<()>> {
        self.busy.lock().unwrap().entry(id.clone()).or_default().clone()
    }
    fn known(&self, id: &Id) -> Result<Option<Known>, String> {
        read_json(&self.dir.join(id.as_str()))
            .map_err(|e| format!("cannot read what is known of the volume: {e}"))
    }
    fn write(&self, k: &Known) -> Result<(), String> {
        write_json(&self.dir.join(k.order.volume.as_str()), k, 0o600).map_err(|e| e.to_string())
    }
    fn forget(&self, id: &Id) -> Result<(), String> {
        fs::remove_file(self.dir.join(id.as_str())).map_err(|e| e.to_string())
    }
    /// Is this volume one of the cloud, as far as this machine knows?
    pub fn has(&self, id: &Id) -> bool {
        self.dir.join(id.as_str()).exists()
    }
    pub fn all(&self) -> Vec<Id> {
        let l = fs::read_dir(&self.dir).into_iter().flatten().flatten();
        l.filter_map(|e| Id::parse(&e.file_name().to_string_lossy())).collect()
    }
    pub fn needs(&self, id: &Id) -> Vec<VersionRef> {
        match self.known(id) {
            Ok(Some(k)) => keys_of(&k.order.want),
            _ => vec![],
        }
    }

    /// Writes the order down, then carries it out. Safe to repeat.
    pub fn order(&self, o: VolumeOrder) -> VolumeState {
        let lock = self.lock(&o.volume);
        let _one = lock.lock().unwrap();
        let id = o.volume.clone();
        let r = match self.known(&id) {
            // An older order comes too late.
            Ok(Some(k)) if k.order.revision > o.revision => Ok(()),
            Ok(Some(k)) => self.write(&Known { order: o.clone(), ..k }),
            Ok(None) => {
                let (held_by, mine, taken, filling, full, anew) = Default::default();
                self.write(&Known { order: o.clone(), held_by, mine, taken, filling, full, anew })
            }
            Err(e) => Err(e),
        };
        match r {
            Ok(()) => self.state_now(&id),
            Err(e) => told(&id, o.revision, Err(e)),
        }
    }
    /// Carries out the last order and reports what is really there.
    pub fn state(&self, id: &Id) -> VolumeState {
        let lock = self.lock(id);
        let _one = lock.lock().unwrap();
        self.state_now(id)
    }
    fn state_now(&self, id: &Id) -> VolumeState {
        match self.known(id) {
            Ok(Some(mut k)) => {
                let r = self.carry_out(&mut k);
                let mut s = told(id, k.order.revision, r);
                if s.state == VolumeIs::Ready
                    && let Some(pool) = self.disks.opened(&name(id))
                {
                    s.snapshots = pool.list().ok().map(|t| volumes::snapshots(&t, id));
                }
                s
            }
            Ok(None) => told(id, 0, Err("this machine never had an order for it".into())),
            Err(e) => told(id, 0, Err(e)),
        }
    }
    fn carry_out(&self, k: &mut Known) -> Result<(VolumeIs, String), String> {
        let (id, want) = (&k.order.volume.clone(), k.order.want.clone());
        let filled = k.filling.clone();
        let (first, decided) = match &want {
            VolumeWant::Attached { first, anew, .. } => k.begins(*first, anew.as_ref(), false),
            VolumeWant::Image { first, anew, backup, .. } => {
                k.begins(*first, anew.as_ref(), backup.is_some())
            }
            _ => (false, None),
        };
        if decided.is_some() && k.held_by.is_none() || k.filling != filled {
            // After a crash from here on it is made like any new one, and this decision makes no second one.
            self.write(k)?;
        }
        let idle = || match &k.held_by {
            Some(c) => Err(format!("copy {c} still uses it")),
            None => Ok(()),
        };
        // It counts for this loss. As long as a copy uses what is lost, nothing is made in its place.
        let end = |k: &mut Known, r: (VolumeIs, String)| match (&k.held_by, &decided) {
            (Some(c), Some(_)) if r.0 == VolumeIs::Missing => {
                Err(format!("copy {c} still uses the volume that is lost"))
            }
            (Some(_), Some(a)) if r.0 == VolumeIs::Ready => {
                k.anew.push(a.clone());
                self.write(k)?;
                Ok(r)
            }
            _ => Ok(r),
        };
        match &want {
            VolumeWant::Attached { disk, bytes, filesystem, key, .. } => {
                let (dev, size) = self.device(disk)?;
                let whole = bytes + LUKS_BYTES;
                if size < whole {
                    let (is, should) = (size / MIB, whole.div_ceil(MIB));
                    return Err(format!("{disk} has {is} MiB on this machine, and {should} MiB are needed"));
                }
                let r = self.fill(id, disk, &dev, filesystem, first, key, &|key| {
                    self.disks.make(&dev, id, filesystem, key)
                })?;
                if r.0 == VolumeIs::Ready && !k.full {
                    k.full = true;
                    // The disk is well, also when the one of the machine is full. The next look writes it.
                    if let Err(e) = self.write(k) {
                        log!("volume {id}: it is ready, and that could not be written down: {e}");
                    }
                }
                self.disks.widen(&name(id), &self.open(id, key)?)?;
                end(k, r)
            }
            VolumeWant::Image { is, bytes, filesystem, key, over, snapshots, take, from, backup, .. } => {
                let (image, whole) = (name(id), Shares::of(*bytes).image());
                let login = self.open(id, &is.login)?;
                // Without its key nothing begins, least of all with somebody else's lock.
                let secret = self.open(id, key)?;
                let at = At { is, image: &image, login: &login };
                // While somebody reads one of its snapshots it stays as it is. The program can go on using it.
                let (turn, idle) = (k.order.revision, k.held_by.is_none() && !self.is_read(id));
                let close = || self.disks.let_go(&image);
                let mut mine = k.mine.clone();
                let t = Take { at, bytes: whole, first, over: *over, turn, idle, close: &close };
                let mut keep = |m: &Mine| self.write(&Known { mine: m.clone(), ..k.clone() });
                let m = match rbd::take(&self.ceph, &t, &mut mine, &mut keep)? {
                    Taken::Here(m) => m,
                    Taken::Missing => {
                        let why = format!("the image {image} is not in the pool {} any more", is.pool);
                        return end(k, (VolumeIs::Missing, why));
                    }
                    Taken::Elsewhere if idle => {
                        close()?;
                        self.forget(id)?;
                        return Ok((VolumeIs::Released, "another machine has it by now".into()));
                    }
                    Taken::Elsewhere => return Err(format!("{TAKEN}: another machine has it by now")),
                };
                let make = |key: &Hidden| {
                    if let Some(from) = from {
                        return self.make_image(id, &m.dev, *bytes, key, from);
                    }
                    let make = |f: Fill<'_>| self.new_image(id, &m.dev, *bytes, filesystem, key, f);
                    volumes::with_files(&self.backups, id, backup.as_ref(), make)
                };
                let (is, why) = self.fill(id, &image, &m.dev, filesystem, first, key, &make)?;
                if is != VolumeIs::Ready {
                    return end(k, (is, why));
                }
                let small = m.size < whole;
                let how = if small { Within::AsItIs } else { Within::Grows };
                let pool = self.disks.pool(&m.dev, &image, &secret, *bytes, how)?;
                if !pool.list()?.contains_key(&image) {
                    return Err(format!("the pool in {image} is there, and the volume is not in it"));
                }
                if mine.full != turn || k.filling.is_some() {
                    (mine.full, k.filling) = (turn, None);
                    k.mine = mine;
                    self.write(k)?;
                }
                let mut text = String::new();
                if *take > k.taken {
                    // Tried once: a snapshot that comes hours later is not what the person wanted.
                    k.taken = *take;
                    self.write(k)?;
                    text = volumes::take_one(&*pool, id, &name(id))?;
                }
                if text.is_empty() && snapshots.is_some() {
                    text = volumes::crowded(self.used(id)).unwrap_or_default();
                }
                if text.is_empty() && small {
                    text = format!("it grows to {} MiB when its program starts again", bytes / MIB);
                }
                end(k, (is, text))
            }
            VolumeWant::Released => {
                idle()?;
                self.not_read(id)?;
                self.disks.let_go(&name(id))?;
                if let Some(is) = &k.mine.is {
                    let image = name(id);
                    let login = self.open(id, &is.login);
                    let at = login.as_ref().ok().map(|login| At { is, image: &image, login });
                    rbd::give_back(&self.ceph, &image, at.as_ref(), &k.mine)?;
                    login?;
                    // It can come back to this machine, and then it still was complete here once.
                    k.mine = Mine { full: k.mine.full, ..Mine::default() };
                    self.write(k)?;
                }
                Ok((VolumeIs::Released, String::new()))
            }
            VolumeWant::ImageGone { is, over } => {
                idle()?;
                self.not_read(id)?;
                let (image, login) = (name(id), self.open(id, &is.login)?);
                self.disks.let_go(&image)?;
                rbd::remove(
                    &self.ceph,
                    &At { is, image: &image, login: &login },
                    k.order.revision,
                    *over,
                    &k.mine,
                )?;
                self.forget(id)?;
                Ok((VolumeIs::Destroyed, String::new()))
            }
            _ => Err("this is an order for a local disk".into()),
        }
    }
    fn is_read(&self, id: &Id) -> bool {
        self.read.lock().unwrap().contains_key(id)
    }
    fn not_read(&self, id: &Id) -> Result<(), String> {
        match self.is_read(id) {
            true => {
                Err("a new volume is being made from one of its snapshots, and that has to end first".into())
            }
            false => Ok(()),
        }
    }
    fn used(&self, id: &Id) -> u8 {
        self.used.lock().unwrap().get(id).copied().unwrap_or(0)
    }
    /// Is the pool of this image so full that somebody has to look every second?
    pub fn hurry(&self, id: &Id) -> bool {
        volumes::watched(self.used(id))
    }
    /// The files of an image as they are now, for a backup.
    pub fn show(&self, id: &Id) -> Result<PathBuf, String> {
        let lock = self.lock(id);
        let _one = lock.lock().unwrap();
        let k = self.known(id)?.ok_or("this volume is not on this machine")?;
        let VolumeWant::Image { filesystem, .. } = &k.order.want else {
            return Err("only a volume with a pool of its own has snapshots".into());
        };
        let pool = self.disks.opened(&name(id)).ok_or("its image is not open on this machine")?;
        volumes::show(&*pool, (id, &volumes::name(id)), filesystem, None)
    }
    pub fn hide(&self, id: &Id) -> Result<(), String> {
        let lock = self.lock(id);
        let _one = lock.lock().unwrap();
        self.disks.opened(&name(id)).map_or(Ok(()), |pool| volumes::hide(&*pool, id))
    }
    pub fn is_tight(&self, id: &Id) -> bool {
        volumes::tight(self.used(id))
    }
    /// The snapshots of one image, by the same rules as those of local volumes. `None`: nothing has changed, or
    /// somebody is working on it.
    pub fn round(&self, id: &Id, now: u64) -> Result<Option<VolumeState>, String> {
        let lock = self.lock(id);
        let Ok(_one) = lock.try_lock() else { return Ok(None) };
        let Some(k) = self.known(id)? else { return Ok(None) };
        let (VolumeWant::Image { snapshots: rule, .. }, Some(pool)) =
            (&k.order.want, self.disks.opened(&name(id)))
        else {
            return Ok(None);
        };
        if k.mine.full == 0 {
            return Ok(None); // Nothing was ever complete here.
        }
        let look = Look::at(&*pool, rule.is_some())?;
        self.used.lock().unwrap().insert(id.clone(), look.watched());
        let changed =
            look.make_room(&*pool)?.is_some() || look.tend(&*pool, (id, &name(id)), rule.as_ref(), now);
        Ok(changed.then(|| self.state_now(id)))
    }
    fn new_image(
        &self,
        id: &Id,
        dev: &str,
        bytes: u64,
        filesystem: &str,
        key: &Hidden,
        fill: Fill<'_>,
    ) -> Result<(), String> {
        let (n, volume) = (name(id), Shares::of(bytes).volume());
        self.disks.begin(dev, id, key)?;
        self.disks.pool(dev, &n, key, bytes, Within::New)?.create(&n, volume, filesystem, None, fill)?;
        self.disks.complete(dev, id)
    }
    /// Everything in a new image. Its volume group is made here and is no copy of another one, also when the content
    /// comes from a snapshot: so no two images ever have the same names or numbers in LVM.
    fn make_image(
        &self,
        id: &Id,
        dev: &str,
        bytes: u64,
        key: &Hidden,
        from: &SnapshotSource,
    ) -> Result<(), String> {
        let (n, volume) = (name(id), Shares::of(bytes).volume());
        let snap = volumes::snap(&from.volume, from.at);
        let source = {
            // Whoever works on that volume now sees that it is read, or we see what they did.
            let lock = self.lock(&from.volume);
            let _one = lock.lock().unwrap();
            let away = "the volume of the snapshot is not open on this machine. No empty disk is made";
            let source = self.disks.opened(&name(&from.volume)).ok_or(away)?;
            let there = source.list()?.get(&snap).copied();
            let size = there.ok_or("the snapshot that it begins with is not there. No empty disk is made")?;
            if volume < size {
                let need = size >> 20;
                return Err(format!(
                    "the snapshot is larger than the volume: `size` has to be at least {need}Mi"
                ));
            }
            *self.read.lock().unwrap().entry(from.volume.clone()).or_default() += 1;
            source
        };
        let _reads = Reads(&self.read, from.volume.clone());
        // A snapshot that is read cannot go, and nothing may keep it when its pool fills up.
        let go_on = || match source.pool()?.used {
            used if volumes::tight(used) => {
                Err(format!("the pool of the snapshot is {used} % full, so the snapshot may have to go"))
            }
            _ => Ok(()),
        };
        go_on()?;
        self.disks.begin(dev, id, key)?;
        let pool = self.disks.pool(dev, &n, key, bytes, Within::New)?;
        let r = source.read(&snap).and_then(|at| pool.fill_from(&n, volume, &at, &go_on));
        let closed = source.let_be(&snap);
        r?;
        closed?;
        self.disks.complete(dev, id)?;
        log!("volume {id} made from the snapshot {} of volume {}", from.at, from.volume);
        Ok(())
    }
    /// Has LUKS and what belongs into it on the device, and makes that only where there is nothing.
    #[allow(clippy::too_many_arguments)]
    fn fill(
        &self,
        id: &Id,
        disk: &str,
        dev: &str,
        filesystem: &str,
        first: bool,
        key: &VersionRef,
        make: &dyn Fn(&Hidden) -> Result<(), String>,
    ) -> Result<(VolumeIs, String), String> {
        if filesystem != "ext4" {
            return Err(format!("file system `{filesystem}` is not supported"));
        }
        let key = self.open(id, key)?;
        match (self.disks.holds(dev, id)?, first) {
            (Holds::Ours, _) => self.disks.opens(dev, &key)?,
            (Holds::Nothing, false) => {
                return Ok((VolumeIs::Missing, format!("{disk} is blank, and the volume had content")));
            }
            (Holds::Nothing, true) => make(&key)?,
            // Only what our own key opens is from our own attempt, and nobody has ever used it.
            (Holds::Half, true) => {
                self.disks.opens(dev, &key)?;
                self.disks.let_go(&name(id))?;
                make(&key)?;
            }
            (Holds::Half, false) => {
                // Nobody has ever used it, and no order says what belongs into it: a person has to.
                let why = format!("{disk} was never completed. Nothing was changed on it");
                return Ok((VolumeIs::Missing, why));
            }
            (Holds::Other(what), _) => {
                return Err(format!("{disk} holds {what}, which is not of this volume. It is left as it is"));
            }
        }
        Ok((VolumeIs::Ready, String::new()))
    }
    fn device(&self, disk: &str) -> Result<(String, u64), String> {
        self.disks.find(disk)?.ok_or_else(|| format!("{disk} is not attached to this machine"))
    }
    fn open(&self, id: &Id, key: &VersionRef) -> Result<Hidden, String> {
        let k = self.keys.key(id, key);
        k.map_err(|e| format!("its key is not on this machine: {e}. Nothing was changed on it"))
    }

    /// Gives a volume to one copy and mounts it.
    pub fn attach(&self, id: &Id, copy: &Id) -> Result<PathBuf, (&'static str, String)> {
        let failed = |e: String| ("VolumeProblem", format!("volume {id}: {e}"));
        let lock = self.lock(id);
        let _one = lock.lock().unwrap();
        let s = self.state_now(id);
        if s.state != VolumeIs::Ready {
            let code = if s.state == VolumeIs::Missing { "VolumeMissing" } else { "VolumeProblem" };
            let why =
                if s.state == VolumeIs::Released { "it is on its way to another machine" } else { &s.text };
            return Err((code, format!("volume {id}: {why}")));
        }
        let mut k = self.known(id).map_err(failed)?.ok_or_else(|| failed("unknown".into()))?;
        if let Some(other) = k.held_by.as_ref().filter(|c| *c != copy) {
            return Err(("VolumeInUse", format!("volume {id} is still used by copy {other}")));
        }
        let want = k.order.want.clone();
        let hold = |k: &mut Known| {
            k.held_by = Some(copy.clone());
            self.write(k).map_err(failed)
        };
        match want {
            VolumeWant::Attached { disk, filesystem, key, .. } => {
                let (dev, key) =
                    (self.device(&disk).map_err(failed)?.0, self.open(id, &key).map_err(failed)?);
                hold(&mut k)?;
                self.disks.mount(&dev, &name(id), &filesystem, &key).map_err(failed)
            }
            VolumeWant::Image { filesystem, .. } => {
                let pool = self.disks.opened(&name(id));
                let pool = pool.ok_or_else(|| failed("its image is not open".into()))?;
                hold(&mut k)?;
                pool.mount(&name(id), &filesystem, None).map_err(failed)
            }
            _ => Err(failed("it was ordered to go away".into())),
        }
    }
    /// Takes back every volume of a copy. The caller knows that its control group is empty.
    /// Says which images nobody here holds any more: one of them may belong to another machine by now.
    pub fn detach(&self, copy: &Id) -> Result<Vec<Id>, String> {
        let mut free = vec![];
        let holds = |id: &Id| matches!(self.known(id), Ok(Some(k)) if k.held_by.as_ref() == Some(copy));
        for id in self.all().into_iter().filter(holds) {
            let lock = self.lock(&id);
            let _one = lock.lock().unwrap();
            let Ok(Some(mut k)) = self.known(&id) else { continue };
            if k.held_by.as_ref() == Some(copy) {
                match self.disks.opened(&name(&id)) {
                    // The pool stays open: somebody may read a snapshot, and the next look decides about the image.
                    Some(pool) => pool.unmount(&name(&id))?,
                    None => self.disks.let_go(&name(&id))?,
                }
                k.held_by = None;
                self.write(&k)?;
                if matches!(k.order.want, VolumeWant::Image { .. }) {
                    free.push(id);
                }
            }
        }
        Ok(free)
    }
}
/// What the machine needs for an order. A login comes from a person, and a key from us.
pub fn keys_of(w: &VolumeWant) -> Vec<VersionRef> {
    match w {
        VolumeWant::Attached { key, .. } => vec![key.clone()],
        VolumeWant::Image { key, is, .. } => vec![key.clone(), is.login.clone()],
        VolumeWant::ImageGone { is, .. } => vec![is.login.clone()],
        _ => vec![],
    }
}
fn told(id: &Id, revision: u64, r: Result<(VolumeIs, String), String>) -> VolumeState {
    let (state, text) = r.unwrap_or_else(|e| (VolumeIs::Failed, e));
    let encrypted = (state == VolumeIs::Ready).then_some(true);
    VolumeState {
        volume: id.clone(),
        revision,
        state,
        text,
        encrypted,
        snapshots: None,
        trim: None,
        closed: None,
        copies: None,
    }
}

/// The kernel's own disks.
pub struct Nvme {
    /// Folder where volumes are mounted.
    mounts: PathBuf,
    /// The pools that are open, by the names of their volumes.
    pools: Mutex<BTreeMap<String, Arc<Lvm>>>,
}
impl Nvme {
    pub fn new(mounts: PathBuf) -> Nvme {
        Nvme { mounts, pools: Mutex::default() }
    }
    /// Takes the pool of an image out of the kernel, the volumes first and what they lie on after them. Not with LVM:
    /// it would have to read the image first, and one that was given to another machine cannot be read any more.
    fn close_pool(&self, name: &str) -> Result<(), String> {
        self.pools.lock().unwrap().remove(name);
        let group = format!("kermanich--{}-", name.replace('-', "--"));
        let mut left = vec![];
        for round in 0..10 {
            let all = sys::run("dmsetup", &["ls"])?;
            let names = all.lines().filter_map(|l| l.split_whitespace().next());
            left = names.filter(|n| n.starts_with(&group)).map(str::to_owned).collect();
            for n in &left {
                if round > 0 {
                    // A command that was killed can have stopped it. Then it cannot go either.
                    let _ = sys::run("dmsetup", &["resume", n]);
                }
                let _ = sys::run("dmsetup", &["remove", n]);
            }
            if left.is_empty() {
                return Ok(());
            }
        }
        Err(format!("{} is still in use", left.join(", ")))
    }
    fn at(&self, name: &str) -> PathBuf {
        self.mounts.join(name)
    }
}
fn read(p: &Path) -> String {
    fs::read_to_string(p).unwrap_or_default().trim().to_owned()
}
/// Where something begins or has a second copy: everything here has to be zero. The first 16 MiB hold every
/// known label, the last one those at the end, and between them is a look every 1/256. ext4 keeps copies of
/// its first block every 128 MiB, at 1, 3, 5, 7 and 9.
fn blank(f: &fs::File, size: u64) -> io::Result<bool> {
    let zero = |at: u64, len: u64| -> io::Result<bool> {
        let mut b = vec![0; MIB as usize];
        let (mut at, end) = (at, (at + len).min(size));
        while at < end {
            let n = (end - at).min(MIB) as usize;
            f.read_exact_at(&mut b[..n], at)?;
            if b[..n].iter().any(|x| *x != 0) {
                return Ok(false);
            }
            at += n as u64;
        }
        Ok(true)
    };
    let mut all = vec![(0, 16 * MIB), (size.saturating_sub(MIB), MIB)];
    all.extend([1, 3, 5, 7, 9].map(|n| (n * 128 * MIB, 4096)));
    all.extend((1..256).map(|n| (size / 256 * n / 4096 * 4096, 4096)));
    for (at, len) in all {
        if !zero(at, len)? {
            return Ok(false);
        }
    }
    Ok(true)
}
/// LVM looks at every new device by itself. It cannot switch our groups on, and each try would leave a unit of
/// systemd that failed. So it is told to pass over what we open.
pub fn hide_from_udev() -> io::Result<()> {
    let dir = Path::new("/run/udev/rules.d");
    fs::create_dir_all(dir)?;
    let rule = "ACTION!=\"remove\", ENV{DM_NAME}==\"kermanich-vol-*\", \
                ENV{DM_UDEV_DISABLE_OTHER_RULES_FLAG}=\"1\"\n";
    fs::write(dir.join("60-kermanich-volumes.rules"), rule)?;
    sys::run("udevadm", &["control", "--reload"]).map(drop).map_err(io::Error::other)
}
impl Attached for Nvme {
    type Pool = Lvm;
    fn find(&self, disk: &str) -> Result<Option<(String, u64)>, String> {
        let serial = disk.replacen("vol-", "vol", 1);
        let mut found = vec![];
        for e in fs::read_dir("/sys/block").map_err(|e| format!("/sys/block: {e}"))?.flatten() {
            let (dir, n) = (e.path(), e.file_name().to_string_lossy().into_owned());
            // With several paths to one disk the kernel lists each path as well, and hides it.
            if n.starts_with("nvme")
                && read(&dir.join("hidden")) != "1"
                && read(&dir.join("device/model")) == MODEL
                && read(&dir.join("device/serial")) == serial
            {
                let sectors: u64 =
                    read(&dir.join("size")).parse().map_err(|_| format!("{n}: no size can be read"))?;
                found.push((format!("/dev/{n}"), sectors * 512));
            }
        }
        match found.len() {
            0 => Ok(None),
            1 => Ok(found.pop()),
            _ => Err(format!("several devices say that they are {disk}")),
        }
    }
    fn holds(&self, dev: &str, id: &Id) -> Result<Holds, String> {
        // Its answers: 0 it knows something, 2 it knows nothing. 8: several things that contradict.
        let (code, _, why) = sys::outcome(sys::LONG, "blkid", &["-p", dev])?;
        match code {
            Some(0) => {}
            Some(2) => {
                let f = fs::File::open(dev).map_err(|e| format!("{dev} cannot be read: {e}"))?;
                let size = io::Seek::seek(&mut &f, io::SeekFrom::End(0)).map_err(|e| e.to_string())?;
                return match blank(&f, size) {
                    Ok(true) if size > 0 => Ok(Holds::Nothing),
                    Ok(true) => Err(format!("{dev} has no size")),
                    Ok(false) => Ok(Holds::Other("something that no program here knows".into())),
                    Err(e) => Err(format!("{dev} cannot be read: {e}. Nothing was changed on it")),
                };
            }
            Some(8) => return Ok(Holds::Other("the marks of several file systems".into())),
            c => return Err(format!("{dev} cannot be read (blkid ended with {c:?}): {}", why.trim())),
        }
        let what = match luks::content(dev) {
            Ok(Content::Luks) => sys::run("blkid", &["-p", "-o", "value", "-s", "LABEL", dev])
                .map_err(|e| format!("the label of {dev} cannot be read: {e}"))?,
            Ok(Content::FileSystem(t)) => return Ok(Holds::Other(format!("{t} without encryption"))),
            Err(_) => return Ok(Holds::Other("partitions or something else that is not ours".into())),
        };
        Ok(match what.trim() {
            l if l == name(id) => Holds::Ours,
            l if l == format!("new-{id}") => Holds::Half,
            "" => Holds::Other("LUKS without a label".into()),
            l => Holds::Other(format!("LUKS with the label {l}")),
        })
    }
    fn make(&self, dev: &str, id: &Id, filesystem: &str, key: &Hidden) -> Result<(), String> {
        let name = name(id);
        luks::format(dev, &format!("new-{id}"), key)?;
        luks::unlock(dev, &name, key)?;
        let open = luks::open_device(&name).ok_or("it was opened, and it is not there")?;
        let r = sys::run_for(sys::LONG, &format!("mkfs.{filesystem}"), &["-q", "-m", "0", &open]);
        luks::lock(&name)?;
        r?;
        // From here on it is complete.
        luks::set_label(dev, &name)
    }
    fn begin(&self, dev: &str, id: &Id, key: &Hidden) -> Result<(), String> {
        luks::format(dev, &format!("new-{id}"), key)?;
        luks::unlock(dev, &name(id), key)
    }
    fn complete(&self, dev: &str, id: &Id) -> Result<(), String> {
        luks::set_label(dev, &name(id))
    }
    fn opened(&self, name: &str) -> Option<Arc<Lvm>> {
        self.pools.lock().unwrap().get(name).cloned()
    }
    fn pool(&self, dev: &str, name: &str, key: &Hidden, bytes: u64, how: Within) -> Result<Arc<Lvm>, String> {
        if let Some(p) = self.opened(name).filter(|p| how == Within::AsItIs || p.is_for(bytes)) {
            return Ok(p);
        }
        luks::unlock(dev, name, key)?;
        let open = luks::open_device(name).ok_or("it was opened, and it is not there")?;
        let pool = Lvm::inside(name, open.clone(), bytes, self.mounts.clone());
        if how == Within::New {
            pool.begin()?;
        }
        match luks::content(&open) {
            Ok(Content::FileSystem(t)) if t == "LVM2_member" => {}
            _ => {
                return Err(format!(
                    "{name} has no pool for snapshots, so an agent from before this layout made it, or it is damaged. \
                     Nothing was changed on it"
                ));
            }
        }
        // What was ready before stays usable if a step fails here.
        if how == Within::Grows {
            pool.grow_inside()?
        } else {
            pool.pool().map(drop)?
        }
        let pool = Arc::new(pool);
        self.pools.lock().unwrap().insert(name.into(), pool.clone());
        Ok(pool)
    }
    fn opens(&self, dev: &str, key: &Hidden) -> Result<(), String> {
        luks::opens(dev, key)
    }
    fn widen(&self, name: &str, key: &Hidden) -> Result<(), String> {
        let Some(open) = luks::open_device(name) else { return Ok(()) };
        luks::widen(name, key)?;
        // Safe at any time while it is mounted. Otherwise the next mount does it.
        match sys::mounts_below(&self.at(name)).map_err(|e| e.to_string())?.is_empty() {
            true => Ok(()),
            false => sys::run_for(sys::LONG, "resize2fs", &[&open]).map(drop),
        }
    }
    fn mount(&self, dev: &str, name: &str, filesystem: &str, key: &Hidden) -> Result<PathBuf, String> {
        let at = self.at(name);
        fs::create_dir_all(&at).map_err(|e| e.to_string())?;
        if sys::mounts_below(&at).map_err(|e| e.to_string())?.is_empty() {
            luks::unlock(dev, name, key)?;
            let open = luks::open_device(name).ok_or("it was opened, and it is not there")?;
            luks::mount(&open, filesystem, &at)?;
            self.widen(name, key)?;
        }
        Ok(at)
    }
    fn let_go(&self, name: &str) -> Result<(), String> {
        let at = self.at(name);
        sys::unmount_below(&at).map_err(|e| e.to_string())?;
        let _ = fs::remove_dir(&at);
        self.close_pool(name)?;
        luks::lock(name)?;
        let left = sys::mounts_below(&at).map_err(|e| e.to_string())?;
        match luks::open_device(name) {
            Some(d) => Err(format!("{d} is still open")),
            None if !left.is_empty() => Err(format!("{} is still mounted", at.display())),
            None => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rbd::tests::{Machine, Shared, alone, image};
    use kermanich_proto::backup::BackupSource;
    use kermanich_proto::node::SnapshotRule;
    use kermanich_proto::node::TakeOver;
    use std::{
        collections::BTreeSet,
        sync::atomic::{AtomicU32, Ordering},
    };

    #[derive(Default)]
    struct Fake {
        /// `None`: not attached. `Err`: it cannot be read.
        disk: Mutex<Option<(u64, Result<Holds, String>)>>,
        made: AtomicU32,
        mounted: Mutex<bool>,
        fails: Mutex<bool>,
        /// What each image holds, and which ones are open.
        inside: Mutex<BTreeMap<String, Arc<Pools>>>,
        open: Mutex<BTreeSet<String>>,
        /// What a new image gets instead of an empty pool.
        next: Mutex<Option<Arc<Pools>>>,
    }
    use crate::volumes::tests::Fake as Pools;
    impl Fake {
        /// `disk` is that of the first volume.
        fn now(&self, of: &Id, holds: Holds) {
            if *of == id(1) {
                self.disk.lock().unwrap().as_mut().unwrap().1 = Ok(holds);
            }
        }
    }
    impl Attached for Arc<Fake> {
        type Pool = Pools;
        fn begin(&self, _: &str, id: &Id, _: &Hidden) -> Result<(), String> {
            self.now(id, Holds::Half);
            let new = self.next.lock().unwrap().take().unwrap_or_default();
            self.inside.lock().unwrap().insert(name(id), new);
            if *self.fails.lock().unwrap() { Err("killed".into()) } else { Ok(()) }
        }
        fn complete(&self, _: &str, id: &Id) -> Result<(), String> {
            self.made.fetch_add(1, Ordering::Relaxed);
            self.now(id, Holds::Ours);
            Ok(())
        }
        fn pool(&self, _: &str, n: &str, _: &Hidden, bytes: u64, how: Within) -> Result<Arc<Pools>, String> {
            self.open.lock().unwrap().insert(n.into());
            let p = self.inside.lock().unwrap().entry(n.into()).or_default().clone();
            if how != Within::New {
                // One that another machine has made.
                let there = p.list()?.contains_key(n);
                if !there {
                    p.create(n, bytes, "ext4", None, None)?;
                }
            }
            Ok(p)
        }
        fn opened(&self, n: &str) -> Option<Arc<Pools>> {
            let open = self.open.lock().unwrap().contains(n);
            open.then(|| self.inside.lock().unwrap()[n].clone())
        }
        fn find(&self, _: &str) -> Result<Option<(String, u64)>, String> {
            Ok(self.disk.lock().unwrap().as_ref().map(|d| ("/dev/x".into(), d.0)))
        }
        fn holds(&self, _: &str, _: &Id) -> Result<Holds, String> {
            self.disk.lock().unwrap().as_ref().unwrap().1.clone()
        }
        fn make(&self, _: &str, _: &Id, _: &str, _: &Hidden) -> Result<(), String> {
            self.made.fetch_add(1, Ordering::Relaxed);
            let fails = *self.fails.lock().unwrap();
            let after = if fails { Holds::Half } else { Holds::Ours };
            self.disk.lock().unwrap().as_mut().unwrap().1 = Ok(after);
            if fails { Err("killed".into()) } else { Ok(()) }
        }
        fn opens(&self, _: &str, k: &Hidden) -> Result<(), String> {
            if k.reveal() == b"good" { Ok(()) } else { Err("its key does not open it".into()) }
        }
        fn widen(&self, _: &str, _: &Hidden) -> Result<(), String> {
            Ok(())
        }
        fn mount(&self, _: &str, n: &str, _: &str, _: &Hidden) -> Result<PathBuf, String> {
            *self.mounted.lock().unwrap() = true;
            Ok(n.into())
        }
        fn let_go(&self, n: &str) -> Result<(), String> {
            self.open.lock().unwrap().remove(n);
            *self.mounted.lock().unwrap() = false;
            Ok(())
        }
    }
    struct Key(&'static [u8]);
    impl Keys for Key {
        fn key(&self, _: &Id, _: &VersionRef) -> Result<Hidden, String> {
            if self.0.is_empty() { Err("none".into()) } else { Ok(Hidden::new(self.0.to_vec())) }
        }
    }
    fn id(n: u128) -> Id {
        Id::from_parts(3, n)
    }
    type Tested<'a> = (Cloud<Arc<Fake>, Machine<'a>>, Arc<Fake>);
    fn fresh(n: &str, holds: Result<Holds, String>, key: &'static [u8]) -> Tested<'static> {
        on(Box::leak(Box::new(alone())), 0, n, holds, key)
    }
    fn on<'a>(
        w: &'a Shared,
        machine: usize,
        n: &str,
        holds: Result<Holds, String>,
        key: &'static [u8],
    ) -> Tested<'a> {
        let dir = std::env::temp_dir().join(format!("kermanich-ebs-{n}-{machine}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let f = Arc::new(Fake::default());
        *f.disk.lock().unwrap() = Some((1 << 30, holds));
        (Cloud::new(dir, f.clone(), Machine(w, machine), Box::new(Key(key))).unwrap(), f)
    }
    fn use_it(revision: u64, first: bool) -> VolumeOrder {
        let key = VersionRef { namespace: id(0), secret: id(1), version: 1 };
        let want = VolumeWant::Attached {
            disk: "vol-0a".into(),
            bytes: 1 << 29,
            filesystem: "ext4".into(),
            first,
            key,
            anew: None,
        };
        VolumeOrder { volume: id(1), revision, want, closed_for: None }
    }
    fn release(revision: u64) -> VolumeOrder {
        VolumeOrder { volume: id(1), revision, want: VolumeWant::Released, closed_for: None }
    }

    #[test]
    fn only_a_blank_disk_that_is_new_gets_a_file_system() {
        let other = || Holds::Other("ext4 without encryption".into());
        let all: [(Result<Holds, String>, bool, VolumeIs, u32); 9] = [
            (Ok(Holds::Nothing), true, VolumeIs::Ready, 1),
            (Ok(Holds::Nothing), false, VolumeIs::Missing, 0),
            (Ok(Holds::Ours), true, VolumeIs::Ready, 0),
            (Ok(Holds::Ours), false, VolumeIs::Ready, 0),
            (Ok(Holds::Half), true, VolumeIs::Ready, 1),
            (Ok(Holds::Half), false, VolumeIs::Missing, 0),
            (Ok(other()), true, VolumeIs::Failed, 0),
            (Ok(other()), false, VolumeIs::Failed, 0),
            (Err("it cannot be read".into()), true, VolumeIs::Failed, 0),
        ];
        for (i, (holds, first, is, made)) in all.into_iter().enumerate() {
            let (c, f) = fresh(&format!("rule{i}"), holds.clone(), b"good");
            let s = c.order(use_it(1, first));
            assert_eq!((s.state, f.made.load(Ordering::Relaxed)), (is, made), "{holds:?} {first} {}", s.text);
        }
        // Without the key, or with another one, nothing is made and nothing is opened.
        for (n, key) in [("none", &b""[..]), ("wrong", b"bad")] {
            for holds in [Holds::Ours, Holds::Half] {
                let (c, f) = fresh(n, Ok(holds), key);
                assert_eq!(c.order(use_it(1, true)).state, VolumeIs::Failed);
                assert_eq!(f.made.load(Ordering::Relaxed), 0);
            }
        }
    }
    fn ceph(revision: u64, mib: u64, first: bool, over: TakeOver) -> VolumeOrder {
        let key = VersionRef { namespace: id(0), secret: id(1), version: 1 };
        let filesystem = "ext4".into();
        let (snapshots, take, from, anew) = (None, 0, None, None);
        let (is, bytes) = (image(), mib * MIB);
        let backup = None;
        let want = VolumeWant::Image {
            is,
            bytes,
            filesystem,
            first,
            key,
            over,
            snapshots,
            take,
            from,
            backup,
            anew,
        };
        VolumeOrder { volume: id(1), revision, want, closed_for: None }
    }
    #[test]
    fn an_image_follows_its_program_and_the_old_machine_lets_go() {
        let w = alone();
        let (a, of_a) = on(&w, 0, "image", Ok(Holds::Nothing), b"good");
        let (b, _) = on(&w, 1, "image", Ok(Holds::Ours), b"good");
        assert_eq!(a.order(ceph(1, 100, true, TakeOver::No)).state, VolumeIs::Ready);
        a.attach(&id(1), &id(7)).unwrap();
        let s = b.order(ceph(2, 100, false, TakeOver::No));
        assert!(s.state == VolumeIs::Failed && s.text.contains("still has it open"), "{}", s.text);
        assert_eq!(b.order(ceph(2, 100, false, TakeOver::ShutOut)).state, VolumeIs::Ready);
        b.attach(&id(1), &id(8)).unwrap();
        // The old copy still has it mounted, so its machine cannot say that the volume is gone from it.
        let s = a.state(&id(1));
        assert!(s.state == VolumeIs::Failed && s.text.contains("taken away"), "{}", s.text);
        assert!(of_a.opened(&name(&id(1))).is_some() && w.0.lock().unwrap().clients.len() == 2);
        assert_eq!(a.detach(&id(7)).unwrap(), [id(1)], "somebody has to look at it now");
        let s = a.state(&id(1));
        assert!(s.state == VolumeIs::Released && s.text.contains("another machine"), "{}", s.text);
        assert!(of_a.opened(&name(&id(1))).is_none() && w.0.lock().unwrap().clients.len() == 1);
        assert!(!a.has(&id(1)), "nothing is left to look after");
        assert_eq!(b.state(&id(1)).state, VolumeIs::Ready);
    }
    #[test]
    fn an_image_grows_when_its_program_starts_again() {
        let w = alone();
        let (a, _) = on(&w, 0, "grow", Ok(Holds::Nothing), b"good");
        a.order(ceph(1, 100, true, TakeOver::No));
        a.attach(&id(1), &id(7)).unwrap();
        let s = a.order(ceph(2, 200, false, TakeOver::No));
        assert!(s.state == VolumeIs::Ready && s.text.contains("grows to 200 MiB when"), "{}", s.text);
        assert!(w.0.lock().unwrap().image.unwrap() < Shares::of(200 * MIB).image());
        a.detach(&id(7)).unwrap();
        a.attach(&id(1), &id(8)).unwrap();
        assert!(w.0.lock().unwrap().image.unwrap() >= Shares::of(200 * MIB).image());
        assert_eq!(a.state(&id(1)).text, "");
    }
    fn with(mut o: VolumeOrder, rule: Option<SnapshotRule>, wish: u64) -> VolumeOrder {
        let VolumeWant::Image { snapshots, take, .. } = &mut o.want else { panic!() };
        (*snapshots, *take) = (rule, wish);
        o
    }
    #[test]
    fn snapshots_of_an_image_come_and_go_like_those_of_a_local_volume() {
        let w = alone();
        let (a, f) = on(&w, 0, "snap", Ok(Holds::Nothing), b"good");
        let of = |s: &VolumeState| s.snapshots.clone().unwrap();
        assert!(of(&a.order(ceph(1, 100, true, TakeOver::No))).is_empty());
        a.attach(&id(1), &id(7)).unwrap();
        // By hand, while the program runs. One order makes one snapshot, however often it is looked at.
        let first = of(&a.order(with(ceph(2, 100, false, TakeOver::No), None, 5)));
        assert_eq!((first.len(), of(&a.state(&id(1)))), (1, first.clone()));
        assert_eq!(of(&a.order(with(ceph(3, 100, false, TakeOver::No), None, 5))), first);
        // By the rule. `round` says what has changed.
        let rule = Some(SnapshotRule { every: 1000, keep: 5000 });
        a.order(with(ceph(4, 100, false, TakeOver::No), rule, 5));
        assert!(a.round(&id(1), first[0] + 10).unwrap().is_none());
        let s = a.round(&id(1), first[0] + 1500).unwrap().unwrap();
        assert_eq!((s.state, of(&s).len()), (VolumeIs::Ready, 2), "{}", s.text);
        // A pool that fills up: the oldest goes, then the next, and never the volume.
        *f.opened(&name(&id(1))).unwrap().used.lock().unwrap() = 85;
        for left in [1, 0] {
            let s = a.round(&id(1), first[0] + 1501).unwrap().unwrap();
            assert_eq!((s.state, of(&s).len()), (VolumeIs::Ready, left), "{}", s.text);
        }
        assert!(a.hurry(&id(1)) && a.round(&id(1), first[0] + 9000).unwrap().is_none());
        assert_eq!(a.state(&id(1)).state, VolumeIs::Ready);
    }
    #[test]
    fn a_new_image_is_made_from_a_snapshot_or_not_at_all() {
        let w = alone();
        let (a, f) = on(&w, 0, "from", Ok(Holds::Nothing), b"good");
        let s = a.order(with(ceph(1, 100, true, TakeOver::No), None, 5));
        let at = s.snapshots.unwrap()[0];
        let (one, two, good) = (id(1), id(2), Hidden::new(b"good".to_vec()));
        let source = |volume: &Id, at| SnapshotSource { volume: volume.clone(), at, key: None };
        let make = |mib: u64, from: &SnapshotSource| a.make_image(&two, "/dev/x", mib * MIB, &good, from);
        let made = || f.inside.lock().unwrap().contains_key(&name(&two));
        for (mib, from, why) in [
            (100, source(&id(9), at), "not open on this machine"),
            (100, source(&one, at + 1), "is not there"),
            (50, source(&one, at), "at least 100Mi"),
        ] {
            let e = make(mib, &from).unwrap_err();
            assert!(e.contains(why) && !made() && !a.is_read(&one), "{e}");
        }
        let pool = f.opened(&name(&one)).unwrap();
        *pool.used.lock().unwrap() = 80;
        let e = make(100, &source(&one, at)).unwrap_err();
        assert!(e.contains("80 % full") && !made() && !a.is_read(&one), "{e}");
        *pool.used.lock().unwrap() = 10;

        // While it is copied, the volume of the snapshot stays here, and its program can go on.
        a.attach(&one, &id(7)).unwrap();
        let (go, wait) = std::sync::mpsc::channel();
        *f.next.lock().unwrap() = Some(Arc::new(Pools::that_hangs(name(&two), wait)));
        std::thread::scope(|s| {
            let copies = s.spawn(|| make(100, &source(&one, at)));
            while !made() {
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
            assert_eq!(a.state(&one).state, VolumeIs::Ready);
            a.detach(&id(7)).unwrap();
            let s = a.order(release(2));
            assert!(s.state == VolumeIs::Failed && s.text.contains("has to end first"), "{}", s.text);
            let gone = VolumeWant::ImageGone { is: image(), over: TakeOver::No };
            let s = a.order(VolumeOrder { volume: one.clone(), revision: 3, want: gone, closed_for: None });
            assert!(s.state == VolumeIs::Failed && s.text.contains("has to end first"), "{}", s.text);
            assert!(w.0.lock().unwrap().image.is_some());
            drop(go);
            copies.join().unwrap().unwrap();
        });
        assert!(f.inside.lock().unwrap()[&name(&two)].list().unwrap().contains_key(&name(&two)));
        assert_eq!(a.order(release(4)).state, VolumeIs::Released);
    }
    /// Neither an older agent nor an order without the backup makes an empty one while its files come back.
    #[test]
    fn an_image_that_is_being_filled_never_becomes_an_empty_one() {
        struct Place(Mutex<Vec<Result<(), String>>>);
        impl Backups for Place {
            fn bring(&self, _: &Id, _: &BackupSource, _: &Path) -> Result<(), String> {
                self.0.lock().unwrap().pop().expect("nobody asks once more")
            }
        }
        let w = alone();
        let (a, f) = on(&w, 0, "filling", Ok(Holds::Nothing), b"good");
        let a = a.with(Arc::new(Place(Mutex::new(vec![Ok(()), Err("the place is away".into())]))));
        let key = VersionRef { namespace: id(8), secret: id(9), version: 1 };
        let mut o = ceph(1, 100, true, TakeOver::No);
        if let VolumeWant::Image { backup, .. } = &mut o.want {
            *backup =
                Some(BackupSource { volume: id(5), number: 3, snapshot: "a".repeat(64), key, files: 1 });
        }
        let made =
            || f.inside.lock().unwrap().get(&name(&id(1))).is_some_and(|p| !p.list().unwrap().is_empty());
        let s = a.order(o.clone());
        assert!(s.state == VolumeIs::Failed && s.text.contains("the place is away") && !made(), "{s:?}");
        let note = a.dir.join(id(1).as_str());
        let begun = fs::read(&note).unwrap();
        let s = a.order(ceph(2, 100, true, TakeOver::No));
        assert!(s.state != VolumeIs::Ready && !made(), "an order without it: {s:?}");
        let mut old: serde_json::Value = serde_json::from_slice(&begun).unwrap();
        assert!(old.as_object_mut().unwrap().remove("filling").is_some());
        assert!(old["order"]["want"]["Image"].as_object_mut().unwrap().remove("backup").is_some());
        fs::write(&note, old.to_string()).unwrap();
        let s = a.state(&id(1));
        assert!(s.state != VolumeIs::Ready && !made(), "an older agent: {s:?}");
        assert!(a.round(&id(1), 9000).unwrap().is_none());
        fs::write(&note, &begun).unwrap();
        let s = a.state(&id(1));
        assert!(s.state == VolumeIs::Ready && made(), "{s:?}");
        assert_eq!(a.state(&id(1)).state, VolumeIs::Ready, "it came once");
        let note = fs::read_to_string(&note).unwrap();
        assert!(!note.contains("\"filling\""), "from here on it is like any other: {note}");
    }
    #[test]
    fn an_image_that_was_lost_is_never_made_again_by_an_old_order() {
        let w = alone();
        let (a, f) = on(&w, 0, "lost", Ok(Holds::Nothing), b"good");
        assert_eq!(a.order(ceph(1, 100, true, TakeOver::No)).state, VolumeIs::Ready);
        {
            let mut w = w.0.lock().unwrap();
            (w.image, w.clients) = (None, vec![]);
        }
        assert_eq!(a.state(&id(1)).state, VolumeIs::Missing);
        assert!(w.0.lock().unwrap().image.is_none());
        // It is there and blank.
        w.0.lock().unwrap().image = Some(300 * MIB);
        f.disk.lock().unwrap().as_mut().unwrap().1 = Ok(Holds::Nothing);
        assert_eq!(a.state(&id(1)).state, VolumeIs::Missing);
        assert_eq!(f.made.load(Ordering::Relaxed), 1);
    }
    /// The tables that also bind the stand-ins in the tests of the core. One machine, and what lies in the cloud.
    struct Case {
        agent: Cloud<Arc<Fake>, Machine<'static>>,
        disk: Arc<Fake>,
        world: &'static Shared,
        no_key: Arc<std::sync::atomic::AtomicBool>,
        files: Arc<crate::volumes::tests::Files>,
        last: Id,
    }
    struct Shelf(Arc<std::sync::atomic::AtomicBool>);
    impl Keys for Shelf {
        fn key(&self, _: &Id, _: &VersionRef) -> Result<Hidden, String> {
            let gone = self.0.load(Ordering::Relaxed);
            if gone { Err("none".into()) } else { Ok(Hidden::new(b"good".to_vec())) }
        }
    }
    impl Case {
        fn new(n: &str) -> Case {
            let world: &'static Shared = Box::leak(Box::new(alone()));
            let (agent, disk) = on(world, 0, n, Ok(Holds::Nothing), b"good");
            let no_key = Arc::default();
            let files = Arc::<crate::volumes::tests::Files>::default();
            let agent = Cloud { keys: Box::new(Shelf(Arc::clone(&no_key))), ..agent }.with(files.clone());
            Case { agent, disk, world, no_key, files, last: id(1) }
        }
    }
    impl kermanich_proto::cases::Agent for Case {
        fn act(&mut self, a: &kermanich_proto::cases::Act) -> VolumeState {
            use kermanich_proto::cases::Act;
            match a {
                Act::Hears(o) => {
                    self.last = o.volume.clone();
                    return self.agent.order(o.clone());
                }
                Act::Loses | Act::LosesAndUpgrades => {
                    self.disk.now(&id(1), Holds::Nothing);
                    self.disk.inside.lock().unwrap().clear();
                    self.disk.open.lock().unwrap().clear();
                    let mut w = self.world.0.lock().unwrap();
                    w.image = None;
                    w.clients.clear();
                    w.unlock();
                    if matches!(a, Act::LosesAndUpgrades) {
                        let mut k = self.agent.known(&self.last).unwrap().unwrap();
                        (k.full, k.anew) = Default::default();
                        self.agent.write(&k).unwrap();
                    }
                }
                Act::Restarts => {
                    let (disk, keys) = (self.disk.clone(), Box::new(Shelf(self.no_key.clone())));
                    let new = Cloud::new(self.agent.dir.clone(), disk, Machine(self.world, 0), keys);
                    self.agent = new.unwrap().with(self.files.clone());
                }
                Act::Comes(is) => self.files.0.store(!*is, Ordering::Relaxed),
                Act::Returns => unreachable!("only in the table for local disks"),
                Act::Used(true) => drop(self.agent.attach(&self.last, &id(50)).unwrap()),
                Act::Used(false) => drop(self.agent.detach(&id(50)).unwrap()),
                Act::NoKey(no) => self.no_key.store(*no, Ordering::Relaxed),
                Act::Full(is) => {
                    let inside = self.disk.inside.lock().unwrap();
                    inside.values().for_each(|p| *p.used.lock().unwrap() = if *is { 90 } else { 0 });
                }
            }
            self.agent.state(&self.last)
        }
    }
    #[test]
    fn answers_as_the_tables_say() {
        use kermanich_proto::cases::{disks, images, run};
        for (of, cases) in [("image", images()), ("ebs", disks())] {
            let wrong = run(cases, |n| Case::new(&format!("{of}-{}", n.replace([' ', ','], "-"))));
            assert!(wrong.is_empty(), "{of}: {wrong:#?}");
        }
    }
    #[test]
    fn an_image_is_given_back_and_deleted() {
        let w = alone();
        let (a, _) = on(&w, 0, "back", Ok(Holds::Nothing), b"good");
        let (b, _) = on(&w, 1, "back", Ok(Holds::Ours), b"good");
        a.order(ceph(1, 100, true, TakeOver::No));
        assert_eq!(a.order(release(2)).state, VolumeIs::Released);
        assert!(w.0.lock().unwrap().clients.is_empty() && w.0.lock().unwrap().image.is_some());
        let gone = VolumeWant::ImageGone { is: image(), over: TakeOver::No };
        let s = b.order(VolumeOrder { volume: id(1), revision: 3, want: gone, closed_for: None });
        assert_eq!((s.state, w.0.lock().unwrap().image), (VolumeIs::Destroyed, None), "{}", s.text);
        assert!(!b.has(&id(1)));
    }
    #[test]
    fn a_disk_that_was_left_half_made_is_made_again() {
        let (c, f) = fresh("half", Ok(Holds::Nothing), b"good");
        *f.fails.lock().unwrap() = true;
        assert_eq!(c.order(use_it(1, true)).state, VolumeIs::Failed);
        *f.fails.lock().unwrap() = false;
        assert_eq!(c.state(&id(1)).state, VolumeIs::Ready);
    }
    #[test]
    fn it_is_released_only_when_nobody_uses_it() {
        let (c, f) = fresh("release", Ok(Holds::Ours), b"good");
        assert_eq!(c.order(use_it(1, false)).state, VolumeIs::Ready);
        c.attach(&id(1), &id(7)).unwrap();
        assert_eq!(c.attach(&id(1), &id(8)).unwrap_err().0, "VolumeInUse");
        let s = c.order(release(2));
        assert_eq!((s.state, *f.mounted.lock().unwrap()), (VolumeIs::Failed, true), "{}", s.text);
        // The order before it comes too late.
        assert_ne!(c.order(use_it(1, false)).state, VolumeIs::Ready);
        c.detach(&id(7)).unwrap();
        assert_eq!((c.state(&id(1)).state, *f.mounted.lock().unwrap()), (VolumeIs::Released, false));
        assert!(c.attach(&id(1), &id(8)).is_err(), "it may be on another machine by now");
        assert!(!*f.mounted.lock().unwrap());
        assert!(c.needs(&id(1)).is_empty());
    }
    #[test]
    fn a_disk_that_is_away_or_too_small_waits() {
        let (c, f) = fresh("away", Ok(Holds::Ours), b"good");
        *f.disk.lock().unwrap() = None;
        assert_eq!(c.order(use_it(1, false)).state, VolumeIs::Failed);
        *f.disk.lock().unwrap() = Some((1 << 29, Ok(Holds::Ours)));
        assert_eq!(c.state(&id(1)).state, VolumeIs::Failed);
        *f.disk.lock().unwrap() = Some((1 << 30, Ok(Holds::Ours)));
        assert_eq!(c.state(&id(1)).state, VolumeIs::Ready);
    }
    #[test]
    fn anything_that_is_not_zero_counts() {
        let p = std::env::temp_dir().join(format!("kermanich-blank-{}", std::process::id()));
        let size = 2 << 30;
        let f = fs::OpenOptions::new().read(true).write(true).create(true).truncate(true).open(&p).unwrap();
        f.set_len(size).unwrap();
        assert!(blank(&f, size).unwrap());
        for at in [0, 1080, 5 * MIB, 128 * MIB + 56, size - 1] {
            f.write_all_at(&[1], at).unwrap();
            assert!(!blank(&f, size).unwrap(), "{at}");
            f.write_all_at(&[0], at).unwrap();
        }
        assert!(
            blank(&f, size + 1).is_err() && blank(&f, 3 << 30).is_err(),
            "what cannot be read is no zero"
        );
        let _ = fs::remove_file(&p);
    }
}

/// With LVM, LUKS and device mapper as they are. It needs root and `cryptsetup-bin lvm2 thin-provisioning-tools`,
/// and makes loop devices, so it runs only when somebody asks for it:
/// `cargo test -p kermanich-node real_disks -- --ignored --test-threads=1`
#[cfg(test)]
mod real_disks {
    use super::*;
    use crate::volumes::tests::half_made;
    use kermanich_proto::node::SnapshotRule;

    const GIB: u64 = 1 << 30;
    fn sh(c: &str) -> String {
        let (code, out, why) = sys::outcome(sys::LONG, "sh", &["-c", c]).unwrap();
        assert_eq!(code, Some(0), "{c}: {out} {why}");
        out.trim().to_owned()
    }
    fn wait_for(c: &str) {
        let end = std::time::Instant::now() + std::time::Duration::from_secs(60);
        while sys::run("sh", &["-c", c]).is_err() {
            assert!(std::time::Instant::now() < end, "{c}");
            std::thread::sleep(std::time::Duration::from_millis(200));
        }
    }
    /// An image as a file, with a layer of device mapper on it that can stop answering or fail.
    struct Bed {
        n: Nvme,
        id: Id,
        dir: PathBuf,
        base: String,
        bytes: u64,
    }
    impl Bed {
        fn new(number: u128, bytes: u64) -> Bed {
            let id = Id::from_parts(9, number);
            let dir = std::env::temp_dir().join(format!("kermanich-real-{number}"));
            let b = Bed {
                n: Nvme::new(dir.join("volumes")),
                id,
                dir,
                base: format!("kermanich-vol-base{number}"),
                bytes,
            };
            b.clean();
            hide_from_udev().unwrap();
            sh("systemctl reset-failed 'lvm-activate*' 2>/dev/null; true");
            fs::create_dir_all(&b.dir).unwrap();
            sh(&format!("truncate -s {} {}", Shares::of(bytes).image(), b.file()));
            b.plug();
            b
        }
        fn file(&self) -> String {
            format!("{}/image", self.dir.display())
        }
        fn dev(&self) -> String {
            format!("/dev/mapper/{}", self.base)
        }
        fn name(&self) -> String {
            name(&self.id)
        }
        fn plug(&self) {
            sh(&format!(
                "l=$(losetup --find --show {}) && echo 0 $(blockdev --getsz $l) linear $l 0 | dmsetup create {}",
                self.file(),
                self.base
            ));
        }
        fn unplug(&self) {
            sh(&format!("dmsetup remove --retry {} && losetup -D", self.base));
        }
        fn key(&self) -> Hidden {
            Hidden::new(vec![7; 64])
        }
        fn open(&self, how: Within) -> Result<Arc<Lvm>, String> {
            self.n.pool(&self.dev(), &self.name(), &self.key(), self.bytes, how)
        }
        /// A new volume, complete and mounted.
        fn made(&self) -> (Arc<Lvm>, PathBuf) {
            self.n.begin(&self.dev(), &self.id, &self.key()).unwrap();
            let p = self.open(Within::New).unwrap();
            p.create(&self.name(), Shares::of(self.bytes).volume(), "ext4", None, None).unwrap();
            self.n.complete(&self.dev(), &self.id).unwrap();
            assert_eq!(self.n.holds(&self.dev(), &self.id).unwrap(), Holds::Ours);
            let at = p.mount(&self.name(), "ext4", None).unwrap();
            (p, at)
        }
        fn group(&self) -> String {
            format!("kermanich-{}", self.name())
        }
        fn pool(&self) -> String {
            format!("{}-pool-tpool", self.group().replace('-', "--"))
        }
        fn clean(&self) {
            let _ = sys::run("dmsetup", &["resume", &self.base]);
            let _ = self.n.let_go(&self.name());
            let _ = sys::run("dmsetup", &["remove", "--retry", &self.base]);
            let _ = sys::run("losetup", &["-D"]);
            let _ = fs::remove_dir_all(&self.dir);
        }
    }
    impl Drop for Bed {
        fn drop(&mut self) {
            self.clean();
        }
    }
    fn write(at: &Path, name: &str, mib: u32) {
        sh(&format!(
            "dd if=/dev/urandom of={}/{name} bs=1M count={mib} conv=fsync 2>/dev/null",
            at.display()
        ));
    }
    fn sum(at: &Path, name: &str) -> String {
        sh(&format!("sha256sum < {}/{name}", at.display()))
    }

    #[test]
    #[ignore = "needs root and LVM"]
    fn only_we_open_a_pool() {
        let b = Bed::new(1, GIB);
        let (p, _) = b.made();
        let (g, snap) = (b.group(), volumes::snap(&b.id, 5));
        p.snapshot(&b.name(), &snap).unwrap();
        // While a volume is in use, `vgs` lists its group on purpose, so that a person can switch it off
        // (`include_active_foreign_vgs` in LVM). No command changes anything in it, and what a program or the start of
        // the machine runs for all groups switches nothing on.
        let all = || {
            let lvs = "lvs --noheadings -o lv_name,lv_size,lv_permissions,lv_active";
            (sh("dmsetup ls | sort"), sh(&format!("{lvs} {g} 2>/dev/null")))
        };
        let was = all();
        assert!(was.1.contains(&snap), "{was:?}");
        let (one, other) = (format!("{g}/{}", b.name()), format!("{g}/{snap}"));
        for c in [
            format!("lvremove -y {g}"),
            format!("lvremove -y {other}"),
            format!("lvcreate -y -V 1g --thinpool pool -n more {g}"),
            format!("vgremove -y {g}"),
            format!("lvextend -L +64m {one}"),
            format!("lvrename {other} x"),
            format!("lvchange -y -pr {one}"),
            format!("lvchange -y -kn {other}"),
            "vgchange -y -ay".into(),
            "vgchange -y -aay".into(),
            format!("vgchange -y -ay {g}"),
            format!("vgchange -y -aay {g}"),
        ] {
            let said = sys::run("sh", &["-c", &c]);
            println!("{c}: {said:?}");
            assert_eq!(all(), was, "{c}: {said:?}");
        }
        // Root can switch on a snapshot by its name. That must not keep the image here.
        sh(&format!("lvchange -y -ay -K {other}"));
        assert_ne!(all(), was);
        b.n.let_go(&b.name()).unwrap();
        // Open again, but only LUKS: what udev, the start of a machine and a person would do switches nothing on.
        luks::unlock(&b.dev(), &b.name(), &b.key()).unwrap();
        sh("udevadm settle; sleep 1; vgchange -ay >/dev/null 2>&1; vgchange -aay >/dev/null 2>&1; true");
        let on = sh("dmsetup ls");
        assert!(!on.contains("kermanich--vol"), "{on}");
        assert_eq!(sh("systemctl list-units --all --no-legend 'lvm-activate*'"), "");
        b.open(Within::Grows).unwrap().mount(&b.name(), "ext4", None).unwrap();
    }
    #[test]
    #[ignore = "needs root and LVM"]
    fn a_new_image_from_a_snapshot_shares_nothing_with_the_old_one() {
        let (a, b) = (Bed::new(2, GIB), Bed::new(3, 2 * GIB));
        let (p, at) = a.made();
        write(&at, "x", 100);
        let was = sum(&at, "x");
        let snap = volumes::snap(&a.id, 5);
        p.snapshot(&a.name(), &snap).unwrap();
        write(&at, "x", 100);
        b.n.begin(&b.dev(), &b.id, &b.key()).unwrap();
        let q = b.open(Within::New).unwrap();
        let from = p.read(&snap).unwrap();
        assert!(q.fill_from(&b.name(), 2 * GIB, &from, &|| Ok(())).is_ok());
        // Both are in use, each with a pool of its own.
        let on = sh("dmsetup ls");
        for i in [&a, &b] {
            assert_eq!(on.matches(&i.pool()).count(), 1, "{on}");
        }
        p.let_be(&snap).unwrap();
        b.n.complete(&b.dev(), &b.id).unwrap();
        let to = q.mount(&b.name(), "ext4", None).unwrap();
        assert_eq!(sum(&to, "x"), was);
        assert_ne!(sum(&at, "x"), was);
        assert!(
            sh(&format!("df -BM --output=size {} | tail -1 | tr -dc 0-9", to.display()))
                .parse::<u64>()
                .unwrap()
                > 1900
        );
        let ids = |b: &Bed| sh(&format!("blkid -p -o value -s UUID /dev/mapper/kermanich-{}", b.name()));
        assert_ne!(ids(&a), ids(&b));
        p.remove(&snap).unwrap();
        b.n.let_go(&b.name()).unwrap();
        assert_eq!(p.list().unwrap().keys().filter(|n| n.starts_with("snap-")).count(), 0);
    }
    #[test]
    #[ignore = "needs root and LVM"]
    fn growth_goes_on_after_a_stop_between_any_two_steps() {
        let mut b = Bed::new(4, GIB);
        let (_, at) = b.made();
        write(&at, "x", 50);
        let was = sum(&at, "x");
        b.n.let_go(&b.name()).unwrap();
        for steps in 0..5 {
            b.bytes += GIB;
            b.unplug();
            let room = Shares::of(b.bytes);
            sh(&format!("truncate -s {} {}", room.image(), b.file()));
            b.plug();
            let (dev, v) =
                (format!("/dev/mapper/kermanich-{}", b.name()), format!("{}/{}", b.group(), b.name()));
            let p = b.open(Within::AsItIs).unwrap();
            let pool = format!("{}/pool", b.group());
            let (map, data, vol) =
                (format!("{}b", room.map()), format!("{}b", room.pool()), format!("{}b", b.bytes));
            let all: [(&str, Vec<&str>); 4] = [
                ("pvresize", vec![&dev]),
                ("lvextend", vec!["--poolmetadatasize", &map, &pool]),
                ("lvextend", vec!["-L", &data, &pool]),
                ("lvextend", vec!["-L", &vol, &v]),
            ];
            for (program, args) in all.iter().take(steps) {
                p.lvm(program, args).unwrap();
            }
            b.n.let_go(&b.name()).unwrap();
            let p = b.open(Within::Grows).unwrap();
            assert_eq!(p.list().unwrap()[&b.name()], b.bytes, "after {steps} steps");
            assert_eq!(p.pool().unwrap().bytes, room.pool());
            let at = p.mount(&b.name(), "ext4", None).unwrap();
            assert_eq!(sum(&at, "x"), was);
            let mib = sh(&format!("df -BM --output=size {} | tail -1 | tr -dc 0-9", at.display()));
            assert!(mib.parse::<u64>().unwrap() > (b.bytes / MIB) * 9 / 10, "{mib}");
            // Nothing is left to do, and it says so by doing nothing.
            p.grow_inside().unwrap();
            b.n.let_go(&b.name()).unwrap();
        }
    }
    #[test]
    #[ignore = "needs root and LVM"]
    fn what_a_cut_leaves_does_not_stop_snapshots() {
        let b = Bed::new(5, GIB);
        let (p, at) = b.made();
        write(&at, "x", 50);
        let was = sum(&at, "x");
        // The pool has a device that LVM does not know, with the number that LVM gives away next.
        let next = 2;
        sh(&format!("dmsetup message {} 0 'create_thin {next}'", b.pool()));
        let snap = |n| volumes::snap(&b.id, n);
        assert!(p.snapshot(&b.name(), &snap(5)).is_err());
        p.snapshot(&b.name(), &snap(6)).unwrap();
        let names =
            |p: &Lvm| p.list().unwrap().into_keys().filter(|n| n.starts_with("snap-")).collect::<Vec<_>>();
        assert_eq!(names(&p), [snap(6)]);
        // One with another number takes room, and goes when the image is opened the next time.
        sh(&format!("dmsetup message {} 0 'create_thin 77'", b.pool()));
        b.n.let_go(&b.name()).unwrap();
        let p = b.open(Within::Grows).unwrap();
        // It is free again.
        sh(&format!("dmsetup message {} 0 'create_thin 77'", b.pool()));
        p.remove(&snap(6)).unwrap();
        // A command that was killed leaves the volume stopped.
        let at = p.mount(&b.name(), "ext4", None).unwrap();
        let volume = format!("{}-{}", b.group().replace('-', "--"), b.name().replace('-', "--"));
        sh(&format!("dmsetup suspend {volume}"));
        assert!(p.snapshot("vol-none", &snap(7)).is_err(), "each command that fails is followed by a look");
        assert_eq!(sh(&format!("dmsetup info -c --noheadings -o suspended {volume}")), "Active");
        assert_eq!(sum(&at, "x"), was);
    }
    /// The same in an image as in the pool of the machine: `a_new_volume_that_was_cut_stops_no_other`.
    #[test]
    #[ignore = "needs root and LVM"]
    fn what_was_half_made_in_an_image_does_not_stop_it() {
        let b = Bed::new(9, GIB);
        let (p, at) = b.made();
        write(&at, "x", 20);
        let was = sum(&at, "x");
        let snap = volumes::snap(&b.id, 5);
        p.snapshot(&b.name(), &snap).unwrap();
        drop(p);
        for from in [None, Some(snap.as_str())] {
            let p = b.open(Within::Grows).unwrap();
            p.unmount(&b.name()).unwrap();
            half_made(&p, "part-vol-new", from);
            drop(p);
            b.n.let_go(&b.name()).unwrap();
            let p = b.open(Within::Grows).unwrap_or_else(|e| panic!("{from:?}: {e}"));
            assert!(!p.list().unwrap().contains_key("part-vol-new"), "{from:?}");
            let at = p.mount(&b.name(), "ext4", None).unwrap();
            assert_eq!(sum(&at, "x"), was);
            p.snapshot(&b.name(), &volumes::snap(&b.id, 6)).unwrap();
            p.remove(&volumes::snap(&b.id, 6)).unwrap();
        }
    }
    #[test]
    #[ignore = "needs root and LVM"]
    fn snapshots_go_before_the_program_has_to_wait() {
        let b = Bed::new(6, GIB);
        let (p, at) = b.made();
        write(&at, "big", 850);
        let rule = Some(SnapshotRule { every: 1, keep: 1000 });
        let mut most = 0;
        let end = std::sync::atomic::AtomicBool::new(false);
        std::thread::scope(|s| {
            // As fast as it can, over everything it has.
            let w = s.spawn(|| {
                for _ in 0..6 {
                    sh(&format!(
                        "dd if=/dev/urandom of={}/big bs=1M count=850 conv=notrunc,fsync 2>/dev/null",
                        at.display()
                    ));
                }
                end.store(true, std::sync::atomic::Ordering::Relaxed);
            });
            for now in 1.. {
                let look = Look::at(&*p, true).unwrap();
                most = most.max(look.used);
                look.make_room(&*p).unwrap();
                look.tend(&*p, (&b.id, &name(&b.id)), rule.as_ref(), now);
                if end.load(std::sync::atomic::Ordering::Relaxed) {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_secs(if volumes::watched(look.used) {
                    1
                } else {
                    3
                }));
            }
            w.join().unwrap();
        });
        println!("the pool was up to {most} % full");
        assert!(sh("dmsetup status").lines().any(|l| l.contains("thin-pool") && l.contains(" rw ")));
        b.n.let_go(&b.name()).unwrap();
        b.open(Within::Grows).unwrap().mount(&b.name(), "ext4", None).unwrap();
    }
    #[test]
    #[ignore = "needs root and LVM"]
    fn an_image_that_was_taken_away_is_let_go_of() {
        let b = Bed::new(7, GIB);
        let (_, at) = b.made();
        write(&at, "x", 20);
        // Every read and write fails from now on, as for a client on the blocklist.
        sh(&format!(
            "s=$(blockdev --getsz {d}) && dmsetup suspend --nolockfs --noflush {n} && echo 0 $s error | dmsetup load {n} && dmsetup resume {n}",
            d = b.dev(),
            n = b.base
        ));
        let _ = sys::run("sh", &["-c", &format!("echo more > {}/y; sync {}/y", at.display(), at.display())]);
        b.n.let_go(&b.name()).unwrap();
        let left = sh("dmsetup ls");
        assert!(!left.contains("kermanich--vol") && !left.contains(&b.name()), "{left}");
    }
    #[test]
    #[ignore = "needs root and LVM"]
    fn an_image_that_does_not_answer_holds_no_local_volume() {
        let b = Bed::new(8, GIB);
        b.made();
        let dir = b.dir.join("local");
        fs::create_dir_all(&dir).unwrap();
        let local = Lvm::for_tests(dir.clone());
        local.create("vol-local", 1 << 28, "ext4", None, None).unwrap();
        sh(&format!("dmsetup suspend --nolockfs --noflush {}", b.base));
        let begun = std::time::Instant::now();
        let all = local.list();
        let took = begun.elapsed();
        sh(&format!("dmsetup resume {}", b.base));
        local.lvm("vgremove", &["-y", "kermanich-dev"]).unwrap();
        assert!(all.unwrap().contains_key("vol-local"));
        assert!(took < std::time::Duration::from_secs(5), "{took:?}");
        wait_for("losetup -D; ! losetup | grep -q volumes.img");
    }
    #[test]
    #[ignore = "needs root and LVM"]
    fn damage_and_other_layouts_are_left_to_a_person() {
        let b = Bed::new(10, GIB);
        b.made();
        b.n.let_go(&b.name()).unwrap();
        // The map of the pool, where its tree begins.
        luks::unlock(&b.dev(), &b.name(), &b.key()).unwrap();
        let p =
            Lvm::inside(&b.name(), format!("/dev/mapper/kermanich-{}", b.name()), GIB, b.dir.join("volumes"));
        let map = format!("{}/pool_tmeta", b.group());
        p.lvm("lvchange", &["--yes", "-ay", &map]).unwrap();
        let dev = format!("/dev/mapper/{}-pool_tmeta", b.group().replace('-', "--"));
        // LVM gives it only to be read, so the damage is done one layer below.
        sh(&format!(
            "r=$(( $(od -A n -t u8 -j 320 -N 8 {dev}) )) && at=$(dmsetup table {dev} | cut -d' ' -f5) && \
             dd if=/dev/urandom of=/dev/mapper/kermanich-{} bs=512 seek=$((at + r * 8)) count=8 conv=notrunc,fsync \
             2>/dev/null && blockdev --flushbufs {dev}",
            b.name()
        ));
        let before = sh(&format!("sha256sum < {dev}"));
        b.n.let_go(&b.name()).unwrap();
        let e = b.open(Within::Grows).err().unwrap();
        assert!(e.contains("Only a person can repair it"), "{e}");
        luks::unlock(&b.dev(), &b.name(), &b.key()).unwrap();
        p.lvm("lvchange", &["--yes", "-ay", &map]).unwrap();
        assert_eq!(sh(&format!("sha256sum < {dev}")), before);
        b.n.let_go(&b.name()).unwrap();
        // The layout before this one: the file system directly in LUKS.
        b.n.make(&b.dev(), &b.id, "ext4", &b.key()).unwrap();
        let e = b.open(Within::Grows).err().unwrap();
        assert!(e.contains("has no pool for snapshots"), "{e}");
    }
}
