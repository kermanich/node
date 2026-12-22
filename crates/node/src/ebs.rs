//! Disks that can go to another machine: of the cloud (EBS), and images of Ceph. One for each volume.
//!
//! The core attaches and detaches those of the cloud, and one is found by its serial number. An image is mapped
//! by this machine; see `rbd.rs`. From there on both are the same: a new one gets LUKS and a file system, it is
//! mounted for one copy, and is let go of. `cloud-volumes/<id>` says what was ordered last.
//!
//! **A file system is made only on a disk that can be read and is blank, and only while the core says that the
//! volume never had content.** While it is made the disk has the label `new-<id>`, and `vol-<id>` when it is
//! complete. So one that was left half made is known by its label and by our key, and everything else on a
//! disk is left as it is.
use crate::{
    log,
    luks::{self, Content},
    rbd::{self, At, Ceph, Mine, Take, Taken},
    sys,
    volumes::Keys,
};
use kermanich_hold::plan::{read_json, write_json};
use kermanich_model::Id;
use kermanich_proto::{
    node::{LUKS_BYTES, VolumeIs, VolumeOrder, VolumeState, VolumeWant},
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
    /// The device of `vol-0abc` and its size. `None`: it is not attached.
    fn find(&self, disk: &str) -> Result<Option<(String, u64)>, String>;
    /// `Err`: it cannot be read, which says nothing about what is on it.
    fn holds(&self, dev: &str, id: &Id) -> Result<Holds, String>;
    fn make(&self, dev: &str, id: &Id, filesystem: &str, key: &Hidden) -> Result<(), String>;
    /// Does the key open it? Nothing changes.
    fn opens(&self, dev: &str, key: &Hidden) -> Result<(), String>;
    /// Uses the whole device, if it is open.
    fn widen(&self, name: &str, key: &Hidden) -> Result<(), String>;
    fn mount(&self, dev: &str, name: &str, filesystem: &str, key: &Hidden) -> Result<PathBuf, String>;
    /// Unmounts and closes it, and reads back that nothing is left. The kernel refuses while anybody uses it.
    fn let_go(&self, name: &str) -> Result<(), String>;
}

pub struct Cloud<D, C> {
    dir: PathBuf,
    disks: D,
    ceph: C,
    keys: Box<dyn Keys>,
    busy: Mutex<BTreeMap<Id, Arc<Mutex<()>>>>,
}
fn name(id: &Id) -> String {
    format!("vol-{id}")
}
impl<D: Attached, C: Ceph> Cloud<D, C> {
    pub fn new(dir: PathBuf, disks: D, ceph: C, keys: Box<dyn Keys>) -> io::Result<Self> {
        fs::create_dir_all(&dir)?;
        Ok(Cloud { dir, disks, ceph, keys, busy: Mutex::default() })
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
            Ok(k) => {
                let (held_by, mine) = k.map(|k| (k.held_by, k.mine)).unwrap_or_default();
                self.write(&Known { held_by, mine, order: o.clone() })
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
                told(id, k.order.revision, r)
            }
            Ok(None) => told(id, 0, Err("this machine never had an order for it".into())),
            Err(e) => told(id, 0, Err(e)),
        }
    }
    fn carry_out(&self, k: &mut Known) -> Result<(VolumeIs, String), String> {
        let (id, want) = (&k.order.volume.clone(), k.order.want.clone());
        let idle = || match &k.held_by {
            Some(c) => Err(format!("copy {c} still uses it")),
            None => Ok(()),
        };
        match &want {
            VolumeWant::Attached { disk, bytes, filesystem, first, key } => {
                let (dev, size) = self.device(disk)?;
                let whole = bytes + LUKS_BYTES;
                if size < whole {
                    let (is, should) = (size / MIB, whole.div_ceil(MIB));
                    return Err(format!("{disk} has {is} MiB on this machine, and {should} MiB are needed"));
                }
                self.fill(id, disk, &dev, filesystem, *first, key)
            }
            VolumeWant::Image { from: Some(_), .. } => {
                Err("this agent cannot begin with a snapshot yet".into())
            }
            VolumeWant::Image { is, bytes, filesystem, first, key, over, .. } => {
                let (image, whole) = (name(id), bytes + LUKS_BYTES);
                let login = self.open(id, &is.login)?;
                // Without its key nothing begins, least of all with somebody else's lock.
                self.open(id, key)?;
                let at = At { is, image: &image, login: &login };
                let (turn, idle) = (k.order.revision, k.held_by.is_none());
                let close = || self.disks.let_go(&image);
                let mut mine = k.mine.clone();
                let first = *first && turn > mine.full;
                let t = Take { at, bytes: whole, first, over: *over, turn, idle, close: &close };
                let mut keep = |m: &Mine| self.write(&Known { mine: m.clone(), ..k.clone() });
                let m = match rbd::take(&self.ceph, &t, &mut mine, &mut keep)? {
                    Taken::Here(m) => m,
                    Taken::Missing => {
                        let why = format!("the image {image} is not in the pool {} any more", is.pool);
                        return Ok((VolumeIs::Missing, why));
                    }
                    Taken::Elsewhere if idle => {
                        close()?;
                        self.forget(id)?;
                        return Ok((VolumeIs::Released, "another machine has it by now".into()));
                    }
                    Taken::Elsewhere => return Err("another machine has it by now".into()),
                };
                let (is, why) = self.fill(id, &image, &m.dev, filesystem, first, key)?;
                if is != VolumeIs::Ready {
                    return Ok((is, why));
                }
                if mine.full != turn {
                    mine.full = turn;
                    self.write(&Known { mine, ..k.clone() })?;
                }
                let small = m.size < whole;
                let later = || format!("it grows to {} MiB when its program starts again", bytes / MIB);
                Ok((is, if small { later() } else { String::new() }))
            }
            VolumeWant::Released => {
                idle()?;
                self.disks.let_go(&name(id))?;
                if let Some(is) = &k.mine.is {
                    let image = name(id);
                    let login = self.open(id, &is.login);
                    let at = login.as_ref().ok().map(|login| At { is, image: &image, login });
                    rbd::give_back(&self.ceph, &image, at.as_ref(), &k.mine)?;
                    login?;
                    k.mine = Mine::default();
                    self.write(k)?;
                }
                Ok((VolumeIs::Released, String::new()))
            }
            VolumeWant::ImageGone { is, over } => {
                idle()?;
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
    /// Has LUKS and a file system on the device, and makes them only where there is nothing.
    fn fill(
        &self,
        id: &Id,
        disk: &str,
        dev: &str,
        filesystem: &str,
        first: bool,
        key: &VersionRef,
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
            (Holds::Nothing, true) => self.make(dev, id, filesystem, &key)?,
            // Only what our own key opens is from our own attempt, and nobody has ever used it.
            (Holds::Half, true) => {
                self.disks.opens(dev, &key)?;
                self.disks.let_go(&name(id))?;
                self.make(dev, id, filesystem, &key)?;
            }
            (Holds::Half, false) => {
                return Err(format!("{disk} was never completed. Nothing was changed on it"));
            }
            (Holds::Other(what), _) => {
                return Err(format!("{disk} holds {what}, which is not of this volume. It is left as it is"));
            }
        }
        self.disks.widen(&name(id), &key)?;
        Ok((VolumeIs::Ready, String::new()))
    }
    fn make(&self, dev: &str, id: &Id, filesystem: &str, key: &Hidden) -> Result<(), String> {
        self.disks.make(dev, id, filesystem, key)?;
        log!("volume {id}: a new file system on {dev}, encrypted");
        Ok(())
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
        let (dev, filesystem, key) = match k.order.want.clone() {
            VolumeWant::Attached { disk, filesystem, key, .. } => {
                (self.device(&disk).map_err(failed)?.0, filesystem, key)
            }
            VolumeWant::Image { filesystem, key, .. } => {
                let m = self.ceph.mapped(&name(id)).map_err(failed)?;
                (m.ok_or_else(|| failed("its image is not mapped".into()))?.dev, filesystem, key)
            }
            _ => return Err(failed("it was ordered to go away".into())),
        };
        let key = self.open(id, &key).map_err(failed)?;
        k.held_by = Some(copy.clone());
        self.write(&k).map_err(failed)?;
        self.disks.mount(&dev, &name(id), &filesystem, &key).map_err(failed)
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
                self.disks.let_go(&name(&id))?;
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
    VolumeState { volume: id.clone(), revision, state, text, encrypted, snapshots: None }
}

/// The kernel's own disks.
pub struct Nvme {
    /// Folder where volumes are mounted.
    pub mounts: PathBuf,
}
impl Nvme {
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
impl Attached for Nvme {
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
    use kermanich_proto::node::TakeOver;
    use std::sync::atomic::{AtomicU32, Ordering};

    #[derive(Default)]
    struct Fake {
        /// `None`: not attached. `Err`: it cannot be read.
        disk: Mutex<Option<(u64, Result<Holds, String>)>>,
        made: AtomicU32,
        mounted: Mutex<bool>,
        fails: Mutex<bool>,
    }
    impl Attached for Arc<Fake> {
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
        fn let_go(&self, _: &str) -> Result<(), String> {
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
        };
        VolumeOrder { volume: id(1), revision, want }
    }
    fn release(revision: u64) -> VolumeOrder {
        VolumeOrder { volume: id(1), revision, want: VolumeWant::Released }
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
            (Ok(Holds::Half), false, VolumeIs::Failed, 0),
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
        let (snapshots, take, from) = (None, 0, None);
        let (is, bytes) = (image(), mib * MIB);
        let want = VolumeWant::Image { is, bytes, filesystem, first, key, over, snapshots, take, from };
        VolumeOrder { volume: id(1), revision, want }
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
        assert!(*of_a.mounted.lock().unwrap() && w.0.lock().unwrap().clients.len() == 2);
        assert_eq!(a.detach(&id(7)).unwrap(), [id(1)], "somebody has to look at it now");
        let s = a.state(&id(1));
        assert!(s.state == VolumeIs::Released && s.text.contains("another machine"), "{}", s.text);
        assert!(!*of_a.mounted.lock().unwrap() && w.0.lock().unwrap().clients.len() == 1);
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
        assert!(w.0.lock().unwrap().image.unwrap() < 200 * MIB);
        a.detach(&id(7)).unwrap();
        a.attach(&id(1), &id(8)).unwrap();
        assert!(w.0.lock().unwrap().image.unwrap() >= 200 * MIB);
        assert_eq!(a.state(&id(1)).text, "");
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
    #[test]
    fn an_image_is_given_back_and_deleted() {
        let w = alone();
        let (a, _) = on(&w, 0, "back", Ok(Holds::Nothing), b"good");
        let (b, _) = on(&w, 1, "back", Ok(Holds::Ours), b"good");
        a.order(ceph(1, 100, true, TakeOver::No));
        assert_eq!(a.order(release(2)).state, VolumeIs::Released);
        assert!(w.0.lock().unwrap().clients.is_empty() && w.0.lock().unwrap().image.is_some());
        let gone = VolumeWant::ImageGone { is: image(), over: TakeOver::No };
        let s = b.order(VolumeOrder { volume: id(1), revision: 3, want: gone });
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
