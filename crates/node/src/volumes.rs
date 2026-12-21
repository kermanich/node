//! Local disks: thin volumes of LVM, one program of one copy writes to each.
//!
//! `volumes/<id>` on disk says what was ordered and whether the volume ever existed. A volume that
//! existed and cannot be found is `Missing`. It is never made again.
use crate::{log, settings::Settings, sys};
use kermanich_hold::plan::{read_json, write_json};
use kermanich_model::Id;
use kermanich_proto::node::{Pool, VolumeIs, VolumeOrder, VolumeState, VolumeWant};
use rustix::mount::MountAttrFlags as M;
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    fs, io,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

const POOL: &str = "pool";
/// Percent. From here on nothing new is promised, also where more was promised than there is.
const FULL: u8 = 90;
const LOOP_BYTES: u64 = 50 << 30;
const LOOP_GROUP: &str = "kermanich-dev";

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
}

/// The disk side, replaced in tests.
pub trait Disks: Send + Sync {
    /// Usable and used room.
    fn pool(&self) -> Result<Pool, String>;
    /// Names and sizes of all volumes.
    fn list(&self) -> Result<BTreeMap<String, u64>, String>;
    /// Creates `name` with a file system in it. Not visible under `name` before it is complete.
    fn create(&self, name: &str, bytes: u64, filesystem: &str) -> Result<(), String>;
    fn grow(&self, name: &str, bytes: u64, filesystem: &str) -> Result<(), String>;
    fn rename(&self, from: &str, to: &str) -> Result<(), String>;
    fn remove(&self, name: &str) -> Result<(), String>;
    fn mount(&self, name: &str, filesystem: &str) -> Result<PathBuf, String>;
    /// Unmounts and closes the device. The kernel refuses while anybody uses it.
    fn unmount(&self, name: &str) -> Result<(), String>;
}

/// Each volume has a lock of its own, because work on one may take hours or hang with its disk. Copies
/// without that volume must never wait for it.
pub struct Volumes<D> {
    dir: PathBuf,
    pub disks: D,
    busy: Mutex<BTreeMap<Id, Arc<Mutex<()>>>>,
    /// Room for volumes that are being made or grow at the moment.
    coming: Mutex<BTreeMap<String, u64>>,
}
fn name(id: &Id) -> String {
    format!("vol-{id}")
}

impl<D: Disks> Volumes<D> {
    pub fn new(dir: PathBuf, disks: D) -> io::Result<Self> {
        fs::create_dir_all(&dir)?;
        Ok(Volumes { dir, disks, busy: Mutex::default(), coming: Mutex::default() })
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
        l.filter_map(|e| Id::parse(&e.file_name().to_string_lossy())).collect()
    }

    /// Writes the order down, then carries it out. Safe to repeat.
    pub fn order(&self, o: VolumeOrder) -> VolumeState {
        let lock = self.lock(&o.volume);
        let _one = lock.lock().unwrap();
        let state =
            |state, text: String| VolumeState { volume: o.volume.clone(), revision: o.revision, state, text };
        let mut k = match self.known(&o.volume) {
            Ok(Some(k)) if k.order.revision > o.revision => return self.state_now(&o.volume),
            Ok(Some(k)) => k,
            Ok(None) => {
                Known { order: o.clone(), existed: false, trashed: false, destroyed: false, held_by: None }
            }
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
        let (revision, r) = match self.known(id) {
            Ok(Some(mut k)) => (k.order.revision, self.carry_out(&mut k)),
            Ok(None) => (0, Ok((VolumeIs::Missing, "this node never had an order for it".into()))),
            Err(e) => (0, Err(e)),
        };
        let (state, text) = r.unwrap_or_else(|e| (VolumeIs::Failed, e));
        VolumeState { volume: id.clone(), revision, state, text }
    }
    fn carry_out(&self, k: &mut Known) -> Result<(VolumeIs, String), String> {
        let id = k.order.volume.clone();
        let vol = name(&id);
        let there = self.disks.list()?;
        let trash = there.keys().find(|n| n.starts_with(&format!("trash-{id}-"))).cloned();
        let size = there.get(&vol).copied();
        match k.order.want.clone() {
            VolumeWant::Exists { bytes, filesystem, first } => {
                if filesystem != "ext4" {
                    return Err(format!("file system `{filesystem}` is not supported in build 1"));
                }
                match (size, trash) {
                    (Some(n), _) if n < bytes => {
                        self.with_room(&vol, bytes - n, || self.disks.grow(&vol, bytes, &filesystem))?;
                        log!("volume {id} is now {bytes} bytes");
                    }
                    (Some(_), _) => {}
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
                    (None, _) => {
                        self.with_room(&vol, bytes, || self.disks.create(&vol, bytes, &filesystem))?;
                        log!("volume {id} created");
                    }
                }
                if !k.existed || k.trashed {
                    (k.existed, k.trashed) = (true, false);
                    self.write(k)?;
                }
                Ok((VolumeIs::Ready, String::new()))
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
                for n in size.map(|_| vol).into_iter().chain(trash) {
                    self.disks.unmount(&n)?;
                    self.disks.remove(&n)?;
                    log!("volume {id}: {n} is removed for good");
                }
                Ok((VolumeIs::Destroyed, String::new()))
            }
        }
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
        k.held_by = Some(copy.clone());
        self.write(&k).map_err(failed)?;
        self.disks.mount(&name(id), &filesystem).map_err(failed)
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
            false => sys::run_for(sys::LONG, "resize2fs", &[&self.device(name)]).map(drop),
        }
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
    fn create(&self, name: &str, bytes: u64, filesystem: &str) -> Result<(), String> {
        let g = self.group().to_owned();
        let part = format!("part-{name}");
        if self.list()?.contains_key(&part) {
            sys::run("lvremove", &["--yes", &format!("{g}/{part}")])?;
        }
        let pool = format!("{g}/{POOL}");
        sys::run("lvcreate", &["--yes", "-V", &format!("{bytes}b"), "--thinpool", &pool, "-n", &part])?;
        sys::run_for(sys::LONG, &format!("mkfs.{filesystem}"), &["-q", "-m", "0", &self.device(&part)])?;
        self.rename(&part, name)
    }
    fn grow(&self, name: &str, bytes: u64, _filesystem: &str) -> Result<(), String> {
        let (size, v) = (format!("{bytes}b"), format!("{}/{name}", self.group()));
        sys::run("lvextend", &["-L", &size, &v])?;
        self.fill(name)
    }
    fn rename(&self, from: &str, to: &str) -> Result<(), String> {
        sys::run("lvrename", &[self.group(), from, to]).map(drop)
    }
    fn remove(&self, name: &str) -> Result<(), String> {
        sys::run("lvremove", &["--yes", &format!("{}/{name}", self.group())]).map(drop)
    }
    fn mount(&self, name: &str, filesystem: &str) -> Result<PathBuf, String> {
        let at = self.at(name);
        fs::create_dir_all(&at).map_err(|e| e.to_string())?;
        if sys::mounts_below(&at).map_err(|e| e.to_string())?.is_empty() {
            // `-K`: thin volumes are otherwise left out when the group is switched on.
            sys::run("lvchange", &["-ay", "-K", &format!("{}/{name}", self.group())])?;
            let device = self.device(name);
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
        } else if pool == POOL {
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
        /// Creating this one waits until the other side of the channel goes.
        hangs: Option<(String, Mutex<std::sync::mpsc::Receiver<()>>)>,
    }
    impl Disks for Fake {
        fn pool(&self) -> Result<Pool, String> {
            Ok(Pool { bytes: 100, promised: self.all.lock().unwrap().values().sum(), used: 0 })
        }
        fn list(&self) -> Result<BTreeMap<String, u64>, String> {
            Ok(self.all.lock().unwrap().clone())
        }
        fn create(&self, name: &str, bytes: u64, _: &str) -> Result<(), String> {
            if let Some((_, end)) = self.hangs.as_ref().filter(|h| h.0 == name) {
                let _ = end.lock().unwrap().recv();
            }
            assert!(self.all.lock().unwrap().insert(name.into(), bytes).is_none());
            Ok(())
        }
        fn grow(&self, name: &str, bytes: u64, _: &str) -> Result<(), String> {
            self.all.lock().unwrap().insert(name.into(), bytes);
            Ok(())
        }
        fn rename(&self, from: &str, to: &str) -> Result<(), String> {
            let n = self.all.lock().unwrap().remove(from).ok_or("none")?;
            self.all.lock().unwrap().insert(to.into(), n);
            Ok(())
        }
        fn remove(&self, name: &str) -> Result<(), String> {
            self.all.lock().unwrap().remove(name).map(drop).ok_or("none".into())
        }
        fn mount(&self, name: &str, _: &str) -> Result<PathBuf, String> {
            self.all.lock().unwrap().get(name).map(|_| name.into()).ok_or("none".into())
        }
        fn unmount(&self, _: &str) -> Result<(), String> {
            Ok(())
        }
    }
    fn id(n: u128) -> Id {
        Id::from_parts(3, n)
    }
    fn exists(revision: u64, bytes: u64, first: bool) -> VolumeOrder {
        VolumeOrder {
            volume: id(1),
            revision,
            want: VolumeWant::Exists { bytes, filesystem: "ext4".into(), first },
        }
    }
    fn want(revision: u64, want: VolumeWant) -> VolumeOrder {
        VolumeOrder { volume: id(1), revision, want }
    }
    fn fresh(n: &str) -> Volumes<Fake> {
        let d = std::env::temp_dir().join(format!("kerm-vol-{n}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        Volumes::new(d, Fake::default()).unwrap()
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
