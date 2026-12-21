//! Scratch space of all copies: a file system of its own, in a file whose blocks are taken once and for
//! all. So programs fill at most this, and the disk under it goes on working for the store and the agent.
//! One copy fills at most its share, which the kernel counts with a project quota.
//!
//! Compared with Kubernetes 1218fe6f, `pkg/volume/util/fsquota` and `pkg/kubelet/eviction`: kubelet can
//! count with project quotas too, but only watches with them and removes a Pod that has used too much. By
//! then the disk may be full. Here the write fails, as on any full disk.
use crate::{log, sys};
use std::{
    fs, io,
    os::unix::fs::DirBuilderExt,
    path::{Path, PathBuf},
};

const GIB: u64 = 1 << 30;
const LARGEST: u64 = 200 * GIB;
/// Below this the disk is too small to divide.
const SMALLEST: u64 = GIB / 2;
/// For `/tmp` and for what a program writes beside its declared scratch space.
pub const BESIDE: u64 = GIB;

/// Share of the disk that must stay free for the store. It takes no new objects below 10 %.
pub fn nearly_full(at: &Path) -> Option<String> {
    let (free, size) = sys::disk(at);
    (size > 0 && free < size / 100 * 12)
        .then(|| format!("the disk is nearly full: {} of {} MiB are free", free >> 20, size >> 20))
}

pub struct Space {
    image: PathBuf,
    /// Where it is mounted.
    at: PathBuf,
}
impl Space {
    pub fn new(data: &Path) -> Space {
        Space { image: data.join("scratch.img"), at: data.join("scratch") }
    }
    fn mounted(&self) -> io::Result<bool> {
        Ok(!sys::mounts_below(&self.at)?.is_empty())
    }
    /// Where this copy keeps its scratch space, if the space can be used.
    pub fn of(&self, copy: &str) -> Option<PathBuf> {
        self.mounted().is_ok_and(|m| m).then(|| self.at.join(copy))
    }
    /// Safe to repeat. `set` comes from `node.yaml`, 0 switches it off.
    pub fn prepare(&self, set: Option<u64>) -> Result<(), String> {
        let text = |e: io::Error| e.to_string();
        if self.mounted().map_err(text)? {
            return Ok(());
        }
        if !self.image.exists() {
            if set == Some(0) {
                return Ok(());
            }
            let (free, _) = sys::disk(self.image.parent().unwrap_or(Path::new("/")));
            let size = set.unwrap_or((free / 4).min(LARGEST)) >> 20 << 20;
            if size < SMALLEST {
                return Err(format!("{} MiB of free disk are too few to divide", free >> 20));
            }
            self.create(size)?;
        }
        let image = self.image.to_string_lossy().into_owned();
        let used = sys::run("losetup", &["--associated", &image, "--noheadings", "--output", "NAME"])?;
        let device = match used.split_whitespace().next() {
            Some(d) => d.to_owned(),
            // Without the second cache, where the disk below can do it.
            None => sys::run("losetup", &["--find", "--show", "--direct-io=on", &image])
                .or_else(|_| sys::run("losetup", &["--find", "--show", &image]))?
                .trim()
                .to_owned(),
        };
        // After a power cut. Scratch space may lose files, so every repair is right.
        if let Err(e) = sys::run("e2fsck", &["-p", &device]) {
            log!("scratch space: {e}");
            let _ = sys::run("e2fsck", &["-y", &device]);
        }
        fs::DirBuilder::new().recursive(true).mode(0o711).create(&self.at).map_err(text)?;
        let at = self.at.to_string_lossy().into_owned();
        sys::run("mount", &["-t", "ext4", "-o", "prjquota,nosuid,nodev,noatime", &device, &at])?;
        fs::set_permissions(&self.at, std::os::unix::fs::PermissionsExt::from_mode(0o711)).map_err(text)
    }
    fn create(&self, size: u64) -> Result<(), String> {
        let new = self.image.with_extension("new");
        let text = new.to_string_lossy().into_owned();
        let made = fs::File::create(&new).and_then(|f| {
            let flags = rustix::fs::FallocateFlags::empty();
            rustix::fs::fallocate(&f, flags, 0, size)?;
            f.sync_all()
        });
        let made = made.map_err(|e| format!("{text}: {e}")).and_then(|()| {
            let quota = ["-O", "quota,project", "-E", "quotatype=prjquota,nodiscard"];
            sys::run("mkfs.ext4", &[&["-q", "-F", "-m", "0"][..], &quota, &[&text]].concat())
        });
        let made = made.and_then(|_| fs::rename(&new, &self.image).map_err(|e| format!("{text}: {e}")));
        if made.is_err() {
            let _ = fs::remove_file(&new);
        } else {
            log!("scratch space of all copies: {} MiB in {}", size >> 20, self.image.display());
        }
        made
    }
    /// Makes the folder of a copy and limits everything in it. `number` is different for each copy that
    /// is on the machine at the same time.
    pub fn limit(&self, home: &Path, number: u32, bytes: u64) -> io::Result<()> {
        match fs::DirBuilder::new().mode(0o711).create(home) {
            Err(e) if e.kind() != io::ErrorKind::AlreadyExists => return Err(e),
            _ => {}
        }
        // New files and folders inherit the number, and a copy has no right to change it.
        sys::set_project(home, number)?;
        let device = fs::read_to_string("/proc/self/mountinfo")?;
        let at = self.at.to_string_lossy();
        let device = device.lines().rev().find(|l| l.split(' ').nth(4) == Some(&*at)).and_then(|l| {
            // Behind the dash: type, device, options.
            l.split(" - ").nth(1)?.split(' ').nth(1)
        });
        let device = device.ok_or_else(|| io::Error::other("the scratch space is not mounted"))?;
        sys::set_quota(device, number, bytes, (bytes >> 14).max(16 << 10))
    }
}
