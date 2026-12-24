//! LUKS2 on any block device, for local disks and for disks of the cloud, and what is directly on one.
//! `name` is the volume without the prefix that it has while it is open.
use crate::sys;
use kermanich_proto::{node::LUKS_BYTES, secrets::Hidden};
use rustix::mount::MountAttrFlags as M;
use std::{
    fs, io,
    os::fd::{AsRawFd, OwnedFd},
    path::Path,
};

const KEY_BYTES: &str = "64";

/// Is the program for LUKS here? Debian has it in `cryptsetup-bin`.
pub fn can_encrypt() -> bool {
    sys::run("cryptsetup", &["--version"]).is_ok()
}
/// A key as a file for a program that lies in no folder and never on a disk. It goes with this value.
pub struct KeyFile(OwnedFd);
impl KeyFile {
    pub fn new(k: &Hidden) -> Result<KeyFile, String> {
        let f =
            rustix::fs::memfd_create("key", rustix::fs::MemfdFlags::CLOEXEC).map_err(|e| e.to_string())?;
        let mut f = fs::File::from(f);
        io::Write::write_all(&mut f, k.reveal()).map_err(|e| e.to_string())?;
        Ok(KeyFile(f.into()))
    }
    /// Only root and only while we run. No child inherits it.
    pub fn path(&self) -> String {
        format!("/proc/{}/fd/{}", std::process::id(), self.0.as_raw_fd())
    }
}
fn long_enough(key: &Hidden) -> Result<(), String> {
    let good = key.reveal().len().to_string() == KEY_BYTES;
    good.then_some(()).ok_or_else(|| "the key does not have 512 bits".into())
}
/// What is directly on a device.
#[derive(Debug, PartialEq, Eq)]
pub enum Content {
    Luks,
    FileSystem(String),
}
pub fn content(dev: &str) -> Result<Content, String> {
    let t = sys::run("blkid", &["-p", "-o", "value", "-s", "TYPE", dev]);
    match t.as_deref().map(str::trim) {
        Ok("crypto_LUKS") => Ok(Content::Luks),
        Ok(t) if !t.is_empty() => Ok(Content::FileSystem(t.into())),
        _ => Err("neither LUKS nor a file system can be seen on it. Nothing was changed on it".into()),
    }
}

/// Name under which an encrypted volume is open.
fn opened(name: &str) -> String {
    format!("kermanich-{name}")
}
/// The open device, if it is open.
pub fn open_device(name: &str) -> Option<String> {
    let open = format!("/dev/mapper/{}", opened(name));
    Path::new(&open).exists().then_some(open)
}
pub fn unlock(dev: &str, name: &str, key: &Hidden) -> Result<(), String> {
    let key = KeyFile::new(key)?;
    if open_device(name).is_none() {
        // Discards tell a reader of the raw disk which blocks are free. Without them, room that a program
        // gives back would never return to the pool.
        let args = ["open", "--type", "luks2", "--allow-discards", "--key-file", &key.path()];
        sys::run("cryptsetup", &[&args[..], &["--keyfile-size", KEY_BYTES, dev, &opened(name)]].concat())
            .map_err(|e| format!("its key does not open it: {e}"))?;
    }
    Ok(())
}
/// Does this key open it? Nothing changes.
pub fn opens(dev: &str, key: &Hidden) -> Result<(), String> {
    let key = KeyFile::new(key)?;
    let args = ["open", "--test-passphrase", "--type", "luks2", "--key-file", &key.path()];
    sys::run("cryptsetup", &[&args[..], &["--keyfile-size", KEY_BYTES, dev]].concat())
        .map(drop)
        .map_err(|e| format!("its key does not open it: {e}"))
}
pub fn lock(name: &str) -> Result<(), String> {
    match open_device(name) {
        Some(_) => sys::run("cryptsetup", &["close", &opened(name)]).map(drop),
        None => Ok(()),
    }
}
/// The key has 512 random bits, so the slow functions that protect short passwords would only cost time
/// and memory: 1000 rounds are the fewest that `cryptsetup` takes.
pub fn format(dev: &str, label: &str, key: &Hidden) -> Result<(), String> {
    long_enough(key)?;
    let key = KeyFile::new(key)?;
    let offset = (LUKS_BYTES / 512).to_string();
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
            dev,
        ],
    )
    .map(drop)
}
/// The key of the volume opens it from now on, and the old one no longer.
pub fn change_key(dev: &str, label: &str, old: &Hidden, new: &Hidden) -> Result<(), String> {
    long_enough(new)?;
    let (old, new) = (KeyFile::new(old)?, KeyFile::new(new)?);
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
            dev,
            &new.path(),
        ],
    )
    .map_err(|e| format!("the key of the snapshot does not open it: {e}"))?;
    set_label(dev, label)
}
pub fn set_label(dev: &str, label: &str) -> Result<(), String> {
    sys::run("cryptsetup", &["config", "--label", label, "--subsystem", "kermanich", dev]).map(drop)
}
/// Lets an open one see that the device below it has grown. One that is closed sees it when it opens.
pub fn widen(name: &str, key: &Hidden) -> Result<(), String> {
    if open_device(name).is_none() {
        return Ok(());
    }
    let key = KeyFile::new(key)?;
    let args = ["resize", "--key-file", &key.path(), "--keyfile-size", KEY_BYTES, &opened(name)];
    sys::run("cryptsetup", &args).map(drop)
}

/// What `e2fsck -p` found. Writing to a file system with errors that are left makes them worse.
pub fn usable(code: Option<i32>) -> Result<(), String> {
    match code {
        // 1: there were errors, and they are repaired.
        Some(0 | 1) => Ok(()),
        Some(4) => Err("its file system has errors that only a person can repair, with `e2fsck`".into()),
        c => Err(format!("its file system could not be checked (e2fsck ended with {c:?})")),
    }
}
/// Repairs what a power failure left, and mounts it.
pub fn mount(device: &str, filesystem: &str, at: &Path) -> Result<(), String> {
    mount_as(device, filesystem, at, M::empty())
}
/// The same for a snapshot, whose files nobody may change or run.
pub fn mount_to_read(device: &str, filesystem: &str, at: &Path) -> Result<(), String> {
    mount_as(device, filesystem, at, M::MOUNT_ATTR_RDONLY | M::MOUNT_ATTR_NOEXEC)
}
fn mount_as(device: &str, filesystem: &str, at: &Path, more: M) -> Result<(), String> {
    let (code, out, why) = sys::outcome(sys::LONG, "e2fsck", &["-p", device])?;
    usable(code).map_err(|e| format!("{e}: {} {}", out.trim(), why.trim()))?;
    let attributes = M::MOUNT_ATTR_NOSUID | M::MOUNT_ATTR_NODEV | more;
    sys::mount_new(filesystem, at, &[("source", device)], attributes).map_err(|e| e.to_string())
}
