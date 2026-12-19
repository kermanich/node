//! Low-level start of a container. Everything that knows which program does it is in this file.
//!
//! `crun` (Debian package, run as a separate program) instead of the crate `libcontainer` 0.8.0:
//! that crate links `pathrs` (MPL-2.0 or LGPL-3.0) and takes the systemd control group driver
//! whenever there is a user namespace, so control groups could not be ours.
use std::{
    fs, io,
    os::fd::OwnedFd,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::{Duration, Instant},
};

pub trait Runtime {
    /// Starts the container of this bundle. Its first process becomes a child of the caller,
    /// which must be a subreaper.
    fn run(&self, name: &str, bundle: &Path, out: OwnedFd, err: OwnedFd) -> io::Result<i32>;
    /// Kills what is left and forgets the container.
    fn remove(&self, name: &str);
    /// A command that runs `argv` in the container, in control group `sub` below the container's.
    fn exec(&self, name: &str, sub: &str, terminal: bool, argv: &[String]) -> Command;
}

pub struct Crun {
    /// In memory that is never swapped, because `crun` keeps a copy of the bundle's settings,
    /// which may contain secret variables.
    pub root: PathBuf,
}
impl Crun {
    fn command(&self, log: Option<&Path>) -> Command {
        let mut c = Command::new("crun");
        c.env_clear().env("PATH", "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin");
        c.arg("--cgroup-manager=cgroupfs").arg("--root").arg(&self.root);
        if let Some(l) = log {
            c.arg("--log").arg(l);
        }
        c
    }
}
impl Runtime for Crun {
    fn run(&self, name: &str, bundle: &Path, out: OwnedFd, err: OwnedFd) -> io::Result<i32> {
        let (log, pid) = (bundle.join("crun.log"), bundle.join("pid"));
        let _ = fs::remove_file(&log);
        let _ = fs::remove_file(&pid);
        let mut child = self
            .command(Some(&log))
            .args(["run", "--detach", "--bundle"])
            .arg(bundle)
            .arg("--pid-file")
            .arg(&pid)
            .arg(name)
            .stdin(Stdio::null())
            .stdout(out)
            .stderr(err)
            .spawn()?;
        let until = Instant::now() + Duration::from_secs(60);
        let ok = loop {
            match child.try_wait()? {
                Some(s) => break s.success(),
                None if Instant::now() > until => {
                    child.kill()?;
                    child.wait()?;
                    break false;
                }
                None => std::thread::sleep(Duration::from_millis(3)),
            }
        };
        if ok && let Some(p) = fs::read_to_string(&pid).ok().and_then(|p| p.trim().parse().ok()) {
            return Ok(p);
        }
        let why = fs::read_to_string(&log).unwrap_or_default();
        let why = why.lines().last().unwrap_or("crun gave no reason").to_owned();
        Err(io::Error::other(why))
    }
    fn remove(&self, name: &str) {
        let _ = self
            .command(None)
            .args(["delete", "--force", name])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
    fn exec(&self, name: &str, sub: &str, terminal: bool, argv: &[String]) -> Command {
        let mut c = self.command(None);
        c.args(["exec", "--no-new-privs", "--cgroup", sub]);
        if terminal {
            c.args(["--tty", "--env", "TERM=xterm"]);
        }
        c.arg(name).args(argv);
        c
    }
}

/// Control groups, read back from the kernel.
pub mod cgroup {
    use super::*;
    pub const ROOT: &str = "/sys/fs/cgroup";

    pub fn path(group: &str) -> PathBuf {
        Path::new(ROOT).join(group)
    }
    /// False also when the group does not exist.
    pub fn populated(dir: &Path) -> bool {
        fs::read_to_string(dir.join("cgroup.events")).is_ok_and(|e| e.contains("populated 1"))
    }
    /// Kills every process in the group and below, with one write.
    pub fn kill(dir: &Path) {
        let _ = fs::write(dir.join("cgroup.kill"), "1");
    }
    /// Removes an empty group with everything below it.
    pub fn remove(dir: &Path) -> io::Result<()> {
        let Ok(below) = fs::read_dir(dir) else { return Ok(()) };
        for e in below.flatten() {
            if e.file_type().is_ok_and(|t| t.is_dir()) {
                remove(&e.path())?;
            }
        }
        match fs::remove_dir(dir) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
            _ => Ok(()),
        }
    }
    /// How often the kernel killed something here for lack of memory.
    pub fn oom_kills(dir: &Path) -> u64 {
        let e = fs::read_to_string(dir.join("memory.events")).unwrap_or_default();
        e.lines().find_map(|l| l.strip_prefix("oom_kill ")?.parse().ok()).unwrap_or(0)
    }
}
