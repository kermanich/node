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
/// The holder has one thread, and meanwhile nobody reads logs or orders. So it does not wait for a program
/// that hangs on a disk. Once that one ends, the holder collects it like every other child.
fn ends_within(mut c: Command, limit: Duration) -> bool {
    let Ok(mut child) = c.spawn() else { return true };
    let until = Instant::now() + limit;
    while matches!(child.try_wait(), Ok(None)) {
        if Instant::now() > until {
            let _ = child.kill();
            return false;
        }
        std::thread::sleep(Duration::from_millis(3));
    }
    true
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
                    return Err(io::Error::other("crun did not start it within 60 s"));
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
        let mut c = self.command(None);
        c.args(["delete", "--force", name]).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
        if !ends_within(c, Duration::from_secs(10)) {
            eprintln!("crun did not forget `{name}` within 10 s");
        }
    }
    fn exec(&self, name: &str, sub: &str, terminal: bool, argv: &[String]) -> Command {
        let mut c = self.command(None);
        c.args(["exec", "--no-new-privs", "--cgroup", sub]);
        if terminal {
            c.arg("--tty");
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
    /// Ends a command from its last children up, while their parents still live and collect them. If all
    /// are killed at once, the children fall to process 1 of the container. Postgres is such a process
    /// 1: a child that it does not know and that died from a signal makes it restart the database.
    /// Something that nobody collects within half a second is left to `kill`.
    pub fn kill_children(dir: &Path) {
        for _ in 0..50 {
            let all = fs::read_to_string(dir.join("cgroup.procs")).unwrap_or_default();
            let pids: Vec<i32> = all.lines().filter_map(|l| l.parse().ok()).collect();
            let mut under = Vec::new();
            for p in &pids {
                let c = fs::read_to_string(format!("/proc/{p}/task/{p}/children")).unwrap_or_default();
                under.extend(c.split_whitespace().filter_map(|c| c.parse::<i32>().ok()).map(|c| (*p, c)));
            }
            if under.is_empty() {
                return;
            }
            for (_, c) in under.iter().filter(|(_, c)| pids.contains(c) && !under.iter().any(|(p, _)| p == c))
            {
                if let Some(c) = rustix::process::Pid::from_raw(*c) {
                    let _ = rustix::process::kill_process(c, rustix::process::Signal::KILL);
                }
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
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

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn nobody_waits_for_a_program_that_hangs() {
        let (begin, mut c) = (Instant::now(), Command::new("sleep"));
        c.arg("30");
        assert!(!ends_within(c, Duration::from_millis(200)) && begin.elapsed() < Duration::from_secs(5));
        assert!(ends_within(Command::new("true"), Duration::from_secs(5)));
    }
}
