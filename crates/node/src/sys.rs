//! Small helpers around the kernel and system programs.
use rustix::{
    fs::CWD,
    mount::{
        FsMountFlags, FsOpenFlags, MountAttrFlags, MoveMountFlags, OpenTreeFlags, UnmountFlags,
        fsconfig_create, fsconfig_set_flag, fsconfig_set_string, fsmount, fsopen, move_mount, open_tree,
        unmount,
    },
};
use std::{
    fs, io,
    io::{Read, Write},
    os::fd::{AsFd, AsRawFd, OwnedFd},
    path::Path,
    process::{Command, Stdio},
    time::{Duration, Instant},
};

/// One line on standard error. Never called with the value of a secret.
#[macro_export]
macro_rules! log {
    ($($t:tt)*) => { eprintln!("{}", format!($($t)*).replace('\n', " | ")) };
}

/// For programs that only ask or change something small.
const SOON: Duration = Duration::from_secs(120);
/// For programs that read or write a whole file system.
pub const LONG: Duration = Duration::from_secs(2 * 3600);

/// Runs a system program and gives its output, or its error text.
pub fn run(program: &str, args: &[&str]) -> Result<String, String> {
    run_for(SOON, program, args)
}
pub fn run_for(limit: Duration, program: &str, args: &[&str]) -> Result<String, String> {
    let (code, out, why) = outcome(limit, program, args)?;
    if code == Some(0) {
        return Ok(out);
    }
    Err(format!("{program} {}: {}", args.join(" "), why.trim()))
}
/// Code, output and error text. `None`: a signal ended it. One that does not end in time is killed, and
/// nobody waits for it any more, because a program that hangs on a disk cannot even be killed.
pub fn outcome(
    limit: Duration,
    program: &str,
    args: &[&str],
) -> Result<(Option<i32>, String, String), String> {
    let mut child = Command::new(program)
        .args(args)
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("cannot run {program}: {e}"))?;
    let until = Instant::now() + limit;
    let (to, said) = std::sync::mpsc::channel();
    let pipes: [Option<Box<dyn io::Read + Send>>; 2] =
        [child.stdout.take().map(|p| Box::new(p) as _), child.stderr.take().map(|p| Box::new(p) as _)];
    for (i, p) in pipes.into_iter().enumerate() {
        let to = to.clone();
        std::thread::spawn(move || {
            let mut b = Vec::new();
            let _ = p.map(|mut p| p.read_to_end(&mut b));
            let _ = to.send((i, String::from_utf8_lossy(&b).into_owned()));
        });
    }
    let mut text = [String::new(), String::new()];
    let mut ended = || -> Option<io::Result<std::process::ExitStatus>> {
        for _ in 0..2 {
            let (i, t) = said.recv_timeout(until.saturating_duration_since(Instant::now())).ok()?;
            text[i] = t;
        }
        // It has closed its output, so it is about to end.
        loop {
            match child.try_wait() {
                Ok(None) if Instant::now() > until => return None,
                Ok(None) => std::thread::sleep(Duration::from_millis(1)),
                Ok(Some(s)) => return Some(Ok(s)),
                Err(e) => return Some(Err(e)),
            }
        }
    };
    match ended() {
        Some(s) => {
            let s = s.map_err(|e| format!("{program}: {e}"))?;
            let [out, why] = text;
            Ok((s.code(), out, why))
        }
        None => {
            let _ = child.kill();
            std::thread::spawn(move || child.wait());
            Err(format!("{program} {}: did not end within {} s", args.join(" "), limit.as_secs()))
        }
    }
}
pub fn sysctl(name: &str, value: &str) -> io::Result<()> {
    fs::write(Path::new("/proc/sys").join(name), value)
}

/// Runs blocking work outside of the async threads.
pub async fn blocking<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
    match tokio::task::spawn_blocking(f).await {
        Ok(t) => t,
        Err(e) => std::panic::resume_unwind(e.into_panic()),
    }
}

/// Mounts a new file system. `options` are pairs; an empty value means a flag.
pub fn mount_new(
    kind: &str,
    target: &Path,
    options: &[(&str, &str)],
    attr: MountAttrFlags,
) -> io::Result<()> {
    let fs = fsopen(kind, FsOpenFlags::FSOPEN_CLOEXEC)?;
    let set = || {
        for (k, v) in options {
            match *v {
                "" => fsconfig_set_flag(fs.as_fd(), *k)?,
                v => fsconfig_set_string(fs.as_fd(), *k, v)?,
            }
        }
        fsconfig_create(fs.as_fd())
    };
    if let Err(e) = set() {
        // The kernel explains the refusal in the file system's own message queue.
        let mut why = [0u8; 512];
        let n = rustix::io::read(&fs, &mut why).unwrap_or(0);
        let why = String::from_utf8_lossy(&why[..n]).trim().to_owned();
        return Err(io::Error::new(
            io::Error::from(e).kind(),
            format!("mount {kind} on {}: {e} {why}", target.display()),
        ));
    }
    let m = fsmount(fs.as_fd(), FsMountFlags::FSMOUNT_CLOEXEC, attr)?;
    attach(m, target)
}
fn attach(m: OwnedFd, target: &Path) -> io::Result<()> {
    move_mount(m.as_fd(), "", CWD, target, MoveMountFlags::MOVE_MOUNT_F_EMPTY_PATH)
        .map_err(|e| io::Error::other(format!("mount on {}: {e}", target.display())))
}
/// Makes a folder visible elsewhere, with its owners shifted into the range of a user namespace if
/// there is one.
pub fn bind_mapped(
    source: &Path,
    target: &Path,
    user_ns: Option<&fs::File>,
    read_only: bool,
) -> io::Result<()> {
    let flags = OpenTreeFlags::OPEN_TREE_CLONE | OpenTreeFlags::OPEN_TREE_CLOEXEC;
    let m = open_tree(CWD, source, flags)
        .map_err(|e| io::Error::other(format!("bind {}: {e}", source.display())))?;
    map_ids(&m, user_ns, read_only)?;
    attach(m, target)
}
/// `mount_setattr(2)`, which rustix does not offer.
fn map_ids(m: &OwnedFd, user_ns: Option<&fs::File>, read_only: bool) -> io::Result<()> {
    let ro = if read_only { libc::MOUNT_ATTR_RDONLY } else { 0 };
    let attr = libc::mount_attr {
        attr_set: user_ns.map_or(0, |_| libc::MOUNT_ATTR_IDMAP)
            | libc::MOUNT_ATTR_NOSUID
            | libc::MOUNT_ATTR_NODEV
            | ro,
        attr_clr: 0,
        propagation: 0,
        userns_fd: user_ns.map_or(0, |u| u.as_raw_fd() as u64),
    };
    // SAFETY: the path is an empty C string, `attr` lives through the call and its size is given.
    let r = unsafe {
        libc::syscall(
            libc::SYS_mount_setattr,
            m.as_raw_fd(),
            c"".as_ptr(),
            libc::AT_EMPTY_PATH,
            &attr,
            size_of::<libc::mount_attr>(),
        )
    };
    if r == 0 { Ok(()) } else { Err(io::Error::last_os_error()) }
}
pub fn bind(source: &Path, target: &Path) -> io::Result<()> {
    rustix::mount::mount_bind(source, target)
        .map_err(|e| io::Error::other(format!("bind {}: {e}", source.display())))
}

/// Mount points at or below `dir`, deepest first, as the kernel reports them.
pub fn mounts_below(dir: &Path) -> io::Result<Vec<String>> {
    let mut l: Vec<String> = fs::read_to_string("/proc/self/mountinfo")?
        .lines()
        .filter_map(|l| l.split(' ').nth(4))
        .map(|p| p.replace("\\040", " "))
        .filter(|p| Path::new(p).starts_with(dir))
        .collect();
    l.reverse();
    Ok(l)
}
/// Unmounts everything at and below `dir`. An error when something is still in use.
pub fn unmount_below(dir: &Path) -> io::Result<()> {
    for m in mounts_below(dir)? {
        unmount(m.as_str(), UnmountFlags::empty())
            .map_err(|e| io::Error::new(io::Error::from(e).kind(), format!("unmount {m}: {e}")))?;
    }
    match mounts_below(dir)?.first() {
        None => Ok(()),
        Some(m) => Err(io::Error::other(format!("{m} is still mounted"))),
    }
}

/// The loop device of a file, which is made if there is none. With direct access where the disk below can do it:
/// else the kernel keeps every page twice, and counts the second one as memory of the program that writes.
pub fn loop_device(file: &Path) -> Result<String, String> {
    let f = file.to_string_lossy();
    let used = run("losetup", &["--associated", &f, "--noheadings", "--output", "NAME"])?;
    let (device, direct) = match used.split_whitespace().next() {
        // One from an older version, until now without. The kernel changes it while it is in use.
        Some(d) => (d.to_owned(), run("losetup", &["--direct-io=on", d])),
        None => match run("losetup", &["--find", "--show", "--direct-io=on", &f]) {
            Ok(d) => (d.trim().to_owned(), Ok(String::new())),
            Err(why) => (run("losetup", &["--find", "--show", &f])?.trim().to_owned(), Err(why)),
        },
    };
    if let Err(why) = direct {
        crate::log!(
            "{f}: works as a disk, but without direct access ({}), so programs that write a lot need more memory",
            why.trim()
        );
    }
    Ok(device)
}

/// The kernel uses this file as a disk no more.
pub fn release(file: &Path) -> Result<(), String> {
    let f = file.to_string_lossy();
    let used = run("losetup", &["--associated", &f, "--noheadings", "--output", "NAME"])?;
    used.split_whitespace().try_for_each(|d| run("losetup", &["--detach", d]).map(drop))
}

/// User and network namespace of a copy, kept alive by two bind mounts in `dir`. The network
/// namespace belongs to the user namespace, so the copy may mount its own `/sys`.
pub fn make_namespaces(dir: &Path, first_id: u32, count: u32) -> io::Result<()> {
    fs::create_dir_all(dir)?;
    let mut child = Command::new("/proc/self/exe")
        .arg("namespaces")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()?;
    let pid = child.id();
    let made = (|| {
        let mut ok = [0u8; 1];
        child.stdout.take().ok_or(io::ErrorKind::BrokenPipe)?.read_exact(&mut ok)?;
        for f in ["uid_map", "gid_map"] {
            fs::write(format!("/proc/{pid}/{f}"), format!("0 {first_id} {count}"))?;
        }
        for (kind, name) in [("user", "user"), ("net", "net")] {
            let at = dir.join(name);
            fs::write(&at, "")?;
            bind(Path::new(&format!("/proc/{pid}/ns/{kind}")), &at)?;
        }
        Ok(())
    })();
    drop(child.stdin.take());
    child.wait()?;
    made
}
/// Body of the helper process `kermanich-node namespaces`.
pub fn namespaces_process() -> io::Result<()> {
    use rustix::thread::{UnshareFlags, unshare_unsafe};
    // SAFETY: this process has one thread and shares no file table.
    unsafe { unshare_unsafe(UnshareFlags::NEWUSER | UnshareFlags::NEWNET)? };
    io::stdout().write_all(b"k")?;
    io::stdout().flush()?;
    io::stdin().read_to_end(&mut Vec::new())?;
    Ok(())
}

pub fn chown(path: &Path, uid: u32, gid: u32) -> io::Result<()> {
    std::os::unix::fs::lchown(path, Some(uid), Some(gid))
}
/// Everything below this folder counts for project `id` from now on. `ioctl_fs.h`: `struct fsxattr`.
pub fn set_project(dir: &Path, id: u32) -> io::Result<()> {
    const GET: libc::Ioctl = 0x801c_581f_u32 as libc::Ioctl;
    const SET: libc::Ioctl = 0x401c_5820_u32 as libc::Ioctl;
    const INHERIT: u32 = 0x200;
    let f = fs::File::open(dir)?;
    // Flags, two sizes, project, one more size and 8 bytes of nothing.
    let mut x = [0u32; 7];
    // SAFETY: the kernel reads and writes exactly 28 bytes, which is the size of `x`.
    let r = unsafe { libc::ioctl(f.as_raw_fd(), GET, x.as_mut_ptr()) };
    if r != 0 {
        return Err(io::Error::last_os_error());
    }
    (x[0], x[3]) = (x[0] | INHERIT, id);
    // SAFETY: as above.
    let r = unsafe { libc::ioctl(f.as_raw_fd(), SET, x.as_ptr()) };
    if r == 0 { Ok(()) } else { Err(io::Error::last_os_error()) }
}
/// Hard limits of a project on the file system of this device.
pub fn set_quota(device: &str, id: u32, bytes: u64, files: u64) -> io::Result<()> {
    const PROJECT: libc::c_int = 2;
    let device = std::ffi::CString::new(device)?;
    // SAFETY: plain numbers, for which zero is valid.
    let mut q: libc::dqblk = unsafe { std::mem::zeroed() };
    (q.dqb_bhardlimit, q.dqb_ihardlimit) = (bytes >> 10, files);
    q.dqb_valid = libc::QIF_LIMITS;
    let cmd = libc::QCMD(libc::Q_SETQUOTA, PROJECT);
    // SAFETY: `device` and `q` live through the call, and this command only reads `q`.
    let r = unsafe { libc::quotactl(cmd, device.as_ptr(), id as libc::c_int, (&raw mut q).cast()) };
    if r == 0 { Ok(()) } else { Err(io::Error::last_os_error()) }
}
/// Free and total bytes of the file system that holds `p`.
pub fn disk(p: &Path) -> (u64, u64) {
    rustix::fs::statvfs(p).map_or((0, 0), |s| (s.f_bavail * s.f_frsize, s.f_blocks * s.f_frsize))
}
/// Opens a file inside a container's root so that no link can lead out of it.
pub fn open_inside(root: &Path, path: &str) -> io::Result<fs::File> {
    use rustix::fs::{Mode, OFlags, ResolveFlags, openat2};
    let r = fs::File::open(root)?;
    let flags = OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NONBLOCK;
    let f = openat2(&r, path.trim_start_matches('/'), flags, Mode::empty(), ResolveFlags::IN_ROOT)?;
    Ok(fs::File::from(f))
}
pub fn meminfo(field: &str) -> u64 {
    let t = fs::read_to_string("/proc/meminfo").unwrap_or_default();
    let kib = t.lines().find_map(|l| l.strip_prefix(field)?.strip_prefix(':')?.split_whitespace().next());
    kib.and_then(|n| n.parse::<u64>().ok()).unwrap_or(0) * 1024
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn programs_end_in_time_or_are_killed() {
        assert_eq!(run("echo", &["a"]).unwrap(), "a\n");
        assert!(run("false", &[]).is_err() && run("no-such-program", &[]).is_err());
        assert_eq!(
            outcome(SOON, "sh", &["-c", "echo x >&2; exit 4"]).unwrap(),
            (Some(4), "".into(), "x\n".into())
        );
        // More than a pipe holds.
        assert_eq!(run("head", &["-c", "1000000", "/dev/zero"]).unwrap().len(), 1_000_000);
        let begin = Instant::now();
        let why = run_for(Duration::from_millis(200), "sleep", &["30"]).unwrap_err();
        assert!(why.contains("did not end") && begin.elapsed() < Duration::from_secs(5), "{why}");
    }
}
