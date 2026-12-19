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
    os::{
        fd::{AsFd, AsRawFd, OwnedFd},
        unix::fs::MetadataExt,
    },
    path::Path,
    process::{Command, Stdio},
};

/// One line on standard error. Never called with the value of a secret.
#[macro_export]
macro_rules! log {
    ($($t:tt)*) => { eprintln!("{}", format!($($t)*).replace('\n', " | ")) };
}

/// Runs a system program and gives its output, or its error text.
pub fn run(program: &str, args: &[&str]) -> Result<String, String> {
    let out = Command::new(program)
        .args(args)
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("cannot run {program}: {e}"))?;
    if out.status.success() {
        return Ok(String::from_utf8_lossy(&out.stdout).into_owned());
    }
    let why = String::from_utf8_lossy(&out.stderr);
    Err(format!("{program} {}: {}", args.join(" "), why.trim()))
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
/// Makes a folder visible elsewhere with its owners shifted into the range of a user namespace.
pub fn bind_mapped(source: &Path, target: &Path, user_ns: &fs::File, read_only: bool) -> io::Result<()> {
    let flags = OpenTreeFlags::OPEN_TREE_CLONE | OpenTreeFlags::OPEN_TREE_CLOEXEC;
    let m = open_tree(CWD, source, flags)
        .map_err(|e| io::Error::other(format!("bind {}: {e}", source.display())))?;
    map_ids(&m, user_ns, read_only)?;
    attach(m, target)
}
/// `mount_setattr(2)`, which rustix does not offer.
fn map_ids(m: &OwnedFd, user_ns: &fs::File, read_only: bool) -> io::Result<()> {
    let ro = if read_only { libc::MOUNT_ATTR_RDONLY } else { 0 };
    let attr = libc::mount_attr {
        attr_set: libc::MOUNT_ATTR_IDMAP | libc::MOUNT_ATTR_NOSUID | libc::MOUNT_ATTR_NODEV | ro,
        attr_clr: 0,
        propagation: 0,
        userns_fd: user_ns.as_raw_fd() as u64,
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
pub fn same_file(a: &Path, b: &Path) -> bool {
    match (fs::metadata(a), fs::metadata(b)) {
        (Ok(a), Ok(b)) => (a.dev(), a.ino()) == (b.dev(), b.ino()),
        _ => false,
    }
}
pub fn meminfo(field: &str) -> u64 {
    let t = fs::read_to_string("/proc/meminfo").unwrap_or_default();
    let kib = t.lines().find_map(|l| l.strip_prefix(field)?.strip_prefix(':')?.split_whitespace().next());
    kib.and_then(|n| n.parse::<u64>().ok()).unwrap_or(0) * 1024
}
