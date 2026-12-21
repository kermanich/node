//! Folders on NFS servers of somebody else.
//!
//! A server that does not answer holds every program that touches its folder, inside the kernel. So this
//! agent never touches one itself, not even to look at it. Small helper processes do, each with a limit.
//!
//! The options, and what they mean for data:
//! - `hard`: while the server is away, programs wait, as long as it takes, and then go on. The other choice,
//!   `soft`, gives them errors that many do not check, and what they wrote is lost without a word.
//! - `vers=4.1`: sessions, so that a call which is sent twice after an outage is carried out once.
//! - `timeo=600,retrans=2`: a call is repeated after 60 s. Over TCP this says little about losses.
//! - `nosuid,nodev`: nothing on the server makes anybody more powerful here.
//!
//! Every copy mounts for itself. The kernel shares one connection and one cache between equal mounts.
use crate::log;
use kermanich_proto::node::Shared;
use rustix::mount::{MountAttrFlags as M, UnmountFlags, unmount};
use std::{
    fs, io,
    io::Read,
    net::{IpAddr, ToSocketAddrs},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
    process::{Command, Stdio},
    time::{Duration, Instant},
};

/// For the first answer of a server. The worker of the copy tries again later.
const ANSWER: Duration = Duration::from_secs(30);
/// For what a copy wrote last to arrive, before the mount is given up here.
const FLUSH: Duration = Duration::from_secs(10);

/// Runs this program with `args`. `None`: not done within the limit. The process is killed then, and if the
/// kernel holds it, it goes when the server is back.
fn helper(args: &[&str], limit: Duration) -> io::Result<Option<Result<(), String>>> {
    let mut child = Command::new("/proc/self/exe")
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()?;
    let end = Instant::now() + limit;
    loop {
        if let Some(s) = child.try_wait()? {
            let mut why = String::new();
            if let Some(e) = child.stderr.take() {
                let _ = e.take(4096).read_to_string(&mut why);
            }
            return Ok(Some(if s.success() { Ok(()) } else { Err(why.trim().to_owned()) }));
        }
        if Instant::now() > end {
            let _ = child.kill();
            std::thread::spawn(move || child.wait());
            return Ok(None);
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Mounts the folder on `at`, and checks as `owner` that a program of the copy can use it. `own_ids`: the
/// copy has user IDs that no other copy has.
pub fn mount(s: &Shared, at: &Path, owner: (u32, u32), own_ids: bool) -> Result<(), String> {
    let (uid, gid) = (owner.0.to_string(), owner.1.to_string());
    let mode = if s.read_only { "read" } else { "write" };
    let ids = if own_ids { "own-ids" } else { "machine-ids" };
    let args = ["mount-shared", &s.server, &s.from, &at.display().to_string(), &uid, &gid, mode, ids];
    match helper(&args, ANSWER).map_err(|e| e.to_string())? {
        Some(r) => r,
        None => Err(format!("the NFS server {} did not answer within {} s", s.server, ANSWER.as_secs())),
    }
}
/// NFS mounts at or below `dir`, the deepest first, from the kernel's own list. Asks no server.
fn below(dir: &Path) -> io::Result<Vec<String>> {
    Ok(list(&fs::read_to_string("/proc/self/mountinfo")?, dir))
}
fn list(mountinfo: &str, dir: &Path) -> Vec<String> {
    let one = |l: &str| {
        let (left, right) = l.split_once(" - ")?;
        let at = left.split(' ').nth(4)?.replace("\\040", " ");
        (right.starts_with("nfs") && Path::new(&at).starts_with(dir)).then_some(at)
    };
    let mut all: Vec<String> = mountinfo.lines().filter_map(one).collect();
    all.reverse();
    all
}
/// Takes the mounts of a copy away. What it wrote last is sent before, if the server answers. If not, the
/// kernel keeps it in memory and sends it when the server is back, even though the mount has gone here.
/// `umount -f` would throw it away.
pub fn leave_below(dir: &Path) -> io::Result<()> {
    for at in below(dir)? {
        match helper(&["flush-shared", &at], FLUSH)? {
            Some(Ok(())) => {}
            Some(Err(e)) => log!("{at}: what was written last did not get to the NFS server: {e}"),
            None => log!("{at}: the NFS server does not answer. The kernel sends it what is left later"),
        }
        // The last mount of a server may wait for it once more, after it has gone from the list.
        if let Some(Err(e)) = helper(&["leave-shared", &at], FLUSH)? {
            return Err(io::Error::other(format!("unmount {at}: {e}")));
        }
    }
    match below(dir)?.first() {
        None => Ok(()),
        Some(m) => Err(io::Error::other(format!("{m} is still mounted"))),
    }
}

// ---- the helper processes ----

pub fn flush_process(at: &Path) -> Result<(), String> {
    fs::File::open(at).and_then(|f| Ok(rustix::fs::syncfs(f)?)).map_err(|e| e.to_string())
}
pub fn leave_process(at: &Path) -> Result<(), String> {
    unmount(at, UnmountFlags::DETACH | UnmountFlags::NOFOLLOW).map_err(|e| e.to_string())
}
pub fn mount_process(args: &[&str]) -> Result<(), String> {
    let [server, from, at, uid, gid, mode, ids] = args else { return Err("wrong arguments".into()) };
    let number = |t: &str| t.parse::<u32>().map_err(|e| e.to_string());
    let (uid, gid, read_only) = (number(uid)?, number(gid)?, *mode == "read");
    let address = (*server, 2049)
        .to_socket_addrs()
        .ok()
        .and_then(|mut l| l.next())
        .ok_or_else(|| format!("this machine finds no address for the NFS server {server}"))?
        .ip();
    let at = Path::new(at);
    name_this_client();
    let host = if address.is_ipv6() { format!("[{address}]") } else { address.to_string() };
    let source = format!("{host}:{from}");
    let addr = address.to_string();
    let options = [
        ("source", source.as_str()),
        ("vers", "4.1"),
        ("proto", if matches!(address, IpAddr::V6(_)) { "tcp6" } else { "tcp" }),
        ("addr", &addr),
        ("sec", "sys"),
        ("hard", ""),
        ("timeo", "600"),
        ("retrans", "2"),
    ];
    let ro = if read_only { M::MOUNT_ATTR_RDONLY } else { M::empty() };
    crate::sys::mount_new("nfs4", at, &options, M::MOUNT_ATTR_NOSUID | M::MOUNT_ATTR_NODEV | ro).map_err(
        |e| {
            let help = match e.kind() {
                io::ErrorKind::NotFound => ". Does it export this folder?",
                io::ErrorKind::PermissionDenied => ". Does it export the folder to this machine?",
                _ => "",
            };
            format!("the NFS server {server} did not give {from}: {e}{help}")
        },
    )?;
    // The way there leads through folders of the agent that the user may not enter, so go there first.
    std::env::set_current_dir(at).map_err(|e| format!("{from} on {server} cannot be entered: {e}. {MAP}"))?;
    become_user(uid, gid).map_err(|e| e.to_string())?;
    usable(Path::new("."), uid, read_only, *ids == "own-ids").map_err(|e| format!("{from} on {server} {e}"))
}
/// The server tells its clients apart by a name, which otherwise is the host name. Two machines with one
/// host name would take each other's open files away. Linux: Documentation/filesystems/nfs/client-identifier.rst
fn name_this_client() {
    let _ = Command::new("modprobe").arg("nfsv4").stdout(Stdio::null()).stderr(Stdio::null()).status();
    let at = "/sys/fs/nfs/net/nfs_client/identifier";
    let Ok(now) = fs::read_to_string(at) else { return };
    // Somebody may have given it one already. Changing it later would make this machine a stranger.
    if !matches!(now.trim(), "" | "(null)") {
        return;
    }
    if let Ok(id) = fs::read_to_string("/etc/machine-id") {
        // The machine's own ID is not for others to see (`man machine-id`).
        use sha2::Digest;
        let hash = sha2::Sha256::digest(format!("kermanich nfs {}", id.trim()));
        let _ = fs::write(at, hash.iter().take(16).map(|b| format!("{b:02x}")).collect::<String>());
    }
}
fn become_user(uid: u32, gid: u32) -> io::Result<()> {
    // SAFETY: plain system calls in a process with one thread.
    let ok = unsafe {
        libc::setgroups(0, std::ptr::null()) == 0
            && libc::setresgid(gid, gid, gid) == 0
            && libc::setresuid(uid, uid, uid) == 0
    };
    if ok { Ok(()) } else { Err(io::Error::last_os_error()) }
}
const MAP: &str = "Its export needs `all_squash` with `anonuid` and `anongid` of the user who owns the files. \
                   Programs cannot change the owner of files there, so images that run `chown` on the folder at their \
                   start fail";

/// Asks as the user of the program. Linux cannot translate user IDs on NFS (as it does on disks here), so the
/// server sees the ID that the copy has on this machine. Each copy has others, so the server has to treat all
/// users as one. Otherwise no copy could read what another one wrote.
fn usable(at: &Path, uid: u32, read_only: bool, own_ids: bool) -> Result<(), String> {
    let denied = |e: &io::Error| e.kind() == io::ErrorKind::PermissionDenied;
    fs::read_dir(at).map(|_| ()).map_err(|e| match denied(&e) {
        true => format!("cannot be read by the program. {MAP}"),
        false => format!("cannot be read: {e}"),
    })?;
    if read_only {
        return Ok(());
    }
    // Only a file shows whose files these will be.
    let name = at.join(format!(".kermanich-check-{}-{}", std::process::id(), nanos()));
    let made = fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&name);
    let owner = match &made {
        Ok(f) => f.metadata().map(|m| m.uid()),
        Err(e) if denied(e) => return Err(format!("cannot be written by the program. {MAP}")),
        Err(e) if e.kind() == io::ErrorKind::ReadOnlyFilesystem => {
            return Err("is exported for reading only. Add `readOnly: true` to the use of this volume".into());
        }
        // Full, for example. The program sees that itself, and may be there to clean up.
        Err(_) => return Ok(()),
    };
    drop(made);
    let _ = fs::remove_file(&name);
    match owner {
        Ok(o) if own_ids && o == uid => Err(format!(
            "would keep the files of every copy under another user, so no copy could use those of another. {MAP}"
        )),
        _ => Ok(()),
    }
}
fn nanos() -> u128 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_nanos())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_only_its_own_mounts() {
        let t = "36 35 0:31 / /run/k/copies/a rw - tmpfs tmpfs rw\n\
                 37 36 0:52 / /run/k/copies/a/shared/0 rw,nosuid - nfs4 10.0.0.5:/srv rw,vers=4.1\n\
                 38 36 0:52 / /run/k/copies/a/shared/1\\040x rw master:3 - nfs4 10.0.0.5:/srv rw\n\
                 39 36 0:52 / /run/k/copies/ab/shared/0 rw - nfs4 10.0.0.5:/srv rw\n\
                 40 35 0:53 / /home rw - nfs 10.0.0.6:/home rw\n";
        let found = list(t, Path::new("/run/k/copies/a"));
        assert_eq!(found, ["/run/k/copies/a/shared/1 x", "/run/k/copies/a/shared/0"]);
    }
    #[test]
    fn the_check_leaves_nothing_behind() {
        let d = std::env::temp_dir().join(format!("shared-{}-{}", std::process::id(), nanos()));
        fs::create_dir(&d).unwrap();
        let me = fs::metadata(&d).unwrap().uid();
        assert!(usable(&d, me, false, true).unwrap_err().contains("all_squash"));
        usable(&d, me + 1, false, true).unwrap();
        usable(&d, me, false, false).unwrap();
        usable(&d, me, true, true).unwrap();
        assert_eq!(fs::read_dir(&d).unwrap().count(), 0);
        fs::remove_dir(&d).unwrap();
        assert!(usable(&d, me, true, true).is_err());
    }
}
