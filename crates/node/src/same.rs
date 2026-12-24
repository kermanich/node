//! Are two folders the same? For the weekly test of a backup: the snapshot beside what came back from the place.
//! It runs as a program of its own, in a unit that sees only the two and has no network, because it reads whatever
//! people have put there.
use kermanich_gate::motion::{Motion, Watch};
use kermanich_proto::backup::Moves;
use rustix::fs::{lgetxattr, llistxattr};
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::OsString,
    fs,
    io::{self, Read},
    os::unix::{
        ffi::{OsStrExt, OsStringExt},
        fs::{FileTypeExt, MetadataExt},
    },
    path::{Path, PathBuf},
    process::Stdio,
    time::Duration,
};

pub const UNIT: &str = "kermanich-same";
/// It holds the names in one folder, and the numbers of files with several names.
pub const MEMORY: u64 = 1 << 30;
const PROGRAM: &str = "/usr/local/lib/kermanich/kermanich-node";
/// Linux allows no more in one attribute, nor in the list of their names.
const MOST: usize = 64 << 10;

/// How many files were looked at. `Err`: they differ, or it could not be done.
pub async fn run(a: &Path, b: &Path) -> Result<u64, String> {
    let l = command(a, b);
    let o =
        tokio::process::Command::new(&l[0]).args(&l[1..]).stdin(Stdio::null()).kill_on_drop(true).output();
    let mut motion = Motion::new(&Watch::default(), Some(UNIT));
    let hangs = async {
        loop {
            tokio::time::sleep(Duration::from_secs(10)).await;
            if let Err(still) = motion.look(&Moves::default(), (0, 0)) {
                return still.why;
            }
        }
    };
    let o = tokio::select! {
        o = o => o.map_err(|e| format!("cannot run {}: {e}", l[0]))?,
        why = hangs => return Err(format!("the comparison: {why}")),
    };
    let text = |b: &[u8]| String::from_utf8_lossy(b).trim().to_owned();
    match text(&o.stdout).parse() {
        Ok(n) if o.status.success() => Ok(n),
        _ if o.stderr.is_empty() => Err(format!("the comparison ended without a word ({})", o.status)),
        _ => Err(text(&o.stderr)),
    }
}
fn command(a: &Path, b: &Path) -> Vec<String> {
    let first = ["systemd-run", "--quiet", "--collect", "--wait", "--pipe", "--service-type=exec"];
    let mut l: Vec<String> = first.map(str::to_owned).into();
    l.push(format!("--unit={UNIT}"));
    let (a, b) = (format!("{}:/a", a.display()), format!("{}:/b", b.display()));
    for p in [
        "Description=compares a backup of a volume with the volume",
        "BindsTo=kermanich-node.service",
        &format!("MemoryMax={MEMORY}"),
        // It meets every file too: see there.
        &format!("MemoryHigh={}", kermanich_gate::restic::below(MEMORY)),
        "MemorySwapMax=0",
        "LimitCORE=0",
        "OOMScoreAdjust=1000",
        "CPUWeight=idle",
        "Nice=19",
        "IOSchedulingClass=idle",
        "DynamicUser=yes",
        "TemporaryFileSystem=/:ro",
        &format!("BindReadOnlyPaths={PROGRAM}"),
        // The libraries of the system, if the program needs any.
        "BindReadOnlyPaths=-/usr/lib",
        "BindReadOnlyPaths=-/lib",
        "BindReadOnlyPaths=-/lib64",
        &format!("BindReadOnlyPaths={a}"),
        &format!("BindReadOnlyPaths={b}"),
        "PrivateTmp=yes",
        "PrivateDevices=yes",
        "PrivateNetwork=yes",
        // `none` is a word for files only: over the bus systemd refuses the whole unit.
        "RestrictAddressFamilies=AF_UNIX",
        "ProtectProc=invisible",
        "ProtectKernelTunables=yes",
        "ProtectControlGroups=yes",
        "ProtectClock=yes",
        "ProtectHostname=yes",
        "RestrictNamespaces=yes",
        "RestrictRealtime=yes",
        "LockPersonality=yes",
        "MemoryDenyWriteExecute=yes",
        "SystemCallArchitectures=native",
        "SystemCallFilter=@system-service",
        "NoNewPrivileges=yes",
        "CapabilityBoundingSet=CAP_DAC_READ_SEARCH",
        "AmbientCapabilities=CAP_DAC_READ_SEARCH",
    ] {
        l.push(format!("--property={p}"));
    }
    l.extend([PROGRAM, "same", "/a", "/b"].map(str::to_owned));
    l
}

/// What is wrong with how many, and the first of them.
#[derive(Default)]
struct Found {
    looked: u64,
    wrong: u64,
    first: Option<String>,
    /// The first name of each file with several names, in each of the two.
    names: [BTreeMap<(u64, u64), PathBuf>; 2],
}
impl Found {
    fn differs(&mut self, path: &Path, why: &str) {
        self.wrong += 1;
        self.first.get_or_insert_with(|| format!("{}: {why}", path.display()));
    }
}
/// Everything about a file that a program can see and that a backup has to keep. Not the time of the last change of its
/// data about itself, which nobody can set.
pub fn same(a: &Path, b: &Path) -> Result<u64, String> {
    let mut f = Found::default();
    let mut open = vec![PathBuf::new()];
    while let Some(path) = open.pop() {
        let (x, y) = (a.join(&path), b.join(&path));
        let at = |e: io::Error| format!("{}: {e}", path.display());
        if look(&mut f, &path, &x, &y).map_err(at)? {
            let (left, right) = (names(&x, true).map_err(at)?, names(&y, false).map_err(at)?);
            for n in left.symmetric_difference(&right) {
                let why = if left.contains(n) { "did not come back" } else { "was not there" };
                f.differs(&path.join(n), why);
            }
            open.extend(left.intersection(&right).map(|n| path.join(n)));
        }
    }
    match f.first {
        None => Ok(f.looked),
        Some(first) => Err(format!("{} files are not as they were. The first: {first}", f.wrong)),
    }
}
/// A socket is nothing without the program that has made it, and is not in a backup.
fn names(dir: &Path, without_sockets: bool) -> io::Result<BTreeSet<OsString>> {
    let mut l = BTreeSet::new();
    for e in fs::read_dir(dir)? {
        let e = e?;
        if !(without_sockets && e.file_type()?.is_socket()) {
            l.insert(e.file_name());
        }
    }
    Ok(l)
}
/// `true`: both are folders, and what is in them comes next.
fn look(f: &mut Found, path: &Path, x: &Path, y: &Path) -> io::Result<bool> {
    let (a, b) = (fs::symlink_metadata(x)?, fs::symlink_metadata(y)?);
    f.looked += 1;
    if a.file_type() != b.file_type() {
        f.differs(path, "it is of another kind");
        return Ok(false);
    }
    let kind = a.file_type();
    let device = kind.is_block_device() || kind.is_char_device();
    let why = if a.mode() != b.mode() {
        "other rights"
    } else if (a.uid(), a.gid()) != (b.uid(), b.gid()) {
        "another owner"
    } else if (a.mtime(), a.mtime_nsec()) != (b.mtime(), b.mtime_nsec()) {
        "another time"
    } else if kind.is_file() && a.len() != b.len() {
        "another size"
    } else if device && a.rdev() != b.rdev() {
        "another device"
    } else if attributes(x)? != attributes(y)? {
        "other attributes"
    } else if kind.is_symlink() && fs::read_link(x)? != fs::read_link(y)? {
        "it leads elsewhere"
    } else if !kind.is_dir() && !one_file(f, path, &a, &b) {
        "it is one file with others, and was not, or the other way round"
    } else if kind.is_file() && !equal(fs::File::open(x)?, fs::File::open(y)?)? {
        "other content"
    } else {
        ""
    };
    if !why.is_empty() {
        f.differs(path, why);
    }
    Ok(kind.is_dir())
}
/// The names of one file have to be the names of one file on the other side.
fn one_file(f: &mut Found, path: &Path, a: &fs::Metadata, b: &fs::Metadata) -> bool {
    if a.nlink() == 1 && b.nlink() == 1 {
        return true;
    }
    let mut first = |i: usize, m: &fs::Metadata| {
        f.names[i].entry((m.dev(), m.ino())).or_insert_with(|| path.to_owned()).clone()
    };
    a.nlink() == b.nlink() && first(0, a) == first(1, b)
}
fn attributes(at: &Path) -> io::Result<BTreeMap<OsString, Vec<u8>>> {
    let mut buffer = vec![0u8; MOST];
    let n = match llistxattr(at, &mut buffer[..]) {
        Err(rustix::io::Errno::NOTSUP) => 0,
        r => r?,
    };
    let list = buffer[..n].to_vec();
    let mut all = BTreeMap::new();
    for name in list.split(|c| *c == 0).filter(|n| !n.is_empty()) {
        let name = OsString::from_vec(name.to_vec());
        let n = lgetxattr(at, name.as_bytes(), &mut buffer[..])?;
        all.insert(name, buffer[..n].to_vec());
    }
    Ok(all)
}
fn equal(a: impl Read, b: impl Read) -> io::Result<bool> {
    const PIECE: u64 = 256 << 10;
    let (mut a, mut b) = (a, b);
    let (mut x, mut y) = (vec![], vec![]);
    loop {
        x.clear();
        y.clear();
        a.by_ref().take(PIECE).read_to_end(&mut x)?;
        b.by_ref().take(PIECE).read_to_end(&mut y)?;
        if x != y {
            return Ok(false);
        }
        if x.is_empty() {
            return Ok(true);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{PermissionsExt, symlink};

    struct Two(PathBuf);
    impl Drop for Two {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    impl Two {
        fn new(name: &str) -> Two {
            let t = Two(std::env::temp_dir().join(format!("same-{name}-{}", std::process::id())));
            let _ = fs::remove_dir_all(&t.0);
            for side in ["a", "b"] {
                let d = t.0.join(side);
                fs::create_dir_all(d.join("in")).unwrap();
                fs::write(d.join("in/one"), vec![7u8; 600_000]).unwrap();
                fs::write(d.join("two"), "x").unwrap();
                fs::hard_link(d.join("two"), d.join("in/two again")).unwrap();
                fs::write(d.join("three"), "x").unwrap();
                symlink("in/one", d.join("link")).unwrap();
                t.times(side);
            }
            t
        }
        /// The same for all of them.
        fn times(&self, side: &str) {
            let when = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1000);
            for f in ["in/one", "two", "three", "in", ""] {
                if let Ok(f) = fs::File::open(self.0.join(side).join(f)) {
                    f.set_modified(when).unwrap();
                }
            }
            let t = rustix::fs::Timespec { tv_sec: 1000, tv_nsec: 0 };
            let t = rustix::fs::Timestamps { last_access: t, last_modification: t };
            let link = self.0.join(side).join("link");
            rustix::fs::utimensat(rustix::fs::CWD, link, &t, rustix::fs::AtFlags::SYMLINK_NOFOLLOW).unwrap();
        }
        fn b(&self, f: &str) -> PathBuf {
            self.0.join("b").join(f)
        }
        fn same(&self) -> Result<u64, String> {
            same(&self.0.join("a"), &self.0.join("b"))
        }
    }
    #[test]
    fn whatever_a_backup_can_lose_is_seen() {
        assert_eq!(Two::new("equal").same(), Ok(7));
        type Change = dyn Fn(&Two);
        let cases: [(&str, &str, &Change); 9] = [
            ("content", "in/one: other content", &|t| {
                let mut v = vec![7u8; 600_000];
                v[599_999] = 8;
                fs::write(t.b("in/one"), v).unwrap();
            }),
            ("size", "three: another size", &|t| fs::write(t.b("three"), "xx").unwrap()),
            ("rights", "three: other rights", &|t| {
                fs::set_permissions(t.b("three"), fs::Permissions::from_mode(0o4755)).unwrap()
            }),
            ("missing", "three: did not come back", &|t| fs::remove_file(t.b("three")).unwrap()),
            ("more", "new: was not there", &|t| fs::write(t.b("new"), "").unwrap()),
            ("kind", "three: it is of another kind", &|t| {
                fs::remove_file(t.b("three")).unwrap();
                fs::create_dir(t.b("three")).unwrap();
            }),
            ("link", "link: it leads elsewhere", &|t| {
                fs::remove_file(t.b("link")).unwrap();
                symlink("in/two", t.b("link")).unwrap();
            }),
            ("names", "one file with others", &|t| {
                // The same number of names, and other ones together.
                fs::remove_file(t.b("in/two again")).unwrap();
                fs::hard_link(t.b("three"), t.b("in/two again")).unwrap();
            }),
            ("attribute", "three: other attributes", &|t| {
                let no = rustix::fs::XattrFlags::empty();
                rustix::fs::setxattr(t.b("three"), "user.x", b"y", no).unwrap();
            }),
        ];
        for (name, want, change) in cases {
            let t = Two::new(name);
            change(&t);
            t.times("b");
            let e = t.same().unwrap_err();
            assert!(e.contains(want), "{name}: {e}");
        }
        let t = Two::new("time");
        fs::File::open(t.b("three")).unwrap().set_modified(std::time::SystemTime::now()).unwrap();
        assert!(t.same().unwrap_err().contains("three: another time"));
    }
}
