//! Unpacks one image layer in a process of its own: no network, shut into the target folder,
//! with only the rights to create files and set their owner. The archive is taken as hostile.
use rustix::{
    fs::{AtFlags, CWD, FileType, Gid, Mode, Timestamps, Uid},
    process::{Resource, Rlimit, setrlimit},
    thread::{CapabilitySet, CapabilitySets, UnshareFlags},
};
use sha2::{Digest, Sha256};
use std::{
    fs, io,
    io::{BufRead, BufReader, Read},
    os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt},
    path::{Component, Path, PathBuf},
};

pub const MAX_BYTES: u64 = 20 << 30;
pub const MAX_FILES: u64 = 1_000_000;
const LARGEST_ID: u64 = 65_535;

/// `kermanich-node unpack <folder> <sha256 of the plain archive>`, archive on standard input.
pub fn process(target: &Path, want: &str) -> io::Result<()> {
    rustix::process::set_parent_process_death_signal(Some(rustix::process::Signal::KILL))?;
    let limit = |r, n| setrlimit(r, Rlimit { current: Some(n), maximum: Some(n) });
    limit(Resource::Nofile, 64)?;
    limit(Resource::Fsize, MAX_BYTES)?;
    limit(Resource::As, 2 << 30)?;
    limit(Resource::Cpu, 1800)?;
    // SAFETY: this process has one thread and shares no file table.
    unsafe {
        rustix::thread::unshare_unsafe(UnshareFlags::NEWNET | UnshareFlags::NEWIPC | UnshareFlags::NEWUTS)?
    };
    rustix::process::chroot(target)?;
    std::env::set_current_dir("/")?;
    let keep = CapabilitySet::CHOWN
        | CapabilitySet::DAC_OVERRIDE
        | CapabilitySet::FOWNER
        | CapabilitySet::FSETID
        | CapabilitySet::MKNOD;
    rustix::thread::set_no_new_privs(true)?;
    let sets = CapabilitySets { effective: keep, permitted: keep, inheritable: CapabilitySet::empty() };
    rustix::thread::set_capabilities(None, sets)?;
    rustix::process::umask(Mode::empty());
    let got = layer(io::stdin().lock(), Path::new("/"), MAX_BYTES, MAX_FILES)?;
    if got != want {
        return Err(bad(format!("the unpacked content has digest {got}, expected {want}")));
    }
    Ok(())
}
fn bad(s: String) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, s)
}

struct Hashed<R> {
    from: R,
    sum: Sha256,
    left: u64,
}
impl<R: Read> Read for Hashed<R> {
    fn read(&mut self, b: &mut [u8]) -> io::Result<usize> {
        let n = self.from.read(b)?;
        self.sum.update(&b[..n]);
        self.left = self.left.checked_sub(n as u64).ok_or_else(|| bad("the layer is too large".into()))?;
        Ok(n)
    }
}
pub fn hex(b: &[u8]) -> String {
    b.iter().map(|b| format!("{b:02x}")).collect()
}

/// Several frames one after the other, with the skippable ones left out.
struct Zstd<R: Read> {
    frame: Option<ruzstd::decoding::StreamingDecoder<BufReader<R>, ruzstd::decoding::FrameDecoder>>,
}
impl<R: Read> Read for Zstd<R> {
    fn read(&mut self, b: &mut [u8]) -> io::Result<usize> {
        use ruzstd::decoding::errors::{FrameDecoderError, ReadFrameHeaderError};
        loop {
            let Some(f) = &mut self.frame else { return Ok(0) };
            let n = f.read(b)?;
            if n > 0 || b.is_empty() {
                return Ok(n);
            }
            let mut rest = self.frame.take().expect("checked above").into_inner();
            while !rest.fill_buf()?.is_empty() {
                match ruzstd::decoding::StreamingDecoder::new(&mut rest) {
                    Err(FrameDecoderError::ReadFrameHeaderError(ReadFrameHeaderError::SkipFrame {
                        length,
                        ..
                    })) => {
                        io::copy(&mut (&mut rest).take(length.into()), &mut io::sink())?;
                    }
                    Err(e) => return Err(bad(format!("zstd: {e}"))),
                    Ok(_) => {
                        return Err(bad("zstd layers with several data frames are not supported".into()));
                    }
                }
            }
        }
    }
}

/// Unpacks into `root` and gives the digest of the plain archive.
pub fn layer(from: impl Read, root: &Path, bytes: u64, files: u64) -> io::Result<String> {
    let mut from = BufReader::with_capacity(64 << 10, from);
    let plain: Box<dyn Read + '_> = match from.fill_buf()? {
        [0x1f, 0x8b, ..] => Box::new(flate2::bufread::MultiGzDecoder::new(from)),
        [0x28, 0xb5, 0x2f, 0xfd, ..] => {
            let f = ruzstd::decoding::StreamingDecoder::new(from).map_err(|e| bad(format!("zstd: {e}")))?;
            Box::new(Zstd { frame: Some(f) })
        }
        _ => Box::new(from),
    };
    let mut plain = Hashed { from: plain, sum: Sha256::new(), left: bytes };
    let mut a = tar::Archive::new(&mut plain);
    let (mut dirs, mut room) = (Vec::new(), bytes);
    for (n, e) in a.entries()?.enumerate() {
        if n as u64 >= files {
            return Err(bad(format!("more than {files} files")));
        }
        entry(e?, root, &mut dirs, &mut room)?;
    }
    // Times of folders last, because filling them changes the time.
    for (p, t) in dirs.iter().rev() {
        set_time(p, *t)?;
    }
    // The digest covers everything, also what follows the end mark.
    io::copy(&mut plain, &mut io::sink())?;
    Ok(hex(&plain.sum.finalize()))
}
/// The path below `root`. Refused when it would lead out.
fn inside(root: &Path, p: &Path) -> io::Result<Option<PathBuf>> {
    let mut out = root.to_owned();
    for c in p.components() {
        match c {
            Component::Normal(n) => out.push(n),
            Component::RootDir | Component::CurDir => {}
            _ => return Err(bad(format!("`{}` leads out of the image", p.display()))),
        }
    }
    Ok((out != root).then_some(out))
}
fn remove(p: &Path) -> io::Result<()> {
    match fs::symlink_metadata(p) {
        Err(_) => Ok(()),
        Ok(m) if m.is_dir() => fs::remove_dir_all(p),
        Ok(_) => fs::remove_file(p),
    }
}
/// Creates missing parents. A parent that is a link must not be followed out of `root`: in the
/// real process `root` is `/` of a closed-off tree, so it cannot be.
fn parents(root: &Path, p: &Path) -> io::Result<()> {
    let up = p.parent().unwrap_or(root);
    if !up.exists() {
        if fs::symlink_metadata(up).is_ok_and(|m| !m.is_dir()) {
            fs::remove_file(up)?;
        }
        parents(root, up)?;
        fs::DirBuilder::new().mode(0o755).create(up)?;
    }
    Ok(())
}
fn set_time(p: &Path, t: u64) -> io::Result<()> {
    let t = rustix::time::Timespec { tv_sec: t as i64, tv_nsec: 0 };
    let t = Timestamps { last_access: t, last_modification: t };
    Ok(rustix::fs::utimensat(CWD, p, &t, AtFlags::SYMLINK_NOFOLLOW)?)
}
/// `room`: how many bytes all files together may still take.
fn entry(
    mut e: tar::Entry<impl Read>,
    root: &Path,
    dirs: &mut Vec<(PathBuf, u64)>,
    room: &mut u64,
) -> io::Result<()> {
    use tar::EntryType::*;
    let name = e.path()?.into_owned();
    let kind = e.header().entry_type();
    let time = e.header().mtime().unwrap_or(0).min(u64::from(u32::MAX));
    let mode = e.header().mode()? & 0o7777;
    let id = |n: u64| if n > LARGEST_ID { 65_534 } else { n as u32 };
    let (uid, gid) = (id(e.header().uid()?), id(e.header().gid()?));
    let Some(p) = inside(root, &name)? else {
        if kind == Directory {
            fs::set_permissions(root, fs::Permissions::from_mode(mode))?;
        }
        return Ok(());
    };
    parents(root, &p)?;
    let file = p.file_name().unwrap_or_default().to_string_lossy().into_owned();
    if file == ".wh..wh..opq" {
        let up = p.parent().unwrap_or(root);
        rustix::fs::setxattr(up, "user.overlay.opaque", b"y", rustix::fs::XattrFlags::empty())?;
        return Ok(());
    }
    if let Some(gone) = file.strip_prefix(".wh.") {
        if gone.is_empty() || gone == "." || gone == ".." {
            return Err(bad(format!("`{}` is not a deletion mark", name.display())));
        }
        let gone = p.with_file_name(gone);
        remove(&gone)?;
        rustix::fs::mknodat(CWD, &gone, FileType::CharacterDevice, Mode::empty(), 0)?;
        return Ok(());
    }
    match kind {
        Directory => {
            if !fs::symlink_metadata(&p).is_ok_and(|m| m.is_dir()) {
                remove(&p)?;
                fs::DirBuilder::new().mode(0o700).create(&p)?;
            }
            dirs.push((p.clone(), time));
        }
        Regular | Continuous | GNUSparse => {
            remove(&p)?;
            let mut f = fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&p)?;
            // Holes are not in the archive, so its own limit does not see them.
            let n = io::copy(&mut (&mut e).take(*room + 1), &mut f)?;
            *room = room.checked_sub(n).ok_or_else(|| bad("the layer is too large".into()))?;
        }
        Symlink => {
            let to = e.link_name()?.ok_or_else(|| bad(format!("`{}` links nowhere", name.display())))?;
            remove(&p)?;
            std::os::unix::fs::symlink(to, &p)?;
        }
        Link => {
            let to = e.link_name()?.ok_or_else(|| bad(format!("`{}` links nowhere", name.display())))?;
            let to = inside(root, &to)?.ok_or_else(|| bad("a hard link to the root".into()))?;
            if to != p {
                remove(&p)?;
                fs::hard_link(to, &p)?;
            }
            return Ok(());
        }
        // Device files and pipes have no place in an image.
        _ => return Ok(()),
    }
    rustix::fs::chownat(
        CWD,
        &p,
        Some(Uid::from_raw(uid)),
        Some(Gid::from_raw(gid)),
        AtFlags::SYMLINK_NOFOLLOW,
    )?;
    if kind != Symlink {
        fs::set_permissions(&p, fs::Permissions::from_mode(mode))?;
    }
    if kind != Directory {
        set_time(&p, time)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn root(n: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("kerm-unpack-{n}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }
    fn header(kind: tar::EntryType, size: u64) -> tar::Header {
        use std::os::unix::fs::MetadataExt;
        let me = fs::metadata("/proc/self").unwrap();
        let mut h = tar::Header::new_gnu();
        h.set_entry_type(kind);
        h.set_size(size);
        h.set_mode(0o755);
        h.set_uid(me.uid().into());
        h.set_gid(me.gid().into());
        h.set_mtime(7);
        h
    }
    /// Writes the name without the checks that the crate makes for good archives.
    fn raw(name: &str, body: &[u8]) -> Vec<u8> {
        let mut h = header(tar::EntryType::Regular, body.len() as u64);
        h.as_old_mut().name[..name.len()].copy_from_slice(name.as_bytes());
        h.set_cksum();
        let mut b = tar::Builder::new(Vec::new());
        b.append(&h, body).unwrap();
        b.into_inner().unwrap()
    }
    #[test]
    fn unpacks_and_gives_the_digest() {
        let d = root("good");
        let mut b = tar::Builder::new(Vec::new());
        b.append_data(&mut header(tar::EntryType::Directory, 0), "a/", io::empty()).unwrap();
        b.append_data(&mut header(tar::EntryType::Regular, 2), "a/f", &b"hi"[..]).unwrap();
        b.append_link(&mut header(tar::EntryType::Symlink, 0), "a/l", "/etc/passwd").unwrap();
        b.append_link(&mut header(tar::EntryType::Link, 0), "h", "a/f").unwrap();
        b.append_data(&mut header(tar::EntryType::Fifo, 0), "pipe", io::empty()).unwrap();
        let plain = b.into_inner().unwrap();
        let want = hex(&Sha256::digest(&plain));
        let mut z = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        io::Write::write_all(&mut z, &plain).unwrap();
        let z = z.finish().unwrap();
        assert_eq!(layer(&z[..], &d, 1 << 20, 100).unwrap(), want);
        assert_eq!(fs::read(d.join("h")).unwrap(), b"hi");
        assert_eq!(fs::read_link(d.join("a/l")).unwrap(), Path::new("/etc/passwd"));
        assert!(!d.join("pipe").exists());
        fs::remove_dir_all(d).unwrap();
    }
    #[test]
    fn refuses_paths_that_lead_out_and_floods() {
        let d = root("bad");
        for n in ["../evil", "a/../../evil", "/../evil"] {
            let e = layer(&raw(n, b"x")[..], &d, 1 << 20, 100).unwrap_err();
            assert!(e.to_string().contains("leads out"), "{n}: {e}");
        }
        assert!(!d.parent().unwrap().join("evil").exists());
        let e = layer(&raw("big", &[0; 4096])[..], &d, 1000, 100).unwrap_err();
        assert!(e.to_string().contains("too large"));
        assert!(layer(&raw("one", b"x")[..], &d, 1 << 20, 0).unwrap_err().to_string().contains("more than"));
        // An absolute path lands inside.
        layer(&raw("/etc/x", b"x")[..], &d, 1 << 20, 100).unwrap();
        assert!(d.join("etc/x").exists());
        fs::remove_dir_all(d).unwrap();
    }
    #[test]
    fn holes_count_as_well() {
        let d = root("holes");
        let mut h = header(tar::EntryType::GNUSparse, 0);
        h.as_old_mut().name[..1].copy_from_slice(b"f");
        let g = h.as_gnu_mut().unwrap();
        // One empty piece at the end, so the archive has nothing of the 8 MiB before it.
        let octal = |n: u64| -> [u8; 12] { format!("{n:011o}\0").into_bytes().try_into().unwrap() };
        (g.sparse[0].offset, g.sparse[0].numbytes) = (octal(8 << 20), octal(0));
        g.realsize = octal(8 << 20);
        h.set_cksum();
        let mut b = tar::Builder::new(Vec::new());
        b.append(&h, io::empty()).unwrap();
        let a = b.into_inner().unwrap();
        assert!(layer(&a[..], &d, 16 << 20, 100).is_ok());
        let e = layer(&a[..], &d, 1 << 20, 100).unwrap_err();
        assert!(e.to_string().contains("too large"), "{e}");
        assert!(fs::metadata(d.join("f")).unwrap().len() <= (1 << 20) + 1);
        fs::remove_dir_all(d).unwrap();
    }
}
