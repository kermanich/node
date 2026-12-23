//! The node's own keys at rest: `tls.key` (who it is), `node.key` (opens envelopes, and so the keys of
//! volumes) and `tunnel.key`. With a TPM, each is kept as `<name>.cred`, sealed by the TPM through
//! `systemd-creds`, and the plain file is gone: a disk that leaves the machine opens nothing. Without one,
//! the plain file stays, readable by root only, as before.
//!
//! A key that is here but does not open is never replaced by itself: everything sealed to it would be lost
//! without a word. The agent reports it and works on without it, and a person decides: `kermanich-node
//! new-keys` (`joining.rs`, `spec7.md` section 6).
use crate::log;
use kermanich_hold::plan::write_file;
use kermanich_proto::secrets::Hidden;
use std::{
    collections::BTreeMap,
    fs, io,
    io::{Read, Write},
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::Mutex,
};

/// Files of the keys, in the data folder of the agent.
pub const IDENTITY: &str = "tls.key";
pub const ENVELOPES: &str = "node.key";
pub const TUNNEL: &str = "tunnel.key";
pub const ALL: [&str; 3] = [IDENTITY, ENVELOPES, TUNNEL];
const SEALED: &str = ".cred";

pub trait Sealer {
    /// Why nothing can be sealed here, if so.
    fn missing(&self) -> Option<String>;
    fn seal(&self, name: &str, plain: &Hidden) -> Result<Vec<u8>, String>;
    fn open(&self, name: &str, sealed: &[u8]) -> Result<Hidden, String>;
}

/// `systemd-creds` with the key of the TPM only: the host key in `/var/lib/systemd` lies on the same
/// disk, and would be one more thing that can be lost.
///
/// Not bound to what the machine has booted (PCRs). Any Debian installer starts with the same certificates
/// as the system on the disk, so PCR 7 alone would stop no thief of the whole machine, while an update of
/// the firmware would lock the node out.
///
/// `systemd-creds` puts our keys below a parent that is subject to the TPM's guard against guessing (systemd
/// v257.13, `tpm2_get_legacy_template`: no `noDA`). A TPM that was in use for such a key and then lost its
/// power counts that as a wrong guess, and after some of them, 3 to 32, it opens nothing for minutes or hours.
/// So it is told after each use that we are done (`rest`).
pub struct Tpm;
const DEVICE: &str = "/dev/tpmrm0";
/// `TPM2_Shutdown(TPM_SU_CLEAR)`: TPM 2.0 Library, part 3, section 9.4. Later commands work as before.
const REST: [u8; 12] = [0x80, 0x01, 0, 0, 0, 12, 0, 0, 0x01, 0x45, 0, 0];
fn rest() -> io::Result<()> {
    let mut f = fs::File::options().read(true).write(true).open(DEVICE)?;
    f.write_all(&REST)?;
    let mut answer = [0u8; 64];
    let n = f.read(&mut answer)?;
    match answer.get(6..10) {
        Some([0, 0, 0, 0]) if n >= 10 => Ok(()),
        code => Err(io::Error::other(format!("TPM2_Shutdown answers {code:02x?}"))),
    }
}
/// What systemd says (`ENOLCK`) when the TPM is locked after wrong guesses.
const GUESSED: &str = "No locks available";
impl Sealer for Tpm {
    fn missing(&self) -> Option<String> {
        if !Path::new(DEVICE).exists() {
            return Some(format!("no TPM: {DEVICE} does not exist"));
        }
        let found = Command::new("systemd-creds").arg("--version").stdout(Stdio::null()).status();
        match found {
            Ok(s) if s.success() => None,
            _ => Some("systemd-creds cannot be run".into()),
        }
    }
    fn seal(&self, name: &str, plain: &Hidden) -> Result<Vec<u8>, String> {
        let name = format!("--name={name}");
        let args = ["encrypt", "--with-key=tpm2", "--tpm2-pcrs=", "--tpm2-public-key=", &name, "-", "-"];
        creds(&args, plain.reveal()).map(|h| h.reveal().to_vec())
    }
    fn open(&self, name: &str, sealed: &[u8]) -> Result<Hidden, String> {
        creds(&["decrypt", &format!("--name={name}"), "-", "-"], sealed)
    }
}
fn creds(args: &[&str], input: &[u8]) -> Result<Hidden, String> {
    let mut c = Command::new("systemd-creds")
        .args(args)
        .env("LC_ALL", "C")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("cannot run systemd-creds: {e}"))?;
    let mut stdin = c.stdin.take().expect("piped");
    let written = stdin.write_all(input);
    drop(stdin);
    let o = c.wait_with_output();
    if let Err(e) = rest() {
        log!("the TPM may count the next power cut as a wrong guess: {e}");
    }
    let o = o.map_err(|e| e.to_string())?;
    let out = Hidden::new(o.stdout);
    if o.status.success() && written.is_ok() {
        return Ok(out);
    }
    let why = String::from_utf8_lossy(&o.stderr);
    Err(format!("systemd-creds {}: {}", args[0], why.lines().last().unwrap_or("failed").trim()))
}

/// The key in this file, as `node.yaml` says how to keep it. One that was opened stays in memory: it is needed
/// for every connection, and a TPM that fails later must not take it away. Unit tests never touch a real TPM.
pub fn key(file: &Path, make: impl FnOnce() -> Result<Vec<u8>, String>) -> Result<Hidden, String> {
    if cfg!(test) {
        return keep(file, &Tpm, false, make);
    }
    static OPEN: Mutex<BTreeMap<PathBuf, Hidden>> = Mutex::new(BTreeMap::new());
    let mut open = OPEN.lock().unwrap();
    if let Some(k) = open.get(file) {
        return Ok(k.clone());
    }
    let k = keep(file, &Tpm, crate::settings::tpm()?, make)?;
    open.insert(file.to_owned(), k.clone());
    Ok(k)
}
/// Whether there is a key, open or sealed.
pub fn exists(file: &Path) -> bool {
    file.exists() || sealed_file(file).exists()
}
/// Seals the keys that are still plain files, if a TPM can. `node::register_and_seal` says when.
pub fn seal_all(data: &Path) {
    match crate::settings::tpm() {
        Ok(true) => ALL.iter().for_each(|f| seal_plain(&data.join(f), &Tpm)),
        Ok(false) => {}
        Err(e) => log!("the keys of this node stay as they are: {e}"),
    }
}
fn seal_plain(file: &Path, s: &dyn Sealer) {
    let (at, name) = (sealed_file(file), name(file));
    let Ok(key) = fs::read(file).map(Hidden::new) else { return };
    match fs::read(&at) {
        // It broke off after the sealed file was written.
        Ok(b) => {
            if s.open(&name, &b).is_ok_and(|k| k.reveal() == key.reveal()) {
                remove(file);
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            let r = s.missing().map_or_else(|| seal(s, file, &at, &name, &key), Err);
            if let Err(why) = r {
                log!("{}: stays a plain file: {why}", file.display());
            }
        }
        Err(e) => log!("cannot read {}: {e}", at.display()),
    }
}
/// The first key in this folder that is here and does not open, and why.
pub fn locked(data: &Path) -> Option<String> {
    let made = || Err("it is not here".to_owned());
    let here = |f: &&str| data.join(f).exists() || sealed_file(&data.join(f)).exists();
    ALL.into_iter().filter(here).find_map(|f| key(&data.join(f), made).err())
}
/// Moves the keys of `from` to `to`, and those that were there before into `old`. If it breaks off, the
/// next call finishes it. At no moment is a key missing, because then the agent would make another one.
pub fn swap(from: &Path, to: &Path, old: &Path) -> io::Result<()> {
    fs::create_dir_all(old)?;
    for f in ALL {
        let forms = [f.to_owned(), format!("{f}{SEALED}")];
        if let Some(new) = forms.iter().find(|x| from.join(x).exists()) {
            for x in forms.iter().filter(|x| to.join(x).exists() && !old.join(x).exists()) {
                fs::hard_link(to.join(x), old.join(x))?;
            }
            fs::File::open(old)?.sync_all()?;
            fs::rename(from.join(new), to.join(new))?;
        }
        // A plain and a sealed one now, if the form has changed. The old one is the file that `old` has too.
        let file = |p: PathBuf| fs::metadata(p).ok().map(|m| m.ino());
        if forms.iter().all(|x| to.join(x).exists()) {
            for x in forms.iter().filter(|x| file(to.join(x)) == file(old.join(x))) {
                fs::remove_file(to.join(x))?;
            }
        }
        fs::File::open(to)?.sync_all()?;
    }
    Ok(())
}
/// 32 random bytes.
pub fn random() -> Result<Vec<u8>, String> {
    let mut b = vec![0u8; 32];
    getrandom::fill(&mut b).map_err(|e| e.to_string())?;
    Ok(b)
}

fn sealed_file(plain: &Path) -> PathBuf {
    let mut n = plain.as_os_str().to_owned();
    n.push(SEALED);
    n.into()
}
fn name(plain: &Path) -> String {
    format!("kermanich-node.{}", plain.file_name().map(|n| n.to_string_lossy()).unwrap_or_default())
}

/// The key in `file`, or a new one from `make` on the very first start, sealed if that is `wanted` and a TPM
/// can do it. Not `wanted`: a sealed one goes back into a plain file, so that a person can change the
/// mainboard without losing the keys. A plain one stays as it is until `seal_plain`.
pub fn keep(
    file: &Path,
    s: &dyn Sealer,
    wanted: bool,
    make: impl FnOnce() -> Result<Vec<u8>, String>,
) -> Result<Hidden, String> {
    let (sealed_at, name) = (sealed_file(file), name(file));
    let plain = match fs::read(file) {
        Ok(b) => Some(Hidden::new(b)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => None,
        Err(e) => return Err(format!("cannot read {}: {e}", file.display())),
    };
    let write = |k: &Hidden| {
        write_file(file, k.reveal(), 0o600).map_err(|e| format!("cannot write {}: {e}", file.display()))
    };
    match fs::read(&sealed_at) {
        Ok(sealed) => match (s.open(&name, &sealed), plain) {
            (Ok(k), _) if !wanted => {
                write(&k)?;
                remove(&sealed_at);
                log!("{}: is a plain file again, because node.yaml says `tpm: off`", file.display());
                Ok(k)
            }
            (Ok(k), _) => Ok(k),
            (Err(e), Some(p)) => {
                log!(
                    "{}: the TPM does not open it ({e}). The plain key beside it is used",
                    sealed_at.display()
                );
                Ok(p)
            }
            (Err(e), None) if e.contains(GUESSED) => Err(format!(
                "{} does not open now: the TPM of this machine takes power cuts for guesses and refuses \
                 everything for a while. It opens by itself, within minutes or hours. The key is not lost: do \
                 not make new ones",
                sealed_at.display()
            )),
            (Err(e), None) => Err(format!(
                "{} does not open with the TPM of this machine: {e}. If the TPM was cleared or the mainboard \
                 changed: kermanich-node new-keys",
                sealed_at.display()
            )),
        },
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            if let Some(p) = plain {
                return Ok(p);
            }
            let key = Hidden::new(make()?);
            if wanted {
                match s.missing() {
                    None => match seal(s, file, &sealed_at, &name, &key) {
                        Ok(()) => return Ok(key),
                        Err(e) => log!("{}: stays a plain file: {e}", file.display()),
                    },
                    Some(why) => log!("{}: is a plain file: {why}", file.display()),
                }
            }
            write(&key).map(|()| key)
        }
        Err(e) => Err(format!("cannot read {}: {e}", sealed_at.display())),
    }
}
/// Writes the sealed file, checks that it opens to the same key, then removes the plain one.
fn seal(s: &dyn Sealer, file: &Path, at: &Path, name: &str, key: &Hidden) -> Result<(), String> {
    let sealed = s.seal(name, key)?;
    if s.open(name, &sealed)?.reveal() != key.reveal() {
        return Err("the TPM gave back another key".into());
    }
    write_file(at, &sealed, 0o600).map_err(|e| format!("{}: {e}", at.display()))?;
    remove(file);
    log!("{}: sealed by the TPM", file.display());
    Ok(())
}
/// Removes the plain file. Its bytes may stay on the disk until they are overwritten.
fn remove(file: &Path) {
    match fs::remove_file(file) {
        Ok(()) => {
            if let Some(d) = file.parent().and_then(|d| fs::File::open(d).ok()) {
                let _ = d.sync_all();
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => log!("{}: cannot remove the plain key: {e}", file.display()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    /// Seals by putting a number of the chip in front. Another chip does not open it.
    struct Fake {
        chip: u8,
        here: bool,
        broken: Cell<bool>,
    }
    impl Sealer for Fake {
        fn missing(&self) -> Option<String> {
            (!self.here).then(|| "no TPM".into())
        }
        fn seal(&self, _: &str, plain: &Hidden) -> Result<Vec<u8>, String> {
            if self.broken.get() {
                return Err("broken".into());
            }
            Ok([&[self.chip], plain.reveal()].concat())
        }
        fn open(&self, _: &str, sealed: &[u8]) -> Result<Hidden, String> {
            match sealed.split_first() {
                Some((c, rest)) if *c == self.chip && self.here => Ok(Hidden::new(rest.to_vec())),
                _ => Err("another TPM".into()),
            }
        }
    }
    fn chip(n: u8) -> Fake {
        Fake { chip: n, here: true, broken: Cell::new(false) }
    }
    fn dir(n: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("kerm-vault-{n}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }
    fn new() -> Result<Vec<u8>, String> {
        Ok(b"fresh".to_vec())
    }
    fn never() -> Result<Vec<u8>, String> {
        panic!("a key that is here is never made again")
    }

    #[test]
    fn a_new_key_is_sealed_and_never_plain() {
        let d = dir("new");
        let f = d.join("node.key");
        assert_eq!(keep(&f, &chip(1), true, new).unwrap().reveal(), b"fresh");
        assert!(!f.exists() && sealed_file(&f).exists());
        assert_eq!(keep(&f, &chip(1), true, never).unwrap().reveal(), b"fresh");
        // Another machine's TPM, or none: an error, and the sealed key stays as it is.
        let before = fs::read(sealed_file(&f)).unwrap();
        let gone = Fake { here: false, ..chip(1) };
        for (s, wanted) in [(&chip(2), true), (&chip(2), false), (&gone, true), (&gone, false)] {
            assert!(keep(&f, s, wanted, never).unwrap_err().contains("new-keys"));
        }
        assert_eq!(fs::read(sealed_file(&f)).unwrap(), before);
        assert!(!f.exists());
        // Before the mainboard is changed.
        assert_eq!(keep(&f, &chip(1), false, never).unwrap().reveal(), b"fresh");
        assert!(f.exists() && !sealed_file(&f).exists());
        assert_eq!(keep(&f, &chip(2), true, never).unwrap().reveal(), b"fresh");
        fs::remove_dir_all(d).unwrap();
    }
    #[test]
    fn a_locked_tpm_is_no_reason_for_new_keys() {
        struct Locked;
        impl Sealer for Locked {
            fn missing(&self) -> Option<String> {
                None
            }
            fn seal(&self, _: &str, _: &Hidden) -> Result<Vec<u8>, String> {
                Err("State not recoverable".into())
            }
            fn open(&self, _: &str, _: &[u8]) -> Result<Hidden, String> {
                Err(format!("Failed to unseal secret using TPM2: {GUESSED}"))
            }
        }
        let d = dir("locked");
        let f = d.join("node.key");
        keep(&f, &chip(1), true, new).unwrap();
        let e = keep(&f, &Locked, true, never).unwrap_err();
        assert!(e.contains("by itself") && !e.contains("new-keys"), "{e}");
        assert_eq!(keep(&f, &chip(1), true, never).unwrap().reveal(), b"fresh");
        fs::remove_dir_all(d).unwrap();
    }
    #[test]
    fn a_plain_key_from_before_is_sealed_once_it_opens() {
        let d = dir("old");
        let f = d.join("tls.key");
        fs::write(&f, b"old").unwrap();
        let plain = || f.exists() && !sealed_file(&f).exists();
        // The release before may still come back.
        assert_eq!(keep(&f, &chip(1), true, never).unwrap().reveal(), b"old");
        assert!(plain());
        // Sealing fails: the plain key stays and is used.
        seal_plain(&f, &Fake { broken: Cell::new(true), ..chip(1) });
        seal_plain(&f, &Fake { here: false, ..chip(1) });
        assert!(plain());
        seal_plain(&f, &chip(1));
        assert!(!f.exists() && sealed_file(&f).exists());
        assert_eq!(keep(&f, &chip(1), true, never).unwrap().reveal(), b"old");
        fs::remove_dir_all(d).unwrap();
    }
    #[test]
    fn without_a_tpm_it_is_a_file_as_before() {
        let d = dir("none");
        let f = d.join("tunnel.key");
        let none = Fake { here: false, ..chip(1) };
        assert_eq!(keep(&f, &none, true, new).unwrap().reveal(), b"fresh");
        assert_eq!(fs::read(&f).unwrap(), b"fresh");
        assert_eq!(keep(&f, &none, true, never).unwrap().reveal(), b"fresh");
        assert_eq!(keep(&f, &chip(1), false, never).unwrap().reveal(), b"fresh");
        assert!(f.exists() && !sealed_file(&f).exists());
        fs::remove_dir_all(d).unwrap();
    }
    #[test]
    fn a_sealing_that_broke_off_is_finished() {
        let d = dir("half");
        let f = d.join("node.key");
        fs::write(&f, b"k").unwrap();
        fs::write(sealed_file(&f), chip(1).seal("", &Hidden::new(b"k".to_vec())).unwrap()).unwrap();
        assert_eq!(keep(&f, &chip(1), true, never).unwrap().reveal(), b"k");
        seal_plain(&f, &chip(1));
        assert!(!f.exists() && sealed_file(&f).exists());
        // Both there, and the TPM does not open its file: the plain key works on.
        fs::write(&f, b"k").unwrap();
        assert_eq!(keep(&f, &chip(2), true, never).unwrap().reveal(), b"k");
        seal_plain(&f, &chip(2));
        assert!(f.exists());
        fs::remove_dir_all(d).unwrap();
    }
    /// Stopped after any step, there is always a key, and the next call finishes the work.
    #[test]
    fn new_keys_take_the_place_of_the_old_ones() {
        for (was, is) in [(".cred", ".cred"), ("", ".cred"), (".cred", ""), ("", "")] {
            let d = dir("swap");
            let (from, old) = (d.join("new"), d.join("old"));
            fs::create_dir_all(&from).unwrap();
            for f in ALL {
                fs::write(d.join(format!("{f}{was}")), format!("old {f}")).unwrap();
                fs::write(from.join(format!("{f}{is}")), format!("new {f}")).unwrap();
            }
            // As if it had broken off after the first rename: the old form is still there.
            fs::create_dir_all(&old).unwrap();
            fs::hard_link(d.join(format!("tls.key{was}")), old.join(format!("tls.key{was}"))).unwrap();
            fs::rename(from.join(format!("tls.key{is}")), d.join(format!("tls.key{is}"))).unwrap();
            swap(&from, &d, &old).unwrap();
            swap(&from, &d, &old).unwrap();
            for f in ALL {
                let text = |at: &Path, x: &str| fs::read_to_string(at.join(format!("{f}{x}"))).unwrap();
                assert_eq!((text(&d, is), text(&old, was)), (format!("new {f}"), format!("old {f}")));
                assert!(was == is || !d.join(format!("{f}{was}")).exists());
            }
            fs::remove_dir_all(d).unwrap();
        }
    }
}
