//! Certificates and tokens that name a copy's workload. The private key is made here and is only ever in memory:
//! here and in the copy's folder, which is never swapped.
//!
//! A program sees `tls.crt`, `tls.key` and `ca.crt` in `/run/identity`. All three change in one step, as
//! in Kubernetes `1218fe6f`, `pkg/volume/util/atomic_writer.go`: they lead through one link, and the
//! link is replaced. Different: no file is written for each change, only for a new certificate.
//!
//! A token is one file beside them, for one audience, and is replaced by a new file of the same name. How long
//! it lives is read from the token itself. As there, `pkg/kubelet/token/token_manager.go` (`requiresRefresh`):
//! renewed early, with some chance in the time, and the old one is used while there is no new one. Different:
//! at half of its life and not at 80 %, and no copy waits for a renewal.
use crate::{log, node::Node, sys};
use kermanich_model::Id;
use kermanich_proto::{
    node::{Assignment, Late, TokenFile},
    secrets::{Certificate, Hidden, Reply, Request, Token},
    wire,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
use std::{
    collections::BTreeMap,
    fs, io,
    os::unix::fs::{MetadataExt, PermissionsExt, symlink},
    path::Path,
    sync::{Arc, Mutex},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

pub const INSIDE: &str = "/run/identity";
const NOW: &str = "..now";
const FILES: [&str; 3] = ["tls.crt", "tls.key", "ca.crt"];

/// Further apart, the clock here or that of the courier is wrong, and nobody could rely on a life.
const CLOCKS: u64 = 300_000;

#[derive(Clone)]
pub struct Issued {
    pub cert: Certificate,
    key: Hidden,
}
/// What one copy gets.
#[derive(Clone, Default)]
pub struct Papers {
    pub issued: Option<Issued>,
    /// By file.
    tokens: BTreeMap<String, Token>,
}
/// What was said, when it is tried again, and until when the old one works.
type Failed = (String, u64, u64);
/// What was issued, until the copy is built. After that its folder has it.
#[derive(Default)]
pub struct Identity {
    ready: Mutex<BTreeMap<Id, Papers>>,
    /// Of copies whose last renewal failed: what was said, so that it is not said each time, and until when the old
    /// one works.
    failed: Mutex<BTreeMap<Id, (String, u64)>>,
    /// The same for tokens, with the time of the next attempt before the last one.
    tokens: Mutex<BTreeMap<(Id, String), Failed>>,
}

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_millis() as u64)
}
/// Half of its life, a little earlier by chance, so that a thousand copies that started together do not
/// ask together. The chance comes from the copy's ID and is the same after a restart.
fn renew_at(copy: &Id, from: u64, until: u64) -> u64 {
    let life = until.saturating_sub(from);
    let chance = copy.to_string().bytes().fold(7u64, |n, b| n.wrapping_mul(31).wrapping_add(b.into())) % 100;
    from + life / 2 - life / 10 * chance / 100
}

fn check(c: &Certificate, key: &[u8]) -> Result<(), String> {
    let chain: Result<Vec<_>, _> = CertificateDer::pem_slice_iter(c.chain.as_bytes()).collect();
    let chain = chain.map_err(|_| "the certificate is not readable")?;
    let authorities = CertificateDer::pem_slice_iter(c.ca.as_bytes()).filter(Result::is_ok).count();
    if chain.is_empty() || authorities == 0 {
        return Err("the courier sent no certificate or no authority".into());
    }
    let key = PrivateKeyDer::from_pem_slice(key).map_err(|_| "our own key is not readable")?;
    let key = rustls::crypto::ring::sign::any_supported_type(&key).map_err(|e| e.to_string())?;
    let both = rustls::sign::CertifiedKey::new(chain, key);
    both.keys_match().map_err(|_| "the certificate is for another key".to_owned())?;
    if c.until <= now() || c.until <= c.from {
        return Err("the certificate has ended already. Are the clocks right?".into());
    }
    Ok(())
}

/// On a machine without a core there is no courier beside it (found by e2e/protect/closed.sh).
async fn courier(n: &Node, q: &Request) -> Result<Reply, String> {
    let at = n.s.courier();
    match tokio::time::timeout(Duration::from_secs(20), wire::call(&at, q)).await {
        Ok(r) => r.map_err(|f| f.text),
        Err(_) => Err("the courier did not answer within 20 s".into()),
    }
}

impl Issued {
    async fn ask(n: &Node, copy: &Id) -> Result<Issued, String> {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).map_err(|e| e.to_string())?;
        let mut p = rcgen::CertificateParams::default();
        // The courier decides on the name.
        p.distinguished_name = rcgen::DistinguishedName::new();
        let csr = p.serialize_request(&key).map_err(|e| e.to_string())?.der().to_vec();
        let q = Request::Certificate { copy: copy.clone(), node: n.s.node.clone(), csr };
        let Reply::Certificate(cert) = courier(n, &q).await? else {
            return Err("the courier gave another kind of answer".into());
        };
        let key = Hidden::new(key.serialize_pem().into_bytes());
        check(&cert, key.reveal())?;
        Ok(Issued { cert, key })
    }
    /// Writes a new set beside the one in use and changes over in one step.
    pub fn write(&self, dir: &Path, owner: (u32, u32)) -> io::Result<()> {
        let set = format!("..{}", self.cert.until);
        let at = dir.join(&set);
        let _ = fs::remove_dir_all(&at);
        fs::create_dir_all(&at)?;
        let parts = [self.cert.chain.as_bytes(), self.key.reveal(), self.cert.ca.as_bytes()];
        for (name, bytes) in FILES.iter().zip(parts) {
            let f = at.join(name);
            fs::write(&f, bytes)?;
            fs::set_permissions(&f, fs::Permissions::from_mode(0o400))?;
            sys::chown(&f, owner.0, owner.1)?;
            let link = dir.join(name);
            if link.symlink_metadata().is_err() {
                symlink(format!("{NOW}/{name}"), link)?;
            }
        }
        fs::write(at.join("life"), format!("{} {}", self.cert.from, self.cert.until))?;
        for d in [dir, &at] {
            fs::set_permissions(d, fs::Permissions::from_mode(0o755))?;
        }
        let old = fs::read_link(dir.join(NOW)).ok();
        let new = dir.join("..new");
        let _ = fs::remove_file(&new);
        symlink(&set, &new)?;
        fs::rename(&new, dir.join(NOW))?;
        // A program that is just reading the old set keeps its open files.
        if let Some(old) = old.filter(|o| o.as_os_str() != set.as_str()) {
            let _ = fs::remove_dir_all(dir.join(old));
        }
        Ok(())
    }
}
/// When a token begins and ends, by its own words. In milliseconds.
fn token_life(jwt: &[u8]) -> Option<(u64, u64)> {
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    let claims = jwt.split(|b| *b == b'.').nth(1)?;
    let claims: serde_json::Value = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(claims).ok()?).ok()?;
    let at = |k: &str| claims[k].as_u64()?.checked_mul(1000);
    at("iat").zip(at("exp")).filter(|(from, until)| from < until)
}
async fn ask_token(n: &Node, copy: &Id, audience: &str) -> Result<Token, String> {
    let q = Request::Token { copy: copy.clone(), node: n.s.node.clone(), audience: audience.into() };
    let Reply::Token(t) = courier(n, &q).await? else {
        return Err("the courier gave another kind of answer".into());
    };
    let (from, until) = token_life(t.jwt.reveal()).ok_or("the courier sent a token that cannot be read")?;
    if from.abs_diff(now()) > CLOCKS || until <= now() {
        return Err("the clock of this machine and that of the courier are more than 5 minutes apart".into());
    }
    Ok(t)
}
/// Replaces the file in one step. A program that is just reading the old one keeps it.
fn write_token(dir: &Path, file: &str, t: &Token, owner: (u32, u32)) -> io::Result<()> {
    fs::create_dir_all(dir)?;
    fs::set_permissions(dir, fs::Permissions::from_mode(0o755))?;
    let new = dir.join(format!("..new-{file}"));
    let _ = fs::remove_file(&new);
    fs::write(&new, t.jwt.reveal())?;
    fs::set_permissions(&new, fs::Permissions::from_mode(0o400))?;
    sys::chown(&new, owner.0, owner.1)?;
    fs::rename(new, dir.join(file))
}
impl Papers {
    pub fn complete(&self, a: &Assignment) -> bool {
        (!a.certificate || self.issued.is_some())
            && a.tokens.iter().all(|t| self.tokens.contains_key(&t.file))
    }
    pub fn none(&self) -> bool {
        self.issued.is_none() && self.tokens.is_empty()
    }
    pub fn write(&self, dir: &Path, owner: (u32, u32)) -> io::Result<()> {
        if let Some(i) = &self.issued {
            i.write(dir, owner)?;
        }
        self.tokens.iter().try_for_each(|(file, t)| write_token(dir, file, t, owner))
    }
}
fn life(dir: &Path) -> Option<(u64, u64)> {
    let t = fs::read_to_string(dir.join(NOW).join("life")).ok()?;
    let (a, b) = t.split_once(' ')?;
    Some((a.parse().ok()?, b.parse().ok()?))
}

impl Identity {
    /// Before a copy is built.
    pub async fn fetch(&self, n: &Node, a: &Assignment) -> Result<(), (&'static str, String)> {
        let copy = &a.copy;
        let fresh = |from, until| now() < renew_at(copy, from, until);
        // What is there after a failure is not asked for again.
        let mut p = self.ready.lock().unwrap().get(copy).cloned().unwrap_or_default();
        p.issued = p.issued.filter(|i| fresh(i.cert.from, i.cert.until));
        p.tokens.retain(|_, t| fresh(t.from, t.until));
        let mut all = async || {
            if a.certificate && p.issued.is_none() {
                p.issued = Some(Issued::ask(n, copy).await.map_err(|e| ("CertificateUnavailable", e))?);
            }
            for t in &a.tokens {
                if !p.tokens.contains_key(&t.file) {
                    let new = ask_token(n, copy, &t.audience).await.map_err(|e| ("TokenUnavailable", e))?;
                    p.tokens.insert(t.file.clone(), new);
                }
            }
            Ok(())
        };
        let done = all().await;
        self.ready.lock().unwrap().insert(copy.clone(), p);
        done
    }
    pub fn take(&self, copy: &Id) -> Papers {
        self.ready.lock().unwrap().remove(copy).unwrap_or_default()
    }
    async fn renew_token(&self, n: &Node, a: &Assignment, t: &TokenFile) {
        let folders = a.containers.iter().map(|c| n.sandbox(&a.copy).identity(&c.name));
        let there: Vec<_> = folders.filter(|d| d.join(&t.file).exists()).collect();
        let lives: Vec<_> =
            there.iter().map(|d| fs::read(d.join(&t.file)).ok().and_then(|b| token_life(&b))).collect();
        let late =
            lives.iter().any(|l| l.is_none_or(|(from, until)| now() >= renew_at(&a.copy, from, until)));
        let key = (a.copy.clone(), t.file.clone());
        let wait = self.tokens.lock().unwrap().get(&key).map_or(0, |f| f.1);
        // A clock that went back does not hold it up for longer than a minute.
        if there.is_empty() || !late || (now() < wait && wait - now() <= AGAIN) {
            return;
        }
        let write = |new: Token| {
            for d in &there {
                let m = fs::metadata(d.join(&t.file)).map_err(|e| e.to_string())?;
                write_token(d, &t.file, &new, (m.uid(), m.gid())).map_err(|e| e.to_string())?;
            }
            Ok::<_, String>(())
        };
        match ask_token(n, &a.copy, &t.audience).await.and_then(write) {
            Ok(()) => {
                if self.tokens.lock().unwrap().remove(&key).is_some() {
                    log!("copy {}: the token {} is renewed again", a.copy, t.file);
                }
            }
            Err(e) => {
                let until = lives.iter().flatten().map(|l| l.1).min().unwrap_or(0);
                let left = until.saturating_sub(now()) / 60_000;
                let old = self.tokens.lock().unwrap().insert(key, (e.clone(), now() + AGAIN, until));
                if old.is_none_or(|o| o.0 != e) {
                    log!(
                        "ALERT copy {}: no new token {} ({e}). The old one works for {left} more minutes",
                        a.copy,
                        t.file
                    );
                }
            }
        }
    }
    /// What is due and could not be renewed, for the core.
    pub fn late(&self) -> Vec<Late> {
        let failed = self.failed.lock().unwrap();
        let mut out: Vec<Late> = failed
            .iter()
            .map(|(copy, f)| Late { copy: copy.clone(), what: "certificate".into(), until: f.1 })
            .collect();
        let tokens = self.tokens.lock().unwrap();
        let one = |((copy, file), f): (&(Id, String), &(String, u64, u64))| Late {
            copy: copy.clone(),
            what: file.clone(),
            until: f.2,
        };
        out.extend(tokens.iter().map(one));
        out
    }
    /// Nothing is ever stopped because of a certificate. The old one stays until there is a new one.
    async fn renew(&self, n: &Node, a: &Assignment) {
        let folders = a.containers.iter().map(|c| n.sandbox(&a.copy).identity(&c.name));
        let there: Vec<_> = folders.filter(|d| d.join(NOW).exists()).collect();
        let known: Vec<_> = there.iter().map(|d| life(d)).collect();
        let late =
            known.iter().any(|l| l.is_none_or(|(from, until)| now() >= renew_at(&a.copy, from, until)));
        if there.is_empty() || !late {
            return;
        }
        let write = |i: Issued| {
            for d in &there {
                let m = fs::metadata(d.join(FILES[1])).map_err(|e| e.to_string())?;
                i.write(d, (m.uid(), m.gid())).map_err(|e| e.to_string())?;
            }
            Ok::<_, String>(())
        };
        match Issued::ask(n, &a.copy).await.and_then(write) {
            Ok(()) => {
                self.failed.lock().unwrap().remove(&a.copy);
                log!("copy {}: new certificate", a.copy);
            }
            Err(e) => {
                let until = known.iter().flatten().map(|l| l.1).min().unwrap_or(0);
                let left = until.saturating_sub(now()) / 60_000;
                let old = self.failed.lock().unwrap().insert(a.copy.clone(), (e.clone(), until));
                if old.is_none_or(|o| o.0 != e) {
                    log!(
                        "ALERT copy {}: no new certificate ({e}). The old one works for {left} more minutes",
                        a.copy
                    );
                }
            }
        }
    }
}
/// Between two attempts for one token. One lives 30 minutes longer when the first one fails.
const AGAIN: u64 = 60_000;

pub async fn keep_renewing(n: Arc<Node>) {
    loop {
        tokio::time::sleep(Duration::from_secs(5)).await;
        let all = n.assignments();
        for a in &all {
            if a.certificate {
                n.identity.renew(&n, a).await;
            }
            for t in &a.tokens {
                n.identity.renew_token(&n, a, t).await;
            }
        }
        let here = |copy: &Id| all.iter().any(|a| a.copy == *copy);
        n.identity.tokens.lock().unwrap().retain(|(copy, _), _| here(copy));
        n.identity.failed.lock().unwrap().retain(|copy, _| here(copy));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn issued(until: u64) -> Issued {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let cert = rcgen::CertificateParams::default().self_signed(&key).unwrap().pem();
        Issued {
            cert: Certificate { chain: cert.clone(), ca: cert, from: 0, until },
            key: Hidden::new(key.serialize_pem().into_bytes()),
        }
    }
    #[test]
    fn only_a_certificate_for_our_key() {
        let (a, b) = (issued(u64::MAX), issued(u64::MAX));
        assert_eq!(check(&a.cert, a.key.reveal()), Ok(()));
        assert!(check(&b.cert, a.key.reveal()).unwrap_err().contains("another key"));
        assert!(check(&issued(5).cert, b.key.reveal()).is_err());
        let old = issued(5);
        assert!(check(&old.cert, old.key.reveal()).unwrap_err().contains("ended"));
        let none = Certificate { ca: String::new(), ..a.cert.clone() };
        assert!(check(&none, a.key.reveal()).is_err());
    }
    #[test]
    fn half_of_its_life_and_not_all_at_once() {
        let at: std::collections::BTreeSet<u64> =
            (0..50).map(|n| renew_at(&Id::from_parts(1, n), 1000, 11_000)).collect();
        assert!(at.len() > 20 && *at.first().unwrap() >= 5_000 && *at.last().unwrap() <= 6_000, "{at:?}");
    }
    #[test]
    fn a_token_says_how_long_it_lives() {
        use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
        let jwt = |claims: &str| format!("e30.{}.c2ln", URL_SAFE_NO_PAD.encode(claims)).into_bytes();
        assert_eq!(token_life(&jwt(r#"{"iat":100,"exp":3700}"#)), Some((100_000, 3_700_000)));
        for bad in [r#"{"iat":100}"#, r#"{"iat":100,"exp":100}"#, r#"{"iat":"1","exp":9}"#, "", "[]"] {
            assert_eq!(token_life(&jwt(bad)), None, "{bad}");
        }
        assert_eq!((token_life(b""), token_life(b"a.b.c")), (None, None));
    }
    #[test]
    fn a_token_is_replaced_in_one_step() {
        let dir = std::env::temp_dir().join(format!("kerm-token-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let me = (rustix::process::getuid().as_raw(), rustix::process::getgid().as_raw());
        let token = |b: u8| Token { jwt: Hidden::new(vec![b; 900]), from: 0, until: 1 };
        write_token(&dir, "aws", &token(1), me).unwrap();
        let mut open = fs::File::open(dir.join("aws")).unwrap();
        // What an interrupted change left behind is in nobody's way.
        fs::write(dir.join("..new-aws"), "x").unwrap();
        write_token(&dir, "aws", &token(2), me).unwrap();
        let mut old = vec![];
        io::Read::read_to_end(&mut open, &mut old).unwrap();
        assert_eq!((old, fs::read(dir.join("aws")).unwrap()), (vec![1; 900], vec![2; 900]));
        assert_eq!(fs::metadata(dir.join("aws")).unwrap().mode() & 0o777, 0o400);
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 1);
        fs::remove_dir_all(dir).unwrap();
    }
    /// Reads without pause while the set changes: certificate and key always belong together.
    #[test]
    fn changes_in_one_step() {
        let dir = std::env::temp_dir().join(format!("kerm-identity-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let me = (rustix::process::getuid().as_raw(), rustix::process::getgid().as_raw());
        let sets: Vec<Issued> = (1..=4).map(|n| issued(u64::MAX - n)).collect();
        sets[0].write(&dir, me).unwrap();
        let end = std::sync::atomic::AtomicBool::new(false);
        let (saw, mut last) = (std::sync::atomic::AtomicUsize::new(0), 0);
        let seen = std::thread::scope(|s| {
            let reader = s.spawn(|| {
                let mut seen = std::collections::BTreeSet::new();
                while !end.load(std::sync::atomic::Ordering::Relaxed) {
                    // Through one look at the link, as a careful program does it.
                    let set = dir.join(fs::read_link(dir.join(NOW)).unwrap());
                    let both = fs::read_to_string(set.join(FILES[0]))
                        .and_then(|c| Ok((c, fs::read(set.join(FILES[1]))?)));
                    // The set was removed meanwhile: the program reads again.
                    let Ok((chain, key)) = both else { continue };
                    let cert = Certificate { ca: chain.clone(), chain, from: 0, until: u64::MAX };
                    assert_eq!(check(&cert, &key), Ok(()));
                    seen.insert(cert.chain);
                    saw.store(seen.len(), std::sync::atomic::Ordering::Relaxed);
                }
                seen.len()
            });
            // On a busy machine the reader gets its first turn late, so this goes on until it saw a change.
            let start = std::time::Instant::now();
            for n in 0.. {
                let enough = n >= 400 && saw.load(std::sync::atomic::Ordering::Relaxed) > 1;
                if enough || start.elapsed() > Duration::from_secs(20) {
                    break;
                }
                last = u64::MAX - 10 - n;
                // Each with an end of its own, as real ones: the folder is named after it and never used again.
                let mut one = sets[n as usize % 4].clone();
                one.cert.until = last;
                one.write(&dir, me).unwrap();
            }
            end.store(true, std::sync::atomic::Ordering::Relaxed);
            reader.join().unwrap()
        });
        assert!(seen > 1, "the reader saw changes");
        assert_eq!(life(&dir), Some((0, last)));
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 5, "old sets are removed");
        fs::remove_dir_all(dir).unwrap();
    }
}
