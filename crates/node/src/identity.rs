//! Certificates that name a copy's workload. The private key is made here and is only ever in memory:
//! here and in the copy's folder, which is never swapped.
//!
//! A program sees `tls.crt`, `tls.key` and `ca.crt` in `/run/identity`. All three change in one step, as
//! in Kubernetes `1218fe6f`, `pkg/volume/util/atomic_writer.go`: they lead through one link, and the
//! link is replaced. Different: no file is written for each change, only for a new certificate.
use crate::{log, node::Node, sys};
use kermanich_model::Id;
use kermanich_proto::{
    node::Assignment,
    secrets::{Certificate, Hidden, Reply, Request},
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

#[derive(Clone)]
pub struct Issued {
    pub cert: Certificate,
    key: Hidden,
}
/// What was issued, until the copy is built. After that its folder has it.
#[derive(Default)]
pub struct Identity {
    ready: Mutex<BTreeMap<Id, Issued>>,
    /// Of copies whose last renewal failed: what was said, so that it is not said each time.
    failed: Mutex<BTreeMap<Id, String>>,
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

impl Issued {
    async fn ask(n: &Node, copy: &Id) -> Result<Issued, String> {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).map_err(|e| e.to_string())?;
        let mut p = rcgen::CertificateParams::default();
        // The courier decides on the name.
        p.distinguished_name = rcgen::DistinguishedName::new();
        let csr = p.serialize_request(&key).map_err(|e| e.to_string())?.der().to_vec();
        let q = Request::Certificate { copy: copy.clone(), node: n.s.node.clone(), csr };
        // On a machine without a core there is none beside it (found by e2e/protect/closed.sh).
        let courier = n.s.courier();
        let ask = wire::call(&courier, &q);
        let cert = match tokio::time::timeout(Duration::from_secs(20), ask).await {
            Ok(Ok(Reply::Certificate(c))) => c,
            Ok(Ok(_)) => return Err("the courier gave another kind of answer".into()),
            Ok(Err(f)) => return Err(f.text),
            Err(_) => return Err("the courier did not answer within 20 s".into()),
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
fn life(dir: &Path) -> Option<(u64, u64)> {
    let t = fs::read_to_string(dir.join(NOW).join("life")).ok()?;
    let (a, b) = t.split_once(' ')?;
    Some((a.parse().ok()?, b.parse().ok()?))
}

impl Identity {
    /// Before a copy is built.
    pub async fn fetch(&self, n: &Node, copy: &Id) -> Result<(), String> {
        let fresh = |i: &Issued| now() < renew_at(copy, i.cert.from, i.cert.until);
        if self.ready.lock().unwrap().get(copy).is_some_and(fresh) {
            return Ok(());
        }
        let i = Issued::ask(n, copy).await?;
        self.ready.lock().unwrap().insert(copy.clone(), i);
        Ok(())
    }
    pub fn take(&self, copy: &Id) -> Option<Issued> {
        self.ready.lock().unwrap().remove(copy)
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
                let old = self.failed.lock().unwrap().insert(a.copy.clone(), e.clone());
                if old.as_ref() != Some(&e) {
                    log!(
                        "ALERT copy {}: no new certificate ({e}). The old one works for {left} more minutes",
                        a.copy
                    );
                }
            }
        }
    }
}
pub async fn keep_renewing(n: Arc<Node>) {
    loop {
        tokio::time::sleep(Duration::from_secs(5)).await;
        for a in n.assignments().iter().filter(|a| a.certificate) {
            n.identity.renew(&n, a).await;
        }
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
    /// Reads without pause while the set changes: certificate and key always belong together.
    #[test]
    fn changes_in_one_step() {
        let dir = std::env::temp_dir().join(format!("kerm-identity-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let me = (rustix::process::getuid().as_raw(), rustix::process::getgid().as_raw());
        let sets: Vec<Issued> = (1..=4).map(|n| issued(u64::MAX - n)).collect();
        sets[0].write(&dir, me).unwrap();
        let end = std::sync::atomic::AtomicBool::new(false);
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
                }
                seen.len()
            });
            for n in 0..400 {
                sets[n % 4].write(&dir, me).unwrap();
            }
            end.store(true, std::sync::atomic::Ordering::Relaxed);
            reader.join().unwrap()
        });
        assert!(seen > 1, "the reader saw changes");
        assert_eq!(life(&dir), Some((0, u64::MAX - 4)));
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 5, "old sets are removed");
        fs::remove_dir_all(dir).unwrap();
    }
}
