//! Certificates that a public authority has signed. The core sends the chain with the routes. The key comes
//! from the courier in an envelope for this machine, like any secret, and is kept so that the proxy can start
//! again while nobody else is there.
use crate::{log, secrets::Secrets, unpack::hex};
use kermanich_hold::plan::write_file;
use kermanich_model::Id;
use kermanich_proto::{
    node::{Edge, EdgeCertificate},
    secrets::{CERTIFICATE_KEY, Hidden, Opened},
    wire,
};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs, io,
    path::{Path, PathBuf},
    time::Duration,
};

const PREFIX: &str = "public-";
/// The key as the courier gave it. Only the key of this machine opens it, so a stolen disk gives nobody a key.
const SEALED: &str = "sealed";

fn file(keep: &Path, name: &Id, version: u64, end: &str) -> PathBuf {
    keep.join(format!("{PREFIX}{name}-{version}.{end}"))
}
/// Versions of this name of which something with this ending is here, oldest first.
fn here(keep: &Path, name: &Id, end: &str) -> Vec<u64> {
    let (start, end) = (format!("{PREFIX}{name}-"), format!(".{end}"));
    let all = fs::read_dir(keep).into_iter().flatten().flatten();
    let all =
        all.filter_map(|f| f.file_name().to_str()?.strip_prefix(&start)?.strip_suffix(&end)?.parse().ok());
    let mut all: Vec<u64> = all.collect();
    all.sort();
    all
}
/// The key of this version, if it is here and opens.
fn key(keep: &Path, s: &Secrets, name: &Id, version: u64) -> Result<Hidden, String> {
    let sealed = fs::read(file(keep, name, version, SEALED)).map_err(|e| e.to_string())?;
    let sealed = wire::decode(&sealed).map_err(|_| "its envelope is damaged")?;
    of(s.open(name, &sealed)?, version)
}
fn of(o: Opened, version: u64) -> Result<Hidden, String> {
    let all = o.values.into_iter().find(|v| v.0.version == version).map(|v| v.1).unwrap_or_default();
    let key = all.into_iter().find(|k| k.0 == CERTIFICATE_KEY).map(|k| k.1);
    key.ok_or_else(|| "the envelope has no key for this version".into())
}
/// Everything that Envoy needs of this version.
fn whole(keep: &Path, s: &Secrets, name: &Id, version: u64) -> Option<(Vec<u8>, Vec<u8>)> {
    let chain = fs::read(file(keep, name, version, "crt")).ok()?;
    let key = match key(keep, s, name, version) {
        Ok(k) => k.reveal().to_vec(),
        // An earlier release left it as it is. It goes as soon as there is an envelope.
        Err(_) => fs::read(file(keep, name, version, "key")).ok()?,
    };
    Some((chain, key))
}
async fn get(keep: &Path, s: &Secrets, c: &EdgeCertificate) -> Result<(), String> {
    let (id, version) = (c.holder(), c.what.version);
    let sealed = tokio::time::timeout(Duration::from_secs(20), s.fetch(id));
    let sealed = sealed.await.map_err(|_| "the courier did not answer in time")??;
    of(s.open(id, &sealed)?, version)?;
    let failed = |e: io::Error| e.to_string();
    let bytes = wire::encode(&sealed).map_err(|e| e.to_string())?;
    // The envelope goes first and is written last: without it the version does not count.
    match fs::remove_file(file(keep, id, version, SEALED)) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e.to_string()),
        _ => {}
    }
    write_file(&file(keep, id, version, "crt"), c.chain.as_bytes(), 0o600).map_err(failed)?;
    write_file(&file(keep, id, version, SEALED), &bytes, 0o600).map_err(failed)?;
    match fs::remove_file(file(keep, id, version, "key")) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e.to_string()),
        _ => Ok(()),
    }
}
/// Fetches what is missing. What cannot be had is said and tried again with the next look.
pub async fn gather(keep: &Path, e: &Edge, s: &Secrets) {
    let mut names: BTreeMap<&Id, u64> = BTreeMap::new();
    for c in e.hosts.iter().flat_map(|h| &h.certificates) {
        names.insert(c.holder(), c.what.version);
        // The same number can be of another certificate: one that a person brought counts anew.
        let chain = fs::read(file(keep, c.holder(), c.what.version, "crt")).unwrap_or_default();
        if chain == c.chain.as_bytes() && key(keep, s, c.holder(), c.what.version).is_ok() {
            continue;
        }
        if let Err(why) = get(keep, s, c).await {
            log!("ALERT proxy: the certificate for {} cannot be used yet: {why}", c.hosts.join(", "));
        }
    }
    // Others go, but never the last one of a name that is still served.
    for f in fs::read_dir(keep).into_iter().flatten().flatten() {
        let name = f.file_name();
        let Some((id, rest)) =
            name.to_str().and_then(|n| n.strip_prefix(PREFIX)).and_then(|n| n.split_once('-'))
        else {
            continue;
        };
        let version: Option<u64> = rest.split('.').next().and_then(|n| n.parse().ok());
        let wanted = names.iter().find(|n| n.0.as_str() == id).map(|n| *n.1);
        let old = match (wanted, version) {
            (None, _) => true,
            (Some(w), Some(v)) => v != w && Id::parse(id).is_some_and(|id| key(keep, s, &id, w).is_ok()),
            (Some(_), None) => false,
        };
        // Left over when the program ended just after the envelope was written.
        let open = rest.ends_with(".key")
            && version.zip(Id::parse(id)).is_some_and(|(v, id)| key(keep, s, &id, v).is_ok());
        if (old || open)
            && let Err(e) = fs::remove_file(f.path())
        {
            log!("proxy: {}: {e}", f.path().display());
        }
    }
}
/// Name for Envoy, chain and key: of this version, or of the newest that is here.
pub fn best(keep: &Path, s: &Secrets, c: &EdgeCertificate) -> Option<(String, Vec<u8>, Vec<u8>)> {
    let name = c.holder();
    let others = here(keep, name, "crt").into_iter().rev().filter(|v| *v != c.what.version);
    let mut all = std::iter::once(c.what.version).chain(others);
    let (chain, key) = all.find_map(|v| whole(keep, s, name, v))?;
    Some((format!("cert-{}", &hex(&Sha256::digest(&chain))[..16]), chain, key))
}

#[cfg(test)]
mod tests {
    use super::*;
    use kermanich_proto::{node::*, secrets::VersionRef};

    fn wants(version: u64) -> Edge {
        let id = Id::from_parts(1, 7);
        let what = VersionRef { namespace: Id::from_parts(1, 1), secret: id, version };
        let certificates = vec![EdgeCertificate {
            hosts: vec!["a.example".into()],
            what,
            chain: "new".into(),
            holder: None,
        }];
        let host = EdgeHost {
            route: "r".into(),
            hosts: vec!["a.example".into()],
            http: HttpMode::Redirect,
            rules: vec![],
            certificates,
        };
        Edge {
            revision: 1,
            http_port: 80,
            https_port: 443,
            hosts: vec![host],
            tracing: None,
            ..Edge::default()
        }
    }
    #[tokio::test]
    async fn the_old_one_stays_until_the_new_one_is_here() {
        let keep = std::env::temp_dir().join(format!("kerm-public-{}", std::process::id()));
        let _ = fs::remove_dir_all(&keep);
        fs::create_dir_all(&keep).unwrap();
        // Nobody listens there, so nothing can be fetched.
        let s = Secrets::new(&keep.join("node.key"), keep.join("none.sock"), "x", &Id::from_parts(1, 2));
        let id = Id::from_parts(1, 7);
        let put = |v: u64, end: &str, text: &[u8]| fs::write(file(&keep, &id, v, end), text).unwrap();
        let envelope = |v: u64, text: &str| {
            let what = VersionRef { namespace: Id::from_parts(1, 1), secret: id.clone(), version: v };
            let key = (CERTIFICATE_KEY.to_owned(), Hidden::new(text.into()));
            wire::encode(&s.sealed_for_test(&id, &Opened { values: vec![(what, vec![key])] })).unwrap()
        };
        let e = wants(3);
        let c = &e.hosts[0].certificates[0];
        assert!(best(&keep, &s, c).is_none());
        // As the release before has left it.
        put(1, "crt", b"oldest");
        put(1, "key", b"open key");
        gather(&keep, &e, &s).await;
        assert_eq!(best(&keep, &s, c).unwrap().2, b"open key");
        put(2, "crt", b"old");
        put(2, SEALED, &envelope(2, "old key"));
        // Only half of the new one: the program ended between the two.
        put(3, "crt", b"new");
        gather(&keep, &e, &s).await;
        assert_eq!(best(&keep, &s, c).unwrap().1, b"old");
        // An envelope of another version, and one that is damaged.
        for wrong in [envelope(2, "old key"), b"nothing".to_vec()] {
            put(3, SEALED, &wrong);
            gather(&keep, &e, &s).await;
            assert_eq!(best(&keep, &s, c).unwrap().1, b"old");
        }
        put(3, SEALED, &envelope(3, "new key"));
        put(3, "key", b"left over");
        gather(&keep, &e, &s).await;
        let (_, chain, key) = best(&keep, &s, c).unwrap();
        assert_eq!((chain, key), (b"new".to_vec(), b"new key".to_vec()));
        assert_eq!((here(&keep, &id, "crt"), here(&keep, &id, SEALED)), (vec![3], vec![3]));
        assert!(here(&keep, &id, "key").is_empty(), "no key lies there as it is");
        // The name is no longer served.
        gather(&keep, &Edge { hosts: vec![], ..e }, &s).await;
        assert!(here(&keep, &id, "crt").is_empty() && here(&keep, &id, SEALED).is_empty());
        assert!(keep.join("node.key").exists());
        fs::remove_dir_all(keep).unwrap();
    }
}
