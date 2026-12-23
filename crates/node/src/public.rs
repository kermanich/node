//! Certificates that a public authority has signed. The core sends the chain with the routes. The key comes
//! from the courier in an envelope for this machine, like any secret, and is kept so that the proxy can start
//! again while nobody else is there.
use crate::{
    log,
    secrets::{Secrets, find},
    unpack::hex,
};
use kermanich_hold::plan::write_file;
use kermanich_model::Id;
use kermanich_proto::{
    node::{Edge, EdgeCertificate},
    secrets::CERTIFICATE_KEY,
};
use sha2::{Digest, Sha256};
use std::{collections::BTreeMap, fs, io, path::Path, time::Duration};

const PREFIX: &str = "public-";

/// Version of each certificate of this name whose key and chain are here.
fn here(keep: &Path, name: &Id) -> Vec<u64> {
    let start = format!("{PREFIX}{name}-");
    let all = fs::read_dir(keep).into_iter().flatten().flatten();
    let all =
        all.filter_map(|f| f.file_name().to_str()?.strip_prefix(&start)?.strip_suffix(".key")?.parse().ok());
    // The key is written last.
    let mut all: Vec<u64> = all.collect();
    all.sort();
    all
}
async fn get(keep: &Path, s: &Secrets, c: &EdgeCertificate) -> Result<(), String> {
    let id = &c.what.secret;
    let sealed = tokio::time::timeout(Duration::from_secs(20), s.fetch(id));
    let sealed = sealed.await.map_err(|_| "the courier did not answer in time")??;
    let opened = s.open(id, &sealed)?;
    let key = find(&opened, &c.what, CERTIFICATE_KEY).ok_or("the envelope has no key for this version")?;
    let file = |end: &str| keep.join(format!("{PREFIX}{id}-{}.{end}", c.what.version));
    let failed = |e: io::Error| e.to_string();
    write_file(&file("crt"), c.chain.as_bytes(), 0o600).map_err(failed)?;
    write_file(&file("key"), key.reveal(), 0o600).map_err(failed)
}
/// Fetches what is missing. What cannot be had is said and tried again with the next look.
pub async fn gather(keep: &Path, e: &Edge, s: &Secrets) {
    let mut names: BTreeMap<&Id, u64> = BTreeMap::new();
    for c in e.hosts.iter().flat_map(|h| &h.certificates) {
        names.insert(&c.what.secret, c.what.version);
        if here(keep, &c.what.secret).contains(&c.what.version) {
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
            (Some(w), Some(v)) => v != w && Id::parse(id).is_some_and(|id| here(keep, &id).contains(&w)),
            (Some(_), None) => false,
        };
        if old && let Err(e) = fs::remove_file(f.path()) {
            log!("proxy: {}: {e}", f.path().display());
        }
    }
}
/// Name for Envoy, chain and key: of this version, or of the newest that is here.
pub fn best(keep: &Path, c: &EdgeCertificate) -> Option<(String, Vec<u8>, Vec<u8>)> {
    let all = here(keep, &c.what.secret);
    let v = all.iter().find(|v| **v == c.what.version).or(all.last())?;
    let read = |end: &str| fs::read(keep.join(format!("{PREFIX}{}-{v}.{end}", c.what.secret))).ok();
    let (chain, key) = (read("crt")?, read("key")?);
    Some((format!("cert-{}", &hex(&Sha256::digest(&chain))[..16]), chain, key))
}

#[cfg(test)]
mod tests {
    use super::*;
    use kermanich_proto::{node::*, secrets::VersionRef};

    fn wants(version: u64) -> Edge {
        let id = Id::from_parts(1, 7);
        let what = VersionRef { namespace: Id::from_parts(1, 1), secret: id, version };
        let certificates =
            vec![EdgeCertificate { hosts: vec!["a.example".into()], what, chain: "new".into() }];
        let host = EdgeHost {
            route: "r".into(),
            hosts: vec!["a.example".into()],
            http: HttpMode::Redirect,
            rules: vec![],
            certificates,
        };
        Edge { revision: 1, http_port: 80, https_port: 443, hosts: vec![host], tracing: None, allow: None }
    }
    #[tokio::test]
    async fn the_old_one_stays_until_the_new_one_is_here() {
        let keep = std::env::temp_dir().join(format!("kerm-public-{}", std::process::id()));
        let _ = fs::remove_dir_all(&keep);
        fs::create_dir_all(&keep).unwrap();
        // Nobody listens there, so nothing can be fetched.
        let s = Secrets::new(&keep.join("node.key"), keep.join("none.sock"), "x", &Id::from_parts(1, 2));
        let id = Id::from_parts(1, 7);
        let put = |v: u64, end: &str, text: &str| {
            fs::write(keep.join(format!("{PREFIX}{id}-{v}.{end}")), text).unwrap();
        };
        let e = wants(3);
        let c = &e.hosts[0].certificates[0];
        assert!(best(&keep, c).is_none());
        put(2, "crt", "old");
        put(2, "key", "old key");
        // Only half of the new one: the program ended between the two.
        put(3, "crt", "new");
        gather(&keep, &e, &s).await;
        assert_eq!(best(&keep, c).unwrap().1, b"old");
        put(3, "key", "new key");
        gather(&keep, &e, &s).await;
        let (_, chain, key) = best(&keep, c).unwrap();
        assert_eq!((chain, key), (b"new".to_vec(), b"new key".to_vec()));
        assert_eq!(here(&keep, &id), [3]);
        // The name is no longer served.
        gather(&keep, &Edge { hosts: vec![], ..e }, &s).await;
        assert!(here(&keep, &id).is_empty() && keep.join("node.key").exists());
        fs::remove_dir_all(keep).unwrap();
    }
}
