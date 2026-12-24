//! The node's key, envelopes from the courier, and opening them. Values exist only in memory and
//! on a `tmpfs` that is never swapped.
use hpke::{
    Deserializable, Kem as _, OpModeR, Serializable, aead::ChaCha20Poly1305, kdf::HkdfSha256,
    kem::X25519HkdfSha256 as Kem,
};
use kermanich_model::Id;
use kermanich_proto::{
    secrets::{Hidden, Opened, Reply, Request, Sealed, VersionRef},
    wire,
};
use std::{
    path::{Path, PathBuf},
    time::Duration,
};

const INFO: &[u8] = b"kermanich envelope 1";
/// How long a courier may be behind the core that leads.
const SOON: Duration = Duration::from_secs(5);

/// How the courier tells who asks: our key in TLS.
type Identity = Option<kermanich_proto::tls::PublicKey>;

pub struct Secrets {
    /// Private and public key, or why there is none. Only copies with secrets need it.
    key: Result<(<Kem as hpke::Kem>::PrivateKey, Vec<u8>), String>,
    courier: PathBuf,
    installation: String,
    node: Id,
    pub identity: Identity,
}

impl Secrets {
    /// Why the key of this node cannot be used.
    pub fn trouble(&self) -> Option<&String> {
        self.key.as_ref().err()
    }
    /// Reads the node's key, or makes it on the very first start. A key that cannot be read is never
    /// replaced: a new one could not open what is already here.
    pub fn new(file: &Path, courier: PathBuf, installation: &str, node: &Id) -> Secrets {
        let key = read_key(file);
        if let Err(e) = &key {
            crate::log!("no secret can be opened: {e}");
        }
        Secrets { key, courier, installation: installation.into(), node: node.clone(), identity: None }
    }
    /// Tells the courier our public key. Repeating it changes nothing.
    pub async fn register(&self) -> Result<(), String> {
        let public = self.key.as_ref().map_err(String::clone)?.1.clone();
        let q = Request::NodeKey { node: self.node.clone(), public, identity: self.identity };
        wire::call::<_, Reply>(&self.courier, &q).await.map(drop).map_err(|f| f.text)
    }
    pub async fn fetch(&self, copy: &Id) -> Result<Sealed, String> {
        self.ask(copy).await.map_err(|(_, text)| text)
    }
    /// The same for something that was ordered just now. The order comes from the core that leads, and the courier
    /// that answers can be the one of another member, which learns some moments later what belongs on this node.
    pub async fn fetch_new(&self, copy: &Id) -> Result<Sealed, String> {
        let end = tokio::time::Instant::now() + SOON;
        loop {
            match self.ask(copy).await {
                Err((true, _)) if tokio::time::Instant::now() < end => {
                    tokio::time::sleep(Duration::from_millis(250)).await;
                }
                r => return r.map_err(|(_, text)| text),
            }
        }
    }
    /// With `true`: the courier does not know yet that this copy belongs here.
    async fn ask(&self, copy: &Id) -> Result<Sealed, (bool, String)> {
        // The courier may have started after us, or from an empty disk.
        self.register().await.map_err(|e| (false, e))?;
        let q = Request::Envelope { copy: copy.clone(), node: self.node.clone() };
        match wire::call(&self.courier, &q).await.map_err(|f| (f.code == "NotAllowed", f.text))? {
            Reply::Envelope(s) => Ok(s),
            _ => Err((false, "the courier gave another kind of answer".into())),
        }
    }
    pub fn open(&self, copy: &Id, s: &Sealed) -> Result<Opened, String> {
        let bound: (String, Id, Id) =
            wire::decode(&s.bound_to).map_err(|_| "the envelope is bound to nothing readable")?;
        if bound != (self.installation.clone(), copy.clone(), self.node.clone()) {
            return Err("the envelope is for another copy or node".into());
        }
        let part = <Kem as hpke::Kem>::EncappedKey::from_bytes(&s.encapsulated)
            .map_err(|_| "the envelope is damaged")?;
        let plain = hpke::single_shot_open::<ChaCha20Poly1305, HkdfSha256, Kem>(
            &OpModeR::Base,
            &self.key.as_ref().map_err(String::clone)?.0,
            &part,
            INFO,
            &s.ciphertext,
            &s.bound_to,
        )
        .map_err(|_| "the envelope does not open with this node's key")?;
        let plain = Hidden::new(plain);
        wire::decode(plain.reveal()).map_err(|_| "the content of the envelope is damaged".into())
    }
}
pub fn usable(file: &Path) -> Result<(), String> {
    read_key(file).map(drop)
}
fn read_key(file: &Path) -> Result<(<Kem as hpke::Kem>::PrivateKey, Vec<u8>), String> {
    let raw = crate::vault::key(file, crate::vault::random).map_err(|e| format!("the node's key: {e}"))?;
    let key = <Kem as hpke::Kem>::PrivateKey::from_bytes(raw.reveal())
        .map_err(|_| "the node's key file is damaged")?;
    let public = Kem::sk_to_pk(&key).to_bytes().to_vec();
    Ok((key, public))
}
pub fn find<'a>(o: &'a Opened, what: &VersionRef, key: &str) -> Option<&'a Hidden> {
    o.values.iter().find(|v| v.0 == *what)?.1.iter().find(|k| k.0 == key).map(|k| &k.1)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    impl Secrets {
        /// As the courier does it.
        pub fn sealed_for_test(&self, copy: &Id, o: &Opened) -> Sealed {
            let bound = (self.installation.clone(), copy.clone(), self.node.clone());
            seal(&self.key.as_ref().unwrap().1, &bound, o)
        }
    }
    fn seal(public: &[u8], bound: &(String, Id, Id), o: &Opened) -> Sealed {
        let bound_to = wire::encode(bound).unwrap();
        let pk = <Kem as hpke::Kem>::PublicKey::from_bytes(public).unwrap();
        let (e, ciphertext) = hpke::single_shot_seal::<ChaCha20Poly1305, HkdfSha256, Kem>(
            &hpke::OpModeS::Base,
            &pk,
            INFO,
            &wire::encode(o).unwrap(),
            &bound_to,
        )
        .unwrap();
        Sealed { encapsulated: e.to_bytes().to_vec(), ciphertext, bound_to }
    }
    /// A member that does not lead learns a moment later what belongs on a node.
    #[tokio::test]
    async fn a_courier_that_is_behind_is_asked_again() {
        use kermanich_proto::Fault;
        use std::sync::{
            Arc,
            atomic::{AtomicU32, Ordering::SeqCst},
        };
        let dir = std::env::temp_dir().join(format!("kerm-behind-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let (node, volume, never) = (Id::from_parts(1, 1), Id::from_parts(1, 2), Id::from_parts(1, 3));
        let s = Secrets::new(&dir.join("key"), dir.join("sock"), "laptop", &node);
        let public = s.key.as_ref().unwrap().1.clone();
        let sealed =
            seal(&public, &("laptop".into(), volume.clone(), node.clone()), &Opened { values: vec![] });
        let l = tokio::net::UnixListener::bind(dir.join("sock")).unwrap();
        let (asked, count, is) = (Arc::new(AtomicU32::new(0)), Arc::new(AtomicU32::new(0)), volume.clone());
        let counted = asked.clone();
        tokio::spawn(wire::serve(l, move |_, q: Request, _| {
            let (n, all, sealed, is) = (count.clone(), counted.clone(), sealed.clone(), is.clone());
            async move {
                let Request::Envelope { copy, .. } = q else { return Ok(Reply::Ok) };
                all.fetch_add(1, SeqCst);
                if copy != is {
                    return Err(Fault::new("NotStored", "it has no value"));
                }
                match n.fetch_add(1, SeqCst) {
                    0 | 1 => Err(Fault::new("NotAllowed", "this copy is not placed on this node")),
                    _ => Ok(Reply::Envelope(sealed)),
                }
            }
        }));
        assert!(s.fetch_new(&volume).await.is_ok());
        assert_eq!(asked.swap(0, SeqCst), 3);
        // What waiting does not change is said at once.
        assert_eq!(s.fetch_new(&never).await.unwrap_err(), "it has no value");
        assert_eq!(asked.load(SeqCst), 1);
        fs::remove_dir_all(dir).unwrap();
    }
    #[test]
    fn opens_only_its_own_envelopes() {
        let f = std::env::temp_dir().join(format!("kerm-key-{}", std::process::id()));
        let _ = fs::remove_file(&f);
        let (node, copy, other) = (Id::from_parts(1, 1), Id::from_parts(1, 2), Id::from_parts(1, 3));
        let s = Secrets::new(&f, "/none".into(), "laptop", &node);
        let again = Secrets::new(&f, "/none".into(), "laptop", &node);
        let public = s.key.as_ref().unwrap().1.clone();
        assert_eq!(public, again.key.as_ref().unwrap().1);
        let what = VersionRef { namespace: node.clone(), secret: other.clone(), version: 1 };
        let o = Opened { values: vec![(what.clone(), vec![("k".into(), Hidden::new(b"v".to_vec()))])] };
        let sealed = seal(&public, &("laptop".into(), copy.clone(), node.clone()), &o);
        let got = again.open(&copy, &sealed).unwrap();
        assert_eq!(find(&got, &what, "k").unwrap().reveal(), b"v");
        assert!(find(&got, &what, "x").is_none());
        assert!(s.open(&other, &sealed).is_err());
        let mut forged = sealed.clone();
        forged.bound_to = wire::encode(&("laptop", &other, &node)).unwrap();
        assert!(s.open(&other, &forged).is_err());
        // A damaged key is reported and left as it is.
        fs::write(&f, b"short").unwrap();
        let damaged = Secrets::new(&f, "/none".into(), "laptop", &node);
        assert!(damaged.open(&copy, &sealed).unwrap_err().contains("damaged"));
        assert_eq!(fs::read(&f).unwrap(), b"short");
        fs::remove_file(f).unwrap();
    }
}
