//! Images by digest: pull, unpack once, share, clean up.
//!
//! `images/ready/<digest>` describes an image whose layers are all in `images/layers/<digest>`.
//! It is written last, so a pull that broke off leaves nothing that looks complete.
use crate::{log, sys, unpack::hex};
use kermanich_hold::plan::{read_json, write_json};
use kermanich_model::{Id, registry};
use kermanich_proto::node;
use kermanich_proto::secrets::Hidden;
use oci_client::{
    Client, Reference,
    client::{ClientConfig, ClientProtocol},
    errors::OciDistributionError,
    manifest::{ImageIndexEntry, OciDescriptor, OciImageIndex, OciImageManifest},
    secrets::RegistryAuth,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeSet, HashMap},
    fs, io,
    path::{Path, PathBuf},
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll},
    time::{Duration, SystemTime},
};
use tokio::io::AsyncWrite;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Image {
    /// Digests of the plain layers, lowest first.
    pub layers: Vec<String>,
    pub config: Config,
    /// Secrets that opened the registry for it. Empty: everybody may have it.
    #[serde(default)]
    pub private: Vec<Id>,
}
/// A login for one registry, as a person supplied it.
pub struct Login {
    pub secret: Id,
    pub username: String,
    pub password: Hidden,
    /// Another host that may see it.
    pub login_at: Option<String>,
}
/// The part of an image's configuration that we use.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct Config {
    pub user: String,
    pub env: Option<Vec<String>>,
    pub entrypoint: Option<Vec<String>>,
    pub cmd: Option<Vec<String>>,
    pub working_dir: String,
    pub stop_signal: Option<String>,
}
#[derive(Deserialize)]
struct ConfigFile {
    #[serde(default)]
    config: Option<Config>,
    rootfs: Rootfs,
}
#[derive(Deserialize)]
struct Rootfs {
    diff_ids: Vec<String>,
}

pub struct Images {
    dir: PathBuf,
    /// Without a login. It keeps its tokens, so a pull with a login never uses it.
    client: Client,
    plain_http: Vec<String>,
    /// Images that came with the programs, each file an OCI layout. They may be missing.
    own: Vec<PathBuf>,
    /// One pull per image at a time.
    busy: Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
}

/// Why an image cannot be used: fixed code and sentence.
pub type Why = (&'static str, String);

/// The digest at the end of `name@sha256:…`.
pub fn digest(image: &str) -> Option<&str> {
    let d = image.rsplit_once("@sha256:")?.1;
    (d.len() == 64 && d.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))).then_some(d)
}
fn plain(d: &str) -> Option<&str> {
    digest_hex(d.strip_prefix("sha256:")?)
}
fn digest_hex(d: &str) -> Option<&str> {
    (d.len() == 64 && d.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))).then_some(d)
}
const PROCESSOR: &str = if cfg!(target_arch = "aarch64") { "arm64" } else { "amd64" };
fn platform(l: &[ImageIndexEntry]) -> Option<String> {
    let fits = |e: &&ImageIndexEntry| {
        e.platform
            .as_ref()
            .is_some_and(|p| p.os.to_string() == "linux" && p.architecture.to_string() == PROCESSOR)
    };
    l.iter().find(fits).map(|e| e.digest.clone())
}

/// Where `kermanich setup` puts images: beside the programs. Ours, and the one of the proxy, which `kermanich release
/// get` fetched for machines without internet.
pub fn beside_us() -> Vec<PathBuf> {
    let us = std::env::current_exe().unwrap_or_default();
    ["images.tar", "proxy.tar"].map(|n| us.parent().unwrap_or(Path::new("/")).join(n)).into()
}
/// The largest part of an image in that file. It is read into memory.
const OWN: u64 = 64 << 20;
/// A blob of an OCI layout that is one tar. `None`: it is not in there, or there is no such file.
fn own_blob(file: &Path, digest: &str) -> io::Result<Option<Vec<u8>>> {
    use sha2::Digest;
    use std::io::Read;
    let Some(want) = plain(digest) else { return Ok(None) };
    let f = match fs::File::open(file) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        f => f?,
    };
    let name = format!("blobs/sha256/{want}");
    for e in tar::Archive::new(f).entries_with_seek()? {
        let e = e?;
        if e.path()?.as_os_str() != name.as_str() || !e.header().entry_type().is_file() {
            continue;
        }
        let mut b = vec![];
        e.take(OWN + 1).read_to_end(&mut b)?;
        if hex(&sha2::Sha256::digest(&b)) != want {
            return Err(io::Error::other(format!(
                "{digest} in it is damaged, or larger than {} MiB",
                OWN >> 20
            )));
        }
        return Ok(Some(b));
    }
    Ok(None)
}

/// Whether a request may go there: with TLS anywhere, without it only to hosts in the settings.
fn allowed(url: &reqwest::Url, plain_http: &[String]) -> bool {
    let host = url.host_str().unwrap_or_default();
    let port = url.port_or_known_default().unwrap_or(0);
    let listed = |p: &String| *p == format!("{host}:{port}") || p == host && port == 80;
    url.scheme() == "https" || url.scheme() == "http" && plain_http.iter().any(listed)
}
/// Like the transport of `oci-client` (0.20.0, `src/transport.rs`), but a registry cannot send us
/// to a place without TLS, neither for a layer nor for a login.
fn transport(plain_http: &[String], config: ClientConfig) -> Result<Client, reqwest::Error> {
    use oci_client::transport::{Body, EffectiveUrl, NoRedirect, Request};
    use reqwest::redirect::Policy;
    let client = |p: Policy| {
        let b = reqwest::Client::builder().user_agent("kermanich-node").redirect(p);
        b.connect_timeout(Duration::from_secs(10)).read_timeout(Duration::from_secs(60)).build()
    };
    let no = "it is not HTTPS, and the host is not in `plainHttpRegistries`";
    let plain: std::sync::Arc<[String]> = plain_http.into();
    let list = plain.clone();
    let follow = client(Policy::custom(move |a| match allowed(a.url(), &list) {
        false => a.error(no),
        true if a.previous().len() > 5 => a.error("too many redirects"),
        true => a.follow(),
    }))?;
    let stay = client(Policy::none())?;
    let send = move |r: Request| {
        let c = if r.extensions().get::<NoRedirect>().is_some() { &stay } else { &follow }.clone();
        let plain = plain.clone();
        async move {
            let r = reqwest::Request::try_from(r)?;
            if !allowed(r.url(), &plain) {
                return Err(format!("{} is refused: {no}", r.url()).into());
            }
            // `oci-client` collects everything except layers in memory, however much comes.
            let large = r.url().path().contains("/blobs/");
            let answer = c.execute(r).await?;
            let at = http::Uri::try_from(answer.url().as_str());
            let mut answer = http::Response::from(answer).map(|b| match large {
                true => Body::wrap(b),
                false => Body::wrap(http_body_util::Limited::new(b, 8 << 20)),
            });
            if let Ok(at) = at {
                answer.extensions_mut().insert(EffectiveUrl(at));
            }
            Ok::<_, Box<dyn std::error::Error + Send + Sync>>(answer)
        }
    };
    Ok(Client::new_with_transport(config, tower::service_fn(send)))
}

fn client(plain_http: &[String], more: HashMap<String, Vec<reqwest::Url>>) -> Result<Client, reqwest::Error> {
    let config = ClientConfig {
        protocol: ClientProtocol::HttpsExcept(plain_http.to_vec()),
        platform_resolver: Some(Box::new(platform)),
        trusted_token_origins: more,
        ..Default::default()
    };
    transport(plain_http, config)
}
/// The login for this image: the one that names most of its place.
pub fn login_for<'a>(all: &'a [node::Login], image: &str) -> Option<&'a node::Login> {
    // Most copies have no login. Parsing takes a regular expression, and each thread that parses at the same
    // time as another keeps a cache of its own for it, up to 2 MiB, for good: thirty copies at once left the
    // agent 40 MiB larger.
    if all.is_empty() {
        return None;
    }
    // What the pull will use, not what the text looks like.
    let r: Reference = image.parse().ok()?;
    let place = registry::repository(&format!("{}/{}", r.registry(), r.repository()));
    let fits = |l: &&node::Login| registry::fits(&l.registry, &place);
    all.iter().filter(|l| fits(l).is_some()).max_by_key(fits)
}
/// Whether the registry refused us, and did not only fail.
fn refused(e: &OciDistributionError) -> bool {
    use OciDistributionError as E;
    match e {
        E::UnauthorizedError { .. } => true,
        E::AuthenticationFailure { status, .. } => (400..500).contains(status) && *status != 429,
        E::ServerError { code, .. } => matches!(code, 401 | 403),
        E::RegistryError { envelope, .. } => {
            use oci_client::errors::OciErrorCode as C;
            envelope.errors.iter().any(|x| matches!(x.code, C::Denied | C::Unauthorized))
        }
        _ => false,
    }
}

impl Images {
    pub fn new(dir: PathBuf, plain_http: &[String], own: Vec<PathBuf>) -> io::Result<Images> {
        for d in ["ready", "layers"] {
            fs::create_dir_all(dir.join(d))?;
        }
        // Left over from a pull that broke off.
        // The folder itself stays, because making a new one fails on a full disk.
        fs::create_dir_all(dir.join("part"))?;
        for e in fs::read_dir(dir.join("part"))?.flatten() {
            let _ = fs::remove_dir_all(e.path()).or_else(|_| fs::remove_file(e.path()));
        }
        let client = client(plain_http, HashMap::new()).map_err(io::Error::other)?;
        Ok(Images { dir, client, plain_http: plain_http.to_vec(), own, busy: Mutex::default() })
    }
    /// The image, if it is here and nobody has to ask the registry: it is public, or it came with this login.
    pub fn here(&self, image: &str, login: Option<&Id>) -> Option<Image> {
        let free = |i: &Image| i.private.is_empty() || login.is_some_and(|l| i.private.contains(l));
        let i = self.ready(image).filter(free)?;
        // Counts as used now, so the clean-up takes others first.
        let f = fs::File::open(self.dir.join("ready").join(digest(image)?));
        let _ = f.and_then(|f| f.set_modified(SystemTime::now()));
        Some(i)
    }
    pub fn layer(&self, digest: &str) -> PathBuf {
        self.dir.join("layers").join(digest)
    }
    pub fn ready(&self, image: &str) -> Option<Image> {
        let i: Image = read_json(&self.dir.join("ready").join(digest(image)?)).ok()??;
        i.layers.iter().all(|l| self.layer(l).is_dir()).then_some(i)
    }
    /// Gives the image, pulled if needed. Without a network this works for every image that is
    /// already here, except one that came with a login that the caller does not have: the registry says
    /// whether it may have it too.
    pub async fn get(&self, image: &str, login: Option<&Login>) -> Result<Image, Why> {
        let d = digest(image).ok_or(("ImageInvalid", format!("`{image}` has no digest")))?;
        let lock = self.busy.lock().unwrap().entry(d.to_owned()).or_default().clone();
        let _one = lock.lock().await;
        let write = |i: &Image| {
            write_json(&self.dir.join("ready").join(d), i, 0o600)
                .map_err(|e| ("DiskProblem", format!("cannot write down the image: {e}")))
        };
        if let Some(i) = self.here(image, login.map(|l| &l.secret)) {
            return Ok(i);
        }
        let (client, auth) = self.sign_in(image, login)?;
        if let Some(mut i) = self.ready(image) {
            let name: Reference = image.parse().map_err(|e| ("ImageInvalid", format!("{image}: {e}")))?;
            client.pull_image_manifest(&name, &auth).await.map_err(|e| failure(image, login, e.into()))?;
            match login {
                Some(l) => i.private.push(l.secret.clone()),
                None => i.private.clear(),
            }
            write(&i)?;
            return Ok(i);
        }
        let mut i = self.pull(&client, &auth, image).await.map_err(|e| {
            let (code, text) = failure(image, login, e);
            (code, also(image, &self.own, text))
        })?;
        i.private = login.iter().map(|l| l.secret.clone()).collect();
        write(&i)?;
        log!("image {image} is ready");
        Ok(i)
    }
    /// A client of its own for each login, because a client remembers the tokens that it got.
    fn sign_in(&self, image: &str, login: Option<&Login>) -> Result<(Client, RegistryAuth), Why> {
        let Some(l) = login else { return Ok((self.client.clone(), RegistryAuth::Anonymous)) };
        let bad = |what: &str| ("ImageRefused", format!("cannot get {image}: {what}"));
        let password =
            std::str::from_utf8(l.password.reveal()).map_err(|_| bad("the password is no text"))?;
        let mut more = HashMap::new();
        if let Some(h) = &l.login_at {
            let u = format!("https://{h}/").parse().map_err(|_| bad("`loginAt` is no host"))?;
            let r: Reference = image.parse().map_err(|_| bad("this is no name of an image"))?;
            more.insert(r.resolve_registry().to_owned(), vec![u]);
        }
        let c = client(&self.plain_http, more).map_err(|e| bad(&e.to_string()))?;
        Ok((c, RegistryAuth::Basic(l.username.clone(), password.to_owned())))
    }
    /// From the file that came with the programs. A damaged one is no reason to give up: the registry has the same.
    async fn own(&self, digest: &str) -> Option<Vec<u8>> {
        for file in &self.own {
            let (f, d) = (file.clone(), digest.to_owned());
            match sys::blocking(move || own_blob(&f, &d)).await {
                Ok(None) => {}
                Ok(b) => return b,
                Err(e) => log!("{}: {e}", file.display()),
            }
        }
        None
    }
    async fn own_manifest(&self, image: &str) -> Option<OciImageManifest> {
        let b = self.own(&format!("sha256:{}", digest(image)?)).await?;
        if let Ok(all) = serde_json::from_slice::<OciImageIndex>(&b) {
            let b = self.own(&platform(&all.manifests)?).await?;
            return serde_json::from_slice(&b).ok();
        }
        serde_json::from_slice(&b).ok()
    }
    async fn pull(&self, client: &Client, auth: &RegistryAuth, image: &str) -> Result<Image, Failed> {
        let name: Reference = image.parse().map_err(|e| format!("{e}"))?;
        let m = match self.own_manifest(image).await {
            // The rest may come from the registry. The client answers its question for a token only if it was told a login
            // for it, also when that is the login of nobody. It learns one with a manifest, and here none is asked for.
            // This only notes it, and asks nobody.
            Some(m) => {
                client.store_auth_if_needed(name.resolve_registry(), auth).await;
                m
            }
            None => client.pull_image_manifest(&name, auth).await?.0,
        };
        if m.config.size > 8 << 20 || m.layers.len() > 500 {
            return Err("the image has too many layers or too large a configuration".to_owned().into());
        }
        let all = m.layers.iter().try_fold(0, |n: u64, l| n.checked_add(u64::try_from(l.size).ok()?));
        let room = sys::disk(&self.dir).0;
        match all {
            Some(n) if n <= crate::unpack::MAX_BYTES && n < room => {}
            Some(n) => {
                return Err(
                    format!("the image has {} MiB and the disk {} MiB free", n >> 20, room >> 20).into()
                );
            }
            None => return Err("the manifest has a layer of impossible size".to_owned().into()),
        }
        let raw = match self.own(&m.config.digest).await {
            Some(b) => b,
            None => {
                let mut raw = Limited::new(Vec::new(), &m.config);
                client.pull_blob(&name, &m.config, &mut raw).await?;
                raw.to
            }
        };
        let c: ConfigFile = serde_json::from_slice(&raw).map_err(|e| format!("image configuration: {e}"))?;
        let layers: Option<Vec<String>> =
            c.rootfs.diff_ids.iter().map(|d| plain(d).map(str::to_owned)).collect();
        let layers = layers.ok_or("the image configuration has a wrong layer digest".to_owned())?;
        if layers.len() != m.layers.len() {
            return Err("the image configuration and the manifest disagree about the layers"
                .to_owned()
                .into());
        }
        for (blob, plain) in m.layers.iter().zip(&layers) {
            if !self.layer(plain).is_dir() {
                self.one_layer(client, &name, blob, plain).await?;
            }
        }
        Ok(Image { layers, config: c.config.unwrap_or_default(), private: vec![] })
    }
    async fn one_layer(
        &self,
        client: &Client,
        name: &Reference,
        blob: &OciDescriptor,
        plain: &str,
    ) -> Result<(), String> {
        let mut r = [0u8; 8];
        getrandom::fill(&mut r).map_err(|e| e.to_string())?;
        let part = Part(self.dir.join("part").join(hex(&r)));
        let (file, tree) = (part.0.join("blob"), part.0.join("tree"));
        fs::create_dir_all(&tree).map_err(|e| e.to_string())?;
        if let Some(b) = self.own(&blob.digest).await {
            tokio::fs::write(&file, b).await.map_err(|e| e.to_string())?;
        } else {
            let out = tokio::fs::File::create(&file).await.map_err(|e| e.to_string())?;
            let out = Limited::new(out, blob);
            tokio::select! {
                r = client.pull_blob(name, blob, out) => r.map_err(|e| e.to_string())?,
                why = self.full() => return Err(why),
            }
        }
        let input = fs::File::open(&file).map_err(|e| e.to_string())?;
        let unpack = tokio::process::Command::new("/proc/self/exe")
            .arg("unpack")
            .arg(&tree)
            .arg(plain)
            .env_clear()
            .stdin(input)
            .kill_on_drop(true)
            .output();
        let out = tokio::select! {
            r = unpack => r.map_err(|e| e.to_string())?,
            why = self.full() => return Err(why),
        };
        if !out.status.success() {
            let why = String::from_utf8_lossy(&out.stderr);
            return Err(format!("layer {}: {}", blob.digest, why.trim()));
        }
        let target = self.layer(plain);
        sys::blocking(move || {
            // The content must be on disk before the name says that it is complete.
            rustix::fs::syncfs(fs::File::open(&tree)?)?;
            match fs::rename(&tree, &target) {
                Err(_) if target.is_dir() => Ok(()),
                r => r,
            }?;
            drop(part);
            fs::File::open(target.parent().unwrap())?.sync_all()
        })
        .await
        .map_err(|e| e.to_string())
    }

    /// Ends when the disk is nearly full. An image must not take the room of the store.
    async fn full(&self) -> String {
        loop {
            if let Some(why) = crate::space::nearly_full(&self.dir) {
                return why;
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    }
    /// Removes images that no copy on this node uses, oldest first, until `enough` says so.
    /// `used` must be complete: the caller gives up when it could not read every assignment.
    pub fn clean(
        &self,
        used: &BTreeSet<String>,
        min_age: Duration,
        enough: impl Fn() -> bool,
    ) -> io::Result<()> {
        let mut all: Vec<(SystemTime, String, Option<Image>)> = Vec::new();
        for e in fs::read_dir(self.dir.join("ready"))? {
            let e = e?;
            let name = e.file_name().to_string_lossy().into_owned();
            all.push((e.metadata()?.modified()?, name, read_json(&e.path()).ok().flatten()));
        }
        all.sort_by_key(|i| i.0);
        let old = |t: &SystemTime| t.elapsed().is_ok_and(|a| a >= min_age);
        for (t, name, _) in all.clone() {
            if enough() {
                break;
            }
            if !used.contains(&name) && old(&t) {
                fs::remove_file(self.dir.join("ready").join(&name))?;
                all.retain(|i| i.1 != name);
                log!("image {name} is not used any more and is removed");
                self.drop_layers(&all)?;
            }
        }
        Ok(())
    }
    fn drop_layers(&self, left: &[(SystemTime, String, Option<Image>)]) -> io::Result<()> {
        // An image that cannot be read may need any layer, so nothing is removed.
        if left.iter().any(|i| i.2.is_none()) || fs::read_dir(self.dir.join("part"))?.next().is_some() {
            return Ok(());
        }
        let used: BTreeSet<&String> = left.iter().flat_map(|i| &i.2.as_ref().unwrap().layers).collect();
        for e in fs::read_dir(self.dir.join("layers"))? {
            let e = e?;
            if !used.contains(&e.file_name().to_string_lossy().into_owned()) {
                fs::remove_dir_all(e.path())?;
            }
        }
        Ok(())
    }
}
/// Ours come with the programs, so somebody will ask why they are not here.
fn also(image: &str, own: &[PathBuf], text: String) -> String {
    // Its registry has only the base of the one that a release brings.
    let postgres = image.starts_with("docker.io/library/postgres@");
    if !postgres && !image.starts_with("ghcr.io/kermanich/") && image != crate::settings::ENVOY {
        return text;
    }
    let files: Vec<String> = own.iter().map(|f| f.display().to_string()).collect();
    let text = format!("{text}. It is not in {} either", files.join(" or "));
    if !postgres {
        return text;
    }
    text + ". A production database has its image from a release, so this machine may not be upgraded yet, or already \
            have a newer one"
}
/// Why a pull did not work, and whether the registry said no to who we are.
struct Failed {
    text: String,
    refused: bool,
}
impl From<String> for Failed {
    fn from(text: String) -> Failed {
        Failed { text, refused: false }
    }
}
impl From<OciDistributionError> for Failed {
    fn from(e: OciDistributionError) -> Failed {
        Failed { refused: refused(&e), text: e.to_string() }
    }
}
fn failure(image: &str, login: Option<&Login>, e: Failed) -> Why {
    // What `oci-client` says when `platform` finds nothing. A login or another name would not help.
    if e.text.contains("no entry found in image index") {
        let text = format!(
            "{image} exists, but not for the processor of this machine (linux/{PROCESSOR}). Build it for \
             linux/{PROCESSOR} as well, or take an image that has it"
        );
        return ("ImageForOtherProcessor", text);
    }
    let gone = ["404", "NAME_UNKNOWN", "MANIFEST_UNKNOWN", "not found"].iter().any(|s| e.text.contains(s));
    let hint = match login {
        _ if !e.refused && !gone => "",
        None => ". Private images need a login in `pod.logins`",
        Some(_) if e.refused => {
            ". The registry does not take the login: `kermanich secret set` gives a new one"
        }
        // Many registries do not admit that something exists.
        Some(_) => ". Or this login may not see it",
    };
    let code = match () {
        () if e.refused => "ImageRefused",
        () if gone => "ImageNotFound",
        () => "ImageUnavailable",
    };
    (code, format!("cannot get {image}: {}{hint}", e.text))
}
/// Takes no more than the manifest promised. `oci-client` looks at the digest when the registry stops
/// sending, and a hostile one never does.
struct Limited<W> {
    to: W,
    left: u64,
}
impl<W> Limited<W> {
    fn new(to: W, blob: &OciDescriptor) -> Limited<W> {
        Limited { to, left: u64::try_from(blob.size).unwrap_or(0) }
    }
}
impl<W: AsyncWrite + Unpin> AsyncWrite for Limited<W> {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, b: &[u8]) -> Poll<io::Result<usize>> {
        if b.len() as u64 > self.left {
            return Poll::Ready(Err(io::Error::other("the registry sends more than the manifest says")));
        }
        let r = std::task::ready!(Pin::new(&mut self.to).poll_write(cx, b));
        self.left -= r.as_ref().map_or(0, |n| *n as u64);
        Poll::Ready(r)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.to).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.to).poll_shutdown(cx)
    }
}
/// Folder of one download, removed in every case.
struct Part(PathBuf);
impl Drop for Part {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
pub fn in_use(used: &mut BTreeSet<String>, images: impl Iterator<Item = impl AsRef<str>>) {
    used.extend(images.filter_map(|i| digest(i.as_ref()).map(str::to_owned)));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn digests() {
        let d = "a".repeat(64);
        assert_eq!(digest(&format!("x/y@sha256:{d}")), Some(&d[..]));
        assert_eq!(digest("x/y:latest"), None);
        assert_eq!(digest("x@sha256:../../../etc"), None);
    }
    #[test]
    fn plain_http_only_where_listed() {
        let list = ["host.lima.internal:5555".to_owned(), "old.example".to_owned()];
        let ok = |u: &str| allowed(&u.parse().unwrap(), &list);
        assert!(ok("https://anywhere.example/v2/") && ok("http://host.lima.internal:5555/v2/"));
        assert!(ok("http://old.example/v2/") && !ok("http://old.example:81/v2/"));
        assert!(!ok("http://host.lima.internal/v2/") && !ok("http://host.lima.internal:5556/v2/"));
        assert!(!ok("http://x@evil.example:5555/") && !ok("http://host.lima.internal:5555@evil.example/"));
        assert!(!ok("ftp://host.lima.internal:5555/") && !allowed(&"http://a/".parse().unwrap(), &[]));
    }
    #[test]
    fn clean_keeps_used_images_and_shared_layers() {
        crate::tls();
        let dir = std::env::temp_dir().join(format!("kerm-images-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let im = Images::new(dir.clone(), &[], vec![dir.join("none")]).unwrap();
        for l in ["base", "a", "b"] {
            fs::create_dir(im.layer(l)).unwrap();
        }
        let image = |l: &[&str]| Image {
            layers: l.iter().map(|s| (*s).to_string()).collect(),
            config: Config::default(),
            private: vec![],
        };
        write_json(&dir.join("ready/ia"), &image(&["base", "a"]), 0o600).unwrap();
        write_json(&dir.join("ready/ib"), &image(&["base", "b"]), 0o600).unwrap();
        let used = BTreeSet::from(["ia".to_string()]);
        im.clean(&used, Duration::from_secs(60), || false).unwrap();
        assert!(dir.join("ready/ib").exists(), "too young");
        im.clean(&used, Duration::ZERO, || false).unwrap();
        assert!(!dir.join("ready/ib").exists() && !im.layer("b").exists());
        assert!(dir.join("ready/ia").exists() && im.layer("a").exists() && im.layer("base").exists());
        fs::remove_dir_all(dir).unwrap();
    }
    #[tokio::test]
    async fn an_image_for_other_processors_says_so() {
        use sha2::Digest;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        crate::tls();
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let at = l.local_addr().unwrap().to_string();
        let kind = "application/vnd.oci.image.index.v1+json";
        let index = serde_json::json!({"schemaVersion": 2, "mediaType": kind, "manifests": [{
            "mediaType": "application/vnd.oci.image.manifest.v1+json", "size": 2,
            "digest": format!("sha256:{}", "d".repeat(64)), "platform": {"architecture": "s390x", "os": "linux"},
        }]})
        .to_string();
        let image = format!("{at}/a@sha256:{}", hex(&sha2::Sha256::digest(&index)));
        let answer = format!(
            "HTTP/1.1 200 OK\r\ncontent-type: {kind}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{index}",
            index.len()
        );
        tokio::spawn(async move {
            loop {
                let (mut s, _) = l.accept().await.unwrap();
                let _ = s.read(&mut [0u8; 4096]).await;
                let _ = s.write_all(answer.as_bytes()).await;
            }
        });
        let dir = std::env::temp_dir().join(format!("kerm-other-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let im = Images::new(dir.clone(), &[at], vec![dir.join("none")]).unwrap();
        let (code, why) = im.get(&image, None).await.unwrap_err();
        assert_eq!(code, "ImageForOtherProcessor", "{why}");
        assert!(why.contains(&format!("linux/{PROCESSOR}")) && !why.contains("login"), "{why}");
        fs::remove_dir_all(dir).unwrap();
    }
    /// A registry that says little in the manifest and then sends without end.
    #[tokio::test]
    async fn a_registry_cannot_send_without_end() {
        use sha2::Digest;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        crate::tls();
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let at = l.local_addr().unwrap().to_string();
        let blob = format!("sha256:{}", "c".repeat(64));
        let manifest = serde_json::json!({
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "config": {"mediaType": "application/vnd.oci.image.config.v1+json", "digest": blob, "size": 1000},
            "layers": [],
        })
        .to_string();
        let good = format!("{at}/a@sha256:{}", hex(&sha2::Sha256::digest(&manifest)));
        let sent = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let (text, count) = (manifest.clone(), sent.clone());
        tokio::spawn(async move {
            while let Ok((mut s, _)) = l.accept().await {
                let (text, count) = (text.clone(), count.clone());
                tokio::spawn(async move {
                    let mut b = vec![0; 8192];
                    let n = s.read(&mut b).await.unwrap();
                    let ask = String::from_utf8_lossy(&b[..n]).into_owned();
                    let head = "HTTP/1.1 200 OK\r\nContent-Type: application/vnd.oci.image.manifest.v1+json\r\n\
                        Connection: close\r\n";
                    if ask.contains("/manifests/") && !ask.contains("/endless/") {
                        let t = format!("{head}Content-Length: {}\r\n\r\n{text}", text.len());
                        s.write_all(t.as_bytes()).await.unwrap();
                        return;
                    }
                    if ask.contains("/manifests/") || ask.contains("/blobs/") {
                        s.write_all(format!("{head}\r\n").as_bytes()).await.unwrap();
                        // 64 MiB stand for everything that comes after them.
                        while count.load(std::sync::atomic::Ordering::Relaxed) < 64 << 20 {
                            if s.write_all(&[b' '; 4096]).await.is_err() {
                                return;
                            }
                            count.fetch_add(4096, std::sync::atomic::Ordering::Relaxed);
                        }
                        return;
                    }
                    let t = format!("{head}Content-Length: 2\r\n\r\n{{}}");
                    s.write_all(t.as_bytes()).await.unwrap();
                });
            }
        });
        let dir = std::env::temp_dir().join(format!("kerm-endless-{}", std::process::id()));
        let images = Images::new(dir.clone(), std::slice::from_ref(&at), vec![dir.join("none")]).unwrap();
        let bad = format!("{at}/endless/a@sha256:{}", "d".repeat(64));
        for (image, most) in [(good, 8 << 20), (bad, 24 << 20)] {
            sent.store(0, std::sync::atomic::Ordering::Relaxed);
            let (code, why) = images.get(&image, None).await.unwrap_err();
            let n = sent.load(std::sync::atomic::Ordering::Relaxed);
            // What lies in the buffers of both sides comes on top.
            assert!(n < most, "{n} bytes were taken from {image}: {code} {why}");
            assert_eq!(code, "ImageUnavailable", "{why}");
        }
        fs::remove_dir_all(dir).unwrap();
    }
    /// Asks for a name and a password, and gives a token for them at an address of its own, or takes them
    /// directly under `/basic/`. Counts what was sent without either. With an empty password everybody gets a token who
    /// asks for the right to pull `library/postgres`, as Docker Hub does it for public images.
    async fn private_registry(password: String, blobs: HashMap<String, String>) -> String {
        use base64::Engine;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let at = l.local_addr().unwrap().to_string();
        let own = at.clone();
        let good = base64::engine::general_purpose::STANDARD.encode(format!("me:{password}"));
        let public = password.is_empty();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = l.accept().await {
                let mut b = vec![0; 8192];
                let n = s.read(&mut b).await.unwrap();
                let ask = String::from_utf8_lossy(&b[..n]).into_owned();
                let path = ask.split(' ').nth(1).unwrap_or("").to_owned();
                let basic = ask.contains(&format!("Basic {good}"));
                let (code, head, body) = if path.starts_with("/token") {
                    let asked = path.replace("%3A", ":").replace("%2F", "/");
                    if basic || public && asked.contains("scope=repository:library/postgres:pull") {
                        (200, String::new(), r#"{"token":"for-this-one"}"#.into())
                    } else {
                        (401, String::new(), "{}".to_owned())
                    }
                } else if !path.contains("/open/") && !basic && !ask.contains("Bearer for-this-one") {
                    let how = if path.contains("/basic/") {
                        r#"Basic realm="x""#.to_owned()
                    } else {
                        format!(r#"Bearer realm="http://{own}/token",service="x""#)
                    };
                    (401, format!("WWW-Authenticate: {how}\r\n"), "{}".into())
                } else {
                    match blobs.get(path.rsplit('/').next().unwrap()) {
                        Some(b) => (200, String::new(), b.clone()),
                        None => (404, String::new(), "{}".into()),
                    }
                };
                let t = format!(
                    "HTTP/1.1 {code} x\r\nContent-Type: application/vnd.oci.image.manifest.v1+json\r\n{head}\
                     Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(t.as_bytes()).await;
            }
        });
        at
    }
    #[tokio::test]
    async fn a_private_image_needs_the_login() {
        use sha2::Digest;
        crate::tls();
        let name = |b: &str| format!("sha256:{}", hex(&sha2::Sha256::digest(b)));
        let config = r#"{"rootfs":{"type":"layers","diff_ids":[]}}"#.to_owned();
        let manifest = serde_json::json!({
            "schemaVersion": 2, "mediaType": "application/vnd.oci.image.manifest.v1+json", "layers": [],
            "config": {"mediaType": "application/vnd.oci.image.config.v1+json", "digest": name(&config), "size": config.len()},
        })
        .to_string();
        let d = name(&manifest);
        let password = hex(&{
            let mut b = [0u8; 12];
            getrandom::fill(&mut b).unwrap();
            b
        });
        let at =
            private_registry(password.clone(), [(d.clone(), manifest), (name(&config), config)].into()).await;
        let login = |n: u128, password: &str| Login {
            secret: Id::from_parts(1, n),
            username: "me".into(),
            password: Hidden::new(password.as_bytes().to_vec()),
            login_at: None,
        };
        for (i, way) in ["token", "basic"].iter().enumerate() {
            let dir = std::env::temp_dir().join(format!("kerm-private-{i}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&dir);
            let im = Images::new(dir.clone(), std::slice::from_ref(&at), vec![dir.join("none")]).unwrap();
            let image = format!("{at}/{way}/a@{d}");
            let (code, why) = im.get(&image, None).await.unwrap_err();
            assert!(code == "ImageRefused" && why.contains("pod.logins"), "{code} {why}");
            let (code, why) = im.get(&image, Some(&login(1, "wrong"))).await.unwrap_err();
            assert!(code == "ImageRefused" && !why.contains("wrong"), "{code} {why}");
            // Right after the wrong one: nothing of it is remembered.
            assert_eq!(
                im.get(&image, Some(&login(1, &password))).await.unwrap().private,
                [Id::from_parts(1, 1)]
            );
            // It is here now. Others get it only when the registry says so, and nobody knows better than it.
            assert!(
                im.here(&image, None).is_none() && im.here(&image, Some(&Id::from_parts(1, 2))).is_none()
            );
            assert_eq!(im.get(&image, None).await.unwrap_err().0, "ImageRefused");
            assert_eq!(im.get(&image, Some(&login(2, "wrong"))).await.unwrap_err().0, "ImageRefused");
            im.get(&image, Some(&login(2, &password))).await.unwrap();
            // The first one needs no registry any more, and no password.
            assert!(im.here(&image, Some(&Id::from_parts(1, 1))).is_some());
            assert!(im.here(&image, Some(&Id::from_parts(1, 2))).is_some());
            // The same content in a public place belongs to everybody.
            im.get(&format!("{at}/open/a@{d}"), None).await.unwrap();
            assert!(im.here(&image, None).is_some());
            fs::remove_dir_all(dir).unwrap();
        }
    }
    /// A layout with an index, a manifest for this processor and its configuration, and what is `missing` in it.
    fn release(file: &Path, missing: &str) -> String {
        use sha2::Digest;
        let name = |b: &str| format!("sha256:{}", hex(&sha2::Sha256::digest(b)));
        let config =
            r#"{"config":{"User":"10001:10001"},"rootfs":{"type":"layers","diff_ids":[]}}"#.to_owned();
        let manifest = serde_json::json!({
            "schemaVersion": 2, "mediaType": "application/vnd.oci.image.manifest.v1+json", "layers": [],
            "config": {"mediaType": "application/vnd.oci.image.config.v1+json", "digest": name(&config), "size": config.len()},
        })
        .to_string();
        let one = |cpu: &str, d: &str| {
            serde_json::json!({
                "mediaType": "application/vnd.oci.image.manifest.v1+json", "digest": d, "size": manifest.len(),
                "platform": {"architecture": cpu, "os": "linux"},
            })
        };
        let (mine, other) =
            if cfg!(target_arch = "aarch64") { ("arm64", "amd64") } else { ("amd64", "arm64") };
        let index = serde_json::json!({
            "schemaVersion": 2, "mediaType": "application/vnd.oci.image.index.v1+json",
            "manifests": [one(other, &name("elsewhere")), one(mine, &name(&manifest))],
        })
        .to_string();
        let mut t = tar::Builder::new(fs::File::create(file).unwrap());
        for (what, b) in [("config", &config), ("manifest", &manifest), ("index", &index)] {
            if what == missing {
                continue;
            }
            // The right name, and something else in it.
            let b = if missing == "good" && what == "config" { "{}" } else { b };
            let d = name(match what {
                "config" => &config,
                "manifest" => &manifest,
                _ => &index,
            });
            let mut h = tar::Header::new_gnu();
            h.set_size(b.len() as u64);
            h.set_mode(0o644);
            t.append_data(&mut h, format!("blobs/{}", d.replace(':', "/")), b.as_bytes()).unwrap();
        }
        t.finish().unwrap();
        name(&index)
    }
    #[tokio::test]
    async fn an_image_of_the_release_needs_no_registry() {
        crate::tls();
        let dir = std::env::temp_dir().join(format!("kerm-own-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        // Nobody answers there.
        let at = "127.0.0.1:9".to_owned();
        for missing in ["", "config", "manifest", "index", "good"] {
            let (file, d) = (dir.join("images.tar"), dir.join(format!("i-{missing}")));
            let name = release(&file, missing);
            let im = Images::new(d, std::slice::from_ref(&at), vec![dir.join("none"), file]).unwrap();
            let r = im.get(&format!("{at}/kermanich/hello@{name}"), None).await;
            match missing {
                "" => assert_eq!(r.unwrap().config.user, "10001:10001"),
                _ => assert_eq!(r.unwrap_err().0, "ImageUnavailable", "{missing}"),
            }
        }
        fs::remove_dir_all(dir).unwrap();
    }
    /// Our image of PostgreSQL: its manifest lies in the file of the release, and what we do not hand out comes from the
    /// registry. No manifest is asked for there, and still it wants a token.
    #[tokio::test]
    async fn what_the_release_lacks_comes_from_a_registry_that_wants_a_token() {
        use sha2::Digest;
        crate::tls();
        let dir = std::env::temp_dir().join(format!("kerm-half-own-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let config =
            r#"{"config":{"User":"10001:10001"},"rootfs":{"type":"layers","diff_ids":[]}}"#.to_owned();
        let d = format!("sha256:{}", hex(&sha2::Sha256::digest(&config)));
        let at = private_registry(String::new(), HashMap::from([(d, config)])).await;
        let file = dir.join("images.tar");
        let name = release(&file, "config");
        let im = Images::new(dir.join("i"), std::slice::from_ref(&at), vec![file]).unwrap();
        let of = async |repository: &str| im.get(&format!("{at}/{repository}@{name}"), None).await;
        assert!(of("library/other").await.is_err(), "the token is for one repository");
        assert_eq!(of("library/postgres").await.unwrap().config.user, "10001:10001");
        fs::remove_dir_all(dir).unwrap();
    }
    #[test]
    fn who_has_an_image_of_ours_is_told() {
        let own = [PathBuf::from("/opt/images.tar")];
        let of = |i: &str| also(&format!("{i}@sha256:00"), &own, "not found".into());
        assert_eq!(of("docker.io/library/nginx"), "not found");
        assert_eq!(of("ghcr.io/kermanich/hello"), "not found. It is not in /opt/images.tar either");
        let postgres = of("docker.io/library/postgres");
        assert!(
            postgres.contains("/opt/images.tar") && postgres.contains("not be upgraded yet"),
            "{postgres}"
        );
    }
    #[test]
    fn the_closest_login_is_taken() {
        let l = |n: u128, registry: &str| node::Login {
            registry: registry.into(),
            namespace: Id::from_parts(1, 0),
            secret: Id::from_parts(1, n),
            login_at: None,
        };
        let all = [l(1, "ghcr.io"), l(2, "ghcr.io/acme"), l(3, "docker.io/acme")];
        let d = "a".repeat(64);
        let of = |i: &str| login_for(&all, &format!("{i}@sha256:{d}")).map(|l| l.secret.clone());
        assert_eq!(of("ghcr.io/acme/web"), Some(Id::from_parts(1, 2)));
        assert_eq!(of("ghcr.io/other/web"), Some(Id::from_parts(1, 1)));
        assert_eq!(of("acme/web"), Some(Id::from_parts(1, 3)));
        assert_eq!((of("nginx"), of("evil.example/ghcr.io/acme/web")), (None, None));
    }
}
