//! Images by digest: pull, unpack once, share, clean up.
//!
//! `images/ready/<digest>` describes an image whose layers are all in `images/layers/<digest>`.
//! It is written last, so a pull that broke off leaves nothing that looks complete.
use crate::{log, sys, unpack::hex};
use kermanich_hold::plan::{read_json, write_json};
use oci_client::{
    Client, Reference,
    client::{ClientConfig, ClientProtocol},
    manifest::{ImageIndexEntry, OciDescriptor},
    secrets::RegistryAuth,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeSet, HashMap},
    fs, io,
    path::PathBuf,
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
    client: Client,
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
fn platform(l: &[ImageIndexEntry]) -> Option<String> {
    let arch = if cfg!(target_arch = "aarch64") { "arm64" } else { "amd64" };
    let fits = |e: &&ImageIndexEntry| {
        e.platform.as_ref().is_some_and(|p| p.os.to_string() == "linux" && p.architecture.to_string() == arch)
    };
    l.iter().find(fits).map(|e| e.digest.clone())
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

impl Images {
    pub fn new(dir: PathBuf, plain_http: &[String]) -> io::Result<Images> {
        for d in ["ready", "layers"] {
            fs::create_dir_all(dir.join(d))?;
        }
        // Left over from a pull that broke off.
        // The folder itself stays, because making a new one fails on a full disk.
        fs::create_dir_all(dir.join("part"))?;
        for e in fs::read_dir(dir.join("part"))?.flatten() {
            let _ = fs::remove_dir_all(e.path()).or_else(|_| fs::remove_file(e.path()));
        }
        let config = ClientConfig {
            protocol: ClientProtocol::HttpsExcept(plain_http.to_vec()),
            platform_resolver: Some(Box::new(platform)),
            ..Default::default()
        };
        let client = transport(plain_http, config).map_err(io::Error::other)?;
        Ok(Images { dir, client, busy: Mutex::default() })
    }
    pub fn layer(&self, digest: &str) -> PathBuf {
        self.dir.join("layers").join(digest)
    }
    pub fn ready(&self, image: &str) -> Option<Image> {
        let i: Image = read_json(&self.dir.join("ready").join(digest(image)?)).ok()??;
        i.layers.iter().all(|l| self.layer(l).is_dir()).then_some(i)
    }
    /// Gives the image, pulled if needed. Without a network this works for every image that is
    /// already here.
    pub async fn get(&self, image: &str) -> Result<Image, Why> {
        let d = digest(image).ok_or(("ImageInvalid", format!("`{image}` has no digest")))?;
        let lock = self.busy.lock().unwrap().entry(d.to_owned()).or_default().clone();
        let _one = lock.lock().await;
        if let Some(i) = self.ready(image) {
            // Counts as used now, so the clean-up takes others first.
            let f = fs::File::open(self.dir.join("ready").join(d));
            let _ = f.and_then(|f| f.set_modified(SystemTime::now()));
            return Ok(i);
        }
        let i = self.pull(image).await.map_err(|e| {
            let gone = ["404", "NAME_UNKNOWN", "MANIFEST_UNKNOWN", "not found"].iter().any(|s| e.contains(s));
            let code = if gone { "ImageNotFound" } else { "ImageUnavailable" };
            (code, format!("cannot get {image}: {e}"))
        })?;
        write_json(&self.dir.join("ready").join(d), &i, 0o600)
            .map_err(|e| ("DiskProblem", format!("cannot write down the image: {e}")))?;
        log!("image {image} is ready");
        Ok(i)
    }
    async fn pull(&self, image: &str) -> Result<Image, String> {
        let err = |e: oci_client::errors::OciDistributionError| e.to_string();
        let name: Reference = image.parse().map_err(|e| format!("{e}"))?;
        let (m, _) = self.client.pull_image_manifest(&name, &RegistryAuth::Anonymous).await.map_err(err)?;
        if m.config.size > 8 << 20 || m.layers.len() > 500 {
            return Err("the image has too many layers or too large a configuration".into());
        }
        let all = m.layers.iter().try_fold(0, |n: u64, l| n.checked_add(u64::try_from(l.size).ok()?));
        let room = sys::disk(&self.dir).0;
        match all {
            Some(n) if n <= crate::unpack::MAX_BYTES && n < room => {}
            Some(n) => {
                return Err(format!("the image has {} MiB and the disk {} MiB free", n >> 20, room >> 20));
            }
            None => return Err("the manifest has a layer of impossible size".into()),
        }
        let mut raw = Limited::new(Vec::new(), &m.config);
        self.client.pull_blob(&name, &m.config, &mut raw).await.map_err(err)?;
        let raw = raw.to;
        let c: ConfigFile = serde_json::from_slice(&raw).map_err(|e| format!("image configuration: {e}"))?;
        let layers: Option<Vec<String>> =
            c.rootfs.diff_ids.iter().map(|d| plain(d).map(str::to_owned)).collect();
        let layers = layers.ok_or("the image configuration has a wrong layer digest")?;
        if layers.len() != m.layers.len() {
            return Err("the image configuration and the manifest disagree about the layers".into());
        }
        for (blob, plain) in m.layers.iter().zip(&layers) {
            if !self.layer(plain).is_dir() {
                self.one_layer(&name, blob, plain).await?;
            }
        }
        Ok(Image { layers, config: c.config.unwrap_or_default() })
    }
    async fn one_layer(&self, name: &Reference, blob: &OciDescriptor, plain: &str) -> Result<(), String> {
        let mut r = [0u8; 8];
        getrandom::fill(&mut r).map_err(|e| e.to_string())?;
        let part = Part(self.dir.join("part").join(hex(&r)));
        let (file, tree) = (part.0.join("blob"), part.0.join("tree"));
        fs::create_dir_all(&tree).map_err(|e| e.to_string())?;
        let out = tokio::fs::File::create(&file).await.map_err(|e| e.to_string())?;
        let out = Limited::new(out, blob);
        tokio::select! {
            r = self.client.pull_blob(name, blob, out) => r.map_err(|e| e.to_string())?,
            why = self.full() => return Err(why),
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
        let im = Images::new(dir.clone(), &[]).unwrap();
        for l in ["base", "a", "b"] {
            fs::create_dir(im.layer(l)).unwrap();
        }
        let image = |l: &[&str]| Image {
            layers: l.iter().map(|s| (*s).to_string()).collect(),
            config: Config::default(),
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
        let images = Images::new(dir.clone(), std::slice::from_ref(&at)).unwrap();
        let bad = format!("{at}/endless/a@sha256:{}", "d".repeat(64));
        for (image, most) in [(good, 8 << 20), (bad, 24 << 20)] {
            sent.store(0, std::sync::atomic::Ordering::Relaxed);
            let (code, why) = images.get(&image).await.unwrap_err();
            let n = sent.load(std::sync::atomic::Ordering::Relaxed);
            // What lies in the buffers of both sides comes on top.
            assert!(n < most, "{n} bytes were taken from {image}: {code} {why}");
            assert_eq!(code, "ImageUnavailable", "{why}");
        }
        fs::remove_dir_all(dir).unwrap();
    }
}
