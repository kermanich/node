//! Short ways to write assignments, services and images.
use kermanich_model::Id;
use kermanich_proto::node::*;
use sha2::{Digest, Sha256};
use std::{collections::BTreeMap, net::Ipv4Addr, sync::Arc};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
};

pub const BUSYBOX: &str =
    "docker.io/library/busybox@sha256:5b0da975d434fb4475a57a353c505122dffbe8b066b7414a3a4391e20bc41028";
pub const NGINX: &str =
    "docker.io/library/nginx@sha256:5616878291a2eed594aee8db4dade5878cf7edcb475e59193904b198d9b830de";

pub fn strings(l: &[&str]) -> Vec<String> {
    l.iter().map(|s| (*s).to_string()).collect()
}
pub fn container(name: &str, role: Role, command: &[&str]) -> Container {
    Container {
        name: name.into(),
        role,
        after: vec![],
        image: BUSYBOX.into(),
        command: Some(strings(command)),
        args: None,
        workdir: None,
        user: Some((10_001, 10_001)),
        env: vec![],
        files: vec![],
        ports: vec![],
        scratch: vec![],
        cpu_milli: 50,
        cpu_max_milli: None,
        memory_bytes: 32 << 20,
        processes: 64,
        started: None,
        ready: None,
        stuck: None,
        stop_signal: None,
        relax: vec![],
    }
}
pub fn assignment(name: &str, containers: Vec<Container>) -> Assignment {
    Assignment {
        copy: Id::fresh(),
        revision: 1,
        workload: format!("Service/{name}"),
        workload_id: Id::fresh(),
        namespace_path: "/shop".into(),
        version: "v1".into(),
        restart: Restart::Always,
        containers,
        volumes: vec![],
        shared: vec![],
        secrets: vec![],
        search_domain: "shop.laptop.internal".into(),
        grace_seconds: 5,
        needs: vec![],
        name: None,
        lasting_address: None,
        host: None,
        certificate: false,
        tokens: vec![],
        logins: vec![],
    }
}
pub fn http_check(path: &str) -> Check {
    Check {
        probe: Probe::Http { port: 8080, path: path.into() },
        every_ms: 200,
        timeout_ms: 2000,
        failures: 3,
        within_ms: 60_000,
    }
}
/// A small web server that answers with `text`.
pub fn web(name: &str, text: &str) -> Assignment {
    let mut c = container("main", Role::Main, &["busybox", "httpd", "-f", "-vv", "-p", "8080", "-h", "/www"]);
    c.files =
        vec![File { path: "/www/index.html".into(), content: FileContent::Plain(text.as_bytes().into()) }];
    c.ports = vec![Port { name: "http".into(), number: 8080, udp: false }];
    c.ready = Some(http_check("/index.html"));
    assignment(name, vec![c])
}
/// nginx that finishes open requests when it is told to stop.
pub fn nginx(name: &str, text: &str) -> Assignment {
    let conf = format!(
        "worker_processes 2; pid /tmp/nginx.pid; error_log /dev/stderr warn; events {{}}
         http {{ access_log off; client_body_temp_path /tmp/a; proxy_temp_path /tmp/b; fastcgi_temp_path /tmp/c;
         uwsgi_temp_path /tmp/d; scgi_temp_path /tmp/e; server {{ listen 8080;
         location / {{ default_type text/plain; return 200 \"{text}\"; }} }} }}"
    );
    let mut c = container("main", Role::Main, &["nginx", "-g", "daemon off;", "-c", "/etc/kerm/nginx.conf"]);
    c.image = NGINX.into();
    c.memory_bytes = 64 << 20;
    c.files = vec![File { path: "/etc/kerm/nginx.conf".into(), content: FileContent::Plain(conf.into()) }];
    c.ports = vec![Port { name: "http".into(), number: 8080, udp: false }];
    c.ready = Some(http_check("/"));
    c.stop_signal = Some("SIGQUIT".into());
    assignment(name, vec![c])
}
pub fn service(id: &Id, name: &str, last: u8, port: u16, to: &[&CopyState]) -> Service {
    let target = |c: &&CopyState| Target {
        copy: c.copy.clone(),
        address: c.address.unwrap(),
        port: 8080,
        version: "v1".into(),
        node: None,
    };
    Service {
        id: id.clone(),
        names: vec![format!("{name}.shop.laptop.internal")],
        address: Ipv4Addr::new(100, 112, 0, last),
        ports: vec![ServicePort {
            port,
            udp: false,
            protocol: "http".into(),
            targets: to.iter().map(target).collect(),
        }],
        no_targets_because: to.is_empty().then(|| "scaled to zero".into()),
        split: vec![],
        same_node_only: false,
    }
}
pub fn services(revision: u64, l: Vec<Service>) -> Services {
    Services { revision, on_purpose_empty: l.is_empty(), services: l }
}

/// One entry of a layer, written as it is, without the checks that good tools make.
pub fn raw_entry(b: &mut tar::Builder<Vec<u8>>, name: &str, kind: tar::EntryType, link: &str, body: &[u8]) {
    let mut h = tar::Header::new_gnu();
    h.set_entry_type(kind);
    h.set_size(body.len() as u64);
    h.set_mode(0o755);
    h.set_uid(0);
    h.set_gid(0);
    h.as_old_mut().name[..name.len()].copy_from_slice(name.as_bytes());
    h.as_old_mut().linkname[..link.len()].copy_from_slice(link.as_bytes());
    if matches!(kind, tar::EntryType::Block | tar::EntryType::Char) {
        h.set_device_major(8).unwrap();
        h.set_device_minor(0).unwrap();
    }
    h.set_cksum();
    b.append(&h, body).unwrap();
}

/// A registry without TLS, with hand-made images. Serves by digest only.
#[derive(Default)]
pub struct Registry {
    blobs: BTreeMap<String, Vec<u8>>,
    /// Blobs that are elsewhere: digest and URL before the digest.
    pub away: BTreeMap<String, String>,
}
impl Registry {
    fn put(&mut self, b: Vec<u8>) -> (String, usize) {
        let hex: String = Sha256::digest(&b).iter().map(|b| format!("{b:02x}")).collect();
        let (d, n) = (format!("sha256:{hex}"), b.len());
        self.blobs.insert(d.clone(), b);
        (d, n)
    }
    /// Adds an image of these plain layers and gives its full name.
    pub fn image(&mut self, host: &str, layers: Vec<Vec<u8>>) -> String {
        let l: Vec<_> = layers.into_iter().map(|l| self.put(l)).collect();
        let ids: Vec<_> = l.iter().map(|l| &l.0).collect();
        let arch = if cfg!(target_arch = "aarch64") { "arm64" } else { "amd64" };
        let c = serde_json::json!({"architecture": arch, "os": "linux", "config": {"User": "1000"},
            "rootfs": {"type": "layers", "diff_ids": ids}});
        let c = self.put(serde_json::to_vec(&c).unwrap());
        let d =
            |t: &str, (d, n): &(String, usize)| serde_json::json!({"mediaType": t, "digest": d, "size": n});
        let m = serde_json::json!({"schemaVersion": 2, "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "config": d("application/vnd.oci.image.config.v1+json", &c),
            "layers": l.iter().map(|l| d("application/vnd.oci.image.layer.v1.tar", l)).collect::<Vec<_>>()});
        format!("{host}/test/image@{}", self.put(serde_json::to_vec(&m).unwrap()).0)
    }
    /// Changes the content behind a digest.
    pub fn spoil(&mut self, image: &str) {
        let d = image.rsplit_once('@').unwrap().1;
        self.blobs.get_mut(d).unwrap().push(b' ');
    }
    pub async fn serve(self, at: &str) {
        let l = TcpListener::bind(at).await.unwrap();
        let me = Arc::new(self);
        tokio::spawn(async move {
            while let Ok((mut s, _)) = l.accept().await {
                let me = me.clone();
                tokio::spawn(async move {
                    let mut q = Vec::new();
                    while !q.windows(4).any(|w| w == b"\r\n\r\n") {
                        // Somebody who speaks TLS is sent away.
                        if s.read_buf(&mut q).await.unwrap_or(0) == 0 || q[0] == 0x16 {
                            return;
                        }
                    }
                    let q = String::from_utf8_lossy(&q).into_owned();
                    let path = q.split(' ').nth(1).unwrap_or_default();
                    let blob = me.blobs.get(path.rsplit('/').next().unwrap_or_default());
                    let kind = if path.contains("/manifests/") {
                        "application/vnd.oci.image.manifest.v1+json"
                    } else {
                        "application/octet-stream"
                    };
                    let (code, b) = match blob {
                        Some(b) => ("200 OK", b.as_slice()),
                        None if path == "/v2/" => ("200 OK", &b"{}"[..]),
                        None => ("404 Not Found", &b"{}"[..]),
                    };
                    if let Some((d, to)) = me.away.iter().find(|a| path.ends_with(a.0.as_str())) {
                        let h = format!(
                            "HTTP/1.1 307 Away\r\nLocation: {to}{d}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        );
                        let _ = s.write_all(h.as_bytes()).await;
                        return;
                    }
                    let h = format!(
                        "HTTP/1.1 {code}\r\nContent-Type: {kind}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        b.len()
                    );
                    let _ = s.write_all(h.as_bytes()).await;
                    let _ = s.write_all(b).await;
                });
            }
        });
    }
}
