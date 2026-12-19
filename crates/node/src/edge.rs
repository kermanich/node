//! The edge proxy: Envoy as a container of ours, with the same safety as any copy. The machine's
//! ports lead to it through the service rules. It reads its configuration from files that are
//! replaced by rename, so it goes on without the agent.
use crate::{
    log,
    node::Node,
    sandbox::Slot,
    settings::Settings,
    sys,
    traffic::{EdgePorts, Traffic},
    unpack::hex,
};
use kermanich_hold::plan::{read_json, write_file, write_json};
use kermanich_model::Id;
use kermanich_proto::node::*;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs, io,
    net::Ipv4Addr,
    path::PathBuf,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::UnixStream,
};

pub const SLOT: u8 = 2;
pub const HTTP: u16 = 8080;
pub const HTTPS: u16 = 8443;
/// User of the official image.
const USER: u32 = 101;
const INSIDE: &str = "/etc/edge";

/// Reserved ID. The core never hears of this copy.
pub fn copy_id() -> Id {
    Id::from_parts(0, 0xed6e)
}

pub struct EdgeProxy {
    /// Configuration that Envoy reads, and its admin socket.
    config: PathBuf,
    admin: PathBuf,
    /// Keys, certificates and the last accepted configuration.
    keep: PathBuf,
    ca: PathBuf,
    image: String,
    one: tokio::sync::Mutex<State>,
    /// Of the accepted configuration, readable while the next one is tried.
    revision: AtomicU64,
}
#[derive(Default)]
struct State {
    accepted: Option<Edge>,
    /// The one before. Its clusters stay, for requests on connections that are still open.
    before: Option<Edge>,
    loaded: bool,
    serial: u64,
    /// Files as last written, to leave unchanged ones alone.
    files: BTreeMap<String, Vec<u8>>,
}

impl EdgeProxy {
    pub fn new(s: &Settings) -> io::Result<EdgeProxy> {
        let run = s.run.join("edge");
        let (config, admin) = (run.join("config"), run.join("admin"));
        fs::create_dir_all(&config)?;
        fs::create_dir_all(&admin)?;
        let owner = Slot(SLOT).first_id() + USER;
        for d in [&config, &admin] {
            sys::chown(d, owner, owner)?;
        }
        let one = tokio::sync::Mutex::default();
        let keep = s.data.join("edge");
        Ok(EdgeProxy {
            config,
            admin,
            keep,
            ca: s.data.join("edge-ca.pem"),
            image: s.envoy.clone(),
            one,
            revision: AtomicU64::new(0),
        })
    }
    pub fn folders(&self) -> Vec<(PathBuf, String, bool)> {
        vec![(self.config.clone(), INSIDE.into(), true), (self.admin.clone(), "/run/edge".into(), false)]
    }
    fn assignment(&self) -> Assignment {
        let check = Check {
            probe: Probe::Tcp { port: HTTP },
            every_ms: 1000,
            timeout_ms: 1000,
            failures: 3,
            within_ms: 300_000,
        };
        let main = Container {
            name: "main".into(),
            role: Role::Main,
            after: vec![],
            image: self.image.clone(),
            command: Some(
                ["envoy", "-c", "/etc/edge/envoy.json", "--log-level", "warn"].map(String::from).into(),
            ),
            args: None,
            workdir: None,
            user: Some((USER, USER)),
            env: vec![],
            files: vec![],
            ports: vec![],
            scratch: vec![],
            cpu_milli: 500,
            cpu_max_milli: None,
            memory_bytes: 512 << 20,
            processes: 256,
            started: Some(check.clone()),
            ready: Some(check),
            stuck: None,
            stop_signal: None,
            relax: vec![],
        };
        Assignment {
            copy: copy_id(),
            // Another image or other settings of ours are a new revision of the same copy.
            revision: 1,
            workload: "System/edge".into(),
            workload_id: copy_id(),
            namespace_path: "/".into(),
            version: self.image.clone(),
            restart: Restart::Always,
            containers: vec![main],
            volumes: vec![],
            secrets: vec![],
            search_domain: "internal".into(),
            grace_seconds: 10,
        }
    }

    /// Reads what was in force before the restart and writes the files again, because they are in
    /// memory. Called before the copies start.
    pub async fn recover(&self, traffic: &Arc<Mutex<Traffic>>) {
        let mut st = self.one.lock().await;
        st.loaded = true;
        match read_json::<Edge>(&self.keep.join("accepted")) {
            Ok(None) => return,
            Ok(Some(e)) => {
                self.revision.store(e.revision, Ordering::Relaxed);
                st.accepted = Some(e);
            }
            Err(e) => return log!("edge proxy: its last configuration cannot be read: {e}"),
        }
        st.serial = kermanich_hold::logs::now_ms();
        let e = st.accepted.clone().expect("just set");
        if let Err(e) = self.write(&mut st, &e, traffic).await {
            log!("edge proxy: {e}");
        }
        if let Err(e) = set_ports(traffic, &e).await {
            log!("edge proxy: {e}");
        }
    }

    /// A new configuration from the core. An error means that the previous one is in force.
    pub async fn set(&self, n: &Arc<Node>, new: Edge) -> Result<(), String> {
        let mut st = self.one.lock().await;
        check(&new)?;
        st.serial = st.serial.max(kermanich_hold::logs::now_ms()) + 1;
        let since = self.write(&mut st, &new, &n.traffic).await?;
        let version = st.serial;
        if new.hosts.is_empty() && st.accepted.is_none() {
            // Nothing to serve and nothing to take back, so no proxy is needed.
            return Ok(());
        }
        n.assign(self.assignment()).await;
        let r = self.confirm(version, &since).await;
        let r = match r {
            Ok(()) => set_ports(&n.traffic, &new).await,
            e => e,
        };
        if let Err(why) = r {
            let back = st.accepted.clone().unwrap_or(Edge { hosts: vec![], ..new });
            st.serial += 1;
            self.write(&mut st, &back, &n.traffic).await?;
            return Err(why);
        }
        write_json(&self.keep.join("accepted"), &new, 0o600).map_err(|e| e.to_string())?;
        self.revision.store(new.revision, Ordering::Relaxed);
        st.before = st.accepted.replace(new.clone());
        // Copies may have come or gone while nobody could follow them.
        self.write(&mut st, &new, &n.traffic).await.map(drop)
    }
    /// Takes over changed targets, and returns when Envoy uses them.
    pub async fn follow(&self, traffic: &Arc<Mutex<Traffic>>) {
        // A copy never waits long for a configuration that Envoy has not confirmed. Whoever holds
        // the lock looks at the targets again at the end.
        let Ok(mut st) = tokio::time::timeout(Duration::from_secs(3), self.one.lock()).await else { return };
        let Some(e) = st.accepted.clone() else { return };
        let before = st.files.clone();
        if let Err(e) = self.write(&mut st, &e, traffic).await {
            return log!("edge proxy: {e}");
        }
        if st.files == before {
            return;
        }
        let want = clusters(&e, traffic);
        for _ in 0..100 {
            match self.admin("/clusters").await {
                Ok(t) if want.iter().all(|(c, to)| addresses(&t, c) == *to) => return,
                Ok(_) => tokio::time::sleep(Duration::from_millis(30)).await,
                // Without a running proxy nothing goes to the old targets.
                Err(_) => return,
            }
        }
        log!("edge proxy: it did not take over the changed copies within 3 s");
    }
    pub fn revision(&self) -> u64 {
        self.revision.load(Ordering::Relaxed)
    }
    pub async fn look_after(&self, n: &Arc<Node>) {
        // While a new configuration is tried, there is nothing to look at.
        let Ok((loaded, serves)) = self.one.try_lock().map(|s| (s.loaded, s.accepted.is_some())) else {
            return;
        };
        if !loaded {
            return;
        }
        // Certificates that get old are made again.
        self.follow(&n.traffic).await;
        let ready = n.load_kept(&copy_id()).is_some_and(|k| k.ready);
        if serves && !ready {
            log!("edge proxy: not ready");
        }
    }

    /// What the proxy has counted for each address. `None` while it serves nothing.
    pub async fn counters(&self) -> Option<String> {
        if self.revision() == 0 {
            return None;
        }
        self.admin("/clusters").await.ok()
    }

    /// Waits until Envoy says that it uses this version, or that it refused it.
    async fn confirm(&self, version: u64, since: &str) -> Result<(), String> {
        let begin = tokio::time::Instant::now();
        loop {
            if let Ok(t) = self.admin("/stats?filter=version_text").await {
                if uses(&t, "cluster_manager.cds", version) && uses(&t, "listener_manager.lds", version) {
                    return Ok(());
                }
                if let Ok(d) = self.admin("/config_dump").await
                    && let Some(why) = refusal(&d, since)
                {
                    return Err(why);
                }
            }
            // The first start includes getting the image.
            if begin.elapsed() > Duration::from_secs(300) {
                return Err("the edge proxy did not confirm the configuration within 5 minutes".into());
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }
    async fn admin(&self, path: &str) -> io::Result<String> {
        let ask = async {
            let mut s = UnixStream::connect(self.admin.join("admin.sock")).await?;
            s.write_all(format!("GET {path} HTTP/1.1\r\nHost: edge\r\nConnection: close\r\n\r\n").as_bytes())
                .await?;
            let mut t = Vec::new();
            s.read_to_end(&mut t).await?;
            Ok::<_, io::Error>(t)
        };
        body(&tokio::time::timeout(Duration::from_secs(2), ask).await??)
            .ok_or_else(|| io::Error::other("the edge proxy gave no readable answer"))
    }

    /// Writes what changed, and gives the time just before Envoy could see the last file.
    async fn write(&self, st: &mut State, e: &Edge, traffic: &Arc<Mutex<Traffic>>) -> Result<String, String> {
        let mut files: BTreeMap<String, Vec<u8>> = BTreeMap::new();
        let mut put =
            |name: &str, v: Value| files.insert(name.into(), serde_json::to_vec(&v).unwrap_or_default());
        put("envoy.json", bootstrap());
        let mut all = clusters(e, traffic);
        for old in [&st.accepted, &st.before].into_iter().flatten() {
            all.extend(clusters(old, traffic));
        }
        for (c, to) in &all {
            put(&format!("{c}.json"), endpoints(c, to));
        }
        let mut certificates = Vec::new();
        for h in &e.hosts {
            let (name, cert, key) = self.certificate(&h.hosts)?;
            files.insert(format!("{name}.crt"), cert);
            files.insert(format!("{name}.key"), key);
            certificates.push(name);
        }
        files.insert("cds.json".into(), serde_json::to_vec(&cds(all.keys(), st.serial)).unwrap_or_default());
        files.insert(
            "lds.json".into(),
            serde_json::to_vec(&lds(e, &certificates, st.serial)).unwrap_or_default(),
        );
        // Files that others point to come first; `cds` before `lds`, which names the clusters.
        let last = |n: &str| match n {
            "cds.json" => 1,
            "lds.json" => 2,
            _ => 0,
        };
        let mut names: Vec<&String> = files.keys().collect();
        names.sort_by_key(|n| last(n));
        let owner = Slot(SLOT).first_id() + USER;
        let mut since = timestamp();
        for n in names {
            if n == "lds.json" {
                self.clusters_known(st.serial).await;
                since = timestamp();
            }
            if st.files.get(n) != Some(&files[n]) {
                // Prepared elsewhere, so that Envoy only ever sees the finished file appear.
                let tmp = self.admin.parent().unwrap_or(&self.admin).join("new");
                fs::write(&tmp, &files[n])
                    .and_then(|()| {
                        fs::set_permissions(&tmp, std::os::unix::fs::PermissionsExt::from_mode(0o400))
                    })
                    .and_then(|()| sys::chown(&tmp, owner, owner))
                    .and_then(|()| fs::rename(&tmp, self.config.join(n)))
                    .map_err(|e| format!("cannot write {n}: {e}"))?;
            }
        }
        for f in fs::read_dir(&self.config).map_err(|e| e.to_string())?.flatten() {
            if !files.contains_key(&*f.file_name().to_string_lossy()) {
                let _ = fs::remove_file(f.path());
            }
        }
        st.files = files;
        Ok(since)
    }
    /// Routes come after the clusters they lead to. Short, because a proxy that does not run yet
    /// reads both in the right order by itself.
    async fn clusters_known(&self, version: u64) {
        for _ in 0..50 {
            match self.admin("/stats?filter=version_text").await {
                Ok(t) if !uses(&t, "cluster_manager.cds", version) => {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
                _ => return,
            }
        }
    }

    // ---- certificates ----

    /// Name, certificate and key for these hosts, kept on disk and made again after 60 days.
    fn certificate(&self, hosts: &[String]) -> Result<(String, Vec<u8>, Vec<u8>), String> {
        let id = &hex(&Sha256::digest(hosts.join(" ")))[..16];
        let (c, k) = (self.keep.join(format!("{id}.crt")), self.keep.join(format!("{id}.key")));
        let age = fs::metadata(&c).and_then(|m| m.modified()).ok().and_then(|t| t.elapsed().ok());
        if age.is_none_or(|a| a > Duration::from_secs(60 * 86_400)) || !k.exists() {
            let (cert, key) =
                self.sign(hosts).map_err(|e| format!("certificate for {}: {e}", hosts.join(", ")))?;
            write_file(&k, key.as_bytes(), 0o600).map_err(|e| e.to_string())?;
            write_file(&c, cert.as_bytes(), 0o600).map_err(|e| e.to_string())?;
        }
        let (cert, key) =
            (fs::read(&c).map_err(|e| e.to_string())?, fs::read(&k).map_err(|e| e.to_string())?);
        // Envoy reads the files once, so another content needs another name.
        Ok((format!("cert-{}", &hex(&Sha256::digest(&cert))[..16]), cert, key))
    }
    fn sign(&self, hosts: &[String]) -> Result<(String, String), Box<dyn std::error::Error>> {
        use rcgen::{CertificateParams, DnType, IsCa, Issuer, KeyPair, KeyUsagePurpose};
        use time::{Duration as Days, OffsetDateTime};
        let now = OffsetDateTime::now_utc();
        let key_file = self.keep.join("ca.key");
        let mut p = CertificateParams::default();
        p.distinguished_name.push(DnType::CommonName, "kermanich local CA");
        p.is_ca = IsCa::Ca(rcgen::BasicConstraints::Constrained(0));
        p.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        p.not_before = now - Days::days(1);
        p.not_after = now + Days::days(3650);
        let key = if key_file.exists() {
            KeyPair::from_pem(&fs::read_to_string(&key_file)?)?
        } else {
            let k = KeyPair::generate()?;
            write_file(&key_file, k.serialize_pem().as_bytes(), 0o600)?;
            k
        };
        if !self.ca.exists() {
            write_file(&self.ca, p.self_signed(&key)?.pem().as_bytes(), 0o644)?;
        }
        let ca = Issuer::new(p, key);
        let mut leaf = CertificateParams::new(hosts.to_vec())?;
        leaf.distinguished_name.push(DnType::CommonName, hosts.first().map_or("", |h| h.as_str()));
        leaf.use_authority_key_identifier_extension = true;
        leaf.not_before = now - Days::days(1);
        leaf.not_after = now + Days::days(90);
        let key = KeyPair::generate()?;
        Ok((leaf.signed_by(&key, &ca)?.pem(), key.serialize_pem()))
    }
}

async fn set_ports(traffic: &Arc<Mutex<Traffic>>, e: &Edge) -> Result<(), String> {
    let ports = (!e.hosts.is_empty()).then(|| EdgePorts {
        address: Slot(SLOT).address(),
        http: e.http_port,
        https: e.https_port,
    });
    let t = traffic.clone();
    sys::blocking(move || t.lock().unwrap().set_edge(ports)).await
}
/// What can be refused without asking Envoy.
fn check(e: &Edge) -> Result<(), String> {
    let mut seen = BTreeSet::new();
    for h in &e.hosts {
        if h.hosts.is_empty() {
            return Err(format!("{} names no host", h.route));
        }
        // Envoy takes these, but they would never fit a request.
        if let Some(r) = h.rules.iter().find(|r| !r.path.starts_with('/') || r.path.contains(['?', '#'])) {
            return Err(format!("{}: `{}` is not a path", h.route, r.path));
        }
        for n in &h.hosts {
            let plain = n.strip_prefix("*.").unwrap_or(n);
            let ok = !plain.is_empty()
                && plain
                    .split('.')
                    .all(|l| !l.is_empty() && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'));
            if !ok {
                return Err(format!("{}: `{n}` is not a host name", h.route));
            }
            if !seen.insert(n.to_ascii_lowercase()) {
                return Err(format!("{}: host `{n}` is already served by another route", h.route));
            }
        }
    }
    Ok(())
}
fn cluster(r: &EdgeRule) -> String {
    format!("s-{}-{}", r.service, r.port)
}
fn clusters(e: &Edge, traffic: &Arc<Mutex<Traffic>>) -> BTreeMap<String, BTreeSet<(Ipv4Addr, u16)>> {
    let t = traffic.lock().unwrap();
    let rules = e.hosts.iter().flat_map(|h| &h.rules);
    rules.map(|r| (cluster(r), t.targets(&r.service, r.port).into_iter().collect())).collect()
}
/// Addresses of a cluster in the text of Envoy's `/clusters`.
fn addresses(text: &str, cluster: &str) -> BTreeSet<(Ipv4Addr, u16)> {
    let lines = text.lines().filter_map(|l| l.strip_prefix(cluster)?.strip_prefix("::"));
    lines
        .filter_map(|l| l.split("::").next()?.parse::<std::net::SocketAddrV4>().ok())
        .map(|a| (*a.ip(), a.port()))
        .collect()
}
/// Body of a complete answer with code 200, also when it came in chunks.
fn body(answer: &[u8]) -> Option<String> {
    let end = answer.windows(4).position(|w| w == b"\r\n\r\n")?;
    let head = String::from_utf8_lossy(&answer[..end]).to_ascii_lowercase();
    let mut rest = &answer[end + 4..];
    if head.split(' ').nth(1) != Some("200") {
        return None;
    }
    if !head.contains("transfer-encoding: chunked") {
        return Some(String::from_utf8_lossy(rest).into_owned());
    }
    let mut out = Vec::new();
    loop {
        let n = rest.windows(2).position(|w| w == b"\r\n")?;
        let size = usize::from_str_radix(std::str::from_utf8(&rest[..n]).ok()?.trim(), 16).ok()?;
        rest = &rest[n + 2..];
        if size == 0 {
            return Some(String::from_utf8_lossy(&out).into_owned());
        }
        out.extend_from_slice(rest.get(..size)?);
        rest = rest.get(size + 2..)?;
    }
}
/// Whether Envoy's statistics name this version as the one in use.
fn uses(stats: &str, what: &str, version: u64) -> bool {
    stats.lines().any(|l| l == format!("{what}.version_text: \"{version}\""))
}
/// Now, as Envoy writes it, without the `Z`. Such texts sort by time.
fn timestamp() -> String {
    let t = time::OffsetDateTime::now_utc();
    let (h, m, s, ms) = t.time().as_hms_milli();
    format!("{}T{h:02}:{m:02}:{s:02}.{ms:03}", t.date())
}
/// The reasons in `/config_dump` for everything that was refused since then. For files Envoy does
/// not say which version it refused, only when.
fn refusal(dump: &str, since: &str) -> Option<String> {
    fn find(v: &Value, since: &str, out: &mut Vec<String>) {
        match v {
            Value::Object(m) => {
                if let Some(e) = m.get("error_state")
                    && e.get("last_update_attempt")
                        .and_then(Value::as_str)
                        .is_some_and(|t| t.trim_end_matches('Z') >= since)
                {
                    out.extend(e.get("details").and_then(Value::as_str).map(str::to_owned));
                }
                m.values().for_each(|v| find(v, since, out));
            }
            Value::Array(l) => l.iter().for_each(|v| find(v, since, out)),
            _ => {}
        }
    }
    let mut out = Vec::new();
    find(&serde_json::from_str(dump).ok()?, since, &mut out);
    // Envoy prints the whole configuration first and the reason last.
    out.iter_mut()
        .for_each(|t| *t = t.split_once(": Proto constraint").map_or(t.clone(), |p| p.1.trim().to_owned()));
    (!out.is_empty()).then(|| out.join("; "))
}

fn file_source(name: &str) -> Value {
    json!({"path_config_source": {"path": format!("{INSIDE}/{name}"), "watched_directory": {"path": INSIDE}},
           "resource_api_version": "V3"})
}
fn bootstrap() -> Value {
    json!({
        "node": {"id": "edge", "cluster": "edge"},
        "admin": {"address": {"pipe": {"path": "/run/edge/admin.sock", "mode": 384}}},
        "dynamic_resources": {"lds_config": file_source("lds.json"), "cds_config": file_source("cds.json")},
        "overload_manager": {"resource_monitors": [{
            "name": "envoy.resource_monitors.global_downstream_max_connections",
            "typed_config": {
                "@type": "type.googleapis.com/envoy.extensions.resource_monitors.downstream_connections.v3.DownstreamConnectionsConfig",
                "max_active_downstream_connections": 20000
            }
        }]},
    })
}
fn endpoints(cluster: &str, to: &BTreeSet<(Ipv4Addr, u16)>) -> Value {
    let one = |(a, p): &(Ipv4Addr, u16)| json!({"endpoint": {"address": {"socket_address": {"address": a.to_string(), "port_value": p}}}});
    let version = hex(&Sha256::digest(format!("{to:?}")))[..16].to_owned();
    json!({"version_info": version, "resources": [{
        "@type": "type.googleapis.com/envoy.config.endpoint.v3.ClusterLoadAssignment",
        "cluster_name": cluster,
        "endpoints": [{"lb_endpoints": to.iter().map(one).collect::<Vec<_>>()}],
    }]})
}
fn cds<'a>(names: impl Iterator<Item = &'a String>, serial: u64) -> Value {
    let one = |c: &String| {
        json!({
            "@type": "type.googleapis.com/envoy.config.cluster.v3.Cluster",
            "name": c, "type": "EDS", "connect_timeout": "2s", "lb_policy": "LEAST_REQUEST",
            "eds_cluster_config": {"eds_config": file_source(&format!("{c}.json"))},
            "common_lb_config": {"healthy_panic_threshold": {"value": 0}},
        })
    };
    json!({"version_info": serial.to_string(), "resources": names.map(one).collect::<Vec<_>>()})
}
fn routes(h: &EdgeHost) -> Value {
    let mut rules: Vec<&EdgeRule> = h.rules.iter().collect();
    // An exact path wins over a prefix, a longer prefix over a shorter one.
    rules.sort_by_key(|r| (r.path.ends_with('/'), std::cmp::Reverse(r.path.len())));
    let one = |r: &&EdgeRule| {
        let m = match r.path.strip_suffix('/') {
            Some("") => json!({"prefix": "/"}),
            Some(p) => json!({"path_separated_prefix": p}),
            None => json!({"path": r.path}),
        };
        json!({"match": m, "route": {
            "cluster": cluster(r),
            "timeout": format!("{}.{:03}s", r.timeout_ms / 1000, r.timeout_ms % 1000),
            // Only failures where the program cannot have seen the request.
            "retry_policy": {"retry_on": "connect-failure,refused-stream,reset-before-request", "num_retries": 2},
        }})
    };
    Value::Array(rules.iter().map(one).collect())
}
fn manager(name: &str, hosts: Vec<Value>, https: bool) -> Value {
    json!({"name": "http", "typed_config": {
        "@type": "type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager",
        "stat_prefix": name,
        "use_remote_address": true,
        "strip_any_host_port": true,
        "normalize_path": true,
        "merge_slashes": true,
        "path_with_escaped_slashes_action": "REJECT_REQUEST",
        "server_name": "kermanich",
        "common_http_protocol_options": {"idle_timeout": "300s", "headers_with_underscores_action": "REJECT_REQUEST"},
        "request_headers_timeout": "10s",
        "upgrade_configs": [{"upgrade_type": "websocket"}],
        // We keep the order ourselves. A route without its cluster answers 503 and refuses nothing.
        "route_config": {"name": name, "virtual_hosts": hosts, "validate_clusters": false},
        "http_filters": [{"name": "router", "typed_config": {
            "@type": "type.googleapis.com/envoy.extensions.filters.http.router.v3.Router"}}],
        "codec_type": if https { "AUTO" } else { "HTTP1" },
    }})
}
fn lds(e: &Edge, certificates: &[String], serial: u64) -> Value {
    let plain: Vec<Value> = e
        .hosts
        .iter()
        .filter(|h| h.http != HttpMode::Off)
        .map(|h| {
            let routes = match h.http {
                HttpMode::Redirect => {
                    let mut to = json!({"https_redirect": true});
                    if e.https_port != 443 {
                        to["port_redirect"] = e.https_port.into();
                    }
                    json!([{"match": {"prefix": "/"}, "redirect": to}])
                }
                _ => routes(h),
            };
            json!({"name": h.route, "domains": h.hosts, "routes": routes})
        })
        .collect();
    let chains: Vec<Value> = e
        .hosts
        .iter()
        .zip(certificates)
        .map(|(h, c)| {
            let host = json!({"name": h.route, "domains": h.hosts, "routes": routes(h)});
            json!({
                "filter_chain_match": {"server_names": h.hosts},
                "transport_socket": {"name": "tls", "typed_config": {
                    "@type": "type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.DownstreamTlsContext",
                    "common_tls_context": {
                        "alpn_protocols": ["h2", "http/1.1"],
                        "tls_params": {"tls_minimum_protocol_version": "TLSv1_2"},
                        "tls_certificates": [{
                            "certificate_chain": {"filename": format!("{INSIDE}/{c}.crt")},
                            "private_key": {"filename": format!("{INSIDE}/{c}.key")},
                        }],
                    },
                }},
                "filters": [manager("https", vec![host], true)],
            })
        })
        .collect();
    let listener = |name: &str, port: u16, chains: Value, tls: bool| {
        let mut l = json!({
            "@type": "type.googleapis.com/envoy.config.listener.v3.Listener",
            "name": name,
            "address": {"socket_address": {"address": "0.0.0.0", "port_value": port}},
            "per_connection_buffer_limit_bytes": 32768,
            "filter_chains": chains,
        });
        if tls {
            l["listener_filters"] = json!([{"name": "tls", "typed_config": {
                "@type": "type.googleapis.com/envoy.extensions.filters.listener.tls_inspector.v3.TlsInspector"}}]);
        }
        l
    };
    let mut all = vec![listener("http", HTTP, json!([{"filters": [manager("http", plain, false)]}]), false)];
    if !chains.is_empty() {
        all.push(listener("https", HTTPS, Value::Array(chains), true));
    }
    json!({"version_info": serial.to_string(), "resources": all})
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(path: &str) -> EdgeRule {
        EdgeRule { path: path.into(), service: Id::from_parts(1, 1), port: 80, timeout_ms: 1500 }
    }
    fn host(route: &str, hosts: &[&str], rules: &[&str]) -> EdgeHost {
        EdgeHost {
            route: route.into(),
            hosts: hosts.iter().map(|h| (*h).to_string()).collect(),
            http: HttpMode::Redirect,
            rules: rules.iter().map(|p| rule(p)).collect(),
        }
    }
    fn edge(hosts: Vec<EdgeHost>) -> Edge {
        Edge { revision: 1, http_port: 80, https_port: 8444, hosts }
    }
    #[test]
    fn refuses_double_and_wrong_hosts() {
        assert!(check(&edge(vec![host("a", &["x.y", "*.z.y"], &["/"])])).is_ok());
        assert!(check(&edge(vec![host("a", &["x.y"], &[]), host("b", &["X.y"], &[])])).is_err());
        assert!(check(&edge(vec![host("a", &["x.y"], &["/ok", "wrong"])])).is_err());
        for bad in ["", "*", "a..b", "a b", "*.*.b"] {
            assert!(check(&edge(vec![host("a", &[bad], &[])])).is_err(), "{bad}");
        }
    }
    #[test]
    fn exact_before_long_before_short() {
        let r = routes(&host("a", &["x"], &["/", "/api/", "/api/v2/", "/health"]));
        let m: Vec<_> = r.as_array().unwrap().iter().map(|r| r["match"].clone()).collect();
        assert_eq!(
            m,
            [
                json!({"path": "/health"}),
                json!({"path_separated_prefix": "/api/v2"}),
                json!({"path_separated_prefix": "/api"}),
                json!({"prefix": "/"}),
            ]
        );
        assert_eq!(r[0]["route"]["timeout"], "1.500s");
    }
    #[test]
    fn reads_what_envoy_says() {
        let whole = b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n3\r\nabc\r\n2\r\nde\r\n0\r\n\r\n";
        assert_eq!(body(whole).as_deref(), Some("abcde"));
        assert_eq!(body(&whole[..whole.len() - 12]), None);
        assert_eq!(body(b"HTTP/1.1 426 Upgrade\r\n\r\nx"), None);
        let t = "s-a-80::observability_name::s-a-80\ns-a-80::100.64.0.5:8080::cx_active::0\ns-a-80::100.64.0.5:8080::weight::1\n";
        assert_eq!(addresses(t, "s-a-80"), BTreeSet::from([(Ipv4Addr::new(100, 64, 0, 5), 8080)]));
        let d = r#"{"configs":[{"dynamic_listeners":[{"name":"http","error_state":{"last_update_attempt":"2026-12-19T19:46:04.680Z","details":"no"}}]}]}"#;
        assert_eq!(refusal(d, "2026-12-19T19:46:04.679"), Some("no".into()));
        assert_eq!(refusal(d, "2026-12-19T19:46:04.681"), None);
        assert!(timestamp().as_str() > "2026-01-01T" && timestamp().len() == 23);
        assert!(uses("a.version_text: \"12\"\n", "a", 12) && !uses("a.version_text: \"123\"\n", "a", 12));
    }
}
