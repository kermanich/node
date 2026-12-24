//! Paths and the two settings files.
use crate::joining;
use kermanich_file::{Doc, known};
use kermanich_model::{Id, Value, units};
use kermanich_proto::{join::Accepted, mode::Says};
use std::{fs, io, net::Ipv4Addr, path::PathBuf};

#[derive(Clone, Debug)]
pub struct Settings {
    /// Sockets of the other programs: `/run/kermanich`.
    pub peers: PathBuf,
    /// Ours, in memory: `/run/kermanich-node`.
    pub run: PathBuf,
    /// Ours, on disk: `/var/lib/kermanich-node`.
    pub data: PathBuf,
    pub hosts_file: PathBuf,
    pub installation: String,
    /// What the notes of this machine say about its installation.
    pub mode: Says,
    pub node: Id,
    pub name: String,
    /// Registries that may be reached without TLS. Everything else is HTTPS only.
    pub plain_http: Vec<String>,
    /// LVM volume group for volumes. Without one, a file of 50 GiB is used, for `dev` only.
    pub volume_group: Option<String>,
    /// `volumesPromise: 1.5`: how much more may be promised to volumes than the disk has. 1 without it.
    pub volumes_promise: f64,
    pub envoy: String,
    /// `edgeConnections`: how many connections from outside the proxy takes at once, for each of its ports.
    pub edge_connections: u32,
    /// Where people reach the port for https, if something before this machine gives it another number: `kermanich dev`
    /// says so here. Only redirects from http need it.
    pub https_outside: Option<u16>,
    /// Under which other nodes reach this one, if it is not the one that leads to the core.
    pub address: Option<Ipv4Addr>,
    /// `reserve: {cpu: 500m, memory: 2Gi}`: what the system and the core keep, instead of our guess.
    pub keep: (Option<u64>, Option<u64>),
    /// `scratch: 40Gi`: the part of the disk for scratch space of copies. 0: no limit, as in build 1.
    pub scratch: Option<u64>,
    /// `programs: false`. Only a core that has never seen this machine listens to it.
    pub closed: bool,
    /// `ups: rack1@10.0.0.5:3493`: the UPS behind this machine, as Network UPS Tools knows it.
    pub ups: Option<crate::ups::Ups>,
    /// Names in `node.yaml` that nobody knows, one sentence for each. The agent starts all the same: a machine that
    /// stays away because of a letter would be worse.
    pub unknown: Vec<String>,
    /// This machine runs no core of its own and has joined one.
    pub joined: Option<Accepted>,
}

/// Official image `envoyproxy/envoy:distroless-v1.40.2`, for both CPU types.
pub const ENVOY: &str =
    "docker.io/envoyproxy/envoy@sha256:09ca6f2140a61ad8df11779a4a30d52b48433d444466328494f9188c9c35eded";

impl Settings {
    /// The courier: beside the core, or on a machine that joined, the agent's own way to a core's.
    pub fn courier(&self) -> PathBuf {
        if self.joined.is_some() { &self.run } else { &self.peers }.join("courier.sock")
    }
    pub fn data() -> PathBuf {
        path("KERMANICH_DATA", "/var/lib/kermanich-node")
    }
    /// A machine that joined has its own notes. The first one, with the core, has a file from the
    /// installer.
    pub fn load() -> Result<Settings, String> {
        if let Some(j) = joining::joined(&Settings::data())? {
            let s = Settings::own(&j.installation, j.node.clone(), &j.name)?;
            return Ok(Settings { mode: Says::of_word(&j.mode), joined: Some(j), ..s });
        }
        let file = path("KERMANICH_ETC", "/etc/kermanich").join("installation.yaml");
        let at = |what: &str| format!("{}: `{what}` is missing or wrong", file.display());
        let v = read(&file)?.map(|d| d.value).ok_or_else(|| {
            format!(
                "{} does not exist, and this machine has not joined: kermanich-node join <token>",
                file.display()
            )
        })?;
        let installation = text(&v, "installation").ok_or_else(|| at("installation"))?;
        let node = text(&v, "node.id").and_then(|s| Id::parse(&s)).ok_or_else(|| at("node.id"))?;
        let s = Settings::own(&installation, node, &text(&v, "node.name").ok_or_else(|| at("node.name"))?)?;
        Ok(Settings { mode: Says::of_file(&v), ..s })
    }
    /// Before joining, only to say what this machine is.
    pub fn unjoined(name: &str) -> Settings {
        Settings::own("", Id::from_parts(0, 0), name).unwrap_or_else(|e| {
            eprintln!("{e}");
            std::process::exit(1)
        })
    }
    fn own(installation: &str, node: Id, name: &str) -> Result<Settings, String> {
        let own = read(&path("KERMANICH_ETC", "/etc/kermanich").join("node.yaml"))?;
        let unknown = own.as_ref().map(|d| known::unknown("node.yaml", d, known::NODE)).unwrap_or_default();
        let own = own.map_or(Value::Null, |d| d.value);
        let plain_http = match own.get("plainHttpRegistries") {
            None | Some(Value::Null) => vec![],
            Some(l) => l.parse().map_err(|e| format!("node.yaml: plainHttpRegistries: {e}"))?,
        };
        let address = match text(&own, "address").map(|a| a.parse()) {
            None => None,
            Some(Ok(a)) => Some(a),
            Some(Err(_)) => return Err("node.yaml: `address` is not an IPv4 address".into()),
        };
        let keep = |k: &str, read: fn(&str) -> Option<u64>| match own.get("reserve").and_then(|r| r.get(k)) {
            None | Some(Value::Null) => Ok(None),
            Some(Value::Int(n)) => read(&n.to_string()).map(Some).ok_or(k.to_owned()),
            Some(v) => v.as_text().and_then(read).map(Some).ok_or(k.to_owned()),
        };
        let scratch = match own.get("scratch") {
            None | Some(Value::Null) => None,
            Some(Value::Int(0)) => Some(0),
            Some(v) => {
                let n = v.as_text().and_then(units::size);
                Some(n.ok_or("node.yaml: `scratch` is not like 40Gi")?)
            }
        };
        let wrong = |k: String| format!("node.yaml: `reserve.{k}` is not like 500m or 2Gi");
        let keep = (keep("cpu", units::cpu).map_err(wrong)?, keep("memory", units::size).map_err(wrong)?);
        let volumes_promise = match own.get("volumesPromise") {
            None | Some(Value::Null) => 1.0,
            Some(v) => {
                let t = v
                    .as_text()
                    .map_or_else(|| v.to_json().map(|j| j.to_string()).unwrap_or_default(), str::to_owned);
                let n = t.parse().ok().filter(|n| (1.0..=10.0).contains(n));
                n.ok_or("node.yaml: `volumesPromise` is a number from 1 to 10")?
            }
        };
        let edge_connections = match own.get("edgeConnections") {
            None | Some(Value::Null) => 4000,
            Some(Value::Int(n @ 100..=100_000)) => *n as u32,
            Some(_) => return Err("node.yaml: `edgeConnections` is a number from 100 to 100000".into()),
        };
        let https_outside = match std::env::var("KERMANICH_HTTPS_OUTSIDE") {
            Err(_) => None,
            Ok(p) => Some(p.parse().map_err(|_| format!("KERMANICH_HTTPS_OUTSIDE: `{p}` is not a port"))?),
        };
        let closed = match own.get("programs") {
            None | Some(Value::Null) => false,
            Some(v) => !v.as_bool().ok_or("node.yaml: `programs` is true or false")?,
        };
        let ups = match own.get("ups") {
            None | Some(Value::Null) => None,
            Some(v) => Some(crate::ups::Ups::parse(v.as_text().unwrap_or_default())?),
        };
        Ok(Settings {
            mode: Says::Production,
            ups,
            keep,
            volumes_promise,
            scratch,
            closed,
            peers: path("KERMANICH_RUN", "/run/kermanich"),
            run: path("KERMANICH_NODE_RUN", "/run/kermanich-node"),
            data: Settings::data(),
            hosts_file: "/etc/hosts".into(),
            installation: installation.into(),
            node,
            name: name.into(),
            plain_http,
            volume_group: text(&own, "volumeGroup"),
            envoy: text(&own, "envoyImage").unwrap_or_else(|| ENVOY.into()),
            edge_connections,
            https_outside,
            address,
            unknown,
            joined: None,
        })
    }
}
/// Whether a TPM shall seal the node's own keys (`vault.rs`). `node.yaml`: `tpm: auto`, the default, or `off`.
pub fn tpm() -> Result<bool, String> {
    let own = read(&path("KERMANICH_ETC", "/etc/kermanich").join("node.yaml"))?;
    match own.map_or(Value::Null, |d| d.value).get("tpm") {
        None | Some(Value::Null) => Ok(true),
        Some(v) if v.as_text() == Some("auto") => Ok(true),
        // YAML reads a bare `off` as false in some versions.
        Some(v) if v.as_text() == Some("off") || v.as_bool() == Some(false) => Ok(false),
        Some(_) => Err("node.yaml: `tpm` is `auto` or `off`".into()),
    }
}
fn path(variable: &str, or: &str) -> PathBuf {
    PathBuf::from(std::env::var_os(variable).unwrap_or_else(|| or.into()))
}
fn text(v: &Value, p: &str) -> Option<String> {
    v.get(p).and_then(Value::as_text).map(str::to_owned)
}
/// `None` when the file does not exist. A file that cannot be read is an error.
fn read(p: &std::path::Path) -> Result<Option<Doc>, String> {
    let b = match fs::read(p) {
        Ok(b) => b,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("{}: {e}", p.display())),
    };
    let name = p.display().to_string();
    let docs = kermanich_file::parse(&name, &b).map_err(|e| format!("{name}: {e}"))?;
    Ok(docs.into_iter().next())
}
