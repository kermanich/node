//! Paths and the two settings files.
use crate::joining;
use kermanich_model::{Id, Value};
use kermanich_proto::join::Accepted;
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
    pub node: Id,
    pub name: String,
    /// Registries that may be reached without TLS. Everything else is HTTPS only.
    pub plain_http: Vec<String>,
    /// LVM volume group for volumes. Without one, a file of 50 GiB is used, for `dev` only.
    pub volume_group: Option<String>,
    pub envoy: String,
    /// Under which other nodes reach this one, if it is not the one that leads to the core.
    pub address: Option<Ipv4Addr>,
    /// This machine runs no core of its own and has joined one.
    pub joined: Option<Accepted>,
}

/// Official image `envoyproxy/envoy:distroless-v1.40.2`, for both CPU types.
pub const ENVOY: &str =
    "docker.io/envoyproxy/envoy@sha256:09ca6f2140a61ad8df11779a4a30d52b48433d444466328494f9188c9c35eded";

impl Settings {
    pub fn data() -> PathBuf {
        path("KERMANICH_DATA", "/var/lib/kermanich-node")
    }
    /// A machine that joined has its own notes. The first one, with the core, has a file from the
    /// installer.
    pub fn load() -> Result<Settings, String> {
        if let Some(j) = joining::joined(&Settings::data())? {
            let s = Settings::own(&j.installation, j.node.clone(), &j.name)?;
            return Ok(Settings { joined: Some(j), ..s });
        }
        let file = path("KERMANICH_ETC", "/etc/kermanich").join("installation.yaml");
        let at = |what: &str| format!("{}: `{what}` is missing or wrong", file.display());
        let v = read(&file)?.ok_or_else(|| {
            format!(
                "{} does not exist, and this machine has not joined: kermanich-node join <token>",
                file.display()
            )
        })?;
        let installation = text(&v, "installation").ok_or_else(|| at("installation"))?;
        let node = text(&v, "node.id").and_then(|s| Id::parse(&s)).ok_or_else(|| at("node.id"))?;
        Settings::own(&installation, node, &text(&v, "node.name").ok_or_else(|| at("node.name"))?)
    }
    /// Before joining, only to say what this machine is.
    pub fn unjoined(name: &str) -> Settings {
        Settings::own("", Id::from_parts(0, 0), name).unwrap_or_else(|e| {
            eprintln!("{e}");
            std::process::exit(1)
        })
    }
    fn own(installation: &str, node: Id, name: &str) -> Result<Settings, String> {
        let own = read(&path("KERMANICH_ETC", "/etc/kermanich").join("node.yaml"))?.unwrap_or(Value::Null);
        let plain_http = match own.get("plainHttpRegistries") {
            None | Some(Value::Null) => vec![],
            Some(l) => l.parse().map_err(|e| format!("node.yaml: plainHttpRegistries: {e}"))?,
        };
        let address = match text(&own, "address").map(|a| a.parse()) {
            None => None,
            Some(Ok(a)) => Some(a),
            Some(Err(_)) => return Err("node.yaml: `address` is not an IPv4 address".into()),
        };
        Ok(Settings {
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
            address,
            joined: None,
        })
    }
}
fn path(variable: &str, or: &str) -> PathBuf {
    PathBuf::from(std::env::var_os(variable).unwrap_or_else(|| or.into()))
}
fn text(v: &Value, p: &str) -> Option<String> {
    v.get(p).and_then(Value::as_text).map(str::to_owned)
}
/// `None` when the file does not exist. A file that cannot be read is an error.
fn read(p: &std::path::Path) -> Result<Option<Value>, String> {
    let b = match fs::read(p) {
        Ok(b) => b,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("{}: {e}", p.display())),
    };
    let name = p.display().to_string();
    let docs = kermanich_file::parse(&name, &b).map_err(|e| format!("{name}: {e}"))?;
    Ok(docs.into_iter().next().map(|d| d.value))
}
