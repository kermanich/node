//! Paths and the two settings files.
use kermanich_model::{Id, Value};
use std::{fs, io, path::PathBuf};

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
}

/// Official image `envoyproxy/envoy:distroless-v1.40.2`, for both CPU types.
pub const ENVOY: &str =
    "docker.io/envoyproxy/envoy@sha256:09ca6f2140a61ad8df11779a4a30d52b48433d444466328494f9188c9c35eded";

impl Settings {
    pub fn load() -> Result<Settings, String> {
        let var = |n: &str, or: &str| PathBuf::from(std::env::var_os(n).unwrap_or_else(|| or.into()));
        let etc = var("KERMANICH_ETC", "/etc/kermanich");
        let file = etc.join("installation.yaml");
        let at = |what: &str| format!("{}: `{what}` is missing or wrong", file.display());
        let v = read(&file)?.ok_or_else(|| format!("{} does not exist", file.display()))?;
        let text = |v: &Value, p: &str| v.get(p).and_then(Value::as_text).map(str::to_owned);
        let own = read(&etc.join("node.yaml"))?.unwrap_or(Value::Null);
        let plain_http = match own.get("plainHttpRegistries") {
            None | Some(Value::Null) => vec![],
            Some(l) => l.parse().map_err(|e| format!("node.yaml: plainHttpRegistries: {e}"))?,
        };
        Ok(Settings {
            peers: var("KERMANICH_RUN", "/run/kermanich"),
            run: var("KERMANICH_NODE_RUN", "/run/kermanich-node"),
            data: var("KERMANICH_DATA", "/var/lib/kermanich-node"),
            hosts_file: "/etc/hosts".into(),
            installation: text(&v, "installation").ok_or_else(|| at("installation"))?,
            node: text(&v, "node.id").and_then(|s| Id::parse(&s)).ok_or_else(|| at("node.id"))?,
            name: text(&v, "node.name").ok_or_else(|| at("node.name"))?,
            plain_http,
            volume_group: text(&own, "volumeGroup"),
            envoy: text(&own, "envoyImage").unwrap_or_else(|| ENVOY.into()),
        })
    }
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
