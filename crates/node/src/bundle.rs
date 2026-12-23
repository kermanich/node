//! Turns one container of an assignment into the settings for the low-level runtime. Pure, so
//! that the safety defaults can be tested without a kernel.
use crate::{images, seccomp};
use kermanich_hold::plan;
use kermanich_proto::node::*;
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
};

/// What the sandbox prepared for one container.
pub struct Place<'a> {
    pub copy: &'a str,
    pub hostname: &'a str,
    pub root: PathBuf,
    /// Folder with `user` and `net`.
    pub namespaces: PathBuf,
    /// A copy that may use the machine has no user namespace, so its rights are real ones.
    pub host: Option<&'a HostAccess>,
    /// Path, `b` or `c`, major and minor number.
    pub devices: Vec<(String, char, u32, u32)>,
    pub first_id: u32,
    pub id_count: u32,
    pub user: (u32, u32),
    /// Complete, with secret values: the result is written to memory only.
    pub env: BTreeMap<String, String>,
    /// Source on the node, path in the container, read-only.
    pub binds: Vec<(PathBuf, String, bool)>,
}

/// Capabilities that images with a root user need to change owner and user. They count only
/// inside the copy's user namespace.
const ROOT_USER: [&str; 6] =
    ["CAP_CHOWN", "CAP_DAC_OVERRIDE", "CAP_FOWNER", "CAP_FSETID", "CAP_SETGID", "CAP_SETUID"];

/// Only for our own proxy: it may send with the addresses of its callers. An assignment from the core
/// that asks for it is refused.
pub const CALLERS: &str = "addresses-of-callers";

/// What this agent can do beyond the first protocol. The core asks for it with `needs`.
pub const ABLE: [&str; 6] =
    ["lasting-address", "host-access", "certificates", "registry-logins", "tokens", "shared-files"];

/// Says no before anything is started.
pub fn refuse(a: &Assignment) -> Result<(), String> {
    let plain = |b: u8| b.is_ascii_alphanumeric() || b"._-".contains(&b);
    if let Some(t) = a.tokens.iter().find(|t| t.file.starts_with('.') || !t.file.bytes().all(plain)) {
        return Err(format!("`{}` is not a name for a token", t.file.escape_default()));
    }
    if let Some(n) = a.needs.iter().find(|n| !ABLE.contains(&n.as_str())) {
        return Err(format!("this node does not know `{n}`"));
    }
    if a.name.as_ref().is_some_and(|n| {
        n.is_empty() || n.len() > 63 || !n.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
    }) {
        return Err("the name is not a usable host name".into());
    }
    if a.lasting_address.is_some_and(|l| !crate::net::within(l, crate::net::RANGES[1])) {
        return Err("the address of the copy is not in the range of lasting addresses".into());
    }
    if let Some(h) = &a.host {
        refuse_host(a, h)?;
    }
    for c in &a.containers {
        for r in &c.relax {
            let ours = r == CALLERS && crate::edge::is_proxy(&a.copy);
            if !ours && !matches!(r.as_str(), "root-user" | "writable-root") {
                return Err(format!("`{}` in container `{}` is not supported", r, c.name));
            }
        }
        if c.name.is_empty()
            || !c.name.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            || ["hold", "crun"].contains(&c.name.as_str())
        {
            return Err(format!("`{}` is not a usable container name", c.name));
        }
        let paths = c.files.iter().map(|f| &f.path).chain(c.scratch.iter().map(|s| &s.path));
        let mounts = a.volumes.iter().map(|v| &v.path).chain(a.shared.iter().map(|s| &s.path));
        for p in paths.chain(mounts) {
            if !p.starts_with('/') || Path::new(p).components().any(|c| c.as_os_str() == "..") {
                return Err(format!("`{p}` is not a full path"));
            }
        }
        for s in &c.scratch {
            if !s.name.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b)) || s.name == ".." {
                return Err(format!("`{}` is not a usable name for scratch space", s.name));
            }
        }
    }
    order(a).map(drop)
}

/// The core has checked the grant. Here only what would break the node itself is refused.
fn refuse_host(a: &Assignment, h: &HostAccess) -> Result<(), String> {
    if h.grant.is_empty() {
        return Err("access to the machine names no grant".into());
    }
    let plain = |p: &str| p.starts_with('/') && !Path::new(p).components().any(|c| c.as_os_str() == "..");
    let cap = |c: &&String| {
        c.strip_prefix("CAP_").is_some_and(|c| c.bytes().all(|b| b.is_ascii_uppercase() || b == b'_'))
    };
    if let Some(c) = h.capabilities.iter().find(|c| !cap(c)) {
        return Err(format!("`{c}` is not a capability"));
    }
    if let Some(d) = h.devices.iter().find(|d| !d.starts_with("/dev/") || !plain(d)) {
        return Err(format!("`{d}` is not a device"));
    }
    for f in &h.folders {
        if !plain(&f.from) || !plain(&f.path) || !a.containers.iter().any(|c| c.name == f.container) {
            return Err(format!("the folder `{}` of the machine cannot be used", f.from));
        }
        // Keys, envelopes and the rules of other copies.
        let from = Path::new(&f.from);
        let ours = ["/var/lib/kermanich", "/var/lib/kermanich-node", "/run/kermanich", "/run/kermanich-node"];
        if ours.iter().any(|o| Path::new(o).starts_with(from) || from.starts_with(o)) {
            return Err(format!("`{}` contains the agent's own files", f.from));
        }
    }
    Ok(())
}

/// Indexes of the containers in start order: what `after` names comes first, main last.
pub fn order(a: &Assignment) -> Result<Vec<usize>, String> {
    let mut done: Vec<usize> = Vec::new();
    let place = |n: &str| a.containers.iter().position(|c| c.name == n);
    while done.len() < a.containers.len() {
        let next = (0..a.containers.len()).find(|i| {
            !done.contains(i) && needs(a, *i).iter().all(|n| place(n).is_some_and(|p| done.contains(&p)))
        });
        done.push(next.ok_or("the containers wait for each other, or for one that does not exist")?);
    }
    Ok(done)
}
/// Names of the containers that must be up, or finished, before container `i` starts.
pub fn needs(a: &Assignment, i: usize) -> Vec<String> {
    let c = &a.containers[i];
    if c.role != Role::Main {
        return c.after.clone();
    }
    a.containers.iter().filter(|o| o.role != Role::Main).map(|o| o.name.clone()).collect()
}

pub fn argv(c: &Container, image: &images::Config) -> Result<Vec<String>, String> {
    let none = Vec::new;
    let v: Vec<String> = match (&c.command, &c.args) {
        (Some(cmd), args) => cmd.iter().chain(args.iter().flatten()).cloned().collect(),
        (None, Some(args)) => {
            image.entrypoint.clone().unwrap_or_else(none).into_iter().chain(args.clone()).collect()
        }
        (None, None) => {
            let all = image.entrypoint.clone().unwrap_or_else(none).into_iter();
            all.chain(image.cmd.clone().unwrap_or_else(none)).collect()
        }
    };
    if v.is_empty() { Err(format!("container `{}` and its image name no program", c.name)) } else { Ok(v) }
}

/// User and group from the assignment or the image. Names are looked up in the image's files.
pub fn user(
    c: &Container,
    image: &images::Config,
    file: impl Fn(&str) -> String,
) -> Result<(u32, u32), (&'static str, String)> {
    let no = |s: String| ("UserInvalid", s);
    let (u, g) = match c.user {
        Some(ids) => ids,
        None => {
            let (u, g) = image.user.split_once(':').map_or((&image.user[..], None), |(u, g)| (u, Some(g)));
            let passwd = file("etc/passwd");
            let row = |f: &str, name: &str, by: usize| -> Option<Vec<String>> {
                let rows = f.lines().map(|l| l.split(':').map(str::to_owned).collect::<Vec<_>>());
                rows.into_iter().find(|r| r.get(by).is_some_and(|x| x == name))
            };
            let number = |r: &Option<Vec<String>>, i: usize| r.as_ref()?.get(i)?.parse::<u32>().ok();
            let uid = match u {
                "" => 0,
                u => u.parse().ok().or_else(|| number(&row(&passwd, u, 0), 2)).ok_or_else(|| {
                    no(format!("the image runs as `{u}`, which its /etc/passwd does not know"))
                })?,
            };
            let gid = match g {
                Some(g) => g
                    .parse()
                    .ok()
                    .or_else(|| number(&row(&file("etc/group"), g, 0), 2))
                    .ok_or_else(|| no(format!("the image's group `{g}` is not in its /etc/group")))?,
                None => number(&row(&passwd, &uid.to_string(), 2), 3).unwrap_or(0),
            };
            (uid, gid)
        }
    };
    if u == 0 && !c.relax.iter().any(|r| r == "root-user") {
        let name = &c.name;
        return Err((
            "RunsAsRoot",
            format!("container `{name}` would run as root. Set `user` to a number, or relax `root-user`"),
        ));
    }
    if u > 65_535 || g > 65_535 {
        return Err(no(format!("user {u}:{g} is above 65535")));
    }
    Ok((u, g))
}

pub fn stop_signal(c: &Container, image: &images::Config) -> i32 {
    let s = c.stop_signal.as_ref().or(image.stop_signal.as_ref()).map_or("TERM", |s| s.as_str());
    let s = s.strip_prefix("SIG").unwrap_or(s);
    const NAMES: [(&str, i32); 8] = [
        ("HUP", libc::SIGHUP),
        ("INT", libc::SIGINT),
        ("QUIT", libc::SIGQUIT),
        ("KILL", libc::SIGKILL),
        ("USR1", libc::SIGUSR1),
        ("USR2", libc::SIGUSR2),
        ("WINCH", libc::SIGWINCH),
        ("TERM", libc::SIGTERM),
    ];
    let known = NAMES.iter().find(|n| n.0 == s).map(|n| n.1);
    known.or_else(|| s.parse().ok().filter(|n| (1..32).contains(n))).unwrap_or(libc::SIGTERM)
}
pub fn role(r: Role) -> plan::Role {
    match r {
        Role::Setup => plan::Role::Setup,
        Role::Sidecar => plan::Role::Sidecar,
        Role::Main => plan::Role::Main,
    }
}

/// `config.json` of the OCI runtime specification.
pub fn config(c: &Container, image: &images::Config, p: &Place) -> Result<Value, String> {
    let relaxed = |what: &str| c.relax.iter().any(|r| r == what);
    let mut caps: Vec<&str> = match () {
        () if relaxed(CALLERS) => vec!["CAP_NET_RAW"],
        () if relaxed("root-user") => ROOT_USER.into(),
        () => vec![],
    };
    let granted = p.host.map_or(&[][..], |h| &h.capabilities[..]);
    caps.extend(granted.iter().map(String::as_str));
    // Without root a program only keeps what is also ambient.
    let ambient: &[&str] = if relaxed(CALLERS) || !granted.is_empty() { &caps } else { &[] };
    let workdir = c.workdir.clone().unwrap_or_else(|| image.working_dir.clone());
    let workdir = if workdir.starts_with('/') { workdir } else { format!("/{workdir}") };
    let env: Vec<String> = p.env.iter().map(|(k, v)| format!("{k}={v}")).collect();
    let mount = |to: &str, kind: &str, options: &[&str]| json!({"destination": to, "type": kind, "source": kind, "options": options});
    let mut mounts = vec![
        mount("/proc", "proc", &["nosuid", "noexec", "nodev"]),
        mount("/dev", "tmpfs", &["nosuid", "strictatime", "mode=755", "size=64k"]),
        mount(
            "/dev/pts",
            "devpts",
            &["nosuid", "noexec", "newinstance", "ptmxmode=0666", "mode=0620", "gid=5"],
        ),
        mount("/dev/shm", "tmpfs", &["nosuid", "noexec", "nodev", "mode=1777", "size=64m"]),
        mount("/dev/mqueue", "mqueue", &["nosuid", "noexec", "nodev"]),
        mount("/sys", "sysfs", &["nosuid", "noexec", "nodev", "ro"]),
        mount("/sys/fs/cgroup", "cgroup", &["nosuid", "noexec", "nodev", "relatime", "ro"]),
    ];
    // Outer folders before the ones inside them.
    let mut binds: Vec<_> = p.binds.iter().collect();
    binds.sort_by(|a, b| a.1.cmp(&b.1));
    for (from, to, read_only) in binds {
        let ro = if *read_only { "ro" } else { "rw" };
        mounts.push(json!({"destination": to, "type": "bind", "source": from,
            "options": ["bind", "rprivate", "nosuid", "nodev", ro]}));
    }
    let mut namespaces = vec![
        json!({"type": "pid"}),
        json!({"type": "mount"}),
        json!({"type": "ipc"}),
        json!({"type": "uts"}),
        json!({"type": "cgroup"}),
    ];
    if p.host.is_none() {
        namespaces.push(json!({"type": "user", "path": p.namespaces.join("user")}));
    }
    if !p.host.is_some_and(|h| h.network) {
        namespaces.push(json!({"type": "network", "path": p.namespaces.join("net")}));
    }
    let map = json!([{"containerID": 0, "hostID": p.first_id, "size": p.id_count}]);
    let mut unified = json!({
        "memory.oom.group": "1",
        "memory.swap.max": "0",
        "memory.high": crate::soft::below(c.memory_bytes).to_string(),
        "cpu.weight": (c.cpu_milli / 10).clamp(1, 10_000).to_string(),
    });
    if let Some(max) = c.cpu_max_milli {
        unified["cpu.max"] = json!(format!("{} 100000", max.max(10) * 100));
    }
    let mut config = json!({
        "ociVersion": "1.0.2",
        "hostname": p.hostname,
        "root": {"path": p.root, "readonly": !relaxed("writable-root")},
        "process": {
            "terminal": false,
            "user": {"uid": p.user.0, "gid": p.user.1, "umask": 18},
            "args": argv(c, image)?,
            "env": env,
            "cwd": workdir,
            "noNewPrivileges": true,
            "capabilities": {"bounding": caps, "effective": caps, "permitted": caps,
                "inheritable": ambient, "ambient": ambient},
            "rlimits": [
                {"type": "RLIMIT_NOFILE", "soft": 65_536, "hard": 524_288},
                {"type": "RLIMIT_CORE", "soft": 0, "hard": 0},
            ],
        },
        "mounts": mounts,
        "linux": {
            "cgroupsPath": format!("/kermanich/{}/{}", p.copy, c.name),
            "uidMappings": map,
            "gidMappings": map,
            "namespaces": namespaces,
            "resources": {
                "memory": {"limit": c.memory_bytes},
                "pids": {"limit": c.processes.max(1)},
                "unified": unified,
            },
            "seccomp": seccomp::filter(),
            "maskedPaths": ["/proc/acpi", "/proc/asound", "/proc/kcore", "/proc/keys", "/proc/latency_stats",
                "/proc/timer_list", "/proc/timer_stats", "/proc/sched_debug", "/proc/scsi", "/proc/interrupts",
                "/proc/sysrq-trigger", "/sys/firmware", "/sys/devices/virtual/powercap", "/sys/kernel"],
            "readonlyPaths": ["/proc/bus", "/proc/fs", "/proc/irq", "/proc/sys"],
        },
    });
    if p.host.is_some() {
        let l = &mut config["linux"];
        // Nothing is shifted without a user namespace.
        for k in ["uidMappings", "gidMappings"] {
            l.as_object_mut().expect("made above").remove(k);
        }
        l["devices"] = p.devices.iter().map(|(path, kind, major, minor)| {
            json!({"path": path, "type": kind.to_string(), "major": major, "minor": minor, "fileMode": 432,
                "uid": p.user.0, "gid": p.user.1})
        }).collect();
        // The usual harmless ones are added by the runtime.
        let one = |(_, kind, major, minor): &(String, char, u32, u32)| json!({"allow": true, "type": kind.to_string(), "major": major, "minor": minor, "access": "rw"});
        l["resources"]["devices"] = std::iter::once(json!({"allow": false, "access": "rwm"}))
            .chain(p.devices.iter().map(one))
            .collect();
    }
    Ok(config)
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use kermanich_model::Id;

    pub fn container(name: &str, role: Role, after: &[&str]) -> Container {
        Container {
            name: name.into(),
            role,
            after: after.iter().map(|s| (*s).to_string()).collect(),
            image: format!("x@sha256:{}", "a".repeat(64)),
            command: None,
            args: None,
            workdir: None,
            user: None,
            env: vec![],
            files: vec![],
            ports: vec![],
            scratch: vec![],
            cpu_milli: 500,
            cpu_max_milli: None,
            memory_bytes: 64 << 20,
            processes: 100,
            started: None,
            ready: None,
            stuck: None,
            stop_signal: None,
            relax: vec![],
        }
    }
    pub fn assignment(n: u128, containers: Vec<Container>) -> Assignment {
        Assignment {
            copy: Id::from_parts(1, n),
            revision: 1,
            workload: "Service/shop".into(),
            workload_id: Id::from_parts(2, n),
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
    fn place() -> Place<'static> {
        Place {
            copy: "c",
            hostname: "h",
            root: "/r".into(),
            namespaces: "/ns".into(),
            host: None,
            devices: vec![],
            first_id: 1_000_000_000,
            id_count: 65_536,
            user: (1000, 1000),
            env: BTreeMap::new(),
            binds: vec![("/b".into(), "/data/x".into(), true), ("/a".into(), "/data".into(), false)],
        }
    }
    fn image() -> images::Config {
        images::Config {
            user: "web:www".into(),
            entrypoint: Some(vec!["/e".into()]),
            cmd: Some(vec!["d".into()]),
            ..Default::default()
        }
    }

    #[test]
    fn safe_unless_relaxed() {
        let mut c = container("main", Role::Main, &[]);
        let v = config(&c, &image(), &place()).unwrap();
        assert_eq!(v["root"]["readonly"], true);
        assert_eq!(v["process"]["noNewPrivileges"], true);
        let limits = &v["linux"]["resources"];
        assert_eq!((&limits["pids"]["limit"], &limits["memory"]["limit"]), (&json!(100), &json!(64 << 20)));
        assert_eq!(v["process"]["capabilities"]["bounding"], json!([]));
        assert_eq!(v["linux"]["seccomp"]["defaultAction"], "SCMP_ACT_ERRNO");
        assert!(v["linux"]["resources"]["unified"].get("cpu.max").is_none());
        let to: Vec<_> = v["mounts"].as_array().unwrap().iter().map(|m| m["destination"].clone()).collect();
        assert_eq!(to[to.len() - 2..], [json!("/data"), json!("/data/x")]);
        c.relax = vec!["writable-root".into(), "root-user".into()];
        c.cpu_max_milli = Some(1500);
        let v = config(&c, &image(), &place()).unwrap();
        assert_eq!(v["root"]["readonly"], false);
        assert_eq!(v["process"]["capabilities"]["effective"].as_array().unwrap().len(), 6);
        assert_eq!(v["process"]["noNewPrivileges"], true);
        assert_eq!(v["linux"]["resources"]["unified"]["cpu.max"], "150000 100000");
    }
    #[test]
    fn users_by_name_and_no_root() {
        let files = |f: &str| match f {
            "etc/passwd" => "root:x:0:0::/:/bin/sh\nweb:x:101:102::/:/bin/sh\n".to_owned(),
            _ => "www:x:103:\n".to_owned(),
        };
        let mut c = container("main", Role::Main, &[]);
        assert_eq!(user(&c, &image(), files).unwrap(), (101, 103));
        let mut i = image();
        i.user = "web".into();
        assert_eq!(user(&c, &i, files).unwrap(), (101, 102));
        i.user = "nobody".into();
        assert_eq!(user(&c, &i, files).unwrap_err().0, "UserInvalid");
        i.user = String::new();
        assert_eq!(user(&c, &i, files).unwrap_err().0, "RunsAsRoot");
        c.user = Some((7, 8));
        assert_eq!(user(&c, &i, files).unwrap(), (7, 8));
    }
    #[test]
    fn order_and_refusals() {
        let a = assignment(
            1,
            vec![
                container("main", Role::Main, &[]),
                container("fetch", Role::Setup, &["proxy"]),
                container("proxy", Role::Sidecar, &[]),
            ],
        );
        assert_eq!(order(&a).unwrap(), [2, 1, 0]);
        let loops =
            assignment(1, vec![container("a", Role::Setup, &["b"]), container("b", Role::Setup, &["a"])]);
        assert!(refuse(&loops).is_err());
        let mut bad = assignment(1, vec![container("main", Role::Main, &[])]);
        bad.containers[0].relax = vec!["host-network".into()];
        assert!(refuse(&bad).unwrap_err().contains("host-network"));
        bad.containers[0].relax = vec![];
        bad.containers[0].name = "../x".into();
        assert!(refuse(&bad).is_err());
    }
    #[test]
    fn command_line() {
        let mut c = container("main", Role::Main, &[]);
        assert_eq!(argv(&c, &image()).unwrap(), ["/e", "d"]);
        c.args = Some(vec!["x".into()]);
        assert_eq!(argv(&c, &image()).unwrap(), ["/e", "x"]);
        c.command = Some(vec!["/c".into()]);
        assert_eq!(argv(&c, &image()).unwrap(), ["/c", "x"]);
        assert_eq!(stop_signal(&c, &image()), 15);
        c.stop_signal = Some("SIGQUIT".into());
        assert_eq!(stop_signal(&c, &image()), 3);
    }
}
