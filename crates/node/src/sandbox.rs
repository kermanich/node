//! Everything on the machine that one copy needs: namespaces, control group, address, files.
//!
//! All of it hangs off the copy's ID, so it can be taken apart without knowing the assignment.
//! In memory, `/run/kermanich-node/copies/<id>/` is a `tmpfs` that is never swapped:
//! `plan`, `hold.sock`, `crun/`, `ns/{user,net}`, `c/<container>/{config.json,files,root}`,
//! `scratch/<name>`, `volumes/<id>`. On disk, `copies/<id>/` has `scratch`, `upper` and `logs`.
use crate::shared;
use crate::space::{self, Space};
use crate::{
    bundle::{self, Place},
    identity,
    images::Image,
    log, net,
    node::own_address,
    secrets::find,
    sys,
};
use kermanich_hold::{
    plan::{Item, Plan, write_json},
    runtime::cgroup,
};
use kermanich_proto::{node::*, secrets::Opened};
use rustix::mount::MountAttrFlags as M;
use std::{
    collections::BTreeMap,
    fs, io,
    net::Ipv4Addr,
    os::unix::{fs::DirBuilderExt, fs::PermissionsExt, process::CommandExt},
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

pub const IDS: u32 = 65_536;
const FIRST_ID: u32 = 1_000_000_000;
pub const GROUP: &str = "kermanich";

/// Number of a copy on this node. It gives its address and its range of user IDs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Slot(pub u8);
impl Slot {
    pub fn address(self) -> Ipv4Addr {
        let [a, b, c, _] = net::node_address().octets();
        Ipv4Addr::new(a, b, c, self.0)
    }
    pub fn first_id(self) -> u32 {
        FIRST_ID + u32::from(self.0) * IDS
    }
    pub fn link(self) -> String {
        format!("kc{}", self.0)
    }
}

pub struct Sandbox {
    /// Name of the machine, for programs that ask.
    pub node_name: String,
    pub copy: String,
    pub run: PathBuf,
    pub keep: PathBuf,
    pub space: Space,
    /// Largest packet of its link, 0 for the usual one.
    pub packet_size: u32,
}
/// Extra folders that only our own edge proxy gets: source, path, read-only.
pub type Extra = Vec<(PathBuf, String, bool)>;

fn dir(p: &Path, mode: u32) -> io::Result<()> {
    fs::DirBuilder::new().recursive(true).mode(mode).create(p)
}
/// Short name that people see, also the host name: `shop-1z5abcde`.
pub fn short_name(a: &Assignment) -> String {
    if let Some(n) = &a.name {
        return n.clone();
    }
    let name = a.workload.rsplit('/').next().unwrap_or("copy");
    let name: String = name.chars().filter(|c| c.is_ascii_alphanumeric() || *c == '-').take(50).collect();
    format!("{name}-{}", a.copy.short())
}

/// What the machine has behind the names, read now.
fn devices(a: &Assignment) -> Result<Vec<(String, char, u32, u32)>, String> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    let one = |p: &String| {
        let m = fs::metadata(p).map_err(|e| format!("`{p}`: {e}"))?;
        let kind = match m.file_type() {
            t if t.is_block_device() => 'b',
            t if t.is_char_device() => 'c',
            _ => return Err(format!("`{p}` is not a device")),
        };
        Ok((p.clone(), kind, rustix::fs::major(m.rdev()), rustix::fs::minor(m.rdev())))
    };
    a.host.iter().flat_map(|h| &h.devices).map(one).collect()
}

/// What the courier gave for this copy.
pub struct Given {
    pub opened: Opened,
    pub papers: identity::Papers,
}

impl Sandbox {
    /// In memory, like everything below `run`.
    pub fn identity(&self, container: &str) -> PathBuf {
        self.run.join("c").join(container).join("identity")
    }
    pub fn group(&self) -> PathBuf {
        cgroup::path(GROUP).join(&self.copy)
    }

    /// Builds everything and starts the holder. The caller took apart what was there before.
    /// `volumes` gives the folder where each volume is mounted on the node.
    pub fn build(
        &self,
        a: &Assignment,
        slot: Slot,
        images: &[(Image, Vec<PathBuf>)],
        given: &Given,
        volumes: &BTreeMap<String, PathBuf>,
        extra: &Extra,
    ) -> Result<(), (&'static str, String)> {
        let io = |e: io::Error| ("StartProblem", e.to_string());
        // Only a copy that may use the machine has the machine's own user IDs.
        let first = if a.host.is_some() { 0 } else { slot.first_id() };
        self.memory(first).map_err(io)?;
        self.control_group().map_err(io)?;
        let written = self.written(a, slot).map_err(io)?;
        let ns = self.run.join("ns");
        sys::make_namespaces(&ns, slot.first_id(), IDS).map_err(io)?;
        let user_ns = match a.host {
            None => Some(fs::File::open(ns.join("user")).map_err(io)?),
            Some(_) => None,
        };
        if !a.host.as_ref().is_some_and(|h| h.network) {
            net::connect(slot, &ns.join("net"), a.lasting_address, self.packet_size)
                .map_err(|e| ("NetworkProblem", e))?;
        }
        let devices = devices(a).map_err(|e| ("HostProblem", e))?;

        let hostname = short_name(a);
        let hosts = format!(
            "127.0.0.1 localhost\n::1 localhost\n{} {hostname}.{} {hostname}\n",
            own_address(a, slot),
            a.search_domain
        );
        let resolv = format!("nameserver {}\nsearch {}\noptions ndots:1\n", net::RESOLVER, a.search_domain);
        for (name, text) in [("hosts", hosts), ("resolv.conf", resolv), ("hostname", format!("{hostname}\n"))]
        {
            self.file(&self.run.join(name), text.as_bytes(), 0o444, (first, first)).map_err(io)?;
        }
        for (volume, from) in volumes {
            let to = self.run.join("volumes").join(volume);
            dir(&to, 0o711)
                .and_then(|()| sys::bind_mapped(from, &to, user_ns.as_ref(), false))
                .map_err(io)?;
        }

        let order = bundle::order(a).map_err(|e| ("AssignmentInvalid", e))?;
        let mut items = Vec::new();
        for i in order {
            let c = &a.containers[i];
            let (image, layers) = &images[i];
            let home = self.run.join("c").join(&c.name);
            let root = home.join("root");
            self.root(&home, &root, &written.join("upper").join(&c.name), layers, user_ns.as_ref(), first)
                .map_err(io)?;
            let file = |p: &str| {
                let mut s = String::new();
                let f = sys::open_inside(&root, p);
                let _ = f.and_then(|f| io::Read::read_to_string(&mut io::Read::take(f, 1 << 20), &mut s));
                s
            };
            let user = bundle::user(c, &image.config, file)?;
            let owner = (first + user.0, first + user.1);
            let mut binds: Vec<(PathBuf, String, bool)> = extra.clone();
            for name in ["hosts", "resolv.conf", "hostname"] {
                binds.push((self.run.join(name), format!("/etc/{name}"), true));
            }
            for s in self.scratch(c, &written.join("scratch"), first).map_err(io)? {
                binds.push(s);
            }
            for f in a.host.iter().flat_map(|h| &h.folders).filter(|f| f.container == c.name) {
                if !Path::new(&f.from).exists() {
                    return Err(("HostProblem", format!("`{}` does not exist on this machine", f.from)));
                }
                binds.push((f.from.clone().into(), f.path.clone(), f.read_only));
            }
            for v in a.volumes.iter().filter(|v| v.container == c.name) {
                let at = self.run.join("volumes").join(v.volume.as_str());
                own_if_new(&at, owner).map_err(io)?;
                binds.push((at, v.path.clone(), v.read_only));
            }
            for (n, s) in a.shared.iter().enumerate().filter(|(_, s)| s.container == c.name) {
                let at = self.run.join("shared").join(n.to_string());
                dir(&at, 0o711).map_err(io)?;
                shared::mount(s, &at, owner, first > 0).map_err(|e| ("VolumeProblem", e))?;
                binds.push((at, s.path.clone(), s.read_only));
            }
            dir(&home.join("files"), 0o711).map_err(io)?;
            for (n, f) in c.files.iter().enumerate() {
                let at = home.join("files").join(n.to_string());
                let bytes: &[u8] = match &f.content {
                    FileContent::Plain(b) => b,
                    FileContent::Secret { what, key } => value(&given.opened, what, key)?,
                };
                self.file(&at, bytes, 0o400, owner).map_err(io)?;
                binds.push((at, f.path.clone(), true));
            }
            if !given.papers.none() {
                let at = self.identity(&c.name);
                given.papers.write(&at, owner).map_err(io)?;
                binds.push((at, identity::INSIDE.into(), true));
            }
            let env = env(a, c, &image.config.env, slot, &self.node_name, &given.opened)?;
            let place = Place {
                copy: &self.copy,
                hostname: &hostname,
                root,
                namespaces: ns.clone(),
                host: a.host.as_ref(),
                devices: devices.clone(),
                first_id: first,
                id_count: IDS,
                user,
                env,
                binds,
            };
            let config = bundle::config(c, &image.config, &place).map_err(|e| ("AssignmentInvalid", e))?;
            write_json(&home.join("config.json"), &config, 0o600).map_err(io)?;
            items.push(Item {
                name: c.name.clone(),
                role: bundle::role(c.role),
                bundle: home,
                stop_signal: bundle::stop_signal(c, &image.config),
            });
        }
        let plan = Plan {
            copy: self.copy.clone(),
            cgroup: format!("{GROUP}/{}", self.copy),
            keep: self.keep.clone(),
            containers: items,
            job_seconds: match a.restart {
                Restart::Always => None,
                Restart::Never { deadline_seconds } => Some(deadline_seconds),
            },
        };
        write_json(&self.run.join("plan"), &plan, 0o600).map_err(io)?;
        self.holder().map_err(io)
    }

    /// The copy's folder in memory. Only root and the copy's own root group may pass through.
    fn memory(&self, first: u32) -> io::Result<()> {
        dir(&self.run, 0o711)?;
        let options = [("size", "128m"), ("mode", "0710"), ("noswap", "")];
        sys::mount_new("tmpfs", &self.run, &options, M::MOUNT_ATTR_NOSUID | M::MOUNT_ATTR_NODEV)?;
        sys::chown(&self.run, 0, first)?;
        for d in ["c", "scratch", "volumes", "shared"] {
            dir(&self.run.join(d), 0o711)?;
        }
        dir(&self.run.join("crun"), 0o700)
    }
    /// Folder on disk for scratch space and the written layer. A copy that was made before there was a
    /// space for all keeps its own folder.
    fn written(&self, a: &Assignment, slot: Slot) -> io::Result<PathBuf> {
        let old = ["scratch", "upper"].iter().any(|d| self.keep.join(d).exists());
        let Some(home) = self.space.of(&self.copy).filter(|_| !old) else { return Ok(self.keep.clone()) };
        let on_disk = a.containers.iter().flat_map(|c| &c.scratch).filter(|s| !s.memory);
        // Containers that share one by name each bring its size.
        let sizes: BTreeMap<&str, u64> = on_disk.map(|s| (s.name.as_str(), s.bytes)).collect();
        self.space.limit(&home, slot.first_id(), sizes.values().sum::<u64>() + space::BESIDE)?;
        Ok(home)
    }
    fn file(&self, p: &Path, b: &[u8], mode: u32, owner: (u32, u32)) -> io::Result<()> {
        fs::write(p, b)?;
        fs::set_permissions(p, fs::Permissions::from_mode(mode))?;
        sys::chown(p, owner.0, owner.1)
    }
    fn control_group(&self) -> io::Result<()> {
        crate::reserve::prepare_group()?;
        let g = self.group();
        dir(&g.join("hold"), 0o755)?;
        fs::write(g.join("cgroup.subtree_control"), "+cpu +memory +pids +io")
    }
    /// The container's root: the image's shared layers below, the copy's own layer on top. The own
    /// layer also takes the mount points that a read-only root needs.
    fn root(
        &self,
        home: &Path,
        root: &Path,
        upper: &Path,
        layers: &[PathBuf],
        user_ns: Option<&fs::File>,
        first: u32,
    ) -> io::Result<()> {
        dir(home, 0o711)?;
        dir(root, 0o711)?;
        let (u, w) = (upper.join("u"), upper.join("w"));
        dir(&u, 0o755)?;
        dir(&w, 0o755)?;
        sys::chown(&u, first, first)?;
        sys::chown(&w, first, first)?;
        let mut below = Vec::new();
        for (n, l) in layers.iter().enumerate().rev() {
            let at = home.join(format!("l{n}"));
            dir(&at, 0o711)?;
            sys::bind_mapped(l, &at, user_ns, true)?;
            below.push(at);
        }
        let text = |p: &Path| p.to_string_lossy().into_owned();
        let (u, w) = (text(&u), text(&w));
        let below_text: Vec<String> = below.iter().map(|p| text(p)).collect();
        let mut options: Vec<(&str, &str)> = below_text.iter().map(|l| ("lowerdir+", l.as_str())).collect();
        options.extend([("upperdir", u.as_str()), ("workdir", w.as_str()), ("userxattr", "")]);
        sys::mount_new("overlay", root, &options, M::MOUNT_ATTR_NODEV | M::MOUNT_ATTR_NOSUID)?;
        // The overlay holds its layers itself.
        for l in below {
            rustix::mount::unmount(&l, rustix::mount::UnmountFlags::empty())?;
            fs::remove_dir(l)?;
        }
        Ok(())
    }
    fn scratch(&self, c: &Container, on_disk: &Path, first: u32) -> io::Result<Extra> {
        let mut all = c.scratch.clone();
        if !all.iter().any(|s| s.path == "/tmp") {
            let name = format!("tmp.{}", c.name);
            all.push(Scratch { path: "/tmp".into(), name, bytes: 64 << 20, memory: false });
        }
        let mut out = Vec::new();
        for s in all {
            let name = if s.name.is_empty() { s.path.replace('/', ".") } else { s.name.clone() };
            let at = self.run.join("scratch").join(&name);
            if !at.exists() {
                dir(&at, 0o711)?;
                if s.memory {
                    let size = s.bytes.max(1 << 20).to_string();
                    let options = [("size", size.as_str()), ("noswap", "")];
                    sys::mount_new("tmpfs", &at, &options, M::MOUNT_ATTR_NOSUID | M::MOUNT_ATTR_NODEV)?;
                } else {
                    let disk = on_disk.join(&name);
                    dir(&disk, 0o711)?;
                    sys::bind(&disk, &at)?;
                }
                fs::set_permissions(&at, fs::Permissions::from_mode(0o1777))?;
                sys::chown(&at, first, first)?;
            }
            out.push((at, s.path, false));
        }
        Ok(out)
    }
    /// Starts the holder in the copy's control group, in a session of its own.
    fn holder(&self) -> io::Result<()> {
        dir(&self.keep.join("logs"), 0o700)?;
        let procs = fs::OpenOptions::new().write(true).open(self.group().join("hold/cgroup.procs"))?;
        let err = fs::File::create(self.run.join("hold.err"))?;
        let program = std::env::current_exe()?.with_file_name("kermanich-hold");
        let mut c = Command::new(program);
        c.arg(&self.run).env_clear().stdin(Stdio::null()).stdout(Stdio::null()).stderr(err);
        // SAFETY: between fork and exec only two system calls are made, with no allocation.
        unsafe {
            c.pre_exec(move || {
                rustix::io::write(&procs, b"0")?;
                rustix::process::setsid()?;
                Ok(())
            })
        };
        let mut child = c.spawn()?;
        // Only to collect it when it ends while we are still here.
        std::thread::Builder::new().stack_size(32 << 10).spawn(move || child.wait())?;
        Ok(())
    }

    /// Kills what runs and removes everything in memory. Fails as long as the kernel still reports
    /// a process or a mount. `all` also removes scratch space and the written layer.
    pub fn take_apart(&self, slot: Option<Slot>, all: bool) -> io::Result<()> {
        let g = self.group();
        if g.exists() {
            cgroup::kill(&g);
            for _ in 0..200 {
                if !cgroup::populated(&g) {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            if cgroup::populated(&g) {
                return Err(io::Error::other("programs of this copy are still running"));
            }
        }
        if let Some(s) = slot {
            net::disconnect(s);
        }
        shared::leave_below(&self.run)?;
        sys::unmount_below(&self.run)?;
        match fs::remove_dir_all(&self.run) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
            _ => {}
        }
        cgroup::remove(&g)?;
        if all {
            let own = ["scratch", "upper"].map(|d| self.keep.join(d));
            for d in own.into_iter().chain(self.space.of(&self.copy)) {
                match fs::remove_dir_all(&d) {
                    Err(e) if e.kind() != io::ErrorKind::NotFound => {
                        log!("copy {}: cannot remove {}: {e}", self.copy, d.display())
                    }
                    _ => {}
                }
            }
        }
        Ok(())
    }
}

/// A new volume is empty and belongs to root. It is given to the program that uses it first.
fn own_if_new(at: &Path, owner: (u32, u32)) -> io::Result<()> {
    let mut l = fs::read_dir(at)?;
    if l.all(|e| e.is_ok_and(|e| e.file_name() == "lost+found")) {
        // Through the mapped mount, so the ID on disk is the one inside the container.
        sys::chown(at, owner.0, owner.1)?;
    }
    Ok(())
}
fn value<'a>(
    o: &'a Opened,
    what: &kermanich_proto::secrets::VersionRef,
    key: &str,
) -> Result<&'a [u8], (&'static str, String)> {
    find(o, what, key).map(|h| h.reveal()).ok_or_else(|| {
        let text =
            format!("the envelope has no key `{key}` of secret {} version {}", what.secret, what.version);
        ("SecretsUnavailable", text)
    })
}
fn env(
    a: &Assignment,
    c: &Container,
    image: &Option<Vec<String>>,
    slot: Slot,
    node: &str,
    opened: &Opened,
) -> Result<BTreeMap<String, String>, (&'static str, String)> {
    let mut env = BTreeMap::from([(
        "PATH".to_owned(),
        "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin".to_owned(),
    )]);
    env.extend(image.iter().flatten().filter_map(|e| e.split_once('=')).map(|(k, v)| (k.into(), v.into())));
    env.insert("HOSTNAME".into(), short_name(a));
    // For sessions with a terminal: `crun exec --env` would replace all the other variables.
    env.entry("TERM".into()).or_insert("xterm".into());
    for (k, v) in &c.env {
        let no = |s: String| ("AssignmentInvalid", s);
        let v = match v {
            EnvValue::Text(t) => t.clone(),
            EnvValue::Secret { what, key } => String::from_utf8(value(opened, what, key)?.to_vec())
                .map_err(|_| no(format!("secret key `{key}` is not text and cannot be a variable")))?,
            EnvValue::Own(o) => match o.as_str() {
                "name" => short_name(a),
                "address" => own_address(a, slot).to_string(),
                "node" => node.to_owned(),
                "cpu" => c.cpu_milli.div_ceil(1000).max(1).to_string(),
                "memory" => c.memory_bytes.to_string(),
                o => return Err(no(format!("`{o}` is not something a copy knows about itself"))),
            },
        };
        if v.contains('\0') || k.is_empty() || k.contains(['=', '\0']) {
            return Err(no(format!("`{k}` cannot be set as a variable")));
        }
        env.insert(k.clone(), v);
    }
    Ok(env)
}
