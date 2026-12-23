//! Updates of the system, through apt: what is due, why a reboot is, and the orders of the core to do it.
//!
//! Prior art: unattended-upgrades `a191831d12c1` (`unattended-upgrade`, `data/50unattended-upgrades.Debian`; GPL, read
//! only): the origin decides what is a security update, own settings files stay, nothing is removed. kured
//! `84d4f136eb0d` (`cmd/kured/main.go`): the file `/run/reboot-required`. Different: this program decides
//! nothing. It takes the exact versions from the core, and each order names the boot that it is meant for.
use crate::{log, node::Node, sys};
use kermanich_hold::plan::{read_json, write_json};
use kermanich_proto::care::*;
use std::{
    collections::BTreeSet,
    fs,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::Duration,
};

/// So long nobody asks apt again, unless something was installed.
const EVERY: Duration = Duration::from_secs(3600);
/// Another program that installs may hold the lock, and is not disturbed.
const LOCK: &str = "DPkg::Lock::Timeout=900";
const LONG: Duration = Duration::from_secs(3600);

/// The order that was taken last, kept on disk so that a restart in the middle goes on with it.
pub struct Desk {
    file: PathBuf,
    work: Mutex<Option<Work>>,
    wake: tokio::sync::Notify,
    /// One program of apt at a time.
    busy: tokio::sync::Mutex<()>,
}
impl Desk {
    pub fn new(data: &Path) -> Desk {
        let file = data.join("work");
        let work = read_json(&file).unwrap_or_else(|e| {
            log!("the last order about updates cannot be read, so the core will give it again: {e}");
            None
        });
        Desk { file, work: Mutex::new(work), wake: Default::default(), busy: Default::default() }
    }
    fn set(&self, n: &Node, w: Work) -> Result<(), String> {
        write_json(&self.file, &w, 0o600).map_err(|e| format!("cannot write down the order: {e}"))?;
        *self.work.lock().unwrap() = Some(w.clone());
        n.care.lock().unwrap().work = Some(w);
        Ok(())
    }
}

/// `Inst sudo [1.9.16p2-3+deb13u5] (1.9.16p2-3+deb13u8 Debian-Security:13/stable-security [arm64])`: what `apt-get -s`
/// would do. The security updates of packages that are there, and how many others there are. What comes new with
/// one of them comes by itself.
fn due(said: &str) -> (Vec<Package>, u32) {
    let (mut mine, mut others) = (vec![], 0);
    for l in said.lines().filter_map(|l| l.strip_prefix("Inst ")) {
        let one = || {
            let (name, rest) = l.split_once(' ')?;
            let (from, rest) = rest.strip_prefix('[')?.split_once("] (")?;
            let (to, origin) = rest.split_once(' ')?;
            let p = Package { name: name.into(), from: from.into(), to: to.into() };
            // `Debian-Security:13/stable-security`, `Ubuntu:26.04/resolute-security`. Several are possible.
            let secure = origin.split_whitespace().any(|o| {
                let o = o.trim_end_matches([',', ')']);
                o.contains("-Security:") || o.ends_with("-security")
            });
            Some((p, secure))
        };
        match one() {
            Some((p, true)) => mine.push(p),
            Some((_, false)) => others += 1,
            None => {}
        }
    }
    (mine, others)
}
/// `6.12.122+deb13-cloud-arm64` in parts: numbers count as numbers.
fn parts(version: &str) -> Vec<(u64, String)> {
    let mut out: Vec<(u64, String)> = vec![];
    for c in version.chars() {
        match (c.to_digit(10), out.last_mut()) {
            (Some(d), Some((n, t))) if t.is_empty() => *n = n.saturating_mul(10).saturating_add(d.into()),
            (Some(d), _) => out.push((d.into(), String::new())),
            (None, Some((_, t))) => t.push(c),
            (None, None) => out.push((0, c.into())),
        }
    }
    out
}
/// Why the machine should start again. Reads only.
fn reboot(root: &Path) -> Vec<String> {
    let mut why = vec![];
    if root.join("run/reboot-required").exists() {
        let of = fs::read_to_string(root.join("run/reboot-required.pkgs")).unwrap_or_default();
        let of: BTreeSet<&str> = of.lines().map(str::trim).filter(|l| !l.is_empty()).collect();
        let of: Vec<&str> = of.into_iter().take(5).collect();
        why.push(match of.is_empty() {
            true => "the system asks for it".into(),
            false => format!("the system asks for it because of {}", of.join(", ")),
        });
    }
    let runs =
        fs::read_to_string(root.join("proc/sys/kernel/osrelease")).unwrap_or_default().trim().to_owned();
    let all: Vec<String> = fs::read_dir(root.join("boot"))
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| Some(e.file_name().to_str()?.strip_prefix("vmlinuz-")?.to_owned()))
        .collect();
    // A kernel that did not come from here follows rules of its own.
    if all.contains(&runs)
        && let Some(newest) = all.iter().max_by_key(|v| parts(v)).filter(|n| parts(n) > parts(&runs))
    {
        why.push(format!("the kernel {newest} is installed, and {runs} runs"));
    }
    let mut old: BTreeSet<String> = BTreeSet::new();
    for p in fs::read_dir(root.join("proc")).into_iter().flatten().flatten() {
        if !p.file_name().to_string_lossy().bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        let read = |f: &str| fs::read_to_string(p.path().join(f)).unwrap_or_default();
        // Programs in containers bring their own libraries.
        let system = |c: &str| c.contains("/system.slice/") || c.contains("/init.scope");
        if !system(&read("cgroup")) {
            continue;
        }
        let gone = |l: &str| {
            let l = l.trim_end();
            l.ends_with(" (deleted)")
                && (l.contains(" /usr/lib/") || l.contains(" /lib/"))
                && l.contains(".so")
        };
        if read("maps").lines().any(gone) {
            old.insert(read("comm").trim().to_owned());
        }
    }
    if !old.is_empty() {
        let n = old.len();
        let few: Vec<String> = old.into_iter().take(5).collect();
        let more = if n > 5 { format!(" and {} others", n - 5) } else { String::new() };
        why.push(format!("libraries were replaced that still run in {}{more}", few.join(", ")));
    }
    why
}

fn apt(limit: Duration, args: &[&str]) -> Result<String, String> {
    let mut all =
        vec!["DEBIAN_FRONTEND=noninteractive", "NEEDRESTART_SUSPEND=1", "apt-get", "-q", "-o", LOCK];
    all.extend(args);
    let (code, out, why) = sys::outcome(limit, "env", &all)?;
    if code == Some(0) {
        return Ok(out);
    }
    // The first line that says so. The rest is for the log of the machine.
    log!("apt-get {}: {}", args.join(" "), why.trim());
    let first = why.lines().find_map(|l| l.strip_prefix("E: ")).unwrap_or("it failed");
    Err(first.chars().filter(|c| !c.is_control()).take(300).collect())
}
/// `after`: the order that has ended before.
fn look(after: String) -> Updates {
    let mut u = Updates {
        at: 0,
        due: Measured::Known(vec![]),
        others: 0,
        reboot: reboot(Path::new("/")),
        alone: false,
        after,
    };
    if !Path::new("/usr/bin/apt-get").exists() {
        u.due = Measured::Missing("only the packages of Debian and its children are known".into());
        return u;
    }
    let lists = fs::metadata("/var/lib/apt/lists").and_then(|m| m.modified()).ok();
    let since = lists.and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok());
    u.at = since.map_or(0, |d| d.as_millis() as u64);
    match apt(LONG, &["-s", "dist-upgrade"]) {
        Ok(said) => {
            let (mine, others) = due(&said);
            (u.due, u.others) = (Measured::Known(mine), others);
        }
        Err(why) => u.due = Measured::Missing(why),
    }
    let own = sys::run("apt-config", &["dump", "Unattended-Upgrade::Automatic-Reboot"]).unwrap_or_default();
    u.alone = own.contains("\"true\"");
    u
}
fn install(packages: &[Package], more: &[&str]) -> Result<(), String> {
    let exact: Vec<String> = packages.iter().map(|p| format!("{}={}", p.name, p.to)).collect();
    let mut args = vec!["-y", "--no-remove", "--only-upgrade"];
    args.extend(["-o", "Dpkg::Options::=--force-confdef", "-o", "Dpkg::Options::=--force-confold"]);
    args.extend(more);
    args.push("install");
    args.extend(exact.iter().map(String::as_str));
    apt(LONG, &args).map(|_| ())
}
fn boot_id() -> String {
    fs::read_to_string("/proc/sys/kernel/random/boot_id").unwrap_or_default().trim().to_owned()
}
/// Only names and versions as Debian has them, so that nothing in an order is an option of apt.
fn plain(p: &Package) -> bool {
    let good = |t: &str, more: &str| {
        t.starts_with(|c: char| c.is_ascii_alphanumeric())
            && t.chars().all(|c| c.is_ascii_alphanumeric() || more.contains(c))
    };
    good(&p.name, "+-.:") && good(&p.to, "+-.:~")
}

/// An order of the core. It comes again until the facts say that it was done, so doing it twice must be nothing.
pub fn order(n: &Arc<Node>, o: CareOrder) {
    if let CareOrder::Down { step } = o {
        return crate::ups::ordered(n, step);
    }
    let n = n.clone();
    tokio::spawn(async move {
        let id = match &o {
            CareOrder::Look { id } | CareOrder::Fetch { id, .. } | CareOrder::Install { id, .. } => {
                id.clone()
            }
            CareOrder::Reboot { id, .. } => id.clone(),
            CareOrder::Down { .. } => return,
        };
        let desk = &n.desk;
        let Ok(_one) = desk.busy.try_lock() else { return };
        let done = desk.work.lock().unwrap().clone().filter(|w| w.id == id && w.state != WorkState::Runs);
        if let Some(w) = done {
            n.care.lock().unwrap().work = Some(w);
            return;
        }
        if let CareOrder::Reboot { boot, .. } = &o
            && *boot != boot_id()
        {
            // This is the boot after it.
            return;
        }
        if let Err(e) = desk.set(&n, Work { id: id.clone(), state: WorkState::Runs }) {
            return log!("{e}");
        }
        let again = !matches!(o, CareOrder::Reboot { .. });
        let result = sys::blocking(move || act(&o)).await;
        let state = result.map_or_else(WorkState::Failed, |()| WorkState::Done);
        if let WorkState::Failed(why) = &state {
            log!("an order about updates failed: {why}");
        }
        if let Err(e) = desk.set(&n, Work { id, state }) {
            log!("{e}");
        }
        if again {
            desk.wake.notify_one();
        }
    });
}
fn act(o: &CareOrder) -> Result<(), String> {
    if let CareOrder::Fetch { packages, .. } | CareOrder::Install { packages, .. } = o
        && let Some(p) = packages.iter().find(|p| !plain(p))
    {
        return Err(format!("{:?} is no name or version of a package", p.name));
    }
    match o {
        CareOrder::Look { .. } => apt(LONG, &["update"]).map(|_| ()),
        CareOrder::Fetch { packages, .. } => install(packages, &["--download-only"]),
        CareOrder::Install { packages, .. } => {
            // From an earlier try that was cut off.
            let repaired = ["DEBIAN_FRONTEND=noninteractive", "dpkg", "--force-confold", "--configure", "-a"];
            sys::run_for(LONG, "env", &repaired)?;
            log!("installs {} security updates, as the core has ordered", packages.len());
            install(packages, &[])
        }
        CareOrder::Reboot { .. } => {
            log!("the machine starts again, as the core has ordered");
            sys::run("systemctl", &["reboot"]).map(|_| ())
        }
        CareOrder::Down { .. } => Ok(()),
    }
}

pub async fn keep_looking(n: Arc<Node>) {
    let last = n.desk.work.lock().unwrap().clone();
    n.care.lock().unwrap().work = last;
    loop {
        {
            let _one = n.desk.busy.lock().await;
            let work = n.desk.work.lock().unwrap().clone().filter(|w| w.state != WorkState::Runs);
            let after = work.map(|w| w.id).unwrap_or_default();
            let u = sys::blocking(move || look(after)).await;
            n.care.lock().unwrap().updates = Some(u);
        }
        let _ = tokio::time::timeout(EVERY, n.desk.wake.notified()).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn what_apt_would_do() {
        let said = "Reading package lists...
Inst sudo [1.9.16p2-3+deb13u5] (1.9.16p2-3+deb13u8 Debian-Security:13/stable-security [arm64])
Inst linux-image-6.12.130+deb13-cloud-arm64 (6.12.130-1 Debian-Security:13/stable-security [arm64])
Inst linux-image-cloud-arm64 [6.12.122-1] (6.12.130-1 Debian-Security:13/stable-security [arm64]) []
Inst curl [8.14.1-2] (8.14.1-2+deb13u2 Debian:13.3/stable [arm64])
Inst tar [1.35] (1.36 Ubuntu:26.04/resolute-updates, Ubuntu:26.04/resolute-security [amd64])
Conf sudo (1.9.16p2-3+deb13u8 Debian-Security:13/stable-security [arm64])
Inst odd
";
        let (mine, others) = due(said);
        let names: Vec<&str> = mine.iter().map(|p| p.name.as_str()).collect();
        assert_eq!((names, others), (vec!["sudo", "linux-image-cloud-arm64", "tar"], 1));
        assert_eq!(
            (mine[0].from.as_str(), mine[0].to.as_str()),
            ("1.9.16p2-3+deb13u5", "1.9.16p2-3+deb13u8")
        );
        assert!(mine.iter().all(plain));
        let odd =
            |name: &str, to: &str| !plain(&Package { name: name.into(), from: String::new(), to: to.into() });
        assert!(odd("-oAPT::x", "1") && odd("a b", "1") && odd("a", "1;x") && odd("", "1"));
    }
    #[test]
    fn why_a_reboot_is_due() {
        assert!(parts("6.12.130+deb13-arm64") > parts("6.12.99+deb13-arm64"));
        assert!(parts("6.12.100") > parts("6.9.1"));
        let d = std::env::temp_dir().join(format!("kerm-updates-{}", std::process::id()));
        let put = |p: &str, t: &str| {
            let p = d.join(p);
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            fs::write(p, t).unwrap();
        };
        put("proc/sys/kernel/osrelease", "6.12.122+deb13-cloud-arm64\n");
        put("boot/vmlinuz-6.12.122+deb13-cloud-arm64", "");
        put("boot/vmlinuz-6.12.99+deb13-cloud-arm64", "");
        put("proc/7/cgroup", "0::/system.slice/ssh.service\n");
        put("proc/7/comm", "sshd\n");
        put("proc/7/maps", "ff-ff r-xp 0 fe:01 1 /usr/lib/libssl.so.3\n");
        // In a container.
        put("proc/8/cgroup", "0::/kermanich-copies.slice/x\n");
        put("proc/8/maps", "ff-ff r-xp 0 fe:01 1 /usr/lib/libssl.so.3 (deleted)\n");
        assert_eq!(reboot(&d), [""; 0]);
        put("boot/vmlinuz-6.12.130+deb13-cloud-arm64", "");
        put("proc/7/maps", "ff-ff r-xp 0 fe:01 1 /usr/lib/libssl.so.3 (deleted)\n");
        put("run/reboot-required", "");
        put("run/reboot-required.pkgs", "libc6\nlibc6\n");
        let why = reboot(&d);
        assert_eq!(why.len(), 3, "{why:?}");
        assert!(
            why[0].ends_with("libc6") && why[1].contains("6.12.130") && why[2].ends_with("sshd"),
            "{why:?}"
        );
        // One that somebody has built follows its own rules.
        put("proc/sys/kernel/osrelease", "6.10.0-mine\n");
        fs::remove_dir_all(d.join("run")).unwrap();
        assert_eq!(reboot(&d).len(), 1);
        fs::remove_dir_all(d).unwrap();
    }
}
