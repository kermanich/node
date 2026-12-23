//! For `kermanich uninstall`: whether anything here still belongs to somebody, and taking away what the agent has made
//! on this machine. What it finds decides, and not what it remembers: a machine that was cut off half-way is the usual
//! case, so everything here can be repeated.
use crate::{
    halt, log, net,
    sandbox::GROUP,
    settings::Settings,
    shared, sys,
    vault::{self, IDENTITY},
    volumes::Lvm,
};
use kermanich_hold::runtime::cgroup;
use kermanich_model::Id;
use kermanich_proto::{
    client::{Reply, Request},
    join::CoreAt,
    signin,
    tls::{Dialer, Purpose, SecretKey},
    wire,
};
use std::{fs, path::Path, time::Duration};

const PATIENCE: Duration = Duration::from_secs(20);

/// Asks the other cores whether they know the key of this machine. The first answer counts: a core gives one only while
/// it leads. `core`: file with the key of a core on this machine. Others may know that one too, and it is not asked
/// itself, because it would only say what it believes.
pub async fn known(data: &Path, node: &Id, core: Option<&Path>) -> Result<Option<String>, String> {
    // Otherwise a new one would be made, and of course nobody would know that.
    if !vault::exists(&data.join(IDENTITY)) {
        return Err("the key with which this machine proves who it is, is missing".into());
    }
    // Must not look like a machine that has never heard of another one.
    crate::joining::joined(data)?;
    kermanich_hold::plan::read_json::<Vec<CoreAt>>(&data.join("cores"))
        .map_err(|e| format!("the list of cores: {e}"))?;
    let mut keys = vec![crate::joining::identity_key(data)?];
    let mut all = crate::joining::Cores::new(data).map_err(|e| e.to_string())?.all();
    if let Some(p) = core {
        let at = |e: std::io::Error| format!("{}: {e}", p.display());
        fs::metadata(p).map_err(at)?;
        let k = SecretKey::load_or_create(p).map_err(at)?;
        all.retain(|c| c.key != k.public());
        keys.push(k);
    }
    for k in &keys {
        if let Some(what) = ask(k, node, all.clone()).await? {
            return Ok(Some(what));
        }
    }
    Ok(None)
}
async fn ask(key: &SecretKey, node: &Id, cores: Vec<CoreAt>) -> Result<Option<String>, String> {
    if cores.is_empty() {
        return Err("it knows no other core".into());
    }
    let dial = Dialer::new(key).map_err(|e| e.to_string())?;
    let mut why = vec![];
    for c in cores {
        let address = c.address.to_string();
        let one = async {
            let s = dial.dial(&address, &[c.key], Purpose::Person).await.map_err(|e| e.to_string())?;
            let q = Request::SignIn(signin::Request::Machine { key: key.public(), node: node.clone() });
            wire::call_over::<_, Reply>(s, &q).await.map_err(|f| f.text)
        };
        match tokio::time::timeout(PATIENCE, one).await {
            Ok(Ok(Reply::SignIn(signin::Reply::Machine { known }))) => return Ok(known),
            Ok(Ok(_)) => why.push(format!("{address} gives an answer of another kind")),
            Ok(Err(e)) => why.push(format!("{address}: {e}")),
            Err(_) => why.push(format!("{address} does not answer")),
        }
    }
    Err(why.join(", "))
}

/// Volumes on the disks of this machine, whoever knows them. An error when nobody can tell.
pub fn volumes(s: &Settings) -> Result<Vec<String>, String> {
    Lvm::new(s).everything()
}

/// Takes away everything that is not on a disk, and the files that hold no data. `volumes`: also
/// those, because an approver has signed it. Without that it refuses while there is one.
pub async fn leave(s: &Settings, with_volumes: bool) -> Result<(), String> {
    let lock = fs::File::create(s.data.join("lock")).map_err(|e| e.to_string())?;
    rustix::fs::flock(&lock, rustix::fs::FlockOperation::NonBlockingLockExclusive).map_err(
        |_| "the agent still runs, and would make everything again: systemctl stop kermanich-node",
    )?;
    let there = volumes(s)?;
    if !there.is_empty() && !with_volumes {
        return Err(format!("there are volumes on this machine: {}", there.join(", ")));
    }
    halt::halt(s).await;
    let g = cgroup::path(GROUP);
    cgroup::kill(&g);
    for _ in 0..500 {
        if !cgroup::populated(&g) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    if cgroup::populated(&g) {
        return Err(
            "programs of copies are still running, and cannot be killed. Restart the machine, and go on"
                .into(),
        );
    }
    cgroup::remove(&g).map_err(|e| format!("control groups: {e}"))?;
    let text = |what: &'static str| move |e: std::io::Error| format!("{what}: {e}");
    if s.run.exists() {
        shared::leave_below(&s.run).map_err(text("shared folders"))?;
        sys::unmount_below(&s.run).map_err(text("mounts"))?;
        fs::remove_dir_all(&s.run).map_err(text("/run"))?;
    }
    sys::unmount_below(&s.data).map_err(text("mounts"))?;
    net::take_down()?;
    for t in ["kermanich", crate::traffic::COUNTS] {
        sys::run("nft", &["destroy", "table", "inet", t])?;
    }
    Lvm::new(s).take_down(with_volumes)?;
    let scratch = s.data.join("scratch.img");
    if scratch.exists() {
        sys::release(&scratch)?;
        fs::remove_file(&scratch).map_err(text("scratch space"))?;
    }
    log!("this machine is no node any more");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_lost_key_is_no_answer() {
        let d = std::env::temp_dir().join(format!("kerm-leaving-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        let id = Id::fresh();
        // Nobody would know a new key, and that must not look as if nobody knew this machine.
        assert!(known(&d, &id, None).await.unwrap_err().contains("is missing"));
        assert!(!vault::exists(&d.join(IDENTITY)), "none was made");
        crate::joining::identity_key(&d).unwrap();
        fs::write(d.join("cores"), "[{").unwrap();
        assert!(known(&d, &id, None).await.unwrap_err().contains("the list of cores"));
        fs::remove_file(d.join("cores")).unwrap();
        assert!(known(&d, &id, None).await.unwrap_err().contains("no other core"));
        let core = d.join("member.key");
        assert!(known(&d, &id, Some(&core)).await.unwrap_err().contains("member.key"));
        assert!(!core.exists(), "none was made");
        let me = SecretKey::fresh();
        assert!(ask(&me, &id, vec![]).await.unwrap_err().contains("no other core"));
        let away = CoreAt { address: "127.0.0.1:9".parse().unwrap(), key: SecretKey::fresh().public() };
        assert!(ask(&me, &id, vec![away]).await.unwrap_err().contains("127.0.0.1:9"));
        fs::remove_dir_all(&d).unwrap();
    }
}
