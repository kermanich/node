//! Copies that a person on this machine looks at and stops: `kermanich-node copies`, `kermanich-node stop-copy <id>`.
//!
//! After a restore from a backup the core does not know what was started after that backup. Nobody but a person can tell
//! whether such a program is needed, so it runs on, and keeps its disks.
//!
//! Prior art: the kubelet stops every pod that the API server does not name (`HandlePodCleanups` in
//! `pkg/kubelet/kubelet_pods.go`), so after a restore of etcd whatever is newer than the backup ends by itself. Here it
//! may be the only program that has the newest data.
use crate::settings::Settings;
use kermanich_hold::plan::write_file;
use kermanich_model::Id;
use kermanich_proto::{node::Assignment, wire};
use std::{fs, path::Path};

pub fn list(data: &Path) -> Result<Vec<String>, String> {
    let dir = data.join("copies");
    let mut all = vec![];
    for e in fs::read_dir(&dir).map_err(|e| format!("{}: {e}", dir.display()))? {
        let name = e.map_err(|e| e.to_string())?.file_name().to_string_lossy().into_owned();
        let Some(id) = Id::parse(&name) else { continue };
        all.push(match assignment(data, &id) {
            Ok(a) => {
                let disks: Vec<_> = a.volumes.iter().map(|m| format!("{} at {}", m.volume, m.path)).collect();
                let disks = if disks.is_empty() { "none".into() } else { disks.join(", ") };
                let stops = if dir.join(&name).join("stop").exists() { ", is stopping" } else { "" };
                format!("{id}  {} in {}, disks: {disks}{stops}", a.workload, a.namespace_path)
            }
            Err(e) => format!("{id}  cannot be read: {e}"),
        });
    }
    all.sort();
    Ok(all)
}
fn assignment(data: &Path, id: &Id) -> Result<Assignment, String> {
    let file = data.join("copies").join(id.as_str()).join("assignment");
    wire::decode(&fs::read(file).map_err(|e| e.to_string())?).map_err(|e| e.to_string())
}
/// Writes down the stop, as for an order of the core. The agent reads it when it starts, and ends this copy in the usual
/// order. All others run on. Its disks stay.
pub fn stop(s: &Settings, id: &str) -> Result<String, String> {
    let a = mark(&s.data, id)?;
    crate::sys::run("systemctl", &["try-restart", "kermanich-node"])?;
    // `try-restart` leaves an agent alone that does not run.
    let when = match crate::sys::run("systemctl", &["is-active", "kermanich-node"]) {
        Ok(_) => "stops now",
        Err(_) => "stops when the agent starts, which does not run now: systemctl start kermanich-node",
    };
    Ok(format!("{} in {}: it {when}. Its disks stay as they are.", a.workload, a.namespace_path))
}
fn mark(data: &Path, id: &str) -> Result<Assignment, String> {
    let none = || format!("no copy `{id}` is on this machine. All of them: kermanich-node copies");
    let id = Id::parse(id).ok_or_else(none)?;
    let dir = data.join("copies").join(id.as_str());
    if !dir.exists() {
        return Err(none());
    }
    let a = assignment(data, &id)?;
    write_file(&dir.join("stop"), b"", 0o600).map_err(|e| format!("cannot write down the stop: {e}"))?;
    Ok(a)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_a_copy_that_is_there_is_stopped() {
        let d = std::env::temp_dir().join(format!("kerm-unknown-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        assert!(list(&d).is_err(), "nobody can tell, and that is not `none`");
        let (one, two, broken) = (Id::from_parts(1, 1), Id::from_parts(2, 2), Id::from_parts(3, 3));
        for id in [&one, &two, &broken] {
            fs::create_dir_all(d.join("copies").join(id.as_str())).unwrap();
        }
        for (id, name) in [(&one, "Service/shop"), (&two, "Service/till")] {
            let a = serde_json::json!({
                "copy": id, "revision": 1, "workload": name, "workload_id": id, "namespace_path": "a/b",
                "version": "", "restart": "Always", "containers": [], "secrets": [], "search_domain": "",
                "volumes": [{"volume": two, "container": "main", "path": "/data", "read_only": false}],
                "grace_seconds": 1,
            });
            let a: Assignment = serde_json::from_value(a).unwrap();
            fs::write(d.join("copies").join(id.as_str()).join("assignment"), wire::encode(&a).unwrap())
                .unwrap();
        }
        let all = list(&d).unwrap();
        assert_eq!(all.len(), 3, "{all:?}");
        assert!(all[0].contains("Service/shop in a/b, disks: ") && all[0].contains("at /data"), "{all:?}");
        assert!(all[2].contains("cannot be read"), "{all:?}");
        for no in ["", "..", "../copies", "x", Id::from_parts(9, 9).as_str()] {
            assert!(mark(&d, no).err().unwrap().contains("kermanich-node copies"), "{no}");
        }
        assert!(mark(&d, broken.as_str()).is_err());
        assert_eq!(mark(&d, two.as_str()).unwrap().workload, "Service/till");
        let stops = |i: &Id| d.join("copies").join(i.as_str()).join("stop").exists();
        assert_eq!([&one, &two, &broken].map(stops), [false, true, false]);
        assert!(list(&d).unwrap()[1].ends_with(", is stopping"));
        fs::remove_dir_all(d).unwrap();
    }
}
