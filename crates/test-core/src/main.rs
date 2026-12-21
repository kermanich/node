//! `node-test-core <scenario>`: plays the core and the courier against the real agent on this
//! machine, as root. A scenario that does not hold ends with a panic and a non-zero code.
mod cloud;
mod core;
mod hard;
mod host;
mod load;
mod make;
mod many;
mod mesh;
mod simple;

use crate::core::Core;
use kermanich_proto::node::{Services, ToNode};
use std::{process::Command, sync::Arc};

/// Runs a shell line and gives its output.
pub fn sh(line: &str) -> String {
    let o = Command::new("bash").args(["-c", line]).output().unwrap();
    String::from_utf8_lossy(&[o.stdout, o.stderr].concat()).trim().to_owned()
}
pub fn agent_pid() -> String {
    sh("systemctl show -p MainPID --value kermanich-node")
}
/// Stops everything that an earlier scenario left.
async fn clean(c: &Arc<Core>) {
    c.connected().await;
    let held = c.seen.lock().unwrap().holding.clone().unwrap();
    for h in &held {
        c.stop(&h.copy);
    }
    for h in &held {
        c.gone(&h.copy).await;
    }
    // The node keeps the services of the scenario before, with revision numbers that this one uses again.
    // Otherwise "revision 1 is in force" would be true before this scenario's list has arrived.
    c.send(ToNode::Services(Services { revision: 0, services: vec![], on_purpose_empty: true }));
    c.until("no services", 30, |s| (s.applied.0 == 0).then_some(())).await;
}

#[tokio::main]
async fn main() {
    let name = std::env::args().nth(1).unwrap_or_default();
    // Only looks at the machine. No core may be there.
    if name == "rebooted-without-core" {
        return hard::rebooted_without_core().await;
    }
    // A failed check in any task ends the scenario.
    std::panic::set_hook(Box::new(|p| {
        eprintln!("FAILED: {p}");
        std::process::exit(1);
    }));
    let c = Core::start().await;
    if name != "rebooted" {
        clean(&c).await;
    }
    c.connected().await;
    match name.as_str() {
        "host" => host::host(&c).await,
        "certificates" => host::certificates(&c).await,
        "tokens" => host::tokens(&c).await,
        "basic" => simple::basic(&c).await,
        "order" => simple::order(&c).await,
        "failures" => simple::failures(&c).await,
        "jobs" => simple::jobs(&c).await,
        "volumes" => simple::volumes(&c).await,
        "encrypted" => simple::encrypted(&c).await,
        "cloud-disk" => cloud::disk(&c).await,
        "secrets" => simple::secrets(&c).await,
        "edge" => simple::edge(&c).await,
        "sessions" => simple::sessions(&c).await,
        "containment" => hard::containment(&c).await,
        "hostile" => hard::hostile(&c).await,
        "connections" => hard::connections(&c).await,
        "crowd" => hard::crowd(&c).await,
        "thirty" => hard::thirty(&c).await,
        "holders" => hard::holders(&c).await,
        "rolling" => hard::rolling(&c).await,
        "damaged" => hard::damaged(&c).await,
        "network-heals" => hard::network_heals(&c).await,
        "full-disk" => hard::full_disk(&c).await,
        "full-scratch" => hard::full_scratch(&c).await,
        "before-reboot" => return hard::before_reboot(&c).await,
        "rebooted" => hard::rebooted(&c).await,
        "weights" => mesh::weights(&c).await,
        "edge-numbers" => mesh::edge_numbers(&c).await,
        "proxy-dies" => mesh::proxy_dies(&c).await,
        "weight-changes" => mesh::weight_changes(&c).await,
        "many-talk" => many::talk(&c).await,
        "many-closed" => many::closed(&c).await,
        "many-moves" => many::moves(&c).await,
        "clean" => {}
        _ => panic!("no scenario `{name}`"),
    }
    clean(&c).await;
    println!("ok: {name}");
}
