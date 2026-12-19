//! `kermanich-node halt`: the machine is about to go down. Every holder stops its copy in the usual
//! order. Nothing is written down as stopped, so everything starts again with the machine.
use crate::{log, node::connect, settings::Settings};
use kermanich_hold::plan::Order;
use kermanich_proto::{node::Assignment, wire};
use std::{fs, path::Path, time::Duration};
use tokio::{
    task::JoinSet,
    time::{Instant, timeout_at},
};

/// Whoever wants more than this does not get it: the machine waits for it.
const MOST: Duration = Duration::from_secs(60);

pub async fn halt(s: &Settings) {
    let until = Instant::now() + MOST + Duration::from_secs(5);
    let mut all = JoinSet::new();
    for e in fs::read_dir(s.run.join("copies")).into_iter().flatten().flatten() {
        let assignment = s.data.join("copies").join(e.file_name()).join("assignment");
        all.spawn(async move { timeout_at(until, one(&e.path(), &assignment)).await });
    }
    let count = all.len();
    let ended = all.join_all().await.into_iter().filter(|r| matches!(r, Ok(true))).count();
    log!("the machine goes down: {ended} of {count} copies ended in order");
}
async fn one(dir: &Path, assignment: &Path) -> bool {
    let Some(mut h) = connect(dir.join("hold.sock")).await else { return false };
    let a = fs::read(assignment).ok().and_then(|b| wire::decode::<Assignment>(&b).ok());
    let grace = a.map_or(Duration::from_secs(30), |a| Duration::from_secs(a.grace_seconds.into())).min(MOST);
    if h.orders.send(Order::Stop { grace_ms: grace.as_millis() as u64 }).await.is_err() {
        return false;
    }
    while let Some(s) = h.status.recv().await {
        if s.ended {
            return h.orders.send(Order::Quit).await.is_ok();
        }
    }
    false
}
