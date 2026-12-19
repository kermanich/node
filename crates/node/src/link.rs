//! The connection to the core. We dial, say what we hold, and take orders. Nothing here is needed
//! for what already runs.
use crate::{log, net, node::Node, sessions, sys};
use kermanich_proto::{node::*, wire::Link};
use std::{fs, sync::Arc, time::Duration};
use tokio::{net::UnixStream, sync::mpsc, time::interval};

/// Orders that are carried out one after the other, each kind in a queue of its own: the first
/// start of the proxy may take minutes, and the rules must not wait for it.
enum Lane {
    Services(Services),
    Edge(Edge),
}

pub async fn keep_connected(n: Arc<Node>) {
    let mut quiet = false;
    loop {
        match UnixStream::connect(n.s.peers.join("node.sock")).await {
            Ok(s) => {
                log!("connected to the core");
                match talk(&n, s).await {
                    Ok(()) => log!("the core closed the connection"),
                    Err(e) => log!("connection to the core: {e}"),
                }
                *n.out.live.lock().unwrap() = None;
                n.sessions.close_all();
                quiet = false;
            }
            Err(e) if !quiet => {
                log!("the core cannot be reached ({e}). Everything here goes on");
                quiet = true;
            }
            Err(_) => {}
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}

fn hello(n: &Node) -> Hello {
    let text = |p: &str| fs::read_to_string(p).unwrap_or_default().trim().to_owned();
    let cpus = std::thread::available_parallelism().map_or(1, |c| c.get() as u64);
    Hello {
        node: n.s.node.clone(),
        name: n.s.name.clone(),
        boot: text("/proc/sys/kernel/random/boot_id"),
        agent_version: env!("CARGO_PKG_VERSION").into(),
        protocol_min: PROTOCOL,
        protocol_max: PROTOCOL,
        platform: if cfg!(target_arch = "aarch64") { "linux/arm64" } else { "linux/amd64" }.into(),
        kernel: text("/proc/sys/kernel/osrelease"),
        cpu_milli: cpus * 1000,
        memory_bytes: sys::meminfo("MemTotal"),
        slots: 252,
        address: net::NODE_ADDRESS,
    }
}
async fn talk(n: &Arc<Node>, s: UnixStream) -> Result<(), String> {
    let mut link: Link<FromNode, ToNode> = Link::new(s);
    let closed = |_| "closed".to_owned();
    link.out.send(FromNode::Hello(hello(n))).await.map_err(closed)?;
    link.out.send(FromNode::Holding(n.holding())).await.map_err(closed)?;
    let (to, mut from) = mpsc::unbounded_channel();
    {
        // From here on every change is sent, after everything that is known now.
        let copies = n.out.copies.lock().unwrap();
        let volumes = n.out.volumes.lock().unwrap();
        copies.values().for_each(|c| drop(to.send(FromNode::Copy(c.clone()))));
        volumes.values().for_each(|v| drop(to.send(FromNode::Volume(v.clone()))));
        *n.out.live.lock().unwrap() = Some(to);
    }
    let queue = || {
        let (to, orders) = mpsc::unbounded_channel();
        (to, Abort(tokio::spawn(in_order(n.clone(), orders)).abort_handle()))
    };
    let (rules, proxy) = (queue(), queue());
    let mut pulse = interval(Duration::from_secs(5));
    loop {
        tokio::select! {
            Some(m) = from.recv() => link.out.send(m).await.map_err(closed)?,
            _ = pulse.tick() => {
                let (disk_free, disk_size) = sys::disk(&n.s.data);
                let (memory_free, clock) = (sys::meminfo("MemAvailable"), kermanich_hold::logs::now_ms());
                let p = Pulse { memory_free, disk_free, disk_size, clock };
                link.out.send(FromNode::Pulse(p)).await.map_err(closed)?;
            }
            m = link.inn.recv() => match m {
                None => return Ok(()),
                Some(m) => order(n, m, &rules.0, &proxy.0).await?,
            },
        }
    }
}
struct Abort(tokio::task::AbortHandle);
impl Drop for Abort {
    fn drop(&mut self) {
        self.0.abort();
    }
}

type Queue = mpsc::UnboundedSender<Lane>;
async fn order(n: &Arc<Node>, m: ToNode, rules: &Queue, proxy: &Queue) -> Result<(), String> {
    match m {
        ToNode::Welcome { protocol, installation, now } => {
            if installation != n.s.installation {
                return Err(format!("this core belongs to installation `{installation}`, not to ours"));
            }
            if protocol != PROTOCOL {
                return Err(format!("the core speaks protocol {protocol}, we speak {PROTOCOL}"));
            }
            let ours = kermanich_hold::logs::now_ms();
            if ours.abs_diff(now) > 60_000 {
                log!("the clocks of core and node differ by {} s", ours.abs_diff(now) / 1000);
            }
        }
        ToNode::Assign(a) => n.assign(*a).await,
        ToNode::Stop { copy, reason } => {
            let n = n.clone();
            tokio::spawn(async move { n.stop(copy, reason).await });
        }
        ToNode::Volume(o) => {
            let n = n.clone();
            tokio::spawn(async move { n.volume(o).await });
        }
        ToNode::Services(s) => drop(rules.send(Lane::Services(s))),
        ToNode::Edge(e) => drop(proxy.send(Lane::Edge(e))),
        ToNode::Session { session, order } => sessions::order(n, session, order).await,
        ToNode::Refused { why } => return Err(format!("the core refused this node: {why}")),
        ToNode::Keep { .. } | ToNode::AllSent { .. } => {}
    }
    Ok(())
}
async fn in_order(n: Arc<Node>, mut orders: mpsc::UnboundedReceiver<Lane>) {
    while let Some(o) = orders.recv().await {
        match o {
            Lane::Services(s) => {
                let t = n.traffic.clone();
                match sys::blocking(move || t.lock().unwrap().set_services(s)).await {
                    Ok(()) => n.edge.follow(&n.traffic).await,
                    Err(e) => {
                        log!("services: {e}");
                        continue;
                    }
                }
            }
            Lane::Edge(e) => {
                let revision = e.revision;
                if let Err(why) = n.edge.set(&n, e).await {
                    log!("edge proxy: refused: {why}");
                    n.out.send(FromNode::EdgeRefused { revision, why });
                    continue;
                }
            }
        }
        let services = n.traffic.lock().unwrap().revision();
        n.out.send(FromNode::Applied { services, edge: n.edge.revision() });
    }
}
