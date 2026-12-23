//! What nodes tell each other directly, inside the tunnel: which of their copies are ready, and that
//! nothing more is sent to a copy that is about to stop. None of this needs the core.
//!
//! Each node asks every other one. Who answers is known from the address, because the tunnel takes it
//! only from the right node.
use crate::{joining::give_up_in_time, log, net, node::Node, sys, traffic::Local};
use kermanich_model::Id;
use kermanich_proto::{network::Peer, wire::Link};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    net::{IpAddr, SocketAddr},
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};
use tokio::{
    net::{TcpListener, TcpSocket, TcpStream},
    sync::{mpsc, watch},
    time::{Instant, sleep, timeout, timeout_at},
};

pub const PORT: u16 = 14620;
const EVERY: Duration = Duration::from_secs(1);
/// Three answers that did not come.
const SILENT: Duration = Duration::from_secs(3);
/// A copy does not wait longer than this for others to stop sending.
const CONFIRM: Duration = Duration::from_secs(10);

/// Copies of the node that answers. One that is not in the list has gone.
pub type Here = BTreeMap<Id, Standing>;
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Standing {
    Ready,
    NotReady,
    Leaving,
}
/// What this node knows about another one.
pub enum Far {
    /// It does not answer at all. With the copies that were leaving or had gone before.
    Silent(BTreeSet<Id>),
    /// It answers, but has not said anything about its copies. With the same.
    Unknown(BTreeSet<Id>),
    Here(Here),
}
impl Far {
    /// Keeps what `before` knew about copies that get nothing more: a node that falls silent does not
    /// bring them back. `there`: its copies in the services. One that comes later is not taken for gone.
    pub fn after(self, before: Option<&Far>, there: impl Iterator<Item = Id>) -> Far {
        let silent = matches!(self, Far::Silent(_));
        let (Far::Silent(mut gone) | Far::Unknown(mut gone)) = self else { return self };
        match before {
            Some(Far::Silent(b) | Far::Unknown(b)) => gone.extend(b.iter().cloned()),
            Some(Far::Here(l)) => {
                gone.extend(l.iter().filter(|c| *c.1 == Standing::Leaving).map(|c| c.0.clone()));
                gone.extend(there.filter(|c| !l.contains_key(c)));
            }
            None => {}
        }
        if silent { Far::Silent(gone) } else { Far::Unknown(gone) }
    }
    /// How a copy there counts. `None`: as any other.
    pub fn local(&self, copy: &Id) -> Option<Local> {
        match self {
            Far::Silent(gone) | Far::Unknown(gone) if gone.contains(copy) => Some(Local::Leaving),
            Far::Silent(_) => Some(Local::NotReady),
            Far::Unknown(_) => None,
            Far::Here(l) => match l.get(copy) {
                Some(Standing::Ready) => None,
                Some(Standing::NotReady) => Some(Local::NotReady),
                Some(Standing::Leaving) | None => Some(Local::Leaving),
            },
        }
    }
}
#[derive(Serialize, Deserialize)]
enum Says {
    /// Every second. `None`: as before.
    Here(Option<Here>),
    /// Is sent after the list says `Leaving`, and wants an answer.
    NoMore { question: u64, copy: Id },
}
#[derive(Serialize, Deserialize)]
struct Confirmed(u64);

#[derive(Default)]
pub struct Neighbours {
    /// Who sends to copies here: their connection, or when it ended.
    senders: Mutex<BTreeMap<Id, Result<mpsc::UnboundedSender<Says>, Instant>>>,
    /// Open questions, and who still has to answer.
    open: Mutex<BTreeMap<u64, Vec<Id>>>,
    counter: AtomicU64,
    changed: watch::Sender<u64>,
    heard: Mutex<BTreeMap<Id, Instant>>,
    /// Machines whose kernel does not answer (`pulse.rs`).
    quiet: watch::Sender<BTreeSet<Id>>,
}
impl Neighbours {
    /// Something about a copy here has changed.
    pub fn tell(&self) {
        self.changed.send_modify(|n| *n += 1);
    }
    /// When the agent of each other node said something last.
    pub fn heard(&self) -> BTreeMap<Id, Instant> {
        self.heard.lock().unwrap().clone()
    }
    pub fn are_quiet(&self, now: BTreeSet<Id>) {
        self.quiet.send_if_modified(|q| {
            let new = *q != now;
            *q = now;
            new
        });
    }
    /// Returns when the machine is quiet, or is not any more.
    async fn turns(&self, node: &Id, quiet: bool) {
        // The sender lives as long as we do.
        let _ = self.quiet.subscribe().wait_for(|q| q.contains(node) == quiet).await;
    }
    /// Nodes that answered within the last 3 s.
    pub fn saw(&self) -> Vec<Id> {
        let h = self.heard.lock().unwrap();
        h.iter().filter(|(_, t)| t.elapsed() < SILENT).map(|(n, _)| n.clone()).collect()
    }
    /// Returns when no other node sends anything new to this copy. A node that has lost us stops by
    /// itself after 3 s, so that is waited for as well.
    pub async fn no_more(&self, copy: &Id) {
        let question = self.counter.fetch_add(1, Ordering::Relaxed);
        let begin = Instant::now();
        {
            let senders = self.senders.lock().unwrap();
            let ask = |to: &mpsc::UnboundedSender<Says>| {
                to.send(Says::NoMore { question, copy: copy.clone() }).is_ok()
            };
            let asked = senders.iter().filter(|s| s.1.as_ref().is_ok_and(ask)).map(|s| s.0.clone());
            self.open.lock().unwrap().insert(question, asked.collect());
        }
        loop {
            let waiting = {
                let senders = self.senders.lock().unwrap();
                let asked = self.open.lock().unwrap().get(&question).cloned().unwrap_or_default();
                let lost = |s: &Instant| s.elapsed() < SILENT + EVERY;
                let left = |n: &Id| senders.get(n).is_some_and(|s| !s.as_ref().is_err_and(|t| !lost(t)));
                let gone = senders.iter().filter(|s| s.1.as_ref().is_err_and(lost)).map(|s| s.0.clone());
                let mut l: Vec<Id> = asked.into_iter().filter(left).chain(gone).collect();
                l.dedup();
                l
            };
            if waiting.is_empty() {
                break;
            }
            if begin.elapsed() > CONFIRM {
                log!("copy {copy}: {} nodes did not confirm that they send nothing more", waiting.len());
                break;
            }
            sleep(Duration::from_millis(10)).await;
        }
        self.open.lock().unwrap().remove(&question);
    }
}

/// Answers the others.
pub async fn serve(n: Arc<Node>) {
    loop {
        let Ok(l) = TcpListener::bind((net::node_address(), PORT)).await else {
            sleep(EVERY).await;
            continue;
        };
        while let Ok((s, from)) = l.accept().await {
            let IpAddr::V4(from) = from.ip() else { continue };
            let peer = n.front.lock().unwrap().peers.iter().find(|p| p.address == from).cloned();
            let Some(p) = peer else { continue };
            let n = n.clone();
            tokio::spawn(async move { answer(&n, p.node, s).await });
        }
        sleep(EVERY).await;
    }
}
async fn answer(n: &Node, node: Id, s: TcpStream) {
    give_up_in_time(&s);
    let mut l: Link<Says, Confirmed> = Link::new(s);
    let (to, mut orders) = mpsc::unbounded_channel();
    let me = to.clone();
    n.neighbours.senders.lock().unwrap().insert(node.clone(), Ok(to));
    let mut changed = n.neighbours.changed.subscribe();
    let mut last = None;
    loop {
        let here = n.front.lock().unwrap().standings.clone();
        let say = Says::Here((last.as_ref() != Some(&here)).then(|| here.clone()));
        last = Some(here);
        if l.out.send(say).await.is_err() {
            break;
        }
        let next = Instant::now() + EVERY;
        let goes_on = loop {
            tokio::select! {
                r = timeout_at(next, changed.changed()) => break r.is_err() || r.is_ok_and(|r| r.is_ok()),
                Some(o) = orders.recv() => if l.out.send(o).await.is_err() { break false },
                c = l.inn.recv() => match c {
                    Some(Confirmed(q)) => {
                        if let Some(w) = n.neighbours.open.lock().unwrap().get_mut(&q) {
                            w.retain(|x| *x != node);
                        }
                    }
                    None => break false,
                },
            }
        };
        if !goes_on {
            break;
        }
    }
    let mut s = n.neighbours.senders.lock().unwrap();
    // A newer connection of the same node stays.
    if s.get(&node).is_some_and(|x| x.as_ref().is_ok_and(|x| x.same_channel(&me))) {
        s.insert(node, Err(Instant::now()));
    }
}

/// Asks every other node, for as long as it is one.
pub async fn ask_all(n: Arc<Node>) {
    let mut tasks: BTreeMap<Id, (Peer, tokio::task::AbortHandle)> = BTreeMap::new();
    loop {
        let peers = n.front.lock().unwrap().peers.clone();
        tasks.retain(|id, (_, t)| {
            let stays = peers.iter().any(|p| p.node == *id);
            if !stays {
                t.abort();
                n.neighbours.heard.lock().unwrap().remove(id);
            }
            stays
        });
        for p in peers {
            if tasks.get(&p.node).is_none_or(|t| t.0.address != p.address) {
                if let Some(old) = tasks.remove(&p.node) {
                    old.1.abort();
                }
                let (me, q) = (n.clone(), p.clone());
                let t = tokio::spawn(async move { ask(&me, &q).await }).abort_handle();
                tasks.insert(p.node.clone(), (p, t));
            }
        }
        sleep(Duration::from_millis(500)).await;
    }
}
enum End {
    /// The machine was quiet and its kernel answers again.
    Again,
    /// No answer at all: the machine or the way to it is gone.
    Silent,
    /// Somebody answered that nobody listens. Only the agent is away, its copies work.
    NoAgent,
}
async fn ask(n: &Node, p: &Peer) {
    let mut silent = None;
    loop {
        let quiet = n.neighbours.quiet.borrow().contains(&p.node);
        let turned = if quiet { End::Again } else { End::Silent };
        let c = tokio::select! {
            c = connect(p) => c,
            () = n.neighbours.turns(&p.node, !quiet) => Err(std::io::ErrorKind::Interrupted.into()),
        };
        let end = match c {
            Ok(s) => listen(n, p, s, &mut silent, quiet).await,
            Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused => End::NoAgent,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => turned,
            Err(_) => End::Silent,
        };
        match end {
            // A new connection is the fastest way to its list.
            End::Again => continue,
            End::Silent if silent != Some(true) => {
                log!("node {} does not answer, so it gets no new connections", p.name);
                silent = Some(true);
                n.far(&p.node, Far::Silent(BTreeSet::new())).await;
            }
            End::NoAgent if silent == Some(true) => {
                silent = None;
                n.far(&p.node, Far::Unknown(BTreeSet::new())).await;
            }
            _ => {}
        }
        let quiet = n.neighbours.quiet.borrow().contains(&p.node);
        let _ = timeout(Duration::from_millis(500), n.neighbours.turns(&p.node, !quiet)).await;
    }
}
async fn connect(p: &Peer) -> std::io::Result<TcpStream> {
    let s = TcpSocket::new_v4()?;
    s.bind((net::node_address(), 0).into())?;
    let late = |_| std::io::ErrorKind::TimedOut.into();
    timeout(SILENT, s.connect(SocketAddr::from((p.address, PORT)))).await.map_err(late).flatten()
}
async fn listen(n: &Node, p: &Peer, s: TcpStream, silent: &mut Option<bool>, quiet: bool) -> End {
    let mut l: Link<Confirmed, Says> = Link::new(s);
    loop {
        // Only the waiting ends early, never what a message changes here.
        let m = tokio::select! {
            m = timeout(SILENT, l.inn.recv()) => m,
            () = n.neighbours.turns(&p.node, !quiet) => return if quiet { End::Again } else { End::Silent },
        };
        let Ok(m) = m else { return End::Silent };
        let Some(m) = m else { return End::NoAgent };
        n.neighbours.heard.lock().unwrap().insert(p.node.clone(), Instant::now());
        match m {
            Says::Here(list) => {
                if silent.replace(false) == Some(true) {
                    log!("node {} answers again", p.name);
                }
                if let Some(list) = list {
                    n.far(&p.node, Far::Here(list)).await;
                }
            }
            Says::NoMore { question, copy } => {
                let address = n.far_leaves(&p.node, &copy).await;
                if let Some(a) = address {
                    sys::blocking(move || net::forget_udp(a)).await;
                }
                if l.out.send(Confirmed(question)).await.is_err() {
                    return End::NoAgent;
                }
            }
        }
    }
}
