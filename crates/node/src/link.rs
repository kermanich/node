//! The connection to the core. We dial, say what we hold, and take orders. Nothing here is needed
//! for what already runs.
use crate::{edge::Not, joining, log, moving, node::Node, sessions, sys, traffic::Wanted, usage};
use kermanich_proto::{
    join::CoreAt,
    network::{List, NetworkChange, NetworkState, ServicesChange},
    node::*,
    tls::{Dialer, Purpose},
    wire::Link,
};
use std::{
    sync::{Arc, atomic::Ordering},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::UnixStream,
    sync::mpsc,
};

/// Orders that are carried out one after the other, each kind in a queue of its own: the first
/// start of the proxy may take minutes, and the rules must not wait for it.
enum Lane {
    Services(Services),
    ServicesChange(ServicesChange),
    Network(NetworkState),
    NetworkChange(NetworkChange),
    Edge(Edge),
    Moving(Moving),
}
/// A core that is stopped in the middle of a greeting, or has lost its power, says nothing more.
const ANSWER: Duration = Duration::from_secs(30);
async fn greeted(link: &mut Link<FromNode, ToNode>) -> Result<Option<ToNode>, String> {
    let late = |_| format!("it has not answered our hello for {} s", ANSWER.as_secs());
    tokio::time::timeout(ANSWER, link.inn.recv()).await.map_err(late)
}
/// Why a conversation ended.
enum End {
    Closed,
    /// Another core leads. It may say which one.
    Elsewhere(Option<CoreAt>),
}

pub async fn keep_connected(n: Arc<Node>) {
    let (mut said, mut leader) = (String::new(), None::<CoreAt>);
    let dialer =
        n.cores.key.clone().and_then(|k| Dialer::new(&k).map_err(|e| format!("the node's key: {e}")));
    loop {
        let mut why = Vec::new();
        // The one that leads, then a core on this machine, then every other one.
        let hint = leader.take();
        let hinted = hint.is_some();
        if n.s.joined.is_none() && !hinted {
            match UnixStream::connect(n.s.peers.join("node.sock")).await {
                Ok(s) => {
                    said.clear();
                    leader = conversation(&n, "this machine", s).await;
                }
                Err(e) => why.push(format!("this machine: {e}")),
            }
        }
        for c in hint.map_or_else(|| n.cores.all(), |h| vec![h]) {
            if leader.is_some() {
                break;
            }
            let dialer = match &dialer {
                Ok(d) => d,
                Err(e) => {
                    why.push(e.clone());
                    break;
                }
            };
            match dialer.dial(&c.address.to_string(), &[c.key], Purpose::Node).await {
                Ok(s) => {
                    joining::give_up_in_time(s.get_ref().0);
                    said.clear();
                    leader = conversation(&n, &c.address.to_string(), s).await;
                }
                Err(e) => why.push(format!("{}: {e}", c.address)),
            }
        }
        let why = why.join(", ");
        if !why.is_empty() && said != why {
            log!("no core takes orders for us ({why}). Everything here goes on");
            said = why;
        }
        // A core that names itself or a dead one must not keep us busy.
        let pause = if leader.is_some() && !hinted { 50 } else { 1000 };
        tokio::time::sleep(Duration::from_millis(pause)).await;
    }
}
/// Gives the leader when this core is not it.
async fn conversation<S: AsyncRead + AsyncWrite + Send + 'static>(
    n: &Arc<Node>,
    with: &str,
    s: S,
) -> Option<CoreAt> {
    log!("connected to the core ({with})");
    let r = talk(n, s).await;
    *n.out.live.lock().unwrap() = None;
    n.sessions.close_all();
    match r {
        Ok(End::Closed) => log!("the core closed the connection"),
        Ok(End::Elsewhere(Some(c))) => {
            log!("another core leads: {}", c.address);
            return Some(c);
        }
        Ok(End::Elsewhere(None)) => log!("no core leads at the moment"),
        Err(e) => log!("connection to the core: {e}"),
    }
    None
}

async fn talk<S: AsyncRead + AsyncWrite + Send + 'static>(n: &Arc<Node>, s: S) -> Result<End, String> {
    let mut link: Link<FromNode, ToNode> = Link::new(s);
    let closed = |_| "closed".to_owned();
    let me = n.clone();
    let hello =
        sys::blocking(move || joining::hello(&me.s, me.cores.key.as_ref().ok(), me.locked.as_deref())).await;
    let networks = hello.networks.clone();
    link.out.send(FromNode::Hello(hello)).await.map_err(closed)?;
    link.out.send(FromNode::Holding(n.holding())).await.map_err(closed)?;
    // Nobody hears anything else, and gives no order, before he has proven to lead.
    loop {
        match greeted(&mut link).await? {
            None => return Ok(End::Closed),
            Some(ToNode::NotLeader { leader }) => return Ok(End::Elsewhere(leader)),
            Some(ToNode::Refused { why }) => return Err(format!("the core refused this node: {why}")),
            Some(ToNode::Cores(l)) => n.cores.set(l),
            Some(ToNode::Welcome {
                protocol, installation, now, term, history, format, identity, ..
            }) => {
                welcome(n, protocol, &installation, now)?;
                n.cores.listen_to(term, &history)?;
                n.trial.hear(&identity);
                n.may_seal.store(format >= 2, Ordering::Relaxed);
                break;
            }
            Some(_) => return Err("the core gives orders before it says who it is".into()),
        }
    }
    let (to, mut from) = mpsc::unbounded_channel();
    {
        // From here on every change is sent, after everything that is known now.
        let copies = n.out.copies.lock().unwrap();
        let volumes = n.out.volumes.lock().unwrap();
        copies.values().for_each(|c| drop(to.send(FromNode::Copy(c.clone()))));
        volumes.values().for_each(|v| drop(to.send(FromNode::Volume(v.clone()))));
        let _ = to.send(FromNode::Proxy(n.edge.state()));
        n.past.all().into_iter().for_each(|p| drop(to.send(FromNode::Numbers(Box::new(p)))));
        *n.out.live.lock().unwrap() = Some(to);
    }
    let queue = || {
        let (to, orders) = mpsc::unbounded_channel();
        (to, Abort(tokio::spawn(in_order(n.clone(), orders)).abort_handle()))
    };
    let (rules, proxy) = (queue(), queue());
    let _pulse = Abort(tokio::spawn(usage::keep_telling(n.clone())).abort_handle());
    let mut look = tokio::time::interval(Duration::from_secs(30));
    loop {
        tokio::select! {
            // Others hear only the addresses that the core has told them.
            _ = look.tick(), if n.moves.needed() => {
                let now = sys::blocking(moving::networks).await;
                if !now.is_empty() && now != networks {
                    return Err("this machine has other addresses now, so it says hello again".into());
                }
            }
            Some(m) = from.recv() => link.out.send(m).await.map_err(closed)?,
            m = link.inn.recv() => match m {
                None => return Ok(End::Closed),
                Some(ToNode::NotLeader { leader }) => return Ok(End::Elsewhere(leader)),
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
        ToNode::Welcome { .. } => return Err("the core says twice who it is".into()),
        ToNode::Assign(a) => n.assign(*a).await,
        ToNode::Stop { copy, reason } => {
            let n = n.clone();
            tokio::spawn(async move { n.stop(copy, reason).await });
        }
        ToNode::Volume(o) => {
            let n = n.clone();
            tokio::spawn(async move { n.volume(o).await });
        }
        ToNode::Care(o) => crate::updates::order(n, o),
        ToNode::Services(s) => drop(rules.send(Lane::Services(s))),
        ToNode::Edge(e) => drop(proxy.send(Lane::Edge(e))),
        ToNode::Moving(m) => drop(rules.send(Lane::Moving(m))),
        ToNode::Session { session, order } => sessions::order(n, session, order),
        ToNode::Refused { why } => return Err(format!("the core refused this node: {why}")),
        ToNode::Keep { copy } => n.keep_running(&copy),
        ToNode::Backup(o) => crate::backups::order(n, o),
        ToNode::AllSent { .. } => {}
        ToNode::NotLeader { .. } => {}
        ToNode::Cores(l) => n.cores.set(l),
        ToNode::Joining(_) => return Err("this machine has joined already".into()),
        ToNode::Network(s) => drop(rules.send(Lane::Network(*s))),
        ToNode::NetworkChange(c) => drop(rules.send(Lane::NetworkChange(*c))),
        ToNode::ServicesChange(c) => drop(rules.send(Lane::ServicesChange(*c))),
        ToNode::DoYouSee { question, node } => {
            let seen = n.neighbours.saw().contains(&node);
            n.out.send(FromNode::Seen { question, node, seen });
        }
    }
    Ok(())
}
fn welcome(n: &Node, protocol: u32, installation: &str, now: u64) -> Result<(), String> {
    if installation != n.s.installation {
        return Err(format!("this core belongs to installation `{installation}`, not to ours"));
    }
    if !(PROTOCOL..=PROTOCOL_MAX).contains(&protocol) {
        return Err(format!("the core speaks protocol {protocol}, we speak {PROTOCOL} to {PROTOCOL_MAX}"));
    }
    let ours = kermanich_hold::logs::now_ms();
    if ours.abs_diff(now) > 60_000 {
        log!("the clocks of core and node differ by {} s", ours.abs_diff(now) / 1000);
    }
    Ok(())
}
async fn in_order(n: Arc<Node>, mut orders: mpsc::UnboundedReceiver<Lane>) {
    while let Some(o) = orders.recv().await {
        let done = match o {
            Lane::Services(s) => set_services(&n, s).await,
            Lane::ServicesChange(c) => {
                let t = n.traffic.clone();
                let held = sys::blocking(move || t.lock().unwrap().list().0.unwrap_or_default()).await;
                match held.changed(&c) {
                    Some(s) => set_services(&n, s).await,
                    None => {
                        n.out.send(FromNode::SendWhole(List::Services));
                        false
                    }
                }
            }
            Lane::Network(s) => set_network(&n, s, 0).await,
            Lane::NetworkChange(c) => {
                let t = n.traffic.clone();
                let held = sys::blocking(move || t.lock().unwrap().network().clone()).await;
                match held.changed(&c) {
                    Some(s) => set_network(&n, s, 0).await,
                    None => {
                        n.out.send(FromNode::SendWhole(List::Network));
                        false
                    }
                }
            }
            Lane::Moving(m) => {
                let n = n.clone();
                sys::blocking(move || {
                    if let Err(why) = moving::check(&m) {
                        return log!("addresses that move: kept the list before: {why}");
                    }
                    // The others must be heard before we wait for their silence.
                    let r = n.traffic.lock().unwrap().set_speakers(moving::speakers(&m));
                    if let Err(e) = r {
                        log!("ALERT addresses that move: the firewall may keep the other machines out: {e}");
                    }
                    n.moves.set(m);
                })
                .await;
                false
            }
            Lane::Edge(e) => {
                let revision = e.revision;
                let r = n.edge.set(&n, e).await;
                match &r {
                    Err(Not::Refused(why)) => {
                        log!("edge proxy: refused: {why}");
                        n.out.send(FromNode::EdgeRefused { revision, why: why.clone() });
                    }
                    Err(Not::Yet(why)) => log!("edge proxy: not in force yet: {why}"),
                    _ => {}
                }
                r.is_ok()
            }
        };
        if done {
            tell_revisions(&n);
        }
    }
}
pub fn tell_revisions(n: &Node) {
    let (services, network) = {
        let f = n.front.lock().unwrap();
        (f.services, f.network)
    };
    n.out.send(FromNode::Applied { services, edge: n.edge.revision(), network, left_out: n.edge.left() });
}
async fn set_services(n: &Arc<Node>, s: Services) -> bool {
    let (t, revision) = (n.traffic.clone(), s.revision);
    let list = t.clone();
    let before = sys::blocking(move || list.lock().unwrap().list()).await;
    let r = match sys::blocking(move || t.lock().unwrap().set_services(s)).await {
        Ok(()) => n.edge.follow(n).await,
        Err(e) => Err(e),
    };
    let Err(why) = r else { return true };
    log!("services: refused: {why}");
    let t = n.traffic.clone();
    let back = sys::blocking(move || t.lock().unwrap().take_back(before)).await;
    if let Err(e) = back.and(n.edge.follow(n).await) {
        log!("services: the previous list: {e}");
    }
    n.out.send(FromNode::ServicesRefused { revision, why });
    false
}
/// The last state that did not fit, for as long as no other one has come. A permission that was taken back
/// must not stay open because one program failed once.
pub async fn try_network_again(n: &Arc<Node>) {
    let t = n.traffic.clone();
    let again = sys::blocking(move || {
        let t = t.lock().unwrap();
        let due = t.wanted.as_ref().filter(|w| w.next <= std::time::Instant::now());
        due.map(|w| (w.state.clone(), w.tries + 1))
    });
    if let Some((s, tries)) = again.await
        && set_network(n, s, tries).await
    {
        tell_revisions(n);
    }
}
/// `tries`: how often this same state was refused before. 0: the core has just sent it.
async fn set_network(n: &Arc<Node>, s: NetworkState, tries: u32) -> bool {
    let (me, revision) = (n.clone(), s.revision);
    let r = sys::blocking(move || {
        let mut t = me.traffic.lock().unwrap();
        if tries > 0 && t.wanted.as_ref().is_none_or(|w| w.state != s) {
            // The core has sent another one meanwhile.
            return Ok(None);
        }
        let old = t.network().clone();
        let blind = t.blind;
        let mut r = t.set_network(s.clone());
        if r.is_ok() {
            r = me.tunnel.set(t.network());
            if let Err(why) = &r {
                if blind {
                    t.blind = true;
                } else {
                    let _ = t.set_network(old.clone());
                    let _ = me.tunnel.set(t.network());
                }
                t.stuck = Some(why.clone());
            }
        }
        t.wanted = r.is_err().then(|| Wanted::new(s, tries));
        r.map(|()| Some((t.network().host != old.host, old)))
    })
    .await;
    let (other_host, before) = match r {
        Ok(Some(x)) => x,
        Ok(None) => return false,
        Err(why) => {
            log!("network: refused: {why}");
            n.out.send(FromNode::NetworkRefused { revision, why });
            return false;
        }
    };
    if other_host {
        tokio::spawn(undo_if_locked_out(n.clone(), revision, before));
    }
    if let Err(e) = n.edge.follow(n).await {
        log!("proxy: {e}");
    }
    n.wake_all();
    true
}
/// After a change of the machine's own firewall a new connection to a core has to work within a
/// minute. Otherwise the old firewall returns.
async fn undo_if_locked_out(n: Arc<Node>, revision: u64, before: NetworkState) {
    let cores = n.cores.all();
    if cores.is_empty() {
        return;
    }
    let begin = tokio::time::Instant::now();
    while begin.elapsed() < Duration::from_secs(60) {
        for c in &cores {
            let dial = tokio::net::TcpStream::connect(c.address);
            if matches!(tokio::time::timeout(Duration::from_secs(2), dial).await, Ok(Ok(_))) {
                return;
            }
        }
        tokio::time::sleep(Duration::from_secs(5)).await;
    }
    let t = n.traffic.clone();
    let r = sys::blocking(move || {
        let mut t = t.lock().unwrap();
        let now = t.network().clone();
        // Somebody has changed it again meanwhile, with a minute of its own.
        if now.revision != revision {
            return Ok(());
        }
        t.set_network(NetworkState { host: before.host, ..now })
    })
    .await;
    let why = "no core can be reached since the change of the machine's firewall, so the old one is back";
    log!("network: {why} ({r:?})");
    n.out.send(FromNode::NetworkRefused { revision, why: why.into() });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn a_core_that_goes_silent_is_left() {
        let (near, far) = tokio::io::duplex(4096);
        let (mut link, core) = (Link::<FromNode, ToNode>::new(near), Link::<ToNode, FromNode>::new(far));
        core.out.send(ToNode::Cores(vec![])).await.unwrap();
        assert!(matches!(greeted(&mut link).await, Ok(Some(ToNode::Cores(_)))));
        // The connection stays open, but nobody says anything more.
        assert!(greeted(&mut link).await.unwrap_err().contains("30 s"));
        drop(core);
        assert!(matches!(greeted(&mut link).await, Ok(None)));
    }
}
