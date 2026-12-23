//! Addresses that move between machines: what `vrrp.rs` decides, done to the kernel and the network.
//!
//! With `Moving::bgp` nothing moves, and `bgp.rs` does the work in the same thread.
//!
//! One thread of its own does it, so that no other work of the agent delays a message. It only goes on while the
//! rest of the agent looks at the proxy, and the kernel takes an address off by itself after 3 s without us.
//!
//! Prior art: MetalLB (Apache-2.0) `internal/layer2/announcer.go` `3db6aab`, `arp.go` and `ndp.go` `c99a214`:
//! the way and the rhythm of the announcements. kube-vip (Apache-2.0) `pkg/vip/address.go` `fd5d59c`: a life for
//! the address in the kernel. RFC 9568, RFC 5227 (looking for somebody else with the address), RFC 4861.
use crate::{
    bgp::{self, Speaker},
    log,
    node::Node,
    sys,
    vrrp::{self, Act, Advert, Election, LIFE, order, priority},
};
use kermanich_hold::plan::{read_json, write_json};
use kermanich_model::Id;
use kermanich_proto::node::{Moving, MovingHere, contains};
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::c_int,
    fs, io,
    mem::size_of,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
    path::{Path, PathBuf},
    sync::{
        Arc, Condvar, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

/// Between two looks at the proxy.
const LOOK: Duration = Duration::from_millis(250);
/// Between two looks at the network cards, in looks at the proxy.
const CARDS: u32 = 20;
/// What the rest of the agent said about the proxy counts for so long.
const FRESH: Duration = Duration::from_millis(LIFE);
/// Without another machine that could take over, an address stays for this long while the agent is replaced.
const ALONE: u32 = 60;
/// The agent looks this often whether a stranger still has the address (milliseconds).
const AGAIN: u64 = 30_000;
/// So long after a move others may still say that they have the address.
const SETTLED: u64 = 10_000;
/// A stranger who was not heard for this long has gone.
const FORGET: u64 = 180_000;

pub type Mac = [u8; 6];
fn mac_text(m: &Mac) -> String {
    m.map(|b| format!("{b:02x}")).join(":")
}

// ---- network cards ----

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Own {
    pub address: IpAddr,
    pub bits: u8,
    /// Seconds until the kernel takes it off. `None`: never.
    pub left: Option<u64>,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Card {
    pub index: u32,
    pub name: String,
    pub mac: Mac,
    pub has: Vec<Own>,
}
/// From `ip -j address`, without our own links.
fn cards_of(json: &str) -> Option<Vec<Card>> {
    let v: serde_json::Value = serde_json::from_str(json).ok()?;
    let mut out = vec![];
    for l in v.as_array()? {
        let name = l["ifname"].as_str().unwrap_or_default();
        if l["link_type"] != "ether" || name.starts_with("kc") || name.starts_with("kerm") {
            continue;
        }
        let bytes: Vec<u8> = l["address"]
            .as_str()
            .unwrap_or_default()
            .split(':')
            .filter_map(|b| u8::from_str_radix(b, 16).ok())
            .collect();
        let (Ok(mac), Some(index)) = (Mac::try_from(bytes), l["ifindex"].as_u64()) else { continue };
        let own = |a: &serde_json::Value| {
            // Addresses for privacy change all the time.
            if a["temporary"] == true || a["dadfailed"] == true {
                return None;
            }
            let left = a["valid_life_time"].as_u64().filter(|s| *s != u64::from(u32::MAX));
            let address = a["local"].as_str()?.parse().ok()?;
            Some(Own { address, bits: a["prefixlen"].as_u64()? as u8, left })
        };
        let has = l["addr_info"].as_array().into_iter().flatten().filter_map(own).collect();
        out.push(Card { index: index as u32, name: name.into(), mac, has });
    }
    Some(out)
}
fn cards() -> Result<Vec<Card>, String> {
    let text = sys::run("ip", &["-j", "address"])?;
    cards_of(&text).ok_or_else(|| "`ip -j address` gave nothing readable".into())
}
fn networks_of(cards: &[Card]) -> Vec<(IpAddr, u8)> {
    let whole = |a: &&Own| a.bits < if a.address.is_ipv4() { 32 } else { 128 };
    let all: BTreeSet<_> =
        cards.iter().flat_map(|c| &c.has).filter(whole).map(|a| (a.address, a.bits)).collect();
    all.into_iter().collect()
}
/// For the greeting. Addresses that move stand alone, without a network, so they are not in it.
pub fn networks() -> Vec<(IpAddr, u8)> {
    cards().map(|c| networks_of(&c)).unwrap_or_else(|e| {
        log!("network cards: {e}");
        vec![]
    })
}

/// Hardware addresses of this machine, for the greeting too.
pub fn macs() -> Vec<Mac> {
    cards()
        .map(|c| c.iter().map(|c| c.mac).collect::<BTreeSet<_>>().into_iter().collect())
        .unwrap_or_default()
}

// ---- what the rest of the agent sees ----

#[derive(Clone, Default)]
struct Input {
    row: Option<Arc<Moving>>,
    /// Whether the proxy serves callers, and when that was seen.
    well: Option<(Result<(), String>, Instant)>,
    cards: Option<(Arc<Vec<Card>>, Instant)>,
    /// Whether GoBGP is there. `None`: nobody has looked yet.
    program: Option<Result<(), String>>,
    leaves: bool,
}
pub struct Moves {
    file: PathBuf,
    input: Mutex<Input>,
    /// Wakes the thread.
    bell: OwnedFd,
    report: Mutex<Vec<MovingHere>>,
    runs: AtomicBool,
    left: Mutex<bool>,
    has_left: Condvar,
}
impl Moves {
    pub fn new(data: &Path) -> io::Result<Moves> {
        let file = data.join("moving");
        let row = read_json::<Moving>(&file).unwrap_or_else(|e| {
            log!("ALERT addresses that move: the list cannot be read, so this machine takes none until a core sends it: {e}");
            None
        });
        use rustix::event::{EventfdFlags, eventfd};
        Ok(Moves {
            file,
            input: Mutex::new(Input { row: row.map(Arc::new), ..Input::default() }),
            bell: eventfd(0, EventfdFlags::CLOEXEC | EventfdFlags::NONBLOCK)?,
            report: Mutex::default(),
            runs: AtomicBool::new(false),
            left: Mutex::new(false),
            has_left: Condvar::new(),
        })
    }
    fn tell(&self, f: impl FnOnce(&mut Input)) {
        f(&mut self.input.lock().unwrap());
        let _ = rustix::io::write(&self.bell, &1u64.to_ne_bytes());
    }
    fn row(&self) -> Option<Arc<Moving>> {
        self.input.lock().unwrap().row.clone().filter(|r| !r.addresses.is_empty())
    }
    pub fn needed(&self) -> bool {
        self.row().is_some()
    }
    /// Whom the firewall lets in with VRRP.
    pub fn speakers(&self) -> Speakers {
        self.row().map_or(Speakers::default(), |r| speakers(&r))
    }
    /// A list from the core that `check` has seen.
    pub fn set(&self, new: Moving) {
        let before = self.input.lock().unwrap().row.clone();
        if before.is_some_and(|b| *b == Moving { revision: b.revision, ..new.clone() }) {
            return;
        }
        if let Err(e) = write_json(&self.file, &new, 0o600) {
            // It counts all the same. Only a restart without a core would go back to the one before.
            log!("ALERT addresses that move: the list cannot be written down: {e}");
        }
        self.tell(|i| i.row = Some(Arc::new(new)));
    }
    pub fn report(&self) -> Vec<MovingHere> {
        self.report.lock().unwrap().clone()
    }
    /// Gives up everything, and returns when it is done.
    pub fn leave(&self) {
        self.tell(|i| i.leaves = true);
        if self.runs.load(Ordering::Relaxed) {
            let done = self.left.lock().unwrap();
            let _ = self.has_left.wait_timeout_while(done, Duration::from_secs(1), |d| !*d);
        }
    }
}
/// Whom a machine with a closed firewall has to hear.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Speakers {
    /// Other machines, with VRRP.
    pub machines: BTreeSet<IpAddr>,
    /// Routers, with BFD. With BGP we call them, so their answers get in anyway.
    pub routers: BTreeSet<IpAddr>,
}
pub fn speakers(m: &Moving) -> Speakers {
    let mut s = Speakers::default();
    match &m.bgp {
        _ if m.addresses.is_empty() => {}
        Some(b) if b.bfd => s.routers = b.routers.iter().map(|r| r.address).collect(),
        Some(_) => {}
        None => s.machines = m.machines.iter().flat_map(|m| &m.networks).map(|n| n.0).collect(),
    }
    s
}
/// An error means that the list before stays.
pub fn check(m: &Moving) -> Result<(), String> {
    if m.addresses.is_empty() && !m.on_purpose_empty {
        return Err("it is empty and does not say that this is meant".into());
    }
    if let Some(b) = &m.bgp
        && (b.asn == 0 || b.routers.is_empty() || b.routers.iter().any(|r| r.asn == 0))
    {
        return Err("it has no router, or one without a number".into());
    }
    let mut seen = BTreeSet::new();
    for a in &m.addresses {
        let bad = match a.address {
            IpAddr::V4(a) => {
                a.is_loopback() || a.is_multicast() || a.is_unspecified() || crate::net::is_ours(a)
            }
            IpAddr::V6(a) => a.is_loopback() || a.is_multicast() || a.is_unspecified(),
        };
        if bad || a.number == 0 || !seen.insert(a.address) {
            return Err(format!("{} with the number {} cannot move", a.address, a.number));
        }
    }
    Ok(())
}

/// Looks at the proxy and the cards for the thread, and starts it when there is something to do.
pub async fn look_after(n: Arc<Node>) {
    let n2 = n.clone();
    tokio::spawn(async move {
        loop {
            if n2.moves.needed() {
                match sys::blocking(cards).await {
                    Ok(c) => n2.moves.tell(|i| i.cards = Some((Arc::new(c), Instant::now()))),
                    Err(e) => log!("network cards: {e}"),
                }
            }
            for _ in 0..CARDS {
                tokio::time::sleep(LOOK).await;
                if n2.moves.needed() && n2.moves.input.lock().unwrap().cards.is_none() {
                    break;
                }
            }
        }
    });
    let n2 = n.clone();
    tokio::spawn(async move {
        loop {
            let wanted = n2
                .moves
                .row()
                .is_some_and(|r| r.bgp.is_some() && r.machines.iter().any(|m| m.node == n2.s.node));
            let mut wait = 2;
            if wanted && !matches!(n2.moves.input.lock().unwrap().program, Some(Ok(()))) {
                let r = bgp::fetch(&n2.s.data).await;
                if let Err(e) = &r {
                    log!("ALERT addresses are not announced: GoBGP: {e}");
                    wait = 60;
                }
                n2.moves.tell(|i| i.program = Some(r));
            }
            tokio::time::sleep(Duration::from_secs(wait)).await;
        }
    });
    let mut failed = 0;
    loop {
        if n.moves.needed() {
            if !n.moves.runs.swap(true, Ordering::Relaxed) {
                let (m, me, data) = (n.moves.clone(), n.s.node.clone(), n.s.data.clone());
                let r = std::thread::Builder::new()
                    .name("addresses".into())
                    .spawn(move || work(&m, me, Speaker::new(&data)));
                if let Err(e) = r {
                    log!("ALERT addresses that move: {e}");
                    n.moves.runs.store(false, Ordering::Relaxed);
                }
            }
            let r = n.edge.serves_callers().await;
            failed = if r.is_ok() { 0 } else { failed + 1 };
            // One answer that is missing says nothing yet.
            if failed != 1 {
                n.moves.tell(|i| i.well = Some((r, Instant::now())));
            }
        }
        tokio::time::sleep(LOOK).await;
    }
}

// ---- the thread ----

/// Where an address belongs on this machine.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Place {
    card: u32,
    name: String,
    mac: Mac,
    /// Own address in the messages: the first one of the network, or the link-local one.
    me: IpAddr,
}
struct Seat {
    number: u8,
    e: Election,
    place: Result<Place, String>,
    /// Nobody else has it, or a machine of ours was heard with it.
    free: bool,
    /// Questions sent, and when the next step comes.
    asked: (u8, u64),
    stranger: Option<(Mac, u64)>,
    /// How often callers were told, when they are told again, and when it was the last time.
    told: u32,
    tell_at: u64,
    told_at: u64,
    since: u64,
    trouble: Option<(String, u64)>,
    /// Why its last message did not go out.
    mute: Option<String>,
    /// The kernel had it already when we came, until then.
    there_until: u64,
    why: String,
}
struct Desk {
    node: Id,
    begin: Instant,
    seats: BTreeMap<IpAddr, Seat>,
    wires: BTreeMap<u32, Wire>,
    /// Messages of others count from these addresses only.
    ours: BTreeSet<IpAddr>,
    macs: BTreeSet<Mac>,
    /// Those of our other machines.
    theirs: BTreeSet<Mac>,
    said: BTreeSet<String>,
}
fn work(m: &Moves, node: Id, mut speaker: Speaker) {
    let mut d = Desk::new(node);
    loop {
        let input = m.input.lock().unwrap().clone();
        d.arrange(&input);
        if input.leaves {
            d.leave(&input);
            speaker.leave("the agent ends");
            *m.report.lock().unwrap() = vec![];
            *m.left.lock().unwrap() = true;
            m.has_left.notify_all();
            return;
        }
        let here = |r: &&Arc<Moving>| !r.addresses.is_empty() && r.machines.iter().any(|m| m.node == d.node);
        let bgp = input.row.as_ref().filter(here).and_then(|r| Some((r, r.bgp.as_ref()?)));
        let Some((row, bgp)) = bgp else {
            speaker.leave("this machine has nothing to announce any more");
            d.listen(&m.bell, 60_000);
            d.turn(&input);
            *m.report.lock().unwrap() = d.report();
            continue;
        };
        d.listen(&m.bell, 500);
        if let Some(p) = input.program.clone() {
            speaker.program = p;
        }
        if let Some((cards, _)) = &input.cards {
            *m.report.lock().unwrap() = speaker.turn(d.now(), row, bgp, cards, &serves(row, &d.node, &input));
        }
    }
}
/// Whether callers who come to this machine are served.
fn serves(row: &Moving, node: &Id, input: &Input) -> Result<(), String> {
    if row.machines.iter().any(|m| m.node == *node && m.out) {
        return Err("the machine is taken out of service".into());
    }
    match &input.well {
        None => Err("nobody has looked at the proxy yet".into()),
        Some((_, at)) if at.elapsed() > FRESH => Err("the agent is too busy to look at the proxy".into()),
        Some((r, _)) => r.clone(),
    }
}
impl Desk {
    fn new(node: Id) -> Desk {
        Desk {
            node,
            begin: Instant::now(),
            seats: BTreeMap::new(),
            wires: BTreeMap::new(),
            ours: BTreeSet::new(),
            macs: BTreeSet::new(),
            theirs: BTreeSet::new(),
            said: BTreeSet::new(),
        }
    }
    fn now(&self) -> u64 {
        // Not 0, so that every moment before is really before.
        self.begin.elapsed().as_millis() as u64 + 1_000_000
    }
    fn say(&mut self, text: String) {
        if self.said.len() < 100 && !self.said.contains(&text) {
            log!("addresses that move: {text}");
            self.said.insert(text);
        }
    }
    /// Brings seats and sockets to what the list and the cards say now.
    fn arrange(&mut self, input: &Input) {
        let now = self.now();
        let Some(row) = &input.row else { return };
        let Some((cards, seen)) = &input.cards else { return };
        let mine = row.machines.iter().find(|m| m.node == self.node);
        let others = row.machines.iter().filter(|m| m.node != self.node);
        self.ours = others.clone().flat_map(|m| &m.networks).map(|n| n.0).collect();
        self.theirs = others.flat_map(|m| &m.macs).copied().collect();
        self.macs = cards.iter().map(|c| c.mac).collect();
        let order = order(row);
        // With BGP every machine has all of them, and nobody has to agree with anybody.
        let addresses = if row.bgp.is_some() { &[][..] } else { &row.addresses[..] };
        for a in addresses {
            let places = order.get(&a.address).map_or(&[][..], Vec::as_slice);
            let place = places.iter().position(|n| *n == self.node);
            let priority = priority(place, places.len());
            let at = place_of(cards, a.address);
            let me = at.as_ref().map_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED), |p| p.me);
            let seat = self.seats.entry(a.address).or_insert_with(|| {
                let there = cards.iter().flat_map(|c| &c.has).find(|o| o.address == a.address);
                let until = |s: u64| now + s * 1000 - (seen.elapsed().as_millis() as u64).min(s * 1000);
                let there_until = there.and_then(|o| o.left).map_or(0, until);
                Seat {
                    number: a.number,
                    e: Election::new(now, me, priority, row.preempt),
                    place: Err(String::new()),
                    free: there_until > now,
                    asked: (0, now + chance(1000)),
                    stranger: None,
                    told: 0,
                    tell_at: u64::MAX,
                    told_at: 0,
                    since: 0,
                    trouble: None,
                    mute: None,
                    there_until,
                    why: String::new(),
                }
            });
            seat.number = a.number;
            (seat.e.me, seat.e.priority, seat.e.preempt) = (me, priority, row.preempt);
            if seat.place != at {
                if seat.e.holds() {
                    // The card has changed under it. It begins again there.
                    for act in seat.e.may(now, false) {
                        do_it(&mut self.wires, a.address, seat, act, now);
                    }
                }
                seat.place = at;
            }
        }
        // Taken from the list, or from this machine. Of the first kind nobody has to know: the others hear it
        // from the core too.
        let goes = |a: &IpAddr| mine.is_none() || !addresses.iter().any(|x| x.address == *a);
        let gone: Vec<IpAddr> = self.seats.keys().copied().filter(goes).collect();
        for a in gone {
            let Some(mut s) = self.seats.remove(&a) else { continue };
            let last = s.e.may(now, false);
            for act in last.into_iter().filter(|x| mine.is_none() || !matches!(x, Act::Say(_))) {
                do_it(&mut self.wires, a, &mut s, act, now);
            }
        }
        let wanted: BTreeMap<u32, &Place> =
            self.seats.values().filter_map(|s| s.place.as_ref().ok()).map(|p| (p.card, p)).collect();
        self.wires.retain(|i, w| wanted.get(i).is_some_and(|p| p.mac == w.mac && p.name == w.name));
        for (a, s) in &mut self.seats {
            let Ok(p) = &s.place else { continue };
            let w = self.wires.entry(p.card).or_insert_with(|| Wire::new(p));
            if let Err(e) = w.open(p.me)
                && s.trouble.is_none()
            {
                s.trouble = Some((format!("{}: {e}", p.name), now + 5_000));
                log!("{a}: {}: {e}", p.name);
            }
        }
    }
    /// Waits for messages, but not longer than until the next step. `idle`: how long without any address.
    fn listen(&mut self, bell: &OwnedFd, idle: u64) {
        let now = self.now();
        let of = |s: &Seat| {
            let ask = (!s.free).then_some(s.asked.1);
            let tell = s.e.holds().then_some(s.tell_at);
            [s.e.due(), ask, tell].into_iter().flatten().min()
        };
        let due = self.seats.values().filter_map(of).min().unwrap_or(u64::MAX);
        let wait = due.saturating_sub(now).min(if self.seats.is_empty() { idle } else { 500 });
        let one = |fd: c_int| libc::pollfd { fd, events: libc::POLLIN, revents: 0 };
        let mut all = vec![one(bell.as_raw_fd())];
        all.extend(self.wires.values().flat_map(Wire::sockets).map(|s| one(s.as_raw_fd())));
        // SAFETY: the list lives as long as the call.
        unsafe { libc::poll(all.as_mut_ptr(), all.len() as libc::nfds_t, wait as c_int) };
        let _ = rustix::io::read(bell, &mut [0u8; 8]);
        let heard: Vec<(u32, Heard)> =
            self.wires.iter().flat_map(|(i, w)| w.read().into_iter().map(|h| (*i, h))).collect();
        let now = self.now();
        for (card, h) in heard {
            match h {
                Heard::Vrrp { from, limit, bytes } => self.advert(now, card, from, limit, &bytes),
                Heard::Claims(a, mac) => self.claimed(now, card, a, mac),
            }
        }
    }
    fn advert(&mut self, now: u64, card: u32, from: IpAddr, limit: u8, bytes: &[u8]) {
        // Only somebody in the same network can send this, and a router takes one off.
        if limit != 255 {
            return self.say(format!("a message of VRRP from {from} came through a router and is dropped"));
        }
        if !self.ours.contains(&from) {
            return self.say(format!("a message of VRRP from {from} is dropped: it is no machine of ours"));
        }
        let a = match Advert::decode(bytes, from.is_ipv6()) {
            Ok(a) => a,
            Err(why) => return self.say(format!("a message of VRRP from {from} is dropped: {why}")),
        };
        let Some(s) = self.seats.get_mut(&a.address) else { return };
        // Nobody owns an address that moves, so 255 is never one of ours.
        if a.priority == 255 || !s.place.as_ref().is_ok_and(|p| p.card == card) {
            return;
        }
        if a.priority > 0 {
            (s.free, s.stranger) = (true, None);
        }
        for act in s.e.hear(now, from, a.priority, a.every.clamp(100, LIFE)) {
            do_it(&mut self.wires, a.address, s, act, now);
        }
    }
    /// Somebody on this card says that the address is there.
    fn claimed(&mut self, now: u64, card: u32, a: IpAddr, mac: Mac) {
        let Some(s) = self.seats.get_mut(&a) else { return };
        if self.macs.contains(&mac) || !s.place.as_ref().is_ok_and(|p| p.card == card) {
            return;
        }
        if self.theirs.contains(&mac) {
            // Another edge has it. Who keeps it is settled by VRRP, and two holders are another trouble.
            (s.free, s.stranger) = (true, None);
            return;
        }
        let ours_for_long = s.e.holds() && now > s.since + SETTLED;
        if s.free && !ours_for_long {
            return;
        }
        if s.stranger.is_none_or(|x| x.0 != mac) {
            log!("ALERT {a} is also used by {}, which is no machine of ours", mac_text(&mac));
        }
        s.stranger = Some((mac, now));
        if !s.free {
            s.asked = (0, now + AGAIN);
        }
    }
    fn turn(&mut self, input: &Input) {
        let now = self.now();
        let Some(row) = &input.row else { return };
        let out = row.machines.iter().any(|m| m.node == self.node && m.out);
        let serves = serves(row, &self.node, input);
        for (a, s) in &mut self.seats {
            if s.trouble.as_ref().is_some_and(|t| t.1 <= now) {
                s.trouble = None;
            }
            if s.stranger.is_some_and(|x| x.1 + FORGET < now) {
                s.stranger = None;
            }
            let cable = match &s.place {
                Err(why) => Err(why.clone()),
                Ok(p) if !has_cable(&p.name) => Err(format!("{} has no link", p.name)),
                Ok(p) => Ok(p.clone()),
            };
            if let (Ok(p), false, false) = (&cable, s.free, out)
                && now >= s.asked.1
            {
                // RFC 5227: three questions 1 to 2 s apart, and 2 s without an answer.
                s.asked = match s.asked.0 {
                    0..3 => {
                        self.wires.get(&p.card).inspect(|w| w.ask(p, *a));
                        let n = s.asked.0 + 1;
                        (n, now + if n == 3 { 2_000 } else { 1_000 + chance(1_000) })
                    }
                    _ => {
                        (s.free, s.stranger) = (true, None);
                        (0, u64::MAX)
                    }
                };
                if s.asked.0 == 1 {
                    s.stranger = None;
                }
            }
            let can = if let (Some((why, _)), false) = (&s.trouble, out) {
                Err(why.clone())
            } else {
                serves.clone().and_then(|()| cable.map(drop)).and_then(|()| match (s.free, s.stranger) {
                    (true, _) => Ok(()),
                    (false, None) => Err("it looks whether somebody else has the address".into()),
                    (false, Some((m, _))) => Err(format!("it is used by {}", mac_text(&m))),
                })
            };
            let mut acts = vec![];
            if can.is_ok() && s.e.role == vrrp::Role::Out && now < s.there_until {
                s.e.goes_on(now);
                (s.told, s.tell_at, s.since) = (0, now, now);
                log!("{a} is still here after a restart of the agent");
            }
            if can.is_ok() {
                s.there_until = 0;
            }
            let had = s.e.holds();
            acts.extend(s.e.may(now, can.is_ok()));
            if had && let Err(why) = &can {
                log!("{a} is given up: {why}");
            }
            s.why = can.err().unwrap_or_default();
            acts.extend(s.e.tick(now));
            for act in acts {
                do_it(&mut self.wires, *a, s, act, now);
            }
            if s.e.holds() && now >= s.tell_at {
                announce(&self.wires, *a, s, now);
            }
        }
    }
    fn leave(&mut self, input: &Input) {
        let now = self.now();
        let order = input.row.as_deref().map(order).unwrap_or_default();
        let out = |n: &Id| {
            let all = input.row.iter().flat_map(|r| &r.machines);
            all.clone().any(|m| m.node == *n && m.out)
        };
        let mut told = vec![];
        for (a, s) in self.seats.iter_mut().filter(|x| x.1.e.holds()) {
            let others = order.get(a).into_iter().flatten().filter(|n| **n != self.node && !out(n)).count();
            if others == 0 && !out(&self.node) {
                // Nobody could take it, and the proxy goes on without us.
                match s.place.as_ref().map(|p| kernel(true, p.card, *a, ALONE)) {
                    Ok(Ok(())) => log!("{a} stays for a minute, because no other machine can take it"),
                    Ok(Err(e)) => log!("{a} cannot stay while the agent is away: {e}"),
                    Err(why) => log!("{a} cannot stay while the agent is away: {why}"),
                }
                continue;
            }
            for act in s.e.may(now, false) {
                do_it(&mut self.wires, *a, s, act, now);
            }
            told.push(*a);
        }
        // One message may be lost, and then the others would wait for seconds.
        for _ in 0..2 {
            std::thread::sleep(Duration::from_millis(10));
            for a in &told {
                if let Some(s) = self.seats.get_mut(a) {
                    do_it(&mut self.wires, *a, s, Act::Say(0), now);
                }
            }
        }
    }
    fn report(&self) -> Vec<MovingHere> {
        let one = |(a, s): (&IpAddr, &Seat)| MovingHere {
            address: *a,
            holds: s.e.holds(),
            why: s.why.clone(),
            stranger: s.stranger.map(|x| mac_text(&x.0)),
            but: s.mute.clone().filter(|_| s.e.holds()).unwrap_or_default(),
        };
        self.seats.iter().map(one).collect()
    }
}
/// A number below `n`, so that machines that start together do not speak together.
fn chance(n: u64) -> u64 {
    getrandom::u32().map_or(n / 2, |r| u64::from(r) % n)
}
/// Not to know is no reason to give anything up.
fn has_cable(card: &str) -> bool {
    match fs::read_to_string(Path::new("/sys/class/net").join(card).join("carrier")) {
        Ok(t) => t.trim() != "0",
        // The kernel says this of a card that is switched off.
        Err(e) => e.raw_os_error() != Some(libc::EINVAL),
    }
}
/// The card whose network the address belongs to.
fn place_of(cards: &[Card], a: IpAddr) -> Result<Place, String> {
    if cards.iter().flat_map(|c| &c.has).any(|o| o.address == a && o.left.is_none()) {
        return Err("it is set up on this machine by somebody else".into());
    }
    for c in cards {
        let Some(own) = c.has.iter().find(|o| contains((o.address, o.bits), a)) else { continue };
        let local = |o: &&Own| matches!(o.address, IpAddr::V6(x) if x.is_unicast_link_local());
        let me = match a {
            IpAddr::V4(_) => Some(own.address),
            IpAddr::V6(_) => c.has.iter().find(local).map(|o| o.address),
        };
        let me = me.ok_or_else(|| format!("{} has no link-local address", c.name))?;
        return Ok(Place { card: c.index, name: c.name.clone(), mac: c.mac, me });
    }
    Err("no network card here has a network with it".into())
}
fn do_it(wires: &mut BTreeMap<u32, Wire>, a: IpAddr, s: &mut Seat, act: Act, now: u64) {
    let Ok(p) = s.place.clone() else { return };
    let wire = wires.get(&p.card);
    let r = match act {
        Act::Take | Act::Renew => {
            if act == Act::Take {
                log!("{a} is here now, on {}", p.name);
                s.since = now;
            }
            kernel(true, p.card, a, (LIFE / 1000) as u32)
        }
        Act::Announce => {
            // Two holders that hear each other for the first time must not fill the network.
            (s.told, s.tell_at) = (0, now.max(s.told_at + 1_100));
            if s.tell_at <= now {
                announce(wires, a, s, now);
            }
            Ok(())
        }
        Act::Leave => {
            s.tell_at = u64::MAX;
            log!("{a} is not here any more");
            kernel(false, p.card, a, 0)
        }
        Act::Say(priority) => {
            let one = Advert { number: s.number, priority, every: vrrp::EVERY, address: a };
            let why = wire.and_then(|w| w.advert(&p, &one).err()).map(|e| format!("{}: {e}", p.name));
            if let Some(w) = &why
                && s.mute != why
            {
                log!("ALERT {a}: the other machines do not hear that it is here: {w}");
            }
            // It stays. The others take the address after three seconds, and until then callers need somebody.
            (s.e.mute, s.mute) = (why.is_some(), why);
            Ok(())
        }
    };
    if let Err(e) = r {
        log!("{a} on {}: {act:?}: {e}", p.name);
        s.trouble = Some((format!("{}: {e}", p.name), now + 5_000));
    }
}
/// At once, then every 1.1 s for 5 s as MetalLB does, then once a minute.
fn announce(wires: &BTreeMap<u32, Wire>, a: IpAddr, s: &mut Seat, now: u64) {
    if let Ok(p) = &s.place
        && let Some(w) = wires.get(&p.card)
    {
        w.announce(p, a);
    }
    (s.told, s.told_at) = (s.told + 1, now);
    s.tell_at = now + if s.told < 5 { 1_100 } else { 60_000 };
}

// ---- messages about hardware addresses ----

const ALL: Mac = [255; 6];
/// ARP for IPv4 over Ethernet (RFC 826).
fn arp(answer: bool, from: (Mac, Ipv4Addr), to: (Mac, Ipv4Addr)) -> Vec<u8> {
    let mut b = vec![0, 1, 8, 0, 6, 4, 0, if answer { 2 } else { 1 }];
    b.extend(from.0);
    b.extend(from.1.octets());
    b.extend(to.0);
    b.extend(to.1.octets());
    b
}
/// Who says of itself that it has an address.
fn arp_claim(b: &[u8]) -> Option<(IpAddr, Mac)> {
    if b.len() < 28 || b[..6] != [0, 1, 8, 0, 6, 4] {
        return None;
    }
    let from = Ipv4Addr::from(<[u8; 4]>::try_from(&b[14..18]).ok()?);
    let mac = b[8..14].try_into().ok()?;
    (!from.is_unspecified()).then_some((IpAddr::V4(from), mac))
}
const SOLICIT: u8 = 135;
const ADVERTISE: u8 = 136;
/// RFC 4861, sections 4.3 and 4.4. The kernel fills in the checksum.
fn neighbour(kind: u8, target: Ipv6Addr, mac: Mac) -> Vec<u8> {
    // Override: whoever knows another hardware address forgets it.
    let flags = if kind == ADVERTISE { 0x20 } else { 0 };
    let mut b = vec![kind, 0, 0, 0, flags, 0, 0, 0];
    b.extend(target.octets());
    b.extend([if kind == ADVERTISE { 2 } else { 1 }, 1]);
    b.extend(mac);
    b
}
fn neighbour_claim(b: &[u8]) -> Option<(IpAddr, Mac)> {
    let (head, mut options) = b.split_at_checked(24)?;
    if head[0] != ADVERTISE || head[1] != 0 {
        return None;
    }
    let target = <[u8; 16]>::try_from(&head[8..24]).ok()?;
    while options.len() >= 8 && options[1] > 0 {
        if options[..2] == [2, 1] {
            return Some((target.into(), options[2..8].try_into().ok()?));
        }
        options = options.get(usize::from(options[1]) * 8..)?;
    }
    None
}
/// The group in which whoever has this address listens (RFC 4291).
fn solicited(a: Ipv6Addr) -> Ipv6Addr {
    let low = a.to_bits() & 0xff_ffff;
    Ipv6Addr::from_bits(0xff02_0000_0000_0000_0000_0001_ff00_0000 | low)
}

// ---- sockets ----

enum Heard {
    Vrrp { from: IpAddr, limit: u8, bytes: Vec<u8> },
    Claims(IpAddr, Mac),
}
/// The sockets on one network card.
struct Wire {
    card: u32,
    name: String,
    mac: Mac,
    /// VRRP and ARP, with our address in the messages.
    four: Option<(Ipv4Addr, OwnedFd, OwnedFd)>,
    /// VRRP and neighbour discovery.
    six: Option<(Ipv6Addr, OwnedFd, OwnedFd)>,
}
fn socket(family: c_int, kind: c_int, protocol: c_int) -> io::Result<OwnedFd> {
    // SAFETY: no memory is passed, and a number that is not negative is a new open file.
    unsafe {
        match libc::socket(family, kind | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK, protocol) {
            fd if fd < 0 => Err(io::Error::last_os_error()),
            fd => Ok(OwnedFd::from_raw_fd(fd)),
        }
    }
}
fn done(r: isize) -> io::Result<()> {
    if r < 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
}
fn option<T>(s: &OwnedFd, level: c_int, name: c_int, value: &T) -> io::Result<()> {
    let size = size_of::<T>() as libc::socklen_t;
    // SAFETY: address and size are those of `value`.
    done(unsafe { libc::setsockopt(s.as_raw_fd(), level, name, (&raw const *value).cast(), size) } as isize)
}
fn on_card(s: &OwnedFd, name: &str) -> io::Result<()> {
    let n = name.as_bytes();
    let size = n.len() as libc::socklen_t;
    // SAFETY: address and size are those of `n`.
    let r = unsafe {
        libc::setsockopt(s.as_raw_fd(), libc::SOL_SOCKET, libc::SO_BINDTODEVICE, n.as_ptr().cast(), size)
    };
    done(r as isize)
}
fn send<T>(s: &OwnedFd, b: &[u8], to: &T) -> io::Result<()> {
    let size = size_of::<T>() as libc::socklen_t;
    // SAFETY: both addresses are valid for their sizes, and `T` is an address of a socket.
    done(unsafe { libc::sendto(s.as_raw_fd(), b.as_ptr().cast(), b.len(), 0, (&raw const *to).cast(), size) })
}
fn address4(a: Ipv4Addr) -> libc::sockaddr_in {
    // SAFETY: all zeros is a valid value.
    let mut s: libc::sockaddr_in = unsafe { std::mem::zeroed() };
    s.sin_family = libc::AF_INET as _;
    s.sin_addr.s_addr = u32::from_ne_bytes(a.octets());
    s
}
fn address6(a: Ipv6Addr, card: u32) -> libc::sockaddr_in6 {
    // SAFETY: as above.
    let mut s: libc::sockaddr_in6 = unsafe { std::mem::zeroed() };
    s.sin6_family = libc::AF_INET6 as _;
    s.sin6_addr.s6_addr = a.octets();
    s.sin6_scope_id = card;
    s
}
const ETH_ARP: u16 = libc::ETH_P_ARP as u16;
fn address_arp(card: u32) -> libc::sockaddr_ll {
    // SAFETY: as above.
    let mut s: libc::sockaddr_ll = unsafe { std::mem::zeroed() };
    s.sll_family = libc::AF_PACKET as _;
    s.sll_protocol = ETH_ARP.to_be();
    s.sll_ifindex = card as c_int;
    s.sll_halen = 6;
    s.sll_addr[..6].copy_from_slice(&ALL);
    s
}
/// The next message, who sent it (IPv6) and the hop limit that the kernel tells with it. `None`: no more.
fn receive(s: &OwnedFd, buffer: &mut [u8]) -> Option<(usize, Ipv6Addr, Option<u8>)> {
    // SAFETY: every address given to the kernel lives until the call returns, with its true size. The loop
    // over the control messages is the one that the C library describes.
    unsafe {
        let mut from = address6(Ipv6Addr::UNSPECIFIED, 0);
        let mut part = libc::iovec { iov_base: buffer.as_mut_ptr().cast(), iov_len: buffer.len() };
        let mut control = [0u64; 16];
        let mut m: libc::msghdr = std::mem::zeroed();
        m.msg_name = (&raw mut from).cast();
        m.msg_namelen = size_of::<libc::sockaddr_in6>() as _;
        m.msg_iov = &raw mut part;
        m.msg_iovlen = 1;
        m.msg_control = control.as_mut_ptr().cast();
        m.msg_controllen = size_of_val(&control) as _;
        let n = loop {
            let n = libc::recvmsg(s.as_raw_fd(), &raw mut m, 0);
            if n >= 0 || io::Error::last_os_error().kind() != io::ErrorKind::Interrupted {
                break n;
            }
        };
        let n = usize::try_from(n).ok()?;
        let mut limit = None;
        let mut c = libc::CMSG_FIRSTHDR(&raw const m);
        while !c.is_null() {
            if (*c).cmsg_level == libc::IPPROTO_IPV6 && (*c).cmsg_type == libc::IPV6_HOPLIMIT {
                limit = u8::try_from(libc::CMSG_DATA(c).cast::<c_int>().read_unaligned()).ok();
            }
            c = libc::CMSG_NXTHDR(&raw const m, c);
        }
        Some((n, from.sin6_addr.s6_addr.into(), limit))
    }
}
impl Wire {
    fn new(p: &Place) -> Wire {
        Wire { card: p.card, name: p.name.clone(), mac: p.mac, four: None, six: None }
    }
    /// Makes what is needed for this address of ours, unless it is there.
    fn open(&mut self, me: IpAddr) -> io::Result<()> {
        // Network control, as routers mark it.
        const URGENT: c_int = 0xc0;
        match me {
            IpAddr::V4(me) if self.four.as_ref().is_none_or(|f| f.0 != me) => {
                // The machine answers only for addresses of the card that was asked, and asks with one that
                // belongs there.
                for (k, v) in [("arp_ignore", "1"), ("arp_announce", "2")] {
                    sys::sysctl(&format!("net/ipv4/conf/{}/{k}", self.name), v)?;
                }
                let s = socket(libc::AF_INET, libc::SOCK_RAW, vrrp::PROTOCOL)?;
                on_card(&s, &self.name)?;
                let group = |a: Ipv4Addr| libc::ip_mreqn {
                    imr_multiaddr: address4(a).sin_addr,
                    imr_address: address4(me).sin_addr,
                    imr_ifindex: self.card as c_int,
                };
                option(&s, libc::IPPROTO_IP, libc::IP_MULTICAST_IF, &group(Ipv4Addr::UNSPECIFIED))?;
                option(&s, libc::IPPROTO_IP, libc::IP_MULTICAST_TTL, &255)?;
                option(&s, libc::IPPROTO_IP, libc::IP_MULTICAST_LOOP, &0)?;
                option(&s, libc::IPPROTO_IP, libc::IP_TOS, &URGENT)?;
                option(&s, libc::IPPROTO_IP, libc::IP_ADD_MEMBERSHIP, &group(vrrp::GROUP))?;
                let a = socket(libc::AF_PACKET, libc::SOCK_DGRAM, c_int::from(ETH_ARP.to_be()))?;
                let at = address_arp(self.card);
                let size = size_of::<libc::sockaddr_ll>() as libc::socklen_t;
                // SAFETY: address and size are those of `at`.
                done(unsafe { libc::bind(a.as_raw_fd(), (&raw const at).cast(), size) } as isize)?;
                self.four = Some((me, s, a));
            }
            IpAddr::V6(me) if self.six.as_ref().is_none_or(|f| f.0 != me) => {
                let open = |protocol| {
                    let s = socket(libc::AF_INET6, libc::SOCK_RAW, protocol)?;
                    on_card(&s, &self.name)?;
                    option(&s, libc::IPPROTO_IPV6, libc::IPV6_MULTICAST_IF, &(self.card as c_int))?;
                    option(&s, libc::IPPROTO_IPV6, libc::IPV6_MULTICAST_HOPS, &255)?;
                    option(&s, libc::IPPROTO_IPV6, libc::IPV6_MULTICAST_LOOP, &0)?;
                    option(&s, libc::IPPROTO_IPV6, libc::IPV6_RECVHOPLIMIT, &1)?;
                    option(&s, libc::IPPROTO_IPV6, libc::IPV6_TCLASS, &URGENT)?;
                    Ok::<_, io::Error>(s)
                };
                let s = open(vrrp::PROTOCOL)?;
                // Where the checksum is. The kernel writes and compares it.
                option(&s, libc::IPPROTO_IPV6, libc::IPV6_CHECKSUM, &6)?;
                let group = libc::ipv6_mreq {
                    ipv6mr_multiaddr: address6(vrrp::GROUP6, 0).sin6_addr,
                    ipv6mr_interface: self.card,
                };
                option(&s, libc::IPPROTO_IPV6, libc::IPV6_ADD_MEMBERSHIP, &group)?;
                let n = open(libc::IPPROTO_ICMPV6)?;
                // A bit that is set keeps this kind out.
                let mut filter = [u32::MAX; 8];
                filter[usize::from(ADVERTISE >> 5)] &= !(1 << (ADVERTISE & 31));
                const ICMP6_FILTER: c_int = 1;
                option(&n, libc::IPPROTO_ICMPV6, ICMP6_FILTER, &filter)?;
                self.six = Some((me, s, n));
            }
            _ => {}
        }
        Ok(())
    }
    fn sockets(&self) -> Vec<&OwnedFd> {
        let four = self.four.iter().flat_map(|f| [&f.1, &f.2]);
        four.chain(self.six.iter().flat_map(|f| [&f.1, &f.2])).collect()
    }
    fn advert(&self, p: &Place, a: &Advert) -> io::Result<()> {
        let b = a.encode(p.me);
        match a.address {
            IpAddr::V4(_) => self.four.as_ref().map_or(Ok(()), |f| send(&f.1, &b, &address4(vrrp::GROUP))),
            IpAddr::V6(_) => {
                self.six.as_ref().map_or(Ok(()), |f| send(&f.1, &b, &address6(vrrp::GROUP6, self.card)))
            }
        }
    }
    /// Asks whether somebody has this address.
    fn ask(&self, p: &Place, a: IpAddr) {
        let r = match (a, &self.four, &self.six) {
            (IpAddr::V4(a), Some((.., s)), _) => {
                let b = arp(false, (p.mac, Ipv4Addr::UNSPECIFIED), ([0; 6], a));
                send(s, &b, &address_arp(self.card))
            }
            (IpAddr::V6(a), _, Some((.., s))) => {
                send(s, &neighbour(SOLICIT, a, p.mac), &address6(solicited(a), self.card))
            }
            _ => Ok(()),
        };
        if let Err(e) = r {
            log!("{a} on {}: cannot ask who has it: {e}", self.name);
        }
    }
    /// Tells everybody that the address is here. Some believe only a question, others only an answer.
    fn announce(&self, p: &Place, a: IpAddr) {
        let r = match (a, &self.four, &self.six) {
            (IpAddr::V4(a), Some((.., s)), _) => {
                let to = address_arp(self.card);
                send(s, &arp(false, (p.mac, a), ([0; 6], a)), &to).and(send(
                    s,
                    &arp(true, (p.mac, a), (ALL, a)),
                    &to,
                ))
            }
            (IpAddr::V6(a), _, Some((.., s))) => {
                let everybody = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 1);
                send(s, &neighbour(ADVERTISE, a, p.mac), &address6(everybody, self.card))
            }
            _ => Ok(()),
        };
        if let Err(e) = r {
            log!("{a} on {}: cannot tell where it is: {e}", self.name);
        }
    }
    fn read(&self) -> Vec<Heard> {
        let mut out = vec![];
        let mut b = [0u8; 2048];
        // Nobody may keep us here by sending faster than we read.
        const MOST: usize = 200;
        if let Some((_, vrrp, arp)) = &self.four {
            for _ in 0..MOST {
                let Some((n, ..)) = receive(vrrp, &mut b) else { break };
                let head = usize::from(b[0] & 15) * 4;
                if n < 20 || head < 20 || n < head || b[16..20] != vrrp::GROUP.octets() {
                    continue;
                }
                let from = Ipv4Addr::from(<[u8; 4]>::try_from(&b[12..16]).expect("4 bytes"));
                out.push(Heard::Vrrp { from: from.into(), limit: b[8], bytes: b[head..n].into() });
            }
            for _ in 0..MOST {
                let Some((n, ..)) = receive(arp, &mut b) else { break };
                out.extend(arp_claim(&b[..n]).map(|(a, m)| Heard::Claims(a, m)));
            }
        }
        if let Some((_, vrrp, neighbours)) = &self.six {
            for _ in 0..MOST {
                let Some((n, from, limit)) = receive(vrrp, &mut b) else { break };
                let limit = limit.unwrap_or(0);
                out.push(Heard::Vrrp { from: from.into(), limit, bytes: b[..n].into() });
            }
            for _ in 0..MOST {
                let Some((n, _, limit)) = receive(neighbours, &mut b) else { break };
                if limit == Some(255) {
                    out.extend(neighbour_claim(&b[..n]).map(|(a, m)| Heard::Claims(a, m)));
                }
            }
        }
        out
    }
}

// ---- the address in the kernel ----

// `linux/if_addr.h`. The crate has them for Android only.
const IFA_ADDRESS: u16 = 1;
const IFA_LOCAL: u16 = 2;
const IFA_CACHEINFO: u16 = 6;
const IFA_FLAGS: u16 = 8;
const IFA_F_NODAD: u32 = 0x02;
const IFA_F_NOPREFIXROUTE: u32 = 0x200;
/// A message for `rtnetlink`: this address on this card for so many seconds, or not at all.
fn order_for_kernel(there: bool, card: u32, a: IpAddr, life: u32) -> Vec<u8> {
    let (family, bytes) = match a {
        IpAddr::V4(a) => (libc::AF_INET, a.octets().to_vec()),
        IpAddr::V6(a) => (libc::AF_INET6, a.octets().to_vec()),
    };
    let (kind, more) = match there {
        true => (libc::RTM_NEWADDR, libc::NLM_F_CREATE | libc::NLM_F_REPLACE),
        false => (libc::RTM_DELADDR, 0),
    };
    let mut b = vec![0u8; 4];
    b.extend(kind.to_ne_bytes());
    b.extend(((libc::NLM_F_REQUEST | libc::NLM_F_ACK | more) as u16).to_ne_bytes());
    b.extend([1u32.to_ne_bytes(), 0u32.to_ne_bytes()].concat());
    // Alone, without a network: the machine must not choose it for its own connections.
    b.extend([family as u8, bytes.len() as u8 * 8, 0, libc::RT_SCOPE_UNIVERSE]);
    b.extend(card.to_ne_bytes());
    let mut add = |kind: u16, value: &[u8]| {
        b.extend((4 + value.len() as u16).to_ne_bytes());
        b.extend(kind.to_ne_bytes());
        b.extend(value);
    };
    add(IFA_LOCAL, &bytes);
    add(IFA_ADDRESS, &bytes);
    if there {
        // It was looked for already, and after a move there is no time. No route for it either.
        add(IFA_FLAGS, &(IFA_F_NODAD | IFA_F_NOPREFIXROUTE).to_ne_bytes());
        // Preferred for 0 s: connections of the machine itself use another one.
        add(IFA_CACHEINFO, &[0u32, life, 0, 0].map(u32::to_ne_bytes).concat());
    }
    let size = b.len() as u32;
    b[..4].copy_from_slice(&size.to_ne_bytes());
    b
}
pub fn kernel(there: bool, card: u32, a: IpAddr, life: u32) -> io::Result<()> {
    let s = socket(libc::AF_NETLINK, libc::SOCK_RAW, libc::NETLINK_ROUTE)?;
    let b = order_for_kernel(there, card, a, life);
    // SAFETY: address and size are those of `b`, and later of `answer`. The kernel has answered before `send`
    // returns.
    let n = unsafe {
        done(libc::send(s.as_raw_fd(), b.as_ptr().cast(), b.len(), 0))?;
        let mut answer = [0u8; 1024];
        let n = libc::recv(s.as_raw_fd(), answer.as_mut_ptr().cast(), answer.len(), 0);
        done(n)?;
        if n < 20 {
            return Err(io::Error::other("the kernel gave no readable answer"));
        }
        i32::from_ne_bytes(answer[16..20].try_into().expect("4 bytes"))
    };
    match -n {
        0 => Ok(()),
        libc::EADDRNOTAVAIL | libc::ENODEV if !there => Ok(()),
        e => Err(io::Error::from_raw_os_error(e)),
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use kermanich_proto::node::{EdgeMachine, MovingAddress};
    use std::sync::mpsc;

    const CARDS_OF: &str = r#"[
      {"ifindex":1,"ifname":"lo","link_type":"loopback","address":"00:00:00:00:00:00","addr_info":[
        {"family":"inet","local":"127.0.0.1","prefixlen":8,"valid_life_time":4294967295}]},
      {"ifindex":2,"ifname":"eth0","link_type":"ether","address":"52:54:00:00:00:0a","addr_info":[
        {"family":"inet","local":"10.0.0.1","prefixlen":24,"valid_life_time":4294967295},
        {"family":"inet","local":"10.0.0.80","prefixlen":32,"valid_life_time":2},
        {"family":"inet6","local":"2001:db8::5","prefixlen":64,"temporary":true,"valid_life_time":900},
        {"family":"inet6","local":"2001:db8::1","prefixlen":64,"valid_life_time":86000},
        {"family":"inet6","local":"fe80::1","prefixlen":64,"valid_life_time":4294967295}]},
      {"ifindex":3,"ifname":"kc00a","link_type":"ether","address":"52:54:00:00:00:0b","addr_info":[
        {"family":"inet","local":"10.0.7.1","prefixlen":24}]},
      {"ifindex":4,"ifname":"kerm0","link_type":"ether","address":"52:54:00:00:00:0c","addr_info":[]}]"#;
    #[test]
    fn cards_and_places() {
        let c = cards_of(CARDS_OF).unwrap();
        assert_eq!(c.len(), 1, "not lo and none of ours: {c:?}");
        let texts: Vec<String> = networks_of(&c).iter().map(|(a, n)| format!("{a}/{n}")).collect();
        assert_eq!(texts, ["10.0.0.1/24", "2001:db8::1/64", "fe80::1/64"], "none that move or change");
        let at = |a: &str| place_of(&c, a.parse().unwrap()).map(|p| p.me.to_string());
        assert_eq!(at("10.0.0.80").unwrap(), "10.0.0.1", "one that we have set is no obstacle");
        assert_eq!(at("2001:db8::80").unwrap(), "fe80::1");
        assert!(at("10.0.1.80").unwrap_err().contains("no network card"));
        assert!(at("10.0.0.1").unwrap_err().contains("somebody else"), "the machine's own address");
        assert!(cards_of("").is_none() && cards_of("{}").is_none());
    }
    #[test]
    fn questions_and_answers_about_hardware() {
        let (mac, a) = ([2, 0, 0, 0, 0, 7], Ipv4Addr::new(10, 0, 0, 80));
        let told = arp(false, (mac, a), ([0; 6], a));
        assert_eq!(told[..8], [0, 1, 8, 0, 6, 4, 0, 1]);
        assert_eq!((told.len(), arp_claim(&told)), (28, Some((a.into(), mac))));
        assert_eq!(arp_claim(&arp(true, (mac, a), (ALL, a))), Some((a.into(), mac)));
        // A question of somebody without an address says nothing about whom it belongs to.
        assert_eq!(arp_claim(&arp(false, (mac, Ipv4Addr::UNSPECIFIED), ([0; 6], a))), None);
        let six: Ipv6Addr = "2001:db8::12:3480".parse().unwrap();
        assert_eq!(neighbour_claim(&neighbour(ADVERTISE, six, mac)), Some((six.into(), mac)));
        assert_eq!(neighbour_claim(&neighbour(SOLICIT, six, mac)), None);
        assert_eq!(solicited(six).to_string(), "ff02::1:ff12:3480");
        for n in 0..32 {
            assert_eq!(neighbour_claim(&neighbour(ADVERTISE, six, mac)[..n]), None);
            assert_eq!(arp_claim(&told[..n.min(27)]), None);
        }
        let mut endless = neighbour(ADVERTISE, six, mac);
        endless[24..26].copy_from_slice(&[9, 0]);
        assert_eq!(neighbour_claim(&endless), None);
    }
    fn row(addresses: &[&str], machines: usize) -> Moving {
        let address =
            |(i, a): (usize, &&str)| MovingAddress { address: a.parse().unwrap(), number: 200 + i as u8 };
        let machine = |i| EdgeMachine {
            node: id(i),
            name: format!("m{i}"),
            networks: vec![],
            macs: vec![],
            out: false,
        };
        Moving {
            addresses: addresses.iter().enumerate().map(address).collect(),
            machines: (0..machines).map(machine).collect(),
            on_purpose_empty: addresses.is_empty(),
            ..Default::default()
        }
    }
    fn id(n: usize) -> Id {
        Id::from_parts(9, n as u128 + 1)
    }
    #[test]
    fn the_list_outlives_a_restart_and_accidents() {
        let d = std::env::temp_dir().join(format!("kerm-moving-{}", std::process::id()));
        fs::create_dir_all(&d).unwrap();
        let m = Moves::new(&d).unwrap();
        assert!(!m.needed());
        let good = row(&["10.0.0.80"], 2);
        check(&good).unwrap();
        m.set(good.clone());
        assert_eq!(Moves::new(&d).unwrap().row().as_deref(), Some(&good), "without a core");
        assert!(check(&Moving::default()).is_err(), "empty, and nobody says that it is meant");
        assert!(check(&row(&[], 0)).is_ok());
        for bad in ["127.0.0.1", "0.0.0.0", "224.0.0.1", "100.64.0.5", "::1", "ff02::1"] {
            assert!(check(&row(&[bad], 1)).is_err(), "{bad}");
        }
        assert!(check(&row(&["10.0.0.80", "10.0.0.80"], 1)).is_err());
        fs::write(d.join("moving"), "damaged").unwrap();
        assert!(!Moves::new(&d).unwrap().needed(), "it takes nothing, and does not fall over");
        fs::remove_dir_all(d).unwrap();
    }

    // ---- real kernels ----

    /// A thread in a network of its own.
    /// A network of its own, and a thread that lives in it. Needs root.
    pub(crate) struct Host(mpsc::Sender<Box<dyn FnOnce() + Send>>, i32);
    impl Host {
        pub(crate) fn new() -> Host {
            let (to, orders) = mpsc::channel::<Box<dyn FnOnce() + Send>>();
            let (tell, told) = mpsc::channel();
            std::thread::spawn(move || {
                // SAFETY: it only concerns this thread and what it starts.
                let r = unsafe { libc::unshare(libc::CLONE_NEWNET) };
                assert_eq!(r, 0, "{}", io::Error::last_os_error());
                tell.send(rustix::thread::gettid().as_raw_nonzero().get()).unwrap();
                orders.iter().for_each(|f| f());
            });
            Host(to, told.recv().unwrap())
        }
        pub(crate) fn on<T: Send + 'static>(&self, f: impl FnOnce() -> T + Send + 'static) -> T {
            let (tell, told) = mpsc::channel();
            self.0.send(Box::new(move || drop(tell.send(f())))).unwrap();
            told.recv().unwrap()
        }
        pub(crate) fn ip(&self, args: &str) {
            let args = args.to_owned();
            let all = args.split(' ').map(str::to_owned).collect::<Vec<_>>();
            self.on(move || sys::run("ip", &all.iter().map(String::as_str).collect::<Vec<_>>()).unwrap());
        }
        pub(crate) fn net(&self) -> String {
            format!("/proc/{}/task/{}/ns/net", std::process::id(), self.1)
        }
        fn mac(&self) -> Mac {
            self.on(|| cards().unwrap()[0].mac)
        }
        /// What the kernel of this one says about who has an address.
        fn knows(&self, a: &str) -> String {
            let a = a.to_owned();
            self.on(move || sys::run("ip", &["neigh", "show", &a]).unwrap())
        }
    }
    struct Edge {
        host: Host,
        moves: Arc<Moves>,
        well: Arc<AtomicBool>,
    }
    impl Edge {
        fn has(&self, a: &str) -> bool {
            let a: IpAddr = a.parse().unwrap();
            self.host.on(move || cards().unwrap().iter().flat_map(|c| &c.has).any(|o| o.address == a))
        }
        fn starts(&mut self, dir: &Path, i: usize) {
            self.moves = Arc::new(Moves::new(dir).unwrap());
            let (m, w, me) = (self.moves.clone(), self.well.clone(), id(i));
            let programs = std::env::var_os("KERM_GOBGP").unwrap_or_default().into();
            let speaker = Speaker::with(dir.join("bgp"), programs, bgp::tests::guard_of_tests);
            m.runs.store(true, Ordering::Relaxed);
            self.host.on(move || {
                let n = m.clone();
                std::thread::spawn(move || work(&n, me, speaker));
                std::thread::spawn(move || {
                    while !m.input.lock().unwrap().leaves {
                        let c = Arc::new(cards().unwrap());
                        let r = if w.load(Ordering::Relaxed) { Ok(()) } else { Err("it broke".into()) };
                        m.tell(|i| {
                            (i.cards, i.well) = (Some((c, Instant::now())), Some((r, Instant::now())));
                            i.program = Some(Ok(()));
                        });
                        std::thread::sleep(LOOK);
                    }
                });
            });
        }
    }
    fn until(seconds: u64, what: &str, mut f: impl FnMut() -> bool) -> Duration {
        let begin = Instant::now();
        while !f() {
            assert!(begin.elapsed().as_secs() < seconds, "{what}: not within {seconds} s");
            std::thread::sleep(Duration::from_millis(20));
        }
        eprintln!("{what}: {} ms", begin.elapsed().as_millis());
        begin.elapsed()
    }
    /// Three machines, a caller and a switch, each a real network of the kernel. Needs root.
    #[test]
    fn addresses_move_between_real_kernels() {
        if !rustix::process::geteuid().is_root() || sys::run("ip", &["-V"]).is_err() {
            return;
        }
        let dir = std::env::temp_dir().join(format!("kerm-moves-{}", std::process::id()));
        let switch = Host::new();
        switch.ip("link add br0 type bridge");
        switch.ip("link set br0 up");
        let join = |h: &Host, i: usize| {
            switch.ip(&format!("link add p{i} type veth peer name lan0 netns {}", h.net()));
            switch.ip(&format!("link set p{i} master br0 up"));
            h.on(|| sys::sysctl("net/ipv6/conf/lan0/accept_dad", "0").unwrap());
            h.ip("link set lo up");
            h.ip("link set lan0 up");
            h.ip(&format!("address add 10.50.0.{}/24 dev lan0", i + 1));
            h.ip(&format!("address add fd00:50::{}/64 dev lan0 nodad", i + 1));
        };
        let caller = Host::new();
        join(&caller, 7);
        // Somebody has set up two of the addresses by hand.
        caller.ip("address add 10.50.0.90/24 dev lan0");
        caller.ip("address add fd00:50::90/64 dev lan0 nodad");
        let addresses = ["10.50.0.80", "10.50.0.81", "fd00:50::80", "10.50.0.90", "fd00:50::90"];
        let mut all = row(&addresses, 3);
        let hosts: Vec<Host> = (0..3).map(|_| Host::new()).collect();
        for (i, h) in hosts.iter().enumerate() {
            join(h, i);
            until(5, "a link-local address", || {
                all.machines[i].networks = h.on(networks);
                all.machines[i].macs = h.on(macs);
                all.machines[i].networks.len() == 3
            });
        }
        let place = |i: usize| dir.join(format!("{i}"));
        let mut edges: Vec<Edge> = hosts
            .into_iter()
            .enumerate()
            .map(|(i, host)| {
                fs::create_dir_all(place(i)).unwrap();
                let moves = Arc::new(Moves::new(&place(i)).unwrap());
                moves.set(all.clone());
                let mut e = Edge { host, moves, well: Arc::new(AtomicBool::new(true)) };
                e.starts(&place(i), i);
                e
            })
            .collect();
        let who = |edges: &[Edge], a: &str| -> Vec<usize> { (0..3).filter(|i| edges[*i].has(a)).collect() };
        until(15, "every address has a machine", || addresses[..3].iter().all(|a| who(&edges, a).len() == 1));
        let first = who(&edges, "10.50.0.80")[0];
        assert_ne!(who(&edges, addresses[0]), who(&edges, addresses[1]), "they are shared out");

        // Nobody takes what a stranger has, and each says who that is.
        let stranger = mac_text(&caller.mac());
        for a in &addresses[3..] {
            assert!(who(&edges, a).is_empty(), "{a}");
            for e in &edges {
                let r = e.moves.report().into_iter().find(|r| r.address.to_string() == **a).unwrap();
                assert_eq!((r.holds, r.stranger.as_ref()), (false, Some(&stranger)), "{r:?}");
            }
        }

        // The caller hears of a move without asking.
        caller.on(|| {
            let s = std::net::UdpSocket::bind("0.0.0.0:0").unwrap();
            let _ = s.send_to(b"x", "10.50.0.80:9");
        });
        let mac = |e: &Edge| mac_text(&e.host.mac());
        until(3, "the caller knows the machine", || caller.knows("10.50.0.80").contains(&mac(&edges[first])));
        edges[first].well.store(false, Ordering::Relaxed);
        let mut next = 9;
        let t = until(3, "the proxy fails, and another machine has the address", || {
            let w = who(&edges, "10.50.0.80");
            next = w.first().copied().unwrap_or(9);
            w.len() == 1 && next != first
        });
        assert!(t.as_millis() < 1_500, "at once, and not after three seconds: {t:?}");
        until(1, "the caller knows the next one", || caller.knows("10.50.0.80").contains(&mac(&edges[next])));
        // It works again and takes nothing back.
        edges[first].well.store(true, Ordering::Relaxed);
        std::thread::sleep(Duration::from_secs(5));
        assert_eq!(who(&edges, "10.50.0.80"), [next]);

        // The caller claims to be better than everybody.
        caller.on(|| {
            let c = cards().unwrap();
            let p = place_of(&c, "10.50.0.200".parse().unwrap()).unwrap();
            let mut w = Wire::new(&p);
            w.open(p.me).unwrap();
            for _ in 0..5 {
                let address = "10.50.0.80".parse().unwrap();
                w.advert(&p, &Advert { number: 200, priority: 254, every: 1000, address }).unwrap();
            }
        });
        std::thread::sleep(Duration::from_millis(300));
        assert_eq!(who(&edges, "10.50.0.80"), [next], "it is no machine of ours");

        // Its cable is pulled. The others wait for three messages.
        switch.ip(&format!("link set p{next} down"));
        let others: Vec<usize> = (0..3).filter(|i| *i != next).collect();
        let t = until(6, "the cable is pulled, and another machine has the address", || {
            others.iter().any(|i| edges[*i].has("10.50.0.80"))
        });
        assert!(t.as_millis() < 4_300, "{t:?}");
        switch.ip(&format!("link set p{next} up"));
        until(4, "after the cut there is one again", || who(&edges, "10.50.0.80").len() == 1);

        // The holder of an address hears nothing of VRRP, and the kernel refuses its messages, as with a rule of
        // the machine's own firewall. The callers notice nothing: it goes on, and another one begins.
        let deaf = who(&edges, "10.50.0.80")[0];
        let nft = |rule: &str| {
            let rule = rule.to_owned();
            edges[deaf].host.on(move || sys::run("nft", &[&rule]).unwrap());
        };
        nft("table inet deaf { chain o { type filter hook output priority -300; meta l4proto 112 drop; }; \
             chain i { type filter hook input priority -300; meta l4proto 112 drop; }; }");
        let begin = Instant::now();
        let mut most = 0;
        while begin.elapsed().as_secs() < 12 {
            let n = who(&edges, "10.50.0.80").len();
            assert!(n > 0, "nobody has it after {:?}", begin.elapsed());
            most = most.max(n);
            std::thread::sleep(Duration::from_millis(20));
        }
        assert_eq!((most, who(&edges, "10.50.0.80").len()), (2, 2), "each serves whoever finds it");
        for e in &edges {
            for r in e.moves.report().iter().filter(|r| addresses[..3].contains(&&*r.address.to_string())) {
                assert_eq!(r.stranger, None, "a machine of ours is no stranger: {r:?}");
            }
        }
        nft("delete table inet deaf");
        until(4, "they hear each other again, and one has it", || {
            addresses[..3].iter().all(|a| who(&edges, a).len() == 1)
        });

        // The agent ends in order.
        let six = who(&edges, "fd00:50::80")[0];
        edges[six].moves.leave();
        assert!(!edges[six].has("fd00:50::80"), "it is off before the agent ends");
        let t = until(3, "the agent ends, and another machine has the IPv6 address", || {
            who(&edges, "fd00:50::80").len() == 1
        });
        assert!(t.as_millis() < 1_500, "{t:?}");

        // Only one is left. Its agent is replaced, and callers notice nothing.
        let last = (six + 1) % 3;
        for e in [six, (six + 2) % 3] {
            edges[e].moves.leave();
            all.machines[e].out = true;
        }
        until(6, "the last one has everything", || addresses[..3].iter().all(|a| who(&edges, a) == [last]));
        edges[last].moves.set(all.clone());
        std::thread::sleep(Duration::from_millis(100));
        edges[last].moves.leave();
        std::thread::sleep(Duration::from_secs(4));
        assert_eq!(who(&edges, "10.50.0.80"), [last], "it stays while the agent is away");
        edges[last].starts(&place(last), last);
        until(2, "the new agent goes on", || {
            edges[last].moves.report().iter().filter(|r| r.holds).count() == 3
        });

        // Without an agent the kernel takes an address off by itself.
        caller.on(|| {
            let card = cards().unwrap()[0].index;
            kernel(true, card, "10.50.0.99".parse().unwrap(), 3).unwrap();
            kernel(true, card, "10.50.0.99".parse().unwrap(), 3).unwrap();
            kernel(false, card, "10.50.0.98".parse().unwrap(), 0).unwrap();
        });
        let there = || {
            let a: IpAddr = "10.50.0.99".parse().unwrap();
            caller.on(move || cards().unwrap()[0].has.iter().any(|o| o.address == a))
        };
        assert!(there());
        let t = until(6, "nobody renews it, and it goes away", || !there());
        assert!((2_000..4_500).contains(&t.as_millis()), "{t:?}");
        edges.iter().for_each(|e| e.moves.leave());
        fs::remove_dir_all(dir).unwrap();
    }

    /// Two machines and a router, each a real network of the kernel, with the real GoBGP on all of them. Needs root,
    /// and the programs in the folder that `KERM_GOBGP` names.
    #[test]
    fn a_real_router_hears_of_the_machines() {
        use std::process::{Child, Command, Stdio};
        let Some(programs) = std::env::var_os("KERM_GOBGP").map(PathBuf::from) else {
            return eprintln!("SKIPPED: KERM_GOBGP does not name a folder with GoBGP");
        };
        let dir = std::env::temp_dir().join(format!("kerm-router-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let router = Host::new();
        router.ip("link set lo up");
        router.ip("link add br0 type bridge");
        router.ip("link set br0 up");
        router.ip("address add 10.60.0.254/24 dev br0");
        router.ip("address add fd00:60::fe/64 dev br0 nodad");
        let hosts: Vec<Host> = (0..2).map(|_| Host::new()).collect();
        for (i, h) in hosts.iter().enumerate() {
            router.ip(&format!("link add p{i} type veth peer name lan0 netns {}", h.net()));
            router.ip(&format!("link set p{i} master br0 up"));
            for l in ["lo", "lan0"] {
                h.ip(&format!("link set {l} up"));
            }
            h.ip(&format!("address add 10.60.0.{}/24 dev lan0", i + 1));
            h.ip(&format!("address add fd00:60::{}/64 dev lan0 nodad", i + 1));
        }
        // The router: it waits for us, and wants to tell us a route.
        let mut text = String::from("[global.config]\n as = 64601\n router-id = \"10.60.0.254\"\n");
        for i in 1..3 {
            for (a, me, kind) in [("10.60.0.", "10.60.0.254", "ipv4"), ("fd00:60::", "fd00:60::fe", "ipv6")] {
                text += &format!(
                    "[[neighbors]]
 [neighbors.config]
  neighbor-address = \"{a}{i}\"
  peer-as = 64512
 [neighbors.timers.config]
  hold-time = 9
  keepalive-interval = 3
 [neighbors.transport.config]
  passive-mode = true
  local-address = \"{me}\"
 [neighbors.bfd.config]
  enabled = true
  desired-minimum-tx-interval = 300000
  required-minimum-receive = 300000
  detection-multiplier = 3
 [[neighbors.afi-safis]]
  [neighbors.afi-safis.config]
   afi-safi-name = \"{kind}-unicast\"
"
                );
            }
        }
        let file = dir.join("router.toml");
        fs::write(&file, text).unwrap();
        let target = format!("unix://{}/router.sock", dir.display());
        let (daemon, api) = (programs.join("gobgpd"), format!("--api-hosts={target}"));
        let mut theirs: Child = router.on(move || {
            let mut c = Command::new(daemon);
            c.arg("-f").arg(file).args(["--log-plain", "--pprof-disable", "--metrics-path=", &api]);
            c.stdin(Stdio::null()).spawn().unwrap()
        });
        let client = programs.join("gobgp").to_string_lossy().into_owned();
        let asks = |args: &str| {
            let all: Vec<&str> = args.split(' ').collect();
            let target = format!("--target={target}");
            sys::run(&client, &[&[&target[..]], &all[..]].concat())
        };
        until(10, "the router runs", || asks("global rib add 10.99.0.0/16 -a ipv4").is_ok());
        // From which machines the router has an address.
        let from = |a: &str| -> Vec<usize> {
            let (kind, bits) = if a.contains(':') { ("ipv6", 128) } else { ("ipv4", 32) };
            let t = asks(&format!("-j global rib -a {kind}")).unwrap_or_default();
            let v: serde_json::Value = serde_json::from_str(&t).unwrap_or_default();
            let paths = v[format!("{a}/{bits}")].to_string();
            let near = if a.contains(':') { "fd00:60::" } else { "10.60.0." };
            (0..2).filter(|i| paths.contains(&format!("\"{near}{}\"", i + 1))).collect()
        };
        let addresses = ["10.60.0.80", "fd00:60::80"];
        let mut all = row(&addresses, 2);
        let near = |a: &str, asn| kermanich_proto::node::Router { address: a.parse().unwrap(), asn };
        let routers = vec![near("10.60.0.254", 64_601), near("fd00:60::fe", 64_601)];
        all.bgp = Some(kermanich_proto::node::Bgp { asn: 64_512, routers, bfd: true });
        let place = |i: usize| dir.join(format!("{i}"));
        let mut edges = vec![];
        for (i, host) in hosts.into_iter().enumerate() {
            fs::create_dir_all(place(i)).unwrap();
            let moves = Arc::new(Moves::new(&place(i)).unwrap());
            moves.set(all.clone());
            let mut e = Edge { host, moves, well: Arc::new(AtomicBool::new(true)) };
            e.starts(&place(i), i);
            edges.push(e);
        }
        let well = |e: &Edge| {
            let r = e.moves.report();
            r.len() == 2 && r.iter().all(|r| r.holds && r.but.is_empty())
        };
        let both = |edges: &[Edge]| addresses.iter().all(|a| from(a) == [0, 1]) && edges.iter().all(well);
        until(40, "the router has both addresses from both machines", || both(&edges));
        let ours = format!("--target=unix://{}/bgp/api.sock", place(0).display());
        let ribs = sys::run(&client, &[&ours, "-j", "global", "rib", "-a", "ipv4"]).unwrap();
        assert!(ribs.contains("10.60.0.80/32") && !ribs.contains("10.99."), "nothing from a router: {ribs}");
        for e in &edges {
            let l = e.host.on(|| sys::run("ip", &["-o", "address", "show", "dev", "lo"]).unwrap());
            assert!(l.contains("10.60.0.80/32") && l.contains("fd00:60::80/128"), "{l}");
        }

        // A second router, which does not answer. The session with the first one goes on.
        let mut more = all.clone();
        more.bgp.as_mut().unwrap().routers.push(near("10.60.0.253", 64_601));
        edges[0].moves.set(more);
        let begin = Instant::now();
        while begin.elapsed().as_secs() < 6 {
            assert_eq!(from("10.60.0.80"), [0, 1], "after {:?}", begin.elapsed());
            std::thread::sleep(Duration::from_millis(100));
        }
        let but = |e: &Edge| e.moves.report()[0].but.clone();
        assert!(but(&edges[0]).contains("no session with the router 10.60.0.253"), "{}", but(&edges[0]));
        edges[0].moves.set(all.clone());
        until(10, "without the second router", || both(&edges));

        // The proxy of one fails.
        edges[1].well.store(false, Ordering::Relaxed);
        let t = until(5, "the proxy fails, and the router knows", || {
            from(addresses[0]) == [0] && from(addresses[1]) == [0]
        });
        assert!(t.as_millis() < 1_500, "{t:?}");
        edges[1].well.store(true, Ordering::Relaxed);
        until(10, "it works again", || both(&edges));

        // Its cable is cut in the middle of the network, so that nobody sees a link go down.
        router.ip("link set p1 nomaster");
        let t = until(12, "the cable is cut, and the router knows (BFD)", || {
            from(addresses[0]) == [0] && from(addresses[1]) == [0]
        });
        assert!(t.as_millis() < 2_500, "{t:?}");
        router.ip("link set p1 master br0");
        until(60, "after the cut", || both(&edges));

        // GoBGP is killed, and comes again.
        let find = format!("{}/bgp/gobgpd.toml", place(1).display());
        sys::run("pkill", &["-9", "-f", &format!("gobgpd -f {find}")]).unwrap();
        let t = until(5, "GoBGP is killed, and the router knows", || from(addresses[0]) == [0]);
        assert!(t.as_millis() < 1_500, "{t:?}");
        until(60, "it was started again", || both(&edges));

        // Agents end in order.
        edges[1].moves.leave();
        let t = until(3, "the agent ends, and the router knows", || {
            from(addresses[0]) == [0] && from(addresses[1]) == [0]
        });
        assert!(t.as_millis() < 1_000, "{t:?}");
        // Back to VRRP: the one that is left takes the address in its network.
        all.bgp = None;
        all.machines[0].networks = edges[0].host.on(networks);
        all.machines[1].out = true;
        edges[0].moves.set(all.clone());
        until(5, "nothing is announced any more", || from(addresses[0]).is_empty());
        until(15, "VRRP instead", || edges[0].has(addresses[0]));
        edges[0].moves.leave();
        theirs.kill().unwrap();
        theirs.wait().unwrap();
        fs::remove_dir_all(dir).unwrap();
    }
}
