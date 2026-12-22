//! Who has an address that moves between machines: VRRP version 3 (RFC 9568), as pure functions. What
//! touches the network and the kernel is in `moving.rs`.
//!
//! Written from the text of the RFC. keepalived is GPL-2.0, and nobody has read its source for this. Different
//! from the RFC, with reasons in `core/spec8-metal.md`:
//! - The machine answers with its own hardware address and not with a virtual one.
//! - An address is recognised by itself, not by the number of its virtual router.
//! - Whoever could not speak for as long as others wait takes itself for replaced.
//! - Only the one that is known as the holder can say that it gives up.
use kermanich_model::Id;
use kermanich_proto::node::{EdgeMachine, Moving, contains};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
};

pub const PROTOCOL: i32 = 112;
pub const GROUP: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 18);
pub const GROUP6: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 0x12);
/// Milliseconds between two messages of the holder.
pub const EVERY: u64 = 1000;
/// So long nobody else takes an address after a message, and so long the kernel keeps it for us.
pub const LIFE: u64 = 3 * EVERY;
/// Whoever did not look at the clock for this long has slept, and does not know what it has missed.
const SLEPT: u64 = 3 * EVERY / 2;

// ---- the message ----

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Advert {
    pub number: u8,
    /// 0: the holder gives up.
    pub priority: u8,
    /// Milliseconds.
    pub every: u64,
    pub address: IpAddr,
}
impl Advert {
    /// `me`: the link-local address of the sender, which comes first for IPv6. There the kernel fills in the
    /// checksum, because it also covers the addresses of the packet.
    pub fn encode(&self, me: IpAddr) -> Vec<u8> {
        let mut b = vec![0x31, self.number, self.priority, 1];
        b.extend(((self.every / 10).min(0xfff) as u16).to_be_bytes());
        b.extend([0, 0]);
        match self.address {
            IpAddr::V4(a) => b.extend(a.octets()),
            IpAddr::V6(a) => {
                b[3] = 2;
                if let IpAddr::V6(me) = me {
                    b.extend(me.octets());
                }
                b.extend(a.octets());
            }
        }
        if self.address.is_ipv4() {
            let sum = checksum(&b);
            b[6..8].copy_from_slice(&sum.to_be_bytes());
        }
        b
    }
    /// The message without the header of the packet. `six`: it came in IPv6, and the kernel has compared the
    /// checksum.
    pub fn decode(b: &[u8], six: bool) -> Result<Advert, &'static str> {
        let (head, rest) = b.split_at_checked(8).ok_or("it is too short")?;
        if head[0] >> 4 != 3 {
            return Err("it is not version 3");
        }
        if head[0] & 15 != 1 {
            return Err("it is no advertisement");
        }
        if !six && checksum(b) != 0 {
            return Err("its checksum is wrong");
        }
        let one = if six { 16 } else { 4 };
        let count = usize::from(head[3]);
        if count == 0 || rest.len() != count * one {
            return Err("its addresses are not complete");
        }
        let last = &rest[(count - 1) * one..];
        let address = match <[u8; 16]>::try_from(last) {
            Ok(a) => IpAddr::from(a),
            Err(_) => IpAddr::from(<[u8; 4]>::try_from(last).map_err(|_| "it has no address")?),
        };
        let every = u64::from(u16::from_be_bytes([head[4] & 15, head[5]])) * 10;
        if every == 0 {
            return Err("it has no interval");
        }
        Ok(Advert { number: head[1], priority: head[2], every, address })
    }
}
/// RFC 1071. 0 for a message that contains its right checksum.
fn checksum(b: &[u8]) -> u16 {
    let word = |c: &[u8]| u32::from(c[0]) << 8 | u32::from(c.get(1).copied().unwrap_or(0));
    let mut sum: u32 = b.chunks(2).map(word).sum();
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

// ---- the order ----

/// For each address the machines that can have it, the first one first. Every machine comes to the same result
/// from the same row. In each place of the order the machines have about the same number of addresses, so the
/// work is shared out before a loss and after it.
pub fn order(m: &Moving) -> BTreeMap<IpAddr, Vec<Id>> {
    let addresses: BTreeSet<IpAddr> = m.addresses.iter().map(|a| a.address).collect();
    let can = |a: &IpAddr| {
        let fits = |e: &&EdgeMachine| e.networks.iter().any(|n| contains(*n, *a));
        m.machines.iter().filter(fits).map(|e| &e.node).collect::<BTreeSet<&Id>>()
    };
    let mut left: BTreeMap<IpAddr, BTreeSet<&Id>> = addresses.iter().map(|a| (*a, can(a))).collect();
    let mut out: BTreeMap<IpAddr, Vec<Id>> = addresses.iter().map(|a| (*a, vec![])).collect();
    while left.values().any(|l| !l.is_empty()) {
        let mut has: BTreeMap<&Id, usize> = BTreeMap::new();
        for (a, l) in &mut left {
            let by = |n: &&Id| {
                let hash = Sha256::digest(format!("{a} {n}"));
                (has.get(*n).copied().unwrap_or(0), hash.to_vec())
            };
            let Some(n) = l.iter().copied().min_by_key(by) else { continue };
            l.remove(n);
            *has.entry(n).or_default() += 1;
            out.entry(*a).or_default().push(n.clone());
        }
    }
    out
}
/// Priority of the one in this place (from 0) among so many. They are as far apart as possible, so that the
/// next one has spoken before the one after it takes the address too (RFC 9568, section 8.3.2). 1 is for a
/// machine that is not in the order, and 255 is never ours.
pub fn priority(place: Option<usize>, of: usize) -> u8 {
    place.map_or(1, |p| (254 - (p * 252 / of.max(1)).min(252)) as u8)
}

// ---- the election ----

/// Machines that start together ask for different times whether a stranger has the address, up to 3 s apart.
/// Whoever is not the first in the order waits so much longer for it, once, or all addresses would go to the
/// quickest one and stay there. As soon as anybody was heard, this is over.
const FIRST: u64 = 4_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    /// Takes no part.
    Out,
    /// Takes the address at this moment, unless somebody speaks before.
    Waits { until: u64 },
    /// Speaks next at this moment.
    Holds { next: u64 },
}
/// What the machine has to do, in this order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Act {
    /// The kernel gets the address for `LIFE`.
    Take,
    /// The same again.
    Renew,
    /// Callers hear where the address is.
    Announce,
    /// The kernel loses the address.
    Leave,
    /// A message with this priority.
    Say(u8),
}
/// One address on one machine. All times are milliseconds of its own clock.
#[derive(Clone, Debug)]
pub struct Election {
    pub role: Role,
    pub priority: u8,
    pub preempt: bool,
    /// Own address in the messages. The greater one wins if priorities are equal.
    pub me: IpAddr,
    /// Its last message did not go out, so the others think that it is gone.
    pub mute: bool,
    holder: Option<IpAddr>,
    /// How often the holder speaks.
    every: u64,
    spoke: u64,
    looked: u64,
}
impl Election {
    pub fn new(now: u64, me: IpAddr, priority: u8, preempt: bool) -> Election {
        let (role, holder, mute) = (Role::Out, None, false);
        Election { role, priority, preempt, me, mute, holder, every: EVERY, spoke: 0, looked: now }
    }
    pub fn holds(&self) -> bool {
        matches!(self.role, Role::Holds { .. })
    }
    fn skew(&self) -> u64 {
        (256 - u64::from(self.priority)) * self.every / 256
    }
    fn wait(&mut self, now: u64) {
        self.role = Role::Waits { until: now + 3 * self.every + self.skew() };
    }
    /// The kernel still has the address from the time before a restart, so nobody else has taken it.
    pub fn goes_on(&mut self, now: u64) {
        (self.spoke, self.looked) = (now, now);
        self.role = Role::Holds { next: now };
    }
    /// Whether this machine could serve callers at that address.
    pub fn may(&mut self, now: u64, can: bool) -> Vec<Act> {
        match (self.role, can) {
            (Role::Out, true) => {
                (self.holder, self.every, self.looked, self.mute) = (None, EVERY, now, false);
                let first = if self.priority == priority(Some(0), 1) { 0 } else { FIRST };
                self.role = Role::Waits { until: now + first + 3 * self.every + self.skew() };
                vec![]
            }
            (Role::Waits { .. }, false) => {
                self.role = Role::Out;
                vec![]
            }
            (Role::Holds { .. }, false) => {
                self.role = Role::Out;
                vec![Act::Leave, Act::Say(0)]
            }
            _ => vec![],
        }
    }
    /// A message about this address from another machine of ours.
    pub fn hear(&mut self, now: u64, from: IpAddr, priority: u8, every: u64) -> Vec<Act> {
        if self.holds() && now >= self.spoke + LIFE {
            // It slept, and others had to think that it is gone. Whoever speaks now is right.
            self.wait(now);
            let mut acts = vec![Act::Leave];
            acts.extend(self.hear(now, from, priority, every));
            return acts;
        }
        match self.role {
            Role::Out => vec![],
            Role::Waits { until } if priority == 0 => {
                // Late words of the one before say nothing about the one that has it now.
                if self.holder.is_none_or(|h| h == from) {
                    self.role = Role::Waits { until: until.min(now + self.skew()) };
                }
                vec![]
            }
            Role::Waits { .. } => {
                if !self.preempt || priority >= self.priority || self.mute {
                    (self.holder, self.every, self.looked) = (Some(from), every, now);
                    self.wait(now);
                }
                vec![]
            }
            // A mute one goes on until somebody else has begun. To give up before would leave callers without
            // anybody, and to win against a better or worse one would leave them with two for ever.
            Role::Holds { .. }
                if priority > self.priority
                    || priority == self.priority && from > self.me
                    || self.mute && priority > 0 =>
            {
                (self.holder, self.every, self.looked) = (Some(from), every, now);
                self.wait(now);
                vec![Act::Leave]
            }
            Role::Holds { .. } => {
                (self.role, self.spoke) = (Role::Holds { next: now + EVERY }, now);
                // The other one may have told callers that the address is there.
                vec![Act::Renew, Act::Say(self.priority), Act::Announce]
            }
        }
    }
    /// Has to be called at least every 500 ms, after everything that has come was heard.
    pub fn tick(&mut self, now: u64) -> Vec<Act> {
        let slept = now > self.looked + SLEPT;
        self.looked = now;
        match self.role {
            Role::Waits { .. } if slept => {
                self.wait(now);
                vec![]
            }
            Role::Waits { until } if now >= until => {
                (self.role, self.spoke) = (Role::Holds { next: now + EVERY }, now);
                self.every = EVERY;
                vec![Act::Take, Act::Say(self.priority), Act::Announce]
            }
            Role::Holds { .. } if now >= self.spoke + LIFE => {
                // The kernel has taken it off by now, and another one has it.
                self.holder = None;
                self.wait(now);
                vec![Act::Leave]
            }
            Role::Holds { next } if now >= next => {
                (self.role, self.spoke) = (Role::Holds { next: now + EVERY }, now);
                vec![Act::Renew, Act::Say(self.priority)]
            }
            _ => vec![],
        }
    }
    /// When `tick` has something to do.
    pub fn due(&self) -> Option<u64> {
        match self.role {
            Role::Out => None,
            Role::Waits { until } => Some(until),
            Role::Holds { next } => Some(next),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kermanich_proto::node::MovingAddress;

    fn id(n: usize) -> Id {
        Id::from_parts(9, n as u128 + 1)
    }
    fn row(addresses: u8, machines: usize) -> Moving {
        let address = |i| MovingAddress { address: Ipv4Addr::new(10, 0, 0, 80 + i).into(), number: 200 + i };
        let machine = |i: usize| EdgeMachine {
            node: id(i),
            name: format!("m{i}"),
            networks: vec![(at(i), 24)],
            macs: vec![],
            out: false,
        };
        Moving {
            addresses: (0..addresses).map(address).collect(),
            machines: (0..machines).map(machine).collect(),
            ..Default::default()
        }
    }
    fn at(i: usize) -> IpAddr {
        Ipv4Addr::new(10, 0, 0, 1 + i as u8).into()
    }

    #[test]
    fn messages_go_there_and_back() {
        let v4 = Advert { number: 200, priority: 170, every: 1000, address: "10.0.0.80".parse().unwrap() };
        let b = v4.encode(at(0));
        // Worked out by hand from section 5 of the RFC.
        assert_eq!(b, [0x31, 200, 170, 1, 0, 100, 0x19, 0x82, 10, 0, 0, 80]);
        assert_eq!(Advert::decode(&b, false), Ok(v4));
        let v6 = Advert { number: 7, priority: 0, every: 1000, address: "2001:db8::80".parse().unwrap() };
        let b = v6.encode("fe80::1".parse().unwrap());
        assert_eq!((b.len(), b[3], b[8], b[9]), (40, 2, 0xfe, 0x80), "the link-local address is the first");
        assert_eq!(Advert::decode(&b, true), Ok(v6));
    }
    #[test]
    fn damaged_messages_are_dropped() {
        let good = Advert { number: 1, priority: 9, every: 1000, address: "10.0.0.80".parse().unwrap() };
        let good = good.encode(at(0));
        for i in 0..good.len() {
            for bit in 0..8 {
                let mut b = good.clone();
                b[i] ^= 1 << bit;
                assert!(Advert::decode(&b, false).is_err(), "byte {i}, bit {bit}");
            }
        }
        for n in 0..good.len() {
            assert!(Advert::decode(&good[..n], false).is_err(), "{n} bytes");
        }
        // Nothing here may be able to make it fall over.
        let mut r = Random(5);
        for _ in 0..20_000 {
            let mut b: Vec<u8> = (0..r.below(60)).map(|_| r.below(256) as u8).collect();
            if let Some(first) = b.first_mut() {
                *first = 0x31;
            }
            let _ = (Advert::decode(&b, false), Advert::decode(&b, true));
        }
    }
    #[test]
    fn the_order_is_the_same_for_all_and_shares_out() {
        for (addresses, machines) in [(1, 3), (2, 3), (3, 3), (4, 3), (7, 5), (12, 4)] {
            let m = row(addresses, machines);
            let o = order(&m);
            let mut turned = m.clone();
            turned.machines.reverse();
            turned.addresses.reverse();
            assert_eq!(order(&turned), o);
            for place in 0..machines {
                let mut has = BTreeMap::<&Id, u8>::new();
                o.values().for_each(|l| *has.entry(&l[place]).or_default() += 1);
                let most = addresses.div_ceil(machines as u8);
                // The last places are what is left.
                if place == 0 {
                    assert!(has.values().all(|n| *n <= most), "{addresses} on {machines}: {has:?}");
                }
            }
            for l in o.values() {
                assert_eq!(l.iter().collect::<BTreeSet<_>>().len(), machines);
            }
        }
        // Without a network for it nobody can have it.
        let mut m = row(1, 2);
        m.machines[0].networks = vec![("10.1.0.1".parse().unwrap(), 24), (m.addresses[0].address, 32)];
        assert_eq!(order(&m).values().next().unwrap(), &[id(1)]);
    }
    #[test]
    fn priorities_are_far_apart() {
        assert_eq!([0, 1, 2].map(|p| priority(Some(p), 3)), [254, 170, 86]);
        assert_eq!((priority(None, 3), priority(Some(0), 1)), (1, 254));
        assert!((0..500).all(|p| (2..=254).contains(&priority(Some(p), 500))));
    }
    #[test]
    fn networks() {
        let has = |n: &str, bits, a: &str| contains((n.parse().unwrap(), bits), a.parse().unwrap());
        assert!(has("10.0.0.1", 24, "10.0.0.255") && !has("10.0.0.1", 24, "10.0.1.0"));
        assert!(has("2001:db8::1", 64, "2001:db8::ffff") && !has("2001:db8::1", 64, "2001:db8:0:1::1"));
        assert!(
            !has("10.0.0.80", 32, "10.0.0.80") && !has("::1", 128, "::1") && !has("0.0.0.0", 0, "1.1.1.1")
        );
        assert!(!has("10.0.0.1", 24, "::ffff:10.0.0.2"));
    }

    // ---- a network of machines ----

    struct Random(u64);
    impl Random {
        fn next(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let z = (self.0 ^ (self.0 >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            let z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^ (z >> 31)
        }
        fn below(&mut self, n: u64) -> u64 {
            self.next() % n.max(1)
        }
        fn in_hundred(&mut self, n: u64) -> bool {
            self.below(100) < n
        }
    }
    struct Machine {
        e: Election,
        /// Its clock: thousandths of the real speed, and what it showed at the start.
        speed: u64,
        first: u64,
        /// Its proxy serves, and it is not drained.
        can: bool,
        hangs: bool,
        /// Its messages do not go out.
        dumb: bool,
        off: bool,
        /// What came while nobody read it.
        waiting: Vec<(IpAddr, u8, u64)>,
        /// Until when its kernel has the address, by its own clock.
        kernel: Option<u64>,
        part: u8,
    }
    #[derive(Clone, Copy)]
    struct Weather {
        lost: u64,
        twice: u64,
        /// Milliseconds.
        late: u64,
    }
    const CALM: Weather = Weather { lost: 0, twice: 0, late: 2 };
    struct World {
        now: u64,
        r: Random,
        all: Vec<Machine>,
        /// When, to whom, from whom, priority, interval.
        wire: Vec<(u64, usize, usize, u8, u64)>,
        weather: Weather,
        /// Milliseconds since the start without a holder, and with more than one, in a row.
        nobody: u64,
        many: u64,
        moves: u64,
        last: Option<usize>,
    }
    impl World {
        fn new(seed: u64, machines: usize, preempt: bool, speeds: bool) -> World {
            let mut r = Random(seed);
            let place = order(&row(1, machines)).into_values().next().unwrap();
            let all = (0..machines)
                .map(|i| {
                    let place = place.iter().position(|n| *n == id(i));
                    let first = r.below(1 << 40);
                    Machine {
                        e: Election::new(first, at(i), priority(place, machines), preempt),
                        speed: if speeds { 850 + r.below(300) } else { 1000 },
                        first,
                        can: true,
                        hangs: false,
                        dumb: false,
                        off: false,
                        waiting: vec![],
                        kernel: None,
                        part: 0,
                    }
                })
                .collect();
            World { now: 0, r, all, wire: vec![], weather: CALM, nobody: 0, many: 0, moves: 0, last: None }
        }
        fn clock(&self, i: usize) -> u64 {
            self.all[i].first + self.now * self.all[i].speed / 1000
        }
        fn act(&mut self, i: usize, acts: Vec<Act>) {
            let clock = self.clock(i);
            for a in acts {
                match a {
                    Act::Take | Act::Renew => self.all[i].kernel = Some(clock + LIFE),
                    Act::Leave => self.all[i].kernel = None,
                    Act::Announce => {}
                    Act::Say(_) if self.all[i].dumb => self.all[i].e.mute = true,
                    Act::Say(priority) => {
                        self.all[i].e.mute = false;
                        for to in (0..self.all.len()).filter(|to| *to != i) {
                            let copies = 1 + u64::from(self.r.in_hundred(self.weather.twice));
                            for _ in 0..copies {
                                let lost = self.r.in_hundred(self.weather.lost);
                                if !lost && self.all[to].part == self.all[i].part {
                                    let when = self.now + 1 + self.r.below(self.weather.late);
                                    self.wire.push((when, to, i, priority, EVERY));
                                }
                            }
                        }
                    }
                }
            }
        }
        fn holders(&self) -> Vec<usize> {
            let has = |i: &usize| {
                let m = &self.all[*i];
                !m.off && m.kernel.is_some_and(|k| k > self.clock(*i))
            };
            (0..self.all.len()).filter(has).collect()
        }
        fn step(&mut self) {
            self.now += 1;
            let now = self.now;
            let mut come = vec![];
            self.wire.retain(|w| {
                if w.0 <= now {
                    come.push(*w);
                }
                w.0 > now
            });
            for (_, to, from, priority, every) in come {
                if !self.all[to].off {
                    self.all[to].waiting.push((at(from), priority, every));
                }
            }
            for i in 0..self.all.len() {
                if self.all[i].off || self.all[i].hangs {
                    continue;
                }
                let clock = self.clock(i);
                for (from, priority, every) in std::mem::take(&mut self.all[i].waiting) {
                    let a = self.all[i].e.hear(clock, from, priority, every);
                    self.act(i, a);
                }
                let can = self.all[i].can;
                let mut a = self.all[i].e.may(clock, can);
                a.extend(self.all[i].e.tick(clock));
                self.act(i, a);
            }
            let h = self.holders();
            self.nobody = if h.is_empty() { self.nobody + 1 } else { 0 };
            self.many = if h.len() > 1 { self.many + 1 } else { 0 };
            if let [one] = h[..]
                && self.last != Some(one)
            {
                self.last = Some(one);
                self.moves += 1;
            }
        }
        /// Gives the longest time without a holder and with several.
        fn run(&mut self, ms: u64) -> (u64, u64) {
            let (mut nobody, mut many) = (0, 0);
            for _ in 0..ms {
                self.step();
                (nobody, many) = (nobody.max(self.nobody), many.max(self.many));
            }
            (nobody, many)
        }
        fn one(&self) -> usize {
            let h = self.holders();
            assert_eq!(h.len(), 1, "at {}: {h:?}", self.now);
            h[0]
        }
        /// Starts again, and knows nothing.
        fn back(&mut self, i: usize) {
            let clock = self.clock(i);
            let m = &mut self.all[i];
            m.e = Election::new(clock, m.e.me, m.e.priority, m.e.preempt);
            (m.off, m.hangs, m.kernel) = (false, false, None);
            m.waiting.clear();
        }
    }

    /// Three missed messages and the part by which the next one waits longer.
    const LOSS: u64 = 3_700;
    #[test]
    fn a_loss_costs_less_than_four_seconds() {
        for seed in 0..100 {
            let mut w = World::new(seed, 3, false, false);
            w.run(5_000);
            let holder = w.one();
            let wait = w.r.below(1_000);
            w.run(wait);
            w.all[holder].off = true;
            let (nobody, many) = w.run(6_000);
            assert!(nobody <= LOSS && many == 0, "{seed}: {nobody} ms, {many} ms");
            let next = w.one();
            // It returns and changes nothing.
            w.back(holder);
            let moves = w.moves;
            assert_eq!(w.run(20_000), (0, 0), "{seed}");
            assert_eq!((w.one(), w.moves), (next, moves));
        }
    }
    /// They begin within three seconds, and the one that the order names gets the address, not the quickest.
    #[test]
    fn a_common_start_keeps_the_order() {
        for seed in 0..200 {
            let mut w = World::new(seed, 4, false, true);
            let starts: Vec<u64> = (0..4).map(|_| w.r.below(3_000)).collect();
            w.all.iter_mut().for_each(|m| m.can = false);
            for _ in 0..12_000 {
                for (i, s) in starts.iter().enumerate() {
                    w.all[i].can |= w.now >= *s;
                }
                w.step();
            }
            assert_eq!((w.all[w.one()].e.priority, w.moves), (254, 1), "{seed}: {starts:?}");
            // Without that one the address comes too, only later.
            let mut w = World::new(seed, 4, false, true);
            let best = (0..4).find(|i| w.all[*i].e.priority == 254).unwrap();
            w.all[best].off = true;
            let (nobody, _) = w.run(12_000);
            assert!((6_000..9_500).contains(&nobody), "{seed}: {nobody} ms");
        }
    }
    #[test]
    fn who_gives_up_is_replaced_at_once() {
        for seed in 0..100 {
            let mut w = World::new(seed, 3, false, true);
            w.run(6_000);
            let holder = w.one();
            w.all[holder].can = false;
            let (nobody, many) = w.run(3_000);
            assert!(nobody <= 500 && many == 0, "{seed}: {nobody} ms, {many} ms");
            assert_ne!(w.one(), holder);
        }
    }
    #[test]
    fn a_hanging_agent_does_not_keep_it() {
        for seed in 0..100 {
            let mut w = World::new(seed, 3, false, false);
            w.run(5_000);
            let holder = w.one();
            w.all[holder].hangs = true;
            let (nobody, many) = w.run(6_000);
            assert!(nobody <= 1_000 && many == 0, "{seed}: {nobody} ms, {many} ms");
            let next = w.one();
            assert_ne!(next, holder);
            // It goes on where it was, reads what has come and does not get in the way.
            w.all[holder].hangs = false;
            assert_eq!(w.run(5_000), (0, 0), "{seed}");
            assert_eq!(w.one(), next);
        }
    }
    #[test]
    fn a_cut_gives_each_side_one_and_ends_with_one() {
        for seed in 0..100 {
            let mut w = World::new(seed, 5, false, true);
            w.run(6_000);
            for (i, m) in w.all.iter_mut().enumerate() {
                m.part = (i % 2) as u8;
            }
            w.run(6_000);
            let h = w.holders();
            assert_eq!(h.len(), 2, "{seed}: each side serves its own callers");
            assert_ne!(h[0] % 2, h[1] % 2);
            w.all.iter_mut().for_each(|m| m.part = 0);
            w.many = 0;
            let (nobody, many) = w.run(3_000);
            // Whoever speaks first after the cut settles it.
            assert!(nobody == 0 && many <= 1_300, "{seed}: {nobody} ms, {many} ms");
            let better = *h.iter().max_by_key(|i| w.all[**i].e.priority).unwrap();
            assert_eq!(w.one(), better);
        }
    }
    #[test]
    fn the_first_takes_it_back_only_if_told_so() {
        for preempt in [false, true] {
            let mut w = World::new(3, 3, preempt, false);
            w.run(5_000);
            let holder = w.one();
            w.all[holder].off = true;
            w.run(5_000);
            w.back(holder);
            w.run(5_000);
            assert_eq!(w.one() == holder, preempt);
        }
    }
    /// Everything at once, for a long time. Then calm, and one machine has it within seconds and keeps it.
    #[test]
    fn bad_days() {
        for seed in 0..300 {
            let machines = 2 + (seed % 4) as usize;
            let mut w = World::new(seed, machines, seed % 5 == 0, true);
            for _ in 0..12 {
                w.weather = Weather { lost: w.r.below(60), twice: w.r.below(40), late: 1 + w.r.below(1_500) };
                for i in 0..machines {
                    match w.r.below(8) {
                        0 => w.all[i].off = true,
                        1 => w.all[i].hangs = true,
                        2 => w.all[i].can = false,
                        3 => w.all[i].part = 1,
                        4 => w.back(i),
                        5 => (w.all[i].hangs, w.all[i].can, w.all[i].part) = (false, true, 0),
                        _ => {}
                    }
                }
                let time = w.r.below(5_000);
                w.run(time);
                // Whoever hangs or is off has it no longer than the kernel allows.
                for i in 0..machines {
                    let m = &w.all[i];
                    assert!(m.kernel.is_none_or(|k| k <= w.clock(i) + LIFE), "{seed}");
                }
            }
            w.weather = CALM;
            for i in 0..machines {
                if w.all[i].off {
                    w.back(i);
                }
                let m = &mut w.all[i];
                (m.hangs, m.can, m.part) = (false, true, 0);
            }
            w.run(12_000);
            let (one, moves) = (w.one(), w.moves);
            assert_eq!(w.run(30_000), (0, 0), "{seed}");
            assert_eq!((w.one(), w.moves), (one, moves), "{seed}: it stays");
        }
    }
    /// With one message in ten lost, three in a row are lost now and then. The address may move, and two have it
    /// only until they hear each other.
    #[test]
    fn a_bad_cable_is_no_disaster() {
        let (mut without, mut double) = (0, 0);
        for seed in 0..20 {
            let mut w = World::new(seed, 3, false, true);
            w.run(6_000);
            w.weather = Weather { lost: 10, twice: 5, late: 100 };
            let (nobody, many) = w.run(300_000);
            (without, double) = (without.max(nobody), double.max(many));
        }
        assert!(without <= 1_000, "{without} ms without anybody");
        assert!(double <= 4_000, "{double} ms with two");
    }
    #[test]
    fn a_machine_that_slept_first_listens() {
        let mut w = World::new(1, 2, false, false);
        w.run(5_000);
        let holder = w.one();
        let other = 1 - holder;
        // Its clock went on, and nothing was kept for it, as after a pause of a virtual machine.
        w.all[other].off = true;
        w.run(20_000);
        w.all[other].off = false;
        assert_eq!(w.run(10_000), (0, 0));
        assert_eq!(w.one(), holder);
    }
    #[test]
    fn late_words_of_the_one_before_do_nothing() {
        let mut e = Election::new(0, at(0), 100, false);
        e.may(0, true);
        e.hear(10, at(1), 254, EVERY);
        e.hear(20, at(1), 0, EVERY);
        let Role::Waits { until } = e.role else { panic!() };
        assert!(until < 1_000, "the holder has gone");
        e.hear(30, at(2), 170, EVERY);
        let before = e.role;
        e.hear(40, at(1), 0, EVERY);
        assert_eq!(e.role, before);
    }
    /// The kernel refuses its messages, and it hears those of the others.
    #[test]
    fn who_cannot_speak_goes_on_until_another_one_begins() {
        for seed in 0..100 {
            let mut w = World::new(seed, 3, seed % 2 == 0, true);
            w.run(9_000);
            let holder = w.one();
            w.all[holder].dumb = true;
            let (nobody, many) = w.run(8_000);
            assert!(nobody == 0 && many <= 1_000, "{seed}: {nobody} ms, {many} ms");
            let next = w.one();
            assert_ne!(next, holder);
            assert_eq!(w.run(20_000), (0, 0), "{seed}");
            assert_eq!(w.one(), next, "it does not come back while it cannot speak");
            // Nobody else is left. It serves, although nobody hears that.
            for i in (0..3).filter(|i| *i != holder) {
                w.all[i].can = false;
            }
            w.run(6_000);
            assert_eq!(w.one(), holder);
            assert_eq!(w.run(20_000), (0, 0), "{seed}: and it keeps it");
        }
    }
    #[test]
    fn the_greater_address_wins_a_tie() {
        for (me, stays) in [(at(5), true), (at(1), false)] {
            let mut e = Election::new(0, me, 100, false);
            e.goes_on(0);
            e.hear(1, at(3), 100, EVERY);
            assert_eq!(e.holds(), stays);
        }
    }
}
