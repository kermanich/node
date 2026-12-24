//! Ways out to one server by its name. The core says which program may reach which name and port. The addresses are
//! those that our resolver told the copy itself, because a service in a cloud gives other ones to everybody who asks.
//!
//! Prior art: `toFQDNs` of Cilium 1.18.4 (Apache-2.0, `pkg/fqdn/cache.go`, `pkg/option/config.go`): a proxy for DNS,
//! a shortest life of an address, a limit for each name, and an answer that waits only a little for the kernel.
//! Different here: whole names and no patterns, and what a copy was told counts for this copy alone.
use crate::{log, net, node::Node, sys, traffic::Own};
use hickory_proto::{
    op::{Message, ResponseCode},
    rr::RData,
};
use kermanich_model::Id;
use kermanich_proto::network::NetworkState;
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    net::{IpAddr, Ipv4Addr},
    sync::{Arc, Mutex, RwLock},
    time::Duration,
};
use tokio::{
    sync::{mpsc, oneshot},
    time::timeout,
};

/// So long an address stays after the copy was told it for the last time. Packets are looked up one by one, so a short
/// time would end an upload that takes a day.
const STAYS: u64 = 48 * 3600;
/// For one copy and one name. Whoever owns the name says how many come.
const MOST: usize = 256;
/// The answer waits so long for the kernel. After that the first packet of the caller may be lost, and comes again.
const WAIT: Duration = Duration::from_secs(1);

/// What copies were told, by copy and name. It opens nothing by itself: a way counts only while the core permits it.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Noted(Vec<Told>);
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
struct Told {
    copy: Ipv4Addr,
    /// The address of a copy that is gone may belong to another program one day.
    program: Id,
    host: String,
    /// Address, and when the copy was told it, in seconds.
    found: BTreeMap<Ipv4Addr, u64>,
}
/// One answer that a copy is about to get.
pub struct Answer {
    pub copy: Ipv4Addr,
    pub host: String,
    pub found: Vec<Ipv4Addr>,
}
impl Noted {
    /// Whether something is worth writing down.
    pub fn learn(&mut self, program: &Id, a: &Answer, now: u64) -> bool {
        let mut news = false;
        for t in &mut self.0 {
            // A clock that was ahead must not keep anything for ever.
            t.found.retain(|_, at| *at <= now && now - *at < STAYS);
        }
        self.0.retain(|t| !t.found.is_empty());
        if a.found.is_empty() {
            return false;
        }
        let same = |t: &Told| t.copy == a.copy && t.program == *program && t.host == a.host;
        let i = self.0.iter().position(same).unwrap_or_else(|| {
            let (program, host) = (program.clone(), a.host.clone());
            self.0.push(Told { copy: a.copy, program, host, found: BTreeMap::new() });
            self.0.len() - 1
        });
        let found = &mut self.0[i].found;
        for f in a.found.iter().take(MOST) {
            news |= found.insert(*f, now).is_none_or(|before| now - before > 3600);
        }
        while found.len() > MOST {
            // Never one of those that the copy is told right now.
            let others = found.iter().filter(|(f, _)| !a.found.contains(f));
            let oldest = others.min_by_key(|(_, at)| **at).map(|(f, _)| *f);
            let Some(oldest) = oldest else { break };
            found.remove(&oldest);
        }
        news
    }
    /// Copy, address and port: what is open now.
    pub fn open(&self, n: &NetworkState, own: &Own) -> BTreeSet<(Ipv4Addr, Ipv4Addr, u16)> {
        let mut out = BTreeSet::new();
        for w in n.ways_out.iter().filter(|_| n.enforce) {
            for (copy, _) in own.values().filter(|o| o.1 == w.from) {
                if let Ok(a) = w.host.parse() {
                    out.insert((*copy, a, w.port));
                }
                let told =
                    self.0.iter().filter(|t| t.copy == *copy && t.program == w.from && t.host == w.host);
                out.extend(told.flat_map(|t| t.found.keys()).map(|a| (*copy, *a, w.port)));
            }
        }
        out
    }
}
/// `100.64.0.5 . 192.0.2.7 . 443`
pub fn element((copy, to, port): &(Ipv4Addr, Ipv4Addr, u16)) -> String {
    format!("{copy} . {to} . {port}")
}

/// An answer, and who waits until its way is open.
type Asks = (Answer, oneshot::Sender<()>);
/// Between the resolver and whoever has the rules. The resolver takes no lock that is held while the kernel works.
pub struct Doors {
    /// Which caller may go to which name, and the address of the copy behind the caller.
    waits: RwLock<HashMap<(IpAddr, String), Ipv4Addr>>,
    to: mpsc::Sender<Asks>,
    from: Mutex<Option<mpsc::Receiver<Asks>>>,
}
impl Default for Doors {
    fn default() -> Doors {
        let (to, from) = mpsc::channel(1024);
        Doors { waits: RwLock::default(), to, from: Mutex::new(Some(from)) }
    }
}
impl Doors {
    /// Everything that a copy here may ask for.
    pub fn set(&self, n: &NetworkState, own: &Own) {
        let mut all = HashMap::new();
        for w in n.ways_out.iter().filter(|w| n.enforce && w.host.parse::<Ipv4Addr>().is_err()) {
            for (copy, _) in own.values().filter(|o| o.1 == w.from) {
                let six = net::six(*copy).map(IpAddr::V6);
                for caller in [Some(IpAddr::V4(*copy)), six].into_iter().flatten() {
                    all.insert((caller, w.host.clone()), *copy);
                }
            }
        }
        if *self.waits.read().unwrap() != all {
            *self.waits.write().unwrap() = all;
        }
    }
    /// The addresses of this answer, if this caller may go there.
    fn wanted(&self, caller: IpAddr, question: &[u8], answer: &[u8]) -> Option<Answer> {
        if self.waits.read().unwrap().is_empty() {
            return None;
        }
        let q = Message::from_vec(question).ok()?;
        let host = q.queries.first()?.name().to_ascii().trim_end_matches('.').to_ascii_lowercase();
        let copy = *self.waits.read().unwrap().get(&(caller, host.clone()))?;
        let a = Message::from_vec(answer).ok()?;
        if a.metadata.response_code != ResponseCode::NoError {
            return None;
        }
        // Also those behind another name (CNAME): the question decides.
        let found = a.answers.iter().filter_map(|r| match &r.data {
            RData::A(a) => Some(a.0),
            _ => None,
        });
        let found: Vec<Ipv4Addr> = found.collect();
        (!found.is_empty()).then_some(Answer { copy, host, found })
    }
    /// Opens the way before the caller hears the address.
    pub async fn before(&self, caller: IpAddr, question: &[u8], answer: &[u8]) {
        let Some(a) = self.wanted(caller, question, answer) else { return };
        let (done, ready) = oneshot::channel();
        if self.to.try_send((a, done)).is_ok() {
            let _ = timeout(WAIT, ready).await;
        }
    }
}
/// Takes everything that came in the meantime at once, because each change of the rules takes its time.
pub async fn keep_noting(n: Arc<Node>) {
    let Some(mut from) = n.doors.from.lock().unwrap().take() else { return };
    while let Some(first) = from.recv().await {
        let (mut answers, mut done) = (vec![first.0], vec![first.1]);
        while let Ok((a, d)) = from.try_recv() {
            answers.push(a);
            done.push(d);
        }
        let traffic = n.traffic.clone();
        if let Err(e) = sys::blocking(move || traffic.lock().unwrap().told(&answers)).await {
            log!("a way out could not be opened: {e}");
        }
        for d in done {
            // Whoever has waited too long is gone.
            let _ = d.send(());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::{
        op::{MessageType, OpCode, Query},
        rr::{
            Name, Record, RecordType,
            rdata::{A, AAAA, CNAME},
        },
    };
    use kermanich_proto::network::WayOut;

    const COPY: Ipv4Addr = Ipv4Addr::new(100, 64, 0, 5);
    const NOW: u64 = 1_800_000_000;
    fn id(n: u128) -> Id {
        Id::from_parts(9, n)
    }
    fn state(ways: &[(u128, &str, u16)]) -> NetworkState {
        let way = |w: &(u128, &str, u16)| WayOut {
            from: id(w.0),
            host: w.1.into(),
            port: w.2,
            because: "a.yaml:1".into(),
        };
        NetworkState { enforce: true, ways_out: ways.iter().map(way).collect(), ..Default::default() }
    }
    fn own() -> Own {
        Own::from([(id(50), (COPY, id(1))), (id(51), (Ipv4Addr::new(100, 64, 0, 6), id(2)))])
    }
    fn a(last: u8) -> Ipv4Addr {
        Ipv4Addr::new(192, 0, 2, last)
    }
    fn told(host: &str, found: &[u8]) -> Answer {
        Answer { copy: COPY, host: host.into(), found: found.iter().map(|n| a(*n)).collect() }
    }
    fn open(n: &Noted, s: &NetworkState) -> Vec<String> {
        n.open(s, &own()).iter().map(element).collect()
    }

    #[test]
    fn only_what_this_copy_was_told_and_only_while_it_may() {
        let mut n = Noted::default();
        let may = state(&[(1, "backup.example.com", 7443), (2, "backup.example.com", 7443)]);
        assert!(open(&n, &may).is_empty());
        assert!(n.learn(&id(1), &told("backup.example.com", &[7, 8]), NOW));
        assert!(!n.learn(&id(1), &told("backup.example.com", &[7, 8]), NOW + 5), "nothing new");
        let both = ["100.64.0.5 . 192.0.2.7 . 7443", "100.64.0.5 . 192.0.2.8 . 7443"];
        assert_eq!(open(&n, &may), both, "and not the other copy");
        for other in
            [state(&[]), state(&[(1, "other.example.com", 7443)]), state(&[(2, "backup.example.com", 7443)])]
        {
            assert!(open(&n, &other).is_empty());
        }
        assert!(open(&n, &NetworkState { enforce: false, ..may.clone() }).is_empty());
        // The address went to a copy of another program.
        let new = Own::from([(id(60), (COPY, id(2)))]);
        assert!(n.open(&may, &new).is_empty());
    }
    #[test]
    fn an_address_needs_no_question() {
        assert_eq!(
            open(&Noted::default(), &state(&[(1, "192.0.2.9", 443)])),
            ["100.64.0.5 . 192.0.2.9 . 443"]
        );
    }
    #[test]
    fn addresses_stay_two_days_and_not_too_many() {
        let (mut n, may) = (Noted::default(), state(&[(1, "s3.example.com", 443)]));
        n.learn(&id(1), &told("s3.example.com", &[1]), NOW);
        n.learn(&id(1), &told("s3.example.com", &[2]), NOW + STAYS - 1);
        assert_eq!(open(&n, &may).len(), 2, "one that an upload may still use");
        n.learn(&id(1), &told("s3.example.com", &[2]), NOW + STAYS);
        assert_eq!(open(&n, &may), ["100.64.0.5 . 192.0.2.2 . 443"]);
        for i in 0..2000u32 {
            let found = vec![Ipv4Addr::from_bits(0xc612_0000 + i)];
            let one = Answer { copy: COPY, host: "s3.example.com".into(), found };
            n.learn(&id(1), &one, NOW + STAYS + u64::from(i) / 100);
            assert!(n.open(&may, &own()).iter().any(|o| o.1 == one.found[0]), "the newest is always open");
        }
        assert_eq!(open(&n, &may).len(), MOST);
        // The clock was a year ahead.
        n.learn(&id(1), &told("s3.example.com", &[3]), NOW - 9);
        assert_eq!(open(&n, &may), ["100.64.0.5 . 192.0.2.3 . 443"]);
    }
    fn message(name: &str, of: Vec<RData>) -> (Vec<u8>, Vec<u8>) {
        let name = Name::from_ascii(name).unwrap();
        let mut q = Message::new(7, MessageType::Query, OpCode::Query);
        q.add_query(Query::query(name.clone(), RecordType::A));
        let mut r = Message::new(7, MessageType::Response, OpCode::Query);
        r.add_query(Query::query(name.clone(), RecordType::A));
        for d in of {
            r.add_answer(Record::from_rdata(name.clone(), 60, d));
        }
        (q.to_vec().unwrap(), r.to_vec().unwrap())
    }
    #[test]
    fn the_question_decides() {
        let d = Doors::default();
        let name = Name::from_ascii("edge.example.net.").unwrap();
        let all = vec![
            RData::CNAME(CNAME(name)),
            RData::A(A(a(7))),
            RData::AAAA(AAAA("2001:db8::7".parse().unwrap())),
        ];
        let (q, r) = message("Backup.example.com.", all);
        let ask =
            |caller: IpAddr, q: &[u8], r: &[u8]| d.wanted(caller, q, r).map(|a| (a.copy, a.host, a.found));
        assert_eq!(ask(COPY.into(), &q, &r), None, "nobody may go anywhere");
        d.set(&state(&[(1, "backup.example.com", 7443), (1, "192.0.2.9", 443)]), &own());
        let is = Some((COPY, "backup.example.com".to_owned(), vec![a(7)]));
        assert_eq!(ask(COPY.into(), &q, &r), is);
        assert_eq!(ask(net::six_of(COPY).into(), &q, &r), is, "asked over IPv6");
        assert_eq!(ask(Ipv4Addr::new(100, 64, 0, 6).into(), &q, &r), None, "another program");
        let (other, says) = message("evil.example.com.", vec![RData::A(A(a(7)))]);
        assert_eq!(ask(COPY.into(), &other, &says), None);
        assert_eq!(ask(COPY.into(), &other, &r), None, "an answer to something else");
        assert_eq!(ask(COPY.into(), &q, b"no message"), None);
        assert_eq!(ask(COPY.into(), &q, &message("backup.example.com.", vec![]).1), None);
        d.set(&state(&[]), &own());
        assert_eq!(ask(COPY.into(), &q, &r), None, "taken back");
    }
}
