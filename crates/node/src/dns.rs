//! The resolver on 169.254.53.1. Names in `<installation>.internal` are answered from what the node has
//! on disk, everything else is passed on unchanged to the machine's own resolvers.
use crate::{log, net, traffic::Names, ways::Doors};
use hickory_proto::{
    op::{Message, MessageType, OpCode, ResponseCode},
    rr::{RData, Record, RecordType, rdata::A},
};
use std::{
    collections::HashMap,
    fs, io,
    net::{IpAddr, SocketAddr},
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    sync::{OwnedSemaphorePermit, Semaphore},
    time::timeout,
};

const TTL: u32 = 5;
const WAIT: Duration = Duration::from_secs(3);

/// The answer for a name of ours, or `None` when the question is for somebody else.
/// `zone` is `<installation>.internal`.
pub fn answer(q: &[u8], names: &Names, zone: &str) -> Option<Vec<u8>> {
    let q = Message::from_vec(q).ok()?;
    let query = q.queries.first()?.clone();
    let name = query.name().to_ascii().trim_end_matches('.').to_ascii_lowercase();
    // The machine may know other names that end in `.internal`, such as those of its cloud.
    let found = names.read().unwrap().get(&name).cloned();
    let ours =
        found.is_some() || name.strip_suffix(zone).is_some_and(|rest| rest.is_empty() || rest.ends_with('.'));
    if !ours {
        return None;
    }
    let mut r = Message::new(q.id, MessageType::Response, OpCode::Query);
    r.metadata.recursion_desired = q.recursion_desired;
    r.metadata.recursion_available = true;
    r.metadata.authoritative = true;
    match found {
        Some(l) if query.query_type() == RecordType::A => {
            for a in l {
                r.add_answer(Record::from_rdata(query.name().clone(), TTL, RData::A(A(a))));
            }
        }
        // The name exists, but has no record of this type.
        Some(_) => {}
        None => r.metadata.response_code = ResponseCode::NXDomain,
    }
    r.add_query(query);
    r.to_vec().ok()
}

fn upstream() -> Vec<SocketAddr> {
    let t = fs::read_to_string("/etc/resolv.conf").unwrap_or_default();
    let l = t.lines().filter_map(|l| l.strip_prefix("nameserver")?.trim().parse::<IpAddr>().ok());
    l.filter(|a| *a != IpAddr::V4(net::RESOLVER)).map(|a| SocketAddr::new(a, 53)).collect()
}
async fn ask_udp(q: &[u8]) -> Option<Vec<u8>> {
    for to in upstream() {
        let from = if to.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" };
        let Ok(s) = UdpSocket::bind(from).await else { continue };
        let mut b = vec![0u8; 4096];
        if s.connect(to).await.is_ok()
            && s.send(q).await.is_ok()
            && let Ok(Ok(n)) = timeout(WAIT, s.recv(&mut b)).await
            && b.get(..2) == q.get(..2)
        {
            b.truncate(n);
            return Some(b);
        }
    }
    None
}
async fn ask_tcp(q: &[u8]) -> Option<Vec<u8>> {
    for to in upstream() {
        let one = async {
            let mut s = TcpStream::connect(to).await?;
            write(&mut s, q).await?;
            read(&mut s).await
        };
        if let Ok(Ok(b)) = timeout(WAIT, one).await {
            return Some(b);
        }
    }
    None
}
async fn read(s: &mut TcpStream) -> io::Result<Vec<u8>> {
    let mut b = vec![0u8; s.read_u16().await?.into()];
    s.read_exact(&mut b).await?;
    Ok(b)
}
async fn write(s: &mut TcpStream, b: &[u8]) -> io::Result<()> {
    let mut all = (b.len() as u16).to_be_bytes().to_vec();
    all.extend_from_slice(b);
    s.write_all(&all).await
}
fn failed(q: &[u8]) -> Option<Vec<u8>> {
    let q = Message::from_vec(q).ok()?;
    let mut r = Message::new(q.id, MessageType::Response, OpCode::Query);
    r.metadata.response_code = ResponseCode::ServFail;
    r.add_queries(q.queries.clone());
    r.to_vec().ok()
}

pub async fn serve(names: Names, zone: String, doors: Arc<Doors>) -> io::Result<()> {
    let udp = Arc::new(UdpSocket::bind((net::RESOLVER, 53)).await?);
    let tcp = TcpListener::bind((net::RESOLVER, 53)).await?;
    // Also over IPv6, for programs that have only that. Names still answer with IPv4 only
    // (`design/base-resources/node-network.md` section 4), so nothing changes for the others.
    if net::has_ipv6() {
        let six = net::resolver6();
        match (UdpSocket::bind((six, 53)).await, TcpListener::bind((six, 53)).await) {
            (Ok(u), Ok(t)) => {
                let (names, zone, doors) = (names.clone(), zone.clone(), doors.clone());
                tokio::spawn(async move {
                    if let Err(e) = serve_on(Arc::new(u), t, names, zone, doors).await {
                        log!("resolver over IPv6: {e}");
                    }
                });
            }
            (Err(e), _) | (_, Err(e)) => log!("resolver over IPv6: {e}"),
        }
    }
    serve_on(udp, tcp, names, zone, doors).await
}
/// One copy must not take the places of all others, so each caller has only some of them.
#[derive(Clone)]
struct Places {
    all: Arc<Semaphore>,
    each: usize,
    callers: Arc<Mutex<HashMap<IpAddr, usize>>>,
}
struct Place {
    _one: OwnedSemaphorePermit,
    callers: Arc<Mutex<HashMap<IpAddr, usize>>>,
    caller: IpAddr,
}
impl Places {
    fn new(all: usize, each: usize) -> Places {
        Places { all: Arc::new(Semaphore::new(all)), each, callers: Arc::default() }
    }
    fn take(&self, caller: IpAddr) -> Option<Place> {
        let mut c = self.callers.lock().unwrap();
        if c.get(&caller).is_some_and(|n| *n >= self.each) {
            return None;
        }
        let one = self.all.clone().try_acquire_owned().ok()?;
        *c.entry(caller).or_default() += 1;
        Some(Place { _one: one, callers: self.callers.clone(), caller })
    }
}
impl Drop for Place {
    fn drop(&mut self) {
        let mut c = self.callers.lock().unwrap();
        if let Some(n) = c.get_mut(&self.caller) {
            *n -= 1;
            if *n == 0 {
                c.remove(&self.caller);
            }
        }
    }
}
/// The whole life of a TCP connection. Whoever has more questions connects again.
const CONNECTION: Duration = Duration::from_secs(60);
async fn serve_on(
    udp: Arc<UdpSocket>,
    tcp: TcpListener,
    names: Names,
    zone: String,
    doors: Arc<Doors>,
) -> io::Result<()> {
    let (questions, connections) = (Places::new(1024, 64), Places::new(512, 16));
    let mut b = [0u8; 4096];
    loop {
        tokio::select! {
            r = udp.recv_from(&mut b) => {
                let Ok((n, from)) = r else { continue };
                // Our own names need nobody else, so they need no place either.
                if let Some(a) = answer(&b[..n], &names, &zone) {
                    let _ = udp.try_send_to(&a, from);
                    continue;
                }
                // Too many open questions: this one is dropped, and the caller repeats it.
                let Some(place) = questions.take(from.ip()) else { continue };
                let (q, udp, doors) = (b[..n].to_vec(), udp.clone(), doors.clone());
                tokio::spawn(async move {
                    let _place = place;
                    if let Some(a) = ask_udp(&q).await.or_else(|| failed(&q)) {
                        doors.before(from.ip(), &q, &a).await;
                        let _ = udp.send_to(&a, from).await;
                    }
                });
            }
            r = tcp.accept() => {
                let Ok((mut s, from)) = r else { continue };
                let Some(place) = connections.take(from.ip()) else { continue };
                let (names, zone, doors) = (names.clone(), zone.clone(), doors.clone());
                tokio::spawn(async move {
                    let _place = place;
                    let all = async {
                        while let Ok(Ok(q)) = timeout(Duration::from_secs(10), read(&mut s)).await {
                            let a = match answer(&q, &names, &zone) {
                                Some(a) => Some(a),
                                None => ask_tcp(&q).await.or_else(|| failed(&q)),
                            };
                            let Some(a) = a else { break };
                            doors.before(from.ip(), &q, &a).await;
                            if !matches!(timeout(WAIT, write(&mut s, &a)).await, Ok(Ok(()))) {
                                break;
                            }
                        }
                    };
                    let _ = timeout(CONNECTION, all).await;
                });
            }
        }
    }
}
/// Runs the resolver again when it fails, for example because its address is not there yet.
pub async fn keep_serving(names: Names, zone: String, doors: Arc<Doors>) {
    loop {
        if let Err(e) = serve(names.clone(), zone.clone(), doors.clone()).await {
            log!("resolver: {e}");
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::{op::Query, rr::Name};
    use std::{net::Ipv4Addr, sync::RwLock};

    fn ask(name: &str, t: RecordType, names: &Names) -> Option<Message> {
        let mut q = Message::new(77, MessageType::Query, OpCode::Query);
        q.add_query(Query::query(Name::from_ascii(name).unwrap(), t));
        answer(&q.to_vec().unwrap(), names, "laptop.internal").map(|b| Message::from_vec(&b).unwrap())
    }
    #[test]
    fn answers_ours_and_leaves_the_rest() {
        let ip = Ipv4Addr::new(100, 112, 0, 1);
        let names: Names =
            Arc::new(RwLock::new(HashMap::from([("shop.shop.laptop.internal".to_owned(), vec![ip])])));
        let r = ask("Shop.shop.laptop.internal.", RecordType::A, &names).unwrap();
        assert_eq!((r.id, r.answers.len()), (77, 1));
        assert_eq!(r.answers[0].data, RData::A(A(ip)));
        let r = ask("shop.shop.laptop.internal.", RecordType::AAAA, &names).unwrap();
        assert_eq!((r.response_code, r.answers.len()), (ResponseCode::NoError, 0));
        let r = ask("other.shop.laptop.internal.", RecordType::A, &names).unwrap();
        assert_eq!(r.response_code, ResponseCode::NXDomain);
        assert!(ask("example.com.", RecordType::A, &names).is_none());
        assert!(ask("host.lima.internal.", RecordType::A, &names).is_none());
    }
    /// Linux has every address of 127.0.0.0/8, so two callers can be told apart.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn one_caller_cannot_take_the_places_of_others() {
        let ip = Ipv4Addr::new(100, 112, 0, 1);
        let names: Names = Arc::new(RwLock::new(HashMap::from([("a.b.laptop.internal".into(), vec![ip])])));
        let udp = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (u, t) = (udp.local_addr().unwrap(), tcp.local_addr().unwrap());
        tokio::spawn(serve_on(udp, tcp, names, "laptop.internal".into(), Arc::default()));
        let from = |a: &'static str| async move {
            let s = tokio::net::TcpSocket::new_v4().unwrap();
            s.bind(format!("{a}:0").parse().unwrap()).unwrap();
            s.connect(t).await.unwrap()
        };
        // More than there are places, and none of them says anything.
        let mut greedy = vec![];
        for _ in 0..600 {
            greedy.push(from("127.0.0.2").await);
        }
        let mut q = Message::new(7, MessageType::Query, OpCode::Query);
        q.add_query(Query::query(Name::from_ascii("a.b.laptop.internal.").unwrap(), RecordType::A));
        let q = q.to_vec().unwrap();
        let mut other = from("127.0.0.3").await;
        write(&mut other, &q).await.unwrap();
        let a = timeout(Duration::from_secs(3), read(&mut other)).await.expect("an answer").unwrap();
        assert_eq!(Message::from_vec(&a).unwrap().answers.len(), 1);
        let s = UdpSocket::bind("127.0.0.3:0").await.unwrap();
        s.send_to(&q, u).await.unwrap();
        let mut b = [0; 512];
        timeout(Duration::from_secs(3), s.recv(&mut b)).await.expect("an answer").unwrap();
    }
    #[test]
    fn places_come_back() {
        let p = Places::new(3, 2);
        let at = |n| IpAddr::from([127, 0, 0, n]);
        let (a, _b) = (p.take(at(1)), p.take(at(1)));
        assert!(a.is_some() && p.take(at(1)).is_none() && p.take(at(2)).is_some());
        drop(a);
        assert!(p.take(at(1)).is_some());
        drop(_b);
        assert!(p.callers.lock().unwrap().is_empty());
    }
}
