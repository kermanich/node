//! The resolver on 169.254.53.1. Names in `<installation>.internal` are answered from what the node has
//! on disk, everything else is passed on unchanged to the machine's own resolvers.
use crate::{log, net, traffic::Names};
use hickory_proto::{
    op::{Message, MessageType, OpCode, ResponseCode},
    rr::{RData, Record, RecordType, rdata::A},
};
use std::{fs, io, net::IpAddr, net::SocketAddr, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    sync::Semaphore,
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

pub async fn serve(names: Names, zone: String) -> io::Result<()> {
    let udp = Arc::new(UdpSocket::bind((net::RESOLVER, 53)).await?);
    let tcp = TcpListener::bind((net::RESOLVER, 53)).await?;
    let places = Arc::new(Semaphore::new(512));
    let mut b = [0u8; 4096];
    loop {
        tokio::select! {
            r = udp.recv_from(&mut b) => {
                let Ok((n, from)) = r else { continue };
                // Too many open questions: this one is dropped, and the caller repeats it.
                let Ok(place) = places.clone().try_acquire_owned() else { continue };
                let (q, udp) = (b[..n].to_vec(), udp.clone());
                let (names, zone) = (names.clone(), zone.clone());
                tokio::spawn(async move {
                    let _place = place;
                    let a = match answer(&q, &names, &zone) {
                        Some(a) => Some(a),
                        None => ask_udp(&q).await.or_else(|| failed(&q)),
                    };
                    if let Some(a) = a {
                        let _ = udp.send_to(&a, from).await;
                    }
                });
            }
            r = tcp.accept() => {
                let Ok((mut s, _)) = r else { continue };
                let Ok(place) = places.clone().try_acquire_owned() else { continue };
                let (names, zone) = (names.clone(), zone.clone());
                tokio::spawn(async move {
                    let _place = place;
                    while let Ok(Ok(q)) = timeout(Duration::from_secs(10), read(&mut s)).await {
                        let a = match answer(&q, &names, &zone) {
                            Some(a) => Some(a),
                            None => ask_tcp(&q).await.or_else(|| failed(&q)),
                        };
                        let Some(a) = a else { break };
                        if write(&mut s, &a).await.is_err() {
                            break;
                        }
                    }
                });
            }
        }
    }
}
/// Runs the resolver again when it fails, for example because its address is not there yet.
pub async fn keep_serving(names: Names, zone: String) {
    loop {
        if let Err(e) = serve(names.clone(), zone.clone()).await {
            log!("resolver: {e}");
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::{op::Query, rr::Name};
    use std::{collections::HashMap, net::Ipv4Addr, sync::RwLock};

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
}
