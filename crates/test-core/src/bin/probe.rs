//! A small program for tests, inside copies and on the machine: answers `http`, `grpc`, `tcp` and
//! `udp`, counts what it got, and produces load that counts what came back.
use serde::Serialize;
use std::{
    collections::BTreeMap,
    io,
    net::SocketAddr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering::Relaxed},
    },
    time::Duration,
};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream, UdpSocket},
    time::{Instant, sleep, sleep_until, timeout},
};

const USAGE: &str = "probe serve <version>
probe http <host:port> <path> <connections> <requests> <per second, 0: as fast as it goes> [fresh]
probe ports <host:port> <seconds>                  from the same ports again and again
probe grpc <host:port> <path> <requests>          over one connection
probe tcp|udp <host:port> <times>
probe try <tcp|udp|http>:<host:port>...           what each answers, within a second
probe names <host:port> <file>                    a server for names: lines of `name address...`
probe hand <host:port> <secret>                   runs shell lines for a test on this machine";

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let a: Vec<&str> = args.iter().map(String::as_str).collect();
    let n = |s: &str| s.parse::<u64>().expect(USAGE);
    if !matches!(a[..], ["serve" | "hand" | "names", ..]) {
        watch_the_clock();
    }
    match a[..] {
        ["serve", version] => serve(version).await,
        ["http", to, path, connections, total, rate] => {
            http_load(to, path, n(connections), n(total), n(rate), false).await
        }
        ["http", to, path, connections, total, rate, "fresh"] => {
            http_load(to, path, n(connections), n(total), n(rate), true).await
        }
        ["grpc", to, path, total] => grpc_load(to, path, n(total)).await,
        ["tcp", to, total] => many(to, n(total), false).await,
        ["udp", to, total] => many(to, n(total), true).await,
        ["ports", to, seconds] => same_ports(to, n(seconds)).await,
        ["try", ref l @ ..] => try_all(l).await,
        ["names", at, file] => names(at, file).await,
        ["hand", at, secret] => hand(at, secret).await,
        _ => {
            eprintln!("{USAGE}");
            std::process::exit(2);
        }
    }
}

/// Answers questions for IPv4 addresses from a file that a test may change. Others get an empty answer.
async fn names(at: &str, file: &str) {
    let s = UdpSocket::bind(at).await.unwrap();
    let mut b = [0u8; 512];
    while let Ok((n, from)) = s.recv_from(&mut b).await {
        let (mut name, mut i) = (String::new(), 12);
        while let Some(l) = b[..n].get(i).map(|l| usize::from(*l)).filter(|l| *l > 0) {
            let Some(part) = b[..n].get(i + 1..i + 1 + l) else { break };
            name =
                format!("{name}{}{}", if name.is_empty() { "" } else { "." }, String::from_utf8_lossy(part));
            i += 1 + l;
        }
        let Some(question) = b[..n].get(12..i + 5) else { continue };
        let all = std::fs::read_to_string(file).unwrap_or_default();
        let line = all.lines().find(|l| l.split(' ').next() == Some(name.to_lowercase().as_str()));
        let is_a = question.ends_with(&[0, 1, 0, 1]);
        let found = line.filter(|_| is_a).into_iter().flat_map(|l| l.split(' ').skip(1));
        let found: Vec<std::net::Ipv4Addr> = found.filter_map(|a| a.parse().ok()).collect();
        let mut r = [&b[..2], &[0x81, 0x80, 0, 1, 0, found.len() as u8, 0, 0, 0, 0], question].concat();
        for a in found {
            r.extend([0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 1, 0, 4]);
            r.extend(a.octets());
        }
        let _ = s.send_to(&r, from).await;
    }
}
/// For machines that exist only for tests.
async fn hand(at: &str, secret: &str) {
    let l = TcpListener::bind(at).await.unwrap();
    while let Ok((s, _)) = l.accept().await {
        let secret = secret.to_owned();
        tokio::spawn(async move {
            let mut s = BufReader::new(s);
            let mut l = String::new();
            let _ = s.read_line(&mut l).await;
            if l.trim_end() != secret {
                return;
            }
            let mut line = String::new();
            let _ = s.read_to_string(&mut line).await;
            let o = tokio::process::Command::new("bash").args(["-c", &line]).output().await.unwrap();
            let _ = s.get_mut().write_all(&[o.stdout, o.stderr].concat()).await;
        });
    }
}

// ---- the program that is called ----

#[derive(Default)]
struct Got {
    requests: AtomicU64,
    faults: AtomicU64,
    client: AtomicU64,
    connections: AtomicU64,
    running: AtomicU64,
    ending: AtomicBool,
}
async fn serve(version: &str) {
    let got = Arc::new(Got::default());
    let version: Arc<str> = version.into();
    let http = TcpListener::bind("0.0.0.0:8080").await.unwrap();
    let tcp = TcpListener::bind("0.0.0.0:9000").await.unwrap();
    let udp = UdpSocket::bind("0.0.0.0:9001").await.unwrap();
    // The same ports over IPv6, where the copy has it, on sockets of their own: callers over IPv4 keep
    // their plain addresses.
    let six = || -> io::Result<(TcpListener, TcpListener, UdpSocket)> {
        Ok((tcp6(8080)?, tcp6(9000)?, udp6(9001)?))
    };
    if let Ok((http6, tcp6, udp6)) = six() {
        let (got, v) = (got.clone(), version.clone());
        tokio::spawn(async move {
            loop {
                let Ok((s, from)) = http6.accept().await else { continue };
                let (got, v) = (got.clone(), v.clone());
                tokio::spawn(async move { http1(s, from, &v, &got).await });
            }
        });
        let v = version.clone();
        tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = tcp6.accept().await else { continue };
                let v = v.clone();
                tokio::spawn(async move {
                    let _ = s.write_all(format!("{v}\n").as_bytes()).await;
                    let _ = timeout(Duration::from_secs(60), s.read_u8()).await;
                });
            }
        });
        let v = version.clone();
        tokio::spawn(async move {
            let mut b = [0; 2048];
            loop {
                if let Ok((_, from)) = udp6.recv_from(&mut b).await {
                    let _ = udp6.send_to(v.as_bytes(), from).await;
                }
            }
        });
    }
    let v = version.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = tcp.accept().await else { continue };
            let v = v.clone();
            tokio::spawn(async move {
                let _ = s.write_all(format!("{v}\n").as_bytes()).await;
                let _ = timeout(Duration::from_secs(60), s.read_u8()).await;
            });
        }
    });
    let v = version.clone();
    tokio::spawn(async move {
        let mut b = [0; 2048];
        loop {
            if let Ok((_, from)) = udp.recv_from(&mut b).await {
                let _ = udp.send_to(v.as_bytes(), from).await;
            }
        }
    });
    let mut end = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).unwrap();
    loop {
        tokio::select! {
            s = http.accept() => {
                let Ok((s, from)) = s else { continue };
                let _ = s.set_nodelay(true);
                got.connections.fetch_add(1, Relaxed);
                let (got, v) = (got.clone(), version.clone());
                tokio::spawn(async move {
                    let mut first = [0; 3];
                    while matches!(s.peek(&mut first).await, Ok(1 | 2)) {}
                    // How a connection ends is the caller's business.
                    if &first == b"PRI" {
                        let _ = grpc(s, &v, &got).await;
                    } else {
                        let _ = http1(s, from, &v, &got).await;
                    }
                });
            }
            _ = end.recv() => break,
        }
    }
    // What runs is finished, nothing new is taken.
    drop(http);
    got.ending.store(true, Relaxed);
    let begin = Instant::now();
    while got.running.load(Relaxed) > 0 && begin.elapsed() < Duration::from_secs(60) {
        sleep(Duration::from_millis(5)).await;
    }
    sleep(Duration::from_millis(50)).await;
}
fn socket6(kind: socket2::Type, port: u16) -> io::Result<socket2::Socket> {
    let s = socket2::Socket::new(socket2::Domain::IPV6, kind, None)?;
    s.set_only_v6(true)?;
    s.set_reuse_address(true)?;
    s.set_nonblocking(true)?;
    s.bind(&std::net::SocketAddr::from((std::net::Ipv6Addr::UNSPECIFIED, port)).into())?;
    Ok(s)
}
fn tcp6(port: u16) -> io::Result<TcpListener> {
    let s = socket6(socket2::Type::STREAM, port)?;
    s.listen(1024)?;
    TcpListener::from_std(s.into())
}
fn udp6(port: u16) -> io::Result<UdpSocket> {
    UdpSocket::from_std(socket6(socket2::Type::DGRAM, port)?.into())
}
async fn http1(s: TcpStream, from: SocketAddr, version: &str, got: &Got) -> io::Result<()> {
    let mut s = BufReader::new(s);
    loop {
        let mut head = String::new();
        loop {
            let before = head.len();
            if s.read_line(&mut head).await? == 0 {
                return Ok(());
            }
            if head.len() - before <= 2 {
                break;
            }
        }
        got.running.fetch_add(1, Relaxed);
        let path = head.split(' ').nth(1).unwrap_or("/").to_owned();
        let r = answer(&mut s, &path, &head, from, version, got).await;
        got.running.fetch_sub(1, Relaxed);
        if !r? {
            return Ok(());
        }
    }
}
/// True when the connection stays open.
async fn answer(
    s: &mut BufReader<TcpStream>,
    path: &str,
    head: &str,
    from: SocketAddr,
    version: &str,
    got: &Got,
) -> io::Result<bool> {
    let mut body = format!("{version} {}", from.ip());
    let mut code = 200;
    if path == "/count" {
        let n = |a: &AtomicU64| a.load(Relaxed);
        body = format!(
            "{{\"requests\":{},\"faults\":{},\"client\":{},\"connections\":{}}}",
            n(&got.requests),
            n(&got.faults),
            n(&got.client),
            n(&got.connections)
        );
    } else if path != "/ready" {
        got.requests.fetch_add(1, Relaxed);
    }
    if let Some(ms) = path.strip_prefix("/slow/") {
        sleep(Duration::from_millis(ms.parse().unwrap_or(0))).await;
    }
    if let Some(n) = path.strip_prefix("/size/") {
        body = "x".repeat(n.parse().unwrap_or(0));
    }
    match path {
        "/500" => (code, _) = (500, got.faults.fetch_add(1, Relaxed)),
        "/404" => (code, _) = (404, got.client.fetch_add(1, Relaxed)),
        "/cut" => {
            got.faults.fetch_add(1, Relaxed);
            s.get_mut().write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 100\r\n\r\nx").await?;
            return Ok(false);
        }
        _ => {}
    }
    let close = got.ending.load(Relaxed) || head.to_ascii_lowercase().contains("connection: close");
    let end = if close { "connection: close\r\n" } else { "" };
    let t = format!("HTTP/1.1 {code} X\r\ncontent-length: {}\r\n{end}\r\n{body}", body.len());
    s.get_mut().write_all(t.as_bytes()).await?;
    Ok(!close)
}
async fn grpc(s: TcpStream, version: &str, got: &Arc<Got>) -> Result<(), h2::Error> {
    let mut c = h2::server::handshake(s).await?;
    while let Some(r) = c.accept().await {
        let (q, mut answer) = r?;
        let (version, got) = (version.to_owned(), got.clone());
        // The connection moves only while the next request is waited for, so answers are tasks.
        tokio::spawn(async move {
            let path = q.uri().path().to_owned();
            // An answer before the request has ended closes the stream while the caller still sends.
            let mut asked = q.into_body();
            while let Some(d) = asked.data().await {
                asked.flow_control().release_capacity(d?.len())?;
            }
            got.requests.fetch_add(1, Relaxed);
            let status = match path.rsplit('/').next() {
                Some("Fault") => (13, got.faults.fetch_add(1, Relaxed)).0,
                Some("NotFound") => (5, got.client.fetch_add(1, Relaxed)).0,
                _ => 0,
            };
            let head = http::Response::builder().header("content-type", "application/grpc").body(()).unwrap();
            let mut body = answer.send_response(head, false)?;
            let mut b = vec![0];
            b.extend((version.len() as u32).to_be_bytes());
            b.extend(version.as_bytes());
            body.send_data(b.into(), false)?;
            let mut t = http::HeaderMap::new();
            t.insert("grpc-status", status.into());
            body.send_trailers(t)
        });
    }
    Ok(())
}

// ---- load ----

static STILL: AtomicU64 = AtomicU64::new(0);
/// A thread of its own that only looks at the clock.
fn watch_the_clock() {
    std::thread::spawn(|| {
        loop {
            let t = Instant::now();
            std::thread::sleep(Duration::from_millis(50));
            STILL.fetch_max(t.elapsed().as_millis() as u64 - 50, Relaxed);
        }
    });
}

/// Printed as JSON.
#[derive(Default, Serialize)]
struct Result_ {
    /// Answers by the first word of the body and the status: `v1 200`.
    answers: BTreeMap<String, u64>,
    /// Caller's address as the program saw it.
    seen: BTreeMap<String, u64>,
    failed: u64,
    errors: BTreeMap<String, u64>,
    /// Milliseconds since the start of the first and the last failure.
    failed_from: u64,
    failed_to: u64,
    /// Single failures long after the first one: when, and what.
    late: Vec<(u64, String)>,
    /// The first failures: when, and what.
    first: Vec<(u64, String)>,
    millis: u64,
    /// Slowest answer.
    worst: u64,
    /// Longest time in which this machine did nothing at all. Says whether the rest means anything.
    stood_still: u64,
}
impl Result_ {
    fn fail(&mut self, e: String, at: Duration) {
        let at = at.as_millis() as u64;
        if self.failed == 0 {
            self.failed_from = at;
        }
        if self.first.len() < 10 {
            self.first.push((at, e.clone()));
        }
        if at > self.failed_from + 1000 && self.late.len() < 30 {
            self.late.push((at, e.clone()));
        }
        (self.failed, self.failed_to) = (self.failed + 1, at);
        *self.errors.entry(e).or_default() += 1;
    }
    fn add(&mut self, a: &str, code: &str, took: Duration) {
        let mut w = a.split_whitespace();
        *self.answers.entry(format!("{} {code}", w.next().unwrap_or("-"))).or_default() += 1;
        if let Some(from) = w.next() {
            *self.seen.entry(from.into()).or_default() += 1;
        }
        self.worst = self.worst.max(took.as_millis() as u64);
    }
    fn print(mut self, begin: Instant) {
        self.millis = begin.elapsed().as_millis() as u64;
        self.stood_still = STILL.load(Relaxed);
        println!("{}", serde_json::to_string(&self).unwrap());
    }
}
async fn http_load(to: &str, path: &str, connections: u64, total: u64, rate: u64, fresh: bool) {
    let begin = Instant::now();
    let (next, out) = (Arc::new(AtomicU64::new(0)), Arc::new(Mutex::new(Result_::default())));
    let tasks: Vec<_> = (0..connections)
        .map(|_| {
            let (next, out, to, path) = (next.clone(), out.clone(), to.to_owned(), path.to_owned());
            tokio::spawn(async move {
                let mut held = None;
                loop {
                    let i = next.fetch_add(1, Relaxed);
                    if i >= total {
                        return;
                    }
                    if let Some(after) = (i * 1_000_000).checked_div(rate) {
                        sleep_until(begin + Duration::from_micros(after)).await;
                    }
                    let t = Instant::now();
                    let r = timeout(Duration::from_secs(10), get(&mut held, &to, &path)).await;
                    let r = r.unwrap_or_else(|_| Err(io::ErrorKind::TimedOut.into()));
                    if fresh || r.is_err() {
                        held = None;
                    }
                    let mut o = out.lock().unwrap();
                    match r {
                        Ok((code, body)) => o.add(&body, &code, t.elapsed()),
                        Err(e) => o.fail(e.to_string(), begin.elapsed()),
                    }
                }
            })
        })
        .collect();
    for t in tasks {
        t.await.unwrap();
    }
    std::mem::take(&mut *out.lock().unwrap()).print(begin);
}
async fn get(held: &mut Option<BufReader<TcpStream>>, to: &str, path: &str) -> io::Result<(String, String)> {
    let mut s = match held.take() {
        Some(s) => s,
        None => BufReader::new(TcpStream::connect(to).await?),
    };
    s.get_ref().set_nodelay(true)?;
    s.get_mut().write_all(format!("GET {path} HTTP/1.1\r\nhost: {to}\r\n\r\n").as_bytes()).await?;
    let (mut code, mut size, mut close) = (String::new(), 0, false);
    loop {
        let mut l = String::new();
        if s.read_line(&mut l).await? == 0 {
            return Err(io::Error::other("closed before the answer"));
        }
        let l = l.trim_end().to_ascii_lowercase();
        if code.is_empty() {
            code = l.split(' ').nth(1).unwrap_or("?").into();
        } else if let Some(n) = l.strip_prefix("content-length:") {
            size = n.trim().parse().map_err(io::Error::other)?;
        } else if l == "connection: close" {
            close = true;
        } else if l.is_empty() {
            break;
        }
    }
    let mut b = vec![0; size];
    s.read_exact(&mut b).await?;
    if !close {
        *held = Some(s);
    }
    Ok((code, String::from_utf8_lossy(&b).into_owned()))
}
async fn grpc_load(to: &str, path: &str, total: u64) {
    let begin = Instant::now();
    let mut out = Result_::default();
    let s = TcpStream::connect(to).await.unwrap();
    let (mut send, c) = h2::client::handshake(s).await.unwrap();
    tokio::spawn(c);
    for _ in 0..total {
        let one = async {
            let q = http::Request::builder().method("POST").uri(format!("http://{to}{path}"));
            let q = q.header("content-type", "application/grpc").header("te", "trailers").body(()).unwrap();
            std::future::poll_fn(|c| send.poll_ready(c)).await?;
            let (answer, mut body) = send.send_request(q, false)?;
            body.send_data(vec![0, 0, 0, 0, 0].into(), true)?;
            let head = answer.await?;
            // Without a body the status is in the headers.
            let early = head.headers().get("grpc-status").cloned();
            let mut b = head.into_body();
            let mut all = Vec::new();
            while let Some(d) = b.data().await {
                let d = d?;
                b.flow_control().release_capacity(d.len())?;
                all.extend_from_slice(&d);
            }
            let status = b.trailers().await?.and_then(|t| t.get("grpc-status").cloned()).or(early);
            let status = status.map_or("none".into(), |s| s.to_str().unwrap().to_owned());
            Ok::<_, h2::Error>((String::from_utf8_lossy(all.get(5..).unwrap_or(b"")).into_owned(), status))
        };
        let t = Instant::now();
        match one.await {
            Ok((v, status)) => out.add(&v, &status, t.elapsed()),
            Err(e) => out.fail(e.to_string(), begin.elapsed()),
        }
    }
    out.print(begin);
}
async fn many(to: &str, total: u64, udp: bool) {
    let begin = Instant::now();
    let (next, out) = (Arc::new(AtomicU64::new(0)), Arc::new(Mutex::new(Result_::default())));
    let tasks: Vec<_> = (0..20)
        .map(|_| {
            let (next, out, to) = (next.clone(), out.clone(), to.to_owned());
            tokio::spawn(async move {
                loop {
                    let i = next.fetch_add(1, Relaxed);
                    if i >= total {
                        return;
                    }
                    let t = Instant::now();
                    // Each with a port of its own, because the kernel knows a flow by its ports.
                    let r =
                        once(&to, udp.then_some(20_000 + (i % 40_000) as u16), Duration::from_secs(3)).await;
                    let mut o = out.lock().unwrap();
                    match r {
                        Ok(a) => o.add(&a, "ok", t.elapsed()),
                        Err(e) => o.fail(e.to_string(), begin.elapsed()),
                    }
                }
            })
        })
        .collect();
    for t in tasks {
        t.await.unwrap();
    }
    std::mem::take(&mut *out.lock().unwrap()).print(begin);
}
/// Connects from the same 50 ports again and again.
async fn same_ports(to: &str, seconds: u64) {
    let begin = Instant::now();
    let out = Arc::new(Mutex::new(Result_::default()));
    let tasks: Vec<_> = (20_000..20_050u16)
        .map(|port| {
            let (out, to) = (out.clone(), to.to_owned());
            tokio::spawn(async move {
                let to = tokio::net::lookup_host(to).await.unwrap().next().unwrap();
                while begin.elapsed() < Duration::from_secs(seconds) {
                    let t = Instant::now();
                    let one = async {
                        let s = tokio::net::TcpSocket::new_v4()?;
                        s.set_reuseaddr(true)?;
                        // Ends with a reset, so that the port is free at once.
                        s.set_zero_linger()?;
                        s.bind(([0, 0, 0, 0], port).into())?;
                        s.connect(to).await
                    };
                    let r = timeout(Duration::from_secs(3), one).await;
                    match r.unwrap_or(Err(io::ErrorKind::TimedOut.into())) {
                        Ok(_) => out.lock().unwrap().add("connected", "ok", t.elapsed()),
                        Err(e) => out.lock().unwrap().fail(e.to_string(), begin.elapsed()),
                    }
                    sleep(Duration::from_millis(100)).await;
                }
            })
        })
        .collect();
    for t in tasks {
        t.await.unwrap();
    }
    std::mem::take(&mut *out.lock().unwrap()).print(begin);
}
async fn once(to: &str, udp: Option<u16>, wait: Duration) -> io::Result<String> {
    let ask = async {
        if let Some(from) = udp {
            let s = match to.starts_with('[') {
                true => UdpSocket::bind(("::", from)).await?,
                false => UdpSocket::bind(("0.0.0.0", from)).await?,
            };
            s.connect(to).await?;
            s.send(b"?").await?;
            let mut b = [0; 100];
            let n = s.recv(&mut b).await?;
            return Ok(String::from_utf8_lossy(&b[..n]).into_owned());
        }
        let mut s = BufReader::new(TcpStream::connect(to).await?);
        let mut l = String::new();
        s.read_line(&mut l).await?;
        Ok(l.trim().to_owned())
    };
    timeout(wait, ask).await.unwrap_or(Err(io::ErrorKind::TimedOut.into()))
}
/// One line for each: `tcp:1.2.3.4:80 ok v1` or `… no connection refused`.
async fn try_all(l: &[&str]) {
    let tasks: Vec<_> = l
        .iter()
        .map(|t| {
            let t = (*t).to_owned();
            tokio::spawn(async move {
                let (kind, to) = t.split_once(':').expect(USAGE);
                let r = match kind {
                    "http" => timeout(Duration::from_secs(1), get(&mut None, to, "/"))
                        .await
                        .unwrap_or(Err(io::ErrorKind::TimedOut.into()))
                        .map(|(code, b)| format!("{code} {b}")),
                    k => once(to, (k == "udp").then_some(0), Duration::from_secs(1)).await,
                };
                (t, r)
            })
        })
        .collect();
    for t in tasks {
        match t.await.unwrap() {
            (t, Ok(a)) => println!("{t} ok {a}"),
            (t, Err(e)) => println!("{t} no {e}"),
        }
    }
}
