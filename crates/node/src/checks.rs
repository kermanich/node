//! Checks of one running container. Each result is an event for the copy's worker. While the agent
//! is down there are no checks, and the last result stays.
use crate::copy::Host;
use kermanich_proto::node::*;
use std::{net::Ipv4Addr, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    sync::mpsc,
    time::{Instant, sleep, timeout},
};

#[derive(Clone, Debug, PartialEq)]
pub enum Found {
    Started,
    /// Not up within the time allowed.
    NeverStarted(String),
    Ready(bool, String),
    Stuck(String),
}

/// What `pod.md` promises when nothing is written: a connection to the first port, or without
/// ports, running for a moment.
pub fn started(c: &Container) -> Check {
    c.started.clone().unwrap_or_else(|| {
        let probe = match c.ports.iter().find(|p| !p.udp) {
            Some(p) => Probe::Tcp { port: p.number },
            None => Probe::Running { ms: 1000 },
        };
        Check { probe, every_ms: 250, timeout_ms: 3000, failures: 1, within_ms: 300_000 }
    })
}
fn every(c: &Check) -> Duration {
    Duration::from_millis(c.every_ms.max(100).into())
}

/// Watches one start of one container until it is told to stop.
pub async fn watch<H: Host>(
    h: Arc<H>,
    a: Arc<Assignment>,
    i: usize,
    already_started: bool,
    // What the copy's worker believes. An agent may have ended between the first two results.
    was_ready: bool,
    out: mpsc::Sender<(String, Found)>,
) {
    let c = &a.containers[i];
    let say = async |f: Found| {
        let _ = out.send((c.name.clone(), f)).await;
    };
    let begin = Instant::now();
    if !already_started {
        let s = started(c);
        let within = Duration::from_millis(if s.within_ms == 0 { 300_000 } else { s.within_ms }.into());
        loop {
            let why = match one(&*h, &a, c, &s, begin).await {
                Ok(()) => break,
                Err(e) => e,
            };
            if begin.elapsed() >= within {
                return say(Found::NeverStarted(why)).await;
            }
            sleep(every(&s)).await;
        }
        say(Found::Started).await;
    }
    let ready = async {
        let Some(k) = &c.ready else { return say(Found::Ready(true, String::new())).await };
        let (mut bad, mut said) = (0, already_started && was_ready);
        loop {
            match one(&*h, &a, c, k, begin).await {
                Ok(()) => {
                    bad = 0;
                    if !said {
                        say(Found::Ready(true, String::new())).await;
                    }
                    said = true;
                }
                Err(e) => {
                    bad += 1;
                    if said && bad >= k.failures.max(1) {
                        said = false;
                        say(Found::Ready(false, e)).await;
                    }
                }
            }
            sleep(every(k)).await;
        }
    };
    let stuck = async {
        let Some(k) = &c.stuck else { return };
        let mut bad = 0;
        loop {
            sleep(every(k)).await;
            match one(&*h, &a, c, k, begin).await {
                Ok(()) => bad = 0,
                // Short of memory or disk, the machine is the problem and a restart makes it worse.
                Err(_) if h.machine_is_short() => {}
                Err(e) => {
                    bad += 1;
                    if bad >= k.failures.max(1) {
                        bad = 0;
                        say(Found::Stuck(e)).await;
                    }
                }
            }
        }
    };
    tokio::join!(ready, stuck);
}
async fn one<H: Host>(h: &H, a: &Assignment, c: &Container, k: &Check, begin: Instant) -> Result<(), String> {
    if let Probe::Running { ms } = k.probe {
        let left = Duration::from_millis(ms.into()).saturating_sub(begin.elapsed());
        sleep(left).await;
        return Ok(());
    }
    let limit = Duration::from_millis(k.timeout_ms.max(100).into());
    h.probe(a, c, &k.probe, limit).await
}

pub async fn tcp(to: Ipv4Addr, port: u16, limit: Duration) -> Result<(), String> {
    match timeout(limit, TcpStream::connect((to, port))).await {
        Ok(Ok(_)) => Ok(()),
        Ok(Err(e)) => Err(format!("port {port}: {e}")),
        Err(_) => Err(format!("port {port} did not answer in {} ms", limit.as_millis())),
    }
}
/// A `GET` that counts 200 to 399 as good. Only the first line of the answer is read.
pub async fn http(to: Ipv4Addr, port: u16, path: &str, limit: Duration) -> Result<(), String> {
    let path = if path.starts_with('/') { path.to_owned() } else { format!("/{path}") };
    if path.contains(['\r', '\n', ' ']) {
        return Err("the path of the check has characters that cannot be sent".into());
    }
    let ask = async {
        let mut s = TcpStream::connect((to, port)).await?;
        let q = format!(
            "GET {path} HTTP/1.1\r\nHost: {to}:{port}\r\nUser-Agent: kermanich-check\r\nConnection: close\r\n\r\n"
        );
        s.write_all(q.as_bytes()).await?;
        let mut b = Vec::new();
        while !b.contains(&b'\n') && b.len() < 4096 && s.read_buf(&mut b).await? > 0 {}
        Ok::<_, std::io::Error>(b)
    };
    let b = match timeout(limit, ask).await {
        Ok(Ok(b)) => b,
        Ok(Err(e)) => return Err(format!("{path} on port {port}: {e}")),
        Err(_) => return Err(format!("{path} on port {port} did not answer in {} ms", limit.as_millis())),
    };
    let code = std::str::from_utf8(b.get(9..12).unwrap_or_default()).ok().and_then(|c| c.parse::<u16>().ok());
    match code.filter(|_| b.starts_with(b"HTTP/1.")) {
        Some(200..=399) => Ok(()),
        Some(c) => Err(format!("{path} on port {port} answered {c}")),
        None => Err(format!("{path} on port {port} did not answer in HTTP")),
    }
}
