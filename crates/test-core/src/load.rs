//! A small HTTP client and a steady load.
use std::{
    io,
    net::{Ipv4Addr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    time::{interval, timeout},
};

/// Body of a `GET` on a fresh connection.
pub async fn get(to: (Ipv4Addr, u16), host: &str, path: &str) -> io::Result<String> {
    let ask = async {
        let mut s = TcpStream::connect(SocketAddr::from(to)).await?;
        s.write_all(format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n").as_bytes())
            .await?;
        let mut t = Vec::new();
        s.read_to_end(&mut t).await?;
        let t = String::from_utf8_lossy(&t).into_owned();
        let (head, body) = t.split_once("\r\n\r\n").ok_or_else(|| io::Error::other("no answer"))?;
        let code = head.split(' ').nth(1).unwrap_or_default().to_owned();
        if code != "200" { Err(io::Error::other(format!("answer {code}"))) } else { Ok(body.to_owned()) }
    };
    timeout(Duration::from_secs(5), ask).await.map_err(|_| io::Error::from(io::ErrorKind::TimedOut))?
}

pub struct Load {
    stop: Arc<AtomicBool>,
    pub good: Arc<AtomicU64>,
    pub bad: Arc<AtomicU64>,
}
impl Load {
    /// `rate` requests a second, each on a connection of its own.
    pub fn start(to: (Ipv4Addr, u16), host: &str, rate: u64) -> Load {
        let l = Load { stop: Arc::default(), good: Arc::default(), bad: Arc::default() };
        let (stop, good, bad, host) = (l.stop.clone(), l.good.clone(), l.bad.clone(), host.to_owned());
        tokio::spawn(async move {
            let mut t = interval(Duration::from_micros(1_000_000 / rate));
            while !stop.load(Ordering::Relaxed) {
                t.tick().await;
                let (good, bad, host) = (good.clone(), bad.clone(), host.clone());
                tokio::spawn(async move {
                    match get(to, &host, "/").await {
                        Ok(_) => good.fetch_add(1, Ordering::Relaxed),
                        Err(e) => {
                            eprintln!("request failed: {e}");
                            bad.fetch_add(1, Ordering::Relaxed)
                        }
                    };
                });
            }
        });
        l
    }
    pub async fn end(self) -> (u64, u64) {
        self.stop.store(true, Ordering::Relaxed);
        tokio::time::sleep(Duration::from_secs(6)).await;
        (self.good.load(Ordering::Relaxed), self.bad.load(Ordering::Relaxed))
    }
}
