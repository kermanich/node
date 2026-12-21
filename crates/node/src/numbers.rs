//! Requests and connections by version of a service, every 5 s. The last 15 minutes stay in memory,
//! so a core that was away gets them afterwards.
//!
//! A number that could not be read is missing and says why. Connections are added up here, because
//! the kernel counts by copy, and a copy that has gone must not take its count with it.
use crate::{edge::EdgeProxy, node::Node, sys, traffic, traffic::Way};
use kermanich_hold::logs::now_ms;
use kermanich_model::Id;
use kermanich_proto::node::*;
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    net::Ipv4Addr,
    sync::{Arc, Mutex},
    time::Duration,
};

const KEEP: usize = 180;
/// Service, port, version.
type Key = (Id, u16, String);

#[derive(Default)]
pub struct Past(Mutex<VecDeque<Numbers>>);
impl Past {
    pub fn all(&self) -> Vec<Numbers> {
        self.0.lock().unwrap().iter().cloned().collect()
    }
    fn add(&self, n: Numbers) {
        let mut l = self.0.lock().unwrap();
        if l.len() >= KEEP {
            l.pop_front();
        }
        l.push_back(n);
    }
}

/// What has to be remembered between two looks.
struct Memory {
    started: u64,
    /// The first look only notes where the counters stand.
    kernel: Option<BTreeMap<Way, [u64; 3]>>,
    sums: BTreeMap<Key, [u64; 3]>,
    /// Which copy has which version. Stays after the copy has gone, until the address is used again.
    owners: BTreeMap<(Id, u16, Ipv4Addr), String>,
    /// When Envoy started, and what it counted last.
    envoy: Option<(u64, BTreeMap<String, HttpCounts>)>,
}
impl Memory {
    /// Adds what is new since the last look to the version that the copy has.
    fn connections(&mut self, services: &[Service], now: BTreeMap<Way, [u64; 3]>) {
        let ports = services.iter().flat_map(|s| s.ports.iter().map(move |p| (s, p)));
        let mut by: BTreeMap<(Ipv4Addr, bool, u16), &Id> = BTreeMap::new();
        for (s, p) in ports {
            by.insert((s.address, p.udp, p.port), &s.id);
            for t in &p.targets {
                self.owners.insert((s.id.clone(), p.port, t.address), t.version.clone());
            }
        }
        let first = self.kernel.is_none();
        let last = self.kernel.replace(now.clone()).unwrap_or_default();
        if first {
            return;
        }
        for (w, n) in &now {
            let Some(id) = by.get(&(w.0, w.1, w.2)) else { continue };
            let Some(version) = self.owners.get(&((*id).clone(), w.2, w.3)) else { continue };
            let old = last.get(w).copied().unwrap_or_default();
            let sum = self.sums.entry(((*id).clone(), w.2, version.clone())).or_default();
            for i in 0..3 {
                // A lower number means that this counter began again.
                sum[i] += if n[i] >= old[i] { n[i] - old[i] } else { n[i] };
            }
        }
    }
    /// The time that names Envoy's counters. Another one when it started again.
    fn since(&mut self, counts: &BTreeMap<String, HttpCounts>, up: u64, now: u64) -> u64 {
        let begin = now.saturating_sub(up * 1000);
        let fell = |old: &BTreeMap<String, HttpCounts>| {
            old.iter().any(|(c, o)| counts.get(c).is_some_and(|n| n.requests < o.requests))
        };
        let since = match &self.envoy {
            Some((s, old)) if s.abs_diff(begin) < 3_000 && !fell(old) => *s,
            Some((s, _)) => begin.max(s + 1),
            None => begin,
        };
        self.envoy = Some((since, counts.clone()));
        since
    }
}

fn together(
    m: &mut Memory,
    services: &[Service],
    proxy: &EdgeProxy,
    http: Result<(BTreeMap<String, HttpCounts>, u64), String>,
    kernel: Result<BTreeMap<Way, [u64; 3]>, String>,
    now: u64,
) -> Numbers {
    let ways = proxy.ways.lock().unwrap().clone();
    let http = http.map(|(c, up)| (m.since(&c, up, now), c));
    let kernel = kernel.map(|k| m.connections(services, k));
    let mut keys: BTreeSet<Key> = m.sums.keys().cloned().collect();
    let mut udp = BTreeSet::new();
    let mut requests = BTreeSet::new();
    for s in services {
        for p in &s.ports {
            let versions = p.targets.iter().map(|t| &t.version).chain(s.split.iter().map(|p| &p.version));
            keys.extend(versions.map(|v| (s.id.clone(), p.port, v.clone())));
            if p.udp {
                udp.insert((s.id.clone(), p.port));
            }
            if matches!(p.protocol.as_str(), "http" | "grpc") {
                requests.insert((s.id.clone(), p.port));
            }
        }
    }
    // Versions that get no more traffic may still have requests that end.
    keys.extend(ways.values().cloned());
    let there: BTreeSet<&Id> = services.iter().map(|s| &s.id).collect();
    keys.retain(|k| there.contains(&k.0));
    m.sums.retain(|k, _| there.contains(&k.0));
    m.owners.retain(|k, _| there.contains(&k.0));
    let one = |k: &Key| {
        let http = match &http {
            _ if !requests.contains(&(k.0.clone(), k.1)) => {
                Measured::Missing("this port is not `http` or `grpc`".into())
            }
            Err(why) => Measured::Missing(why.clone()),
            Ok((since, counts)) => match ways.iter().filter(|w| w.1 == k).map(|w| w.0).next_back() {
                // It has no copy that gets anything, so Envoy has nothing to count.
                None => Measured::Known(HttpCounts { since: *since, ..HttpCounts::default() }),
                Some(c) => {
                    let n = counts.get(c).cloned().unwrap_or_default();
                    Measured::Known(HttpCounts { since: *since, ..n })
                }
            },
        };
        let connections = match &kernel {
            Err(why) => Measured::Missing(why.clone()),
            Ok(()) => {
                let [opened, answered, refused] = m.sums.get(k).copied().unwrap_or_default();
                let tcp = !udp.contains(&(k.0.clone(), k.1));
                Measured::Known(ConnectionCounts {
                    since: m.started,
                    opened,
                    answered: tcp.then_some(answered),
                    refused: tcp.then_some(refused),
                })
            }
        };
        VersionNumbers { service: k.0.clone(), port: k.1, version: k.2.clone(), http, connections }
    };
    Numbers { agent_started: m.started, at: now, versions: keys.iter().map(one).collect() }
}

pub async fn keep_counting(n: Arc<Node>) {
    let mut m = Memory {
        started: now_ms(),
        kernel: None,
        sums: BTreeMap::new(),
        owners: BTreeMap::new(),
        envoy: None,
    };
    let mut tick = tokio::time::interval(Duration::from_secs(5));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tick.tick().await;
        let kernel = sys::blocking(traffic::counted).await;
        let http = n.edge.counts().await;
        let t = n.traffic.clone();
        let services = sys::blocking(move || t.lock().unwrap().services().to_vec()).await;
        let one = together(&mut m, &services, &n.edge, http, kernel, now_ms());
        n.past.add(one.clone());
        n.out.send(FromNode::Numbers(Box::new(one)));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn id(n: u128) -> Id {
        Id::from_parts(3, n)
    }
    fn memory() -> Memory {
        Memory { started: 5, kernel: None, sums: BTreeMap::new(), owners: BTreeMap::new(), envoy: None }
    }
    fn service(copies: &[(u8, &str)]) -> Service {
        let target = |(n, v): &(u8, &str)| Target {
            copy: id((*n).into()),
            address: Ipv4Addr::new(100, 64, 0, *n),
            port: 8080,
            version: (*v).into(),
            node: None,
        };
        Service {
            id: id(100),
            names: vec![],
            address: Ipv4Addr::new(100, 112, 0, 1),
            ports: vec![ServicePort {
                port: 80,
                udp: false,
                protocol: "tcp".into(),
                targets: copies.iter().map(target).collect(),
            }],
            no_targets_because: None,
            split: vec![],
            same_node_only: false,
        }
    }
    fn way(n: u8) -> Way {
        (Ipv4Addr::new(100, 112, 0, 1), false, 80, Ipv4Addr::new(100, 64, 0, n))
    }
    #[test]
    fn counts_stay_when_copies_go() {
        let mut m = memory();
        let key = |v: &str| (id(100), 80, v.to_owned());
        m.connections(&[service(&[(5, "v1"), (6, "v2")])], [(way(5), [100, 100, 0])].into());
        assert!(m.sums.is_empty(), "what was counted before the agent started is not ours");
        let next = [(way(5), [110, 109, 1]), (way(6), [3, 3, 0])].into();
        m.connections(&[service(&[(5, "v1"), (6, "v2")])], next);
        assert_eq!((m.sums[&key("v1")], m.sums[&key("v2")]), ([10, 9, 1], [3, 3, 0]));
        // The copy has left the list, and its last connections still count for its version.
        let next = [(way(5), [111, 110, 1]), (way(6), [3, 3, 0])].into();
        m.connections(&[service(&[(6, "v2")])], next);
        assert_eq!(m.sums[&key("v1")], [11, 10, 1]);
        // The kernel's counter began again, and the address now belongs to another version.
        m.connections(&[service(&[(5, "v3"), (6, "v2")])], [(way(5), [2, 2, 0])].into());
        assert_eq!((m.sums[&key("v1")], m.sums[&key("v3")]), ([11, 10, 1], [2, 2, 0]));
    }
    #[test]
    fn another_start_of_envoy_has_another_name() {
        let mut m = memory();
        let c = |n| BTreeMap::from([("s".to_owned(), HttpCounts { requests: n, ..Default::default() })]);
        let first = m.since(&c(5), 10, 100_000);
        assert_eq!(first, 90_000);
        assert_eq!(m.since(&c(9), 15, 105_900), first, "the same start, seen a little later");
        let second = m.since(&c(1), 1, 111_000);
        assert!(second > first);
        let third = m.since(&c(0), 1, 112_000);
        assert!(third > second, "so fast that the time alone does not show it");
    }
}
