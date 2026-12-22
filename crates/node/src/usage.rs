//! What copies use, every 5 s, from the kernel's control groups and from the edge proxy. Counters only
//! rise, so the reader makes rates of them, and a lost message loses nothing.
use crate::{node::Node, sys};
use kermanich_model::Id;
use kermanich_proto::node::*;
use std::{collections::HashMap, fs, net::Ipv4Addr, path::Path, sync::Arc, time::Duration};

/// Value of `key` in files such as `cpu.stat`.
fn field(text: &str, key: &str) -> Option<u64> {
    text.lines().find_map(|l| l.strip_prefix(key)?.strip_prefix(' ')?.trim().parse().ok())
}
/// `some avg10` of a pressure file, in 1/100 %. `None` also when the kernel does not measure it.
fn pressure(text: &str) -> Option<u32> {
    let v = text.lines().find_map(|l| l.strip_prefix("some avg10="))?.split(' ').next()?;
    v.parse::<f32>().ok().map(|p| (p * 100.0).round() as u32)
}
/// An error when any number is missing: unknown is not 0.
fn of_group(copy: &Id, g: &Path, requests: Option<(u64, u64)>) -> Result<CopyUse, String> {
    let read = |f: &str| fs::read_to_string(g.join(f)).map_err(|e| format!("{f}: {e}"));
    let get = |f: &str, key: &str| field(&read(f)?, key).ok_or_else(|| format!("{f}: no `{key}`"));
    let all = read("memory.current")?.trim().parse::<u64>().map_err(|e| format!("memory.current: {e}"))?;
    Ok(CopyUse {
        copy: copy.clone(),
        cpu_usec: get("cpu.stat", "usage_usec")?,
        memory: all.saturating_sub(get("memory.stat", "inactive_file")?),
        out_of_memory: get("memory.events", "oom_kill")?,
        requests,
        cpu_pressure: read("cpu.pressure").ok().and_then(|t| pressure(&t)),
        memory_pressure: read("memory.pressure").ok().and_then(|t| pressure(&t)),
    })
}
/// Requests and failures by address, from lines such as `s-01k…-80::100.64.0.5:8080::rq_total::12`.
pub fn requests(clusters: &str) -> HashMap<Ipv4Addr, (u64, u64)> {
    let mut out: HashMap<Ipv4Addr, (u64, u64)> = HashMap::new();
    for l in clusters.lines() {
        let mut w = l.split("::").skip(1);
        let (Some(to), Some(what), Some(n)) = (w.next(), w.next(), w.next()) else { continue };
        let (Ok(to), Ok(n)) = (to.parse::<std::net::SocketAddrV4>(), n.parse::<u64>()) else { continue };
        match what {
            "rq_total" => out.entry(*to.ip()).or_default().0 += n,
            "rq_error" => out.entry(*to.ip()).or_default().1 += n,
            _ => {}
        }
    }
    out
}
/// Microseconds of work of all CPUs, from `/proc/stat` in hundredths of a second.
fn machine_cpu() -> u64 {
    let t = fs::read_to_string("/proc/stat").unwrap_or_default();
    let n: Vec<u64> =
        t.lines().next().unwrap_or("").split_whitespace().skip(1).filter_map(|w| w.parse().ok()).collect();
    // user, nice, system, idle, iowait, irq, softirq, steal. Guests are part of user.
    let busy: u64 = n.iter().take(8).enumerate().filter(|(i, _)| !matches!(i, 3 | 4)).map(|x| x.1).sum();
    busy * 10_000
}

pub async fn keep_telling(n: Arc<Node>) {
    let mut tick = tokio::time::interval(Duration::from_secs(5));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tick.tick().await;
        let served = n.edge.counters().await.map(|t| requests(&t)).unwrap_or_default();
        let copies: Vec<(Id, Option<Ipv4Addr>)> = {
            let all = n.out.copies.lock().unwrap();
            let runs = |c: &&CopyState| matches!(c.phase, Phase::Starting | Phase::Running | Phase::Leaving);
            all.values().filter(runs).map(|c| (c.copy.clone(), c.address)).collect()
        };
        let me = n.clone();
        let pulse = sys::blocking(move || {
            let one = |(copy, address): &(Id, Option<Ipv4Addr>)| {
                let r = address.and_then(|a| served.get(&a).copied());
                of_group(copy, &me.sandbox(copy).group(), r)
            };
            let (disk_free, disk_size) = sys::disk(&me.s.data);
            let (mut known, mut missing) = (vec![], vec![]);
            for c in &copies {
                match one(c) {
                    Ok(u) => known.push(u),
                    Err(why) => missing.push((c.0.clone(), why)),
                }
            }
            Pulse {
                pool: *me.pool.lock().unwrap(),
                memory_free: sys::meminfo("MemAvailable"),
                disk_free,
                disk_size,
                clock: kermanich_hold::logs::now_ms(),
                cpu_usec: machine_cpu(),
                copies: known,
                missing,
                saw: me.neighbours.saw(),
                late: me.identity.late(),
                moving: me.moves.report(),
                care: Some(Box::new(me.care.lock().unwrap().clone())),
            }
        });
        n.out.send(FromNode::Pulse(pulse.await));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn numbers_of_the_proxy() {
        let t = "s-a-80::observability_name::s-a-80\ns-a-80::100.64.0.5:8080::rq_total::12\n\
            s-a-80::100.64.0.5:8080::rq_error::2\ns-b-80::100.64.0.5:8080::rq_total::1\n\
            s-a-80::default_priority::max_requests::1024\ns-a-80::100.64.0.6:8080::rq_total::x\n";
        assert_eq!(requests(t), HashMap::from([("100.64.0.5".parse().unwrap(), (13, 2))]));
        assert_eq!(requests("garbage\n::::\n"), HashMap::new());
    }
    #[test]
    fn a_missing_file_is_unknown() {
        let d = std::env::temp_dir().join(format!("kerm-usage-{}", std::process::id()));
        fs::create_dir_all(&d).unwrap();
        let put = |f: &str, t: &str| fs::write(d.join(f), t).unwrap();
        put("cpu.stat", "usage_usec 500\nuser_usec 1\n");
        put("memory.stat", "anon 1\nfile 5\ninactive_file 100\n");
        put("memory.current", "4196\n");
        let id = Id::fresh();
        assert!(of_group(&id, &d, None).unwrap_err().starts_with("memory.events"));
        put("cpu.pressure", "some avg10=12.34 avg60=0.00 avg300=0.00 total=5\nfull avg10=1.00\n");
        put("memory.events", "low 0\noom 1\noom_kill 3\n");
        let u = of_group(&id, &d, Some((4, 1))).unwrap();
        assert_eq!((u.cpu_usec, u.memory, u.out_of_memory, u.requests), (500, 4096, 3, Some((4, 1))));
        assert_eq!((u.cpu_pressure, u.memory_pressure), (Some(1234), None));
        fs::remove_dir_all(d).unwrap();
    }
}
