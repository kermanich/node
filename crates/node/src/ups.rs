//! The UPS behind this machine: asks `upsd`, says what it said, and takes the machine down in order.
//!
//! Prior art: Network UPS Tools `425175de1641` (`docs/net-protocol.txt`, `clients/upsmon.c`; GPL, read only). We speak
//! its protocol, and the program runs apart. Different: `upsmon` takes a UPS that was on battery and went silent
//! for one that is empty. Here silence never turns anything off. An end that has begun has no way back, as there.
use crate::{copy::Host as _, log, node::Node, sys};
use kermanich_hold::plan::{read_json, write_json};
use kermanich_model::Id;
use kermanich_proto::{
    care::*,
    node::{Assignment, Phase},
};
use std::{
    collections::BTreeMap,
    net::{IpAddr, SocketAddr},
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::TcpStream,
    time::Instant,
};

const EVERY: Duration = Duration::from_secs(5);
/// For one answer of `upsd`.
const PATIENCE: Duration = Duration::from_secs(5);
/// So long the core has to give the first and each next order. Then the machine goes on alone.
const ALONE: Duration = Duration::from_secs(30);
/// Copies get no more than this for one step.
const STEP: Duration = Duration::from_secs(60);
/// The core goes last, also when nobody leads any more.
const MEMBER_WAITS: Duration = Duration::from_secs(90);

/// `ups: rack1@10.0.0.5:3493`
#[derive(Clone, Debug, PartialEq)]
pub struct Ups {
    pub name: String,
    pub at: SocketAddr,
}
impl Ups {
    pub fn parse(t: &str) -> Result<Ups, String> {
        let wrong = || "node.yaml: `ups` is like rack1@10.0.0.5:3493".to_owned();
        let (name, at) = t.split_once('@').ok_or_else(wrong)?;
        let odd = |c: char| !(c.is_ascii_alphanumeric() || "-_.".contains(c));
        if name.is_empty() || name.contains(odd) {
            return Err(wrong());
        }
        let at = match at.parse::<IpAddr>() {
            Ok(ip) => SocketAddr::new(ip, 3493),
            Err(_) => at.parse().map_err(|_| wrong())?,
        };
        // Whoever answers there can turn this machine off, and the protocol does not prove who it is.
        let near = match at.ip() {
            IpAddr::V4(a) => a.is_private() || a.is_loopback() || a.is_link_local(),
            IpAddr::V6(a) => a.is_loopback() || a.is_unique_local() || a.is_unicast_link_local(),
        };
        match near {
            true => Ok(Ups { name: name.into(), at }),
            false => {
                Err("node.yaml: `ups` has to be a private address, because `upsd` cannot prove who it is"
                    .into())
            }
        }
    }
}

struct Said {
    status: String,
    charge: Option<u8>,
    runtime: Option<u64>,
}
/// The value in `VAR rack1 ups.status "OL CHRG"`.
fn value(line: &str, ups: &str, var: &str) -> Result<String, String> {
    let line = line.trim_end();
    if let Some(e) = line.strip_prefix("ERR ") {
        return Err(match e.split(' ').next().unwrap_or_default() {
            "DATA-STALE" => "upsd has lost the UPS".into(),
            "UNKNOWN-UPS" => format!("upsd knows no UPS {ups}"),
            "DRIVER-NOT-CONNECTED" => "the driver of the UPS does not run".into(),
            e => {
                format!("upsd says {}", e.chars().filter(char::is_ascii_graphic).take(40).collect::<String>())
            }
        });
    }
    let v = line.strip_prefix(&format!("VAR {ups} {var} \"")).and_then(|v| v.strip_suffix('"'));
    v.map(|v| v.replace("\\\"", "\"").replace("\\\\", "\\")).ok_or("the answer is not that of upsd".into())
}
async fn ask(u: &Ups) -> Result<Said, String> {
    let talk = async {
        let mut s = TcpStream::connect(u.at).await.map_err(|e| format!("{} cannot be reached: {e}", u.at))?;
        let (r, mut w) = s.split();
        let mut r = BufReader::new(r.take(4096));
        let mut one = async |var: &str| {
            let sent = w.write_all(format!("GET VAR {} {var}\n", u.name).as_bytes()).await;
            let mut line = String::new();
            let read = match sent {
                Ok(()) => r.read_line(&mut line).await,
                Err(e) => Err(e),
            };
            read.map_err(|e| format!("{} does not answer: {e}", u.at))?;
            value(&line, &u.name, var)
        };
        let status = one("ups.status").await?;
        // Not every UPS knows them.
        let charge = one("battery.charge").await.ok().and_then(|v| v.parse::<f64>().ok());
        let runtime = one("battery.runtime").await.ok().and_then(|v| v.parse::<f64>().ok());
        let _ = w.write_all(b"LOGOUT\n").await;
        Ok(Said {
            status,
            charge: charge.map(|c| c.clamp(0.0, 100.0) as u8),
            runtime: runtime.map(|r| r.max(0.0) as u64),
        })
    };
    tokio::time::timeout(PATIENCE, talk).await.map_err(|_| format!("{} does not answer", u.at))?
}
/// What the words of the status mean. `None`: nothing that can be relied on.
fn means(status: &str) -> Option<PowerIs> {
    let has = |w: &str| status.split_whitespace().any(|x| x == w);
    match () {
        () if has("FSD") => Some(PowerIs::Low),
        // It tests its own battery, and mains is there.
        () if has("CAL") => Some(PowerIs::Mains),
        () if has("OB") && has("LB") => Some(PowerIs::Low),
        () if has("OB") => Some(PowerIs::Battery),
        () if has("OL") => Some(PowerIs::Mains),
        () => None,
    }
}
/// The next state from an answer. One low answer alone may be a mistake.
fn next(old: &Power, low: &mut u8, said: Result<Said, String>, now: u64) -> Power {
    let mut p = old.clone();
    let is = said.and_then(|s| {
        let odd = || format!("its status is {:?}", s.status.chars().take(60).collect::<String>());
        let is = means(&s.status).ok_or_else(odd)?;
        (p.charge, p.runtime) = (s.charge, s.runtime);
        Ok(is)
    });
    match is {
        Err(why) => {
            // What was true before may still be true, and nothing follows from silence.
            (p.silent, p.charge, p.runtime, *low) = (Some(why), None, None, 0);
        }
        Ok(is) => {
            p.silent = None;
            *low = if is == PowerIs::Low { low.saturating_add(1) } else { 0 };
            let is = if is == PowerIs::Low && *low < 2 { PowerIs::Battery } else { is };
            if is != p.is {
                (p.is, p.since) = (is, now);
            }
        }
    }
    p
}

/// How far the end of this machine has come. In memory only: the next boot knows nothing of it.
pub struct Fall {
    step: Mutex<Option<DownStep>>,
    /// The copies here, and whether they keep data.
    copies: Mutex<BTreeMap<Id, bool>>,
    file: std::path::PathBuf,
    wake: tokio::sync::Notify,
    /// The last order of the core.
    heard: Mutex<Option<Instant>>,
}
impl Fall {
    pub fn new(run: &std::path::Path) -> Fall {
        let file = run.join("down");
        // The agent has started again in the middle.
        let step = read_json(&file).unwrap_or_else(|e| {
            log!("{} cannot be read, so nothing follows from it: {e}", file.display());
            None
        });
        Fall {
            step: Mutex::new(step),
            copies: Mutex::default(),
            file,
            wake: Default::default(),
            heard: Mutex::default(),
        }
    }
    fn heard(&self) -> Option<Instant> {
        *self.heard.lock().unwrap()
    }
    fn step(&self) -> Option<DownStep> {
        *self.step.lock().unwrap()
    }
    /// Notes a copy, and says whether it must not run any more.
    pub fn comes(&self, a: &Assignment) -> bool {
        let data = keeps_data(a);
        self.copies.lock().unwrap().insert(a.copy.clone(), data);
        self.step().is_some_and(|s| s > DownStep::Programs || !data)
    }
    pub fn gone(&self, copy: &Id) {
        self.copies.lock().unwrap().remove(copy);
    }
    /// Those that have to end now.
    fn ends(&self) -> Vec<Id> {
        let Some(s) = self.step() else { return vec![] };
        let all = self.copies.lock().unwrap();
        all.iter().filter(|(_, data)| s > DownStep::Programs || !**data).map(|(i, _)| i.clone()).collect()
    }
}
/// Databases, and everything else with a number or a disk that it writes to, go after the programs that use them.
fn keeps_data(a: &Assignment) -> bool {
    a.workload.starts_with("StatefulService/") || a.volumes.iter().any(|v| !v.read_only)
}

/// The core has said it.
pub fn ordered(n: &Node, step: DownStep) {
    *n.fall.heard.lock().unwrap() = Some(Instant::now());
    down(n, step);
}
/// An order of the core, or our own. There is no way back.
fn down(n: &Node, step: DownStep) {
    {
        let mut s = n.fall.step.lock().unwrap();
        if s.is_some_and(|s| s >= step) {
            return;
        }
        log!(
            "the UPS is low, and the machine goes down: {}",
            match step {
                DownStep::Programs => "programs stop",
                DownStep::Data => "databases stop",
                DownStep::Off => "it switches off",
            }
        );
        *s = Some(step);
        let _ = write_json(&n.fall.file, &*s, 0o600);
    }
    n.rest(n.fall.ends());
    n.fall.wake.notify_one();
}
fn is_member(n: &Node) -> bool {
    n.s.peers.join("node.sock").exists()
}
/// All copies that have to rest do so.
fn done(n: &Node) -> bool {
    let all = n.fall.ends();
    let copies = n.out.copies.lock().unwrap();
    all.iter().all(|i| {
        let c = copies.get(i);
        c.is_none_or(|c| c.reason == RESTS || matches!(c.phase, Phase::Finished | Phase::Gone))
    })
}
/// `CopyState::reason` of a copy that waits for the next start of the machine.
pub const RESTS: &str = "PowerLow";

pub async fn keep_asking(n: Arc<Node>) {
    let Some(u) = n.s.ups.clone() else { return };
    let mut p = Power {
        ups: format!("{}@{}", u.name, u.at),
        is: PowerIs::Unknown,
        since: n.now(),
        charge: None,
        runtime: None,
        silent: Some("not asked yet".into()),
        member: is_member(&n),
        down: None,
    };
    let (mut low, mut was_low, mut entered) = (0, None::<Instant>, None::<(DownStep, Instant)>);
    let mut off = false;
    loop {
        let new = next(&p, &mut low, ask(&u).await, n.now());
        if new.is != p.is || new.silent != p.silent {
            log!(
                "the UPS {}: {:?}{}",
                p.ups,
                new.is,
                new.silent.as_ref().map(|s| format!(", {s}")).unwrap_or_default()
            );
        }
        p = new;
        p.member = is_member(&n);
        was_low =
            if p.is == PowerIs::Low && p.silent.is_none() { was_low.or(Some(Instant::now())) } else { None };
        // What was begun is finished in small steps, without waiting for the next question.
        let until = Instant::now() + EVERY;
        loop {
            let step = n.fall.step();
            if step != entered.map(|e| e.0) {
                entered = step.map(|s| (s, Instant::now()));
            }
            let over = step.is_some() && done(&n);
            p.down = step.map(|s| (s, over));
            n.care.lock().unwrap().power = Some(p.clone());
            match entered {
                // The core has had its time.
                None if was_low.is_some_and(|t| t.elapsed() > ALONE) => {
                    log!("the core gives no orders, so this machine goes down alone");
                    down(&n, DownStep::Programs);
                }
                None => {}
                Some((DownStep::Off, _)) if !off => {
                    off = true;
                    // Mains came back meanwhile: then nobody would switch the machine on again.
                    let word = if p.is == PowerIs::Mains { "reboot" } else { "poweroff" };
                    if let Err(e) = sys::blocking(move || sys::run("systemctl", &[word])).await {
                        log!("the machine cannot be switched off, trying again: {e}");
                        tokio::time::sleep(EVERY).await;
                        off = false;
                    }
                }
                Some((DownStep::Off, _)) => {}
                Some((s, since)) => {
                    let waits = if s == DownStep::Data && p.member { MEMBER_WAITS } else { Duration::ZERO };
                    // The core says the step again every two seconds while others are not ready with it.
                    let quiet = n.fall.heard().map_or(since, |h| h.max(since)).elapsed() > ALONE + waits;
                    if quiet && (over || since.elapsed() > STEP + waits) {
                        down(&n, if s == DownStep::Programs { DownStep::Data } else { DownStep::Off });
                    }
                }
            }
            if Instant::now() >= until {
                break;
            }
            let _ = tokio::time::timeout(Duration::from_millis(500), n.fall.wake.notified()).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn power(is: PowerIs) -> Power {
        Power {
            ups: "u".into(),
            is,
            since: 0,
            charge: None,
            runtime: None,
            silent: None,
            member: false,
            down: None,
        }
    }
    fn said(status: &str) -> Result<Said, String> {
        Ok(Said { status: status.into(), charge: Some(50), runtime: Some(600) })
    }
    #[test]
    fn who_may_answer() {
        let ok = |t: &str| Ups::parse(t).map(|u| u.at.to_string());
        assert_eq!(ok("rack1@10.0.0.5"), Ok("10.0.0.5:3493".into()));
        assert_eq!(ok("rack1@[fd00::5]:99"), Ok("[fd00::5]:99".into()));
        assert_eq!(ok("rack1@fd00::5"), Ok("[fd00::5]:3493".into()));
        assert!(ok("rack1@8.8.8.8").unwrap_err().contains("private"));
        assert!(ok("rack1").is_err() && ok("a b@10.0.0.5").is_err() && ok("a@ups.example").is_err());
    }
    #[test]
    fn answers_of_upsd() {
        let v = |l: &str| value(l, "rack1", "ups.status");
        assert_eq!(v("VAR rack1 ups.status \"OL CHRG\"\n"), Ok("OL CHRG".into()));
        assert!(v("ERR DATA-STALE\n").unwrap_err().contains("lost the UPS"));
        assert!(
            v("").is_err() && v("VAR other ups.status \"OB LB\"").is_err() && v("HTTP/1.1 400\n").is_err()
        );
        assert_eq!(means("OL"), Some(PowerIs::Mains));
        assert_eq!(means("OB DISCHRG"), Some(PowerIs::Battery));
        assert_eq!(means("OB LB"), Some(PowerIs::Low));
        assert_eq!(means("OL LB CHRG"), Some(PowerIs::Mains), "mains is back, and the battery fills up");
        assert_eq!(means("OB LB CAL"), Some(PowerIs::Mains));
        assert_eq!(means("FSD OL"), Some(PowerIs::Low));
        assert_eq!((means("WAIT"), means(""), means("OFF")), (None, None, None));
    }
    #[test]
    fn silence_turns_nothing_off() {
        let mut low = 0;
        let p = next(&power(PowerIs::Battery), &mut low, said("OB LB"), 1);
        assert_eq!(p.is, PowerIs::Battery, "once is not enough");
        let p = next(&p, &mut low, Err("no answer".into()), 2);
        assert_eq!((p.is, p.silent.is_some(), p.charge), (PowerIs::Battery, true, None));
        let p = next(&p, &mut low, said("OB LB"), 3);
        assert_eq!(p.is, PowerIs::Battery, "the silence between them begins the count anew");
        let p = next(&p, &mut low, said("OB LB"), 4);
        assert_eq!((p.is, p.since), (PowerIs::Low, 4));
        let p = next(&power(PowerIs::Unknown), &mut 0, Err("no answer".into()), 5);
        assert_eq!(p.is, PowerIs::Unknown);
        let p = next(&p, &mut 0, said("OL"), 6);
        assert_eq!((p.is, p.silent), (PowerIs::Mains, None));
    }
}
