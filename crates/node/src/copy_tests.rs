//! The life of a copy against a machine that only exists in these tests. The holder in it uses the
//! real rules of `kermanich-hold`, and time is simulated.
use super::*;
use crate::bundle::tests::{assignment, container};
use kermanich_hold::{
    plan::{Item, JobEnd, Plan},
    supervise::{Act, Supervisor},
};
use std::{collections::BTreeSet, net::Ipv4Addr, sync::Mutex};

#[derive(Default)]
struct Machine {
    log: Vec<String>,
    disk: Kept,
    /// Code with which a program ends after 100 ms. Others run until they are told to end.
    ends: BTreeMap<String, i32>,
    /// Programs whose check fails.
    sick: BTreeSet<String>,
    /// Things that do not work, by name.
    broken: BTreeSet<&'static str>,
    reports: Vec<CopyState>,
    holder: Option<mpsc::Sender<mpsc::Sender<Held>>>,
    forgotten: bool,
}
struct Fake(Mutex<Machine>, Instant);
impl Fake {
    fn new() -> Arc<Fake> {
        Arc::new(Fake(Mutex::default(), Instant::now()))
    }
    fn note(&self, s: impl Into<String>) {
        self.0.lock().unwrap().log.push(s.into());
    }
    fn broken(&self, what: &'static str) -> bool {
        self.0.lock().unwrap().broken.contains(what)
    }
    fn log(&self) -> Vec<String> {
        self.0.lock().unwrap().log.clone()
    }
    fn last(&self) -> CopyState {
        self.0.lock().unwrap().reports.last().cloned().unwrap()
    }
    fn phases(&self) -> Vec<Phase> {
        let mut l: Vec<Phase> = self.0.lock().unwrap().reports.iter().map(|r| r.phase).collect();
        l.dedup();
        l
    }
    async fn until(&self, what: &str, f: impl Fn(&CopyState) -> bool) {
        for _ in 0..100_000 {
            if self.0.lock().unwrap().reports.last().is_some_and(&f) {
                return;
            }
            sleep(Duration::from_millis(20)).await;
        }
        panic!("never: {what}; {:#?} {:?}", self.last(), self.log());
    }
    fn start(self: &Arc<Self>, a: Assignment, k: Kept) -> mpsc::Sender<Msg> {
        let (to, inbox) = mpsc::channel(16);
        self.0.lock().unwrap().disk = k.clone();
        tokio::spawn(Worker::new(self.clone(), Arc::new(a), k, inbox).run());
        to
    }
    /// A holder with its programs. It ends when `holder` is taken away.
    fn holder(self: &Arc<Self>, a: &Assignment) {
        use kermanich_hold::plan::Role as R;
        let item = |c: &Container| Item {
            name: c.name.clone(),
            role: match c.role {
                Role::Setup => R::Setup,
                Role::Sidecar => R::Sidecar,
                Role::Main => R::Main,
            },
            bundle: "/".into(),
            stop_signal: 15,
        };
        let job_seconds = match a.restart {
            Restart::Never { deadline_seconds } => Some(deadline_seconds),
            _ => None,
        };
        let mut containers: Vec<Item> = a.containers.iter().map(item).collect();
        containers.sort_by_key(|i| i.role == R::Main);
        let plan = Plan { copy: "c".into(), cgroup: "g".into(), keep: "/".into(), containers, job_seconds };
        let names: Vec<String> = plan.containers.iter().map(|c| c.name.clone()).collect();
        let (to, mut connect) = mpsc::channel::<mpsc::Sender<Held>>(1);
        self.0.lock().unwrap().holder = Some(to);
        let me = self.clone();
        tokio::spawn(async move {
            let ms = || me.1.elapsed().as_millis() as u64;
            let mut sup = Supervisor::new(plan, ms());
            let (_, mut orders) = mpsc::channel(1);
            let (mut status, _) = mpsc::channel(1);
            let mut ends: Vec<(usize, u64, i32)> = vec![];
            let mut said = sup.status();
            loop {
                sup.tick(ms());
                for act in sup.take() {
                    match act {
                        Act::Launch(i) => {
                            me.note(format!("start {}", names[i]));
                            let m = me.0.lock().unwrap();
                            ends.extend(m.ends.get(&names[i]).map(|c| (i, ms() + 100, *c)));
                        }
                        Act::Signal(i, _) => {
                            me.note(format!("signal {}", names[i]));
                            if !me.broken("signal") {
                                ends.push((i, ms() + 50, 0));
                            }
                        }
                        Act::Kill(i) => ends.push((i, ms(), 137)),
                    }
                }
                let (now, later) = ends.into_iter().partition(|e| e.1 <= ms());
                ends = later;
                for (i, _, code) in now {
                    sup.exited(i, code, false, "", ms());
                }
                if sup.status() != said {
                    said = sup.status();
                    let _ = status.send(said.clone()).await;
                }
                tokio::select! {
                    c = connect.recv() => {
                        let Some(c) = c else { return me.note("holder died") };
                        let (o, new_orders) = mpsc::channel(16);
                        let (new_status, s) = mpsc::channel(16);
                        (orders, status) = (new_orders, new_status);
                        let _ = status.send(said.clone()).await;
                        let _ = c.send(Held { orders: o, status: s }).await;
                    }
                    Some(o) = orders.recv() => {
                        if sup.order(&o, ms()) && o == Order::Quit {
                            me.0.lock().unwrap().holder = None;
                            return;
                        }
                    }
                    () = sleep(Duration::from_millis(10)) => {}
                }
            }
        });
    }
}
impl Host for Fake {
    async fn save(&self, _: &Id, k: &Kept) -> Result<(), String> {
        if self.broken("full disk") {
            return Err("no space".into());
        }
        self.0.lock().unwrap().disk = k.clone();
        Ok(())
    }
    fn slot(&self, _: &Id) -> Option<u8> {
        Some(7)
    }
    async fn fetch(&self, _: &Assignment) -> Result<(), Trouble> {
        self.note("fetch");
        if self.broken("slow image") {
            sleep(Duration::from_secs(3600)).await;
        }
        if self.broken("image of 90 s") {
            sleep(Duration::from_secs(90)).await;
        }
        if self.broken("image") { Err(("ImageUnavailable", "no".into())) } else { Ok(()) }
    }
    async fn build(&self, a: &Arc<Assignment>, _: u8) -> Result<(), Trouble> {
        self.note("build");
        // Only `Arc<Fake>` can start the holder, and every test has just one.
        let me = ME.with(|m| m.borrow().clone().unwrap());
        me.holder(a);
        Ok(())
    }
    async fn hold(&self, _: &Id) -> Option<Held> {
        let h = self.0.lock().unwrap().holder.clone()?;
        let (to, mut from) = mpsc::channel(1);
        h.send(to).await.ok()?;
        from.recv().await
    }
    async fn take_apart(&self, _: &Id, _: Option<u8>, all: bool) -> Result<(), String> {
        self.0.lock().unwrap().holder = None;
        if self.broken("unmount") {
            return Err("still mounted".into());
        }
        self.note(if all { "take apart all" } else { "take apart" });
        Ok(())
    }
    async fn forget(&self, _: &CopyState, _: Option<u8>) {
        self.note("forget");
        self.0.lock().unwrap().forgotten = true;
    }
    async fn traffic(&self, _: &Id, ready: Option<bool>) {
        let now = format!("traffic {ready:?}");
        let mut m = self.0.lock().unwrap();
        if m.log.iter().rfind(|l| l.starts_with("traffic")) != Some(&now) {
            m.log.push(now);
        }
    }
    async fn probe(&self, _: &Assignment, c: &Container, _: &Probe, _: Duration) -> Result<(), String> {
        if self.0.lock().unwrap().sick.contains(&c.name) { Err("sick".into()) } else { Ok(()) }
    }
    fn machine_is_short(&self) -> bool {
        self.broken("pressure")
    }
    fn last_output(&self, _: &Id, _: &str) -> String {
        "last words".into()
    }
    fn report(&self, s: CopyState) {
        self.0.lock().unwrap().reports.push(s);
    }
    fn address(&self, _: &Assignment, slot: u8) -> Ipv4Addr {
        Ipv4Addr::new(100, 64, 0, slot)
    }
    fn now(&self) -> u64 {
        1 + self.1.elapsed().as_millis() as u64
    }
}
thread_local!(static ME: std::cell::RefCell<Option<Arc<Fake>>> = const { std::cell::RefCell::new(None) });

fn machine() -> Arc<Fake> {
    let f = Fake::new();
    ME.with(|m| *m.borrow_mut() = Some(f.clone()));
    f
}
fn check() -> Option<Check> {
    let probe = Probe::Tcp { port: 1 };
    Some(Check { probe, every_ms: 1000, timeout_ms: 1000, failures: 3, within_ms: 60_000 })
}
fn one() -> Assignment {
    let mut c = container("main", Role::Main, &[]);
    (c.started, c.ready) = (check(), check());
    assignment(1, vec![c])
}
fn job() -> Assignment {
    Assignment { restart: Restart::Never { deadline_seconds: 0 }, ..one() }
}
fn running() -> Kept {
    let started = BTreeMap::from([("main".to_owned(), 1)]);
    Kept { step: Step::Running, slot: Some(7), ready: true, started, job: None, restarts: 0 }
}
fn place(log: &[String], what: &str) -> usize {
    log.iter().position(|l| l == what).unwrap_or_else(|| panic!("no `{what}` in {log:?}"))
}

#[tokio::test(start_paused = true)]
async fn starts_in_order_and_stops_in_reverse() {
    let f = machine();
    f.0.lock().unwrap().ends.insert("setup".into(), 0);
    let mut proxy = container("proxy", Role::Sidecar, &[]);
    proxy.started = check();
    let setup = container("setup", Role::Setup, &["proxy"]);
    let a = assignment(1, vec![one().containers.remove(0), proxy, setup]);
    let to = f.start(a, Kept::default());
    f.until("ready", |s| s.ready).await;
    to.send(Msg::Stop).await.unwrap();
    f.until("gone", |s| s.phase == Phase::Gone).await;
    let l = f.log();
    let order =
        ["fetch", "build", "start proxy", "start setup", "start main", "traffic Some(true)", "traffic None"];
    let end = ["signal main", "signal proxy", "take apart all", "forget"];
    let at: Vec<usize> = order.iter().chain(&end).map(|w| place(&l, w)).collect();
    assert!(at.is_sorted(), "{l:?}");
    use Phase::*;
    assert_eq!(f.phases(), [Waiting, Starting, Running, Leaving, Gone]);
}
/// Whoever copies a disk has to know whether the program on it had ended by itself.
#[tokio::test(start_paused = true)]
async fn a_program_that_had_to_be_killed_is_told_from_one_that_ended() {
    for (deaf, code) in [(false, 0), (true, 137)] {
        let f = machine();
        let to = f.start(one(), Kept::default());
        f.until("ready", |s| s.ready).await;
        if deaf {
            f.0.lock().unwrap().broken.insert("signal");
        }
        to.send(Msg::Stop).await.unwrap();
        f.until("gone", |s| s.phase == Phase::Gone).await;
        assert_eq!(f.last().exit_code, Some(code), "deaf: {deaf}");
    }
    let f = machine();
    let to = f.start(one(), Kept::default());
    f.until("ready", |s| s.ready).await;
    to.send(Msg::Stop).await.unwrap();
    f.0.lock().unwrap().holder = None;
    f.until("gone", |s| s.phase == Phase::Gone).await;
    assert_eq!(f.last().exit_code, Some(137), "nobody saw the end");
}
/// Connections on their way arrive before the program closes its door. A copy that never served does
/// not wait.
#[tokio::test(start_paused = true)]
async fn the_signal_waits_for_what_is_on_its_way() {
    for (sick, least, most) in [(false, SETTLE, SETTLE * 2), (true, Duration::ZERO, SETTLE / 2)] {
        let f = machine();
        if sick {
            f.0.lock().unwrap().sick.insert("main".into());
        }
        let to = f.start(one(), Kept::default());
        f.until("there", |s| s.phase == Phase::Running || sick && s.phase == Phase::Starting).await;
        f.until("ready", |s| s.ready || sick).await;
        sleep(Duration::from_secs(5)).await;
        to.send(Msg::Stop).await.unwrap();
        while !f.log().iter().any(|l| l == "traffic None") {
            sleep(Duration::from_millis(5)).await;
        }
        let since = Instant::now();
        while !f.log().iter().any(|l| l == "signal main") {
            sleep(Duration::from_millis(5)).await;
        }
        assert!((least..most).contains(&since.elapsed()), "sick {sick}: {:?}", since.elapsed());
    }
}
#[tokio::test(start_paused = true)]
async fn gone_only_when_nothing_is_left() {
    let f = machine();
    let to = f.start(one(), Kept::default());
    f.until("ready", |s| s.ready).await;
    f.0.lock().unwrap().broken.insert("unmount");
    to.send(Msg::Stop).await.unwrap();
    f.until("busy", |s| s.reason == "StillBusy").await;
    sleep(Duration::from_secs(600)).await;
    assert_eq!(f.last().phase, Phase::Leaving);
    assert!(!f.0.lock().unwrap().forgotten);
    f.0.lock().unwrap().broken.clear();
    f.until("gone", |s| s.phase == Phase::Gone).await;
}
#[tokio::test(start_paused = true)]
async fn recovers_from_every_state_on_disk() {
    // The agent was killed at any moment. (step on disk, does a holder run, what must happen)
    for (step, holder) in [
        (Step::Prepare, false),
        (Step::Prepare, true),
        (Step::Running, true),
        (Step::Running, false),
        (Step::Stopping, true),
        (Step::Stopping, false),
    ] {
        let f = machine();
        if holder {
            f.holder(&one());
            let h = f.hold(&one().copy).await.unwrap();
            h.orders.send(Order::Start("main".into())).await.unwrap();
            sleep(Duration::from_millis(100)).await;
        }
        let kept = Kept { step, ..running() };
        let _to = f.start(one(), kept);
        if step == Step::Stopping {
            f.until("gone", |s| s.phase == Phase::Gone).await;
            assert!(!f.log().contains(&"build".to_owned()));
            assert_eq!(f.log().contains(&"signal main".to_owned()), holder);
        } else {
            f.until("ready", |s| s.ready).await;
            let takes_over = holder;
            assert_eq!(f.log().contains(&"build".to_owned()), !takes_over, "{step:?} {holder}");
            assert_eq!(f.log().iter().filter(|l| *l == "start main").count(), 1, "{step:?} {holder}");
        }
    }
}
#[tokio::test(start_paused = true)]
async fn an_agent_that_ended_before_the_first_ready_is_followed_by_one_that_says_it() {
    let m = machine();
    m.holder(&one());
    let _to = m.start(one(), Kept { ready: false, ..running() });
    m.until("ready", |s| s.ready).await;
}
#[tokio::test(start_paused = true)]
async fn a_restart_of_the_agent_keeps_readiness() {
    let f = machine();
    f.holder(&one());
    let h = f.hold(&one().copy).await.unwrap();
    h.orders.send(Order::Start("main".into())).await.unwrap();
    sleep(Duration::from_millis(100)).await;
    let _to = f.start(one(), running());
    sleep(Duration::from_secs(5)).await;
    assert!(f.0.lock().unwrap().reports.iter().all(|r| r.ready && r.phase == Phase::Running));
    assert!(!f.log().contains(&"traffic Some(false)".to_owned()));
}
#[tokio::test(start_paused = true)]
async fn crashes_are_restarted_and_five_build_it_again() {
    let f = machine();
    f.0.lock().unwrap().ends.insert("main".into(), 3);
    let _to = f.start(one(), Kept::default());
    f.until("crashed", |s| s.reason == "Crashed").await;
    let s = f.last();
    assert_eq!((s.exit_code, s.last_output.as_str(), s.ready), (Some(3), "last words", false));
    f.until("many", |s| s.restarts >= 6).await;
    assert!(f.log().iter().filter(|l| *l == "build").count() >= 2);
    assert!(f.log().contains(&"take apart all".to_owned()), "with empty scratch space");
    f.0.lock().unwrap().ends.clear();
    f.until("well again", |s| s.ready && s.reason.is_empty()).await;
}
#[tokio::test(start_paused = true)]
async fn a_copy_comes_back_after_its_holder_died() {
    let f = machine();
    let _to = f.start(one(), Kept::default());
    f.until("ready", |s| s.ready).await;
    f.0.lock().unwrap().holder = None;
    f.until("ready again", |s| s.ready && s.restarts == 1).await;
    assert!(f.0.lock().unwrap().reports.iter().any(|r| r.reason == "HolderDied" && !r.ready));
    assert!(!f.0.lock().unwrap().forgotten);
}
#[tokio::test(start_paused = true)]
async fn checks_change_readiness_and_only_stuck_restarts() {
    let f = machine();
    let mut a = one();
    a.containers[0].stuck = None;
    let _to = f.start(a, Kept::default());
    f.until("ready", |s| s.ready).await;
    f.0.lock().unwrap().sick.insert("main".into());
    f.until("not ready", |s| !s.ready).await;
    assert_eq!((f.last().phase, f.last().reason.as_str()), (Phase::Running, "CheckFailed"));
    sleep(Duration::from_secs(600)).await;
    assert_eq!(f.last().restarts, 0);
    f.0.lock().unwrap().sick.clear();
    f.until("ready again", |s| s.ready).await;

    for short in [true, false] {
        let f = machine();
        let mut a = one();
        a.containers[0].stuck = check();
        let _to = f.start(a, Kept::default());
        f.until("ready", |s| s.ready).await;
        if short {
            f.0.lock().unwrap().broken.insert("pressure");
        }
        f.0.lock().unwrap().sick.insert("main".into());
        sleep(Duration::from_secs(30)).await;
        assert_eq!(f.log().iter().filter(|l| *l == "start main").count(), if short { 1 } else { 2 });
    }
}
#[tokio::test(start_paused = true)]
async fn a_job_never_runs_twice() {
    // Ends by itself.
    let f = machine();
    f.0.lock().unwrap().ends.insert("main".into(), 4);
    let to = f.start(job(), Kept::default());
    f.until("finished", |s| s.phase == Phase::Finished).await;
    assert_eq!((f.last().exit_code, f.last().reason.as_str()), (Some(4), "Failed"));
    let disk = f.0.lock().unwrap().disk.clone();
    assert_eq!(disk.step, Step::Finished);
    sleep(Duration::from_secs(3600)).await;
    assert_eq!(f.last().phase, Phase::Finished, "it stays until somebody has seen it");
    to.send(Msg::Stop).await.unwrap();
    f.until("gone", |s| s.phase == Phase::Gone).await;
    // The agent starts again and finds what was written down.
    let f = machine();
    let _to = f.start(job(), disk);
    f.until("finished", |s| s.phase == Phase::Finished).await;
    assert_eq!(f.last().exit_code, Some(4));
    // It ran, and neither a holder nor a result is there, as after a power cut.
    let f2 = machine();
    let _to = f2.start(job(), running());
    f2.until("finished", |s| s.phase == Phase::Finished).await;
    assert_eq!((f2.last().exit_code, f2.last().reason.as_str()), (None, "Interrupted"));
    for f in [f, f2] {
        assert!(!f.log().iter().any(|l| l == "build" || l == "start main"), "{:?}", f.log());
    }
    // A result that the holder wrote down is kept.
    let f = machine();
    let end = Some(JobEnd { exit: Some(0), reason: "Completed".into() });
    let _to = f.start(job(), Kept { step: Step::Finished, job: end, ..running() });
    f.until("finished", |s| s.phase == Phase::Finished).await;
    assert_eq!((f.last().exit_code, f.last().reason.as_str()), (Some(0), "Completed"));
}
#[tokio::test(start_paused = true)]
async fn trouble_is_tried_again_and_a_stop_ends_a_long_fetch() {
    let f = machine();
    f.0.lock().unwrap().broken.insert("image");
    let to = f.start(one(), Kept::default());
    f.until("waits", |s| s.reason == "ImageUnavailable").await;
    sleep(Duration::from_secs(1800)).await;
    let tries = f.log().iter().filter(|l| *l == "fetch").count();
    assert!((25..45).contains(&tries), "{tries}");
    f.0.lock().unwrap().broken.clear();
    to.send(Msg::Wake).await.unwrap();
    f.until("ready", |s| s.ready).await;

    let f = machine();
    f.0.lock().unwrap().broken.insert("slow image");
    let to = f.start(one(), Kept::default());
    f.until("starting", |s| s.phase == Phase::Starting).await;
    sleep(Duration::from_secs(5)).await;
    let begin = Instant::now();
    to.send(Msg::Stop).await.unwrap();
    f.until("gone", |s| s.phase == Phase::Gone).await;
    assert!(begin.elapsed() < Duration::from_secs(1));
    assert!(!f.log().contains(&"build".to_owned()));
}
#[tokio::test(start_paused = true)]
async fn dangerous_wishes_are_refused() {
    let f = machine();
    let mut a = one();
    a.containers[0].relax = vec!["host-network".into()];
    let _to = f.start(a, Kept::default());
    f.until("refused", |s| s.reason == "AssignmentInvalid").await;
    assert!(!f.log().contains(&"build".to_owned()));
}

/// In a busy cell every worker is woken more often than a large image takes to come.
/// Found with 200 faults on machines: OpenBao was not ready for a second after a start, seven tries were woken
/// by news in that second, and the eighth came a minute later.
#[tokio::test(start_paused = true)]
async fn news_do_not_make_the_next_try_late() {
    let f = machine();
    f.0.lock().unwrap().broken.insert("image");
    let to = f.start(one(), Kept::default());
    f.until("waits", |s| s.reason == "ImageUnavailable").await;
    for _ in 0..10 {
        sleep(Duration::from_millis(50)).await;
        to.send(Msg::Wake).await.unwrap();
    }
    sleep(Duration::from_millis(50)).await;
    f.0.lock().unwrap().broken.clear();
    let begin = Instant::now();
    f.until("ready", |s| s.ready).await;
    assert!(begin.elapsed() < Duration::from_secs(4), "{:?}", begin.elapsed());
}
#[tokio::test(start_paused = true)]
async fn news_do_not_begin_a_pull_again() {
    let f = machine();
    f.0.lock().unwrap().broken.insert("image of 90 s");
    let to = f.start(one(), Kept::default());
    for _ in 0..30 {
        sleep(Duration::from_secs(20)).await;
        to.send(Msg::Wake).await.unwrap();
    }
    assert!(f.last().ready, "{:?}", f.log());
    assert_eq!(f.log().iter().filter(|l| *l == "fetch").count(), 1);
    // Another image is another matter, and so is the order to stop.
    let f = machine();
    f.0.lock().unwrap().broken.insert("slow image");
    let to = f.start(one(), Kept::default());
    sleep(Duration::from_secs(5)).await;
    let mut other = Assignment { revision: 9, ..one() };
    other.containers[0].image = other.containers[0].image.replace("@", "2@");
    to.send(Msg::Assign(Arc::new(other))).await.unwrap();
    sleep(Duration::from_secs(5)).await;
    assert_eq!(f.log().iter().filter(|l| *l == "fetch").count(), 2);
    to.send(Msg::Stop).await.unwrap();
    f.until("gone", |s| s.phase == Phase::Gone).await;
}
#[tokio::test(start_paused = true)]
async fn a_job_starts_only_once_it_is_written_down() {
    let f = machine();
    f.0.lock().unwrap().broken.insert("full disk");
    let _to = f.start(job(), Kept::default());
    f.until("told", |s| s.reason == "DiskProblem").await;
    sleep(Duration::from_secs(300)).await;
    assert!(!f.log().contains(&"start main".to_owned()), "{:?}", f.log());
    f.0.lock().unwrap().broken.clear();
    f.until("ready", |s| s.ready).await;
    assert_eq!(f.0.lock().unwrap().disk.step, Step::Running);
}

/// The machine was off, and somebody else may have this number by now.
#[tokio::test(start_paused = true)]
async fn a_numbered_copy_asks_after_a_restart_of_the_machine() {
    let numbered = || Assignment { name: Some("db-0".into()), ..one() };
    let begin = |a: Assignment, k: Kept| {
        let f = machine();
        let (to, inbox) = mpsc::channel(16);
        f.0.lock().unwrap().disk = k.clone();
        tokio::spawn(Worker::new(f.clone(), Arc::new(a), k, inbox).found().run());
        (f, to)
    };
    let quiet = |f: &Arc<Fake>| assert!(!f.log().iter().any(|l| l == "build"), "{:?}", f.log());
    let long = Duration::from_secs(100);
    // Told to stop: it never starts.
    let (f, to) = begin(numbered(), running());
    to.send(Msg::Wake).await.unwrap();
    sleep(long).await;
    quiet(&f);
    assert_eq!(f.last().reason, "AsksCore");
    to.send(Msg::Stop).await.unwrap();
    f.until("gone", |s| s.phase == Phase::Gone).await;
    quiet(&f);
    // Still wanted: at once.
    let (f, to) = begin(numbered(), running());
    to.send(Msg::Keep).await.unwrap();
    f.until("up", |s| s.phase == Phase::Running).await;
    assert!(f.1.elapsed() < Duration::from_secs(60), "{:?}", f.1.elapsed());
    // Nobody answers: two minutes later. The same for a job that had not begun.
    for a in [numbered(), job()] {
        let k = if a.name.is_some() { running() } else { Kept::default() };
        let (f, _to) = begin(a, k);
        sleep(long).await;
        quiet(&f);
        f.until("up", |s| s.phase == Phase::Running).await;
    }
    // Others may run twice, so they never wait.
    let (f, _to) = begin(one(), running());
    f.until("up", |s| s.phase == Phase::Running).await;
    assert!(f.1.elapsed() < Duration::from_secs(60));
}
