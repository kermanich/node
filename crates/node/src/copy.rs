//! The life of one copy: `prepare → running → stopping → gone`, never backwards. One worker per
//! copy. Everything that touches the machine is behind `Host`, so the order can be tested.
use crate::{
    bundle,
    checks::{self, Found},
};
use kermanich_hold::plan::{Order, State, Status};
use kermanich_model::Id;
use kermanich_proto::node::*;
use kermanich_proto::{node::TokenFile, secrets::VersionRef};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, sync::Arc, time::Duration};
use tokio::{
    sync::mpsc,
    task::AbortHandle,
    time::{Instant, sleep, sleep_until},
};

/// What is on disk about a copy, next to its assignment.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Kept {
    /// The only one without a default: a job whose step is unknown might run twice.
    pub step: Step,
    #[serde(default)]
    pub slot: Option<u8>,
    /// Last known result of the checks. It stays while nobody checks.
    #[serde(default)]
    pub ready: bool,
    /// Containers that passed `started`, with the number of that start.
    #[serde(default)]
    pub started: BTreeMap<String, u32>,
    #[serde(default)]
    pub job: Option<kermanich_hold::plan::JobEnd>,
    #[serde(default)]
    pub restarts: u32,
}
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Step {
    #[default]
    Prepare,
    Running,
    /// A job ended. Its programs and mounts are gone, its logs are here until `Stop`.
    Finished,
    Stopping,
    Gone,
}
/// Why something did not work: fixed code and sentence.
pub type Trouble = (&'static str, String);

#[derive(Clone, Debug)]
pub enum Msg {
    Assign(Arc<Assignment>),
    Stop,
    /// The machine is about to go down. It ends as with `Stop`, and nothing is written about it, so it starts again
    /// with the machine.
    Rest,
    /// The core still wants this copy here.
    Keep,
    /// Something changed that the copy may be waiting for.
    Wake,
}
/// Connection to a holder. `status` ends when the holder has gone.
pub struct Held {
    pub orders: mpsc::Sender<Order>,
    pub status: mpsc::Receiver<Status>,
}

pub trait Host: Send + Sync + 'static {
    /// Written to disk before this returns without an error.
    fn save(&self, copy: &Id, k: &Kept) -> impl Future<Output = Result<(), String>> + Send;
    fn slot(&self, copy: &Id) -> Option<u8>;
    /// Images and envelope. May take long and may be dropped at any point.
    fn fetch(&self, a: &Assignment) -> impl Future<Output = Result<(), Trouble>> + Send;
    /// Namespaces, volumes, files, holder. Runs to its end.
    fn build(&self, a: &Arc<Assignment>, slot: u8) -> impl Future<Output = Result<(), Trouble>> + Send;
    fn hold(&self, copy: &Id) -> impl Future<Output = Option<Held>> + Send;
    /// Kills, unmounts, and reads back that nothing is left. `all`: also scratch space.
    fn take_apart(
        &self,
        copy: &Id,
        slot: Option<u8>,
        all: bool,
    ) -> impl Future<Output = Result<(), String>> + Send;
    /// Removes the copy's folder and remembers that it has gone.
    fn forget(&self, s: &CopyState, slot: Option<u8>) -> impl Future<Output = ()> + Send;
    /// Changes the service rules, and returns when they are in force.
    fn traffic(&self, copy: &Id, ready: Option<bool>) -> impl Future<Output = ()> + Send;
    fn probe(
        &self,
        a: &Assignment,
        c: &Container,
        p: &Probe,
        limit: Duration,
    ) -> impl Future<Output = Result<(), String>> + Send;
    fn machine_is_short(&self) -> bool;
    fn last_output(&self, copy: &Id, container: &str) -> String;
    fn report(&self, s: CopyState);
    fn address(&self, a: &Assignment, slot: u8) -> std::net::Ipv4Addr;
    fn now(&self) -> u64;
}

const REBUILD_AFTER: u32 = 5;
/// How long a copy that may run elsewhere by now waits for a word of the core after a restart of the machine.
/// Long enough for members that start at the same time, for example after a power cut of the whole site.
const ASK: Duration = Duration::from_secs(120);

/// What `fetch` depends on.
fn needs(a: &Assignment) -> (Vec<&String>, &[VersionRef], bool, &[Login], &[TokenFile]) {
    (a.containers.iter().map(|c| &c.image).collect(), &a.secrets, a.certificate, &a.logins, &a.tokens)
}

pub struct Worker<H> {
    h: Arc<H>,
    a: Arc<Assignment>,
    k: Kept,
    inbox: mpsc::Receiver<Msg>,
    said: CopyState,
    /// Restarts counted by holders that have gone.
    earlier: u32,
    /// It was here before this agent. While the machine was off, somebody may have proven that, and
    /// another machine may have its number or its work.
    found: bool,
    rests: bool,
}
enum Next {
    Stop(Option<Held>),
    /// Build it again, possibly with empty scratch space, after a pause.
    Again {
        fresh: bool,
        pause: Duration,
    },
    Finished,
}

impl<H: Host> Worker<H> {
    pub fn new(h: Arc<H>, a: Arc<Assignment>, k: Kept, inbox: mpsc::Receiver<Msg>) -> Worker<H> {
        let said = CopyState {
            copy: a.copy.clone(),
            revision: a.revision,
            phase: Phase::Waiting,
            ready: false,
            address: None,
            restarts: k.restarts,
            exit_code: None,
            reason: String::new(),
            text: String::new(),
            last_output: String::new(),
            at: 0,
        };
        Worker { h, a, earlier: k.restarts, k, inbox, said, found: false, rests: false }
    }
    pub fn found(self) -> Worker<H> {
        Worker { found: true, ..self }
    }
    /// Numbered copies, and jobs that have not begun: two of them at once may do harm. True when it has to stop.
    /// Without an answer it starts, because what a machine was told to run it runs also without the core.
    async fn ask(&mut self) -> bool {
        let alone =
            self.a.name.is_some() || self.a.restart != Restart::Always && self.k.step == Step::Prepare;
        if !alone {
            return false;
        }
        self.say(
            Phase::Waiting,
            "AsksCore",
            "the machine started again, and this copy may be elsewhere by now",
        );
        let (until, revision) = (Instant::now() + ASK, self.a.revision);
        loop {
            tokio::select! {
                () = sleep_until(until) => return false,
                m = self.inbox.recv() => {
                    let (keep, closed) = (matches!(m, Some(Msg::Keep)), m.is_none());
                    if self.told_to_stop(m) {
                        return true;
                    }
                    if keep || self.a.revision > revision {
                        return false;
                    }
                    if closed {
                        std::future::pending::<()>().await;
                    }
                }
            }
        }
    }
    fn say(&mut self, phase: Phase, reason: &str, text: &str) {
        let mut s = self.said.clone();
        (s.phase, s.reason, s.text, s.revision) = (phase, reason.into(), text.into(), self.a.revision);
        s.address = self.k.slot.map(|n| self.h.address(&self.a, n));
        s.ready = phase == Phase::Running && self.k.ready;
        s.restarts = self.k.restarts;
        if s != self.said || s.at == 0 {
            s.at = self.h.now();
            self.said = s.clone();
            self.h.report(s);
        }
    }
    async fn step(&mut self, s: Step) {
        // Whoever only rests is not stopping.
        if s > self.k.step && !(self.rests && s == Step::Stopping) {
            self.k.step = s;
            self.save().await;
        }
    }
    async fn save(&self) {
        let _ = self.h.save(&self.a.copy, &self.k).await;
    }
    /// Takes in everything that has arrived. True when the copy has to stop, or to rest: see `rests`.
    fn told_to_stop(&mut self, m: Option<Msg>) -> bool {
        let mut next = m;
        loop {
            match next {
                Some(Msg::Assign(a)) if a.revision > self.a.revision => self.a = a,
                Some(Msg::Stop) => {
                    self.rests = false;
                    return true;
                }
                Some(Msg::Rest) if self.k.step < Step::Finished => {
                    self.rests = true;
                    return true;
                }
                _ => {}
            }
            match self.inbox.try_recv() {
                Ok(m) => next = Some(m),
                Err(_) => return false,
            }
        }
    }

    pub async fn run(mut self) {
        let copy = self.a.copy.clone();
        let mut held = self.h.hold(&copy).await;
        let mut fresh = false;
        let mut failures = 0u32;
        if self.k.step == Step::Running && held.is_some() {
            self.say(Phase::Running, "", "");
        } else if self.k.step < Step::Finished {
            self.say(Phase::Waiting, "", "");
        }
        if self.found && held.is_none() && self.k.step < Step::Finished && self.ask().await {
            self.step(Step::Stopping).await;
        }
        loop {
            if self.k.step >= Step::Stopping {
                return self.stop(held).await;
            }
            if self.k.step == Step::Finished {
                return self.finished().await;
            }
            if self.rests {
                self.rest(held.take()).await;
                continue;
            }
            let h = match held.take() {
                Some(h) => h,
                None if self.k.step == Step::Running && self.a.restart != Restart::Always => {
                    // Nobody saw how the job ended, and running it twice may do harm.
                    let reason = "Interrupted".into();
                    self.k.job.get_or_insert(kermanich_hold::plan::JobEnd { exit: None, reason });
                    self.step(Step::Finished).await;
                    continue;
                }
                None => match self.prepare(fresh).await {
                    Ok(Some(h)) => {
                        (failures, fresh) = (0, false);
                        h
                    }
                    Ok(None) => {
                        self.step(Step::Stopping).await;
                        continue;
                    }
                    Err((reason, text)) => {
                        self.say(Phase::Waiting, reason, &text);
                        let (pause, begin) =
                            (Duration::from_secs(1 << failures.min(6)).min(MINUTE), Instant::now());
                        if self.pause(pause, true).await {
                            self.step(Step::Stopping).await;
                        }
                        // Only a wait that was not cut short makes the next one longer. After a start of the
                        // machine news come many times a second, and they must not use up all the short ones.
                        if begin.elapsed() >= pause {
                            failures += 1;
                        }
                        continue;
                    }
                },
            };
            match self.supervise(h).await {
                Next::Stop(h) => {
                    self.step(Step::Stopping).await;
                    held = h;
                }
                Next::Finished => {}
                Next::Again { fresh: f, pause } => {
                    self.earlier = self.k.restarts + 1;
                    self.k.restarts = self.earlier;
                    self.k.started.clear();
                    self.not_ready().await;
                    self.save().await;
                    fresh = f;
                    if self.pause(pause, false).await {
                        self.step(Step::Stopping).await;
                    }
                }
            }
        }
    }
    /// Waits, and returns true when the copy has to stop. `wake`: news ends the wait early.
    async fn pause(&mut self, d: Duration, wake: bool) -> bool {
        let until = Instant::now() + d;
        loop {
            tokio::select! {
                () = sleep_until(until) => return self.told_to_stop(None),
                m = self.inbox.recv() => {
                    let closed = m.is_none();
                    let woken = wake && !matches!(m, Some(Msg::Stop | Msg::Rest));
                    if self.told_to_stop(m) {
                        return true;
                    }
                    if closed {
                        std::future::pending::<()>().await;
                    }
                    if woken {
                        return false;
                    }
                }
            }
        }
    }

    /// Builds the copy from what is on disk. `None`: told to stop meanwhile.
    async fn prepare(&mut self, fresh: bool) -> Result<Option<Held>, Trouble> {
        bundle::refuse(&self.a).map_err(|e| ("AssignmentInvalid", e))?;
        let copy = self.a.copy.clone();
        self.h.take_apart(&copy, self.k.slot, fresh).await.map_err(|e| ("StillBusy", e))?;
        if self.k.slot.is_none() {
            self.k.slot = self.h.slot(&copy);
            self.save().await;
        }
        let slot = self.k.slot.ok_or(("NoAddress", "every address of this node is in use".to_owned()))?;
        self.say(Phase::Starting, "", "");
        'fetch: loop {
            let (h, a) = (self.h.clone(), self.a.clone());
            let mut fetch = std::pin::pin!(h.fetch(&a));
            loop {
                tokio::select! {
                    r = &mut fetch => {
                        r?;
                        break 'fetch;
                    }
                    m = self.inbox.recv() => {
                        let closed = m.is_none();
                        if self.told_to_stop(m) {
                            return Ok(None);
                        }
                        // Only other needs begin again. News come all the time in a busy cell, and an
                        // image that takes longer than the pause between them would never arrive.
                        if needs(&a) != needs(&self.a) {
                            continue 'fetch;
                        }
                        if closed {
                            std::future::pending::<()>().await;
                        }
                    }
                }
            }
        }
        self.k.started.clear();
        self.h.build(&self.a, slot).await?;
        if self.k.step < Step::Running {
            self.k.step = Step::Running;
            if let Err(e) = self.h.save(&copy, &self.k).await
                && self.a.restart != Restart::Always
            {
                // Without this note it would run a second time after a power cut. Nothing has started yet.
                self.k.step = Step::Prepare;
                return Err(("DiskProblem", format!("cannot write down that it runs: {e}")));
            }
        }
        for _ in 0..100 {
            if let Some(h) = self.h.hold(&copy).await {
                return Ok(Some(h));
            }
            sleep(Duration::from_millis(50)).await;
        }
        Err(("StartProblem", "the holder did not come up".into()))
    }
    async fn not_ready(&mut self) {
        if self.k.ready {
            self.k.ready = false;
            self.save().await;
        }
        self.h.traffic(&self.a.copy, Some(false)).await;
    }

    /// Starts containers in order, runs checks, and follows what the holder reports.
    async fn supervise(&mut self, mut held: Held) -> Next {
        let copy = self.a.copy.clone();
        let (found_to, mut found) = mpsc::channel(32);
        let mut watches = Watches(BTreeMap::new());
        let mut ready: BTreeMap<String, bool> = BTreeMap::new();
        let mut status = Status::default();
        let mut trouble: (String, String) = Default::default();
        let mut stuck: BTreeMap<String, (u32, Instant)> = BTreeMap::new();
        let begin = Instant::now();
        loop {
            let a = self.a.clone();
            // Job over, or the holder gave up.
            if status.ended {
                if a.restart == Restart::Always {
                    return Next::Again { fresh: false, pause: Duration::from_secs(1) };
                }
                self.k.job = status.job.clone();
                self.not_ready().await;
                self.step(Step::Finished).await;
                return Next::Finished;
            }
            let mut starts = 0;
            for (i, c) in a.containers.iter().enumerate() {
                let Some(one) = status.containers.iter().find(|o| o.name == c.name) else { continue };
                starts += one.starts.saturating_sub(1);
                match one.state {
                    State::Running if c.role != Role::Setup => {
                        let known = self.k.started.get(&c.name) == Some(&one.starts);
                        if watches.0.get(&c.name).is_none_or(|w| w.0 != one.starts) {
                            if known {
                                ready.entry(c.name.clone()).or_insert(self.k.ready);
                            } else {
                                ready.remove(&c.name);
                            }
                            let was = ready.get(&c.name) == Some(&true);
                            let w = checks::watch(self.h.clone(), a.clone(), i, known, was, found_to.clone());
                            watches.put(&c.name, one.starts, tokio::spawn(w).abort_handle());
                        }
                    }
                    State::Idle => {
                        let up = |n: &String| {
                            let role = a.containers.iter().find(|c| c.name == *n).map(|c| c.role);
                            let o = status.containers.iter().find(|o| o.name == *n);
                            o.is_some_and(|o| match role {
                                Some(Role::Setup) => o.state == State::Done && o.exit == Some(0),
                                _ => self.k.started.get(n) == Some(&o.starts),
                            })
                        };
                        if bundle::needs(&a, i).iter().all(up) && !status.stopping {
                            let _ = held.orders.send(Order::Start(c.name.clone())).await;
                        }
                    }
                    _ => {
                        watches.0.remove(&c.name);
                        ready.remove(&c.name);
                    }
                }
            }
            self.k.restarts = self.earlier + starts;
            let mut lasting = a.containers.iter().filter(|c| c.role != Role::Setup);
            let all_ready =
                !status.containers.is_empty() && lasting.clone().all(|c| ready.get(&c.name) == Some(&true));
            if all_ready != self.k.ready && !status.containers.is_empty() {
                self.k.ready = all_ready;
                self.save().await;
            }
            if !status.containers.is_empty() {
                self.h.traffic(&copy, Some(all_ready)).await;
            }
            if all_ready {
                trouble = Default::default();
            }
            let up = self.k.ready || lasting.all(|c| self.k.started.contains_key(&c.name));
            let phase = if up { Phase::Running } else { Phase::Starting };
            if !status.containers.is_empty() {
                self.say(phase, &trouble.0.clone(), &trouble.1.clone());
            }
            if a.restart == Restart::Always
                && status.containers.iter().any(|c| c.crashes >= REBUILD_AFTER && c.state == State::Waiting)
            {
                // The second time in a row it waits longer.
                let pause = if begin.elapsed() < MINUTE { MINUTE / 2 } else { MINUTE };
                let mut rest = held_status(&mut held.status);
                self.end(&held, &mut rest).await;
                return Next::Again { fresh: true, pause };
            }

            tokio::select! {
                s = held.status.recv() => match s {
                    Some(s) => {
                        if let Some(t) = self.explain(&status, &s) {
                            trouble = t;
                        }
                        status = s;
                    }
                    None => {
                        self.said.exit_code = Some(KILLED);
                        if a.restart == Restart::Always {
                            let text = "the holder of this copy ended, so the copy starts again";
                            self.say(Phase::Starting, "HolderDied", text);
                        }
                        return Next::Again { fresh: false, pause: Duration::ZERO };
                    }
                },
                Some((name, f)) = found.recv() => match f {
                    Found::Started => {
                        let n = status.containers.iter().find(|o| o.name == name).map_or(0, |o| o.starts);
                        self.k.started.insert(name, n);
                        self.save().await;
                    }
                    Found::Ready(r, why) => {
                        if !r {
                            trouble = ("CheckFailed".into(), format!("`{name}` is not ready: {why}"));
                        }
                        ready.insert(name, r);
                    }
                    Found::NeverStarted(why) => {
                        trouble = ("CheckFailed".into(), format!("`{name}` did not start in time: {why}"));
                        let _ = held.orders.send(Order::Restart(name)).await;
                    }
                    Found::Stuck(why) => {
                        // After one such restart the next may come after 5, 10, then 20 minutes.
                        let now = Instant::now();
                        let (n, next) = stuck.get(&name).copied().unwrap_or((0, now));
                        if now >= next {
                            trouble = ("CheckFailed".into(), format!("`{name}` was stuck and is restarted: {why}"));
                            stuck.insert(name.clone(), (n + 1, now + MINUTE * (5 << n.min(2))));
                            let _ = held.orders.send(Order::Restart(name)).await;
                        }
                    }
                },
                m = self.inbox.recv() => {
                    let closed = m.is_none();
                    if self.told_to_stop(m) {
                        return Next::Stop(Some(held));
                    }
                    if closed {
                        std::future::pending::<()>().await;
                    }
                }
            }
        }
    }
    /// Reason and sentence for a container that has just ended badly.
    fn explain(&mut self, old: &Status, new: &Status) -> Option<(String, String)> {
        let was = |n: &str| old.containers.iter().find(|o| o.name == n).map_or(0, |o| o.crashes);
        let c = new.containers.iter().find(|c| c.crashes > was(&c.name))?;
        let main = self.a.containers.iter().any(|m| m.name == c.name && m.role == Role::Main);
        if main {
            self.said.exit_code = c.exit;
        }
        self.said.last_output = self.h.last_output(&self.a.copy, &c.name);
        let name = &c.name;
        let exit = c.exit.unwrap_or(0);
        Some(if c.out_of_memory {
            ("OutOfMemory".into(), format!("`{name}` used more memory than its limit"))
        } else if !c.error.is_empty() {
            ("CannotStart".into(), format!("`{name}` cannot start: {}", c.error))
        } else {
            ("Crashed".into(), format!("`{name}` ended with code {exit}"))
        })
    }

    /// Orders the end and waits for it. The holder keeps the times, also without us. The exit code is that of the main
    /// container, or 137 if any of them had to be killed: what it wrote is then as after a power cut.
    async fn end(&mut self, held: &Held, status: &mut mpsc::Receiver<Status>) {
        // If its holder is dead, nobody knows how it ended.
        self.said.exit_code = Some(KILLED);
        let grace_ms = u64::from(self.a.grace_seconds) * 1000;
        if held.orders.send(Order::Stop { grace_ms }).await.is_err() {
            return;
        }
        while let Some(s) = status.recv().await {
            if s.ended {
                let _ = held.orders.send(Order::Quit).await;
                let main = |n: &str| self.a.containers.iter().any(|c| c.name == n && c.role == Role::Main);
                let killed = s.containers.iter().any(|c| c.exit == Some(KILLED));
                let of_main = s.containers.iter().find(|c| main(&c.name)).and_then(|c| c.exit);
                if !killed {
                    self.said.exit_code = of_main;
                }
                return;
            }
        }
    }
    /// Ends the programs and keeps everything else, until the machine starts again or the core says `Stop`.
    async fn rest(&mut self, held: Option<Held>) {
        let served = std::mem::take(&mut self.k.ready);
        self.h.traffic(&self.a.copy.clone(), Some(false)).await;
        if let Some(mut h) = held {
            self.say(Phase::Leaving, "", "the UPS is nearly empty");
            if served {
                sleep(SETTLE).await;
            }
            let mut status = held_status(&mut h.status);
            self.end(&h, &mut status).await;
        }
        self.say(
            Phase::Waiting,
            crate::ups::RESTS,
            "it starts again with the machine, because the UPS is nearly empty",
        );
        while self.rests {
            match self.inbox.recv().await {
                Some(Msg::Assign(a)) if a.revision > self.a.revision => self.a = a,
                Some(Msg::Stop) => self.rests = false,
                Some(_) => {}
                None => std::future::pending().await,
            }
        }
        self.step(Step::Stopping).await;
    }
    /// Report, leave the service rules, signal, kill, and only then "gone".
    async fn stop(&mut self, held: Option<Held>) {
        let copy = self.a.copy.clone();
        let served = std::mem::take(&mut self.k.ready) && !matches!(self.a.restart, Restart::Never { .. });
        self.say(Phase::Leaving, "", "");
        self.h.traffic(&copy, None).await;
        if served {
            // What was on its way when the lists changed still has to arrive.
            sleep(SETTLE).await;
        }
        if let Some(mut h) = held {
            let mut status = held_status(&mut h.status);
            self.end(&h, &mut status).await;
        }
        self.gone().await;
    }
    async fn gone(&mut self) {
        let copy = self.a.copy.clone();
        while let Err(e) = self.h.take_apart(&copy, self.k.slot, true).await {
            self.say(Phase::Leaving, "StillBusy", &e);
            sleep(Duration::from_secs(1)).await;
        }
        self.k.step = Step::Gone;
        self.say(Phase::Gone, "", "");
        self.h.forget(&self.said, self.k.slot).await;
    }
    /// A job that ended keeps its logs and its result until the core says `Stop`.
    async fn finished(&mut self) {
        let copy = self.a.copy.clone();
        while let Err(e) = self.h.take_apart(&copy, self.k.slot, true).await {
            self.say(Phase::Leaving, "StillBusy", &e);
            if self.pause(Duration::from_secs(1), false).await {
                self.step(Step::Stopping).await;
                return self.gone().await;
            }
        }
        let job = self
            .k
            .job
            .clone()
            .unwrap_or(kermanich_hold::plan::JobEnd { exit: None, reason: "Interrupted".into() });
        self.said.exit_code = job.exit;
        if job.exit != Some(0)
            && let Some(m) = self.a.containers.iter().find(|c| c.role == Role::Main)
        {
            self.said.last_output = self.h.last_output(&copy, &m.name);
        }
        let text = match job.exit {
            Some(n) => format!("the job ended with code {n}"),
            None if job.reason == "DeadlineExceeded" => "the job ran longer than it may".into(),
            None => "nobody saw how the job ended".into(),
        };
        self.say(Phase::Finished, &job.reason, &text);
        while !self.pause(MINUTE, false).await {}
        self.step(Step::Stopping).await;
        self.gone().await;
    }
}
/// Between "nobody sends anything new" and the signal to end. A program that is told to end closes its
/// door at once, also to connections that the kernel has accepted and it has not seen yet.
const SETTLE: Duration = Duration::from_millis(500);
const MINUTE: Duration = Duration::from_secs(60);
/// 128 + SIGKILL.
const KILLED: i32 = 137;

/// Takes the receiver out, so that the rest of `Held` can still be used.
fn held_status(r: &mut mpsc::Receiver<Status>) -> mpsc::Receiver<Status> {
    std::mem::replace(r, mpsc::channel(1).1)
}

struct Watches(BTreeMap<String, Watch>);
struct Watch(u32, AbortHandle);
impl Watches {
    fn put(&mut self, name: &str, start: u32, h: AbortHandle) {
        self.0.insert(name.into(), Watch(start, h));
    }
}
impl Drop for Watch {
    fn drop(&mut self) {
        self.1.abort();
    }
}

#[cfg(test)]
#[path = "copy_tests.rs"]
mod tests;
