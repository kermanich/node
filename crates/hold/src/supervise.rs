//! Decides what to start, signal and kill. Pure: time comes in, actions go out.
use crate::plan::*;

pub const QUIET_MS: u64 = 600_000;
const SIDECAR_GRACE_MS: u64 = 10_000;

#[derive(Clone, Debug, PartialEq)]
pub enum Act {
    Launch(usize),
    Signal(usize, i32),
    Kill(usize),
}

struct Life {
    one: One,
    started_at: u64,
    next_start: Option<u64>,
    /// Killed on purpose: a restart that does not count as a crash.
    on_purpose: bool,
}
enum Stopping {
    No,
    /// Everything but sidecars has the signal and is killed at this time.
    Programs(u64),
    /// Sidecar with this index has the signal.
    Sidecar(usize, u64),
    Over,
}
pub struct Supervisor {
    plan: Plan,
    lives: Vec<Life>,
    stopping: Stopping,
    job: Option<JobEnd>,
    deadline: Option<u64>,
    acts: Vec<Act>,
}

impl Supervisor {
    pub fn new(plan: Plan, now: u64) -> Supervisor {
        let one = |i: &Item| One {
            name: i.name.clone(),
            state: State::Idle,
            starts: 0,
            crashes: 0,
            exit: None,
            out_of_memory: false,
            error: String::new(),
        };
        let lives = plan
            .containers
            .iter()
            .map(|i| Life { one: one(i), started_at: 0, next_start: None, on_purpose: false })
            .collect();
        let deadline = plan.job_seconds.filter(|s| *s > 0).map(|s| now + u64::from(s) * 1000);
        Supervisor { plan, lives, stopping: Stopping::No, job: None, deadline, acts: vec![] }
    }
    pub fn status(&self) -> Status {
        Status {
            containers: self.lives.iter().map(|l| l.one.clone()).collect(),
            stopping: !matches!(self.stopping, Stopping::No),
            ended: matches!(self.stopping, Stopping::Over),
            job: self.job.clone(),
        }
    }
    pub fn take(&mut self) -> Vec<Act> {
        std::mem::take(&mut self.acts)
    }
    fn index(&self, name: &str) -> Option<usize> {
        self.plan.containers.iter().position(|c| c.name == name)
    }
    fn running(&self, i: usize) -> bool {
        self.lives[i].one.state == State::Running
    }
    fn sidecar(&self, i: usize) -> bool {
        self.plan.containers[i].role == Role::Sidecar
    }
    fn launch(&mut self, i: usize, now: u64) {
        let l = &mut self.lives[i];
        l.one.state = State::Running;
        l.one.starts += 1;
        l.started_at = now;
        l.next_start = None;
        self.acts.push(Act::Launch(i));
    }

    /// False when the order makes no sense now.
    pub fn order(&mut self, o: &Order, now: u64) -> bool {
        match o {
            Order::Start(n) => match self.index(n) {
                Some(i) if matches!(self.stopping, Stopping::No) => {
                    if self.lives[i].one.state == State::Idle {
                        self.launch(i, now);
                    }
                    true
                }
                _ => false,
            },
            Order::Restart(n) => match self.index(n) {
                Some(i) if matches!(self.stopping, Stopping::No) && self.running(i) => {
                    self.lives[i].on_purpose = true;
                    self.acts.push(Act::Kill(i));
                    true
                }
                _ => false,
            },
            Order::Stop { grace_ms } => {
                self.stop(*grace_ms, now);
                true
            }
            Order::Quit => matches!(self.stopping, Stopping::Over),
        }
    }
    fn stop(&mut self, grace: u64, now: u64) {
        if !matches!(self.stopping, Stopping::No) {
            return;
        }
        for l in &mut self.lives {
            l.next_start = None;
            if l.one.state == State::Waiting {
                l.one.state = State::Done;
            }
        }
        self.stopping = Stopping::Programs(now + grace);
        for i in 0..self.lives.len() {
            if self.running(i) && !self.sidecar(i) {
                self.acts.push(Act::Signal(i, self.plan.containers[i].stop_signal));
            }
        }
        self.advance(now);
    }
    /// Moves the stop sequence on when the programs of a step have ended.
    fn advance(&mut self, now: u64) {
        let n = self.lives.len();
        match self.stopping {
            Stopping::Programs(_) if (0..n).any(|i| self.running(i) && !self.sidecar(i)) => {}
            Stopping::Sidecar(i, _) if self.running(i) => {}
            Stopping::Programs(_) | Stopping::Sidecar(..) => {
                self.stopping = match (0..n).rev().find(|i| self.running(*i)) {
                    Some(i) => {
                        self.acts.push(Act::Signal(i, self.plan.containers[i].stop_signal));
                        Stopping::Sidecar(i, now + SIDECAR_GRACE_MS)
                    }
                    None => Stopping::Over,
                }
            }
            Stopping::No | Stopping::Over => {}
        }
    }

    /// `exit` is 128 + signal for a killed program. `error` is why it could not even start.
    pub fn exited(&mut self, i: usize, exit: i32, out_of_memory: bool, error: &str, now: u64) {
        let role = self.plan.containers[i].role;
        let job = self.plan.job_seconds.is_some();
        let on_purpose = std::mem::take(&mut self.lives[i].on_purpose);
        let l = &mut self.lives[i];
        l.one.exit = Some(exit);
        l.one.out_of_memory = out_of_memory;
        l.one.error = error.to_owned();
        l.one.state = State::Done;
        if !matches!(self.stopping, Stopping::No) {
            if role == Role::Main && job && self.job.is_none() {
                self.job = Some(JobEnd { exit: Some(exit), reason: "Stopped".into() });
            }
            return self.advance(now);
        }
        let end = match role {
            Role::Setup if exit == 0 => return,
            Role::Setup if job => Some("SetupFailed"),
            Role::Main if job => Some(match (exit, out_of_memory, error) {
                (_, true, _) => "OutOfMemory",
                (0, _, _) => "Completed",
                (_, _, "") => "Failed",
                _ => "CannotStart",
            }),
            _ => None,
        };
        if let Some(reason) = end {
            self.job = Some(JobEnd { exit: Some(exit), reason: reason.into() });
            return self.stop(0, now);
        }
        if now.saturating_sub(l.started_at) >= QUIET_MS {
            l.one.crashes = 0;
        }
        let mut delay = 0;
        if !on_purpose {
            l.one.crashes += 1;
            delay = 1000u64 << (l.one.crashes - 1).min(6);
        }
        l.one.state = State::Waiting;
        l.next_start = Some(now + delay.min(60_000));
    }

    pub fn tick(&mut self, now: u64) {
        if self.deadline.is_some_and(|d| now >= d) && matches!(self.stopping, Stopping::No) {
            self.job = Some(JobEnd { exit: None, reason: "DeadlineExceeded".into() });
            self.stop(SIDECAR_GRACE_MS, now);
        }
        for i in 0..self.lives.len() {
            if self.lives[i].next_start.is_some_and(|t| now >= t) {
                self.launch(i, now);
            }
        }
        // Killing is repeated each second until the kernel reports the end.
        match &mut self.stopping {
            Stopping::Programs(t) if now >= *t => {
                *t = now + 1000;
                let late = (0..self.lives.len()).filter(|i| self.lives[*i].one.state == State::Running);
                let late = late.filter(|i| self.plan.containers[*i].role != Role::Sidecar);
                self.acts.extend(late.map(Act::Kill));
            }
            Stopping::Sidecar(i, t) if now >= *t => {
                *t = now + 1000;
                self.acts.push(Act::Kill(*i));
            }
            _ => {}
        }
    }
    /// When `tick` has something to do.
    pub fn next(&self) -> Option<u64> {
        let stop = match self.stopping {
            Stopping::Programs(t) | Stopping::Sidecar(_, t) => Some(t),
            Stopping::No => self.deadline,
            Stopping::Over => None,
        };
        self.lives.iter().filter_map(|l| l.next_start).chain(stop).min()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn plan(job: Option<u32>, roles: &[(&str, Role)]) -> Supervisor {
        let item = |(n, r): &(&str, Role)| Item {
            name: (*n).into(),
            role: *r,
            bundle: "/b".into(),
            stop_signal: 15,
        };
        Supervisor::new(
            Plan {
                copy: "c".into(),
                cgroup: "g".into(),
                keep: "/k".into(),
                containers: roles.iter().map(item).collect(),
                job_seconds: job,
            },
            0,
        )
    }
    const POD: [(&str, Role); 4] =
        [("a", Role::Sidecar), ("b", Role::Sidecar), ("init", Role::Setup), ("main", Role::Main)];
    fn started(job: Option<u32>) -> Supervisor {
        let mut s = plan(job, &POD);
        for n in ["a", "b", "init", "main"] {
            assert!(s.order(&Order::Start(n.into()), 0));
        }
        s.take();
        s.exited(2, 0, false, "", 5);
        s
    }

    #[test]
    fn stops_main_then_sidecars_in_reverse() {
        let mut s = started(None);
        s.order(&Order::Stop { grace_ms: 500 }, 10);
        assert_eq!(s.take(), [Act::Signal(3, 15)]);
        s.tick(509);
        assert_eq!(s.take(), []);
        s.tick(510);
        assert_eq!(s.take(), [Act::Kill(3)]);
        s.exited(3, 137, false, "", 520);
        assert_eq!(s.take(), [Act::Signal(1, 15)]);
        s.exited(1, 0, false, "", 530);
        assert_eq!(s.take(), [Act::Signal(0, 15)]);
        assert!(!s.status().ended && !s.order(&Order::Quit, 530));
        s.tick(530 + SIDECAR_GRACE_MS);
        assert_eq!(s.take(), [Act::Kill(0)]);
        s.exited(0, 137, false, "", 20_000);
        assert!(s.status().ended && s.order(&Order::Quit, 20_000));
        assert_eq!(s.next(), None);
    }
    #[test]
    fn restarts_after_1_2_4_up_to_60_and_resets() {
        let mut s = started(None);
        let mut now = 10;
        for want in [1, 2, 4, 8, 16, 32, 60, 60] {
            s.exited(3, 1, false, "", now);
            assert_eq!(s.next(), Some(now + want * 1000));
            s.tick(now + want * 1000 - 1);
            assert_eq!(s.take(), []);
            now += want * 1000;
            s.tick(now);
            assert_eq!(s.take(), [Act::Launch(3)]);
        }
        assert_eq!(s.status().containers[3].crashes, 8);
        s.exited(3, 1, false, "", now + QUIET_MS);
        assert_eq!(s.status().containers[3].crashes, 1);
    }
    #[test]
    fn restart_for_a_check_is_no_crash() {
        let mut s = started(None);
        assert!(s.order(&Order::Restart("main".into()), 50));
        assert_eq!(s.take(), [Act::Kill(3)]);
        s.exited(3, 137, false, "", 60);
        s.tick(60);
        assert_eq!(s.take(), [Act::Launch(3)]);
        assert_eq!(s.status().containers[3].crashes, 0);
    }
    #[test]
    fn job_ends_with_its_sidecars_and_never_restarts() {
        let mut s = started(Some(60));
        s.exited(3, 3, false, "", 100);
        assert_eq!(s.status().job, Some(JobEnd { exit: Some(3), reason: "Failed".into() }));
        assert_eq!(s.take(), [Act::Signal(1, 15)]);
        s.exited(1, 0, false, "", 110);
        s.exited(0, 0, false, "", 120);
        s.tick(99_000);
        assert!(s.status().ended);
        assert!(!s.order(&Order::Start("main".into()), 99_000));
        assert_eq!(s.take(), [Act::Signal(0, 15)]);
    }
    #[test]
    fn job_deadline_needs_no_agent() {
        let mut s = started(Some(60));
        assert_eq!(s.next(), Some(60_000));
        s.tick(60_000);
        assert_eq!(s.take(), [Act::Signal(3, 15)]);
        s.exited(3, 143, false, "", 60_010);
        assert_eq!(s.status().job.unwrap().reason, "DeadlineExceeded");
    }
    #[test]
    fn a_waiting_container_is_not_started_while_stopping() {
        let mut s = started(None);
        s.exited(3, 1, false, "", 10);
        s.order(&Order::Stop { grace_ms: 0 }, 20);
        s.tick(5000);
        assert!(!s.take().contains(&Act::Launch(3)));
    }
}
