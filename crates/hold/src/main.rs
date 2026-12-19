//! `kermanich-hold <folder>`: one thread that waits for events, and one that writes logs.
//! No async runtime and no network, because it has to live for months.
use kermanich_hold::{
    logs::{Cutter, Writer, now_ms},
    plan::{self, Order, Plan},
    runtime::{Crun, Runtime, cgroup},
    supervise::{Act, Supervisor},
};
use rustix::{
    event::{PollFd, PollFlags, Timespec, poll},
    io::Errno,
    process::{Pid, Signal, WaitOptions, kill_process},
    time::{ClockId, clock_gettime},
};
use std::{
    fs, io,
    io::{Read, Write},
    os::{
        fd::{AsFd, BorrowedFd, OwnedFd},
        unix::{fs::PermissionsExt, net::UnixListener, net::UnixStream},
    },
    path::{Path, PathBuf},
};

/// Time since the start of the machine, including sleep. The time of day may jump.
fn clock() -> u64 {
    let t = clock_gettime(ClockId::Boottime);
    t.tv_sec as u64 * 1000 + t.tv_nsec as u64 / 1_000_000
}

struct Pipe {
    container: usize,
    error: bool,
    fd: OwnedFd,
    cut: Cutter,
}
struct Client {
    s: UnixStream,
    half: Vec<u8>,
}
struct Hold {
    plan: Plan,
    sup: Supervisor,
    rt: Crun,
    logs: Writer,
    /// Process of each running container, with a handle that cannot mean another process.
    pids: Vec<Option<(Pid, OwnedFd)>>,
    pipes: Vec<Pipe>,
    clients: Vec<Client>,
}

fn main() {
    let Some(dir) = std::env::args_os().nth(1).map(PathBuf::from) else {
        eprintln!("usage: kermanich-hold <folder of one copy>");
        std::process::exit(2)
    };
    if let Err(e) = run(&dir) {
        eprintln!("holder for {}: {e}", dir.display());
        std::process::exit(1);
    }
}
fn run(dir: &Path) -> io::Result<()> {
    let plan: Plan = plan::read_json(&dir.join("plan"))?.ok_or(io::ErrorKind::NotFound)?;
    rustix::process::set_child_subreaper(Some(rustix::process::getpid()))?;
    let sock = dir.join("hold.sock");
    let _ = fs::remove_file(&sock);
    let listener = UnixListener::bind(&sock)?;
    fs::set_permissions(&sock, fs::Permissions::from_mode(0o600))?;
    listener.set_nonblocking(true)?;
    let names = plan.containers.iter().map(|c| c.name.clone()).collect();
    let mut h = Hold {
        sup: Supervisor::new(plan.clone(), clock()),
        rt: Crun { root: dir.join("crun") },
        logs: Writer::new(plan.keep.join("logs"), names)?,
        pids: plan.containers.iter().map(|_| None).collect(),
        pipes: vec![],
        clients: vec![],
        plan,
    };
    h.serve(&listener)
}

impl Hold {
    fn serve(&mut self, listener: &UnixListener) -> io::Result<()> {
        let mut said = self.sup.status();
        loop {
            self.sup.tick(clock());
            self.act();
            let now = self.sup.status();
            if now != said {
                if now.job != said.job
                    && let Some(j) = &now.job
                    && let Err(e) = plan::write_json(&self.plan.keep.join("ended"), j, 0o600)
                {
                    eprintln!("cannot write down the end of the job: {e}");
                }
                self.clients.retain_mut(|c| tell(c, &now));
                said = now;
            }
            let wait = self.sup.next().map(|t| t.saturating_sub(clock()));
            let ready = self.wait(listener, wait)?;
            let (clients, pipes) = (self.clients.len(), self.pipes.len());
            if ready[0]
                && let Ok((s, _)) = listener.accept()
            {
                s.set_nonblocking(true)?;
                let mut c = Client { s, half: vec![] };
                if tell(&mut c, &self.sup.status()) {
                    self.clients.push(c);
                }
            }
            for i in (0..pipes).rev().filter(|i| ready[1 + clients + i]) {
                if !self.drain(i) {
                    self.pipes.swap_remove(i);
                }
            }
            for i in (0..clients).rev().filter(|i| ready[1 + i]) {
                match self.listen(i) {
                    Some(true) => return Ok(()),
                    Some(false) => {}
                    None => drop(self.clients.swap_remove(i)),
                }
            }
            self.reap();
        }
    }
    /// Which of listener, clients, pipes and processes have something to say.
    fn wait(&self, listener: &UnixListener, ms: Option<u64>) -> io::Result<Vec<bool>> {
        let fds: Vec<BorrowedFd> = std::iter::once(listener.as_fd())
            .chain(self.clients.iter().map(|c| c.s.as_fd()))
            .chain(self.pipes.iter().map(|p| p.fd.as_fd()))
            .chain(self.pids.iter().flatten().map(|p| p.1.as_fd()))
            .collect();
        let mut fds: Vec<PollFd> = fds.iter().map(|f| PollFd::from_borrowed_fd(*f, PollFlags::IN)).collect();
        let limit = ms.map(|m| Timespec { tv_sec: (m / 1000) as i64, tv_nsec: (m % 1000 * 1_000_000) as _ });
        match poll(&mut fds, limit.as_ref()) {
            Ok(_) | Err(Errno::INTR) => Ok(fds.iter().map(|f| !f.revents().is_empty()).collect()),
            Err(e) => Err(e.into()),
        }
    }
    /// Passes on what a container wrote. False at the end of the stream.
    fn drain(&mut self, i: usize) -> bool {
        let p = &mut self.pipes[i];
        let mut b = [0u8; 8192];
        let mut out = Vec::new();
        let more = match rustix::io::read(&p.fd, &mut b) {
            Ok(0) => {
                p.cut.end(now_ms(), p.error, &mut out);
                false
            }
            Ok(n) => {
                p.cut.add(now_ms(), p.error, &b[..n], &mut out);
                true
            }
            Err(Errno::AGAIN | Errno::INTR) => true,
            Err(_) => false,
        };
        if !out.is_empty() {
            self.logs.write(p.container, out);
        }
        more
    }
    /// `None` when the client has gone, `Some(true)` when the holder is told to leave.
    fn listen(&mut self, i: usize) -> Option<bool> {
        let mut b = [0u8; 4096];
        let c = &mut self.clients[i];
        match c.s.read(&mut b) {
            Ok(0) => return None,
            Ok(n) => c.half.extend_from_slice(&b[..n]),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Some(false),
            Err(_) => return None,
        }
        while let Some(n) = self.clients[i].half.iter().position(|b| *b == b'\n') {
            let line: Vec<u8> = self.clients[i].half.drain(..=n).collect();
            let o: Order = serde_json::from_slice(&line).ok()?;
            let ok = self.sup.order(&o, clock());
            if ok && o == Order::Quit {
                return Some(true);
            }
        }
        Some(false)
    }
    fn act(&mut self) {
        loop {
            let acts = self.sup.take();
            if acts.is_empty() {
                return;
            }
            for a in acts {
                match a {
                    Act::Launch(i) => {
                        if let Err(e) = self.launch(i) {
                            self.rt.remove(&self.plan.containers[i].name);
                            self.sup.exited(i, 127, false, &e.to_string(), clock());
                        }
                    }
                    Act::Signal(i, s) => {
                        if let (Some((pid, _)), Some(s)) = (&self.pids[i], Signal::from_named_raw(s)) {
                            let _ = kill_process(*pid, s);
                        }
                    }
                    Act::Kill(i) => cgroup::kill(&self.group(i)),
                }
            }
        }
    }
    fn group(&self, i: usize) -> PathBuf {
        cgroup::path(&self.plan.cgroup).join(&self.plan.containers[i].name)
    }
    fn launch(&mut self, i: usize) -> io::Result<()> {
        let c = &self.plan.containers[i];
        self.rt.remove(&c.name);
        let (out_r, out_w) = rustix::pipe::pipe_with(rustix::pipe::PipeFlags::CLOEXEC)?;
        let (err_r, err_w) = rustix::pipe::pipe_with(rustix::pipe::PipeFlags::CLOEXEC)?;
        for (fd, error) in [(out_r, false), (err_r, true)] {
            rustix::io::ioctl_fionbio(&fd, true)?;
            self.pipes.push(Pipe { container: i, error, fd, cut: Cutter::default() });
        }
        let pid = self.rt.run(&c.name, &c.bundle, out_w, err_w)?;
        let pid = Pid::from_raw(pid).ok_or(io::ErrorKind::InvalidData)?;
        let handle = rustix::process::pidfd_open(pid, rustix::process::PidfdFlags::empty())?;
        self.pids[i] = Some((pid, handle));
        Ok(())
    }
    /// Collects every child that ended, also those that nobody knows.
    fn reap(&mut self) {
        while let Ok(Some((pid, s))) = rustix::process::wait(WaitOptions::NOHANG) {
            let Some(i) = self.pids.iter().position(|p| p.as_ref().is_some_and(|p| p.0 == pid)) else {
                continue;
            };
            self.pids[i] = None;
            // What it wrote last must be in the log before anyone hears about the end.
            for p in 0..self.pipes.len() {
                if self.pipes[p].container == i {
                    self.drain(p);
                }
            }
            let group = self.group(i);
            let oom = cgroup::oom_kills(&group) > 0;
            let code = s.exit_status().unwrap_or_else(|| 128 + s.terminating_signal().unwrap_or(0));
            self.rt.remove(&self.plan.containers[i].name);
            // Sessions and checks that were left in the group.
            cgroup::kill(&group);
            let _ = cgroup::remove(&group);
            self.sup.exited(i, code, oom && code != 0, "", clock());
        }
    }
}
/// A client that does not read is dropped. It can connect again.
fn tell(c: &mut Client, s: &plan::Status) -> bool {
    let mut b = serde_json::to_vec(s).unwrap_or_default();
    b.push(b'\n');
    matches!(c.s.write(&b), Ok(n) if n == b.len())
}
