//! `logs` and `exec` for a person, over the link to the core. Each has a time limit, and `exec` has
//! a control group of its own that is emptied when it ends.
use crate::{
    log,
    node::{Group, Node},
};
use kermanich_hold::{logs, runtime::Runtime};
use kermanich_model::Id;
use kermanich_proto::node::*;
use std::{
    collections::HashMap,
    fs,
    io::Write,
    os::fd::OwnedFd,
    process::Stdio,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    sync::{Semaphore, mpsc},
    time::{sleep, timeout},
};

const LIMIT: Duration = Duration::from_secs(12 * 3600);
const OVER: &str = "the time limit of 12 hours is over";
const MOST: usize = 100;
/// Orders that wait because the program takes no input. One more ends the session.
const QUEUE: usize = 1024;

#[derive(Default)]
pub struct Sessions(Mutex<HashMap<Id, Known>>);
struct Known {
    to: mpsc::Sender<SessionOrder>,
    room: Arc<Room>,
}
/// How much output may still be sent before the caller confirms some.
struct Room {
    free: Semaphore,
    waiting: AtomicUsize,
}
impl Room {
    async fn take(&self, bytes: usize) {
        let bytes = cost(bytes);
        self.waiting.fetch_add(1, Ordering::Relaxed);
        if let Ok(p) = self.free.acquire_many(bytes as u32).await {
            p.forget();
        }
        self.waiting.fetch_sub(1, Ordering::Relaxed);
    }
    fn give(&self, cost: u64) {
        let full = (WINDOW as usize).saturating_sub(self.free.available_permits());
        self.free.add_permits((cost as usize).min(full));
    }
}

type Ended = (Option<i32>, String);

impl Sessions {
    /// The connection to the core ended, and with it everybody who was looking.
    pub fn close_all(&self) {
        self.0.lock().unwrap().clear();
    }
}
/// Never waits: the same task also hears orders to start and stop copies.
pub fn order(n: &Arc<Node>, session: Id, o: SessionOrder) {
    let room = Arc::new(Room { free: Semaphore::new(WINDOW as usize), waiting: AtomicUsize::new(0) });
    let (to, from) = mpsc::channel(QUEUE);
    {
        let mut all = n.sessions.0.lock().unwrap();
        if let Some(s) = all.get(&session) {
            // Past the queue: the program may wait for this before it takes more input.
            if let SessionOrder::Taken(cost) = o {
                return s.room.give(cost);
            }
            if matches!(o, SessionOrder::Close) || s.to.try_send(o).is_err() {
                all.remove(&session);
            }
            return;
        }
        if !matches!(o, SessionOrder::Logs { .. } | SessionOrder::Exec { .. } | SessionOrder::Connect { .. })
        {
            return; // Too late: it ended already.
        }
        if all.len() >= MOST {
            let why = "too many sessions are open on this node".into();
            return n.out.send(event(&session, SessionEvent::Ended { exit_code: None, why }));
        }
        all.insert(session.clone(), Known { to, room: room.clone() });
    }
    let n = n.clone();
    tokio::spawn(async move {
        let work = async {
            match o {
                SessionOrder::Logs { copy, container, tail, follow } => {
                    show_logs(&n, &session, &copy, &container, tail as usize, follow, &room, from).await
                }
                SessionOrder::Exec { copy, container, command, terminal, size } => {
                    audit(&n, &session, &copy, &container, &command);
                    let size = terminal.then(|| size.unwrap_or(Size { rows: 24, cols: 80 }));
                    exec(&n, &session, &copy, &container, &command, size, &room, from).await
                }
                SessionOrder::Connect { copy, port } => connect(&n, &session, &copy, port, &room, from).await,
                _ => Err("this session does not exist".into()),
            }
        };
        let (exit_code, why) = match timeout(LIMIT + Duration::from_secs(5), work).await {
            Ok(Ok(e)) => e,
            Ok(Err(why)) => (None, why),
            Err(_) => (None, OVER.into()),
        };
        n.sessions.0.lock().unwrap().remove(&session);
        n.out.send(event(&session, SessionEvent::Ended { exit_code, why }));
    });
}
fn event(session: &Id, event: SessionEvent) -> FromNode {
    FromNode::Session { session: session.clone(), event }
}
/// One line per `exec`, on disk. The core knows the person by the session's number.
fn audit(n: &Node, session: &Id, copy: &Id, container: &str, command: &[String]) {
    let l = serde_json::json!({"at": logs::now_ms(), "session": session, "copy": copy, "container": container, "command": command});
    if let Err(e) = add_line(&n.s.data.join("audit.log"), &l.to_string(), 64 << 20) {
        log!("audit: {e}");
    }
}
/// Command lines may contain passwords, so only root reads them. One full file is kept beside the new one.
fn add_line(file: &std::path::Path, line: &str, most: u64) -> std::io::Result<()> {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    if fs::metadata(file).is_ok_and(|m| m.len() >= most) {
        fs::rename(file, file.with_extension("log.1"))?;
    }
    let mut f = fs::OpenOptions::new().create(true).append(true).mode(0o600).open(file)?;
    // Earlier versions made it readable for everybody.
    if f.metadata()?.permissions().mode() & 0o077 != 0 {
        f.set_permissions(fs::Permissions::from_mode(0o600))?;
    }
    f.write_all(format!("{line}\n").as_bytes())
}

#[allow(clippy::too_many_arguments)]
async fn show_logs(
    n: &Arc<Node>,
    session: &Id,
    copy: &Id,
    container: &str,
    tail: usize,
    follow: bool,
    room: &Room,
    mut from: mpsc::Receiver<SessionOrder>,
) -> Result<Ended, String> {
    let dir = n.keep(copy).join("logs");
    if container.contains('/') || !dir.is_dir() {
        return Err(format!("there are no logs of copy {copy}"));
    }
    let err = |e: std::io::Error| e.to_string();
    let say = async |l: logs::Line| {
        room.take(l.text.len()).await;
        n.out.send(event(session, SessionEvent::Output { error: l.error, bytes: l.text, at: l.at }));
    };
    let show = async {
        let (old, mut r) = logs::Reader::tail(&dir, container, tail).map_err(err)?;
        for l in old {
            say(l).await;
        }
        while follow && dir.is_dir() {
            let mut quiet = true;
            for _ in 0..1000 {
                match r.next_line().map_err(err)? {
                    Some(l) => {
                        say(l).await;
                        quiet = false;
                    }
                    None => break,
                }
            }
            sleep(Duration::from_millis(if quiet { 200 } else { 1 })).await;
        }
        Ok((Some(0), String::new()))
    };
    let left = async { while from.recv().await.is_some() {} };
    tokio::select! {
        r = show => r,
        () = left => Ok((None, "closed".into())),
    }
}

/// From the network of the machine, like the checks of a copy.
async fn connect(
    n: &Arc<Node>,
    session: &Id,
    copy: &Id,
    port: u16,
    room: &Room,
    mut from: mpsc::Receiver<SessionOrder>,
) -> Result<Ended, String> {
    let at =
        n.out.copies.lock().unwrap().get(copy).filter(|s| s.phase == Phase::Running).and_then(|s| s.address);
    let at = at.ok_or_else(|| format!("copy {copy} is not running"))?;
    let s = timeout(Duration::from_secs(5), tokio::net::TcpStream::connect((at, port))).await;
    let s = s.map_err(|_| format!("port {port} of the copy does not answer"))?;
    let s = s.map_err(|e| format!("port {port} of the copy: {e}"))?;
    let _ = s.set_nodelay(true);
    let (r, mut w) = s.into_split();
    let feed = async {
        while let Some(o) = from.recv().await {
            match o {
                SessionOrder::Input(b) => {
                    // A program that has closed still sends what it had to say.
                    let _ = w.write_all(&b).await;
                    n.out.send(event(session, SessionEvent::Taken(cost(b.len()))));
                }
                SessionOrder::EndOfInput => drop(w.shutdown().await),
                _ => {}
            }
        }
    };
    tokio::select! {
        () = pass(n, session, false, r, room) => Ok((Some(0), String::new())),
        () = feed => Ok((None, "closed".into())),
        () = sleep(LIMIT) => Err(OVER.into()),
    }
}

/// A pair of terminal ends: ours, and the one for the program.
fn terminal(size: Size) -> std::io::Result<(OwnedFd, OwnedFd)> {
    use rustix::{
        fs::{Mode, OFlags},
        pty::{OpenptFlags, grantpt, openpt, ptsname, unlockpt},
    };
    let ours = openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY | OpenptFlags::CLOEXEC)?;
    grantpt(&ours)?;
    unlockpt(&ours)?;
    resize(&ours, size)?;
    let name = ptsname(&ours, Vec::new())?;
    let theirs = rustix::fs::open(name, OFlags::RDWR | OFlags::NOCTTY | OFlags::CLOEXEC, Mode::empty())?;
    Ok((ours, theirs))
}
fn resize(ours: &impl std::os::fd::AsFd, s: Size) -> std::io::Result<()> {
    use rustix::termios::{Winsize, tcsetwinsize};
    let (ws_row, ws_col) = (s.rows.clamp(1, 1000), s.cols.clamp(1, 1000));
    Ok(tcsetwinsize(ours, Winsize { ws_row, ws_col, ws_xpixel: 0, ws_ypixel: 0 })?)
}
async fn pass(n: &Arc<Node>, session: &Id, error: bool, mut r: impl AsyncRead + Unpin, room: &Room) {
    let mut b = vec![0u8; 16 << 10];
    while let Ok(k @ 1..) = r.read(&mut b).await {
        room.take(k).await;
        n.out.send(event(session, SessionEvent::Output { error, bytes: b[..k].to_vec(), at: 0 }));
    }
}
#[allow(clippy::too_many_arguments)]
async fn exec(
    n: &Arc<Node>,
    session: &Id,
    copy: &Id,
    container: &str,
    command: &[String],
    size: Option<Size>,
    room: &Room,
    mut from: mpsc::Receiver<SessionOrder>,
) -> Result<Ended, String> {
    let sub = n.sub_group();
    let group = n.sandbox(copy).group().join(container);
    if container.contains(['/', '.']) || container == "hold" || command.is_empty() || !group.is_dir() {
        return Err(format!("container `{container}` of copy {copy} is not running"));
    }
    let group = group.join(&sub);
    fs::create_dir(&group).map_err(|e| format!("control group of the session: {e}"))?;
    let group = Group(group);
    let mut cmd: tokio::process::Command =
        n.runtime(copy).exec(container, &sub, size.is_some(), command).into();
    cmd.kill_on_drop(true);
    let err = |e: std::io::Error| e.to_string();
    let (mut child, mut input, out, errors): (
        _,
        Option<Box<dyn AsyncWrite + Send + Unpin>>,
        Box<dyn AsyncRead + Send + Unpin>,
        _,
    );
    let mut screen = None;
    if let Some(size) = size {
        let (ours, theirs) = terminal(size).map_err(err)?;
        cmd.stdin(theirs.try_clone().map_err(err)?).stdout(theirs.try_clone().map_err(err)?).stderr(theirs);
        child = cmd.spawn().map_err(err)?;
        // Keeps no copy of the program's end, so that its end is seen.
        drop(cmd);
        let ours = fs::File::from(ours);
        screen = Some(ours.try_clone().map_err(err)?);
        input = Some(Box::new(tokio::fs::File::from_std(ours.try_clone().map_err(err)?)));
        out = Box::new(tokio::fs::File::from_std(ours));
        errors = None;
    } else {
        child =
            cmd.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().map_err(err)?;
        input = child.stdin.take().map(|i| Box::new(i) as _);
        out = Box::new(child.stdout.take().ok_or("no output")?);
        errors = child.stderr.take();
    }
    let runtime = child.id().and_then(|p| rustix::process::Pid::from_raw(p as i32));
    let feed = async {
        while let Some(o) = from.recv().await {
            match (o, &mut input) {
                (SessionOrder::Input(b), i) => {
                    if let Some(i) = i {
                        let _ = i.write_all(&b).await;
                        let _ = i.flush().await;
                    }
                    n.out.send(event(session, SessionEvent::Taken(cost(b.len()))));
                }
                (SessionOrder::EndOfInput, i) if screen.is_none() => *i = None,
                // On a terminal the end of input is a character.
                (SessionOrder::EndOfInput, Some(i)) => {
                    let _ = i.write_all(b"\x04").await;
                    let _ = i.flush().await;
                }
                (SessionOrder::Size(size), _) => {
                    if let (Some(s), Some(pid)) = (&screen, runtime) {
                        // The runtime passes the size on to the terminal inside. It has no controlling
                        // terminal, so the kernel does not tell it.
                        let _ = resize(s, size);
                        let _ = rustix::process::kill_process(pid, rustix::process::Signal::WINCH);
                    }
                }
                _ => {}
            }
        }
    };
    let work = async {
        let both = async {
            tokio::join!(pass(n, session, false, out, room), async {
                if let Some(e) = errors {
                    pass(n, session, true, e, room).await;
                }
            });
        };
        tokio::pin!(both);
        let s = tokio::select! {
            s = child.wait() => {
                // The rest of the output, unless something in the background holds it open. A slow
                // reader is no reason to cut it off.
                while timeout(Duration::from_millis(500), &mut both).await.is_err()
                    && room.waiting.load(Ordering::Relaxed) > 0 {}
                s
            }
            () = &mut both => child.wait().await,
        };
        s.map_err(|e| e.to_string())
    };
    let r = tokio::select! {
        s = work => s.map(|s| (s.code(), String::new())),
        () = feed => Ok((None, "closed".into())),
        () = sleep(LIMIT) => Err(OVER.into()),
    };
    group.close().await;
    drop(group);
    // The runtime collects the command itself.
    let _ = timeout(Duration::from_millis(500), child.wait()).await;
    r
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_root_reads_the_commands() {
        use std::os::unix::fs::PermissionsExt;
        let f = std::env::temp_dir().join(format!("kerm-audit-{}.log", std::process::id()));
        fs::write(&f, "").unwrap();
        fs::set_permissions(&f, fs::Permissions::from_mode(0o644)).unwrap();
        for _ in 0..3 {
            add_line(&f, "0123456789", 20).unwrap();
        }
        assert_eq!(fs::metadata(&f).unwrap().permissions().mode() & 0o777, 0o600);
        let old = f.with_extension("log.1");
        assert_eq!((fs::read(&f).unwrap().len(), fs::read(&old).unwrap().len()), (11, 22));
        let _ = (fs::remove_file(f), fs::remove_file(old));
    }
}
