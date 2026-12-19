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
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    sync::mpsc,
    time::{sleep, timeout},
};

const LIMIT: Duration = Duration::from_secs(3600);
const MOST: usize = 100;

#[derive(Default)]
pub struct Sessions(Mutex<HashMap<Id, mpsc::Sender<SessionOrder>>>);

type Ended = (Option<i32>, String);

impl Sessions {
    /// The connection to the core ended, and with it everybody who was looking.
    pub fn close_all(&self) {
        self.0.lock().unwrap().clear();
    }
}
pub async fn order(n: &Arc<Node>, session: Id, o: SessionOrder) {
    let known = n.sessions.0.lock().unwrap().get(&session).cloned();
    if let Some(s) = known {
        if matches!(o, SessionOrder::Close) {
            n.sessions.0.lock().unwrap().remove(&session);
        } else {
            let _ = timeout(Duration::from_secs(5), s.send(o)).await;
        }
        return;
    }
    let (to, from) = mpsc::channel(64);
    {
        let mut all = n.sessions.0.lock().unwrap();
        if all.len() >= MOST {
            let why = "too many sessions are open on this node".into();
            return n.out.send(event(&session, SessionEvent::Ended { exit_code: None, why }));
        }
        all.insert(session.clone(), to);
    }
    let n = n.clone();
    tokio::spawn(async move {
        let work = async {
            match o {
                SessionOrder::Logs { copy, container, tail, follow } => {
                    show_logs(&n, &session, &copy, &container, tail as usize, follow, from).await
                }
                SessionOrder::Exec { copy, container, command, terminal } => {
                    audit(&n, &session, &copy, &container, &command);
                    exec(&n, &session, &copy, &container, &command, terminal, from).await
                }
                _ => Err("this session does not exist".into()),
            }
        };
        let (exit_code, why) = match timeout(LIMIT, work).await {
            Ok(Ok(e)) => e,
            Ok(Err(why)) => (None, why),
            Err(_) => (None, "the time limit of 1 hour is over".into()),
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
    let f = fs::OpenOptions::new().create(true).append(true).open(n.s.data.join("audit.log"));
    if let Err(e) = f.and_then(|mut f| f.write_all(format!("{l}\n").as_bytes())) {
        log!("audit: {e}");
    }
}

async fn show_logs(
    n: &Arc<Node>,
    session: &Id,
    copy: &Id,
    container: &str,
    tail: usize,
    follow: bool,
    mut from: mpsc::Receiver<SessionOrder>,
) -> Result<Ended, String> {
    let dir = n.keep(copy).join("logs");
    if container.contains('/') || !dir.is_dir() {
        return Err(format!("there are no logs of copy {copy}"));
    }
    let err = |e: std::io::Error| e.to_string();
    let say =
        |l: logs::Line| n.out.send(event(session, SessionEvent::Output { error: l.error, bytes: l.text }));
    let (old, mut r) = logs::Reader::tail(&dir, container, tail).map_err(err)?;
    old.into_iter().for_each(say);
    while follow && dir.is_dir() {
        let mut quiet = true;
        for _ in 0..1000 {
            match r.next_line().map_err(err)? {
                Some(l) => {
                    say(l);
                    quiet = false;
                }
                None => break,
            }
        }
        tokio::select! {
            o = from.recv() => if o.is_none() { break },
            () = sleep(Duration::from_millis(if quiet { 200 } else { 1 })) => {}
        }
    }
    Ok((Some(0), String::new()))
}

/// A pair of terminal ends: ours, and the one for the program.
fn terminal() -> std::io::Result<(OwnedFd, OwnedFd)> {
    use rustix::{
        fs::{Mode, OFlags},
        pty::{OpenptFlags, grantpt, openpt, ptsname, unlockpt},
        termios::{Winsize, tcsetwinsize},
    };
    let ours = openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY | OpenptFlags::CLOEXEC)?;
    grantpt(&ours)?;
    unlockpt(&ours)?;
    tcsetwinsize(&ours, Winsize { ws_row: 24, ws_col: 80, ws_xpixel: 0, ws_ypixel: 0 })?;
    let name = ptsname(&ours, Vec::new())?;
    let theirs = rustix::fs::open(name, OFlags::RDWR | OFlags::NOCTTY | OFlags::CLOEXEC, Mode::empty())?;
    Ok((ours, theirs))
}
async fn pass(n: &Arc<Node>, session: &Id, error: bool, mut r: impl AsyncRead + Unpin) {
    let mut b = vec![0u8; 16 << 10];
    while let Ok(k @ 1..) = r.read(&mut b).await {
        n.out.send(event(session, SessionEvent::Output { error, bytes: b[..k].to_vec() }));
    }
}
async fn exec(
    n: &Arc<Node>,
    session: &Id,
    copy: &Id,
    container: &str,
    command: &[String],
    with_terminal: bool,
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
        n.runtime(copy).exec(container, &sub, with_terminal, command).into();
    cmd.kill_on_drop(true);
    let err = |e: std::io::Error| e.to_string();
    let (mut child, mut input, out, errors): (
        _,
        Option<Box<dyn AsyncWrite + Send + Unpin>>,
        Box<dyn AsyncRead + Send + Unpin>,
        _,
    );
    if with_terminal {
        let (ours, theirs) = terminal().map_err(err)?;
        cmd.stdin(theirs.try_clone().map_err(err)?).stdout(theirs.try_clone().map_err(err)?).stderr(theirs);
        child = cmd.spawn().map_err(err)?;
        // Keeps no copy of the program's end, so that its end is seen.
        drop(cmd);
        let ours = fs::File::from(ours);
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
    let feed = async {
        while let Some(o) = from.recv().await {
            match (o, &mut input) {
                (SessionOrder::Input(b), Some(i)) => {
                    let _ = i.write_all(&b).await;
                    let _ = i.flush().await;
                }
                (SessionOrder::EndOfInput, i) if !with_terminal => *i = None,
                // On a terminal the end of input is a character.
                (SessionOrder::EndOfInput, Some(i)) => {
                    let _ = i.write_all(b"\x04").await;
                    let _ = i.flush().await;
                }
                _ => {}
            }
        }
    };
    let work = async {
        let both = async {
            tokio::join!(pass(n, session, false, out), async {
                if let Some(e) = errors {
                    pass(n, session, true, e).await;
                }
            });
        };
        tokio::pin!(both);
        let s = tokio::select! {
            s = child.wait() => {
                // The rest of the output, unless something in the background holds it open.
                let _ = timeout(Duration::from_millis(500), &mut both).await;
                s
            }
            () = &mut both => child.wait().await,
        };
        s.map_err(|e| e.to_string())
    };
    let r = tokio::select! {
        s = work => s.map(|s| (s.code(), String::new())),
        () = feed => Ok((None, "closed".into())),
    };
    drop(group);
    r
}
