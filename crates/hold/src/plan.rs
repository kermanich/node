//! What the agent tells a holder, and what it hears back. One JSON value per line.
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::{
    collections::BTreeSet,
    fs,
    io::{self, Write},
    path::{Path, PathBuf},
    sync::{Condvar, Mutex},
};

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Plan {
    pub copy: String,
    /// Control group of the copy below `/sys/fs/cgroup`, such as `kermanich/<id>`.
    pub cgroup: String,
    /// Survives a reboot. The end of a job is written here.
    pub keep: PathBuf,
    /// In start order.
    pub containers: Vec<Item>,
    /// A job: runs to its end, at most this long (0: no limit).
    pub job_seconds: Option<u32>,
}
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Item {
    pub name: String,
    pub role: Role,
    pub bundle: PathBuf,
    pub stop_signal: i32,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Role {
    Setup,
    Sidecar,
    Main,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum Order {
    /// First start. Repeating it changes nothing.
    Start(String),
    /// Kill and start again, because a check says it is stuck.
    Restart(String),
    /// Main first, sidecars in reverse order, then kill. Cannot be taken back.
    Stop { grace_ms: u64 },
    /// Leave. Accepted only when everything has ended.
    Quit,
}

/// Sent on connection and after every change.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Status {
    pub containers: Vec<One>,
    pub stopping: bool,
    /// Nothing runs and nothing will be started again.
    pub ended: bool,
    pub job: Option<JobEnd>,
}
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct One {
    pub name: String,
    pub state: State,
    pub starts: u32,
    /// Crashes without 10 quiet minutes between them.
    pub crashes: u32,
    pub exit: Option<i32>,
    pub out_of_memory: bool,
    pub error: String,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum State {
    Idle,
    Running,
    /// Crashed and waiting for its next start.
    Waiting,
    Done,
}
/// How a job ended. Kept on disk: a finished job never runs again.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct JobEnd {
    pub exit: Option<i32>,
    pub reason: String,
}

/// Files that are being written. All writers of one file use the same temporary name, so that nothing is left over
/// after a crash, and take turns: otherwise one gives its name to what another has not finished.
static WRITING: (Mutex<BTreeSet<PathBuf>>, Condvar) = (Mutex::new(BTreeSet::new()), Condvar::new());
struct Turn<'a>(&'a Path);
impl Turn<'_> {
    fn wait(path: &Path) -> Turn<'_> {
        let all = WRITING.0.lock().unwrap_or_else(|e| e.into_inner());
        let mut all = WRITING.1.wait_while(all, |all| all.contains(path)).unwrap_or_else(|e| e.into_inner());
        all.insert(path.to_owned());
        Turn(path)
    }
}
impl Drop for Turn<'_> {
    fn drop(&mut self) {
        WRITING.0.lock().unwrap_or_else(|e| e.into_inner()).remove(self.0);
        WRITING.1.notify_all();
    }
}
/// Temporary name, flush, rename, flush the folder: a reader sees the old content or the new.
pub fn write_file(path: &Path, content: &[u8], mode: u32) -> io::Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    let _turn = Turn::wait(path);
    let dir = path.parent().ok_or(io::ErrorKind::InvalidInput)?;
    let name = path.file_name().ok_or(io::ErrorKind::InvalidInput)?.to_string_lossy();
    let tmp = dir.join(format!(".{name}.new"));
    let _ = fs::remove_file(&tmp);
    let mut f = fs::OpenOptions::new().write(true).create_new(true).mode(mode).open(&tmp)?;
    f.write_all(content)?;
    f.sync_all()?;
    fs::rename(&tmp, path)?;
    fs::File::open(dir)?.sync_all()
}
pub fn write_json<T: Serialize>(path: &Path, v: &T, mode: u32) -> io::Result<()> {
    write_file(path, &serde_json::to_vec(v)?, mode)
}
/// `None` when the file does not exist. Anything else that is wrong is an error, not "empty".
pub fn read_json<T: DeserializeOwned>(path: &Path) -> io::Result<Option<T>> {
    match fs::read(path) {
        Ok(b) => Ok(Some(serde_json::from_slice(&b)?)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn writers_of_one_file_take_turns() {
        let d = std::env::temp_dir().join(format!("kerm-write-{}", std::process::id()));
        fs::create_dir_all(&d).unwrap();
        let file = d.join("stop");
        std::thread::scope(|all| {
            for n in 0..8u8 {
                let file = &file;
                all.spawn(move || {
                    for _ in 0..20 {
                        write_file(file, &vec![n; 100_000], 0o600).unwrap();
                        let t = fs::read(file).unwrap();
                        assert!(t.len() == 100_000 && t.iter().all(|b| *b == t[0]), "half of one, or of two");
                    }
                });
            }
        });
        assert_eq!(fs::read_dir(&d).unwrap().count(), 1, "nothing is left over");
        fs::remove_dir_all(d).unwrap();
    }
}
