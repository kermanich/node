//! Backups of volumes: `core/spec16-volume-backup.md`, section 6. The core says when, and gives the order again after
//! each new connection. Here is a snapshot, restic in a unit of its own, and the gate that asks the courier to sign.
//!
//! Nothing about it is on the disk of this machine. After a start of the agent the core orders again, and what the
//! agent before has left goes first (`clean`).
use crate::{
    joining, log,
    node::Node,
    same,
    secrets::{Secrets, find},
    settings::Settings,
    sys, vault,
    volumes::Backups,
};
use kermanich_gate::{
    Answer, Bucket, Bytes, Gate, Said, Sender, Trouble,
    motion::Watch,
    restic::{self, Failed, Restic, Unit},
};
use kermanich_model::Id;
use kermanich_proto::{
    backup::{
        Ask, BackupOrder, BackupSaid, BackupSource, BackupTested, Made, Moves, Rights, Signed, TestEnd,
    },
    care::PowerIs,
    node::{FromNode, NOT_COMING, VolumeOrder, VolumeWant},
    secrets::{Hidden, Reply, Request, VersionRef},
    wire,
};
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tokio::sync::watch;

/// So long a courier may lag behind the core that has given the order.
const SOON: Duration = Duration::from_secs(30);
/// Measured: 0.5 GB for a volume of 1.9 million files.
const MEMORY: u64 = 2 << 30;
/// The core gives up two hours after our last word. This is only the end of one that hangs with a machine that is well.
const LIMIT: Duration = Duration::from_secs(24 * 3600);
const UNIT: &str = "kermanich-restic";
/// The core answers a backup with the order for its test. Until then the courier would refuse to let it be read.
const ORDERED: Duration = Duration::from_secs(10 * 60);

/// The one that runs, and the end of the last one: the core may not have heard it.
#[derive(Default)]
pub struct Desk {
    now: Mutex<Option<Now>>,
    last: Mutex<Option<BackupSaid>>,
    tested: Mutex<Option<BackupTested>>,
    /// For backups, and for their tests.
    more: More,
    more_back: More,
    one: tokio::sync::Mutex<()>,
}
/// How often each volume had too little memory here. There is nothing to set: the next try gets half as much again. An
/// agent that starts begins anew, and what that costs is one more try.
#[derive(Default)]
struct More(Mutex<BTreeMap<Id, u64>>);
impl More {
    fn of(&self, volume: &Id, first: u64) -> u64 {
        first + first / 2 * self.0.lock().unwrap().get(volume).copied().unwrap_or(0)
    }
    /// Why it failed, for a person, with what is done about it.
    fn after(&self, volume: &Id, first: u64, f: Failed, free: u64) -> String {
        if !f.short {
            return f.why;
        }
        let had = self.of(volume, first);
        let next = had + first / 2;
        let mib = |n: u64| n >> 20;
        let why = format!("{}. It had {} MiB", f.why, mib(had));
        if free < next {
            let free = mib(free);
            return format!(
                "{why}. It needs more, and {} MiB would be the next step, but this machine has only {free} MiB free. \
                 Let fewer programs run here, or use a larger machine",
                mib(next)
            );
        }
        *self.0.lock().unwrap().entry(volume.clone()).or_default() += 1;
        format!("{why}, and the next try gets {} MiB", mib(next))
    }
}
struct Now {
    run: Id,
    volume: Id,
    tell: watch::Sender<bool>,
    /// The core has ordered this run, a test, after it has heard of the backup.
    go: watch::Sender<bool>,
}
impl Desk {
    /// What there is to do about an order. `Err`: its end is known.
    fn begin(&self, run: &Id, volume: &Id) -> Result<Option<watch::Receiver<bool>>, BackupSaid> {
        let mut now = self.now.lock().unwrap();
        if let Some(l) = self.last.lock().unwrap().as_ref().filter(|l| l.run == *run) {
            return Err(l.clone());
        }
        if now.as_ref().is_some_and(|n| n.run == *run) {
            return Ok(None);
        }
        let (tell, told) = watch::channel(false);
        // The core orders one at a time, so nobody waits for the one before.
        if let Some(old) =
            now.replace(Now { run: run.clone(), volume: volume.clone(), tell, go: Default::default() })
        {
            let _ = old.tell.send(true);
        }
        Ok(Some(told))
    }
    /// The backup has ended. With a test it goes on under the ID of that, and the volume may still end it.
    fn end(&self, said: &BackupSaid, test: Option<&Id>) -> Option<watch::Receiver<bool>> {
        let mut now = self.now.lock().unwrap();
        *self.last.lock().unwrap() = Some(said.clone());
        let n = now.as_mut().filter(|n| n.run == said.run)?;
        if let Some(test) = test {
            n.run = test.clone();
            return Some(n.go.subscribe());
        }
        *now = None;
        None
    }
    fn end_test(&self, said: &BackupTested) {
        let mut now = self.now.lock().unwrap();
        *self.tested.lock().unwrap() = Some(said.clone());
        now.take_if(|n| n.run == said.run);
    }
    /// The core waits for this test. `Some`: what there is to say about it.
    fn test(&self, run: &Id) -> Option<BackupTested> {
        let now = self.now.lock().unwrap();
        if let Some(t) = self.tested.lock().unwrap().as_ref().filter(|t| t.run == *run) {
            return Some(t.clone());
        }
        if let Some(n) = now.as_ref().filter(|n| n.run == *run) {
            n.go.send_replace(true);
            return None;
        }
        let end = TestEnd::NotTried("the agent of the machine was started again".into());
        Some(BackupTested { run: run.clone(), took_ms: 0, end })
    }
    fn stop(&self, which: impl Fn(&Now) -> bool) {
        if let Some(n) = self.now.lock().unwrap().as_ref().filter(|n| which(n)) {
            let _ = n.tell.send(true);
        }
    }
    /// The volume goes away from here, and the snapshot must not hold it.
    pub fn leaves(&self, volume: &Id, want: &VolumeWant) {
        if !matches!(want, VolumeWant::Exists { .. } | VolumeWant::Image { .. }) {
            self.stop(|n| n.volume == *volume);
        }
    }
}

/// Can this machine make backups of volumes?
pub fn can() -> bool {
    Path::new(restic::PROGRAM).is_file() && Path::new("/run/systemd/system").is_dir()
}
/// The core hears once a minute how far this run is.
fn watch_of(n: &Arc<Node>, run: &Id) -> Watch {
    let (n, run) = (n.clone(), run.clone());
    let tell = move |moves: Moves| n.out.send(FromNode::BackupMoves { run: run.clone(), moves });
    Watch { tell: Some(Arc::new(tell)), ..Watch::default() }
}
fn restic(n: &Node, memory: u64) -> Restic {
    let unit = Unit { name: UNIT.into(), with: "kermanich-node.service".into(), memory, limit: LIMIT };
    Restic {
        program: restic::PROGRAM.into(),
        run: n.s.run.join("backup"),
        unit: Some(unit),
        watch: Watch::default(),
    }
}
/// Takes away what an agent before us has left: a restic without its gate, and snapshots.
pub async fn clean(n: Arc<Node>) {
    if !can() {
        return;
    }
    let _one = n.backups.one.lock().await;
    if let Err(e) = restic(&n, MEMORY).end().await {
        return log!("a backup that has to end: {e}");
    }
    for r in [trying(&n, MEMORY), comparing(&n)] {
        if let Err(e) = r.end().await {
            return log!("a test that has to end: {e}");
        }
    }
    let me = n.clone();
    sys::blocking(move || {
        for id in me.volumes.all() {
            me.volumes.hide(&id).unwrap_or_else(|e| log!("the snapshot for a backup of volume {id}: {e}"));
            me.volumes.end_trial(&id).unwrap_or_else(|e| log!("the disk for a test of volume {id}: {e}"));
        }
        for id in me.cloud.all() {
            me.cloud.hide(&id).unwrap_or_else(|e| log!("the snapshot for a backup of volume {id}: {e}"));
            me.volumes.end_trial(&id).unwrap_or_else(|e| log!("the disk for a test of volume {id}: {e}"));
        }
    })
    .await;
}

pub fn order(n: &Arc<Node>, o: BackupOrder) {
    let (run, w) = match o {
        BackupOrder::Stop { run } => return n.backups.stop(|n| n.run == run),
        BackupOrder::Test { run } => {
            if let Some(said) = n.backups.test(&run) {
                n.out.send(FromNode::BackupTested(said));
            }
            return;
        }
        BackupOrder::Make { run, volume, number, key, whole, at, test } => {
            (run, Work { volume, number, key, whole, at, test })
        }
    };
    match n.backups.begin(&run, &w.volume) {
        Ok(None) => {}
        Err(said) => n.out.send(FromNode::Backup(said)),
        Ok(Some(told)) => {
            let n = n.clone();
            tokio::spawn(async move {
                let _one = n.backups.one.lock().await;
                make(&n, run, &w, told).await;
            });
        }
    }
}
struct Work {
    volume: Id,
    number: u32,
    key: VersionRef,
    whole: bool,
    at: String,
    test: Option<Id>,
}
/// The backup is said as soon as it is made. Its snapshot stays for the test, if there is one.
async fn make(n: &Arc<Node>, run: Id, w: &Work, mut told: watch::Receiver<bool>) {
    let shown = Mutex::new(None);
    let (end, key) = match begin(n, w, &run, &shown, &mut told).await {
        Ok((m, key)) => (Ok(m), Some(key)),
        Err(e) => (Err(e), None),
    };
    match &end {
        Ok(m) => log!("volume {}: a backup of {} files, {} bytes sent", w.volume, m.files, m.sent),
        Err(e) => log!("volume {}: no backup: {e}", w.volume),
    }
    let said = BackupSaid { run, end };
    let from = shown.lock().unwrap().clone();
    let test = w.test.as_ref().filter(|_| said.end.is_ok());
    let go = n.backups.end(&said, test);
    n.out.send(FromNode::Backup(said.clone()));
    if let (Ok(m), Some(run), Some(go), Some(key), Some(from)) = (&said.end, test, go, key, &from) {
        let since = Instant::now();
        let end = test_restore(n, w, m, key, from, go, told).await;
        match &end {
            TestEnd::Same { files } => {
                log!("volume {}: {files} files came back from the backup, all equal", w.volume)
            }
            TestEnd::Failed(e) => log!("ALERT volume {}: its backup does not come back: {e}", w.volume),
            TestEnd::NotTried(e) => log!("volume {}: the backup was not tested: {e}", w.volume),
        }
        let said = BackupTested { run: run.clone(), took_ms: since.elapsed().as_millis() as u64, end };
        n.backups.end_test(&said);
        n.out.send(FromNode::BackupTested(said));
    }
    if from.is_none() {
        return;
    }
    let gone = on_disk(n, &w.volume, |n, id| match n.cloud.has(id) {
        true => n.cloud.hide(id),
        false => n.volumes.hide(id),
    });
    if let Err(e) = gone.await {
        log!("the snapshot for a backup of volume {} stays for now: {e}", w.volume);
    }
}
async fn begin(
    n: &Arc<Node>,
    w: &Work,
    run: &Id,
    shown: &Mutex<Option<PathBuf>>,
    told: &mut watch::Receiver<bool>,
) -> Result<(Made, Hidden), String> {
    if *told.borrow() {
        return Err("it was told to stop".into());
    }
    if !n.has_mains() {
        return Err("the machine runs on battery".into());
    }
    let password = password(&n.secrets, &w.key).await?;
    let place = Bucket(Signs::new(&n.s.courier(), &n.s.node, &w.volume, w.number));
    let gate = Arc::new(Gate::new(place, Rights::Backup));
    let from = on_disk(n, &w.volume, |n, id| match n.cloud.has(id) {
        true => n.cloud.show(id),
        false => n.volumes.show(id),
    })
    .await?;
    *shown.lock().unwrap() = Some(from.clone());
    let made = with_snapshot(n, w, run, &gate, &password, from, told).await?;
    Ok((made, password))
}
/// A restic for the test, beside the one that makes backups, and the program that compares.
fn trying(n: &Node, memory: u64) -> Restic {
    let unit =
        Unit { name: format!("{UNIT}-test"), with: "kermanich-node.service".into(), memory, limit: LIMIT };
    Restic {
        program: restic::PROGRAM.into(),
        run: n.s.run.join("backup-test"),
        unit: Some(unit),
        watch: Watch::default(),
    }
}
fn comparing(n: &Node) -> Restic {
    let r = trying(n, same::MEMORY);
    Restic { unit: r.unit.map(|u| Unit { name: same::UNIT.into(), ..u }), ..r }
}
/// Brings the backup back beside its snapshot, exactly as a real one would come, and compares every file.
async fn test_restore(
    n: &Arc<Node>,
    w: &Work,
    made: &Made,
    key: Hidden,
    snapshot: &Path,
    mut go: watch::Receiver<bool>,
    told: watch::Receiver<bool>,
) -> TestEnd {
    let from = BackupSource {
        volume: w.volume.clone(),
        number: w.number,
        snapshot: made.snapshot.clone(),
        key: w.key.clone(),
        files: made.files,
    };
    let mut ends = told.clone();
    let ordered = async {
        tokio::select! {
            r = tokio::time::timeout(ORDERED, go.wait_for(|g| *g)) => matches!(r, Ok(Ok(_))),
            _ = ends.wait_for(|t| *t) => false,
        }
    };
    if !ordered.await {
        return TestEnd::NotTried("the core did not order it, or the volume went away".into());
    }
    if let Some(why) = too_little(&from, sys::meminfo("MemAvailable")) {
        return TestEnd::NotTried(why);
    }
    let end = Arc::new(Mutex::new(None));
    let (me, found, snapshot) = (n.clone(), end.clone(), snapshot.to_owned());
    let id = w.volume.clone();
    let watch = w.test.as_ref().map(|run| watch_of(n, run)).unwrap_or_default();
    let (bytes, files) = (made.bytes, made.files);
    let r = sys::blocking(move || {
        // Each file takes at least one block, and its place in the table.
        let written = bytes.saturating_add(files.saturating_mul(4096 + 256));
        me.volumes.trial(
            &id,
            room(bytes, files),
            written,
            Some(&|to: &Path| {
                let work = compare(&me, &from, &key, &snapshot, to, &watch, told.clone());
                *found.lock().unwrap() = Some(tokio::runtime::Handle::current().block_on(work));
                Ok(())
            }),
        )
    })
    .await;
    let end = end.lock().unwrap().take();
    match (end, r) {
        // The disk for it is still there, and the next one takes it away. What was found is true all the same.
        (Some(end), r) => {
            r.unwrap_or_else(|e| log!("the disk for a test of volume {}: {e}", w.volume));
            end
        }
        (None, r) => TestEnd::NotTried(r.err().unwrap_or_default()),
    }
}
/// How large a disk these files need. Each has a place in the table of the file system.
fn room(bytes: u64, files: u64) -> u64 {
    let need = bytes.max(files.saturating_mul(16 << 10));
    // In whole 4 MiB, the unit of LVM.
    (need.saturating_add(need / 4).saturating_add(256 << 20) >> 22) << 22
}
fn too_little(from: &BackupSource, free: u64) -> Option<String> {
    (free < from.needs()).then(|| {
        format!(
            "to bring its {} files back a machine needs {} MiB of free memory, and this one has {} MiB",
            from.files,
            from.needs() >> 20,
            free >> 20
        )
    })
}
async fn compare(
    n: &Arc<Node>,
    from: &BackupSource,
    key: &Hidden,
    snapshot: &Path,
    to: &Path,
    watch: &Watch,
    mut told: watch::Receiver<bool>,
) -> TestEnd {
    let place = Bucket(Signs::new(&n.s.courier(), &n.s.node, &from.volume, from.number));
    let gate = Arc::new(Gate::new(place, Rights::Read));
    // The limit of a real one. With another the test would not notice that it is too low.
    let restic =
        Restic { watch: watch.clone(), ..trying(n, n.backups.more_back.of(&from.volume, from.limit())) };
    let second = comparing(n);
    let mut ends = told.clone();
    let stops = async {
        tokio::select! {
            () = tight(n, &from.volume, true) => "the disk for volumes is nearly full",
            _ = ends.wait_for(|t| *t) => "it was told to stop",
        }
    };
    let work = async {
        if let Err(e) = restic::restore(&restic, &gate, key, &from.snapshot, to, &mut told).await {
            // A place that does not answer says nothing about the backup.
            let away = gate.seen().away.is_some();
            let why = n.backups.more_back.after(&from.volume, from.limit(), e, sys::meminfo("MemAvailable"));
            return if away { TestEnd::NotTried(why) } else { TestEnd::Failed(why) };
        }
        match same::run(snapshot, to).await {
            Ok(files) => TestEnd::Same { files },
            Err(e) => {
                // One that hung is still there.
                second.end().await.unwrap_or_else(|e| log!("a test that has to end: {e}"));
                TestEnd::Failed(e)
            }
        }
    };
    let why = tokio::select! {
        biased;
        why = stops => why,
        end = work => return end,
    };
    for r in [&restic, &second] {
        r.end().await.unwrap_or_else(|e| log!("a test that has to end: {e}"));
    }
    TestEnd::NotTried(why.into())
}
/// Returns when a snapshot must not stay any longer. `both`: something is written into the pool of this machine, too.
async fn tight(n: &Node, id: &Id, both: bool) {
    loop {
        tokio::time::sleep(Duration::from_secs(1)).await;
        let cloud = n.cloud.has(id);
        if cloud && n.cloud.is_tight(id) || (both || !cloud) && n.volumes.is_tight() {
            return;
        }
    }
}
async fn on_disk<T: Send + 'static>(
    n: &Arc<Node>,
    id: &Id,
    f: impl FnOnce(&Node, &Id) -> Result<T, String> + Send + 'static,
) -> Result<T, String> {
    let (n, id) = (n.clone(), id.clone());
    sys::blocking(move || f(&n, &id)).await
}
/// Until it is made, or has to end: by order, or because the pool needs the room of the snapshot.
async fn with_snapshot(
    n: &Arc<Node>,
    w: &Work,
    run: &Id,
    gate: &Arc<Gate<Bucket<Signs>>>,
    password: &Hidden,
    from: PathBuf,
    told: &mut watch::Receiver<bool>,
) -> Result<Made, String> {
    let r = Restic { watch: watch_of(n, run), ..restic(n, n.backups.more.of(&w.volume, MEMORY)) };
    let made = restic::backup(&r, gate, password, &from, w.whole, &w.at, told);
    let why = tokio::select! {
        m = made => return m.map_err(|e| {
            n.backups.more.after(&w.volume, MEMORY, e, sys::meminfo("MemAvailable"))
        }),
        () = tight(n, &w.volume, false) => "the disk for volumes is nearly full, so its snapshot had to go",
    };
    r.end().await.map_err(|e| e.why)?;
    Err(why.into())
}

/// Brings the files of a backup onto a new disk. One at a time on a machine.
pub struct Bring {
    secrets: Arc<Secrets>,
    courier: PathBuf,
    node: Id,
    restic: Restic,
    one: tokio::sync::Mutex<()>,
    /// What the last order for a volume wants it to begin with.
    wanted: Mutex<BTreeMap<Id, Option<BackupSource>>>,
    /// The one that is being filled.
    now: Filled,
    /// How far that is.
    moves: Arc<Mutex<Moves>>,
    more: More,
}
/// The volume that is being filled, and its gate.
type Filled = Mutex<Option<(Id, Arc<Gate<Bucket<Signs>>>)>>;
/// Shorter breaks are nobody's business.
const QUIET: Duration = Duration::from_secs(10);
impl Bring {
    pub fn new(s: &Settings, secrets: Arc<Secrets>) -> Bring {
        let unit = Unit {
            name: format!("{UNIT}-back"),
            with: "kermanich-node.service".into(),
            memory: MEMORY,
            limit: LIMIT,
        };
        Bring {
            secrets,
            courier: s.courier(),
            node: s.node.clone(),
            restic: Restic {
                program: restic::PROGRAM.into(),
                run: s.run.join("backup-back"),
                unit: Some(unit),
                watch: Watch::default(),
            },
            one: Default::default(),
            wanted: Mutex::default(),
            now: Mutex::default(),
            moves: Arc::default(),
            more: More::default(),
        }
    }
    /// Before the order is carried out: that waits until the work on the volume has ended.
    pub fn note(&self, o: &VolumeOrder) {
        self.wanted.lock().unwrap().insert(o.volume.clone(), o.want.backup().cloned());
    }
    /// Why its files do not come at the moment, or how far they are. Empty: nobody knows yet, or it is not its turn.
    pub fn waits(&self, volume: &Id) -> String {
        let why = waits(&self.now, volume);
        let its = self.now.lock().unwrap().as_ref().is_some_and(|n| n.0 == *volume);
        let moves = self.moves.lock().unwrap();
        if why.is_empty() && its && moves.of > 0 { format!("its files come back: {moves}") } else { why }
    }
    /// After a start of the agent it goes on before the core has said anything.
    fn is_wanted(&self, volume: &Id, from: &BackupSource) -> bool {
        is_wanted(&self.wanted.lock().unwrap(), volume, from)
    }
    async fn files(&self, volume: &Id, from: &BackupSource, to: &Path) -> Result<(), String> {
        let _one = self.one.lock().await;
        let gone = || Err("the volume has another order by now".to_owned());
        if !self.is_wanted(volume, from) {
            return gone();
        }
        // One of an agent before us, that writes into a disk which has gone since.
        self.restic.end().await.map_err(|e| e.why)?;
        let password = password(&self.secrets, &from.key).await?;
        let place = Bucket(Signs::new(&self.courier, &self.node, &from.volume, from.number));
        let gate = Arc::new(Gate::new(place, Rights::Read));
        let mut restic = self.restic.clone();
        restic.unit.iter_mut().for_each(|u| u.memory = self.more.of(volume, from.limit()));
        let moves = self.moves.clone();
        *moves.lock().unwrap() = Moves::default();
        restic.watch.tell = Some(Arc::new(move |m| *moves.lock().unwrap() = m));
        let _now = Fills::new(&self.now, volume, &gate);
        let (_tell, mut told) = watch::channel(false);
        let other = async {
            while self.is_wanted(volume, from) {
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
        };
        let r = tokio::select! {
            r = restic::restore(&restic, &gate, &password, &from.snapshot, to, &mut told) =>
                return r.map_err(|e| self.more.after(volume, from.limit(), e, sys::meminfo("MemAvailable"))),
            () = other => gone(),
        };
        self.restic.end().await.map_err(|e| e.why)?;
        r
    }
}
fn is_wanted(wanted: &BTreeMap<Id, Option<BackupSource>>, volume: &Id, from: &BackupSource) -> bool {
    wanted.get(volume).is_none_or(|w| w.as_ref() == Some(from))
}
fn waits(now: &Filled, volume: &Id) -> String {
    waits_after(now, volume, QUIET)
}
fn waits_after(now: &Filled, volume: &Id, quiet: Duration) -> String {
    let seen = match &*now.lock().unwrap() {
        Some((id, gate)) if id == volume => gate.seen(),
        _ => return String::new(),
    };
    let long = seen.away.is_some_and(|t| t.elapsed() > quiet);
    let why = seen.trouble.filter(|_| long).unwrap_or_default();
    // Without the request of restic, which says nothing to a person.
    let why = why.split_once(": ").map_or(why.as_str(), |x| x.1);
    if why.is_empty() { String::new() } else { format!("{NOT_COMING}: {why}") }
}
struct Fills<'a>(&'a Filled);
impl Fills<'_> {
    fn new<'a>(at: &'a Filled, volume: &Id, gate: &Arc<Gate<Bucket<Signs>>>) -> Fills<'a> {
        *at.lock().unwrap() = Some((volume.clone(), gate.clone()));
        Fills(at)
    }
}
impl Drop for Fills<'_> {
    fn drop(&mut self) {
        *self.0.lock().unwrap() = None;
    }
}
impl Backups for Bring {
    /// On a thread that may block.
    fn bring(&self, volume: &Id, from: &BackupSource, to: &Path) -> Result<(), String> {
        log!("volume {volume}: the files of backup {} of volume {} come back", &from.snapshot, from.volume);
        tokio::runtime::Handle::current().block_on(self.files(volume, from, to))
    }
}
/// Only into a pipe: a person who tries it must not have it on their screen.
pub async fn print_key(s: &Settings, space: &str, secret: &str, version: &str) -> Result<(), String> {
    use std::io::{IsTerminal as _, Write as _};
    let mut out = std::io::stdout();
    if out.is_terminal() {
        return Err("this is a secret, and it does not go to a terminal".into());
    }
    let id = |t: &str| Id::parse(t).ok_or_else(|| format!("`{t}` is no ID"));
    let version = version.parse().map_err(|_| format!("`{version}` is no number"))?;
    let key = VersionRef { namespace: id(space)?, secret: id(secret)?, version };
    let mut secrets = Secrets::new(&s.data.join(vault::ENVELOPES), s.courier(), &s.installation, &s.node);
    // As the agent says it, or the courier would note another one.
    secrets.identity = joining::identity_key(&s.data).ok().map(|k| k.public());
    let p = password(&secrets, &key).await?;
    out.write_all(p.reveal()).and_then(|()| out.flush()).map_err(|e| e.to_string())
}
async fn password(secrets: &Secrets, key: &VersionRef) -> Result<Hidden, String> {
    // The envelope is asked for under the ID of the secret, because no copy needs it.
    let sealed = secrets.fetch_new(&key.secret).await.map_err(|e| format!("its key does not come: {e}"))?;
    let opened = secrets.open(&key.secret, &sealed).map_err(|e| format!("its key: {e}"))?;
    let found = find(&opened, key, "password").cloned();
    found.ok_or_else(|| "the courier has sent another key".into())
}

/// Every request is signed by the courier, which decides whether this machine may do it.
struct Signs {
    /// For the authority that the courier has named last. Made anew when it names another one.
    client: Mutex<Option<(Option<String>, reqwest::Client)>>,
    courier: PathBuf,
    node: Id,
    volume: Id,
    number: u32,
    since: Instant,
}
impl Signs {
    fn new(courier: &Path, node: &Id, volume: &Id, number: u32) -> Signs {
        Signs {
            client: Mutex::default(),
            courier: courier.into(),
            node: node.clone(),
            volume: volume.clone(),
            number,
            since: Instant::now(),
        }
    }
    fn client(&self, ca: &Option<String>) -> Result<reqwest::Client, String> {
        let mut last = self.client.lock().unwrap();
        if let Some((_, c)) = last.as_ref().filter(|l| l.0 == *ca) {
            return Ok(c.clone());
        }
        // What is signed goes to the host for which it is signed, and nowhere else.
        let stay = reqwest::redirect::Policy::none();
        let mut b = reqwest::Client::builder().user_agent("kermanich-node").redirect(stay);
        b = b.connect_timeout(Duration::from_secs(10)).read_timeout(Duration::from_secs(60));
        if let Some(t) = ca {
            let l = reqwest::Certificate::from_pem_bundle(t.as_bytes()).map_err(|e| e.to_string())?;
            if l.is_empty() {
                return Err("the authority of the place has no certificate in it".into());
            }
            b = b.tls_certs_only(l);
        }
        let c = b.build().map_err(|e| e.to_string())?;
        *last = Some((ca.clone(), c.clone()));
        Ok(c)
    }
    /// A refusal ends the backup. At the beginning it can come from a courier that has not heard of it yet.
    fn refused(code: &str, text: String, age: Duration) -> Trouble {
        if code == "NotAllowed" && age > SOON { Trouble::No(text) } else { Trouble::Away(text) }
    }
}
/// `reqwest` itself only says that sending failed.
fn causes(e: &dyn std::error::Error) -> String {
    let all = std::iter::successors(Some(e), |e| e.source()).map(ToString::to_string);
    all.collect::<Vec<_>>().join(": ")
}
impl Sender for Signs {
    fn sign(&self, ask: Ask) -> Said<'_, Signed> {
        Box::pin(async move {
            let (node, volume) = (self.node.clone(), self.volume.clone());
            let q = Request::BackupFile { node, volume, number: self.number, ask };
            match wire::call(&self.courier, &q).await {
                Ok(Reply::BackupFile(s)) => Ok(s),
                Ok(_) => Err(Trouble::No("the courier gave another kind of answer".into())),
                Err(f) => Err(Signs::refused(&f.code, f.text, self.since.elapsed())),
            }
        })
    }
    fn send(&self, q: Signed, body: Bytes) -> Said<'_, Answer> {
        Box::pin(async move {
            let no = |e: String| Trouble::No(format!("a request that cannot be sent: {e}"));
            let away = |e: reqwest::Error| Trouble::Away(format!("{}: {}", q.host, causes(&e.without_url())));
            let method = reqwest::Method::from_bytes(q.method.as_bytes()).map_err(|e| no(e.to_string()))?;
            let url = format!("{}://{}{}", if q.tls { "https" } else { "http" }, q.host, q.target);
            let mut r = self.client(&q.ca).map_err(no)?.request(method, url);
            // The client says the host itself.
            for (k, v) in q.headers.iter().filter(|h| h.0 != "host") {
                let mut v = http::HeaderValue::from_str(v).map_err(|e| no(e.to_string()))?;
                v.set_sensitive(true);
                r = r.header(k, v);
            }
            let a = r.body(body).send().await.map_err(away)?;
            let status = a.status().as_u16();
            let length = a.headers().get(http::header::CONTENT_LENGTH);
            let length = length.and_then(|l| l.to_str().ok()?.parse().ok());
            Ok(Answer { status, length, body: a.bytes().await.map_err(away)? })
        })
    }
}

impl Node {
    /// Not on battery, and not going down.
    pub fn has_mains(&self) -> bool {
        let care = self.care.lock().unwrap();
        let on_battery = |p: PowerIs| matches!(p, PowerIs::Battery | PowerIs::Low);
        care.power.as_ref().is_none_or(|p| !on_battery(p.is) && p.down.is_none())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(n: u128) -> Id {
        Id::from_parts(5, n)
    }
    #[test]
    fn the_same_order_again_begins_nothing() {
        let d = Desk::default();
        let told = d.begin(&id(1), &id(9)).unwrap().expect("a new one");
        assert!(d.begin(&id(1), &id(9)).unwrap().is_none());
        assert!(!*told.borrow());
        // Its end is said again to a core that has not heard it.
        let said = BackupSaid { run: id(1), end: Err("no".into()) };
        assert!(d.end(&said, None).is_none());
        assert_eq!(d.begin(&id(1), &id(9)).unwrap_err(), said);
        // Another one stops the one before, whose end does not touch the new one.
        let two = d.begin(&id(2), &id(9)).unwrap().unwrap();
        let three = d.begin(&id(3), &id(9)).unwrap().unwrap();
        assert!(*two.borrow() && !*three.borrow());
        d.end(&BackupSaid { run: id(2), end: Err("it was told to stop".into()) }, None);
        assert!(d.begin(&id(3), &id(9)).unwrap().is_none(), "it still runs");
    }
    #[test]
    fn a_volume_that_leaves_ends_its_backup() {
        let d = Desk::default();
        let told = d.begin(&id(1), &id(9)).unwrap().unwrap();
        d.leaves(&id(8), &VolumeWant::Trashed);
        assert!(!*told.borrow(), "another volume");
        d.leaves(&id(9), &VolumeWant::Trashed);
        assert!(*told.borrow());
    }
    #[tokio::test(start_paused = true)]
    async fn a_person_hears_why_the_files_do_not_come() {
        let none = Path::new("/nowhere/courier.sock");
        let place = Bucket(Signs::new(none, &id(1), &id(2), 1));
        let gate = Arc::new(Gate::new(place, Rights::Read));
        let now = Mutex::default();
        let _now = Fills::new(&now, &id(2), &gate);
        assert_eq!((waits(&now, &id(2)), waits(&now, &id(3))), (String::new(), String::new()));
        let d = std::env::temp_dir().join(format!("kerm-waits-{}", std::process::id()));
        let _ = std::fs::remove_file(&d);
        let l = tokio::net::UnixListener::bind(&d).unwrap();
        let _serves = tokio::spawn(gate.clone().serve(l));
        let ask = async || {
            use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
            let mut s = tokio::net::UnixStream::connect(&d).await.unwrap();
            s.write_all(b"GET /config HTTP/1.1\r\nhost: x\r\nconnection: close\r\n\r\n").await.unwrap();
            let mut all = String::new();
            s.read_to_string(&mut all).await.unwrap();
            assert!(all.starts_with("HTTP/1.1 503"), "{all}");
        };
        ask().await;
        assert_eq!(waits(&now, &id(2)), "", "a short break is nobody's business");
        std::thread::sleep(Duration::from_millis(20));
        let said = waits_after(&now, &id(2), Duration::from_millis(10));
        assert!(
            said.starts_with("its backup does not come at the moment: ") && !said.contains("GET"),
            "{said}"
        );
        assert_eq!(waits_after(&now, &id(3), Duration::ZERO), "", "another volume");
        let _ = std::fs::remove_file(&d);
    }
    #[test]
    fn a_test_begins_when_the_core_orders_it() {
        let d = Desk::default();
        let told = d.begin(&id(1), &id(9)).unwrap().unwrap();
        let made = Made { snapshot: "a".repeat(64), files: 1, bytes: 1, sent: 1, took_ms: 1 };
        let said = BackupSaid { run: id(1), end: Ok(made) };
        let go = d.end(&said, Some(&id(2))).expect("it goes on");
        // The core asks again for the backup, because it has not heard of it, and forgets it after that.
        assert_eq!(d.begin(&id(1), &id(9)).unwrap_err(), said);
        d.stop(|n| n.run == id(1));
        assert!(!*told.borrow() && !*go.borrow(), "neither ended nor begun");
        assert_eq!(d.test(&id(2)), None);
        assert!(*go.borrow());
        d.leaves(&id(9), &VolumeWant::Trashed);
        assert!(*told.borrow(), "the snapshot must not hold the volume");
        let end = BackupTested { run: id(2), took_ms: 5, end: TestEnd::Same { files: 1 } };
        d.end_test(&end);
        assert_eq!(d.test(&id(2)), Some(end), "as often as the core asks");
        // An agent that was started again knows nothing of it, and must not let the core wait.
        let new = Desk::default().test(&id(2)).unwrap().end;
        assert!(matches!(new, TestEnd::NotTried(_)), "{new:?}");
    }
    #[test]
    fn another_order_ends_the_work_for_the_old_one() {
        let key = VersionRef { namespace: id(1), secret: id(2), version: 1 };
        let of = |s: &str| BackupSource {
            volume: id(3),
            number: 1,
            snapshot: s.into(),
            key: key.clone(),
            files: 1,
        };
        let mut wanted = BTreeMap::new();
        assert!(is_wanted(&wanted, &id(9), &of("a")), "after a start it goes on before the core speaks");
        wanted.insert(id(9), Some(of("a")));
        assert!(is_wanted(&wanted, &id(9), &of("a")));
        assert!(!is_wanted(&wanted, &id(9), &of("b")));
        wanted.insert(id(9), None);
        assert!(!is_wanted(&wanted, &id(9), &of("a")), "it goes to the trash");
    }
    #[test]
    fn one_that_had_too_little_memory_gets_more() {
        let (m, two) = (More::default(), 2 << 30);
        let f = |short| Failed { why: "it stood still".into(), short, locked: false };
        assert_eq!(m.after(&id(1), two, f(false), 0), "it stood still");
        assert_eq!(m.of(&id(1), two), two, "another reason needs no more");
        let why = m.after(&id(1), two, f(true), 1 << 30);
        assert!(why.contains("It had 2048 MiB") && why.contains("only 1024 MiB free"), "{why}");
        assert_eq!(m.of(&id(1), two), two, "it is not here");
        let why = m.after(&id(1), two, f(true), 8 << 30);
        assert!(why.ends_with("It had 2048 MiB, and the next try gets 3072 MiB"), "{why}");
        m.after(&id(1), two, f(true), 8 << 30);
        assert_eq!((m.of(&id(1), two), m.of(&id(2), two)), (4 << 30, two));
    }
    #[test]
    fn a_test_needs_room_and_memory_like_a_real_one() {
        let key = VersionRef { namespace: id(1), secret: id(2), version: 1 };
        let of = |files| BackupSource {
            volume: id(1),
            number: 1,
            snapshot: String::new(),
            key: key.clone(),
            files,
        };
        assert_eq!(too_little(&of(100_000), 1 << 30), None);
        let why = too_little(&of(1_900_000), 1 << 30).unwrap();
        assert!(why.contains("1900000 files") && why.contains("1024 MiB"), "{why}");
        assert!(room(0, 1_000_000) > 1_000_000 * (16 << 10));
        assert!(room(40 << 30, 10) > 44 << 30 && room(40 << 30, 10).is_multiple_of(4 << 20));
        assert!(of(1_900_000).limit() > 1_647_172 << 10, "what restic took for so many");
    }
    #[test]
    fn a_courier_that_is_behind_is_asked_again_and_not_for_ever() {
        let r = |code, s| Signs::refused(code, "x".into(), Duration::from_secs(s));
        assert_eq!(r("NotAllowed", 5), Trouble::Away("x".into()));
        assert_eq!(r("NotAllowed", 60), Trouble::No("x".into()));
        assert_eq!(r("NoCourier", 60), Trouble::Away("x".into()));
    }
}
