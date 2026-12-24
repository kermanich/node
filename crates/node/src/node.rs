//! The agent: what is on disk, one worker per copy, and the real machine behind them.
use crate::trial::Trial;
use crate::{
    backups::Bring,
    changes::{Change, Changes},
    checks,
    copy::{Held, Host, Kept, Msg, Step, Trouble, Worker},
    ebs::{self, Cloud, Nvme},
    edge::{self, EdgeProxy},
    identity::Identity,
    images::{self, Images},
    joining::Cores,
    log,
    moving::Moves,
    neighbours::{Far, Neighbours},
    net,
    rbd::Programs,
    sandbox::Given,
    sandbox::{Sandbox, Slot},
    secrets::{Secrets, find},
    sessions::Sessions,
    settings::Settings,
    space::Space,
    sys,
    traffic::{Front, Local, Names, Traffic},
    tunnel::Tunnel,
    vault,
    volumes::{Disks, Keys, Lvm, Volumes},
};
use kermanich_hold::{
    logs,
    plan::{Order, Status, read_json, write_file, write_json},
    runtime::{Crun, Runtime, cgroup},
};
use kermanich_model::Id;
use kermanich_proto::{
    node::*,
    secrets::{Hidden, Opened, Sealed, VersionRef},
    wire,
};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    fs, io,
    net::Ipv4Addr,
    path::PathBuf,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::Duration,
};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::UnixStream,
    sync::mpsc,
};

const FIRST_SLOT: u8 = 3;
const LAST_SLOT: u8 = 254;
/// An address rests this long before another copy gets it.
const REST_MS: u64 = 600_000;

/// What the core has to know. Sent when it changes, and completely after each connection.
#[derive(Default)]
pub struct Outbox {
    pub copies: Mutex<BTreeMap<Id, CopyState>>,
    pub volumes: Mutex<BTreeMap<Id, VolumeState>>,
    pub live: Mutex<Option<mpsc::UnboundedSender<FromNode>>>,
}
impl Outbox {
    pub fn send(&self, m: FromNode) {
        if let Some(l) = &*self.live.lock().unwrap() {
            let _ = l.send(m);
        }
    }
}
#[derive(Default)]
struct Slots {
    used: BTreeMap<u8, Id>,
    /// When an address was given back.
    freed: BTreeMap<u8, u64>,
    last: u8,
}

pub struct Node {
    pub s: Settings,
    pub images: Images,
    pub secrets: Arc<Secrets>,
    pub identity: Identity,
    pub volumes: Arc<Volumes<Lvm>>,
    pub trial: Arc<Trial>,
    /// Disks of the cloud. A volume is either here or there.
    pub cloud: Arc<Cloud<Nvme, Programs>>,
    pub traffic: Arc<Mutex<Traffic>>,
    pub front: Arc<Mutex<Front>>,
    /// As last seen. `None` also while nobody has ordered a volume, because the first look makes the pool.
    pub pool: Mutex<Option<Pool>>,
    /// About the machine itself, as last seen.
    pub care: Mutex<Care>,
    pub desk: crate::updates::Desk,
    pub trims: crate::trim::Trims,
    pub fall: crate::ups::Fall,
    pub backups: crate::backups::Desk,
    bring: Arc<Bring>,
    changes: Arc<Changes>,
    pub names: Names,
    pub doors: Arc<crate::ways::Doors>,
    pub out: Outbox,
    pub edge: EdgeProxy,
    pub moves: Arc<Moves>,
    pub past: crate::numbers::Past,
    pub sessions: Sessions,
    pub cores: Cores,
    /// Why keys of this node did not open when the agent started. It starts anew when they do.
    pub locked: Option<String>,
    pub tunnel: Tunnel,
    pub neighbours: Neighbours,
    slots: Mutex<Slots>,
    workers: Mutex<HashMap<Id, mpsc::UnboundedSender<Msg>>>,
    revisions: Mutex<BTreeMap<Id, u64>>,
    /// Copies whose folder cannot be read. They keep running and are only reported.
    damaged: Mutex<BTreeSet<Id>>,
    /// Assignments that could not be written down, and so were not started.
    unwritten: Mutex<BTreeMap<Id, Assignment>>,
    counter: AtomicU64,
    /// The core said that nobody goes back to the release before.
    pub may_seal: AtomicBool,
}

impl Node {
    pub fn new(s: Settings) -> io::Result<Arc<Node>> {
        use std::os::unix::fs::DirBuilderExt;
        let dir = |p: PathBuf, mode| fs::DirBuilder::new().recursive(true).mode(mode).create(p);
        // Programs of copies have to pass through it to their volumes, and nobody has to look inside.
        dir(s.data.clone(), 0o711)?;
        fs::set_permissions(&s.data, std::os::unix::fs::PermissionsExt::from_mode(0o711))?;
        for d in ["copies", "gone", "images", "volumes", "volume-keys", "edge"] {
            dir(s.data.join(d), 0o700)?;
        }
        dir(s.run.clone(), 0o711)?;
        dir(s.run.join("copies"), 0o711)?;
        dir(s.run.join("volumes"), 0o700)?;
        let names = Names::default();
        let mut traffic = Traffic::new(&s.data, &s.run, s.hosts_file.clone(), names.clone(), s.node.clone())?;
        let moves = Arc::new(Moves::new(&s.data)?);
        traffic.set_speakers_quietly(moves.speakers());
        let front = traffic.front.clone();
        let doors = traffic.doors.clone();
        let traffic = Arc::new(Mutex::new(traffic));
        let courier = s.courier();
        let cores = Cores::new(&s.data)?;
        let mut secrets = Secrets::new(&s.data.join(vault::ENVELOPES), courier, &s.installation, &s.node);
        secrets.identity = cores.key.as_ref().ok().map(|k| k.public());
        // The tunnel's key is made later, and is looked at here only if it is there.
        let locked = cores.key.as_ref().err().or(secrets.trouble()).cloned();
        let locked = locked.or_else(|| vault::locked(&s.data));
        let secrets = Arc::new(secrets);
        let bring = Arc::new(Bring::new(&s, secrets.clone()));
        let trial = Arc::new(Trial::new(s.mode.clone(), &s.data));
        let freed = read_json(&s.data.join("slots")).unwrap_or_default().unwrap_or_default();
        Ok(Arc::new(Node {
            images: Images::new(s.data.join("images"), &s.plain_http, images::beside_us())?,
            identity: Identity::default(),
            cloud: Arc::new(
                Cloud::new(
                    s.data.join("cloud-volumes"),
                    Nvme::new(s.run.join("volumes")),
                    Programs,
                    Box::new(Shelf { dir: s.data.join("volume-keys"), secrets: secrets.clone() }),
                )?
                .with(bring.clone()),
            ),
            volumes: Arc::new(
                Volumes::new(
                    s.data.join("volumes"),
                    Lvm::new(&s),
                    Box::new(Shelf { dir: s.data.join("volume-keys"), secrets: secrets.clone() }),
                    trial.clone(),
                )?
                .with(bring.clone()),
            ),
            trial,
            secrets,
            pool: Mutex::default(),
            care: Mutex::default(),
            desk: crate::updates::Desk::new(&s.data),
            trims: crate::trim::Trims::new(&s.data, &s.node),
            fall: crate::ups::Fall::new(&s.run),
            backups: Default::default(),
            bring,
            changes: Changes::new(traffic.clone()),
            traffic,
            front,
            names,
            doors,
            out: Outbox::default(),
            edge: EdgeProxy::new(&s)?,
            moves,
            past: Default::default(),
            sessions: Sessions::default(),
            cores,
            locked,
            tunnel: Tunnel::new(&s.data, &s.run),
            neighbours: Neighbours::default(),
            slots: Mutex::new(Slots { freed, last: FIRST_SLOT - 1, ..Default::default() }),
            workers: Mutex::default(),
            revisions: Mutex::default(),
            damaged: Mutex::default(),
            unwritten: Mutex::default(),
            counter: AtomicU64::new(0),
            may_seal: Default::default(),
            s,
        }))
    }
    pub fn keep(&self, copy: &Id) -> PathBuf {
        self.s.data.join("copies").join(copy.as_str())
    }
    pub fn sandbox(&self, copy: &Id) -> Sandbox {
        let run = self.s.run.join("copies").join(copy.as_str());
        Sandbox {
            node_name: self.s.name.clone(),
            copy: copy.to_string(),
            run,
            keep: self.keep(copy),
            space: Space::new(&self.s.data),
            packet_size: 0,
        }
    }
    /// A control group name below a container for one check or session.
    pub fn sub_group(&self) -> String {
        format!("x-{}-{}", std::process::id(), self.counter.fetch_add(1, Ordering::Relaxed))
    }
    pub fn runtime(&self, copy: &Id) -> Crun {
        Crun { root: self.sandbox(copy).run.join("crun") }
    }

    // ---- what is on disk ----

    fn load(&self, copy: &Id) -> Result<(Assignment, Kept), String> {
        let dir = self.keep(copy);
        let a = fs::read(dir.join("assignment")).map_err(|e| format!("assignment: {e}"))?;
        let a: Assignment = wire::decode(&a).map_err(|e| format!("assignment: {e}"))?;
        if a.copy != *copy {
            return Err("the assignment is for another copy".into());
        }
        let mut k: Kept = match read_json(&dir.join("state")) {
            Ok(k) => k.unwrap_or_default(),
            Err(e) => return Err(format!("state: {e}")),
        };
        if a.restart != Restart::Always
            && k.job.is_none()
            && let Ok(Some(j)) = read_json(&dir.join("ended"))
        {
            k.job = Some(j);
            k.step = k.step.max(Step::Finished);
        }
        if dir.join("stop").exists() {
            k.step = k.step.max(Step::Stopping);
        }
        Ok((a, k))
    }
    /// The address of a copy whose notes cannot be read: its folder belongs to its range of user IDs.
    fn slot_on_machine(&self, copy: &Id) -> Option<u8> {
        use std::os::unix::fs::MetadataExt;
        let group = fs::metadata(self.sandbox(copy).run).ok()?.gid();
        (FIRST_SLOT..=LAST_SLOT).find(|n| Slot(*n).first_id() == group)
    }
    pub fn load_kept(&self, copy: &Id) -> Option<Kept> {
        read_json(&self.keep(copy).join("state")).ok().flatten()
    }
    /// Takes over what runs and starts what is missing. Needs nobody but this machine.
    pub async fn recover(self: &Arc<Self>) {
        let list = match fs::read_dir(self.s.data.join("copies")) {
            Ok(l) => l,
            Err(e) => return log!("cannot read the copies on disk: {e}"),
        };
        let ids: Vec<Id> =
            list.flatten().filter_map(|e| Id::parse(&e.file_name().to_string_lossy())).collect();
        let mut found = Vec::new();
        for id in ids {
            self.end_sessions(&id);
            match self.load(&id) {
                Ok((a, k)) => {
                    if let Some(s) = k.slot {
                        let who = (own_address(&a, Slot(s)), a.workload_id.clone());
                        if !edge::is_proxy(&id) {
                            self.traffic.lock().unwrap().set_own_quietly(&id, who);
                        }
                        self.slots.lock().unwrap().used.insert(s, id.clone());
                    }
                    found.push((a, k));
                }
                // An assignment that was never complete did not lead to anything.
                Err(_) if !self.keep(&id).join("assignment").exists() && !self.sandbox(&id).run.exists() => {
                    let _ = fs::remove_dir_all(self.keep(&id));
                }
                Err(e) => {
                    log!("copy {id} is damaged on disk and left alone: {e}");
                    self.damaged.lock().unwrap().insert(id.clone());
                    if let Some(s) = self.slot_on_machine(&id) {
                        self.slots.lock().unwrap().used.insert(s, id.clone());
                    }
                    let mut s = blank(&id, 0, Phase::Waiting, self.now());
                    s.reason = "Damaged".into();
                    s.text = format!("the node cannot read its notes about this copy: {e}");
                    self.out.copies.lock().unwrap().insert(id, s);
                }
            }
        }
        let gone = fs::read_dir(self.s.data.join("gone")).into_iter().flatten().flatten();
        for e in gone {
            let old = e
                .metadata()
                .and_then(|m| m.modified())
                .is_ok_and(|t| t.elapsed().is_ok_and(|a| a > Duration::from_millis(KEEP_GONE_MS)));
            if old {
                let _ = fs::remove_file(e.path());
            } else if let Ok(Some(s)) = read_json::<CopyState>(&e.path()) {
                // An agent of an older version, that was here for a while, does not know this folder.
                if let Some(left) = Space::new(&self.s.data).of(s.copy.as_str()).filter(|d| d.exists()) {
                    let _ = fs::remove_dir_all(left);
                }
                self.traffic.lock().unwrap().set_local_quietly(&s.copy, Local::Leaving);
                self.out.copies.lock().unwrap().insert(s.copy.clone(), s);
            }
        }
        log!("{} copies on disk", found.len());
        for (a, k) in found {
            self.start_worker(a, k, true);
        }
    }
    /// Copies that went long ago. Until then each is told to every core that we meet, because it may not
    /// know it yet.
    fn forget_old(&self) {
        let now = self.now();
        let mut all = self.out.copies.lock().unwrap();
        let old = old_ones(&all, now);
        for (id, forget) in old {
            if forget {
                all.remove(&id);
                self.traffic.lock().unwrap().forget(&id);
                let _ = fs::remove_file(self.s.data.join("gone").join(id.as_str()));
            } else if let Some(s) = all.get_mut(&id) {
                s.last_output = String::new();
            }
        }
    }
    /// Commands that an earlier agent had started in a container.
    fn end_sessions(&self, copy: &Id) {
        let g = self.sandbox(copy).group();
        for c in fs::read_dir(g).into_iter().flatten().flatten() {
            for x in fs::read_dir(c.path()).into_iter().flatten().flatten() {
                if x.file_name().to_string_lossy().starts_with("x-") {
                    cgroup::kill(&x.path());
                    let _ = cgroup::remove(&x.path());
                }
            }
        }
    }
    fn start_worker(self: &Arc<Self>, a: Assignment, k: Kept, found: bool) {
        let (to, mut from) = mpsc::unbounded_channel();
        self.revisions.lock().unwrap().insert(a.copy.clone(), a.revision);
        let copy = a.copy.clone();
        if self.fall.comes(&a) {
            let _ = to.send(Msg::Rest);
        }
        self.workers.lock().unwrap().insert(copy.clone(), to);
        let (tx, rx) = mpsc::channel(16);
        let n = self.clone();
        tokio::spawn(async move {
            let w = Worker::new(n.clone(), Arc::new(a), k, rx);
            let w = tokio::spawn(if found { w.found() } else { w }.run());
            while let Some(m) = from.recv().await {
                if tx.send(m).await.is_err() {
                    break;
                }
            }
            if let Err(e) = w.await {
                log!("the worker of copy {copy} failed: {e}");
            }
            n.workers.lock().unwrap().remove(&copy);
            n.fall.gone(&copy);
        });
    }
    fn tell(&self, copy: &Id, m: Msg) -> bool {
        self.workers.lock().unwrap().get(copy).is_some_and(|w| w.send(m).is_ok())
    }
    /// These end now, and start again with the machine.
    pub fn rest(&self, copies: Vec<Id>) {
        for c in copies {
            self.tell(&c, Msg::Rest);
        }
    }
    pub fn wake_all(&self) {
        for w in self.workers.lock().unwrap().values() {
            let _ = w.send(Msg::Wake);
        }
    }

    // ---- orders from the core ----

    pub async fn assign(self: &Arc<Self>, a: Assignment) {
        let copy = a.copy.clone();
        let gone = self.out.copies.lock().unwrap().get(&copy).filter(|s| s.phase == Phase::Gone).cloned();
        if let Some(s) = gone {
            // An ID is never used again.
            return self.out.send(FromNode::Copy(s));
        }
        let known = self.revisions.lock().unwrap().get(&copy).copied();
        if known.is_some_and(|r| r >= a.revision) {
            return;
        }
        let dir = self.keep(&copy);
        let b = wire::encode(&a);
        let written = sys::blocking(move || {
            fs::create_dir_all(&dir)?;
            write_file(&dir.join("assignment"), &b?, 0o600)?;
            fs::File::open(dir.parent().unwrap())?.sync_all()
        });
        if let Err(e) = written.await {
            let mut s = blank(&copy, a.revision, Phase::Waiting, self.now());
            s.reason = "DiskProblem".into();
            s.text = format!("cannot write down the assignment, so it is not started: {e}");
            self.unwritten.lock().unwrap().insert(copy, a);
            return self.report(s);
        }
        self.unwritten.lock().unwrap().remove(&copy);
        if known.is_some() {
            self.revisions.lock().unwrap().insert(copy.clone(), a.revision);
            self.tell(&copy, Msg::Assign(Arc::new(a)));
            return;
        }
        // A damaged copy is repaired by its assignment. What it was doing is unknown, so a holder
        // that still runs is taken over.
        let was_damaged = self.damaged.lock().unwrap().remove(&copy);
        let k = self.load(&copy).map_or_else(|_| Kept::default(), |l| l.1);
        let k = Kept { slot: k.slot.or_else(|| self.slot_on_machine(&copy)), ..k };
        if let (true, Some(s), false) = (was_damaged, k.slot, edge::is_proxy(&copy)) {
            // Its programs run already, so nobody builds it and says who it is.
            let who = (own_address(&a, Slot(s)), a.workload_id.clone());
            if let Err(e) = self.changes.put(Change::Own(copy.clone(), Some(who))).await {
                log!("network: {e}");
            }
        }
        self.start_worker(a, k, false);
    }
    pub fn keep_running(&self, copy: &Id) {
        self.tell(copy, Msg::Keep);
    }
    pub async fn stop(self: &Arc<Self>, copy: Id, reason: String) {
        log!("copy {copy}: stop, {reason}");
        self.unwritten.lock().unwrap().remove(&copy);
        let dir = self.keep(&copy);
        if dir.exists()
            && let Err(e) = sys::blocking(move || write_file(&dir.join("stop"), b"", 0o600)).await
        {
            log!("copy {copy}: cannot write down the stop: {e}");
        }
        if self.tell(&copy, Msg::Stop) {
            return;
        }
        // Unknown, gone or damaged: whatever hangs off this ID is taken apart, then it is gone.
        let known = self.out.copies.lock().unwrap().get(&copy).cloned();
        let mut s = known.unwrap_or_else(|| blank(&copy, 0, Phase::Gone, self.now()));
        let slot = self.slots.lock().unwrap().used.iter().find(|u| *u.1 == copy).map(|u| *u.0);
        while let Err(e) = self.take_apart(&copy, slot, true).await {
            if s.text != e {
                (s.phase, s.reason, s.text) = (Phase::Leaving, "StillBusy".into(), e);
                self.report(s.clone());
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        (s.phase, s.ready, s.at) = (Phase::Gone, false, self.now());
        (s.reason, s.text) = Default::default();
        self.damaged.lock().unwrap().remove(&copy);
        self.report(s.clone());
        self.forget(&s, slot).await;
    }
    async fn try_unwritten(self: &Arc<Self>) {
        let all: Vec<Assignment> = self.unwritten.lock().unwrap().values().cloned().collect();
        for a in all {
            self.assign(a).await;
        }
    }
    /// Brings the keys of a volume to this machine, once. Later it opens without the core.
    async fn volume_keys(&self, id: &Id, wanted: &[VersionRef]) {
        let shelf = Shelf { dir: self.s.data.join("volume-keys"), secrets: self.secrets.clone() };
        // Once a volume was made from a snapshot, the key of that snapshot has no business here any more.
        if wanted.is_empty()
            || shelf.holds(id) == wanted.len() && wanted.iter().all(|w| shelf.key(id, w).is_ok())
        {
            return;
        }
        let r = async {
            let sealed = self.secrets.fetch_new(id).await?;
            let b = wire::encode(&sealed).map_err(|e| e.to_string())?;
            // What opens now replaces nothing that opened before: the old one lacked something.
            let o = self.secrets.open(id, &sealed)?;
            if let Some(w) = wanted.iter().find(|w| find(&o, w, "key").is_none()) {
                return Err(format!("the courier sent no key for {}", w.secret));
            }
            write_file(&shelf.dir.join(id.as_str()), &b, 0o600).map_err(|e| e.to_string())
        };
        if let Err(e) = r.await
            && !wanted.iter().all(|w| shelf.key(id, w).is_ok())
        {
            log!("volume {id}: its key does not come: {e}");
        }
    }
    pub async fn volume(self: &Arc<Self>, o: VolumeOrder) {
        self.bring.note(&o);
        self.backups.leaves(&o.volume, &o.want);
        if let VolumeWant::Exists { key: Some(k), from, .. } = &o.want {
            let of_source = from.as_ref().and_then(|f| f.key.as_ref());
            let all: Vec<VersionRef> = [Some(k), of_source].into_iter().flatten().cloned().collect();
            self.volume_keys(&o.volume, &all).await;
        }
        let keys = ebs::keys_of(&o.want);
        if !keys.is_empty() {
            self.volume_keys(&o.volume, &keys).await;
        }
        let (v, c) = (self.volumes.clone(), self.cloud.clone());
        let (id, revision, fills) = (o.volume.clone(), o.revision, o.want.backup().is_some());
        let work = sys::blocking(move || match &o.want {
            VolumeWant::Exists { .. }
            | VolumeWant::Trashed
            | VolumeWant::Destroyed
            | VolumeWant::Captured { .. }
            | VolumeWant::Copy { .. }
            | VolumeWant::Base { .. }
            | VolumeWant::CopyGone { .. } => v.order(o),
            _ => c.order(o),
        });
        let news = async {
            let mut said = String::new();
            loop {
                tokio::time::sleep(Duration::from_secs(2)).await;
                let waits = self.bring.waits(&id);
                if waits != said {
                    said.clone_from(&waits);
                    self.out.send(FromNode::Filling { volume: id.clone(), revision, waits });
                }
            }
        };
        let s = tokio::select! {
            s = work => s,
            () = news, if fills => unreachable!("it only talks"),
        };
        if matches!(s.state, VolumeIs::Destroyed | VolumeIs::Released) {
            let _ = fs::remove_file(self.s.data.join("volume-keys").join(s.volume.as_str()));
        }
        self.volume_state(s);
        self.wake_all();
    }
    /// The volumes know nothing of when they were trimmed.
    fn with_trim(&self, s: VolumeState) -> VolumeState {
        VolumeState { trim: self.trims.of(&s.volume), ..s }
    }
    /// It was trimmed: the core hears of it, whatever else is as before.
    pub fn say_again(&self, id: &Id) {
        let last = self.out.volumes.lock().unwrap().get(id).cloned();
        last.into_iter().for_each(|s| self.volume_state(s));
    }
    fn volume_state(&self, s: VolumeState) {
        let s = self.with_trim(s);
        let old = self.out.volumes.lock().unwrap().insert(s.volume.clone(), s.clone());
        if s.state == VolumeIs::Failed && old.as_ref() != Some(&s) {
            log!("volume {}: {}", s.volume, s.text);
        }
        self.out.send(FromNode::Volume(s));
    }
    /// Looks again at local volumes whose last order did not work, or at all of them.
    pub async fn look_at_volumes(self: &Arc<Self>, all: bool) {
        let v = self.volumes.clone();
        for id in sys::blocking(move || v.all()).await {
            let last = self.out.volumes.lock().unwrap().get(&id).cloned();
            if !all && last.as_ref().is_some_and(|s| s.state != VolumeIs::Failed) {
                continue;
            }
            self.volume_keys(&id, &self.volumes.needs(&id)).await;
            let v = self.volumes.clone();
            let s = sys::blocking(move || v.state(&id)).await;
            if last.as_ref() != Some(&self.with_trim(s.clone())) {
                self.volume_state(s);
                self.wake_all();
            }
        }
    }
    /// The same for one disk that can go to another machine, and then for its snapshots.
    async fn look_at_cloud(self: Arc<Self>, id: Id, all: bool) {
        let last = self.out.volumes.lock().unwrap().get(&id).cloned();
        if all || last.as_ref().is_none_or(|s| s.state == VolumeIs::Failed) {
            self.volume_keys(&id, &self.cloud.needs(&id)).await;
            let (c, of) = (self.cloud.clone(), id.clone());
            let s = sys::blocking(move || c.state(&of)).await;
            if s.state == VolumeIs::Released {
                let _ = fs::remove_file(self.s.data.join("volume-keys").join(s.volume.as_str()));
            }
            if last.as_ref() != Some(&self.with_trim(s.clone())) {
                self.volume_state(s);
                self.wake_all();
            }
        }
        // One that was taken away or does not answer says so above, and is not asked for its snapshots.
        let ready = self.out.volumes.lock().unwrap().get(&id).is_some_and(|s| s.state == VolumeIs::Ready);
        if !ready {
            return;
        }
        let (c, of) = (self.cloud.clone(), id.clone());
        match sys::blocking(move || c.round(&of, kermanich_hold::logs::now_ms() / 1000)).await {
            Ok(s) => s.into_iter().for_each(|s| self.volume_state(s)),
            Err(e) => log!("snapshots of volume {id}: {e}"),
        }
    }

    async fn look_at_snapshots(self: &Arc<Self>, there_is_a_pool: bool) {
        let v = self.volumes.clone();
        let round = move || {
            let changed = v.round(kermanich_hold::logs::now_ms() / 1000)?;
            Ok::<_, String>(changed.iter().map(|id| v.state(id)).collect::<Vec<_>>())
        };
        if !there_is_a_pool {
            return;
        }
        match sys::blocking(round).await {
            Ok(l) => l.into_iter().for_each(|s| self.volume_state(s)),
            Err(e) => log!("snapshots: {e}"),
        }
    }

    /// Every copy that the core should know of, with the revision that is in force.
    pub fn holding(&self) -> Vec<Held2> {
        let known = self.revisions.lock().unwrap();
        let mut l: Vec<Held2> = known
            .iter()
            .filter(|(c, _)| !edge::is_proxy(c))
            .map(|(c, r)| Held2 { copy: c.clone(), revision: *r })
            .collect();
        l.extend(self.damaged.lock().unwrap().iter().map(|c| Held2 { copy: c.clone(), revision: 0 }));
        l
    }
    /// Proxies that an earlier version of this program, or other settings, left behind.
    pub fn other_proxies(&self, mine: &Id) -> Vec<Id> {
        let l = fs::read_dir(self.s.data.join("copies")).into_iter().flatten().flatten();
        let ids = l.filter_map(|e| Id::parse(&e.file_name().to_string_lossy()));
        ids.filter(|c| edge::is_proxy(c) && c != mine).collect()
    }
    /// The last lines that a container wrote.
    pub fn output(&self, copy: &Id, container: &str, lines: usize) -> String {
        let l = logs::Reader::tail(&self.keep(copy).join("logs"), container, lines).map(|r| r.0);
        let all: Vec<u8> = l.unwrap_or_default().into_iter().flat_map(|l| l.text).collect();
        String::from_utf8_lossy(&all).into_owned()
    }
    /// Another node has said something about its copies, or nothing for too long.
    pub async fn far(&self, node: &Id, f: Far) {
        if let Err(e) = self.changes.put(Change::Far(node.clone(), f)).await {
            log!("services: {e}");
        }
        if let Err(e) = self.edge.follow(self).await {
            log!("proxy: {e}");
        }
    }
    /// Returns when nothing here sends to this copy of another node.
    pub async fn far_leaves(&self, node: &Id, copy: &Id) -> Option<Ipv4Addr> {
        let r = self.changes.put(Change::FarLeaves(node.clone(), copy.clone())).await;
        if let Err(e) = self.edge.follow(self).await {
            log!("proxy: {e}");
        }
        r.map_err(|e| log!("services: {e}")).ok()?.address
    }
    /// Everything on disk that can be read.
    pub fn assignments(&self) -> Vec<Assignment> {
        let all = fs::read_dir(self.s.data.join("copies")).into_iter().flatten().flatten();
        all.filter_map(|e| wire::decode(&fs::read(e.path().join("assignment")).ok()?).ok()).collect()
    }
    /// Images that some assignment names. `None` when an assignment cannot be read: then nothing
    /// may be removed.
    pub fn used_images(&self) -> Option<BTreeSet<String>> {
        let mut used = BTreeSet::new();
        for e in fs::read_dir(self.s.data.join("copies")).ok()? {
            let b = fs::read(e.ok()?.path().join("assignment")).ok()?;
            let a: Assignment = wire::decode(&b).ok()?;
            images::in_use(&mut used, a.containers.iter().map(|c| &c.image));
        }
        images::in_use(&mut used, std::iter::once(&self.s.envoy));
        Some(used)
    }
    fn blocking_build(&self, a: &Assignment, slot: Slot) -> Result<(), Trouble> {
        let mut bx = self.sandbox(&a.copy);
        let mut list = Vec::new();
        for c in &a.containers {
            let i =
                self.images.ready(&c.image).ok_or(("ImageUnavailable", format!("{} has gone", c.image)))?;
            let layers = i.layers.iter().map(|l| self.images.layer(l)).collect();
            list.push((i, layers));
        }
        if let Some(why) = &self.traffic.lock().unwrap().stuck {
            return Err(("RulesNotLoaded", format!("the kernel did not take the last rules: {why}")));
        }
        if !edge::is_proxy(&a.copy) {
            let who = (own_address(a, slot), a.workload_id.clone());
            self.changes
                .put_now(Change::Own(a.copy.clone(), Some(who)))
                .map_err(|e| ("RulesNotLoaded", e))?;
        }
        let opened = match a.secrets.is_empty() {
            true => Opened { values: vec![] },
            false => self.envelope(a).map_err(|e| ("SecretsUnavailable", e))?,
        };
        let mut mounts = BTreeMap::new();
        for v in a.volumes.iter().map(|m| &m.volume).collect::<BTreeSet<_>>() {
            let at = match self.cloud.has(v) {
                true => self.cloud.attach(v, &a.copy)?,
                false => self.volumes.attach(v, &a.copy)?,
            };
            mounts.insert(v.to_string(), at);
        }
        let extra = if edge::is_proxy(&a.copy) { self.edge.folders() } else { vec![] };
        bx.packet_size = self.traffic.lock().unwrap().network().packet_size;
        let papers = self.identity.take(&a.copy);
        if !papers.complete(a) {
            return Err((
                "CertificateUnavailable",
                "its certificate or token has to be asked for again".into(),
            ));
        }
        bx.build(a, slot, &list, &Given { opened, papers }, &mounts, &extra)
    }
    /// The login as it is now. It is asked for each time and never written to the disk of this machine.
    async fn login(&self, copy: &Id, l: &Login) -> Result<images::Login, String> {
        let o = self.secrets.open(copy, &self.secrets.fetch(copy).await?)?;
        let mine = o.values.into_iter().filter(|v| v.0.secret == l.secret).max_by_key(|v| v.0.version);
        let mut keys = mine.ok_or("the envelope has no login for the registry")?.1;
        let mut take = |k: &str| {
            let i = keys.iter().position(|x| x.0 == k);
            i.map(|i| keys.swap_remove(i).1).ok_or_else(|| format!("the login for {} has no {k}", l.registry))
        };
        let (password, username) = (take("password")?, take("username")?);
        let username = String::from_utf8(username.reveal().to_vec())
            .ok()
            .filter(|u| !u.contains(':'))
            .ok_or_else(|| format!("the login for {} has a username that cannot be used", l.registry))?;
        Ok(images::Login { secret: l.secret.clone(), username, password, login_at: l.login_at.clone() })
    }
    /// Opens the envelope on disk and checks that it has every version that is asked for.
    fn envelope(&self, a: &Assignment) -> Result<Opened, String> {
        let b = fs::read(self.keep(&a.copy).join("secrets")).map_err(|e| format!("no envelope here: {e}"))?;
        let sealed: Sealed = wire::decode(&b).map_err(|_| "the stored envelope is damaged")?;
        let o = self.secrets.open(&a.copy, &sealed)?;
        let missing = |v: &&VersionRef| !o.values.iter().any(|x| x.0 == **v);
        if let Some(v) = a.secrets.iter().find(missing) {
            return Err(format!("the envelope lacks secret {} version {}", v.secret, v.version));
        }
        for c in &a.containers {
            for (_, v) in &c.env {
                if let EnvValue::Secret { what, key } = v
                    && find(&o, what, key).is_none()
                {
                    return Err(format!(
                        "secret {} version {} has no key `{key}`",
                        what.secret, what.version
                    ));
                }
            }
        }
        Ok(o)
    }
}
/// The keys of volumes on this machine: envelopes that only the key of this node opens.
struct Shelf {
    dir: PathBuf,
    secrets: Arc<Secrets>,
}
impl Shelf {
    fn open(&self, volume: &Id) -> Result<Opened, String> {
        let b = fs::read(self.dir.join(volume.as_str())).map_err(|e| format!("no envelope here: {e}"))?;
        let sealed: Sealed = wire::decode(&b).map_err(|_| "the stored envelope is damaged")?;
        self.secrets.open(volume, &sealed)
    }
    /// How many keys are in the envelope of this volume.
    fn holds(&self, volume: &Id) -> usize {
        self.open(volume).map_or(0, |o| o.values.len())
    }
}
impl Keys for Shelf {
    fn key(&self, volume: &Id, what: &VersionRef) -> Result<Hidden, String> {
        let o = self.open(volume)?;
        find(&o, what, "key").cloned().ok_or_else(|| "the envelope is for another key".into())
    }
}
pub use kermanich_proto::node::Held as Held2;

pub fn blank(copy: &Id, revision: u64, phase: Phase, at: u64) -> CopyState {
    CopyState {
        copy: copy.clone(),
        revision,
        phase,
        ready: false,
        address: None,
        restarts: 0,
        exit_code: None,
        reason: String::new(),
        text: String::new(),
        last_output: String::new(),
        at,
    }
}

const KEEP_GONE_MS: u64 = 7 * 86_400_000;
/// So many of the newest keep what their programs wrote last.
const WITH_OUTPUT: usize = 200;
/// Copies that have gone: true when they are forgotten, false when only their output is.
fn old_ones(all: &BTreeMap<Id, CopyState>, now: u64) -> Vec<(Id, bool)> {
    let mut gone: Vec<&CopyState> = all.values().filter(|s| s.phase == Phase::Gone).collect();
    gone.sort_by_key(|s| std::cmp::Reverse(s.at));
    let one = |(i, s): (usize, &CopyState)| {
        let old = now.saturating_sub(s.at) > KEEP_GONE_MS;
        (old || i >= WITH_OUTPUT && !s.last_output.is_empty()).then(|| (s.copy.clone(), old))
    };
    gone.into_iter().enumerate().filter_map(one).collect()
}

/// Connects to a holder. `None` when there is none.
pub async fn connect(socket: PathBuf) -> Option<Held> {
    let (r, mut w) = UnixStream::connect(socket).await.ok()?.into_split();
    let (orders, mut from) = mpsc::channel::<Order>(16);
    let (to, status) = mpsc::channel::<Status>(16);
    tokio::spawn(async move {
        while let Some(o) = from.recv().await {
            let mut b = serde_json::to_vec(&o).unwrap_or_default();
            b.push(b'\n');
            if w.write_all(&b).await.is_err() {
                break;
            }
        }
    });
    tokio::spawn(async move {
        let mut lines = BufReader::new(r).lines();
        while let Ok(Some(l)) = lines.next_line().await {
            let Ok(s) = serde_json::from_str(&l) else { break };
            if to.send(s).await.is_err() {
                break;
            }
        }
    });
    Some(Held { orders, status })
}

/// One shared `Node` for all workers.
impl Host for Node {
    async fn save(&self, copy: &Id, k: &Kept) -> Result<(), String> {
        let (f, k) = (self.keep(copy).join("state"), k.clone());
        let r = sys::blocking(move || write_json(&f, &k, 0o600)).await;
        r.map_err(|e| {
            log!("copy {copy}: cannot write down its state: {e}");
            e.to_string()
        })
    }
    fn slot(&self, copy: &Id) -> Option<u8> {
        if edge::is_proxy(copy) {
            return Some(edge::SLOT);
        }
        let now = self.now();
        let mut s = self.slots.lock().unwrap();
        let count = u16::from(LAST_SLOT - FIRST_SLOT) + 1;
        let after = u16::from(s.last.max(FIRST_SLOT - 1) - (FIRST_SLOT - 1));
        let all = (0..count).map(|i| FIRST_SLOT + ((after + i) % count) as u8);
        // A link without an owner belongs to a copy whose notes cannot be read. It still runs.
        let link = |n: &u8| std::path::Path::new("/sys/class/net").join(Slot(*n).link()).exists();
        let mut able: Vec<u8> = all.filter(|n| !s.used.contains_key(n) && !link(n)).collect();
        // A clock that went back does not block an address for longer than the rest.
        let rested = |n: &u8| s.freed.get(n).map_or(u64::MAX, |t| now.abs_diff(*t));
        // Without a rested one, the one that has rested longest.
        able.sort_by_key(|n| std::cmp::Reverse(rested(n).min(REST_MS)));
        let free = *able.first()?;
        s.used.insert(free, copy.clone());
        s.last = free;
        Some(free)
    }
    async fn fetch(&self, a: &Assignment) -> Result<(), Trouble> {
        for c in &a.containers {
            let l = images::login_for(&a.logins, &c.image);
            // Most copies start again where they were, and that must not need the courier or the registry.
            if self.images.here(&c.image, l.map(|l| &l.secret)).is_some() {
                continue;
            }
            let l = match l {
                Some(l) => Some(self.login(&a.copy, l).await.map_err(|e| ("SecretsUnavailable", e))?),
                None => None,
            };
            self.images.get(&c.image, l.as_ref()).await?;
        }
        if a.certificate || !a.tokens.is_empty() {
            self.identity.fetch(self, a).await?;
        }
        if a.secrets.is_empty() || self.envelope(a).is_ok() {
            return Ok(());
        }
        let no = |e: String| ("SecretsUnavailable", e);
        let sealed = self.secrets.fetch(&a.copy).await.map_err(no)?;
        let b = wire::encode(&sealed).map_err(|e| no(e.to_string()))?;
        write_file(&self.keep(&a.copy).join("secrets"), &b, 0o600).map_err(|e| no(e.to_string()))?;
        self.envelope(a).map(drop).map_err(no)
    }
    async fn build(&self, a: &Arc<Assignment>, slot: u8) -> Result<(), Trouble> {
        // SAFETY of the order: the worker waits for this, so nothing else touches the copy.
        tokio::task::block_in_place(|| self.blocking_build(a, Slot(slot)))
    }
    async fn hold(&self, copy: &Id) -> Option<Held> {
        connect(self.sandbox(copy).run.join("hold.sock")).await
    }
    async fn take_apart(&self, copy: &Id, slot: Option<u8>, all: bool) -> Result<(), String> {
        tokio::task::block_in_place(|| {
            self.sandbox(copy).take_apart(slot.map(Slot), all).map_err(|e| e.to_string())?;
            self.volumes.detach(copy)?;
            // With nothing known about them the next round looks at once, and gives back what is not ours.
            let free = self.cloud.detach(copy)?;
            self.out.volumes.lock().unwrap().retain(|id, _| !free.contains(id));
            Ok(())
        })
    }
    async fn forget(&self, s: &CopyState, slot: Option<u8>) {
        if let Err(e) = write_json(&self.s.data.join("gone").join(s.copy.as_str()), s, 0o600) {
            log!("copy {}: cannot write down that it has gone: {e}", s.copy);
        }
        if let Err(e) = fs::remove_dir_all(self.keep(&s.copy))
            && e.kind() != io::ErrorKind::NotFound
        {
            log!("copy {}: cannot remove its folder: {e}", s.copy);
        }
        if let Err(e) = self.changes.put(Change::Own(s.copy.clone(), None)).await {
            log!("network: {e}");
        }
        self.revisions.lock().unwrap().remove(&s.copy);
        self.workers.lock().unwrap().remove(&s.copy);
        if let Some(n) = slot {
            let mut slots = self.slots.lock().unwrap();
            if slots.used.get(&n) == Some(&s.copy) {
                slots.used.remove(&n);
                let now = self.now();
                slots.freed.retain(|_, t| now.abs_diff(*t) < REST_MS);
                slots.freed.insert(n, now);
                let _ = write_json(&self.s.data.join("slots"), &slots.freed, 0o600);
            }
        }
    }
    async fn traffic(&self, copy: &Id, ready: Option<bool>) {
        let local = match ready {
            None => Some(Local::Leaving),
            Some(false) => Some(Local::NotReady),
            Some(true) => None,
        };
        if edge::is_proxy(copy) {
            return;
        }
        match self.changes.put(Change::Local(copy.clone(), local)).await {
            Ok(d) if d.known => return,
            Ok(_) => self.neighbours.tell(),
            Err(e) => log!("services: {e}"),
        }
        // Envoy has to confirm as well, but a copy does not wait for ever.
        match tokio::time::timeout(Duration::from_secs(10), self.edge.follow(self)).await {
            Ok(Ok(())) => {}
            Ok(Err(e)) => log!("proxy: {e}"),
            Err(_) => log!("proxy: copy {copy}: not confirmed within 10 s, going on"),
        }
        if ready.is_none() {
            self.neighbours.no_more(copy).await;
            // A flow without connection has no end of its own: the next packet finds another copy.
            let at = self.out.copies.lock().unwrap().get(copy).and_then(|s| s.address);
            if let Some(a) = at {
                sys::blocking(move || net::forget_udp(a)).await;
            }
        }
    }
    async fn probe(&self, a: &Assignment, c: &Container, p: &Probe, limit: Duration) -> Result<(), String> {
        let address = {
            let s = self.slots.lock().unwrap();
            let own = s.used.iter().find(|u| *u.1 == a.copy).map(|u| *u.0);
            own_address(
                a,
                Slot(if edge::is_proxy(&a.copy) {
                    edge::SLOT
                } else {
                    own.ok_or("the copy has no address")?
                }),
            )
        };
        match p {
            Probe::Running { .. } => Ok(()),
            Probe::Tcp { port } => checks::tcp(address, *port, limit).await,
            Probe::Http { port, path } => checks::http(address, *port, path, limit).await,
            Probe::Exec { command } => {
                let sub = self.sub_group();
                let g = self.sandbox(&a.copy).group().join(&c.name).join(&sub);
                fs::create_dir(&g).map_err(|e| format!("control group of the check: {e}"))?;
                let end = Group(g);
                let mut cmd: tokio::process::Command =
                    self.runtime(&a.copy).exec(&c.name, &sub, false, command).into();
                cmd.stdin(std::process::Stdio::null()).stderr(std::process::Stdio::null());
                cmd.stdout(std::process::Stdio::null()).kill_on_drop(true);
                let mut child = cmd.spawn().map_err(|e| e.to_string())?;
                match tokio::time::timeout(limit, child.wait()).await {
                    Ok(Ok(s)) if s.success() => Ok(()),
                    Ok(Ok(s)) => Err(format!("the command ended with code {}", s.code().unwrap_or(-1))),
                    Ok(Err(e)) => Err(e.to_string()),
                    Err(_) => {
                        end.close().await;
                        Err(format!("the command did not end in {} ms", limit.as_millis()))
                    }
                }
            }
        }
    }
    fn machine_is_short(&self) -> bool {
        let full = |what: &str| {
            let t = fs::read_to_string(format!("/proc/pressure/{what}")).unwrap_or_default();
            let l = t.lines().find(|l| l.starts_with("full"));
            l.and_then(|l| l.split("avg10=").nth(1)?.split(' ').next()?.parse::<f32>().ok()).unwrap_or(0.0)
        };
        full("memory") > 10.0 || full("io") > 50.0
    }
    fn last_output(&self, copy: &Id, container: &str) -> String {
        let all = self.output(copy, container, 20);
        String::from_utf8_lossy(&all.as_bytes()[all.len().saturating_sub(4096)..]).into_owned()
    }
    fn report(&self, s: CopyState) {
        if edge::is_proxy(&s.copy) {
            if !s.reason.is_empty() {
                log!("edge proxy: {} {}", s.reason, s.text);
            }
            return;
        }
        log!("copy {}: {:?}{} {} {}", s.copy, s.phase, if s.ready { " ready" } else { "" }, s.reason, s.text);
        self.out.copies.lock().unwrap().insert(s.copy.clone(), s.clone());
        self.out.send(FromNode::Copy(s));
    }
    fn address(&self, a: &Assignment, slot: u8) -> Ipv4Addr {
        own_address(a, Slot(slot))
    }
    fn now(&self) -> u64 {
        logs::now_ms()
    }
}
/// Where others find the copy.
pub fn own_address(a: &Assignment, slot: Slot) -> Ipv4Addr {
    if a.host.as_ref().is_some_and(|h| h.network) {
        return net::node_address();
    }
    a.lasting_address.unwrap_or_else(|| slot.address())
}
/// Control group of one command. Whatever the command left behind is killed with it.
pub struct Group(pub PathBuf);
impl Group {
    /// The gentle way, as long as the runtime that started the command still lives.
    pub async fn close(&self) {
        let g = self.0.clone();
        sys::blocking(move || cgroup::kill_children(&g)).await;
    }
}
impl Drop for Group {
    fn drop(&mut self) {
        cgroup::kill(&self.0);
        let g = self.0.clone();
        std::thread::spawn(move || {
            for _ in 0..100 {
                if cgroup::remove(&g).is_ok() {
                    return;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
        });
    }
}

/// Tells the courier our key, and then lets the TPM seal keys that are still plain files. Before that, the
/// courier has to know who we are, otherwise it would not take a new key after the TPM is lost. And nobody may
/// go back to the release before: its agent would not find the plain files, and make new keys without a word.
pub async fn register_and_seal(n: Arc<Node>) {
    loop {
        let known = n.secrets.register().await.is_ok();
        if known && n.may_seal.load(Ordering::Relaxed) {
            return sys::blocking(move || vault::seal_all(&n.s.data)).await;
        }
        tokio::time::sleep(Duration::from_secs(if known { 30 } else { 5 })).await;
    }
}
/// Every 10 s: compare with reality instead of trusting events alone.
pub async fn look_after(n: Arc<Node>) {
    let mut round = 0u64;
    let mut crowded = false;
    loop {
        if let Err(e) = crate::reserve::prepare_group() {
            log!("control groups: {e}");
        }
        let (t, me) = (n.traffic.clone(), n.clone());
        let r = sys::blocking(move || {
            net::prepare_host()?;
            let mut t = t.lock().unwrap();
            t.apply()?;
            if t.blind {
                // The state without peers is made up, and the tunnel may work.
                return Ok(());
            }
            me.tunnel.look(&t.network().peers);
            me.tunnel.set(t.network())
        });
        if let Err(e) = r.await {
            log!("network: {e}");
        }
        crate::link::try_network_again(&n).await;
        match net::room_for_connections() {
            Ok(used) => {
                if used >= 90 && !crowded {
                    log!("ALERT the kernel's table of connections is {used} % full, then new ones fail");
                }
                crowded = used >= 90;
            }
            Err(e) => log!("table of connections: {e}"),
        }
        if round.is_multiple_of(6) {
            let n = n.clone();
            sys::blocking(move || clean_images(&n)).await;
        }
        n.try_unwritten().await;
        if n.edge.look_after(&n).await {
            crate::link::tell_revisions(&n);
        }
        n.forget_old();
        round += 1;
        tokio::time::sleep(Duration::from_secs(10)).await;
    }
}
/// Each disk of the cloud by itself: a storage that does not answer holds neither the local volumes nor the others.
pub async fn look_at_clouds(n: Arc<Node>) {
    let mut at_work: BTreeMap<Id, tokio::task::JoinHandle<()>> = BTreeMap::new();
    for second in 0..=u64::MAX {
        let c = n.cloud.clone();
        let there = sys::blocking(move || c.all()).await;
        at_work.retain(|_, t| !t.is_finished());
        for id in there {
            let due = second.is_multiple_of(10) || n.cloud.hurry(&id);
            if due && !at_work.contains_key(&id) {
                let work = n.clone().look_at_cloud(id.clone(), second.is_multiple_of(300));
                at_work.insert(id, tokio::spawn(work));
            }
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}
/// Beside `look_after`, because a disk that hangs must not keep us from looking after the rest.
pub async fn look_at_disks(n: Arc<Node>) {
    let (mut round, mut full) = (0u64, false);
    loop {
        n.look_at_volumes(round.is_multiple_of(30)).await;
        let me = n.clone();
        let pool = sys::blocking(move || {
            // The first look makes the pool, so without a volume group it waits until somebody needs one.
            let wanted = me.s.volume_group.is_some() || !me.volumes.all().is_empty();
            wanted.then(|| me.volumes.disks.pool())
        });
        let pool = match pool.await {
            Some(Err(e)) => {
                log!("room for volumes: {e}");
                None
            }
            p => p.and_then(Result::ok),
        };
        let now = pool.is_some_and(|p| p.used >= 80);
        if now && !full {
            let used = pool.map_or(0, |p| p.used);
            log!("ALERT the disk for volumes is {used} % full. At 100 % every volume of this machine fails");
        }
        full = now;
        *n.pool.lock().unwrap() = pool;
        round += 1;
        for _ in 0..10 {
            n.look_at_snapshots(pool.is_some()).await;
            tokio::time::sleep(Duration::from_secs(if n.volumes.hurry() { 1 } else { 10 })).await;
            if !n.volumes.hurry() {
                break;
            }
        }
    }
}
/// Starts above 80 % and ends at 70 %.
fn clean_images(n: &Node) {
    let used = |percent: u64| {
        let (free, size) = sys::disk(&n.s.data);
        size > 0 && (size - free) * 100 > size * percent
    };
    if !used(80) {
        return;
    }
    let Some(named) = n.used_images() else {
        return log!("the disk is filling up, but an assignment cannot be read, so no image is removed");
    };
    if let Err(e) = n.images.clean(&named, Duration::from_secs(120), || !used(70)) {
        log!("cleaning images: {e}");
    }
    if used(95) {
        log!("the disk is over 95 % full and no unused image is left");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn what_went_long_ago_is_forgotten() {
        let id = |n: u64| Id::from_parts(9, n.into());
        let now = 2 * KEEP_GONE_MS;
        let mut all = BTreeMap::new();
        for n in 0..300u64 {
            let s = CopyState { last_output: "x".into(), ..blank(&id(n), 1, Phase::Gone, now - n) };
            all.insert(id(n), s);
        }
        all.insert(id(1000), blank(&id(1000), 1, Phase::Gone, 5));
        // It runs, however old its last news are.
        all.insert(id(1001), blank(&id(1001), 1, Phase::Running, 5));
        let old = old_ones(&all, now);
        assert_eq!(old.iter().filter(|o| o.1).map(|o| o.0.clone()).collect::<Vec<_>>(), [id(1000)]);
        assert_eq!(old.len(), 101);
    }
}
