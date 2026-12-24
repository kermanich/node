//! Images of Ceph (RBD), mapped by the kernel of this machine, one for each volume.
//!
//! The Ceph cluster is somebody else's. `rbd`, `rados` and `ceph` come from the system and are run as programs.
//!
//! **Two machines never write to one image.** An image is mapped with `exclusive`: the storage gives its lock to
//! one client, whose kernel writes only while it has the lock and gives it to nobody who asks. With `noshare`
//! each image has a client of its own, so the owner of a lock is exactly one mapping. A lock is taken from its
//! owner only after that client is on the blocklist of Ceph for five years, and this was read back.
//!
//! The number of the order decides between two machines. The storage gives each number to one of them, in one
//! step (an exclusive lock of its own for each number, on an object beside the image), so also two orders with the same number, as after a core
//! came back from a backup, have one winner. Under its number a machine notes its client. A machine that starts
//! again without the core, with an older order, sees there that the image is no longer its own. A machine writes
//! its note before it looks who has the image, and whoever has it looks at the notes after it has written its
//! own. So of two that come at the same moment, at least one sees the other.
use crate::{log, luks::KeyFile, sys};
use kermanich_proto::{
    node::{CephImage, TAKEN, TakeOver},
    secrets::Hidden,
};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, fs, io, net::SocketAddr, time::Duration};

/// An entry has to outlive the client that it shuts out. Ceph knows no entry without an end, and its own hour is
/// too short: a machine without a network can come back later than that, and then it sends what it still had.
const FOR_GOOD: u64 = 5 * 365 * 86_400;
/// For a client that is certainly gone, because its kernel has ended.
const AN_HOUR: u64 = 3600;
/// An entry with less than this can be from a kernel, which writes an hour whatever stood there before.
const LONG: u64 = FOR_GOOD / 2;
/// A kernel that was about to break an older lock has given up by then: its longest wait is a minute.
const SETTLED: u64 = 600;

/// One image, and the login to its cluster.
pub struct At<'a> {
    pub is: &'a CephImage,
    pub image: &'a str,
    pub login: &'a Hidden,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Owner {
    pub locker: String,
    pub cookie: String,
    /// `10.0.0.1:0/2686266785`
    pub client: String,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Mapped {
    pub dev: String,
    pub size: u64,
    pub client: String,
}
/// What stands under the number of an order.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Note {
    /// The machine that was given the number, by a name that only it knows.
    pub who: String,
    /// The client that has the image by it. Empty: none yet, or it was given back.
    pub client: String,
}
pub type Notes = BTreeMap<u64, Note>;
/// What this machine remembers about an image.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Mine {
    pub is: Option<CephImage>,
    /// The name in the notes. Written down before the storage hears it.
    pub who: String,
    /// The client that had it last, and in which boot.
    pub client: String,
    pub boot: String,
    /// When that was, in seconds.
    #[serde(default)]
    pub since: u64,
    /// By which order it was complete here. From then on an image that is gone or blank is a loss, whatever that
    /// order says about a new one.
    #[serde(default)]
    pub full: u64,
}

/// The commands, replaced in tests. Nothing here decides.
pub trait Ceph: Send + Sync {
    /// The ID of the cluster that answers.
    fn cluster(&self, a: &At) -> Result<String, String>;
    /// `false` only when the pool could be listed and the image is not in it.
    fn there(&self, a: &At) -> Result<bool, String>;
    fn create(&self, a: &At, bytes: u64) -> Result<(), String>;
    fn size(&self, a: &At) -> Result<u64, String>;
    fn grow(&self, a: &At, bytes: u64) -> Result<(), String>;
    fn notes(&self, a: &At) -> Result<Notes, String>;
    /// Asks the storage for this number. `false`: another machine has it.
    fn claim(&self, a: &At, turn: u64, who: &str) -> Result<bool, String>;
    /// Only for a number that was claimed.
    fn set_note(&self, a: &At, turn: u64, n: &Note) -> Result<(), String>;
    fn drop_note(&self, a: &At, turn: u64) -> Result<(), String>;
    fn owner(&self, a: &At) -> Result<Option<Owner>, String>;
    /// Puts the client on the blocklist. An entry that is there gets the new end.
    fn cut(&self, a: &At, client: &str, seconds: u64) -> Result<(), String>;
    /// For how many seconds it is still shut out. `None`: it is not.
    fn is_cut(&self, a: &At, client: &str) -> Result<Option<u64>, String>;
    /// Only this owner. If another one has the lock meanwhile, nothing happens.
    fn break_lock(&self, a: &At, o: &Owner) -> Result<(), String>;
    fn map(&self, a: &At) -> Result<(), String>;
    /// As the kernel says, whether the cluster answers or not.
    fn mapped(&self, image: &str) -> Result<Option<Mapped>, String>;
    fn unmap(&self, dev: &str) -> Result<(), String>;
    fn remove(&self, a: &At) -> Result<(), String>;
    fn boot(&self) -> String;
    /// In seconds.
    fn now(&self) -> u64;
    /// A name that nobody else has.
    fn fresh(&self) -> String;
}

pub struct Take<'a> {
    pub at: At<'a>,
    pub bytes: u64,
    /// The volume never had content.
    pub first: bool,
    /// What the core says about whoever has it.
    pub over: TakeOver,
    /// Number of the order.
    pub turn: u64,
    /// No copy has it mounted.
    pub idle: bool,
    /// Unmounts and closes what lies on the image. Only called when it is idle.
    pub close: &'a dyn Fn() -> Result<(), String>,
}
#[derive(Debug, PartialEq, Eq)]
pub enum Taken {
    Here(Mapped),
    /// There is no such image, and there was one.
    Missing,
    /// It was given to another machine since then, and is not mapped here.
    Elsewhere,
}

/// Exactly one client. The number 0 would be a whole address for Ceph: with that on the blocklist the machine could
/// map nothing for years after its repair.
fn read(client: &str) -> Option<(SocketAddr, u32)> {
    let (at, nonce) = client.rsplit_once('/')?;
    let (at, nonce) = (at.parse::<SocketAddr>().ok()?, nonce.parse::<u32>().ok()?);
    (nonce != 0 && !at.ip().is_unspecified()).then_some((at, nonce))
}
/// The same client, however its address is written.
fn same(a: &str, b: &str) -> bool {
    a == b || read(a).is_some_and(|x| read(b) == Some(x))
}
fn right_cluster(c: &impl Ceph, a: &At) -> Result<(), String> {
    let is = c.cluster(a)?;
    match is == a.is.cluster {
        true => Ok(()),
        false => Err(format!("the monitors belong to the Ceph cluster {is}, and not to {}", a.is.cluster)),
    }
}
fn unmap(c: &impl Ceph, image: &str) -> Result<(), String> {
    if let Some(m) = c.mapped(image)? {
        c.unmap(&m.dev)?;
        if c.mapped(image)?.is_some() {
            return Err(format!("{} is still mapped", m.dev));
        }
    }
    Ok(())
}
fn newest(n: &Notes) -> u64 {
    n.last_key_value().map_or(0, |n| *n.0)
}
fn clients<'a>(n: impl Iterator<Item = &'a Note>) -> impl Iterator<Item = &'a str> {
    n.map(|n| n.client.as_str()).filter(|c| !c.is_empty())
}
/// The newest note is from this machine.
fn ours(n: &Notes, mine: &Mine) -> bool {
    !mine.who.is_empty() && n.last_key_value().is_some_and(|n| n.1.who == mine.who)
}
/// The owner first, and the notes after it: whoever has the image by a newer order wrote its note before.
fn who(c: &impl Ceph, a: &At) -> Result<(Option<Owner>, Notes), String> {
    let owner = c.owner(a)?;
    Ok((owner, c.notes(a)?))
}
/// Puts these on the blocklist, and reads it back.
fn cut<'a>(
    c: &impl Ceph,
    a: &At,
    all: impl Iterator<Item = &'a str>,
    over: TakeOver,
    mine: &Mine,
) -> Result<(), String> {
    for client in all {
        if read(client).is_none() {
            if over == TakeOver::Off {
                continue;
            }
            return Err(format!(
                "the lock of the image names `{client}`, which is not one client that Ceph could shut out. It \
                 needs the proof that the other machine is off: kermanich node confirm-dead"
            ));
        }
        let ended = !mine.boot.is_empty() && mine.boot != c.boot() && same(&mine.client, client);
        // Also when it is on the list already: the kernel puts clients there for an hour only.
        c.cut(a, client, if ended { AN_HOUR } else { FOR_GOOD })?;
        if c.is_cut(a, client)?.is_none_or(|left| !ended && left < LONG) {
            return Err(format!("Ceph does not have {client} on its blocklist, so it may still write"));
        }
    }
    Ok(())
}
/// Shuts out everybody who may still write, and only then takes the lock away.
fn shut_out(
    c: &impl Ceph,
    a: &At,
    (o, notes): (Option<&Owner>, &Notes),
    over: TakeOver,
    mine: &Mine,
) -> Result<(), String> {
    let noted = clients(notes.values()).filter(|n| !o.is_some_and(|o| same(&o.client, n)));
    cut(c, a, o.map(|o| o.client.as_str()).into_iter().chain(noted), over, mine)?;
    if let Some(o) = o {
        c.break_lock(a, o)?;
        if let Some(o) = c.owner(a)? {
            return Err(format!("{} has taken the image meanwhile", o.client));
        }
    }
    Ok(())
}
const LATER: &str = "it was given to another machine since then";

/// Has the image mapped here, and nowhere else. `keep` writes down what this machine remembers.
pub fn take(
    c: &impl Ceph,
    t: &Take,
    mine: &mut Mine,
    keep: &mut dyn FnMut(&Mine) -> Result<(), String>,
) -> Result<Taken, String> {
    let a = &t.at;
    if let Some(m) = c.mapped(a.image)? {
        let has = c.owner(a)?.is_some_and(|o| same(&o.client, &m.client));
        if has && same(&mine.client, &m.client) && (m.size >= t.bytes || !t.idle) {
            guard(c, t, mine)?;
            return Ok(Taken::Here(m));
        }
        if !t.idle {
            return Err(format!("{TAKEN}, and the program can no longer write"));
        }
        // It is too small, or it no longer works, or nobody wrote down that it is here.
        (t.close)()?;
        unmap(c, a.image)?;
    }
    right_cluster(c, a)?;
    if !c.there(a)? {
        if !t.first {
            return Ok(Taken::Missing);
        }
        c.create(a, t.bytes)?;
    }
    let (owner, notes) = who(c, a)?;
    if newest(&notes) > t.turn {
        return Ok(Taken::Elsewhere);
    }
    if let Some(o) = &owner
        && t.over == TakeOver::No
        && !ours(&notes, mine)
    {
        return Err(format!("the client {} still has it open", o.client));
    }
    if mine.who.is_empty() || mine.is.as_ref() != Some(a.is) {
        if mine.who.is_empty() {
            mine.who = c.fresh();
        }
        mine.is = Some(a.is.clone());
        keep(mine)?;
    }
    if !c.claim(a, t.turn, &mine.who)? {
        return Ok(Taken::Elsewhere);
    }
    let own_name = mine.who.clone();
    let note = |client: &str| Note { who: own_name.clone(), client: client.into() };
    if !notes.contains_key(&t.turn) {
        c.set_note(a, t.turn, &note(""))?;
    }
    // Once more, now that everybody can see that we are here.
    let (owner, notes) = who(c, a)?;
    if newest(&notes) > t.turn {
        return Ok(Taken::Elsewhere);
    }
    shut_out(c, a, (owner.as_ref(), &notes), t.over, mine)?;
    if c.size(a)? < t.bytes {
        c.grow(a, t.bytes)?;
    }
    c.map(a)?;
    let m = c.mapped(a.image)?.ok_or("it was mapped, and it is not there")?;
    let settled = (|| {
        c.set_note(a, t.turn, &note(&m.client))?;
        let (owner, notes) = who(c, a)?;
        if newest(&notes) != t.turn || !owner.is_some_and(|o| same(&o.client, &m.client)) {
            return Err(LATER.to_owned());
        }
        (mine.client, mine.boot, mine.since) = (m.client.clone(), c.boot(), c.now());
        keep(mine)
    })();
    if let Err(e) = settled {
        // Nothing was written through it.
        unmap(c, a.image)?;
        return Err(e);
    }
    Ok(Taken::Here(m))
}
/// Whoever had the image before stays shut out. A kernel that comes too late can read that they have the lock, stop for
/// a moment, and put them on the blocklist for its hour, after we have written our five years. So their notes stay,
/// and each look repairs that, until no such kernel can be left.
fn guard(c: &impl Ceph, t: &Take, mine: &Mine) -> Result<(), String> {
    let a = &t.at;
    let notes = c.notes(a)?;
    let own = notes.iter().rev().find(|n| n.1.who == mine.who).map_or(0, |n| *n.0);
    for (turn, n) in notes.iter().filter(|n| *n.0 < own) {
        if !n.client.is_empty() && c.is_cut(a, &n.client)?.is_none_or(|left| left < LONG) {
            cut(c, a, clients([n].into_iter()), t.over, mine)?;
        }
        if c.now() >= mine.since + SETTLED {
            c.drop_note(a, *turn)?;
        }
    }
    Ok(())
}
/// Gives the image back. Its content stays. Without `at` this machine never had it.
pub fn give_back(c: &impl Ceph, image: &str, at: Option<&At>, mine: &Mine) -> Result<(), String> {
    unmap(c, image)?;
    let Some(a) = at else { return Ok(()) };
    right_cluster(c, a)?;
    if !c.there(a)? {
        return Ok(());
    }
    let (owner, notes) = who(c, a)?;
    if !ours(&notes, mine) {
        return Ok(()); // Somebody else has it by a newer order.
    }
    if owner.is_some() {
        // Nothing is mapped here, so it is from before a restart of this machine.
        shut_out(c, a, (owner.as_ref(), &notes), TakeOver::No, mine)?;
    }
    let turn = newest(&notes);
    match notes[&turn].client.is_empty() {
        true => Ok(()),
        false => c.set_note(a, turn, &Note { who: mine.who.clone(), client: String::new() }),
    }
}
/// Deletes the image with everything on it. A person has signed that.
pub fn remove(c: &impl Ceph, a: &At, turn: u64, over: TakeOver, mine: &Mine) -> Result<(), String> {
    unmap(c, a.image)?;
    right_cluster(c, a)?;
    if !c.there(a)? {
        return Ok(());
    }
    let (owner, notes) = who(c, a)?;
    if newest(&notes) > turn {
        return Err(LATER.into());
    }
    if let Some(o) = &owner
        && over == TakeOver::No
        && !ours(&notes, mine)
    {
        return Err(format!("the client {} still has it open", o.client));
    }
    shut_out(c, a, (owner.as_ref(), &notes), over, mine)?;
    c.remove(a)?;
    match c.there(a)? {
        true => Err("it was deleted, and it is still there".into()),
        false => Ok(()),
    }
}

/// `rbd`, `rados` and `ceph` of the system, and what the kernel says about its mappings.
pub struct Programs;

/// A number of an order, as a lock and as a note.
const TURN: &str = "turn-";
const MIB: u64 = 1 << 20;

/// Are the programs here? Debian has all three in `ceph-common`.
pub fn can_use() -> bool {
    ["rbd", "rados", "ceph"].iter().all(|p| sys::run(p, &["--version"]).is_ok())
}
fn read_json<T: serde::de::DeserializeOwned>(what: &str, text: &str) -> Result<T, String> {
    serde_json::from_str(text).map_err(|e| format!("cannot read what `{what}` said: {e}"))
}
/// `ceph osd blocklist ls` prints two lists, one after the other: clients, and ranges of addresses.
fn on_the_list(text: &str, client: &str, now: u64) -> Result<Option<u64>, String> {
    #[derive(Deserialize)]
    struct Entry {
        #[serde(default)]
        addr: String,
        #[serde(default)]
        until: String,
    }
    let first = serde_json::Deserializer::from_str(text).into_iter::<Vec<Entry>>().next();
    let all = first.ok_or("Ceph did not show its blocklist")?;
    let all = all.map_err(|e| format!("cannot read the blocklist of Ceph: {e}"))?;
    let Some(e) = all.iter().find(|e| same(&e.addr, client)) else { return Ok(None) };
    let until =
        seconds(&e.until).ok_or_else(|| format!("the blocklist of Ceph has the time `{}`", e.until))?;
    Ok(Some(until.saturating_sub(now)))
}
/// `2031-12-21T03:00:00.123456+0000`, to the day: it is about years.
fn seconds(t: &str) -> Option<u64> {
    let mut p = t.get(..10)?.split('-').map(|n| n.parse::<u64>().ok());
    let (y, m, d) = (p.next()??, p.next()??, p.next()??);
    if !(1970..=9999).contains(&y) || !(1..=12).contains(&m) || !(1..=31).contains(&d) {
        return None;
    }
    // Days since 1970, with years that begin in March.
    let (y, m) = if m > 2 { (y, m - 3) } else { (y - 1, m + 9) };
    let days = y * 365 + y / 4 - y / 100 + y / 400 + (m * 153 + 2) / 5 + d - 1;
    Some((days - 719_468) * 86_400)
}
/// `rados listomapvals` knows no JSON. It prints a name, `value (6 bytes) :`, and the bytes as `hexdump -C` does.
fn read_notes(text: &str) -> Result<Notes, String> {
    let odd = |l: &str| format!("the image has a note that cannot be read: `{l}`");
    let mut out = Notes::new();
    let mut lines = text.lines().filter(|l| !l.trim().is_empty());
    while let Some(name) = lines.next() {
        let turn = name.strip_prefix(TURN).and_then(|n| n.parse().ok()).ok_or_else(|| odd(name))?;
        let head = lines.next().unwrap_or_default();
        let long = head.strip_prefix("value (").and_then(|h| h.strip_suffix(" bytes) :"));
        let long: usize = long.and_then(|n| n.parse().ok()).ok_or_else(|| odd(head))?;
        let mut bytes = vec![];
        loop {
            // The place, the bytes, and the same as text. The last line has only the place.
            let l = lines.next().ok_or_else(|| odd(name))?;
            let Some((place, rest)) = l.split_once("  ") else {
                match usize::from_str_radix(l, 16) == Ok(long) && bytes.len() == long {
                    true => break,
                    false => return Err(odd(l)),
                }
            };
            if usize::from_str_radix(place, 16) != Ok(bytes.len()) {
                return Err(odd(l));
            }
            for b in rest.split('|').next().unwrap_or_default().split_whitespace() {
                bytes.push(u8::from_str_radix(b, 16).map_err(|_| odd(l))?);
            }
        }
        let v = String::from_utf8(bytes).ok().ok_or_else(|| odd(name))?;
        let (who, client) = v.split_once(' ').ok_or_else(|| odd(&v))?;
        let client = if client == "-" { String::new() } else { client.into() };
        out.insert(turn, Note { who: who.into(), client });
    }
    Ok(out)
}
fn read_owner(text: &str) -> Result<Option<Owner>, String> {
    #[derive(Deserialize)]
    struct Lock {
        id: String,
        locker: String,
        address: String,
    }
    let mut all: Vec<Lock> = read_json("rbd lock ls", text)?;
    match (all.pop(), all.len()) {
        (Some(l), 0) => Ok(Some(Owner { locker: l.locker, cookie: l.id, client: l.address })),
        (None, _) => Ok(None),
        _ => Err("several clients share the lock of the image, and none of them is ours".into()),
    }
}
/// Who has a number, from `rados lock info`. `None`: nobody.
fn read_claim(text: &str) -> Result<Option<String>, String> {
    #[derive(Deserialize)]
    struct Locker {
        cookie: String,
    }
    #[derive(Deserialize)]
    struct Info {
        lockers: Vec<Locker>,
    }
    let i: Info = read_json("rados lock info", text)?;
    Ok(i.lockers.into_iter().next().map(|l| l.cookie))
}
impl Programs {
    fn run(&self, limit: Duration, program: &str, a: &At, args: &[&str]) -> Result<String, String> {
        let key = KeyFile::new(a.login)?;
        let (path, monitors) = (key.path(), a.is.monitors.join(","));
        // No settings of this machine: everything that matters is said here.
        let who = ["-c", "/dev/null", "--id", &a.is.user, "-m", &monitors, "--keyfile", &path];
        let (code, out, why) = sys::outcome(limit, program, &[&who, args].concat())?;
        if code == Some(0) {
            return Ok(out);
        }
        // Warnings come first, and the reason last.
        let why = why.lines().rfind(|l| !l.trim().is_empty()).unwrap_or("it did not say why");
        let what: Vec<&str> = args.iter().filter(|a| !a.starts_with("--")).take(3).copied().collect();
        Err(format!("{program} {}: {}", what.join(" "), why.trim()))
    }
    fn ceph(&self, a: &At, args: &[&str]) -> Result<String, String> {
        self.run(SOON, "ceph", a, &[&["--connect-timeout", "30"], args].concat())
    }
    fn rados(&self, a: &At, args: &[&str]) -> Result<String, String> {
        let at =
            ["-p", &a.is.pool, "-N", &a.is.space, "--rados_mon_op_timeout=30", "--rados_osd_op_timeout=60"];
        self.run(SOON, "rados", a, &[&at, args].concat())
    }
    fn rbd(&self, a: &At, args: &[&str]) -> Result<String, String> {
        self.rbd_for(SOON, a, args)
    }
    fn rbd_for(&self, limit: Duration, a: &At, args: &[&str]) -> Result<String, String> {
        // If one of these has to take a lock from somebody by itself, then for good as well.
        let end = format!("--rbd_blocklist_expire_seconds={FOR_GOOD}");
        let more = ["--rados_mon_op_timeout=30", "--rados_osd_op_timeout=60", &end];
        self.run(limit, "rbd", a, &[args, &more].concat())
    }
}
fn spec(a: &At) -> String {
    format!("{}/{}", place(a), a.image)
}
fn place(a: &At) -> String {
    match a.is.space.is_empty() {
        true => a.is.pool.clone(),
        false => format!("{}/{}", a.is.pool, a.is.space),
    }
}
/// The object with the numbers of the orders for this image: a lock for each, and the note under it. The metadata of
/// the image would be the place for notes, but only who has its lock can write there, and that is the kernel.
fn turns(a: &At) -> String {
    format!("kermanich.{}", a.image)
}
fn mib(bytes: u64) -> String {
    format!("--size={}M", bytes.div_ceil(MIB))
}
/// Long enough for a cluster that is changing its leader.
const SOON: Duration = Duration::from_secs(120);

impl Ceph for Programs {
    fn cluster(&self, a: &At) -> Result<String, String> {
        self.ceph(a, &["fsid"]).map(|s| s.trim().to_owned())
    }
    fn there(&self, a: &At) -> Result<bool, String> {
        let all: Vec<String> = read_json("rbd ls", &self.rbd(a, &["ls", &place(a), "--format=json"])?)?;
        Ok(all.iter().any(|n| n == a.image))
    }
    fn create(&self, a: &At, bytes: u64) -> Result<(), String> {
        let has = ["--image-feature=layering", "--image-feature=exclusive-lock"];
        self.rbd(a, &["create", &spec(a), &mib(bytes), has[0], has[1]]).map(drop)
    }
    fn size(&self, a: &At) -> Result<u64, String> {
        #[derive(Deserialize)]
        struct Info {
            size: u64,
        }
        let i: Info = read_json("rbd info", &self.rbd(a, &["info", &spec(a), "--format=json"])?)?;
        Ok(i.size)
    }
    fn grow(&self, a: &At, bytes: u64) -> Result<(), String> {
        // Without `--allow-shrink` it refuses to become smaller.
        self.rbd(a, &["resize", &spec(a), &mib(bytes), "--no-progress"]).map(drop)
    }
    fn notes(&self, a: &At) -> Result<Notes, String> {
        match self.rados(a, &["listomapvals", &turns(a)]) {
            // Nobody has claimed a number yet.
            Err(e) if e.contains("(2) No such file or directory") => Ok(Notes::new()),
            r => read_notes(&r?),
        }
    }
    fn claim(&self, a: &At, turn: u64, who: &str) -> Result<bool, String> {
        let (at, name) = (turns(a), format!("{TURN}{turn}"));
        let how = [format!("--lock-cookie={who}"), "--lock-type=exclusive".into()];
        let got = self.rados(a, &["lock", "get", &at, &name, &how[0], &how[1]]);
        // It says no also when this machine has it since an earlier try. Who has it stands in the lock itself.
        let info = self.rados(a, &["lock", "info", &at, &name, "--format=json"])?;
        match (read_claim(&info)?, got) {
            (Some(is), _) => Ok(is == who),
            (None, Err(e)) => Err(e),
            (None, Ok(_)) => Err("Ceph gave the number of the order and does not know it".into()),
        }
    }
    fn set_note(&self, a: &At, turn: u64, n: &Note) -> Result<(), String> {
        let text = format!("{} {}", n.who, if n.client.is_empty() { "-" } else { &n.client });
        self.rados(a, &["setomapval", &turns(a), &format!("{TURN}{turn}"), &text]).map(drop)
    }
    fn drop_note(&self, a: &At, turn: u64) -> Result<(), String> {
        self.rados(a, &["rmomapkey", &turns(a), &format!("{TURN}{turn}")]).map(drop)
    }
    fn owner(&self, a: &At) -> Result<Option<Owner>, String> {
        read_owner(&self.rbd(a, &["lock", "ls", &spec(a), "--format=json"])?)
    }
    fn cut(&self, a: &At, client: &str, seconds: u64) -> Result<(), String> {
        self.ceph(a, &["osd", "blocklist", "add", client, &seconds.to_string()]).map(drop)
    }
    fn is_cut(&self, a: &At, client: &str) -> Result<Option<u64>, String> {
        on_the_list(&self.ceph(a, &["osd", "blocklist", "ls", "--format=json"])?, client, self.now())
    }
    fn break_lock(&self, a: &At, o: &Owner) -> Result<(), String> {
        // The client is on the blocklist already, and `rbd` would write another end into that entry.
        let quiet = "--rbd_blocklist_on_break_lock=false";
        match self.rbd(a, &["lock", "rm", &spec(a), &o.cookie, &o.locker, quiet]) {
            Err(e) if self.owner(a)?.as_ref() == Some(o) => Err(e),
            _ => Ok(()),
        }
    }
    fn map(&self, a: &At) -> Result<(), String> {
        let how = "--options=exclusive,noshare,lock_timeout=30,ms_mode=prefer-crc,noudev";
        self.rbd(a, &["device", "map", &spec(a), how]).map(drop)
    }
    fn mapped(&self, image: &str) -> Result<Option<Mapped>, String> {
        let l = match fs::read_dir("/sys/bus/rbd/devices") {
            Ok(l) => l,
            // The module is not loaded.
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(format!("/sys/bus/rbd/devices: {e}")),
        };
        let mut found = vec![];
        for e in l {
            let dir = e.map_err(|e| format!("/sys/bus/rbd/devices: {e}"))?.path();
            let read = |f: &str| match fs::read_to_string(dir.join(f)) {
                Ok(s) => Ok(s.trim().to_owned()),
                // It went away while we looked.
                Err(_) if !dir.exists() => Ok(String::new()),
                Err(e) => Err(format!("{}: {e}", dir.join(f).display())),
            };
            if read("name")? != image {
                continue;
            }
            let id = dir.file_name().unwrap_or_default().to_string_lossy().into_owned();
            let size = read("size")?.parse().map_err(|_| format!("rbd{id}: no size can be read"))?;
            found.push(Mapped { dev: format!("/dev/rbd{id}"), size, client: read("client_addr")? });
        }
        match found.len() {
            0 | 1 => Ok(found.pop()),
            n => Err(format!("{image} is mapped {n} times on this machine")),
        }
    }
    fn unmap(&self, dev: &str) -> Result<(), String> {
        let mut tries = 0;
        loop {
            match sys::run("rbd", &["-c", "/dev/null", "device", "unmap", "--options=noudev", dev]) {
                // Programs of the system look at every new disk for a moment.
                Err(e) if tries < 20 && e.contains("(16)") => {
                    tries += 1;
                    std::thread::sleep(Duration::from_millis(250));
                }
                r => return r.map(drop),
            }
        }
    }
    fn remove(&self, a: &At) -> Result<(), String> {
        self.rbd_for(sys::LONG, a, &["rm", &spec(a), "--no-progress"])?;
        // Without the image nobody asks for a number any more. What stays of it is an empty object.
        if let Err(e) = self.rados(a, &["rm", &turns(a)]) {
            log!("{}: the numbers of its orders are still in Ceph: {e}", a.image);
        }
        Ok(())
    }
    fn now(&self) -> u64 {
        std::time::UNIX_EPOCH.elapsed().map_or(0, |d| d.as_secs())
    }
    fn fresh(&self) -> String {
        kermanich_model::Id::fresh().to_string()
    }
    fn boot(&self) -> String {
        fs::read_to_string("/proc/sys/kernel/random/boot_id").unwrap_or_default().trim().to_owned()
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use std::sync::{Condvar, Mutex};

    /// The kernel's side of one mapping.
    #[derive(Clone, Debug)]
    pub struct Client {
        name: String,
        machine: usize,
        /// The storage hears it.
        watch: bool,
        /// A program writes through it.
        used: bool,
    }
    /// How long one step takes, in seconds. So an hour passes within a test.
    const STEP: u64 = 5;
    #[derive(Default)]
    pub struct World {
        seed: u64,
        /// Machines whose next command waits, and the one that goes on.
        waits: Vec<usize>,
        runs: usize,
        goes: Option<usize>,
        /// A machine has failed its test, so nobody waits for its next step.
        failed: bool,

        pub image: Option<u64>,
        notes: Notes,
        claims: BTreeMap<u64, String>,
        lock: Option<Owner>,
        /// Until when.
        shut: BTreeMap<String, u64>,
        /// What the kernel of a machine has read, and does next.
        reads: [Option<Owner>; 4],
        /// The storage takes entries for the blocklist and does not keep them.
        forgets: bool,
        pub clients: Vec<Client>,
        made: u32,
        /// Without a network.
        off: [bool; 4],
        boots: [u32; 4],
        faults: bool,
        /// The machine dies at this step of the storage, before it is done or after.
        dies: Option<(u32, bool)>,
        steps: u32,
        /// How often the kernel broke a lock by itself.
        broke: u32,
        /// The newest order, whose machine it is, and what each machine was told last: number, `cut`.
        turn: u64,
        at: usize,
        told: [Option<(u64, bool)>; 4],
    }
    impl World {
        /// The image went, and with it its lock. The notes are beside it.
        pub fn unlock(&mut self) {
            self.lock = None;
        }
        fn below(&mut self, n: u64) -> u64 {
            self.seed ^= self.seed << 13;
            self.seed ^= self.seed >> 7;
            self.seed ^= self.seed << 17;
            self.seed % n
        }
        fn writers(&self) -> Vec<&Client> {
            self.clients.iter().filter(|c| c.used && !self.is_shut(&c.name)).collect()
        }
        fn now(&self) -> u64 {
            u64::from(self.steps) * STEP
        }
        fn is_shut(&self, client: &str) -> bool {
            self.shut.get(client).is_some_and(|until| *until > self.now())
        }
        fn for_good(&self, client: &str) -> bool {
            self.shut.get(client).is_some_and(|until| *until > self.now() + LONG)
        }
    }
    #[derive(Default)]
    pub struct Shared(pub Mutex<World>, Condvar);
    pub struct Machine<'a>(pub &'a Shared, pub usize);
    impl Machine<'_> {
        /// One step of the world. Only one machine makes one at a time, and which one is up to the seed.
        fn step<T>(
            &self,
            cluster: bool,
            f: impl FnOnce(&mut World, usize) -> Result<T, String>,
        ) -> Result<T, String> {
            let mut w = self.0.0.lock().unwrap();
            w.waits.push(self.1);
            loop {
                assert!(!w.failed, "another machine failed");
                if w.goes.is_none() && w.waits.len() == w.runs {
                    w.waits.sort();
                    let n = w.waits.len() as u64;
                    let i = w.below(n) as usize;
                    w.goes = Some(w.waits[i]);
                    self.0.1.notify_all();
                }
                if w.goes == Some(self.1) {
                    break;
                }
                w = self.0.1.wait(w).unwrap();
            }
            w.goes = None;
            w.waits.retain(|x| *x != self.1);
            let mut fate = if w.faults && cluster { w.below(40) } else { 9 };
            w.steps += 1;
            match w.dies {
                Some((n, after)) if n == w.steps => fate = u64::from(after),
                Some((n, _)) if n < w.steps => return Err("dead".into()),
                _ => {}
            }
            if cluster && (w.off[self.1] || fate == 0) {
                return Err("no answer".into());
            }
            let r = f(&mut w, self.1);
            assert!(w.writers().len() < 2, "two write: {:?} {:?} {:?}", w.writers(), w.notes, w.shut);
            // It was done, and nobody heard of it.
            if fate == 1 { Err("the answer was lost".into()) } else { r }
        }
        fn ends(&self) {
            let mut w = self.0.0.lock().unwrap();
            w.runs -= 1;
            self.0.1.notify_all();
        }
    }
    impl Drop for Machine<'_> {
        fn drop(&mut self) {
            if std::thread::panicking() {
                self.0.0.lock().unwrap_or_else(|w| w.into_inner()).failed = true;
                self.0.1.notify_all();
            }
        }
    }
    impl Ceph for Machine<'_> {
        fn cluster(&self, _: &At) -> Result<String, String> {
            Ok("c".into())
        }
        fn there(&self, _: &At) -> Result<bool, String> {
            self.step(true, |w, _| Ok(w.image.is_some()))
        }
        fn create(&self, _: &At, bytes: u64) -> Result<(), String> {
            self.step(true, |w, _| {
                w.image = Some(bytes);
                Ok(())
            })
        }
        fn size(&self, _: &At) -> Result<u64, String> {
            Ok(self.0.0.lock().unwrap().image.unwrap_or(0))
        }
        fn grow(&self, _: &At, bytes: u64) -> Result<(), String> {
            self.step(true, |w, _| {
                if w.lock.is_some() {
                    return Err("Read-only file system".into());
                }
                w.image = Some(bytes);
                Ok(())
            })
        }
        fn notes(&self, _: &At) -> Result<Notes, String> {
            self.step(true, |w, _| Ok(w.notes.clone()))
        }
        fn claim(&self, _: &At, turn: u64, who: &str) -> Result<bool, String> {
            self.step(true, |w, _| Ok(w.claims.entry(turn).or_insert_with(|| who.into()) == who))
        }
        fn set_note(&self, _: &At, turn: u64, n: &Note) -> Result<(), String> {
            self.step(true, |w, _| {
                assert_eq!(w.claims.get(&turn), Some(&n.who), "only who has the number writes under it");
                w.notes.insert(turn, n.clone());
                Ok(())
            })
        }
        fn fresh(&self) -> String {
            let mut w = self.0.0.lock().unwrap();
            w.made += 1;
            format!("m{}-{}", self.1, w.made)
        }
        fn drop_note(&self, _: &At, turn: u64) -> Result<(), String> {
            self.step(true, |w, _| {
                w.notes.remove(&turn);
                Ok(())
            })
        }
        fn owner(&self, _: &At) -> Result<Option<Owner>, String> {
            self.step(true, |w, _| Ok(w.lock.clone()))
        }
        fn cut(&self, _: &At, client: &str, seconds: u64) -> Result<(), String> {
            assert!(read(client).is_some(), "{client} is not one client");
            self.step(true, |w, _| {
                let alive = w.clients.iter().any(|c| c.name == client);
                assert!(seconds == FOR_GOOD || !alive, "{client} is alive");
                if !w.forgets {
                    w.shut.insert(client.into(), w.now() + seconds);
                }
                Ok(())
            })
        }
        fn is_cut(&self, _: &At, client: &str) -> Result<Option<u64>, String> {
            self.step(true, |w, _| Ok(w.shut.get(client).filter(|u| **u > w.now()).map(|u| u - w.now())))
        }
        fn now(&self) -> u64 {
            self.0.0.lock().unwrap().now()
        }
        fn break_lock(&self, _: &At, o: &Owner) -> Result<(), String> {
            self.step(true, |w, _| {
                w.lock.take_if(|l| l == o);
                Ok(())
            })
        }
        /// As `rbd_try_lock` in drivers/block/rbd.c does it for a mapping with `exclusive`: it reads who has the
        /// lock and whether that client is heard, and only later puts it on the blocklist and breaks the lock.
        fn map(&self, _: &At) -> Result<(), String> {
            self.step(true, |w, me| {
                let o = w.lock.clone();
                let heard = |o: &Owner| {
                    !w.is_shut(&o.client) && w.clients.iter().any(|c| c.name == o.client && c.watch)
                };
                if o.as_ref().is_some_and(heard) {
                    return Err("Read-only file system".into());
                }
                w.reads[me] = o;
                Ok(())
            })?;
            self.step(true, |w, me| {
                if let Some(o) = w.reads[me].take() {
                    // The new end replaces the old one.
                    w.shut.insert(o.client.clone(), w.now() + AN_HOUR);
                    w.lock.take_if(|l| *l == o);
                    w.broke += 1;
                }
                Ok(())
            })?;
            self.step(true, |w, me| {
                if w.lock.is_some() {
                    return Err("Read-only file system".into());
                }
                w.made += 1;
                let name = format!("10.0.0.{me}:0/{}", w.made);
                w.lock =
                    Some(Owner { locker: "client.1".into(), cookie: "auto 1".into(), client: name.clone() });
                w.clients.push(Client { name, machine: me, watch: true, used: false });
                Ok(())
            })
        }
        fn mapped(&self, _: &str) -> Result<Option<Mapped>, String> {
            self.step(false, |w, me| {
                let size = w.image.unwrap_or(0);
                let mine = w.clients.iter().find(|c| c.machine == me);
                Ok(mine.map(|c| Mapped { dev: "/dev/rbd0".into(), size, client: c.name.clone() }))
            })
        }
        fn unmap(&self, _: &str) -> Result<(), String> {
            self.step(false, |w, me| {
                let gone = w.clients.iter().position(|c| c.machine == me).map(|i| w.clients.remove(i));
                // Without a network the lock stays where it is.
                if let (Some(c), false) = (gone, w.off[me]) {
                    w.lock.take_if(|l| l.client == c.name);
                }
                Ok(())
            })
        }
        fn remove(&self, _: &At) -> Result<(), String> {
            self.step(true, |w, _| {
                if w.lock.is_some() {
                    return Err("Device or resource busy".into());
                }
                w.image = None;
                Ok(())
            })
        }
        fn boot(&self) -> String {
            self.0.0.lock().unwrap().boots[self.1].to_string()
        }
    }

    pub fn image() -> CephImage {
        CephImage {
            cluster: "c".into(),
            monitors: vec!["10.0.0.9".into()],
            pool: "p".into(),
            space: String::new(),
            user: "u".into(),
            login: kermanich_proto::secrets::VersionRef {
                namespace: kermanich_model::Id::from_parts(1, 1),
                secret: kermanich_model::Id::from_parts(1, 2),
                version: 1,
            },
        }
    }
    fn try_it(m: &Machine, turn: u64, cut: bool, idle: bool, mine: &mut Mine) -> Result<Taken, String> {
        let (is, login) = (image(), Hidden::new(vec![1]));
        let at = At { is: &is, image: "vol-1", login: &login };
        let over = if cut { TakeOver::ShutOut } else { TakeOver::No };
        let t = Take { at, bytes: 100, first: true, over, turn, idle, close: &|| Ok(()) };
        take(m, &t, mine, &mut |_| Ok(()))
    }
    fn back(m: &Machine, mine: &Mine) -> Result<(), String> {
        let (is, login) = (image(), Hidden::new(vec![1]));
        give_back(m, "vol-1", Some(&At { is: &is, image: "vol-1", login: &login }), mine)
    }
    pub fn alone() -> Shared {
        Shared(Mutex::new(World { seed: 1, runs: 1, ..World::default() }), Condvar::new())
    }

    /// What one machine does by itself, with the last order that it has heard.
    fn live(m: &Machine, rounds: u32) {
        let (mut mine, mut using) = (Mine::default(), false);
        for _ in 0..rounds {
            let me = m.1;
            // Something happens to the machine, or the core decides anew.
            let told = m.step(false, |w, _| {
                match w.below(12) {
                    0 => {
                        w.off[me] = true;
                        // The storage misses it only when it has been away for a while.
                        let hears = w.below(3) == 0;
                        w.clients.iter_mut().filter(|c| c.machine == me).for_each(|c| c.watch = hears);
                    }
                    1 | 2 => {
                        w.off[me] = false;
                        w.clients.iter_mut().filter(|c| c.machine == me).for_each(|c| c.watch = true);
                    }
                    3 => {
                        w.boots[me] += 1;
                        w.clients.retain(|c| c.machine != me);
                    }
                    // The machine that has it is lost, says the core, whether that is true or not.
                    4 if w.at != me => {
                        (w.turn, w.at) = (w.turn + 1, me);
                        w.told[me] = Some((w.turn, true));
                    }
                    _ => {}
                }
                Ok(w.told[me])
            });
            using &= m.0.0.lock().unwrap().clients.iter().any(|c| c.machine == me && c.used);
            let Some((turn, cut)) = told.unwrap() else { continue };
            // Its program ends now and then.
            if using && m.0.0.lock().unwrap().below(4) == 0 {
                m.0.0
                    .lock()
                    .unwrap()
                    .clients
                    .iter_mut()
                    .filter(|c| c.machine == me)
                    .for_each(|c| c.used = false);
                using = false;
            }
            if let Ok(Taken::Here(_)) = try_it(m, turn, cut, !using, &mut mine) {
                let mut w = m.0.0.lock().unwrap();
                w.clients.iter_mut().filter(|c| c.machine == me).for_each(|c| c.used = true);
                using = true;
            }
        }
        m.ends();
    }
    #[test]
    fn two_machines_never_write_whatever_happens_between_two_commands() {
        let (mut broke, mut moved) = (0, 0);
        let seeds = std::env::var("SEEDS").ok().and_then(|s| s.parse().ok()).unwrap_or(400);
        for seed in 1..=seeds {
            let w = World {
                seed: 0x9E37_79B9_7F4A_7C15u64.wrapping_mul(seed),
                runs: 4,
                faults: seed % 2 == 0,
                turn: 1,
                told: [Some((1, false)), None, None, None],
                ..World::default()
            };
            let all = Shared(Mutex::new(w), Condvar::new());
            std::thread::scope(|s| {
                for me in 0..4 {
                    let all = &all;
                    s.spawn(move || {
                        let m = Machine(all, me);
                        live(&m, 40)
                    });
                }
            });
            let mut w = all.0.into_inner().unwrap();
            (broke, moved) = (broke + w.broke, moved + w.turn);
            // When it is quiet again, the last one that was chosen gets it, and the content is there.
            (w.runs, w.off, w.faults, w.waits, w.goes) = (1, [false; 4], false, vec![], None);
            let (turn, at) = (w.turn + 1, w.at);
            let all = Shared(Mutex::new(w), Condvar::new());
            let r = try_it(&Machine(&all, at), turn, true, true, &mut Mine::default());
            assert!(matches!(r, Ok(Taken::Here(_))), "seed {seed}: {r:?}");
        }
        assert!(broke > 0 && moved > seeds, "the rare cases came up: {broke} {moved}");
    }
    #[test]
    fn nobody_is_shut_out_without_the_word_of_the_core() {
        let w = alone();
        let (a, b) = (Machine(&w, 0), Machine(&w, 1));
        let (mut of_a, mut of_b) = (Mine::default(), Mine::default());
        assert!(matches!(try_it(&a, 1, false, true, &mut of_a), Ok(Taken::Here(_))));
        let e = try_it(&b, 2, false, true, &mut of_b).unwrap_err();
        assert!(e.contains("10.0.0.0:0/2 still has it open"), "{e}");
        assert!(w.0.lock().unwrap().shut.is_empty());
        // Given back, it goes on without that.
        back(&a, &of_a).unwrap();
        assert!(matches!(try_it(&b, 2, false, true, &mut of_b), Ok(Taken::Here(_))));
        assert!(w.0.lock().unwrap().shut.is_empty());
        // The first one starts again and does not know better.
        assert_eq!(try_it(&a, 1, false, true, &mut of_a), Ok(Taken::Elsewhere));
        back(&a, &of_a).unwrap();
        assert!(w.0.lock().unwrap().lock.is_some(), "it is not its own to give back");
    }
    #[test]
    fn a_machine_that_started_again_takes_its_own_image() {
        let w = alone();
        let (a, mut mine) = (Machine(&w, 0), Mine::default());
        try_it(&a, 1, false, true, &mut mine).unwrap();
        for turn in [1, 4] {
            let mut x = w.0.lock().unwrap();
            x.boots[0] += 1;
            x.clients.clear();
            drop(x);
            assert!(matches!(try_it(&a, turn, false, true, &mut mine), Ok(Taken::Here(_))));
        }
        let x = w.0.lock().unwrap();
        assert!(x.shut.len() == 2 && x.shut.keys().all(|c| !x.for_good(c)), "{:?}", x.shut);
        assert_eq!(x.notes.last_key_value().unwrap().0, &4);
    }
    #[test]
    fn an_image_that_was_taken_away_is_said_and_not_taken_back() {
        let w = alone();
        let (a, b) = (Machine(&w, 0), Machine(&w, 1));
        let (mut of_a, mut of_b) = (Mine::default(), Mine::default());
        try_it(&a, 1, false, true, &mut of_a).unwrap();
        assert!(matches!(try_it(&b, 2, true, true, &mut of_b), Ok(Taken::Here(_))));
        assert!(w.0.lock().unwrap().for_good("10.0.0.0:0/2"));
        assert!(try_it(&a, 1, false, false, &mut of_a).unwrap_err().contains("no longer write"));
        assert_eq!(try_it(&a, 1, false, true, &mut of_a), Ok(Taken::Elsewhere));
    }
    #[test]
    fn a_lost_image_is_never_made_again() {
        let w = alone();
        let (a, mut mine) = (Machine(&w, 0), Mine::default());
        let (is, login) = (image(), Hidden::new(vec![1]));
        let at = At { is: &is, image: "vol-1", login: &login };
        let t = Take {
            at,
            bytes: 1,
            first: false,
            over: TakeOver::ShutOut,
            turn: 1,
            idle: true,
            close: &|| Ok(()),
        };
        assert_eq!(take(&a, &t, &mut mine, &mut |_| Ok(())), Ok(Taken::Missing));
        assert!(w.0.lock().unwrap().image.is_none());
        let other = CephImage { cluster: "another".into(), ..image() };
        let at = At { is: &other, image: "vol-1", login: &login };
        let t = Take {
            at,
            bytes: 1,
            first: true,
            over: TakeOver::ShutOut,
            turn: 1,
            idle: true,
            close: &|| Ok(()),
        };
        assert!(
            take(&a, &t, &mut mine, &mut |_| Ok(())).unwrap_err().contains("belong to the Ceph cluster c")
        );
    }
    #[test]
    fn what_the_programs_say_is_read() {
        // As src/mon/OSDMonitor.cc and src/tools/rbd/action/ of Ceph 18.2.7 write it.
        let list = "\n[{\"addr\":\"10.0.0.1:0/77\",\"until\":\"2031-12-21T03:00:00.0+0000\"}]\n[]\n";
        let end = seconds("2031-12-21").unwrap();
        assert_eq!((end, seconds("1970-01-01T")), (1_955_577_600, Some(0)));
        assert_eq!(on_the_list(list, "10.0.0.1:0/77", end - 100), Ok(Some(100)));
        assert_eq!(on_the_list(list, "10.0.0.1:0/7", 0), Ok(None));
        assert_eq!(on_the_list("[][{\"range\":\"10.0.0.0:0/24\"}]", "10.0.0.1:0/77", 0), Ok(None));
        assert!(on_the_list("", "10.0.0.1:0/77", 0).is_err(), "silence is no list");
        assert!(on_the_list(&list.replace("2031", "soon"), "10.0.0.1:0/77", 0).is_err());
        assert_eq!(read_owner("[]"), Ok(None));
        assert!(read_owner("").is_err());
        let one = "{\"id\":\"auto 1\",\"locker\":\"client.4\",\"address\":\"10.0.0.1:0/77\"}";
        assert_eq!(read_owner(&format!("[{one}]")).unwrap().unwrap().client, "10.0.0.1:0/77");
        assert!(read_owner(&format!("[{one},{one}]")).is_err());
        assert_eq!(read_notes("\n"), Ok(Notes::new()));
        // Printed by `rados listomapvals` of 18.2.7.
        let a = "turn-12\nvalue (6 bytes) :\n00000000  61 62 31 32 20 2d                                 |ab12 -|\n00000006\n\n";
        let b = "turn-7\nvalue (35 bytes) :\n\
                 00000000  61 62 31 32 61 62 31 32  61 62 31 32 61 62 31 32  |ab12ab12ab12ab12|\n\
                 00000010  20 31 30 2e 37 37 2e 30  2e 34 3a 30 2f 31 32 33  | 10.77.0.4:0/123|\n\
                 00000020  34 35 36                                          |456|\n00000023\n\n";
        let note = |who: &str, client: &str| Note { who: who.into(), client: client.into() };
        let all = Notes::from([(7, note("ab12ab12ab12ab12", "10.77.0.4:0/123456")), (12, note("ab12", ""))]);
        assert_eq!(read_notes(&format!("{a}{b}")), Ok(all));
        // Half of it, lines left out because they are the same, and what somebody else wrote.
        for (from, to) in [
            ("00000023\n", ""),
            ("00000010  20", "*\n00000010  20"),
            ("35 bytes", "34 bytes"),
            ("turn-7", "x"),
        ] {
            assert!(read_notes(&b.replace(from, to)).is_err(), "{from}");
        }
        let claim = "{\"name\":\"turn-5\",\"type\":\"exclusive\",\"tag\":\"\",\"lockers\":[{\"name\":\"client.4\",\"cookie\":\"a\"}]}";
        assert_eq!(read_claim(claim), Ok(Some("a".into())));
        assert_eq!(read_claim("{\"lockers\":[]}"), Ok(None));
        assert!(read_claim("").is_err());
    }
    #[test]
    fn one_client_in_two_spellings() {
        assert!(same("[fd00::1]:0/7", "[fd00:0:0::1]:0/7") && same("10.0.0.1:0/7", "10.0.0.1:0/7"));
        assert!(!same("10.0.0.1:0/7", "10.0.0.1:0/8") && !same("10.0.0.1:0/7", "10.0.0.2:0/7"));
        for no in ["10.0.0.1:0/0", "10.0.0.1", "10.0.0.1:0", "0.0.0.0:0/7", "-", "", "10.0.0.0/24"] {
            assert_eq!(read(no), None, "{no}");
        }
    }
    /// Machine 0 has the image, and its program writes.
    fn in_use() -> (Shared, Mine) {
        let (w, mut mine) = (alone(), Mine::default());
        assert!(matches!(try_it(&Machine(&w, 0), 1, false, true, &mut mine), Ok(Taken::Here(_))));
        w.0.lock().unwrap().clients[0].used = true;
        (w, mine)
    }
    #[test]
    fn a_lock_that_names_no_single_client_waits_for_the_proof_that_the_machine_is_off() {
        for odd in ["10.0.0.0:0/0", "10.0.0.0", ""] {
            let (w, _) = in_use();
            w.0.lock().unwrap().lock.as_mut().unwrap().client = odd.into();
            let b = Machine(&w, 1);
            let e = try_it(&b, 2, true, true, &mut Mine::default()).unwrap_err();
            assert!(e.contains("not one client") && e.contains("confirm-dead"), "{e}");
            assert!(w.0.lock().unwrap().lock.is_some() && w.0.lock().unwrap().shut.is_empty());
            // The machine is off, and its kernel with it.
            w.0.lock().unwrap().clients.clear();
            let (is, login) = (image(), Hidden::new(vec![1]));
            let at = At { is: &is, image: "vol-1", login: &login };
            let over = TakeOver::Off;
            let t = Take { at, bytes: 100, first: false, over, turn: 3, idle: true, close: &|| Ok(()) };
            assert!(matches!(take(&b, &t, &mut Mine::default(), &mut |_| Ok(())), Ok(Taken::Here(_))));
        }
    }
    #[test]
    fn a_machine_that_was_cut_off_can_map_again() {
        for reboots in [false, true] {
            let (w, mut of_a) = in_use();
            let (a, b) = (Machine(&w, 0), Machine(&w, 1));
            let mut of_b = Mine::default();
            assert!(matches!(try_it(&b, 2, true, true, &mut of_b), Ok(Taken::Here(_))));
            if reboots {
                let mut x = w.0.lock().unwrap();
                x.boots[0] += 1;
                x.clients.retain(|c| c.machine != 0);
            }
            // It lets go, and closes what was on it before.
            let closed = std::cell::Cell::new(false);
            let (is, login) = (image(), Hidden::new(vec![1]));
            let close = || {
                closed.set(true);
                Ok(())
            };
            let at = At { is: &is, image: "vol-1", login: &login };
            let over = TakeOver::No;
            let t = Take { at, bytes: 100, first: false, over, turn: 1, idle: true, close: &close };
            assert_eq!(take(&a, &t, &mut of_a, &mut |_| Ok(())), Ok(Taken::Elsewhere));
            assert!(closed.get() != reboots && w.0.lock().unwrap().clients.iter().all(|c| c.machine != 0));
            // Later the volume comes back to it.
            back(&b, &of_b).unwrap();
            let r = try_it(&a, 3, false, true, &mut Mine::default());
            let Ok(Taken::Here(m)) = r else { panic!("{reboots}: {r:?}") };
            assert!(!w.0.lock().unwrap().shut.contains_key(&m.client));
        }
    }
    /// The machine that takes over dies at every single step, before the storage did it or after.
    #[test]
    fn a_take_over_that_dies_half_way_is_ended_by_the_next_one() {
        let mut all = 0;
        for after in [false, true] {
            for n in 1.. {
                let (w, mut of_a) = in_use();
                let mut of_b = Mine::default();
                {
                    let mut x = w.0.lock().unwrap();
                    // The storage no longer hears the first one, so the kernel may break its lock too.
                    x.clients[0].watch = n % 2 == 0;
                    (x.steps, x.dies) = (0, Some((n, after)));
                }
                let r = try_it(&Machine(&w, 1), 2, true, true, &mut of_b);
                let mut x = w.0.lock().unwrap();
                let whole = x.steps < n;
                (x.dies, all) = (None, all + 1);
                if whole {
                    assert!(matches!(r, Ok(Taken::Here(_))), "{r:?}");
                    break;
                }
                x.boots[1] += 1;
                x.clients.retain(|c| c.machine != 1);
                drop(x);
                // Either the same machine goes on after its start, or a third one comes.
                let (who, turn) = if n % 3 == 0 { (1, 2) } else { (2, 3) };
                let mut other = if who == 1 { of_b } else { Mine::default() };
                let r = try_it(&Machine(&w, who), turn, true, true, &mut other);
                assert!(matches!(r, Ok(Taken::Here(_))), "step {n}, {after}: {r:?}");
                w.0.lock()
                    .unwrap()
                    .clients
                    .iter_mut()
                    .filter(|c| c.machine == who)
                    .for_each(|c| c.used = true);
                // The next step looks whether two write.
                assert!(w.0.lock().unwrap().for_good("10.0.0.0:0/2"), "step {n}, {after}");
                let r = try_it(&Machine(&w, 0), 1, false, true, &mut of_a);
                assert_eq!(r, Ok(Taken::Elsewhere), "step {n}, {after}");
            }
        }
        assert!(all > 20, "{all}");
    }
    #[test]
    fn a_lock_that_the_kernel_broke_is_cut_for_good_as_well() {
        let (w, _) = in_use();
        // The storage does not hear the first one. By hand somebody has maps it, and only the kernel looks.
        w.0.lock().unwrap().clients[0].watch = false;
        let (is, login) = (image(), Hidden::new(vec![1]));
        Machine(&w, 2).map(&At { is: &is, image: "vol-1", login: &login }).unwrap();
        assert!(w.0.lock().unwrap().is_shut("10.0.0.0:0/2") && !w.0.lock().unwrap().for_good("10.0.0.0:0/2"));
        assert!(matches!(try_it(&Machine(&w, 1), 2, true, true, &mut Mine::default()), Ok(Taken::Here(_))));
        let x = w.0.lock().unwrap();
        assert!(x.shut.len() == 2 && x.shut.keys().all(|c| x.for_good(c)), "{:?}", x.shut);
    }
    /// The kernel of a third machine has read that the first one has the lock, and stops for a moment.
    #[test]
    fn a_kernel_that_comes_too_late_does_not_shorten_the_five_years() {
        let (w, _) = in_use();
        let mut of_b = Mine::default();
        assert!(matches!(try_it(&Machine(&w, 1), 2, true, true, &mut of_b), Ok(Taken::Here(_))));
        let late = w.0.lock().unwrap().now() + AN_HOUR;
        w.0.lock().unwrap().shut.insert("10.0.0.0:0/2".into(), late);
        // The next look repairs it, with the program running.
        assert!(matches!(try_it(&Machine(&w, 1), 2, true, false, &mut of_b), Ok(Taken::Here(_))));
        assert!(w.0.lock().unwrap().for_good("10.0.0.0:0/2") && w.0.lock().unwrap().notes.len() == 2);
        // Once no such kernel can be left, the old note goes.
        w.0.lock().unwrap().steps += (SETTLED / STEP) as u32;
        assert!(matches!(try_it(&Machine(&w, 1), 2, true, false, &mut of_b), Ok(Taken::Here(_))));
        assert_eq!(w.0.lock().unwrap().notes.keys().collect::<Vec<_>>(), [&2]);
    }
    #[test]
    fn a_blocklist_that_does_not_keep_the_client_stops_everything() {
        let (w, _) = in_use();
        w.0.lock().unwrap().forgets = true;
        let e = try_it(&Machine(&w, 1), 2, true, true, &mut Mine::default()).unwrap_err();
        assert!(e.contains("may still write"), "{e}");
        assert_eq!(w.0.lock().unwrap().lock.as_ref().unwrap().client, "10.0.0.0:0/2");
    }
    /// After a core came back from a backup, two machines can have an order with one number.
    #[test]
    fn two_with_the_same_number_have_one_winner() {
        for seed in 1..=200u64 {
            let w = World { seed: 0x9E37_79B9_7F4A_7C15u64.wrapping_mul(seed), runs: 2, ..World::default() };
            let all = Shared(Mutex::new(w), Condvar::new());
            let got: Vec<bool> = std::thread::scope(|s| {
                let go = |me| {
                    let all = &all;
                    s.spawn(move || {
                        let (m, mut mine) = (Machine(all, me), Mine::default());
                        let mut here = false;
                        for _ in 0..6 {
                            here = matches!(try_it(&m, 5, true, true, &mut mine), Ok(Taken::Here(_)));
                            let mut w = all.0.lock().unwrap();
                            w.clients.iter_mut().filter(|c| c.machine == me).for_each(|c| c.used = here);
                        }
                        m.ends();
                        here
                    })
                };
                [go(0), go(1)].map(|t| t.join().unwrap()).into()
            });
            assert_eq!(got.iter().filter(|g| **g).count(), 1, "seed {seed}");
        }
    }
}
