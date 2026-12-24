//! Captures and the disks of test environments: `core/spec15-test-environments.md`, sections 5 to 8.
//!
//! The machine checks everything that it can see itself, also if the core is wrong: that this is a test installation,
//! that nobody has the disk open, and what LVM says of mark and origin. If one of them does not fit, nothing is done.
use super::copies::{Said, base, capture, copy};
use super::*;
use kermanich_proto::disk::{BASE, CopyIs, Mark, Source, share};

/// What a volume here is. It changes only once, from a copy to a volume that somebody keeps.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum Kind {
    #[default]
    Volume,
    Capture,
    Copy,
}
type Is = Result<(VolumeIs, String), String>;

impl<D: Disks> Volumes<D> {
    fn ours(&self, m: &Mark, id: &Id) -> Result<(), String> {
        let here = self.trial.installation()?;
        if m.installation != here || m.volume != *id {
            return Err(format!("the order is for the disk {} and not for this one", m.tag()));
        }
        Ok(())
    }
    /// Disks with the name of a copy or the base of this volume, whatever mark they have.
    fn copies(&self, id: &Id) -> Result<Vec<Said>, String> {
        let begins = format!("copy-{id}-");
        let l = self.disks.said()?;
        Ok(l.into_iter().filter(|s| s.name == base(id) || s.name.starts_with(&begins)).collect())
    }
    /// For the core, which compares it with what it wanted. `None`: nobody can say it. An empty list is an answer too,
    /// also when no copy could ever be made: only then does the core know that nothing is left behind.
    pub(super) fn say_copies(&self, k: &Known) -> Option<Vec<CopyIs>> {
        use VolumeWant::{Base, Copy, CopyGone};
        let asked = matches!(k.order.want, Copy { .. } | Base { .. } | CopyGone { .. });
        if k.kind != Kind::Copy && (k.existed || !asked) {
            return None;
        }
        let l = self.copies(&k.order.volume).ok()?;
        let one =
            |s: Said| s.mark().map(|mark| CopyIs { mark, origin: s.origin.clone(), read_only: s.read_only });
        // One without a mark: then the list would hide it.
        l.into_iter().map(one).collect()
    }
    /// Has nobody it open, read from the kernel? It is said only while the order wants it closed.
    pub(super) fn say_closed(&self, k: &Known) -> Option<Id> {
        let c = k.order.closed_for.clone().filter(|_| k.held_by.is_none())?;
        match self.disks.unmount(&k.disk()) {
            Ok(()) => Some(c),
            Err(e) => {
                log!("volume {} cannot be closed: {e}", k.order.volume);
                None
            }
        }
    }
    fn missing(&self, what: &str) -> Is {
        Ok((VolumeIs::Missing, format!("{what} existed and cannot be found on this node")))
    }
    /// The keys for a new disk that begins with `from`: the one that opens that, and the one that opens the new one.
    fn both(&self, k: &Known, of: Option<&VersionRef>) -> Result<Option<(Hidden, Hidden)>, String> {
        let Some(new) = self.open(k)? else { return Ok(None) };
        let of = of.ok_or("the core names no key for the disk that it begins with")?;
        let old = self.keys.key(&k.order.volume, of);
        let old =
            old.map_err(|e| format!("the key of the disk that it begins with is not on this machine: {e}"))?;
        Ok(Some((old, new)))
    }

    /// Holds what a volume has while it is closed. The volume cannot be opened meanwhile, because its lock is held.
    pub(super) fn captured(&self, k: &mut Known, there: &BTreeMap<String, u64>) -> Is {
        let VolumeWant::Captured { of, capture: which, first, key_of, .. } = k.order.want.clone() else {
            return Err("this is no order for a capture".into());
        };
        let name = capture(&k.order.volume);
        if k.kind != Kind::Capture {
            if k.existed || k.order.volume == of {
                return Err("this is a volume, and no capture is made of it".into());
            }
            k.kind = Kind::Capture;
        }
        if there.contains_key(&name) {
            if !k.existed {
                k.existed = true;
                self.write(k)?;
            }
            return Ok((VolumeIs::Ready, String::new()));
        }
        if k.existed || k.destroyed || !first {
            return self.missing("the capture");
        }
        self.trial.installation()?;
        let lock = self.lock(&of);
        let _still = lock.lock().unwrap();
        let from = self.known(&of)?.ok_or("nothing is known here of the volume that it is made of")?;
        // Closed for exactly this capture, and still so: whoever opened it again has ended the moment.
        if self.say_closed(&from).as_ref() != Some(&which) {
            return Err(format!("volume {of} is not closed for the capture {which}"));
        }
        let size = *there.get(&from.disk()).ok_or("the volume that it is made of is not on this node")?;
        k.encrypted = from.encrypted;
        self.write(k)?;
        let keys = self.both(k, key_of.as_ref())?;
        self.with_room(&name, size, || {
            self.disks.capture(&from.disk(), &name, keys.as_ref().map(|(a, b)| (a, b)))
        })?;
        k.existed = true;
        self.write(k)?;
        log!("volume {of} is captured as {name}");
        Ok((VolumeIs::Ready, String::new()))
    }
    /// After the gate. LVM would let it go under its copies, and they could not be told from others any more.
    pub(super) fn drop_capture(&self, k: &mut Known) -> Is {
        let name = capture(&k.order.volume);
        let said = self.disks.said()?;
        if let Some(s) = said.iter().find(|s| s.origin == name) {
            return Err(format!("{} was made from it and is still there", s.name));
        }
        k.destroyed = true;
        self.write(k)?;
        if said.iter().any(|s| s.name == name) {
            self.disks.unmount(&name)?;
            self.disks.remove(&name)?;
            log!("{name} is removed for good");
        }
        Ok((VolumeIs::Destroyed, String::new()))
    }

    pub(super) fn copied(&self, k: &mut Known, there: &BTreeMap<String, u64>) -> Is {
        let VolumeWant::Copy { mark, bytes, filesystem, first, from, gone_below, .. } = k.order.want.clone()
        else {
            return Err("this is no order for a copy".into());
        };
        let id = k.order.volume.clone();
        if mark.volume != id || mark.number == 0 || mark.empty != (from == Source::Nothing) {
            return Err("the order does not fit itself, so nothing is done".into());
        }
        if k.kind != Kind::Copy {
            if k.existed || there.contains_key(&name(&id)) {
                return Err("this is a volume that somebody keeps, and it does not become a copy".into());
            }
            k.kind = Kind::Copy;
        }
        if let Some(c) = k.held_by.as_ref().filter(|_| k.number != mark.number) {
            return Err(format!("copy {c} still uses number {} of it", k.number));
        }
        let disk = copy(&mark);
        match self.copies(&id)?.into_iter().find(|s| s.name == disk) {
            Some(s) if s.mark().as_ref() == Some(&mark) => {}
            Some(_) => {
                log!("ALERT {disk} is there and its mark is not {}. It is left as it is", mark.tag());
                return Err(format!("{disk} is there without the mark of this environment"));
            }
            None if mark.number <= k.seen || k.destroyed || !first => return self.missing(&disk),
            None => self.make(k, &mark, bytes, &filesystem, &from, there)?,
        }
        if k.number != mark.number || k.seen < mark.number || !k.existed {
            (k.number, k.seen, k.existed) = (mark.number, k.seen.max(mark.number), true);
            self.write(k)?;
        }
        let size = self.disks.list()?.get(&disk).copied().unwrap_or(0);
        if size < k.whole(bytes) && k.order.closed_for.is_none() {
            let (key, whole) = (self.open(k)?, k.whole(bytes));
            self.with_room(&disk, share(whole).saturating_sub(share(size)), || {
                self.disks.grow(&disk, whole, key.as_ref())
            })?;
        }
        if gone_below > 0 {
            self.used_ones_go(&id, &mark, gone_below)?;
        }
        Ok((VolumeIs::Ready, String::new()))
    }
    fn make(
        &self,
        k: &mut Known,
        mark: &Mark,
        bytes: u64,
        filesystem: &str,
        from: &Source,
        there: &BTreeMap<String, u64>,
    ) -> Result<(), String> {
        self.ours(mark, &k.order.volume)?;
        let used = self.disks.pool()?.used;
        if used >= CROWDED {
            return Err(format!("there is no room for another copy: the disk for volumes is {used} % full"));
        }
        let disk = copy(mark);
        let (source, of_key) = match from {
            Source::Nothing => {
                let VolumeWant::Copy { key, .. } = &k.order.want else { unreachable!("looked at before") };
                k.encrypted = key.is_some();
                let (key, whole) = (self.open(k)?, k.whole(bytes));
                self.write(k)?;
                return self.with_room(&disk, share(whole), || {
                    self.disks.create_marked(mark, whole, filesystem, key.as_ref())
                });
            }
            Source::Capture { is, key } if mark.number == BASE => {
                let c = self.known(is)?.filter(|c| c.kind == Kind::Capture && c.existed);
                k.encrypted = c.ok_or("the capture that it begins with is not on this node")?.encrypted;
                (capture(is), key.clone())
            }
            // The base has the key of this volume already.
            Source::Capture { .. } => (base(&k.order.volume), k.key().cloned()),
        };
        let size = *there.get(&source).ok_or_else(|| {
            format!("{source}, with which it begins, is not on this node. No empty disk is made")
        })?;
        if k.whole(bytes) < size {
            return Err("it is smaller than the disk with which it begins".into());
        }
        self.write(k)?;
        let keys = self.both(k, of_key.as_ref())?;
        self.with_room(&disk, share(size), || {
            self.disks.copy(&source, mark, keys.as_ref().map(|(a, b)| (a, b)))
        })?;
        log!("{disk} made from {source}");
        Ok(())
    }
    /// Copies with a lower number. Never the base, and never the one in use.
    fn used_ones_go(&self, id: &Id, now: &Mark, below: u64) -> Result<(), String> {
        for s in self.copies(id)? {
            let Some(m) = s.mark().filter(|m| m.with(now.number) == *now) else { continue };
            if m.number < below && m.number != now.number && s.name == copy(&m) {
                self.throw_away(&s, &m)?;
            }
        }
        Ok(())
    }
    fn throw_away(&self, s: &Said, m: &Mark) -> Result<(), String> {
        self.ours(m, &m.volume)?;
        self.disks.unmount(&s.name)?;
        self.disks.remove_marked(&s.name, &m.tag(), &s.origin)?;
        log!("{} was a copy for tests and is thrown away", s.name);
        Ok(())
    }

    /// Copy 1 becomes the base.
    pub(super) fn based(&self, k: &mut Known) -> Is {
        let VolumeWant::Base { mark, .. } = k.order.want.clone() else {
            return Err("this is no order for a base".into());
        };
        let id = k.order.volume.clone();
        if mark.volume != id || mark.number != BASE || mark.empty || k.kind != Kind::Copy {
            return Err("the order does not fit this volume, so nothing is done".into());
        }
        if let Some(c) = &k.held_by {
            return Err(format!("copy {c} still uses it"));
        }
        let l = self.copies(&id)?;
        let fits = |s: &&Said| s.mark().as_ref() == Some(&mark);
        if let Some(s) = l.iter().find(|s| s.name == base(&id)) {
            return match fits(&s) {
                true => Ok((VolumeIs::Ready, String::new())),
                false => Err(format!("{} is there without the mark of this environment", s.name)),
            };
        }
        if !l.iter().any(|s| s.name == copy(&mark) && fits(&s)) {
            return self.missing(&copy(&mark));
        }
        self.ours(&mark, &id)?;
        self.disks.unmount(&copy(&mark))?;
        self.disks.to_base(&mark)?;
        k.number = 0;
        self.write(k)?;
        log!("{} is what the copies of volume {id} begin with", base(&id));
        Ok((VolumeIs::Ready, String::new()))
    }

    /// The environment is leaving.
    pub(super) fn copies_go(&self, k: &mut Known) -> Is {
        let VolumeWant::CopyGone { mark, .. } = k.order.want.clone() else {
            return Err("this is no order for copies to go".into());
        };
        let id = k.order.volume.clone();
        if let Some(c) = &k.held_by {
            return Err(format!("copy {c} still uses it"));
        }
        if k.kind != Kind::Copy && k.existed {
            return Err("this is a volume that somebody keeps, and not a copy".into());
        }
        self.ours(&mark, &id)?;
        let mut l = self.copies(&id)?;
        // The base last: without it LVM no longer says where the others come from.
        l.sort_by_key(|s| s.name == base(&id));
        if let Some(s) = l.iter().find(|s| s.mark().is_none_or(|m| m.with(mark.number) != mark)) {
            log!("ALERT {} was to go as a copy, and it has not the mark {}. All stay", s.name, mark.tag());
            return Err(format!("{} has not the mark of this environment, so nothing goes", s.name));
        }
        (k.kind, k.destroyed) = (Kind::Copy, true);
        self.write(k)?;
        for s in l {
            let m = s.mark().ok_or("the mark is gone")?;
            self.throw_away(&s, &m)?;
        }
        Ok((VolumeIs::Destroyed, String::new()))
    }

    /// Somebody keeps the environment: from now on its disks go only with a signature. There is no way back.
    pub(super) fn keep(&self, k: &mut Known) -> Result<(), String> {
        if k.kind != Kind::Copy {
            return Ok(());
        }
        if k.number == 0 {
            return Err("it has no disk in use that could be kept".into());
        }
        for s in self.copies(&k.order.volume)? {
            if let Some(m) = s.mark() {
                self.disks.unmark(&s.name, &m)?;
                log!("{} is kept", s.name);
            }
        }
        k.kind = Kind::Volume;
        self.write(k)
    }
    /// What an order for an ordinary volume must never touch, and what goes with it otherwise.
    pub(super) fn kept_copies(&self, k: &Known) -> Result<Vec<String>, String> {
        let l = self.copies(&k.order.volume)?;
        if k.kind == Kind::Copy || l.iter().any(|s| s.mark().is_some()) {
            return Err("it is a copy for tests, and this is an order for a volume".into());
        }
        Ok(l.into_iter().map(|s| s.name).collect())
    }
}

#[cfg(test)]
mod tests {
    use super::super::copies::tests::{id, mark};
    use super::super::real_disks::{Bed, sh};
    use super::super::tests::{About, Fake, Shelf, key};
    use super::*;
    use std::sync::atomic::AtomicU64;

    const CAPTURE: u128 = 20;
    /// Volume 9 is an ordinary one, with data. 30 holds what it had for capture 20. Volume 3 is in an environment.
    struct World<D = Fake> {
        v: Volumes<D>,
        revision: AtomicU64,
        bytes: u64,
        /// Added to every ID, so that one machine can do it many times.
        shift: u128,
    }
    impl World {
        fn new(n: &str) -> World {
            let d = std::env::temp_dir().join(format!("environment-{n}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&d);
            fs::create_dir_all(&d).unwrap();
            World::on(Fake::with(1 << 40), &d, 4 << 30)
        }
        /// With a capture, a base and copy 2.
        fn ready(n: &str) -> World {
            let w = World::new(n);
            ready(w.exists(9, true, None));
            ready(w.exists(9, false, Some(CAPTURE)));
            ready(w.capture());
            ready(w.exists(9, false, None));
            ready(w.copy(1, 0, None));
            ready(w.base());
            ready(w.copy(2, 0, None));
            w
        }
    }
    impl<D: Disks> World<D> {
        fn on(disks: D, dir: &Path, bytes: u64) -> World<D> {
            let t = Trial::new(kermanich_proto::mode::Says::Test, dir);
            t.hear(&mark(1).installation);
            let v = Volumes::new(dir.join("v"), disks, Box::new(Shelf::default()), Arc::new(t)).unwrap();
            World { v, revision: Default::default(), bytes, shift: 0 }
        }
        fn id(&self, n: u128) -> Id {
            id(n + self.shift)
        }
        fn key(&self, n: u128) -> VersionRef {
            key(n + self.shift)
        }
        fn mark(&self, number: u64) -> Mark {
            Mark { volume: self.id(3), ..mark(number) }
        }
        fn order(&self, volume: u128, want: VolumeWant, closed: Option<u128>) -> VolumeState {
            let revision = self.revision.fetch_add(1, Ordering::Relaxed) + 1;
            self.v.order(VolumeOrder {
                volume: self.id(volume),
                revision,
                want,
                closed_for: closed.map(|c| self.id(c)),
            })
        }
        fn exists(&self, n: u128, first: bool, closed: Option<u128>) -> VolumeState {
            let (bytes, filesystem) = (self.bytes, "ext4".into());
            let want = VolumeWant::Exists {
                bytes,
                filesystem,
                first,
                key: Some(self.key(n)),
                snapshots: None,
                take: 0,
                from: None,
                backup: None,
                anew: None,
            };
            self.order(n, want, closed)
        }
        fn capture(&self) -> VolumeState {
            let (of, capture) = (self.id(9), self.id(CAPTURE));
            let want = VolumeWant::Captured {
                of,
                capture,
                first: true,
                key: Some(self.key(30)),
                key_of: Some(self.key(9)),
            };
            self.order(30, want, None)
        }
        fn copy(&self, number: u64, gone_below: u64, closed: Option<u128>) -> VolumeState {
            let mut want = copy_want(self.mark(number), gone_below);
            if let VolumeWant::Copy { bytes, key, from, .. } = &mut want {
                (*bytes, *key, *from) = (self.bytes, Some(self.key(3)), self.from());
            }
            self.order(3, want, closed)
        }
        fn base(&self) -> VolumeState {
            let want = VolumeWant::Base { mark: self.mark(1), key: Some(self.key(3)), from: self.from() };
            self.order(3, want, Some(50))
        }
        fn gone(&self, m: Mark) -> VolumeState {
            self.order(3, VolumeWant::CopyGone { mark: m, from: self.from() }, None)
        }
        fn from(&self) -> Source {
            Source::Capture { is: self.id(30), key: Some(self.key(30)) }
        }
        fn there(&self) -> Vec<String> {
            self.v.disks.list().unwrap().into_keys().filter(|n| n != "pool").collect()
        }
    }
    fn from() -> Source {
        Source::Capture { is: id(30), key: Some(key(30)) }
    }
    fn copy_want(mark: Mark, gone_below: u64) -> VolumeWant {
        VolumeWant::Copy {
            mark,
            bytes: 4 << 30,
            filesystem: "ext4".into(),
            first: true,
            key: Some(key(3)),
            from: from(),
            gone_below,
        }
    }
    fn ready(s: VolumeState) -> VolumeState {
        assert_eq!(s.state, VolumeIs::Ready, "{}", s.text);
        s
    }
    fn fails(s: VolumeState, why: &str) {
        assert!(s.state == VolumeIs::Failed && s.text.contains(why), "{why}: {:?} {}", s.state, s.text);
    }

    #[test]
    fn a_capture_is_made_only_while_the_volume_is_closed_for_it() {
        let w = World::new("capture");
        ready(w.exists(9, true, None));
        w.v.attach(&id(9), &id(70)).unwrap();
        fails(w.capture(), "is not closed for the capture");
        // Ordered closed while a program runs: it is not closed, and nobody says so.
        assert_eq!(ready(w.exists(9, false, Some(CAPTURE))).closed, None);
        fails(w.capture(), "is not closed");
        w.v.detach(&id(70)).unwrap();
        assert_eq!(w.v.state(&id(9)).closed, Some(id(CAPTURE)));
        assert_eq!(w.v.attach(&id(9), &id(70)).unwrap_err().0, "VolumeClosed");
        // What is written down is not enough: the kernel is asked.
        *w.v.disks.open.lock().unwrap() = Some(name(&id(9)));
        assert_eq!(w.v.state(&id(9)).closed, None);
        fails(w.capture(), "is not closed");
        *w.v.disks.open.lock().unwrap() = None;
        // For another capture.
        ready(w.exists(9, false, Some(21)));
        fails(w.capture(), "is not closed");
        ready(w.exists(9, false, Some(CAPTURE)));
        ready(w.capture());
        assert_eq!(w.there(), [capture(&id(30)), name(&id(9))]);
        // Opened again. The capture is there and stays, and nothing makes a second one.
        ready(w.exists(9, false, None));
        w.v.attach(&id(9), &id(70)).unwrap();
        ready(w.capture());
        assert_eq!(w.v.attach(&id(30), &id(71)).unwrap_err().0, "VolumeProblem", "nobody ever opens it");
        w.v.disks.remove(&capture(&id(30))).unwrap();
        assert_eq!(w.capture().state, VolumeIs::Missing);
    }
    #[test]
    fn each_reset_makes_the_next_copy_and_the_used_one_goes_last() {
        let w = World::ready("reset");
        let (b, cap) = (base(&id(3)), capture(&id(30)));
        let s = w.v.state(&id(3));
        let says = |m: Mark, origin: &str, read_only| CopyIs { mark: m, origin: origin.into(), read_only };
        assert_eq!(s.copies.unwrap(), [says(mark(1), &cap, true), says(mark(2), &b, false)]);
        w.v.attach(&id(3), &id(70)).unwrap();
        fails(w.copy(3, 0, Some(51)), "still uses number 2");
        assert!(!w.there().contains(&copy(&mark(3))));
        w.v.detach(&id(70)).unwrap();
        for _ in 0..2 {
            let s = ready(w.copy(3, 0, Some(51)));
            assert_eq!(s.copies.unwrap().len(), 3, "the used one is still there");
            assert_eq!(s.closed, Some(id(51)));
        }
        ready(w.copy(3, 3, None));
        assert_eq!(w.there(), [b, cap, copy(&mark(3)), name(&id(9))]);
        assert_eq!(w.v.attach(&id(3), &id(71)).unwrap(), PathBuf::from(copy(&mark(3))));
        // A number that was there once is never made again: it would be an empty promise of the same data.
        w.v.detach(&id(71)).unwrap();
        assert_eq!(w.copy(2, 0, None).state, VolumeIs::Missing);
        w.v.disks.remove(&copy(&mark(3))).unwrap();
        assert_eq!(w.copy(3, 0, None).state, VolumeIs::Missing);
    }
    /// Section 8. Each time one fact is missing, and all disks have to stay.
    #[test]
    fn nothing_goes_when_one_fact_is_missing() {
        let w = World::ready("facts");
        let all = w.there();
        let other = |f: &dyn Fn(&mut Mark)| {
            let mut m = mark(2);
            f(&mut m);
            m
        };
        // The order names another pool, environment, installation or volume.
        for m in [
            other(&|m| m.pool = id(8)),
            other(&|m| m.environment = id(8)),
            other(&|m| m.installation = "test-9-9".into()),
            other(&|m| m.volume = id(8)),
        ] {
            assert_eq!(w.gone(m.clone()).state, VolumeIs::Failed, "{m:?}");
            assert_eq!(w.there(), all, "{m:?}");
        }
        // The disk says something else than the order. Then none of them goes.
        let says = |name: &str, f: &dyn Fn(&mut About)| {
            let was = w.v.disks.about.lock().unwrap()[name].clone();
            f(w.v.disks.about.lock().unwrap().get_mut(name).unwrap());
            assert_eq!(w.gone(mark(2)).state, VolumeIs::Failed, "{name}");
            assert!(w.there().contains(&name.to_owned()), "{name}");
            w.v.disks.about.lock().unwrap().insert(name.into(), was);
        };
        for n in [copy(&mark(2)), base(&id(3))] {
            says(&n, &|a| a.1 = None);
            says(&n, &|a| a.1.as_mut().unwrap().environment = id(8));
            assert_eq!(w.there(), all);
        }
        says(&copy(&mark(2)), &|a| a.0 = String::new());
        assert_eq!(w.there(), all, "without its origin");
        // Somebody has it open.
        *w.v.disks.open.lock().unwrap() = Some(copy(&mark(2)));
        assert_eq!(w.gone(mark(2)).state, VolumeIs::Failed);
        assert_eq!(w.there(), all);
        *w.v.disks.open.lock().unwrap() = None;
        // The machine is not one for tests, or the core is another one.
        let test = w.v.trial.clone();
        test.hear("test-9-9");
        assert_eq!(w.gone(mark(2)).state, VolumeIs::Failed);
        assert_eq!(w.there(), all);
        test.hear(&mark(1).installation);
        // An order for a volume never takes a copy, and one for a copy never a volume.
        assert_eq!(w.order(3, VolumeWant::Destroyed, None).state, VolumeIs::Failed);
        assert_eq!(w.order(3, VolumeWant::Trashed, None).state, VolumeIs::Failed);
        let m = Mark { volume: id(9), ..mark(1) };
        assert_eq!(w.order(9, copy_want(m.clone(), 9), None).state, VolumeIs::Failed);
        assert_eq!(w.order(9, VolumeWant::CopyGone { mark: m, from: from() }, None).state, VolumeIs::Failed);
        assert_eq!(w.order(30, VolumeWant::Destroyed, None).state, VolumeIs::Failed, "copies come from it");
        assert_eq!(w.there(), all);
        // With all facts. The capture stays.
        assert_eq!(w.gone(mark(2)).state, VolumeIs::Destroyed);
        assert_eq!(w.there(), [capture(&id(30)), name(&id(9))]);
        assert_eq!(w.gone(mark(2)).state, VolumeIs::Destroyed, "said again");
        assert_eq!(w.order(30, VolumeWant::Destroyed, None).state, VolumeIs::Destroyed);
    }
    /// The two that the owner allowed on 2026-12-22, beside the copies: what a patch adds, and the base.
    #[test]
    fn a_volume_of_a_patch_goes_without_a_signature_only_with_its_mark() {
        let w = World::new("patch");
        let new = Mark { empty: true, ..mark(1) };
        let want = |mark: &Mark| match copy_want(mark.clone(), 0) {
            VolumeWant::Copy { bytes, filesystem, first, key, gone_below, .. } => {
                let (mark, from) = (mark.clone(), Source::Nothing);
                VolumeWant::Copy { mark, bytes, filesystem, first, key, from, gone_below }
            }
            _ => unreachable!(),
        };
        fails(w.order(3, want(&mark(1)), None), "does not fit itself");
        ready(w.order(3, want(&new), None));
        let gone =
            |m: &Mark| w.order(3, VolumeWant::CopyGone { mark: m.clone(), from: Source::Nothing }, None);
        for m in [mark(1), Mark { pool: id(8), ..new.clone() }, Mark { environment: id(8), ..new.clone() }] {
            assert_eq!(gone(&m).state, VolumeIs::Failed, "{m:?}");
            assert_eq!(w.there(), [copy(&new)]);
        }
        w.v.disks.about.lock().unwrap().get_mut(&copy(&new)).unwrap().1 = None;
        assert_eq!(gone(&new).state, VolumeIs::Failed);
        w.v.disks.about.lock().unwrap().get_mut(&copy(&new)).unwrap().1 = Some(new.clone());
        assert_eq!(gone(&new).state, VolumeIs::Destroyed);
        assert!(w.there().is_empty());
    }
    #[test]
    fn a_copy_that_was_never_made_is_said_to_be_nowhere() {
        let w = World::new("never");
        // There is no capture, so there can be no copy.
        let s = w.copy(1, 0, None);
        assert_eq!((s.state, s.copies), (VolumeIs::Failed, Some(vec![])));
        let s = w.gone(mark(1));
        assert_eq!((s.state, s.copies), (VolumeIs::Destroyed, Some(vec![])));
        // What was a copy once becomes no volume.
        fails(w.exists(3, true, None), "no disk in use");
        // And of a volume with data nobody says that there is nothing.
        let w = World::new("never-a-copy");
        ready(w.exists(3, true, None));
        let s = w.gone(mark(1));
        assert_eq!((s.state, s.copies), (VolumeIs::Failed, None));
    }
    #[test]
    fn what_somebody_keeps_is_a_volume_like_any_other() {
        let w = World::ready("kept");
        w.v.attach(&id(3), &id(70)).unwrap();
        ready(w.exists(3, false, None));
        let disk = copy(&mark(2));
        assert!(w.v.disks.about.lock().unwrap().values().all(|a| a.1.is_none()), "no mark is left");
        w.v.detach(&id(70)).unwrap();
        let all = w.there();
        // No way back.
        assert_eq!(w.gone(mark(2)).state, VolumeIs::Failed);
        assert_eq!(w.copy(2, 0, None).state, VolumeIs::Failed);
        assert_eq!(w.copy(3, 3, None).state, VolumeIs::Failed);
        assert_eq!(w.there(), all);
        ready(w.exists(3, false, None));
        assert_eq!(w.v.attach(&id(3), &id(71)).unwrap(), PathBuf::from(&disk));
        w.v.detach(&id(71)).unwrap();
        assert_eq!(w.order(3, VolumeWant::Trashed, None).state, VolumeIs::Trashed);
        ready(w.exists(3, false, None));
        assert!(w.there().contains(&disk));
        // That order comes only after the gate.
        assert_eq!(w.order(3, VolumeWant::Destroyed, None).state, VolumeIs::Destroyed);
        assert_eq!(w.there(), [capture(&id(30)), name(&id(9))]);
    }
    /// It is a volume like any other, so its rule for backups has to work as well.
    #[test]
    fn what_somebody_keeps_can_be_backed_up() {
        let w = World::ready("keptbackup");
        w.v.attach(&id(3), &id(70)).unwrap();
        ready(w.exists(3, false, None));
        let shown = w.v.show(&id(3));
        assert!(shown.is_ok(), "{shown:?}");
        w.v.hide(&id(3)).unwrap();
    }
    #[test]
    fn a_machine_of_production_makes_nothing_of_all_this() {
        let w = World::ready("production");
        let all = w.there();
        let none = Arc::new(Trial::new(Default::default(), Path::new("/nowhere")));
        let w = World { v: Volumes { trial: none, ..w.v }, ..w };
        ready(w.exists(9, false, Some(22)));
        assert_eq!(w.copy(3, 3, None).state, VolumeIs::Failed);
        assert_eq!(w.gone(mark(2)).state, VolumeIs::Failed);
        let want = VolumeWant::Captured {
            of: id(9),
            capture: id(22),
            first: true,
            key: Some(key(31)),
            key_of: Some(key(9)),
        };
        assert_eq!(w.order(31, want, None).state, VolumeIs::Failed);
        assert_eq!(w.there(), all);
    }
    #[test]
    fn copies_share_the_room_and_stop_early() {
        assert_eq!([share(100 << 20), share(5 << 30), share(100 << 30)], [100 << 20, 1 << 30, 10 << 30]);
        let w = World::ready("room");
        *w.v.disks.used.lock().unwrap() = CROWDED;
        fails(w.copy(3, 0, None), "no room for another copy");
        *w.v.disks.used.lock().unwrap() = CROWDED - 1;
        ready(w.copy(3, 0, None));
    }

    // ---- with a real LVM: node/tests/real-disks.sh ----

    fn write(at: &Path, what: &str) {
        sh(&format!(
            "cd {} && echo {what} > said.new && sync said.new && mv said.new said && sync .",
            at.display()
        ));
    }
    fn read(at: &Path) -> String {
        fs::read_to_string(at.join("said")).unwrap_or_else(|e| e.to_string()).trim().into()
    }
    impl World<Lvm> {
        /// What a volume has, read by a program that opens it for a moment, which then writes `new`.
        fn has(&self, volume: u128, new: &str) -> String {
            let at = self.v.attach(&self.id(volume), &self.id(70)).unwrap_or_else(|e| panic!("{e:?}"));
            let was = read(&at);
            if !new.is_empty() {
                write(&at, new);
            }
            self.v.detach(&self.id(70)).unwrap();
            was
        }
    }
    const SMALL: u64 = 1 << 28;

    #[test]
    #[ignore = "needs root and LVM"]
    fn an_environment_lives_on_a_real_disk() {
        for kept in [false, true] {
            let b = Bed::new(if kept { "envkept" } else { "envgone" });
            let w = World::on(b.lvm(), &b.dir, SMALL);
            ready(w.exists(9, true, None));
            w.has(9, "first");
            let at = w.v.attach(&id(9), &id(71)).unwrap();
            // Whoever has a file open there keeps it from being closed.
            fails(w.capture(), "is not closed");
            assert_eq!(ready(w.exists(9, false, Some(CAPTURE))).closed, None);
            assert_eq!(read(&at), "first");
            w.v.detach(&id(71)).unwrap();
            assert_eq!(ready(w.exists(9, false, Some(CAPTURE))).closed, Some(id(CAPTURE)));
            ready(w.capture());
            ready(w.exists(9, false, None));
            assert_eq!(w.has(9, "later"), "first");

            ready(w.copy(1, 0, None));
            assert_eq!(w.has(3, "prepared"), "first", "as at the moment of the capture");
            ready(w.base());
            ready(w.copy(2, 0, None));
            assert_eq!(w.has(3, "dirty"), "prepared");
            // A reset. The used one goes last.
            ready(w.copy(3, 0, None));
            assert_eq!(w.has(3, "used"), "prepared");
            ready(w.copy(3, 3, None));
            let all = [base(&id(3)), capture(&id(30)), copy(&mark(3)), name(&id(9))];
            assert_eq!(w.there(), all);

            // The machine starts again.
            let said = w.v.state(&id(3)).copies;
            assert_eq!(said.as_ref().map(Vec::len), Some(2), "{said:?}");
            drop(w);
            assert!(b.off(), "something still holds a disk");
            b.plug();
            let w = World { revision: AtomicU64::new(100), ..World::on(b.lvm(), &b.dir, SMALL) };
            assert_eq!(w.there(), all);
            assert_eq!(ready(w.copy(3, 3, None)).copies, said);
            assert_eq!(w.has(3, ""), "used");
            // The original cannot go under its copies.
            assert_eq!(w.order(30, VolumeWant::Destroyed, None).state, VolumeIs::Failed);
            if kept {
                ready(w.exists(3, false, None));
                assert_eq!(w.gone(mark(3)).state, VolumeIs::Failed);
                fails(w.copy(4, 4, None), "");
                assert_eq!(w.there(), all);
                // The wrong order opens it for nobody. With the right one it is as before.
                assert!(w.v.attach(&id(3), &id(72)).is_err());
                ready(w.exists(3, false, None));
                assert_eq!(w.has(3, ""), "used", "the data of the person who keeps it");
                assert_eq!(
                    w.order(3, VolumeWant::Destroyed, None).state,
                    VolumeIs::Destroyed,
                    "after the gate"
                );
            } else {
                assert_eq!(w.gone(mark(3)).state, VolumeIs::Destroyed);
            }
            assert_eq!(w.there(), [capture(&id(30)), name(&id(9))]);
            assert_eq!(w.order(30, VolumeWant::Destroyed, None).state, VolumeIs::Destroyed);
            assert_eq!(w.has(9, ""), "later", "and nothing of it has touched the volume");
        }
    }

    /// The power goes at any moment while a capture, a base and copies are made. The core says the same orders again,
    /// and then everything has what it must have. Nothing is ever offered that is only half made.
    #[test]
    #[ignore = "needs root and LVM"]
    fn no_power_cut_breaks_an_environment() {
        let rounds = std::env::var("ROUNDS").ok().and_then(|n| n.parse().ok()).unwrap_or(60u64);
        let b = Bed::new("envcut");
        let mut at = [0u64; 6];
        for round in 1..=rounds {
            let world = |w: World<Lvm>| World { shift: u128::from(round) * 100, ..w };
            let w = world(World::on(b.lvm(), &b.dir, SMALL));
            ready(w.exists(9, true, None));
            w.has(9, "first");
            ready(w.exists(9, false, Some(CAPTURE)));
            // One way through it, as the core orders it. Each step only when the one before was answered.
            let step = AtomicU64::new(0);
            let steps = |w: &World<Lvm>, from: u64| -> Result<(), String> {
                let good = |s: VolumeState| match s.state {
                    VolumeIs::Ready => Ok(()),
                    is => Err(format!("{is:?} {}", s.text)),
                };
                for n in from..5 {
                    step.store(n, Ordering::Relaxed);
                    match n {
                        0 => good(w.capture())?,
                        1 => good(w.copy(1, 0, None))?,
                        2 => good(w.base())?,
                        3 => good(w.copy(2, 0, None))?,
                        _ => good(w.copy(3, 3, None))?,
                    }
                }
                step.store(5, Ordering::Relaxed);
                Ok(())
            };
            let began = std::thread::scope(|s| {
                let t = s.spawn(|| {
                    let _ = steps(&w, 0);
                });
                std::thread::sleep(Duration::from_millis(100 + round * 370 % 2500));
                let began = b.stop(|| step.load(Ordering::Relaxed));
                b.go_on();
                t.join().unwrap();
                began
            });
            at[began as usize] += 1;
            drop(w);
            b.back(round);

            let w = world(World { revision: AtomicU64::new(1000), ..World::on(b.lvm(), &b.dir, SMALL) });
            let see = || format!("round {round}, cut in step {began}: {:?}", w.there());
            // The core knows of every step that was answered, and says the one after it again.
            steps(&w, began).unwrap_or_else(|e| panic!("{e}; {}", see()));
            assert_eq!(w.has(3, ""), "first", "{}", see());
            assert!(!w.there().contains(&copy(&w.mark(2))), "{}", see());
            assert_eq!(w.gone(w.mark(3)).state, VolumeIs::Destroyed, "{}", see());
            assert_eq!(w.order(30, VolumeWant::Destroyed, None).state, VolumeIs::Destroyed, "{}", see());
            ready(w.exists(9, false, None));
            assert_eq!(w.has(9, ""), "first", "{}", see());
            assert_eq!(w.order(9, VolumeWant::Destroyed, None).state, VolumeIs::Destroyed);
            assert_eq!(w.there(), [""; 0], "{}", see());
        }
        println!("cuts in each step: {at:?}");
        assert!(
            at[..5].iter().filter(|n| **n > 0).count() >= 4,
            "(control) the cuts came in between: {at:?}"
        );
    }
}
