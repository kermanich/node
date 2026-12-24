//! Disks of test environments in LVM: `core/spec15-test-environments.md`, section 8.
//!
//! A copy goes without a signature. So what says that a disk is one has to stand on the disk itself, from the moment
//! when it is made, and LVM compares it once more in the command that removes it.
use super::{Disks, Lvm, POOL};
use kermanich_model::Id;
use kermanich_proto::disk::{BASE, Mark};
use std::sync::atomic::Ordering;

/// What LVM says of a disk.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Said {
    pub name: String,
    /// The disk that it was made from. Empty: from none, or that one is gone.
    pub origin: String,
    pub tags: Vec<String>,
    pub read_only: bool,
}
impl Said {
    pub fn mark(&self) -> Option<Mark> {
        self.tags.iter().find_map(|t| Mark::read(t))
    }
}
pub use kermanich_proto::disk::{base, capture};
pub fn copy(m: &Mark) -> String {
    kermanich_proto::disk::copy(&m.volume, m.number)
}
/// Is that a disk that copies can come from?
fn is_original(name: &str) -> bool {
    let id = name.strip_prefix("cap-").or_else(|| name.strip_prefix("base-"));
    id.is_some_and(|id| Id::parse(id).is_some())
}
/// Whether LVM may be asked at all to remove this. To LVM an empty mark means "has no mark", and an empty origin "has
/// no origin", and that would fit the disks which nobody may touch.
pub fn may_go(name: &str, mark: &str, origin: &str) -> Result<Mark, String> {
    let no = |why: &str| Err(format!("{name} stays: {why}"));
    let Some(m) = Mark::read(mark) else { return no("without a whole mark nothing is removed") };
    if name != copy(&m) && !(name == base(&m.volume) && m.number == BASE) {
        return no("the mark is that of another disk");
    }
    match (m.empty, origin) {
        (true, "") => Ok(m),
        (true, _) => no("its mark says that it was made of nothing"),
        (false, o) if is_original(o) && o != name => Ok(m),
        (false, _) => no("a copy comes from a capture or from a base, and nothing else is removed"),
    }
}
/// `lvs -o lv_name,origin,lv_tags,lv_permissions`
fn read_said(lvs: &str) -> Option<Vec<Said>> {
    let row = |l: &str| {
        let w: Vec<&str> = l.split('|').map(str::trim).collect();
        let [name, origin, tags, may] = w[..] else { return None };
        Some(Said {
            name: name.into(),
            origin: origin.into(),
            tags: tags.split(',').filter(|t| !t.is_empty()).map(str::to_owned).collect(),
            read_only: may.starts_with("read-only"),
        })
    };
    lvs.lines().filter(|l| !l.trim().is_empty()).map(row).collect()
}
/// What a copy begins with.
pub enum Of<'a> {
    Disk(&'a str),
    Nothing(u64),
}
impl Lvm {
    pub fn read_said(&self) -> Result<Vec<Said>, String> {
        self.prepare()?;
        let what = "lv_name,origin,lv_tags,lv_permissions";
        let t = self.lvm("lvs", &["--noheadings", "--separator", "|", "-o", what, self.group()])?;
        read_said(&t).ok_or_else(|| format!("lvs: cannot read `{t}`"))
    }
    /// The only place that writes a mark. It comes with the disk, in one command, so no disk is ever a copy without
    /// saying so, and none becomes one later.
    ///
    /// `rename` makes it complete.
    pub fn begin_copy(&self, mark: &Mark, of: Of) -> Result<String, String> {
        let g = self.group();
        let what = match of {
            Of::Disk(from) if is_original(from) && !mark.empty => {
                ["-s".into(), "-k".into(), "n".into(), format!("{g}/{from}")]
            }
            Of::Nothing(bytes) if mark.empty => {
                ["-V".into(), format!("{bytes}b"), "--thinpool".into(), format!("{g}/{POOL}")]
            }
            _ => return Err(format!("{} does not begin with that", mark.tag())),
        };
        let part = self.part(&copy(mark))?;
        let mut all = vec!["--yes", "--addtag"];
        let tag = mark.tag();
        all.extend([tag.as_str(), "-n", &part]);
        all.extend(what.iter().map(String::as_str));
        self.change("lvcreate", &all)?;
        Ok(part)
    }
    /// LVM compares and removes under one lock, so nothing can change between the two.
    pub fn remove_if(&self, name: &str, mark: &str, origin: &str) -> Result<(), String> {
        may_go(name, mark, origin)?;
        self.prepare()?;
        if self.stale.load(Ordering::Relaxed)
            && let Err(e) = self.settle(name)
        {
            *self.checked.lock().unwrap() = false;
            return Err(e);
        }
        let only = format!("lv_name=\"{name}\" && lv_tags={{\"{mark}\"}} && origin=\"{origin}\"");
        self.change("lvremove", &["--yes", "-S", &only, self.group()])?;
        // The command ends well when nothing fits.
        match self.list()?.contains_key(name) {
            true => Err(format!("{name} stays: LVM says another mark or origin than {mark} and {origin}")),
            false => Ok(()),
        }
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;

    pub fn id(n: u128) -> Id {
        Id::from_parts(0, n)
    }
    /// Copy `number` of volume 3.
    pub fn mark(number: u64) -> Mark {
        Mark {
            installation: "test-01k9-01ka".into(),
            pool: id(1),
            environment: id(2),
            volume: id(3),
            number,
            empty: false,
        }
    }
    /// What must never get as far as LVM, for a capture, a copy of it and the base: name, mark, origin.
    pub fn refused(cap: &str) -> Vec<(String, String, String)> {
        let (one, two, m) = (copy(&mark(1)), copy(&mark(2)), |n| mark(n).tag());
        let begins = m(1).trim_end_matches(".1").to_owned();
        let empty = Mark { empty: true, ..mark(2) }.tag();
        let production = m(2).replace("test-", "");
        let rows: [(&str, &str, &str); 15] = [
            (cap, "", ""),
            (cap, &m(1), cap),
            (cap, &m(1), ""),
            (&one, &m(2), cap),
            (&one, &m(11), cap),
            (&one, &begins, cap),
            (&one, "", cap),
            (&one, "", ""),
            (&two, &m(2), ""),
            (&two, &m(2), "snap-real"),
            (&two, &m(2), &cap[..cap.len() - 1]),
            (&two, &m(2), &two),
            (&two, &empty, cap),
            (&two, &production, cap),
            (&base(&id(3)), &m(2), cap),
        ];
        rows.map(|(a, b, c)| (a.into(), b.into(), c.into())).to_vec()
    }
    #[test]
    fn lvm_is_never_asked_with_an_empty_or_foreign_condition() {
        let cap = capture(&id(9));
        for (name, mark, origin) in refused(&cap) {
            assert!(may_go(&name, &mark, &origin).is_err(), "{name} with {mark:?} of {origin:?}");
        }
        let new = Mark { empty: true, ..mark(1) };
        assert!(may_go(&copy(&new), &new.tag(), &cap).is_err());
        may_go(&copy(&mark(2)), &mark(2).tag(), &cap).unwrap();
        may_go(&copy(&mark(2)), &mark(2).tag(), &base(&id(3))).unwrap();
        may_go(&base(&id(3)), &mark(1).tag(), &cap).unwrap();
        may_go(&copy(&new), &new.tag(), "").unwrap();
    }
    #[test]
    fn only_one_place_writes_a_mark() {
        let all = [include_str!("copies.rs"), include_str!("../volumes.rs")].concat();
        let word = concat!("--add", "tag");
        assert_eq!(all.matches(word).count(), 1);
        assert_eq!(include_str!("copies.rs").matches(word).count(), 1);
    }
    #[test]
    fn reads_what_lvs_says_about_marks() {
        let t =
            format!("  pool||||\n  cap-a|||read-only\n  copy-b|cap-a|backup,{}|writeable\n", mark(2).tag());
        assert!(read_said(&t).is_none(), "a column more is not guessed at");
        let l = read_said(&t.replace("||||", "|||")).unwrap();
        assert!(l[1].read_only && l[1].mark().is_none() && !l[2].read_only);
        assert_eq!((l[2].origin.as_str(), l[2].mark()), ("cap-a", Some(mark(2))));
    }
}
