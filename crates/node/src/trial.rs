//! Whether this machine belongs to a test installation, and to which: `core/spec15-test-environments.md`, section 3.
//!
//! Two things have to say so: the file that `join` wrote, and the identity of the store that the core named when it was
//! heard for the first time. That one is kept. A core with another identity is another installation, or one whose store
//! was replaced, and its word counts for no disk here.
use crate::log;
use kermanich_proto::mode::Says;
use std::{
    fs,
    path::PathBuf,
    sync::atomic::{AtomicBool, Ordering},
};

pub struct Trial {
    file: Says,
    at: PathBuf,
    other: AtomicBool,
}
impl Trial {
    pub fn new(file: Says, data: &std::path::Path) -> Trial {
        Trial { file, at: data.join("test-installation"), other: AtomicBool::new(false) }
    }
    fn kept(&self) -> Result<Option<String>, String> {
        match fs::read_to_string(&self.at) {
            Ok(t) => Ok(Some(t.trim().to_owned())),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(format!("{}: {e}", self.at.display())),
        }
    }
    /// What the core that leads says of its store.
    pub fn hear(&self, identity: &str) {
        if !self.file.is_test() {
            return;
        }
        let r = self.kept().and_then(|k| match k {
            Some(k) => Ok(k == identity),
            None if !Says::of_identity(Some(identity)).is_test() => Ok(false),
            None => {
                kermanich_hold::plan::write_file(&self.at, identity.as_bytes(), 0o600)
                    .map_err(|e| e.to_string())?;
                Ok(true)
            }
        });
        let same = r.unwrap_or_else(|e| {
            log!("which test installation this is cannot be kept: {e}");
            false
        });
        if !same && !self.other.swap(true, Ordering::Relaxed) {
            log!(
                "ALERT the core names another installation than before. No disk of an environment is made or removed"
            );
        } else if same {
            self.other.store(false, Ordering::Relaxed);
        }
    }
    /// Its identity. An error: here nothing is made or removed without a signature.
    pub fn installation(&self) -> Result<String, String> {
        let no = |why: &str| Err(format!("this machine is not one for tests: {why}"));
        match &self.file {
            Says::Test => {}
            Says::Production => return no("its installation was set up without `--test`"),
            Says::Unclear(w) => return no(w),
        }
        if self.other.load(Ordering::Relaxed) {
            return no("the core names another installation than before");
        }
        match self.kept()? {
            Some(k) if Says::of_identity(Some(&k)).is_test() => Ok(k),
            Some(_) => no("what it has kept is no test installation"),
            None => no("the core has not said yet which one it is"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn both_have_to_say_so_and_the_first_one_stays() {
        let d = std::env::temp_dir().join(format!("trial-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        for file in [Says::Production, Says::Unclear("x".into())] {
            let t = Trial::new(file, &d);
            t.hear("test-1-2");
            assert!(t.installation().is_err() && !t.at.exists());
        }
        let t = Trial::new(Says::Test, &d);
        assert!(t.installation().is_err(), "nobody has said it yet");
        t.hear("1-2");
        assert!(t.installation().is_err(), "the store is not one for tests");
        t.hear("test-1-2");
        assert_eq!(t.installation().unwrap(), "test-1-2");
        t.hear("test-3-4");
        assert!(t.installation().is_err(), "another one");
        // After a start it still knows, before any core has spoken.
        let t = Trial::new(Says::Test, &d);
        assert_eq!(t.installation().unwrap(), "test-1-2");
        t.hear("");
        assert!(t.installation().is_err(), "an older core says nothing");
        t.hear("test-1-2");
        assert_eq!(t.installation().unwrap(), "test-1-2");
        fs::write(&t.at, "").unwrap();
        assert!(t.installation().is_err());
        fs::remove_dir_all(&d).unwrap();
    }
}
