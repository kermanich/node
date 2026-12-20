//! Many small changes at once. When a hundred copies stop together, each of them has to wait until the
//! kernel sends it nothing more. One transaction is enough for all that asked before it began.
use crate::{
    neighbours::Far,
    sys,
    traffic::{Local, Traffic},
};
use kermanich_model::Id;
use std::{
    net::Ipv4Addr,
    sync::{Arc, Mutex},
};

pub enum Change {
    /// How a copy here counts. `None`: as any other.
    Local(Id, Option<Local>),
    /// Address and workload of a copy here. The rules know it before its program starts.
    Own(Id, Option<(Ipv4Addr, Id)>),
    Far(Id, Far),
    /// A copy of another node gets nothing more.
    FarLeaves(Id, Id),
}
/// What became of one change.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Done {
    /// It said nothing new, so nothing was done.
    pub known: bool,
    /// Address of the copy that leaves.
    pub address: Option<Ipv4Addr>,
}
type Place = Arc<Mutex<Option<Result<Done, String>>>>;

pub struct Changes {
    traffic: Arc<Mutex<Traffic>>,
    waiting: Mutex<Vec<(Change, Place)>>,
}
impl Changes {
    pub fn new(traffic: Arc<Mutex<Traffic>>) -> Arc<Changes> {
        Arc::new(Changes { traffic, waiting: Mutex::default() })
    }
    /// Returns when it is in force, read back from the kernel.
    pub async fn put(self: &Arc<Self>, c: Change) -> Result<Done, String> {
        let me = self.clone();
        sys::blocking(move || me.put_now(c)).await
    }
    pub fn put_now(&self, c: Change) -> Result<Done, String> {
        let mine = Place::default();
        self.waiting.lock().unwrap().push((c, mine.clone()));
        let mut t = self.traffic.lock().unwrap();
        // Whoever had the lock before may have taken this one along.
        if let Some(r) = mine.lock().unwrap().take() {
            return r;
        }
        let all = std::mem::take(&mut *self.waiting.lock().unwrap());
        let mut new = false;
        let (changes, places): (Vec<_>, Vec<_>) = all.into_iter().unzip();
        let done: Vec<Done> = changes
            .into_iter()
            .map(|c| {
                let d = t.note(c);
                new |= !d.known;
                d
            })
            .collect();
        let r = if new { t.apply() } else { Ok(()) };
        for (p, d) in places.into_iter().zip(done) {
            *p.lock().unwrap() = Some(r.clone().map(|()| d));
        }
        mine.lock().unwrap().take().expect("it was in the list")
    }
}
