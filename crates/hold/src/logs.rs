//! Output of containers on disk: one line each, `<milliseconds> <o|e|O|E> <text>`. A capital
//! letter means that the text goes on in the next line of the same stream.
use std::{
    collections::HashMap,
    fs::{self, File, OpenOptions},
    io::{self, BufRead, BufReader, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
        mpsc,
    },
};

pub const FILE_BYTES: u64 = 16 << 20;
pub const FILES: u32 = 4;
/// Longer lines are cut into pieces of this size.
pub const LINE: usize = 8 << 10;

pub fn file(dir: &Path, container: &str, n: u32) -> PathBuf {
    dir.join(if n == 0 { format!("{container}.log") } else { format!("{container}.log.{n}") })
}

/// Cuts a stream into log lines.
#[derive(Default)]
pub struct Cutter {
    rest: Vec<u8>,
}
impl Cutter {
    pub fn add(&mut self, now: u64, error: bool, bytes: &[u8], out: &mut Vec<u8>) {
        for part in bytes.split_inclusive(|b| *b == b'\n') {
            self.rest.extend_from_slice(part);
            let whole = self.rest.last() == Some(&b'\n');
            while self.rest.len() > LINE + 1 || (whole && !self.rest.is_empty()) {
                let n = self.rest.len().min(LINE);
                let last = whole && n == self.rest.len();
                put(now, error, !last, &self.rest[..n], out);
                self.rest.drain(..n);
            }
        }
    }
    /// The stream ended, possibly in the middle of a line.
    pub fn end(&mut self, now: u64, error: bool, out: &mut Vec<u8>) {
        if !self.rest.is_empty() {
            put(now, error, false, &std::mem::take(&mut self.rest), out);
        }
    }
}
fn put(now: u64, error: bool, more: bool, text: &[u8], out: &mut Vec<u8>) {
    let kind = match (error, more) {
        (false, false) => 'o',
        (true, false) => 'e',
        (false, true) => 'O',
        (true, true) => 'E',
    };
    let _ = write!(out, "{now} {kind} ");
    out.extend_from_slice(text.strip_suffix(b"\n").unwrap_or(text));
    out.push(b'\n');
}

/// Writes in a thread of its own behind a short queue. When the disk is full or slow, output is
/// dropped and counted. The program never waits.
pub struct Writer {
    to: mpsc::SyncSender<(usize, Vec<u8>)>,
    dropped: Arc<AtomicU64>,
}
impl Writer {
    pub fn new(dir: PathBuf, names: Vec<String>) -> io::Result<Writer> {
        let (to, from) = mpsc::sync_channel::<(usize, Vec<u8>)>(64);
        let dropped = Arc::new(AtomicU64::new(0));
        let lost = dropped.clone();
        std::thread::Builder::new().name("logs".into()).stack_size(64 << 10).spawn(move || {
            let mut open: HashMap<usize, (File, u64)> = HashMap::new();
            while let Ok((i, b)) = from.recv() {
                let gone = lost.swap(0, Ordering::Relaxed);
                let note = match gone {
                    0 => String::new(),
                    n => format!("{} e (kermanich dropped {n} lines)\n", now_ms()),
                };
                if append(&dir, &names[i], i, &mut open, note.as_bytes(), &b).is_err() {
                    open.remove(&i);
                    lost.fetch_add(gone + lines(&b), Ordering::Relaxed);
                }
            }
        })?;
        Ok(Writer { to, dropped })
    }
    pub fn write(&self, container: usize, b: Vec<u8>) {
        if let Err(mpsc::TrySendError::Full((_, b))) = self.to.try_send((container, b)) {
            self.dropped.fetch_add(lines(&b), Ordering::Relaxed);
        }
    }
}
fn lines(b: &[u8]) -> u64 {
    b.iter().filter(|c| **c == b'\n').count() as u64
}
fn append(
    dir: &Path,
    name: &str,
    i: usize,
    open: &mut HashMap<usize, (File, u64)>,
    note: &[u8],
    b: &[u8],
) -> io::Result<()> {
    if open.get(&i).is_some_and(|(_, n)| *n >= FILE_BYTES) {
        open.remove(&i);
        for n in (1..FILES).rev() {
            match fs::rename(file(dir, name, n - 1), file(dir, name, n)) {
                Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
                _ => {}
            }
        }
    }
    if let std::collections::hash_map::Entry::Vacant(v) = open.entry(i) {
        let f = OpenOptions::new().create(true).append(true).open(file(dir, name, 0))?;
        let n = f.metadata()?.len();
        v.insert((f, n));
    }
    let (f, size) = open.get_mut(&i).expect("just opened");
    // A write cut short by a full disk would leave half a line, so it is taken back.
    if let Err(e) = f.write_all(note).and_then(|()| f.write_all(b)) {
        let _ = f.set_len(*size);
        return Err(e);
    }
    *size += (note.len() + b.len()) as u64;
    Ok(())
}
pub fn now_ms() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_millis() as u64)
}

#[derive(Clone, Debug, PartialEq)]
pub struct Line {
    pub at: u64,
    pub error: bool,
    /// With the line break, unless the line goes on.
    pub text: Vec<u8>,
}
pub fn parse(b: &[u8]) -> Option<Line> {
    let mut it = b.strip_suffix(b"\n").unwrap_or(b).splitn(3, |c| *c == b' ');
    let at = std::str::from_utf8(it.next()?).ok()?.parse().ok()?;
    let kind = *it.next()?.first()?;
    let mut text = it.next()?.to_vec();
    if kind.is_ascii_lowercase() {
        text.push(b'\n');
    }
    Some(Line { at, error: kind.eq_ignore_ascii_case(&b'e'), text })
}

/// Reads forward through the files, also across a rotation.
pub struct Reader {
    dir: PathBuf,
    name: String,
    from: Option<BufReader<File>>,
    half: Vec<u8>,
}
impl Reader {
    /// Starts so that the last `tail` lines that exist now come first.
    pub fn tail(dir: &Path, name: &str, tail: usize) -> io::Result<(Vec<Line>, Reader)> {
        let mut lines: std::collections::VecDeque<Line> = Default::default();
        let mut r = Reader { dir: dir.into(), name: name.into(), from: None, half: vec![] };
        // Whole files are only read as far back as needed: start with the newest.
        let mut first = 0;
        let mut have = 0;
        while first + 1 < FILES && have <= tail {
            match File::open(file(dir, name, first)) {
                Ok(f) => have += BufReader::new(f).split(b'\n').count(),
                Err(_) => break,
            }
            if have <= tail && file(dir, name, first + 1).exists() {
                first += 1;
            } else {
                break;
            }
        }
        for n in (0..=first).rev() {
            let Ok(f) = File::open(file(dir, name, n)) else { continue };
            r.from = Some(BufReader::new(f));
            while let Some(l) = r.line()? {
                lines.push_back(l);
                if lines.len() > tail {
                    lines.pop_front();
                }
            }
        }
        Ok((lines.into(), r))
    }
    fn line(&mut self) -> io::Result<Option<Line>> {
        let Some(f) = &mut self.from else { return Ok(None) };
        loop {
            if f.read_until(b'\n', &mut self.half)? == 0 || self.half.last() != Some(&b'\n') {
                return Ok(None);
            }
            if let Some(l) = parse(&std::mem::take(&mut self.half)) {
                return Ok(Some(l));
            }
        }
    }
    /// The next line, or `None` when there is none yet.
    pub fn next_line(&mut self) -> io::Result<Option<Line>> {
        use std::os::unix::fs::MetadataExt;
        if let Some(l) = self.line()? {
            return Ok(Some(l));
        }
        let Ok(new) = File::open(file(&self.dir, &self.name, 0)) else { return Ok(None) };
        let same = match &mut self.from {
            Some(old) => {
                let (a, b) = (old.get_ref().metadata()?, new.metadata()?);
                let at = old.stream_position()?;
                if a.len() < at {
                    old.seek(SeekFrom::Start(a.len()))?;
                }
                a.ino() == b.ino()
            }
            None => false,
        };
        if same {
            return Ok(None);
        }
        self.half.clear();
        self.from = Some(BufReader::new(new));
        self.line()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dir(n: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("kerm-logs-{n}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }
    #[test]
    fn cuts_lines_and_long_lines() {
        let (mut c, mut out) = (Cutter::default(), vec![]);
        c.add(1, false, b"one\ntw", &mut out);
        c.add(2, false, b"o\n", &mut out);
        assert_eq!(out, b"1 o one\n2 o two\n");
        out.clear();
        c.add(3, true, &[b'x'; LINE + 100], &mut out);
        c.add(3, true, b"\n", &mut out);
        let got: Vec<u8> =
            out.split_inclusive(|b| *b == b'\n').flat_map(|l| parse(l).unwrap().text).collect();
        assert_eq!(got.len(), LINE + 101);
        out.clear();
        c.add(4, false, b"no end", &mut out);
        c.end(5, false, &mut out);
        assert_eq!(out, b"5 o no end\n");
    }
    #[test]
    fn tail_and_follow_across_rotation() {
        let d = dir("a");
        let mut open = HashMap::new();
        for i in 0..10 {
            append(&d, "m", 0, &mut open, b"", format!("{i} o line{i}\n").as_bytes()).unwrap();
        }
        let (l, mut r) = Reader::tail(&d, "m", 3).unwrap();
        assert_eq!(l.iter().map(|l| l.at).collect::<Vec<_>>(), [7, 8, 9]);
        assert_eq!(r.next_line().unwrap(), None);
        open.get_mut(&0).unwrap().1 = FILE_BYTES;
        append(&d, "m", 0, &mut open, b"", b"10 e new\n").unwrap();
        assert_eq!(r.next_line().unwrap().unwrap().text, b"new\n");
        let (l, _) = Reader::tail(&d, "m", 3).unwrap();
        assert_eq!(l.iter().map(|l| l.at).collect::<Vec<_>>(), [8, 9, 10]);
        fs::remove_dir_all(d).unwrap();
    }
    #[test]
    fn a_folder_that_cannot_be_written_drops_and_counts() {
        let w = Writer::new("/nonexistent/x".into(), vec!["m".into()]).unwrap();
        for _ in 0..1000 {
            w.write(0, b"1 o a\n".to_vec());
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
        assert_eq!(w.dropped.load(Ordering::Relaxed), 1000);
    }
}
