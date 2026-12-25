//! The image of physical memory. AVML (Microsoft, MIT), built in as a
//! library, reads it from what the kernel offers; no module is loaded.
//!
//! AVML writes LiME records of up to 16 MiB and leaves out those that are all
//! zeros, so how long its output gets is known at the end only, and an image
//! cut short does not show it. Here each range of memory becomes one record
//! of its full length: the size is known before the first byte, as the
//! collection needs it, and what could not be read is zeros in its place.

use std::io::{self, Read, Write};
use std::ops::Range;
use std::path::Path;
use std::sync::mpsc::{sync_channel, Receiver, SyncSender};
use std::thread::JoinHandle;

use avml::image::{Format, Header, MAX_BLOCK_SIZE};
use avml::{Snapshot, Source};

/// The exact version Cargo.toml names.
pub const AVML: &str = "0.22.0";

const PAGE: u64 = 4096;
const HEAD: u64 = 32;

/// The innermost reasons of an error, without the layers AVML wraps it in.
fn reason(e: &(dyn std::error::Error + 'static)) -> String {
    let mut all = vec![e.to_string()];
    let mut at = e.source();
    while let Some(x) = at {
        all.push(x.to_string());
        at = x.source();
    }
    all.dedup();
    let last = all.pop().unwrap_or_default();
    match all.pop() {
        Some(b) if b.starts_with("io error: ") => format!("{}: {last}", &b[10..]),
        _ => last,
    }
}

/// The memory the kernel lists as RAM.
pub fn ranges() -> Result<Vec<Range<u64>>, String> {
    let v = avml::iomem::parse().map_err(|e| match e {
        avml::iomem::Error::PermissionDenied => {
            "/proc/iomem hides where the memory lies: that needs root with every capability"
                .to_string()
        }
        e => format!("/proc/iomem: {}", reason(&e)),
    })?;
    if v.is_empty() {
        return Err("/proc/iomem lists no memory, as in a container that hides it".into());
    }
    Ok(v)
}

fn take(source: &Source, ranges: Vec<Range<u64>>, out: impl Write) -> Result<(), Stop> {
    Snapshot::new(Path::new("/dev/null"), ranges)
        .source(Some(source.clone()))
        .create_to_writer(out)
        .map_err(|e| {
            let mut at: Option<&(dyn std::error::Error + 'static)> = Some(&e);
            let mut range = None;
            while let Some(x) = at {
                if let Some(avml::image::Error::WriteBlock { range: r, .. }) = x.downcast_ref() {
                    range = Some(r.clone());
                }
                at = x.source();
            }
            Stop {
                at: range,
                why: reason(&e),
            }
        })
}

struct Stop {
    /// The block it stopped at.
    at: Option<Range<u64>>,
    why: String,
}

/// The first source that gives a page from the middle of the largest range,
/// and why the ones before it do not. AVML's own choice goes by the first
/// range, which `/dev/mem` gives where the kernel keeps back all the rest.
pub fn choose(ranges: &[Range<u64>]) -> (Option<Source>, Vec<(String, String)>) {
    let mut refused = Vec::new();
    let Some(r) = ranges.iter().max_by_key(|r| r.end - r.start) else {
        return (None, refused);
    };
    let page = (r.start + (r.end - r.start) / 2) & !(PAGE - 1);
    let page = page.max(r.start)..(page + PAGE).min(r.end);
    for s in [Source::ProcKcore, Source::DevCrash, Source::DevMem] {
        if !Path::new(&s.to_string()).exists() {
            refused.push((s.to_string(), "not there".into()));
            continue;
        }
        match take(&s, vec![page.clone()], io::sink()) {
            Ok(()) => return (Some(s), refused),
            Err(e) => refused.push((s.to_string(), e.why)),
        }
    }
    (None, refused)
}

/// What `/proc/kcore` has of `ranges`: AVML passes over the rest silently.
/// None when the file cannot be read as expected.
fn in_kcore(head: &mut dyn Read) -> Option<Vec<Range<u64>>> {
    let mut h = [0u8; 64];
    head.read_exact(&mut h).ok()?;
    let word = |b: &[u8], at: usize, n: usize| -> u64 {
        let mut v = [0u8; 8];
        v[..n].copy_from_slice(&b[at..at + n]);
        u64::from_le_bytes(v)
    };
    // a 64-bit little-endian ELF file whose program headers follow at once
    if h[..6] != *b"\x7fELF\x02\x01" || word(&h, 32, 8) != 64 || word(&h, 54, 2) != 56 {
        return None;
    }
    let mut v = Vec::new();
    for _ in 0..word(&h, 56, 2) {
        let mut p = [0u8; 56];
        head.read_exact(&mut p).ok()?;
        let (at, len) = (word(&p, 24, 8), word(&p, 40, 8));
        if word(&p, 0, 4) == 1 && at != u64::MAX && at != 0xffff_ffff && len > 0 {
            v.push(at..at.checked_add(len)?);
        }
    }
    Some(v)
}

/// The parts of `of` that no range of `by` covers.
fn without(of: &[Range<u64>], by: &[Range<u64>]) -> Vec<(u64, u64)> {
    let mut by = by.to_vec();
    by.sort_by_key(|r| r.start);
    let mut out = Vec::new();
    for r in of {
        let mut at = r.start;
        for b in by.iter().filter(|b| b.end > r.start && b.start < r.end) {
            if b.start > at {
                out.push((at, b.start - at));
            }
            at = at.max(b.end);
        }
        if at < r.end {
            out.push((at, r.end - at));
        }
    }
    out
}

/// What of `ranges` this source does not have.
pub fn missing(source: &Source, ranges: &[Range<u64>]) -> Vec<(u64, u64)> {
    if !matches!(source, Source::ProcKcore) {
        return Vec::new();
    }
    std::fs::File::open("/proc/kcore")
        .ok()
        .and_then(|f| in_kcore(&mut io::BufReader::new(f)))
        .map(|have| without(ranges, &have))
        .unwrap_or_default()
}

// ---------------------------------------------------------------- reading

/// What became of the ranges that were asked for.
#[derive(Debug, Default, PartialEq)]
pub struct Taken {
    /// Pages that could not be read: (start, length).
    pub lost: Vec<(u64, u64)>,
    /// Why the first of them could not.
    pub why: Option<String>,
    /// It was given up, with `lost` holding all that was left.
    pub gave_up: bool,
}

/// Reads after a failure before the rest is given up.
const MOST_FAILURES: usize = 1000;

/// AVML ends at the first block it cannot read. Read on after it: the block
/// again page by page, and past each page that fails.
fn take_all(source: &Source, ranges: &[Range<u64>], out: &mut Pipe) -> Taken {
    let mut todo = avml::iomem::split_ranges(ranges.to_vec(), MAX_BLOCK_SIZE);
    let mut t = Taken::default();
    let lose = |t: &mut Taken, r: &Range<u64>| match t.lost.last_mut() {
        Some(l) if l.0 + l.1 == r.start => l.1 += r.end - r.start,
        _ => t.lost.push((r.start, r.end - r.start)),
    };
    for tries in 0.. {
        if todo.is_empty() {
            break;
        }
        let Err(stop) = take(source, todo.clone(), &mut *out) else {
            break;
        };
        if out.closed {
            // nobody reads this any more
            break;
        }
        t.why.get_or_insert(stop.why);
        let at = stop.at.filter(|_| tries < MOST_FAILURES);
        let Some(at) = at else {
            t.gave_up = true;
            todo.iter().for_each(|r| lose(&mut t, r));
            break;
        };
        // all before it is written
        todo.retain(|r| r.end > at.start);
        let Some(first) = todo.first().cloned() else {
            break;
        };
        let first = first.start.max(at.start)..first.end;
        let page = (first.start / PAGE + 1) * PAGE;
        todo.splice(
            ..1,
            if page < first.end {
                pages(&first)
            } else {
                lose(&mut t, &first);
                Vec::new()
            },
        );
    }
    t
}

fn pages(r: &Range<u64>) -> Vec<Range<u64>> {
    let mut at = r.start;
    std::iter::from_fn(|| {
        (at < r.end).then(|| {
            let from = at;
            at = ((at / PAGE + 1) * PAGE).min(r.end);
            from..at
        })
    })
    .collect()
}

/// The way from AVML's thread to the reader.
struct Pipe {
    to: SyncSender<Vec<u8>>,
    closed: bool,
}

impl Write for Pipe {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        let b = &b[..b.len().min(1 << 20)];
        self.to.send(b.to_vec()).map_err(|_| {
            self.closed = true;
            io::Error::from(io::ErrorKind::BrokenPipe)
        })?;
        Ok(b.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

struct Pieces {
    from: Receiver<Vec<u8>>,
    cur: Vec<u8>,
    at: usize,
}

impl Read for Pieces {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if self.at == self.cur.len() {
            match self.from.recv() {
                Ok(b) => (self.cur, self.at) = (b, 0),
                Err(_) => return Ok(0),
            }
        }
        let n = out.len().min(self.cur.len() - self.at);
        out[..n].copy_from_slice(&self.cur[self.at..self.at + n]);
        self.at += n;
        Ok(n)
    }
}

/// Start reading `ranges`. The image comes from the first, and what became
/// of it from the second when the first has ended or is dropped.
pub fn start(source: Source, ranges: Vec<Range<u64>>) -> (Lime<impl Read>, JoinHandle<Taken>) {
    let (to, from) = sync_channel(4);
    let lime = Lime::new(
        Pieces {
            from,
            cur: Vec::new(),
            at: 0,
        },
        ranges.clone(),
    );
    let thread = std::thread::spawn(move || {
        let mut out = Pipe { to, closed: false };
        take_all(&source, &ranges, &mut out)
    });
    (lime, thread)
}

/// Turns AVML's records into one record for each range.
pub struct Lime<R> {
    src: R,
    ranges: Vec<Range<u64>>,
    /// The range being written, and the next address of it.
    i: usize,
    pos: u64,
    /// Its header, and how much of that has been given.
    head: Vec<u8>,
    given: usize,
    /// The record that comes next, or is under way, in `src`.
    next: Option<Range<u64>>,
    ended: bool,
}

impl<R: Read> Lime<R> {
    pub fn new(src: R, ranges: Vec<Range<u64>>) -> Self {
        Lime {
            src,
            i: 0,
            pos: ranges.first().map_or(0, |r| r.start),
            head: Vec::new(),
            given: 0,
            next: None,
            ended: false,
            ranges,
        }
    }

    /// The size of the whole image.
    pub fn len(&self) -> u64 {
        self.ranges.iter().map(|r| HEAD + r.end - r.start).sum()
    }
}

impl<R: Read> Read for Lime<R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        let Some(r) = self.ranges.get(self.i).cloned() else {
            return Ok(0);
        };
        if self.head.is_empty() {
            let h = Header {
                range: r.clone(),
                format: Format::Lime,
            };
            h.write(&mut self.head).map_err(io::Error::other)?;
        }
        if self.given < self.head.len() {
            let n = out.len().min(self.head.len() - self.given);
            out[..n].copy_from_slice(&self.head[self.given..self.given + n]);
            self.given += n;
            return Ok(n);
        }
        if self.next.is_none() && !self.ended {
            match Header::read(&mut self.src) {
                Ok(h) if h.range.start < self.pos => {
                    return Err(io::Error::other("AVML's records are not in order"))
                }
                Ok(h) => self.next = Some(h.range),
                // a header is written in one piece
                Err(avml::image::Error::Io { .. }) => self.ended = true,
                Err(e) => return Err(io::Error::other(e)),
            }
        }
        let most = out.len().min((r.end - self.pos) as usize);
        let n = match &self.next {
            Some(x) if x.start <= self.pos => {
                let most = most.min((x.end - self.pos) as usize);
                let n = self.src.read(&mut out[..most])?;
                if n == 0 {
                    return Err(io::ErrorKind::UnexpectedEof.into());
                }
                n
            }
            x => {
                let zeros = x.as_ref().map_or(u64::MAX, |x| x.start - self.pos);
                let n = most.min(zeros.min(1 << 30) as usize);
                out[..n].fill(0);
                n
            }
        };
        self.pos += n as u64;
        if self.next.as_ref().is_some_and(|x| x.end <= self.pos) {
            self.next = None;
        }
        if self.pos == r.end {
            self.i += 1;
            self.pos = self.ranges.get(self.i).map_or(0, |r| r.start);
            self.head.clear();
            self.given = 0;
        }
        Ok(n)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A file that stands for memory, each page filled with its number; in
    /// `ranges`, the page `blank` and the second 16 MiB hold zeros.
    fn memory(name: &str, len: u64) -> (std::path::PathBuf, Vec<u8>) {
        let mut b = vec![0u8; len as usize];
        for (i, p) in b.chunks_mut(PAGE as usize).enumerate() {
            let i = i as u64;
            if i != 7 && !(4096..8192).contains(&i) {
                p.fill((i % 251) as u8 + 1);
            }
        }
        let p = std::env::temp_dir().join(format!("pounce-image-{name}-{}", std::process::id()));
        std::fs::write(&p, &b).unwrap();
        (p, b)
    }

    /// Check a whole image against the memory it is of.
    fn check(got: &[u8], ranges: &[Range<u64>], mem: &[u8], lost: &[(u64, u64)]) {
        let mut at = 0;
        for r in ranges {
            let h = Header::read(&got[at..]).unwrap();
            assert_eq!((h.range, h.format), (r.clone(), Format::Lime));
            at += HEAD as usize;
            for a in (r.start..r.end).step_by(PAGE as usize) {
                let z = (a + PAGE).min(r.end);
                let n = (z - a) as usize;
                let dead = lost.iter().any(|l| (l.0..l.0 + l.1).contains(&a));
                let want = mem.get(a as usize..z as usize).filter(|_| !dead);
                match want {
                    Some(w) => assert!(got[at..at + n] == *w, "{a:x}"),
                    None => assert!(got[at..at + n].iter().all(|c| *c == 0), "{a:x}"),
                }
                at += n;
            }
        }
        assert_eq!(at, got.len());
    }

    fn run(source: &Path, ranges: &[Range<u64>]) -> (Vec<u8>, Taken) {
        let (mut l, t) = start(Source::Raw(source.into()), ranges.to_vec());
        let len = l.len();
        let mut got = Vec::new();
        // odd sizes, as any reader may ask for
        let mut b = vec![0u8; 100_003];
        loop {
            match l.read(&mut b).unwrap() {
                0 => break,
                n => got.extend(&b[..n]),
            }
        }
        assert_eq!(got.len() as u64, len);
        (got, t.join().unwrap())
    }

    #[test]
    fn an_image_has_one_record_for_each_range() {
        let (p, mem) = memory("whole", 50 << 20);
        // the first range is not whole pages, as a PC's is not; the second
        // begins and ends inside a block of zeros
        let ranges = [0..0x9fc00, 0x10_0000..0x1b0_0000, 0x200_0000..50 << 20];
        let (got, t) = run(&p, &ranges);
        check(&got, &ranges, &mem, &[]);
        assert_eq!(t, Taken::default());
        std::fs::remove_file(p).unwrap();
    }

    #[test]
    fn what_cannot_be_read_is_zeros_and_is_named() {
        // the file ends inside the second range
        let len = (20 << 20) + 5 * PAGE;
        let (p, mem) = memory("short", len);
        let ranges = [PAGE..8 << 20, 10 << 20..(20 << 20) + 9 * PAGE];
        let (got, t) = run(&p, &ranges);
        assert_eq!(t.lost, [(len, 4 * PAGE)]);
        assert!(!t.gave_up && t.why.is_some(), "{t:?}");
        check(&got, &ranges, &mem, &t.lost);
        // after too many failures the rest is not tried any more
        let ranges = [PAGE..8 << 20, 10 << 20..64 << 20];
        let (got, t) = run(&p, &ranges);
        assert_eq!(t.lost, [(len, (64 << 20) - len)]);
        assert!(t.gave_up);
        check(&got, &ranges, &mem, &t.lost);
        std::fs::remove_file(p).unwrap();
    }

    #[test]
    fn a_reader_that_stops_ends_the_thread() {
        let (p, _) = memory("dropped", 40 << 20);
        let ranges = vec![0..20 << 20, 20 << 20..40 << 20];
        let (mut l, t) = start(Source::Raw(p.clone()), ranges);
        l.read_exact(&mut [0; 100]).unwrap();
        drop(l);
        assert_eq!(t.join().unwrap(), Taken::default());
        std::fs::remove_file(p).unwrap();
    }

    #[test]
    fn what_kcore_leaves_out() {
        let mut f = Vec::new();
        let mut put = |v: &[(u64, usize)]| {
            for (x, n) in v {
                f.extend(&x.to_le_bytes()[..*n]);
            }
        };
        put(&[(0x0001_0102_464c_457f, 8), (0, 8), (4, 2), (62, 2), (1, 4)]);
        put(&[
            (0, 8),
            (64, 8),
            (0, 8),
            (0, 4),
            (64, 2),
            (56, 2),
            (4, 2),
            (0, 6),
        ]);
        for (kind, at, len) in [
            (4, 0, 100),
            (1, 0x10_0000, 0x7f0_0000),
            (1, u64::MAX, 0x1000),
            (1, 0x1000, 0x9_e000),
        ] {
            put(&[(kind, 4), (7, 4), (0, 8), (0, 8)]);
            put(&[(at, 8), (len, 8), (len, 8), (PAGE, 8)]);
        }
        let have = in_kcore(&mut &f[..]).unwrap();
        assert_eq!(have, [0x10_0000..0x800_0000, 0x1000..0x9_f000]);
        let ranges = [
            0x1000..0x9_fc00,
            0x10_0000..0x800_0000,
            0x900_0000..0x900_1000,
        ];
        assert_eq!(
            without(&ranges, &have),
            [(0x9_f000, 0xc00), (0x900_0000, 0x1000)]
        );
        assert!(in_kcore(&mut &f[..100]).is_none());
        assert!(in_kcore(&mut &[0u8; 64][..]).is_none());
    }
}
