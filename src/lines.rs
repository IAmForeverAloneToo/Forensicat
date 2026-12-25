//! Reading a finished line file with every core, with the same result as
//! reading it line by line.
//!
//! One thread reads the file, hashes it and cuts it into batches of whole
//! lines. Worker threads each take a batch and turn it into something else.
//! The caller gets what they made in file order, one batch at a time, so what
//! it writes, counts or reports does not depend on how many workers there are
//! or how they were scheduled.
//!
//! Memory is bounded: at most `2 * workers + 2` batches exist at once, from
//! the moment one is read until the caller has taken what became of it.

use std::collections::BTreeMap;
use std::fs::File;
use std::io::{BufRead, BufReader, Read};
use std::panic::{catch_unwind, resume_unwind, AssertUnwindSafe};
use std::path::Path;
use std::sync::mpsc::{channel, sync_channel, Receiver};
use std::sync::{Arc, Mutex};
use std::thread::{Result as ThreadResult, Scope, ScopedJoinHandle};

use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::discover::hex;
use crate::output::Written;

/// How much of the file a batch holds, unless one line is longer.
const BATCH: usize = 256 * 1024;

/// Consecutive whole lines of a file.
pub struct Batch {
    /// The number of the first line, counted from 1.
    first: u64,
    lines: u64,
    /// The lines, each with its newline.
    bytes: Vec<u8>,
}

impl Batch {
    /// Each line's number and its bytes without the newline.
    pub fn iter(&self) -> impl Iterator<Item = (u64, &[u8])> {
        let mut rest = &self.bytes[..];
        (self.first..).map_while(move |n| {
            let all = rest;
            // cannot fail: the reader is a slice
            let len = rest.skip_until(b'\n').ok().filter(|&k| k > 0)?;
            Some((n, &all[..len - 1]))
        })
    }

    /// Give every line to `f` until one fails, and return that failure. What
    /// `f` did for the lines before it stands, as it would line by line.
    pub fn each(&self, mut f: impl FnMut(u64, &[u8]) -> Result<(), String>) -> Option<String> {
        self.iter().find_map(|(n, l)| f(n, l).err())
    }

    /// The number of the last line (`first - 1` when there is none).
    fn last(&self) -> u64 {
        self.first + self.lines - 1
    }

    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }
}

/// What the reading thread hands to the workers, piece by piece.
pub trait Source: Send {
    type Job: Send;
    fn next(&mut self) -> Option<Self::Job>;
}

/// Cuts a file into batches and hashes it.
pub struct LineReader {
    f: File,
    h: Sha256,
    /// The start of a line whose end has not been read yet.
    carry: Vec<u8>,
    lines: u64,
    bytes: u64,
    /// Set once nothing more can be read: how the file ended.
    end: Option<Result<(), String>>,
}

impl LineReader {
    pub fn open(p: &Path) -> Result<LineReader, String> {
        Ok(LineReader {
            f: File::open(p).map_err(|e| format!("{}: {e}", p.display()))?,
            h: Sha256::new(),
            carry: Vec::new(),
            lines: 0,
            bytes: 0,
            end: None,
        })
    }

    /// What was read, or why reading stopped early. Only meaningful after
    /// `next` returned `None`.
    pub fn finish(self) -> Result<Written, String> {
        match self.end {
            Some(Ok(())) => Ok(Written {
                lines: self.lines,
                bytes: self.bytes,
                sha256: hex(&self.h.finalize()),
            }),
            Some(Err(e)) => Err(e),
            None => Err("internal: the file was not read to its end".into()),
        }
    }
}

impl Source for LineReader {
    type Job = Batch;

    fn next(&mut self) -> Option<Batch> {
        let mut buf = std::mem::take(&mut self.carry);
        let mut whole = 0;
        while whole == 0 && self.end.is_none() {
            let from = buf.len();
            let want = BATCH.saturating_sub(from).max(BATCH / 4);
            buf.reserve(want);
            let read = (&self.f).take(want as u64).read_to_end(&mut buf);
            whole = buf[from..]
                .iter()
                .rposition(|&b| b == b'\n')
                .map_or(0, |i| from + i + 1);
            match read {
                Ok(0) if buf.is_empty() => self.end = Some(Ok(())),
                Ok(0) => {
                    self.end = Some(Err(format!(
                        "line {} is not newline-terminated (truncated file?)",
                        self.lines + 1
                    )))
                }
                Ok(_) => {}
                // the whole lines read before the error still count
                Err(e) => self.end = Some(Err(e.to_string())),
            }
        }
        if whole == 0 {
            return None;
        }
        self.carry.extend_from_slice(&buf[whole..]);
        buf.truncate(whole);
        self.h.update(&buf);
        let b = Batch {
            first: self.lines + 1,
            lines: newlines(&buf),
            bytes: buf,
        };
        self.lines += b.lines;
        self.bytes += whole as u64;
        Some(b)
    }
}

/// The results of a [`Source`]'s jobs, in the order the source gave them.
pub enum Ordered<'scope, S: Source, T, F> {
    /// One worker: everything on the calling thread.
    Inline {
        source: S,
        work: F,
    },
    Threads(Threads<'scope, S, T>),
}

pub struct Threads<'scope, S, T> {
    source: ScopedJoinHandle<'scope, S>,
    /// One entry for each job read and not yet taken; reading waits when full.
    in_flight: Receiver<()>,
    done: Receiver<(u64, ThreadResult<T>)>,
    /// Results that came before their turn.
    early: BTreeMap<u64, T>,
    next: u64,
}

/// Start `workers` threads that run `work` on the jobs of `source`.
pub fn ordered<'scope, 'env, S, T, F>(
    scope: &'scope Scope<'scope, 'env>,
    workers: usize,
    mut source: S,
    work: F,
) -> Ordered<'scope, S, T, F>
where
    S: Source + 'scope,
    T: Send + 'scope,
    F: Fn(S::Job) -> T + Send + Sync + 'scope,
{
    if workers <= 1 {
        return Ordered::Inline { source, work };
    }
    let (token, in_flight) = sync_channel(2 * workers + 2);
    let (job_tx, job_rx) = channel::<(u64, S::Job)>();
    let (done_tx, done) = channel();
    let job_rx = Arc::new(Mutex::new(job_rx));
    let work = Arc::new(work);
    for _ in 0..workers {
        let (jobs, done, work) = (job_rx.clone(), done_tx.clone(), work.clone());
        scope.spawn(move || loop {
            let job = match jobs.lock() {
                Ok(rx) => rx.recv(),
                Err(_) => return,
            };
            let Ok((i, job)) = job else { return };
            // a panic is passed on to the caller, which is waiting for this
            // very result
            let r = catch_unwind(AssertUnwindSafe(|| work(job)));
            if done.send((i, r)).is_err() {
                return;
            }
        });
    }
    let source = scope.spawn(move || {
        // `send` fails once the caller has stopped listening
        for i in 0.. {
            if token.send(()).is_err() {
                break;
            }
            let Some(job) = source.next() else { break };
            if job_tx.send((i, job)).is_err() {
                break;
            }
        }
        source
    });
    Ordered::Threads(Threads {
        source,
        in_flight,
        done,
        early: BTreeMap::new(),
        next: 0,
    })
}

impl<S: Source, T, F: Fn(S::Job) -> T> Iterator for Ordered<'_, S, T, F> {
    type Item = T;

    /// The next job's result, or `None` after the last.
    fn next(&mut self) -> Option<T> {
        let t = match self {
            Ordered::Inline { source, work } => return source.next().map(work),
            Ordered::Threads(t) => t,
        };
        loop {
            if let Some(r) = t.early.remove(&t.next) {
                t.next += 1;
                let _ = t.in_flight.recv();
                return Some(r);
            }
            match t.done.recv() {
                Ok((i, Ok(r))) => {
                    t.early.insert(i, r);
                }
                Ok((_, Err(panic))) => resume_unwind(panic),
                Err(_) => return None,
            }
        }
    }
}

impl<S: Source, T, F: Fn(S::Job) -> T> Ordered<'_, S, T, F> {
    /// Stop, and get the source back.
    pub fn finish(self) -> S {
        match self {
            Ordered::Inline { source, .. } => source,
            Ordered::Threads(t) => {
                drop((t.in_flight, t.done));
                t.source.join().unwrap_or_else(|panic| resume_unwind(panic))
            }
        }
    }
}

/// Read `p` to its end: `work` turns each batch into a value, and an error if
/// one of its lines is wrong; `take` gets the values in file order. The first
/// error in file order ends the reading and is returned, after `take` had the
/// value of the batch it is in.
pub fn for_batches<T: Send>(
    p: &Path,
    workers: usize,
    work: impl Fn(Batch) -> (T, Option<String>) + Send + Sync,
    mut take: impl FnMut(T) -> Result<(), String>,
) -> Result<Written, String> {
    let r = LineReader::open(p)?;
    std::thread::scope(|s| {
        let mut batches = ordered(s, workers, r, work);
        for (value, error) in batches.by_ref() {
            take(value)?;
            if let Some(e) = error {
                return Err(e);
            }
        }
        batches.finish().finish()
    })
}

/// How many newlines there are. Counted in bytes, 255 at a time so that the
/// count fits one, because the compiler makes much faster code of that.
pub fn newlines(b: &[u8]) -> u64 {
    b.chunks(255)
        .map(|c| u64::from(c.iter().map(|&x| u8::from(x == b'\n')).sum::<u8>()))
        .sum()
}

/// Add a line to a buffer that is written to a line file later.
pub fn push_line(to: &mut Vec<u8>, line: &[u8]) -> Result<(), String> {
    if line.contains(&b'\n') {
        return Err("internal: serialized line contains a newline".into());
    }
    to.extend_from_slice(line);
    to.push(b'\n');
    Ok(())
}

/// The parts of a `timeline.jsonl` line that the checks compare. The rest of
/// the line is checked to be JSON and not kept, which takes much less time
/// than building all of it.
#[derive(serde::Deserialize)]
pub struct Head {
    #[serde(default)]
    pub forensicat_schema: Value,
    #[serde(default)]
    pub time: Value,
    #[serde(default)]
    pub source: Value,
    #[serde(default)]
    pub locator: Value,
}

impl Head {
    pub fn of(line: &[u8]) -> Result<Head, String> {
        // the whole line, because text that is skipped is not looked at
        let text = std::str::from_utf8(line).map_err(|e| e.to_string())?;
        if !text.starts_with('{') {
            return Err("not an object".into());
        }
        serde_json::from_str(text).map_err(|e| e.to_string())
    }
}

/// A line of a file whose rows each name a line of `timeline.jsonl`.
pub struct Row {
    /// Which of the files it is from, as given to [`RowReader::open`].
    pub file: usize,
    /// Its line number there.
    pub n: u64,
    pub bytes: Vec<u8>,
    /// The timeline line it names; 0 when it names none.
    pub names: u64,
    /// The timeline line the row before it names.
    pub before: u64,
}

/// Reads the timeline together with files whose rows name its lines, in
/// timeline order. A batch of the timeline comes with the rows that name a
/// line of it. Rows that do not belong there (they name no line, or one that
/// has gone by) come with the batch being read, and rows that name a line
/// after the last one come with an empty batch at the end.
pub struct RowReader {
    timeline: LineReader,
    files: Vec<RowFile>,
    ended: bool,
}

struct RowFile {
    r: BufReader<File>,
    h: Sha256,
    lines: u64,
    bytes: u64,
    names: u64,
    /// The next row, once it has been read.
    row: Option<Row>,
    /// Why the file could not be read to its end.
    error: Option<String>,
}

impl RowFile {
    fn read(&mut self, file: usize) {
        #[derive(serde::Deserialize)]
        struct Head {
            timeline_line: u64,
        }
        let mut bytes = Vec::new();
        match self.r.read_until(b'\n', &mut bytes) {
            Ok(0) => return,
            Ok(_) => {}
            Err(e) => {
                self.error = Some(e.to_string());
                return;
            }
        }
        self.h.update(&bytes);
        self.lines += 1;
        self.bytes += bytes.len() as u64;
        if bytes.pop() != Some(b'\n') {
            self.error = Some(format!("line {} is not newline-terminated", self.lines));
            return;
        }
        let names = serde_json::from_slice(&bytes).map_or(0, |h: Head| h.timeline_line);
        self.row = Some(Row {
            file,
            n: self.lines,
            bytes,
            names,
            before: std::mem::replace(&mut self.names, names),
        });
    }
}

impl RowReader {
    pub fn open(timeline: &Path, files: Vec<File>) -> Result<RowReader, String> {
        let mut r = RowReader {
            timeline: LineReader::open(timeline)?,
            files: files
                .into_iter()
                .map(|f| RowFile {
                    r: BufReader::with_capacity(1 << 20, f),
                    h: Sha256::new(),
                    lines: 0,
                    bytes: 0,
                    names: 0,
                    row: None,
                    error: None,
                })
                .collect(),
            ended: false,
        };
        for (i, f) in r.files.iter_mut().enumerate() {
            f.read(i);
        }
        Ok(r)
    }

    fn rows_up_to(&mut self, last: u64) -> Vec<Row> {
        let mut rows = Vec::new();
        for (i, f) in self.files.iter_mut().enumerate() {
            while let Some(r) = f.row.take_if(|r| r.names <= last) {
                rows.push(r);
                f.read(i);
            }
        }
        rows
    }

    /// How the timeline ended, and what was read of each file.
    pub fn finish(self) -> (Result<Written, String>, Vec<Result<Written, String>>) {
        let files = self.files.into_iter().map(|f| match f.error {
            Some(e) => Err(e),
            None => Ok(Written {
                lines: f.lines,
                bytes: f.bytes,
                sha256: hex(&f.h.finalize()),
            }),
        });
        (self.timeline.finish(), files.collect())
    }
}

impl Source for RowReader {
    type Job = (Batch, Vec<Row>);

    fn next(&mut self) -> Option<(Batch, Vec<Row>)> {
        if let Some(b) = self.timeline.next() {
            let rows = self.rows_up_to(b.last());
            return Some((b, rows));
        }
        if std::mem::replace(&mut self.ended, true) {
            return None;
        }
        let none = Batch {
            first: self.timeline.lines + 1,
            lines: 0,
            bytes: Vec::new(),
        };
        let rows = self.rows_up_to(u64::MAX);
        (!rows.is_empty()).then_some((none, rows))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn file(name: &str, bytes: &[u8]) -> PathBuf {
        let p =
            std::env::temp_dir().join(format!("forensicat-lines-{}-{name}", std::process::id()));
        std::fs::write(&p, bytes).unwrap();
        p
    }

    /// Lines of very different lengths: empty ones, and some longer than a batch.
    fn uneven(lines: usize) -> Vec<u8> {
        let mut out = Vec::new();
        for i in 0..lines {
            let len = match i % 97 {
                0 => 0,
                50 => BATCH + i,
                k => (k * 7919) % 3000,
            };
            out.extend(std::iter::repeat_n(b'a' + (i % 26) as u8, len));
            out.push(b'\n');
        }
        out
    }

    type Numbered = Vec<(u64, Vec<u8>)>;

    fn collect(p: &Path, workers: usize) -> Result<(Numbered, Written), String> {
        let mut got = Vec::new();
        let w = for_batches(
            p,
            workers,
            |b| {
                (
                    b.iter().map(|(n, l)| (n, l.to_vec())).collect::<Vec<_>>(),
                    None,
                )
            },
            |v| {
                got.extend(v);
                Ok(())
            },
        )?;
        Ok((got, w))
    }

    #[test]
    fn same_lines_numbers_and_hash_as_line_by_line() {
        for (k, bytes) in [
            uneven(700),
            Vec::new(),
            b"\n".to_vec(),
            b"\n\nx\n".to_vec(),
            [vec![b'x'; BATCH - 1], b"\n".to_vec()].concat(),
            [vec![b'x'; BATCH], b"\ny\n".to_vec()].concat(),
        ]
        .into_iter()
        .enumerate()
        {
            let p = file(&format!("same-{k}"), &bytes);
            let mut want = Vec::new();
            let w = crate::output::read_lines(&p, |n, l| {
                want.push((n, l.to_vec()));
                Ok(())
            })
            .unwrap();
            for workers in [1, 2, 5, 16] {
                let (got, g) = collect(&p, workers).unwrap();
                assert!(got == want, "case {k}, {workers} workers");
                assert_eq!(
                    (g.lines, g.bytes, &g.sha256),
                    (w.lines, w.bytes, &w.sha256),
                    "case {k}, {workers} workers"
                );
            }
            std::fs::remove_file(p).unwrap();
        }
    }

    #[test]
    fn newlines_are_counted() {
        for n in [0, 1, 254, 255, 256, 700] {
            assert_eq!(newlines(&vec![b'\n'; n]), n as u64);
            assert_eq!(newlines(&vec![b'x'; n]), 0);
        }
        assert_eq!(newlines(b"a\nb\n\r\x8a"), 2);
    }

    #[test]
    fn a_cut_off_last_line_is_an_error_after_the_lines_before_it() {
        let mut bytes = uneven(300);
        bytes.extend(b"cut");
        let p = file("cut", &bytes);
        for workers in [1, 4] {
            let mut seen = 0;
            let e = for_batches(
                &p,
                workers,
                |b| (b.iter().count(), None),
                |n| {
                    seen += n;
                    Ok(())
                },
            )
            .unwrap_err();
            assert_eq!(
                e, "line 301 is not newline-terminated (truncated file?)",
                "{workers}"
            );
            assert_eq!(seen, 300);
        }
        std::fs::remove_file(&p).unwrap();
        let e = for_batches(&p, 4, |_| ((), None), |()| Ok(())).unwrap_err();
        assert!(e.contains(&p.display().to_string()), "{e}");
    }

    #[test]
    fn the_first_error_in_file_order_wins() {
        let p = file("first", &uneven(2000));
        for workers in [1, 3, 8] {
            let mut last = 0;
            let e = for_batches(
                &p,
                workers,
                |b| {
                    let mut ok = 0;
                    let e = b.each(|n, _| {
                        if n >= 1234 {
                            // later batches fail sooner than the first one
                            return Err(format!("line {n}"));
                        }
                        ok = n;
                        Ok(())
                    });
                    if e.as_deref() == Some("line 1234") {
                        std::thread::sleep(std::time::Duration::from_millis(50));
                    }
                    (ok, e)
                },
                |n| {
                    last = last.max(n);
                    Ok(())
                },
            )
            .unwrap_err();
            assert_eq!((e.as_str(), last), ("line 1234", 1233), "{workers}");
            // the taker's own error stops everything too
            let e = for_batches(&p, workers, |_| ((), None), |()| Err("full".into()));
            assert_eq!(e.unwrap_err(), "full");
        }
        std::fs::remove_file(p).unwrap();
    }

    #[test]
    fn only_so_many_batches_exist_at_once() {
        struct Count(Arc<AtomicUsize>);
        impl Drop for Count {
            fn drop(&mut self) {
                self.0.fetch_sub(1, Ordering::SeqCst);
            }
        }
        let p = file("bounded", &vec![b'\n'; 200 * BATCH]);
        let alive = Arc::new(AtomicUsize::new(0));
        let most = AtomicUsize::new(0);
        let mut batches = 0;
        for_batches(
            &p,
            3,
            |_| {
                most.fetch_max(alive.fetch_add(1, Ordering::SeqCst) + 1, Ordering::SeqCst);
                (Count(alive.clone()), None)
            },
            |_one| {
                batches += 1;
                if batches % 20 == 0 {
                    // a slow taker must not let the results pile up
                    std::thread::sleep(std::time::Duration::from_millis(5));
                }
                Ok(())
            },
        )
        .unwrap();
        assert!(batches >= 200);
        // one more than are in flight: the taker still holds the last one
        assert!(most.load(Ordering::SeqCst) <= 2 * 3 + 3, "{most:?}");
        std::fs::remove_file(p).unwrap();
    }

    #[test]
    fn a_panic_in_a_worker_reaches_the_caller() {
        let p = file("panic", &uneven(900));
        for workers in [1, 4] {
            let r = catch_unwind(|| {
                for_batches(
                    &p,
                    workers,
                    |b| {
                        assert!(b.first < 200, "a worker's own message");
                        ((), None)
                    },
                    |()| Ok(()),
                )
            });
            let why = r.unwrap_err();
            assert_eq!(why.downcast_ref(), Some(&"a worker's own message"));
        }
        std::fs::remove_file(p).unwrap();
    }

    #[test]
    fn the_head_of_a_line_is_checked_like_the_whole_line() {
        let h = Head::of(br#"{"time":{"a":[1]},"event":{"x":"\u00e9"},"locator":3}"#).unwrap();
        assert_eq!(h.time["a"][0], 1);
        assert_eq!(h.locator, 3);
        assert!(h.source.is_null() && h.forensicat_schema.is_null());
        for bad in [
            &br#"{"time":1"#[..],
            br#"{"time":1} x"#,
            br#"{"event":{"x":}}"#,
            br#"{"event":"\q"}"#,
            b"{\"event\":\"\x01\"}",
            b"{\"event\":\"\xff\"}",
            b"[]",
            b"",
        ] {
            assert!(serde_json::from_slice::<serde_json::Map<_, Value>>(bad).is_err());
            assert!(Head::of(bad).is_err(), "{}", String::from_utf8_lossy(bad));
        }
    }

    #[test]
    fn rows_come_with_the_batch_that_holds_their_line() {
        let timeline = file("rows-t", &uneven(3000));
        let rows = |lines: &[u64]| -> Vec<u8> {
            lines
                .iter()
                .flat_map(|n| format!("{{\"a\":[1],\"timeline_line\":{n}}}\n").into_bytes())
                .collect()
        };
        let every: Vec<u64> = (1..=3000).collect();
        let a = file("rows-a", &rows(&every));
        // the same line twice, one that has gone by, one that names none, and
        // two after the end
        let mut odd = rows(&[7, 7, 2900, 12]);
        odd.extend(b"{}\n");
        odd.extend(rows(&[2950, 3001, 9000]));
        let b = file("rows-b", &odd);
        let r = RowReader::open(
            &timeline,
            vec![File::open(&a).unwrap(), File::open(&b).unwrap()],
        )
        .unwrap();
        let (mut of_a, mut of_b) = (Vec::new(), Vec::new());
        let (t, files) = std::thread::scope(|s| {
            let mut it = ordered(s, 4, r, |(b, rows): (Batch, Vec<Row>)| {
                let holds = |n: u64| b.iter().any(|(k, _)| k == n);
                rows.into_iter()
                    .map(|r| (r.file, r.n, r.names, r.before, holds(r.names)))
                    .collect::<Vec<_>>()
            });
            for rows in it.by_ref() {
                for (file, n, names, before, held) in rows {
                    if file == 0 { &mut of_a } else { &mut of_b }.push((n, names, before, held));
                }
            }
            it.finish().finish()
        });
        assert_eq!(t.unwrap().lines, 3000);
        assert_eq!(files[0].as_ref().unwrap().lines, 3000);
        assert_eq!(files[1].as_ref().unwrap().lines, 8);
        assert_eq!(
            files[1].as_ref().unwrap().sha256,
            crate::output::sha256_of(&b).unwrap()
        );
        assert!(of_a.iter().zip(1..).all(|(r, n)| *r == (n, n, n - 1, true)));
        assert_eq!(of_a.len(), 3000);
        let of_b: Vec<_> = of_b.iter().map(|r| (r.0, r.1, r.2)).collect();
        assert_eq!(
            of_b,
            [
                (1, 7, 0),
                (2, 7, 7),
                (3, 2900, 7),
                (4, 12, 2900),
                (5, 0, 12),
                (6, 2950, 0),
                (7, 3001, 2950),
                (8, 9000, 3001)
            ]
        );
        for p in [timeline, a, b] {
            std::fs::remove_file(p).unwrap();
        }
    }
}
