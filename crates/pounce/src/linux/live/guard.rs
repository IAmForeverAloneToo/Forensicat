//! Reading what can hang. A process stuck in the kernel can hold the lock of
//! its own memory map, and whoever then reads its command line waits for it
//! (`ps` does); a file on a file server that is gone does the same. Such reads
//! happen on a second thread, which is left behind when it does not answer.

use std::sync::mpsc::{channel, Receiver, RecvTimeoutError, Sender};
use std::time::Duration;

type Job = Box<dyn FnOnce() + Send>;

pub struct Guard {
    limit: Duration,
    /// Past this many reads that hang, nothing more is tried: each leaves a
    /// thread behind.
    most: u32,
    worker: Option<Sender<Job>>,
    /// How many reads were given up.
    pub hung: u32,
}

impl Guard {
    pub fn new(limit: Duration, most: u32) -> Self {
        Guard {
            limit,
            most,
            worker: None,
            hung: 0,
        }
    }

    /// The result of `f`, or why there is none.
    pub fn run<T: Send + 'static>(
        &mut self,
        f: impl FnOnce() -> T + Send + 'static,
    ) -> Result<T, String> {
        if self.hung >= self.most {
            return Err(format!(
                "not tried: {} other reads did not answer",
                self.most
            ));
        }
        let (tx, rx) = channel();
        let mut job: Job = Box::new(move || {
            let _ = tx.send(f());
        });
        if let Some(w) = &self.worker {
            match w.send(job) {
                Ok(()) => return self.wait(rx),
                Err(e) => job = e.0,
            }
        }
        let (w, jobs) = channel::<Job>();
        std::thread::Builder::new()
            .name("live-read".into())
            .spawn(move || {
                for j in jobs {
                    j();
                }
            })
            .map_err(|e| format!("no thread to read it on: {e}"))?;
        let _ = w.send(job);
        self.worker = Some(w);
        self.wait(rx)
    }

    fn wait<T>(&mut self, rx: Receiver<T>) -> Result<T, String> {
        match rx.recv_timeout(self.limit) {
            Ok(v) => Ok(v),
            Err(RecvTimeoutError::Timeout) => {
                self.worker = None;
                self.hung += 1;
                Err(format!(
                    "no answer within {} s: the process or its file system hangs",
                    self.limit.as_secs_f32()
                ))
            }
            Err(RecvTimeoutError::Disconnected) => {
                self.worker = None;
                Err("the reader ended early".into())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_read_that_hangs_is_left_behind() {
        let mut g = Guard::new(Duration::from_millis(100), 3);
        assert_eq!(g.run(|| 1), Ok(1));
        // a pipe nobody writes to
        let (r, w) = std::io::pipe().unwrap();
        let e = g.run(move || {
            use std::io::Read;
            let mut r = r;
            let mut b = [0u8; 1];
            r.read(&mut b).map(|n| n as u32).unwrap_or(9)
        });
        assert!(e.unwrap_err().contains("no answer"), "said so");
        assert_eq!((g.run(|| 2), g.hung), (Ok(2), 1));
        drop(w);
        for _ in g.hung..3 {
            let _ = g.run(|| std::thread::sleep(Duration::from_millis(400)));
        }
        assert!(g.run(|| 3).unwrap_err().contains("not tried"));
    }
}
