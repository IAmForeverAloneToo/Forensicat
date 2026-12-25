//! What a service says while the body is still being sent to it. One that
//! refuses a signed form can only do so once it has read the form's fields,
//! says it, and closes the connection; the sender, which writes and does not
//! read, sees nothing but a broken pipe. So the answer is looked for when
//! writing has failed, and on the next try before the file is sent.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use ureq::http::{HeaderMap, HeaderName, HeaderValue};
use ureq::unversioned::transport::{
    Buffers, ConnectionDetails, Connector, DefaultConnector, NextTimeout, Transport,
};
use ureq::Error;

/// How long an answer may take that should have come already.
const WAIT: Duration = Duration::from_secs(2);
const MOST: usize = 64 << 10;

/// What the connection and the client tell each other.
#[derive(Debug, Default)]
struct Shared {
    /// After so many more writes, listen before the next one.
    listen: Option<u32>,
    heard: Option<(u16, HeaderMap, String)>,
}

#[derive(Debug, Clone, Default)]
pub struct Ear(Arc<Mutex<Shared>>);

impl Ear {
    /// Before a request. `form`: its answer can come after its head and its
    /// first piece, which are two writes.
    pub fn begin(&self, form: bool) {
        *self.0.lock().unwrap() = Shared {
            listen: form.then_some(2),
            heard: None,
        };
    }

    /// The refusal that came while the body was being sent.
    pub fn heard(&self) -> Option<(u16, HeaderMap, String)> {
        self.0.lock().unwrap().heard.take()
    }

    pub fn connector(&self) -> impl Connector {
        DefaultConnector::new().chain(Listening(self.clone()))
    }
}

#[derive(Debug)]
struct Listening(Ear);

impl<In: Transport> Connector<In> for Listening {
    type Out = Heard<In>;

    fn connect(
        &self,
        _: &ConnectionDetails,
        chained: Option<In>,
    ) -> Result<Option<Heard<In>>, Error> {
        Ok(chained.map(|t| Heard(t, self.0.clone())))
    }
}

#[derive(Debug)]
struct Heard<T>(T, Ear);

impl<T: Transport> Heard<T> {
    /// Read what is there of an answer, and keep it if it is a refusal.
    fn listen(&mut self, timeout: NextTimeout) -> bool {
        let wait = NextTimeout {
            after: timeout.after.min(WAIT.into()),
            ..timeout
        };
        let mut raw = Vec::new();
        while raw.len() < MOST && !whole(&raw) {
            // the end of the connection, or nothing more in time
            if !matches!(self.0.await_input(wait), Ok(true)) {
                break;
            }
            let b = self.0.buffers();
            let n = b.input().len();
            raw.extend_from_slice(b.input());
            b.input_consume(n);
        }
        let heard = parse(&raw);
        let yes = heard.is_some();
        self.1 .0.lock().unwrap().heard = heard;
        yes
    }
}

impl<T: Transport> Transport for Heard<T> {
    fn buffers(&mut self) -> &mut dyn Buffers {
        self.0.buffers()
    }

    fn transmit_output(&mut self, amount: usize, timeout: NextTimeout) -> Result<(), Error> {
        if let Err(e) = self.0.transmit_output(amount, timeout) {
            if matches!(e, Error::Io(_)) {
                self.listen(timeout);
            }
            return Err(e);
        }
        let now = {
            let mut s = self.1 .0.lock().unwrap();
            s.listen = s.listen.and_then(|n| n.checked_sub(1));
            s.listen == Some(0)
        };
        if now && self.listen(timeout) {
            return Err(std::io::Error::other("refused before the file was sent").into());
        }
        Ok(())
    }

    fn await_input(&mut self, timeout: NextTimeout) -> Result<bool, Error> {
        self.0.await_input(timeout)
    }

    fn is_open(&mut self) -> bool {
        self.0.is_open()
    }

    fn is_tls(&self) -> bool {
        self.0.is_tls()
    }
}

/// The head of an answer, and where its body begins.
fn split(raw: &[u8]) -> Option<(&str, usize)> {
    let end = raw.windows(4).position(|w| w == b"\r\n\r\n")?;
    Some((std::str::from_utf8(&raw[..end]).ok()?, end + 4))
}

fn whole(raw: &[u8]) -> bool {
    let Some((head, body)) = split(raw) else {
        return false;
    };
    let length = head.lines().find_map(|l| {
        let (k, v) = l.split_once(':')?;
        k.eq_ignore_ascii_case("content-length").then_some(v)
    });
    // without a length: until the connection ends, or falls silent
    length
        .and_then(|v| v.trim().parse().ok())
        .is_some_and(|n: usize| raw.len() - body >= n)
}

fn parse(raw: &[u8]) -> Option<(u16, HeaderMap, String)> {
    let (head, body) = split(raw)?;
    let mut lines = head.lines();
    let mut first = lines.next()?.split(' ');
    first.next().filter(|v| v.starts_with("HTTP/1."))?;
    // 100, or a yes to what it has not had, says nothing
    let status: u16 = first.next()?.parse().ok().filter(|s| *s >= 400)?;
    let headers = lines
        .filter_map(|l| {
            let (k, v) = l.split_once(':')?;
            Some((
                HeaderName::try_from(k.trim()).ok()?,
                HeaderValue::try_from(v.trim()).ok()?,
            ))
        })
        .collect();
    let text = String::from_utf8_lossy(&raw[body..]).into_owned();
    Some((status, headers, text))
}

/// What `fuzz.rs` gives random bytes to.
#[cfg(fuzzing)]
pub fn fuzz(b: &[u8]) {
    if whole(b) {
        parse(b);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_refusal_counts() {
        let raw = b"HTTP/1.1 503 Slow Down\r\nRetry-After: 7\r\nContent-Length: 4\r\n\r\nWait";
        assert!(whole(raw) && !whole(&raw[..raw.len() - 1]) && !whole(b"HTTP/1.1 503"));
        let (s, h, b) = parse(raw).unwrap();
        assert_eq!(
            (s, h["retry-after"].as_bytes(), &b[..]),
            (503, &b"7"[..], "Wait")
        );
        assert!(parse(b"HTTP/1.1 100 Continue\r\n\r\n").is_none());
        assert!(parse(b"HTTP/1.1 200 OK\r\n\r\n").is_none());
        assert!(parse(b"garbage 500\r\n\r\n").is_none());
        assert!(parse(b"").is_none());
    }
}
