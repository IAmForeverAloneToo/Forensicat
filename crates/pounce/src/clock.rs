//! The host's clock: what it says, how the host keeps it right, and, when
//! `--time-server` names a server, how far it is from that server's.
//!
//! One SNTP question (RFC 4330). Nothing here sets the clock, and no time in
//! the collection is shifted by the result.

use std::net::{SocketAddr, ToSocketAddrs, UdpSocket};
use std::sync::mpsc::{channel, Receiver};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use forensicat_core::manifest::ClockCheck;

use crate::source::iso_ticks;

/// How long one address may take to answer.
const PATIENCE: Duration = Duration::from_secs(4);
/// Seconds from 1900 to 1970.
const TO_UNIX: i128 = 2_208_988_800;
const NANOS: i128 = 1_000_000_000;

/// A time server as given: a name or an address, with a port when it is not
/// 123.
pub fn server(s: &str) -> Result<(String, u16), String> {
    let bad = || {
        format!("--time-server {s:?}: give a host name or an address, like time.example or 192.0.2.1:123")
    };
    let port = |p: &str| p.parse::<u16>().ok().filter(|p| *p > 0).ok_or_else(bad);
    let (host, p) = if let Some(r) = s.strip_prefix('[') {
        let (h, rest) = r.split_once(']').ok_or_else(bad)?;
        let p = match rest.strip_prefix(':') {
            Some(p) => port(p)?,
            None if rest.is_empty() => 123,
            None => return Err(bad()),
        };
        (h, p)
    } else if s.matches(':').count() > 1 {
        (s, 123)
    } else if let Some((h, p)) = s.split_once(':') {
        (h, port(p)?)
    } else {
        (s, 123)
    };
    let ok = |c: char| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | ':' | '%');
    if host.is_empty() || host.starts_with('-') || !host.chars().all(ok) {
        return Err(bad());
    }
    Ok((host.to_string(), p))
}

/// An NTP timestamp as nanoseconds since 1970. When its first bit is not
/// set it counts from 2036, not from 1900 (RFC 4330 section 3).
fn unix_nanos(ts: u64) -> i128 {
    let (secs, frac) = ((ts >> 32) as i128, (ts & 0xffff_ffff) as i128);
    let era = if ts >> 63 == 0 { 1i128 << 32 } else { 0 };
    (secs + era - TO_UNIX) * NANOS + ((frac * NANOS) >> 32)
}

fn request(nonce: u64) -> [u8; 48] {
    let mut b = [0u8; 48];
    b[0] = 4 << 3 | 3; // version 4, client
    b[40..].copy_from_slice(&nonce.to_be_bytes());
    b
}

/// What an answer says.
#[derive(Debug, PartialEq)]
struct Answer {
    offset: i128,
    round_trip: i128,
    stratum: u8,
}

/// Read an answer to `nonce`; `None` when it is an answer to something else.
/// `t1` and `t4` are the host's clock when it asked and when this came.
fn answer(b: &[u8], nonce: u64, t1: i128, t4: i128) -> Option<Result<Answer, String>> {
    let v = |i: usize| u64::from_be_bytes(b[i..i + 8].try_into().expect("8 bytes"));
    if b.len() < 48 || b[0] & 7 != 4 || v(24) != nonce {
        return None;
    }
    let stratum = b[1];
    if stratum == 0 {
        let code: String = b[12..16]
            .iter()
            .filter(|c| c.is_ascii_graphic())
            .map(|c| *c as char)
            .collect();
        return Some(Err(format!("the server refuses to say (code {code:?})")));
    }
    let (received, sent) = (v(32), v(40));
    if b[0] >> 6 == 3 || stratum > 15 || received == 0 || sent == 0 {
        return Some(Err("the server says its own clock is not set".into()));
    }
    let (t2, t3) = (unix_nanos(received), unix_nanos(sent));
    Some(Ok(Answer {
        offset: ((t2 - t1) + (t3 - t4)) / 2,
        round_trip: (t4 - t1) - (t3 - t2),
        stratum,
    }))
}

/// A number nobody can guess, so that a made-up answer does not pass. It
/// stands where the host's own time would, which the server has no need of.
fn nonce() -> u64 {
    use std::hash::{BuildHasher, Hasher};
    std::collections::hash_map::RandomState::new()
        .build_hasher()
        .finish()
        | 1
}

fn now() -> i128 {
    match SystemTime::now().duration_since(UNIX_EPOCH) {
        Ok(d) => d.as_nanos() as i128,
        Err(e) => -(e.duration().as_nanos() as i128),
    }
}

fn millis(n: i128) -> i64 {
    // to the nearest, away from zero
    let half = if n < 0 { -500_000 } else { 500_000 };
    ((n + half) / 1_000_000) as i64
}

fn ask_at(to: SocketAddr, c: &mut ClockCheck) -> Result<Answer, String> {
    let any: SocketAddr = if to.is_ipv4() {
        ([0, 0, 0, 0], 0).into()
    } else {
        ([0u16; 8], 0).into()
    };
    let s = UdpSocket::bind(any).map_err(|e| e.to_string())?;
    // connected: only that address and port can answer
    s.connect(to).map_err(|e| e.to_string())?;
    let n = nonce();
    c.address = Some(to.to_string());
    let (t1, started) = (now(), Instant::now());
    c.asked_utc = iso_ticks(t1.div_euclid(NANOS) as i64, t1.rem_euclid(NANOS) as u32);
    s.send(&request(n)).map_err(|e| e.to_string())?;
    let mut b = [0u8; 512];
    loop {
        let left = PATIENCE.saturating_sub(started.elapsed());
        if left.is_zero() {
            return Err("no answer".into());
        }
        s.set_read_timeout(Some(left)).map_err(|e| e.to_string())?;
        match s.recv(&mut b) {
            // the clock may be set while we wait, so the time that passed is
            // measured on another
            Ok(k) => {
                if let Some(a) = answer(&b[..k], n, t1, t1 + started.elapsed().as_nanos() as i128) {
                    return a;
                }
            }
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock
                        | std::io::ErrorKind::TimedOut
                        | std::io::ErrorKind::Interrupted
                ) => {}
            Err(e) => return Err(e.to_string()),
        }
    }
}

fn ask(given: &str) -> ClockCheck {
    let mut c = ClockCheck {
        server: given.into(),
        ..Default::default()
    };
    let addrs = match server(given).and_then(|(h, p)| {
        (h.as_str(), p)
            .to_socket_addrs()
            .map(|a| a.collect::<Vec<_>>())
            .map_err(|e| format!("its name could not be looked up: {e}"))
    }) {
        Ok(a) => a,
        Err(e) => {
            c.error = Some(e);
            return c;
        }
    };
    // one of each family at most: a host without IPv6 gets to the other
    let first = addrs.first().copied();
    let other = first.and_then(|f| addrs.iter().find(|a| a.is_ipv4() != f.is_ipv4()).copied());
    let mut errors = Vec::new();
    for to in first.into_iter().chain(other) {
        match ask_at(to, &mut c) {
            Ok(a) => {
                c.offset_ms = Some(millis(a.offset));
                c.round_trip_ms = Some(millis(a.round_trip.max(0)));
                c.stratum = Some(a.stratum);
                return c;
            }
            Err(e) => errors.push(format!("{to}: {e}")),
        }
    }
    c.error = Some(if errors.is_empty() {
        "its name has no address".into()
    } else {
        errors.join("; ")
    });
    c
}

/// A question on its way, asked beside the collecting so that a server that
/// never answers costs nothing.
pub struct Asking {
    server: String,
    rx: Receiver<ClockCheck>,
}

pub fn start(server: &str) -> Asking {
    let (tx, rx) = channel();
    let s = server.to_string();
    let spawned = std::thread::Builder::new()
        .name("clock".into())
        .spawn(move || {
            let _ = tx.send(ask(&s));
        });
    drop(spawned);
    Asking {
        server: server.into(),
        rx,
    }
}

impl Asking {
    /// The result, waiting for it no longer than `most`.
    pub fn finish(self, most: Duration) -> ClockCheck {
        self.rx.recv_timeout(most).unwrap_or_else(|_| ClockCheck {
            server: self.server,
            error: Some("no answer in time".into()),
            ..Default::default()
        })
    }
}

/// The result as a line for the log.
pub fn told(c: &ClockCheck) -> String {
    match (&c.error, c.offset_ms) {
        (None, Some(o)) => format!(
            "clock check against {}: the host's clock is {} (round trip {} ms, stratum {})",
            c.server,
            match o {
                0 => "right to the millisecond".to_string(),
                o if o > 0 => format!("{o} ms behind"),
                o => format!("{} ms ahead", -o),
            },
            c.round_trip_ms.unwrap_or_default(),
            c.stratum.unwrap_or_default()
        ),
        (e, _) => format!(
            "clock check against {} failed: {}; the host's clock is not checked",
            c.server,
            e.as_deref().unwrap_or("no reason")
        ),
    }
}

/// What `fuzz.rs` gives random bytes to.
#[cfg(fuzzing)]
pub fn fuzz(b: &[u8]) {
    // the answer to the request with this number
    let mut b = b.to_vec();
    if let Some(n) = b.get_mut(24..32) {
        n.copy_from_slice(&1u64.to_be_bytes());
    }
    if let Some(Ok(a)) = answer(&b, 1, now(), now()) {
        millis(a.offset);
        millis(a.round_trip);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A time server whose clock is `ahead` of this host's.
    fn serve(ahead: i128, change: impl Fn(&mut [u8; 48]) + Send + 'static) -> String {
        let s = UdpSocket::bind("127.0.0.1:0").unwrap();
        let at = s.local_addr().unwrap().to_string();
        std::thread::spawn(move || {
            let mut b = [0u8; 48];
            let (n, from) = s.recv_from(&mut b).unwrap();
            assert_eq!((n, b[0]), (48, 0x23));
            let ts = |t: i128| {
                let secs = t.div_euclid(NANOS) + TO_UNIX;
                let frac = (t.rem_euclid(NANOS) << 32) / NANOS;
                (((secs as u64) << 32) | frac as u64).to_be_bytes()
            };
            let mut a = [0u8; 48];
            a[0] = 0x24;
            a[1] = 2;
            a[24..32].copy_from_slice(&b[40..48]);
            a[32..40].copy_from_slice(&ts(now() + ahead));
            std::thread::sleep(Duration::from_millis(30));
            a[40..48].copy_from_slice(&ts(now() + ahead));
            change(&mut a);
            // an answer to someone else's question first
            let mut other = a;
            other[24] ^= 1;
            s.send_to(&other, from).unwrap();
            s.send_to(&a, from).unwrap();
        });
        at
    }

    #[test]
    fn the_offset_from_a_server_with_another_clock() {
        for (ahead_ms, words) in [
            (90_061_000i64, "behind"),
            (-3_600_250, "ahead"),
            (0, "clock"),
        ] {
            let c = start(&serve(i128::from(ahead_ms) * 1_000_000, |_| ()))
                .finish(Duration::from_secs(10));
            assert_eq!(c.error, None);
            let got = c.offset_ms.unwrap();
            assert!((got - ahead_ms).abs() <= 25, "{got} for {ahead_ms}");
            // the server's own 30 ms are not the network's
            assert!(c.round_trip_ms.unwrap() < 25, "{c:?}");
            assert!(told(&c).contains(words), "{}", told(&c));
        }
    }

    #[test]
    fn answers_that_say_no_time() {
        let kiss = serve(0, |a| {
            a[1] = 0;
            a[12..16].copy_from_slice(b"RATE");
        });
        assert!(ask(&kiss).error.unwrap().contains("RATE"));
        for f in [
            (|a: &mut [u8; 48]| a[0] |= 0xc0) as fn(&mut [u8; 48]),
            |a| a[1] = 16,
            |a| a[40..48].fill(0),
        ] {
            let c = ask(&serve(0, f));
            assert!(c.error.unwrap().contains("not set"));
            assert_eq!(c.offset_ms, None);
        }
        assert!(ask("no-such-host.invalid").error.is_some());
    }

    #[test]
    fn timestamps_of_both_eras() {
        // RFC 4330: the first bit set counts from 1900, not set from 2036
        assert_eq!(
            unix_nanos(0xE4C2_0000_0000_0000),
            (0xE4C2_0000 - TO_UNIX) * NANOS
        );
        assert_eq!(unix_nanos(1 << 32), ((1i128 << 32) + 1 - TO_UNIX) * NANOS);
        // the half of a second
        assert_eq!(unix_nanos(0x8000_0000_8000_0000) % NANOS, -NANOS / 2);
        assert_eq!((millis(1_499_999), millis(-1_500_000)), (1, -2));
    }

    #[test]
    fn server_names() {
        let ok = |s: &str| server(s).unwrap();
        assert_eq!(ok("time.example"), ("time.example".into(), 123));
        assert_eq!(ok("192.0.2.1:1123"), ("192.0.2.1".into(), 1123));
        assert_eq!(ok("2001:db8::1"), ("2001:db8::1".into(), 123));
        assert_eq!(ok("[2001:db8::1]:99"), ("2001:db8::1".into(), 99));
        for s in ["", "a b", "x:0", "x:y", "[::1", "[::1]x", "-x", "http://x/"] {
            assert!(server(s).is_err(), "{s}");
        }
    }
}
