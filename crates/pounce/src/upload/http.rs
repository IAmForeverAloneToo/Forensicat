//! One HTTP request at a time, at no more than the speed allowed, and what
//! its failure means: worth another try, or not.

use std::io::Read;
use std::sync::Arc;
use std::time::{Duration, Instant};

use ureq::http::{HeaderMap, Method, Request, Version};
use ureq::tls::{Certificate, RootCerts, TlsConfig};
use ureq::unversioned::resolver::DefaultResolver;
use ureq::{Agent, Proxy, SendBody};

use super::ear::Ear;
use super::link::Secrets;
use crate::stop;

/// How long a connection may do nothing.
const IDLE: Duration = Duration::from_secs(120);

/// The most of an answer that is read.
const MOST_ANSWER: u64 = 64 << 10;

/// Bytes a second, on average, over the whole upload.
pub struct Pace {
    limit: Option<u64>,
    /// When the bytes sent so far are paid for.
    due: Option<Instant>,
}

impl Pace {
    pub fn new(limit: Option<u64>) -> Pace {
        Pace {
            limit: limit.filter(|l| *l > 0),
            due: None,
        }
    }

    /// The most to send at once: a tenth of a second's worth.
    fn piece(&self) -> usize {
        self.limit
            .map_or(usize::MAX, |l| (l / 10).clamp(512, 1 << 20) as usize)
    }

    fn sent(&mut self, n: usize) -> std::io::Result<()> {
        let Some(l) = self.limit else {
            return Ok(());
        };
        let now = Instant::now();
        // time in which nothing was sent is not made up for
        let from = self.due.filter(|d| *d > now).unwrap_or(now);
        let due = from + Duration::from_secs_f64(n as f64 / l as f64);
        self.due = Some(due);
        while let Some(left) = due.checked_duration_since(Instant::now()) {
            stop::check()?;
            std::thread::sleep(left.min(Duration::from_millis(200)));
        }
        Ok(())
    }
}

/// A body that is read as fast as it may be sent, until the run is stopped.
struct Paced<'a> {
    from: &'a mut dyn Read,
    pace: &'a mut Pace,
}

impl Read for Paced<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        stop::check()?;
        let most = buf.len().min(self.pace.piece());
        let n = self.from.read(&mut buf[..most])?;
        self.pace.sent(n)?;
        Ok(n)
    }
}

#[derive(Debug)]
pub struct Answer {
    pub status: u16,
    headers: HeaderMap,
    body: String,
}

/// Why a file is not there.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Fail {
    /// It can work when it is tried again, after this time at the earliest.
    Again(String, Option<Duration>),
    /// It will not work with this link.
    Never(String),
    Stopped(String),
}

impl Answer {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(name)?.to_str().ok()
    }

    pub fn headers<'a>(&'a self, name: &str) -> impl Iterator<Item = &'a str> {
        let all = self.headers.get_all(name);
        all.into_iter().filter_map(|v| v.to_str().ok())
    }

    /// `<Code>` of the error, as all three services give it.
    pub fn code(&self) -> Option<&str> {
        // Azure also has it in a header
        self.element("Code").or(self.header("x-ms-error-code"))
    }

    fn element(&self, name: &str) -> Option<&str> {
        let (_, rest) = self.body.split_once(&format!("<{name}>"))?;
        let (v, _) = rest.split_once(&format!("</{name}>"))?;
        Some(v.lines().next().unwrap_or_default().trim())
    }

    /// What the service said, in one line. Of its body only the error's code
    /// and message: the rest can repeat the link.
    pub fn said(&self) -> String {
        let mut t = format!("the service answered {}", self.status);
        if let Some(c) = self.code() {
            t.push_str(&format!(" {c}"));
        }
        if let Some(m) = self.element("Message") {
            t.push_str(&format!(": {}", m.chars().take(200).collect::<String>()));
        }
        t
    }

    /// An answer that is not what was hoped for.
    pub fn fail(&self) -> Fail {
        let said = self.said();
        let again = matches!(self.status, 408 | 425 | 429 | 500 | 502 | 503 | 504)
            // of Amazon S3: the connection was too slow, or the clocks of its
            // own parts disagreed
            || (self.status == 400 && self.code() == Some("RequestTimeout"))
            || (self.status == 409 && self.code() == Some("OperationAborted"));
        if again {
            let wait = self.header("retry-after").and_then(|v| v.parse().ok());
            return Fail::Again(said, wait.map(Duration::from_secs));
        }
        Fail::Never(match self.status {
            300..=399 => format!("{said}: it sends the upload elsewhere, which pounce does not follow; use the address it is meant for"),
            401 | 403 => format!("{said} (is the link still valid, and does it allow writing?)"),
            413 => format!("{said}: the file is too large for it; collect with --part-size"),
            _ => said,
        })
    }
}

pub struct Client {
    agent: Agent,
    pub secrets: Secrets,
    pub pace: Pace,
    /// The proxy in use, without its password.
    pub proxy: Option<String>,
    /// Whether the last request ended while its body was being sent: then
    /// the next one asks first, so that a refusal can be read.
    cut: bool,
    ear: Ear,
}

/// The authorities whose certificates are believed: the host's own, with
/// those of its organisation, and Mozilla's list for a host without any or
/// with an old one.
fn roots() -> RootCerts {
    let own = rustls_native_certs::load_native_certs().certs;
    let own = own
        .into_iter()
        .map(|c| Certificate::from_der(&c).to_owned());
    let more = webpki_root_certs::TLS_SERVER_ROOT_CERTS
        .iter()
        .map(|c| Certificate::from_der(c).to_owned());
    // told where to look, that is what is believed
    let told = ["SSL_CERT_FILE", "SSL_CERT_DIR"]
        .iter()
        .any(|v| std::env::var_os(v).is_some());
    own.chain(more.filter(|_| !told)).collect::<Vec<_>>().into()
}

/// `--proxy`.
pub fn proxy(v: &str) -> Result<Proxy, String> {
    if v.contains('@') {
        return Err("--proxy: a proxy that needs a password goes into the environment variable HTTPS_PROXY, where other users do not see it".into());
    }
    let v = if v.contains("://") {
        v.to_string()
    } else {
        format!("http://{v}")
    };
    if !v.starts_with("http://") {
        return Err(format!(
            "--proxy {v}: give an HTTP proxy, like proxy.example:8080"
        ));
    }
    Proxy::new(&v).map_err(|e| format!("--proxy {v}: {e}"))
}

/// The proxy that the account's Internet settings name for HTTPS.
fn system_proxy() -> Option<Proxy> {
    #[cfg(windows)]
    let set = crate::windows::api::internet_proxy();
    #[cfg(not(windows))]
    let set: Option<String> = None;
    proxy(for_https(&set?)?).ok()
}

/// `host:port` out of `host:port` or `http=...;https=host:port`.
fn for_https(set: &str) -> Option<&str> {
    let v = if set.contains('=') {
        set.split([';', ' '])
            .find_map(|p| p.strip_prefix("https="))?
    } else {
        set
    };
    Some(v.trim()).filter(|v| !v.is_empty())
}

impl Client {
    pub fn new(
        secrets: Secrets,
        bandwidth: Option<u64>,
        given: Option<Proxy>,
        idle: Option<Duration>,
    ) -> Client {
        let proxy = given.or_else(Proxy::try_from_env).or_else(system_proxy);
        let idle = idle.map_or(IDLE, |i| i.min(IDLE));
        // marked so because it has no key exchange that a quantum computer
        // could not break; the other provider needs a second C library with
        // a build system of its own
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let tls = TlsConfig::builder()
            .root_certs(roots())
            .unversioned_rustls_crypto_provider(provider)
            .build();
        let shown = proxy.as_ref().map(|p| format!("{}:{}", p.host(), p.port()));
        let agent = Agent::config_builder()
            .http_status_as_error(false)
            .max_redirects(0)
            .proxy(proxy)
            .tls_config(tls)
            .user_agent(concat!("pounce/", env!("CARGO_PKG_VERSION")))
            .timeout_resolve(Some(IDLE.min(idle)))
            .timeout_connect(Some(Duration::from_secs(30).min(idle)))
            .timeout_per_read(Some(idle))
            .timeout_per_write(Some(idle))
            .timeout_await_100(Some(Duration::from_secs(5).min(idle)))
            .build();
        let ear = Ear::default();
        Client {
            agent: Agent::with_parts(agent, ear.connector(), DefaultResolver::default()),
            secrets,
            pace: Pace::new(bandwidth),
            proxy: shown,
            cut: false,
            ear,
        }
    }

    /// Send one request. `body` has exactly `length` bytes.
    pub fn send(
        &mut self,
        method: Method,
        url: &str,
        headers: &[(&str, &str)],
        body: &mut dyn Read,
        length: u64,
    ) -> Result<Answer, Fail> {
        let mut r = Request::builder()
            .method(&method)
            .uri(url)
            .version(Version::HTTP_11);
        for (k, v) in headers {
            r = r.header(*k, *v);
        }
        let with_body = matches!(method, Method::PUT | Method::POST);
        if with_body {
            r = r.header("content-length", length);
            // asked first, a service that refuses the link says so before
            // gigabytes are sent for nothing
            if length > ASK_FIRST || (self.cut && length > 0) {
                r = r.header("expect", "100-continue");
            }
        }
        let form = method == Method::POST && length > 0;
        self.ear.begin(form && self.cut);
        let bad = |e: String| Fail::Never(format!("the request cannot be made: {e}"));
        let mut paced = Paced {
            from: body,
            pace: &mut self.pace,
        };
        let got = if with_body {
            let r = r
                .body(SendBody::from_reader(&mut paced))
                .map_err(|e| bad(self.secrets.hide(&e.to_string())))?;
            self.agent.run(r)
        } else {
            let r = r
                .body(())
                .map_err(|e| bad(self.secrets.hide(&e.to_string())))?;
            self.agent.run(r)
        };
        self.cut = got.is_err();
        let got = match (got, self.ear.heard()) {
            (Err(_), Some((status, headers, body))) if stop::asked().is_none() => {
                return Ok(Answer {
                    status,
                    headers,
                    body: self.secrets.hide(&body),
                });
            }
            (got, _) => got.map_err(|e| self.failed(e))?,
        };
        let (head, body) = got.into_parts();
        // what cannot be read of it is not needed: the status decides
        let mut text = Vec::new();
        let _ = body.into_reader().take(MOST_ANSWER).read_to_end(&mut text);
        Ok(Answer {
            status: head.status.as_u16(),
            headers: head.headers,
            body: self.secrets.hide(&String::from_utf8_lossy(&text)),
        })
    }

    /// Ask for the head of a page, with nothing of the link in it.
    pub fn head(&mut self, url: &str) -> Result<Answer, Fail> {
        self.send(Method::HEAD, url, &[], &mut std::io::empty(), 0)
    }

    fn failed(&self, e: ureq::Error) -> Fail {
        if let Some(by) = stop::asked() {
            return Fail::Stopped(format!("stopped by {by}"));
        }
        let told = self.secrets.hide(&e.to_string());
        use rustls::Error as Tls;
        let tls = match &e {
            ureq::Error::Rustls(t) => Some(t),
            // out of the handshake it comes wrapped
            ureq::Error::Io(i) => i.get_ref().and_then(|i| i.downcast_ref::<Tls>()),
            _ => None,
        };
        match (&e, tls) {
            // a wrong certificate does not get better, and to go on would
            // mean giving the link to whoever has shown it
            (_, Some(Tls::InvalidCertificate(_) | Tls::NoCertificatesPresented)) => {
                Fail::Never(format!("the service's certificate is not believed: {told}"))
            }
            (ureq::Error::BadUri(_) | ureq::Error::Http(_) | ureq::Error::InvalidProxyUrl, _) => {
                Fail::Never(told)
            }
            (ureq::Error::Protocol(_), _) => {
                Fail::Again(format!("not an answer in HTTP: {told}"), None)
            }
            _ => Fail::Again(told, None),
        }
    }
}

/// From this size on a request waits for the service to agree to its body.
const ASK_FIRST: u64 = 16 << 20;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_pace_is_kept_on_average() {
        let mut p = Pace::new(Some(100_000));
        let t = Instant::now();
        for _ in 0..5 {
            p.sent(10_000).unwrap();
        }
        let d = t.elapsed().as_secs_f64();
        assert!((0.49..1.5).contains(&d), "{d}");
        // a pause is not made up for
        std::thread::sleep(Duration::from_millis(300));
        let t = Instant::now();
        p.sent(10_000).unwrap();
        assert!(t.elapsed().as_secs_f64() > 0.09);
        assert!(Pace::new(Some(0)).limit.is_none());
    }

    #[test]
    fn the_proxy_of_a_setting() {
        assert_eq!(for_https("p.example:8080"), Some("p.example:8080"));
        assert_eq!(for_https("http=a:1;https=b:2"), Some("b:2"));
        assert_eq!(for_https("http=a:1"), None);
        assert_eq!(proxy("p.example:8080").unwrap().port(), 8080);
        for bad in ["http://u:pw@p.example:1", "socks5://p:1", ""] {
            let e = proxy(bad).err().unwrap();
            assert!(!e.contains("pw"), "{e}");
        }
    }

    fn answer(status: u16, body: &str) -> Answer {
        Answer {
            status,
            headers: HeaderMap::new(),
            body: body.into(),
        }
    }

    #[test]
    fn what_an_answer_means() {
        let slow = "<Error><Code>RequestTimeout</Code><Message>Idle</Message></Error>";
        for (s, b) in [(503, ""), (429, ""), (400, slow)] {
            assert!(matches!(answer(s, b).fail(), Fail::Again(..)), "{s}");
        }
        let denied = "<Error><Code>AuthenticationFailed</Code><Message>No\nTime:x</Message><AuthenticationErrorDetail>sig</AuthenticationErrorDetail></Error>";
        let Fail::Never(m) = answer(403, denied).fail() else {
            panic!()
        };
        assert!(
            m.contains("403 AuthenticationFailed: No (is the link"),
            "{m}"
        );
        assert!(!m.contains("sig"), "{m}");
        assert!(matches!(answer(307, "").fail(), Fail::Never(m) if m.contains("elsewhere")));
    }
}
