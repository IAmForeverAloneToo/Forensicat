//! What `--upload` was given: a link that allows writing and nothing more,
//! a folder or a single object, for Azure, Google, Amazon S3 or any HTTPS
//! address. Which one it is shows in the link's own signature fields, not in
//! its host, so that a private address of the same service works too.
//!
//! A link is a secret for as long as it is valid. `Link` has no `Debug`, and
//! only `safe` is for showing; `Secrets` takes the rest out of any text.

use std::io::{BufRead, Read};
use std::path::{Path, PathBuf};

use base64::prelude::{Engine, BASE64_STANDARD};
use forensicat_core::writer::sha256_bytes;
use ureq::http::Uri;

/// What one PUT request or form of Amazon S3 takes, which its documentation
/// gives as 5 GB.
const S3_MOST: u64 = 5 << 30;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Service {
    Azure,
    Google,
    Amazon,
    Https,
}

impl Service {
    pub fn name(self) -> &'static str {
        match self {
            Service::Azure => "Azure Blob Storage",
            Service::Google => "Google Cloud Storage",
            Service::Amazon => "Amazon S3",
            Service::Https => "HTTPS",
        }
    }
}

/// How a file is sent.
#[derive(Clone, PartialEq, Eq)]
pub enum Way {
    /// Azure's block blobs: blocks, and then the list of them.
    /// `newest`: the link may only create, which the older versions of the
    /// service do not accept for blocks.
    Blocks { newest: bool },
    /// Google's resumable upload: this link starts one, whose own address
    /// takes the content.
    Start,
    /// The address of a resumable upload that was started elsewhere.
    Session,
    /// One PUT request with the whole file.
    Put,
    /// One POST request with a signed form. The fields go before the file.
    Form(Vec<(String, String)>),
}

#[derive(Clone)]
pub struct Link {
    pub service: Service,
    pub way: Way,
    /// The address, with everything secret. For a folder, without a name.
    url: String,
    /// It takes any number of files, each under its own name.
    pub folder: bool,
    /// Where it goes, fit for a log.
    pub safe: String,
    /// When the link ends, as it says itself.
    pub until: Option<jiff::Timestamp>,
    /// The most one file may have.
    pub most: Option<u64>,
    /// What the link allows besides writing, in the service's words.
    pub more: Option<String>,
}

/// One file's place at the service.
pub struct Object {
    pub url: String,
    pub way: Way,
    /// The SHA-256 of the address without its secrets.
    pub id: String,
}

/// `a=b&c=d` with the values decoded.
fn pairs(query: &str) -> Vec<(String, String)> {
    query
        .split('&')
        .filter(|p| !p.is_empty())
        .map(|p| {
            let (k, v) = p.split_once('=').unwrap_or((p, ""));
            (decode(k), decode(v))
        })
        .collect()
}

fn decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        let hex = |c: u8| (c as char).to_digit(16);
        if b[i] == b'%' && i + 2 < b.len() {
            if let (Some(h), Some(l)) = (hex(b[i + 1]), hex(b[i + 2])) {
                out.push((h * 16 + l) as u8);
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn timestamp(s: &str) -> Option<jiff::Timestamp> {
    if let Ok(t) = s.parse() {
        return Some(t);
    }
    // a day, or a time without seconds, as Azure takes them
    for f in ["%Y-%m-%dT%H:%MZ", "%Y%m%dT%H%M%SZ"] {
        if let Ok(t) = jiff::civil::DateTime::strptime(f, s) {
            return t
                .to_zoned(jiff::tz::TimeZone::UTC)
                .ok()
                .map(|z| z.timestamp());
        }
    }
    let d: jiff::civil::Date = s.parse().ok()?;
    d.to_zoned(jiff::tz::TimeZone::UTC)
        .ok()
        .map(|z| z.timestamp())
}

/// When a link made at `date` for `seconds` ends.
fn ends(date: Option<&str>, seconds: Option<&str>) -> Option<jiff::Timestamp> {
    let s: i64 = seconds?.parse().ok()?;
    timestamp(date?)?
        .checked_add(jiff::SignedDuration::from_secs(s))
        .ok()
}

impl Link {
    /// One link, as text.
    fn parse(text: &str) -> Result<Link, String> {
        let uri: Uri = text
            .parse()
            .map_err(|_| "it is not a web address (is part of it missing?)".to_string())?;
        let host = uri.host().unwrap_or_default().to_ascii_lowercase();
        let authority = uri.authority().map(|a| a.as_str()).unwrap_or_default();
        if host.is_empty() {
            return Err("it names no host".into());
        }
        if authority.contains('@') {
            return Err("it has a user name in it; use a link whose signature is in it".into());
        }
        match uri.scheme_str() {
            Some("https") => {}
            // for tests: nothing leaves the host
            Some("http") if matches!(&host[..], "localhost" | "127.0.0.1" | "[::1]") => {}
            _ => return Err("it must begin with https://".into()),
        }
        if text.contains('#') {
            return Err("it has a # in it, which is not sent".into());
        }
        let q = pairs(uri.query().unwrap_or_default());
        let get = |name: &str| {
            q.iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(name))
                .map(|(_, v)| v.as_str())
        };
        let path = uri.path();
        let segments = path.split('/').filter(|s| !s.is_empty()).count();
        let origin = format!("{}://{authority}", uri.scheme_str().unwrap_or_default());
        let mut l = Link {
            service: Service::Https,
            way: Way::Put,
            url: text.to_string(),
            folder: path.ends_with('/'),
            // the path of an address nobody knows can be the secret itself
            safe: origin.clone(),
            until: None,
            most: None,
            more: None,
        };
        // -------------------------------------------------------- Azure
        // https://learn.microsoft.com/rest/api/storageservices/create-service-sas
        if get("sig").is_some() && get("sv").is_some() {
            l.service = Service::Azure;
            let newest = match get("sp") {
                None if get("si").is_some() => false, // a stored policy says it
                None => return Err("it does not say what it allows (sp)".into()),
                Some(sp) if sp.contains('w') => false,
                Some(sp) if sp.contains('c') => true,
                Some(sp) => {
                    return Err(format!(
                        "it allows {sp:?}, but not to create (c) or write (w)"
                    ))
                }
            };
            l.way = Way::Blocks { newest };
            l.folder = match (get("sr"), get("srt")) {
                (Some("b"), _) => false,
                (Some("c" | "d"), _) => true,
                (None, Some(t)) if !t.contains('o') => {
                    return Err("it does not allow writing blobs (srt has no o)".into())
                }
                (None, Some(_)) if get("ss").is_some_and(|s| !s.contains('b')) => {
                    return Err("it is not for blobs (ss has no b)".into())
                }
                (None, Some(_)) => true,
                _ => return Err("it is not for a container, a folder or a blob (sr)".into()),
            };
            if segments == 0 || (!l.folder && segments < 2) {
                return Err("it names no container".into());
            }
            l.until = get("se").and_then(timestamp);
            l.more = get("sp")
                .map(|sp| sp.chars().filter(|c| !"cwa".contains(*c)).collect())
                .filter(|m: &String| !m.is_empty())
                .map(|m| format!("sp={m}"));
        }
        // ------------------------------------------------------- Google
        // https://docs.cloud.google.com/storage/docs/access-control/signed-urls
        else if get("X-Goog-Signature").is_some() {
            l.service = Service::Google;
            l.folder = false;
            l.until = ends(get("X-Goog-Date"), get("X-Goog-Expires"));
            for h in get("X-Goog-SignedHeaders").unwrap_or("host").split(';') {
                match &h.to_ascii_lowercase()[..] {
                    "host" => {}
                    "x-goog-resumable" => l.way = Way::Start,
                    h => return Err(other_header(h)),
                }
            }
        } else if get("upload_id").is_some() {
            l.service = Service::Google;
            l.way = Way::Session;
            l.folder = false;
        }
        // ------------------------------------------------------- Amazon
        // https://docs.aws.amazon.com/AmazonS3/latest/API/sigv4-query-string-auth.html
        else if get("X-Amz-Signature").is_some() {
            l.service = Service::Amazon;
            l.folder = false;
            if get("uploadId").is_some() || get("partNumber").is_some() {
                return Err(
                    "it is for one piece of a multipart upload; use one for a whole object, or a signed form"
                        .into(),
                );
            }
            l.until = ends(get("X-Amz-Date"), get("X-Amz-Expires"));
            l.most = Some(S3_MOST);
            for h in get("X-Amz-SignedHeaders").unwrap_or("host").split(';') {
                if h != "host" {
                    return Err(other_header(h));
                }
            }
        }
        if l.service != Service::Https {
            l.safe = format!("{origin}{path}");
        }
        Ok(l)
    }

    /// A signed form as `generate_presigned_post` of Amazon's SDK and
    /// `generate_signed_post_policy_v4` of Google's give it: `{"url": ...,
    /// "fields": {...}}`.
    fn form(v: &serde_json::Value) -> Result<Link, String> {
        const NOT: &str = "it is not a signed form: that is {\"url\": \"https://...\", \"fields\": {\"key\": ...}}";
        let url = v["url"].as_str().ok_or(NOT)?;
        let mut l = Link::parse(url)?;
        let mut fields = Vec::new();
        for (k, v) in v["fields"].as_object().ok_or(NOT)? {
            let v = v.as_str().ok_or("a field of its form is not text")?;
            if k.is_empty() || k.contains(['"', '\r', '\n']) || k.eq_ignore_ascii_case("file") {
                return Err("a field of its form has a name that cannot be sent".into());
            }
            fields.push((k.clone(), v.to_string()));
        }
        let get = |name: &str| {
            fields
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(name))
                .map(|(_, v)| v.as_str())
        };
        l.service = if get("x-amz-signature").is_some() {
            Service::Amazon
        } else if get("x-goog-signature").is_some() {
            Service::Google
        } else {
            return Err("its form has no x-amz-signature or x-goog-signature".into());
        };
        if get("success_action_redirect").or(get("redirect")).is_some() {
            return Err("its form asks for a redirect; make it without".into());
        }
        let key = get("key").ok_or("its form has no key")?;
        l.folder = key.ends_with('/') || key.contains(NAME);
        l.safe = format!("{}/{}", l.url.trim_end_matches('/'), key.replace(NAME, ""));
        l.until = None;
        l.most = (l.service == Service::Amazon).then_some(S3_MOST);
        // what the signature was given for
        let policy = get("policy")
            .and_then(|p| BASE64_STANDARD.decode(p).ok())
            .and_then(|p| serde_json::from_slice::<serde_json::Value>(&p).ok());
        if let Some(p) = policy {
            l.until = p["expiration"].as_str().and_then(timestamp);
            for c in p["conditions"].as_array().into_iter().flatten() {
                if c[0].as_str() == Some("content-length-range") {
                    let most = c[2].as_u64().or_else(|| c[2].as_str()?.parse().ok());
                    l.most = most.map(|m| l.most.map_or(m, |x| x.min(m))).or(l.most);
                }
            }
        }
        l.way = Way::Form(fields);
        Ok(l)
    }

    /// Where the file of this name goes.
    pub fn object(&self, name: &str) -> Object {
        let (base, query) = match self.url.split_once('?') {
            Some((b, q)) => (b, Some(q)),
            None => (&self.url[..], None),
        };
        let mut way = self.way.clone();
        let mut place = base.to_string();
        let mut url = self.url.clone();
        if let Way::Form(fields) = &mut way {
            for (k, v) in fields.iter_mut() {
                if k.eq_ignore_ascii_case("key") {
                    if v.ends_with('/') {
                        v.push_str(NAME);
                    }
                    *v = v.replace(NAME, name);
                    place = format!("{base}\n{v}");
                }
            }
        } else if way == Way::Session {
            // some have the object's name nowhere but in what is secret
            place = url.clone();
        } else if self.folder {
            place = format!("{}/{name}", base.trim_end_matches('/'));
            url = match query {
                Some(q) => format!("{place}?{q}"),
                None => place.clone(),
            };
        }
        Object {
            url,
            way,
            id: sha256_bytes(place.as_bytes()),
        }
    }

    /// The address without its path: what to ask whether the service can be
    /// reached at all.
    pub fn origin(&self) -> String {
        let after = self.url.find("://").map_or(0, |i| i + 3);
        let end = self.url[after..]
            .find(['/', '?'])
            .map_or(self.url.len(), |i| after + i);
        format!("{}/", &self.url[..end])
    }
}

/// What a form's key has where the file's name goes.
const NAME: &str = "${filename}";

fn other_header(h: &str) -> String {
    let h: String = h
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-')
        .take(60)
        .collect();
    format!("it was signed for a request with the header {h}, which pounce does not send; sign it for the host only (Google: and x-goog-resumable:start)")
}

/// All that `--upload` gave, and what it means together.
pub struct Links {
    pub list: Vec<Link>,
    /// The files the links came from, which `--cleanup` deletes.
    pub files: Vec<PathBuf>,
}

/// The most a file of links may have.
const MOST_TEXT: u64 = 1 << 20;

/// Whether a value of `--upload` is a link itself, not the name of a file.
pub fn is_link(v: &str) -> bool {
    v.contains("://") || v.trim_start().starts_with('{')
}

impl Links {
    /// Read what `--upload` names. `-` is standard input.
    pub fn read(given: &[String]) -> Result<Links, String> {
        let mut l = Links {
            list: Vec::new(),
            files: Vec::new(),
        };
        for g in given {
            let (name, text) = if is_link(g) {
                (None, g.clone())
            } else if g == "-" {
                let mut t = String::new();
                std::io::stdin()
                    .lock()
                    .take(MOST_TEXT)
                    .read_to_string(&mut t)
                    .map_err(|e| format!("standard input: {e}"))?;
                (Some("standard input".to_string()), t)
            } else {
                let t = read_text(Path::new(g)).map_err(|e| format!("{g}: {e}"))?;
                l.files.push(g.into());
                (Some(g.clone()), t)
            };
            let before = l.list.len();
            let got = links_of(&text).map_err(|e| match &name {
                Some(n) => format!("{n}: {e}"),
                None => format!("the link cannot be used: {e}"),
            })?;
            l.list.extend(got);
            if l.list.len() == before {
                return Err(format!(
                    "{}: there is no link in it",
                    name.unwrap_or_default()
                ));
            }
        }
        let folders = l.list.iter().filter(|x| x.folder).count();
        if folders > 0 && l.list.len() > 1 {
            return Err(
                "give one link for a folder, or one for each file; not both, and not two folders"
                    .into(),
            );
        }
        let ids: std::collections::BTreeSet<_> = l.list.iter().map(|x| x.object("x").id).collect();
        if ids.len() < l.list.len() {
            return Err("two of the links are for the same object".into());
        }
        Ok(l)
    }

    /// Where the collection goes, for the log.
    pub fn safe(&self) -> String {
        match &self.list[..] {
            [one] => one.safe.clone(),
            all => format!("{} and {} more", all[0].safe, all.len() - 1),
        }
    }

    pub fn service(&self) -> Service {
        self.list[0].service
    }

    /// One object only: then the collection itself goes there, and the
    /// manifest, which it holds as well, does not.
    pub fn single(&self) -> bool {
        self.list.len() == 1 && !self.list[0].folder
    }

    /// The link for the collection's file number `n` (from 0), or for its
    /// manifest.
    pub fn for_file(&self, n: Option<usize>) -> Option<&Link> {
        if self.list[0].folder {
            return self.list.first();
        }
        match (n, self.single()) {
            (None, true) => None,
            (None, false) => self.list.first(),
            (Some(n), true) => self.list.get(n),
            (Some(n), false) => self.list.get(n + 1),
        }
    }

    /// What a person should know about the links before they are used.
    pub fn remarks(&self) -> Vec<String> {
        let mut v = Vec::new();
        let now = jiff::Timestamp::now();
        if let Some(t) = self.list.iter().filter_map(|l| l.until).min() {
            v.push(if t < now {
                format!("the upload link has ended at {t}, going by this host's clock")
            } else {
                format!("the upload link is valid until {t}")
            });
        }
        if let Some(m) = self.list.iter().find_map(|l| l.more.as_ref()) {
            v.push(format!(
                "the upload link allows more than writing ({m}): whoever finds it on this host can use that; make one that only allows to create"
            ));
        }
        v
    }

    /// As text for a detached copy of pounce, a link a line.
    pub fn to_lines(&self) -> String {
        let mut t = String::new();
        for l in &self.list {
            match &l.way {
                Way::Form(f) => {
                    let f: serde_json::Map<_, _> = f
                        .iter()
                        .map(|(k, v)| (k.clone(), v.clone().into()))
                        .collect();
                    t.push_str(&serde_json::json!({"url": l.url, "fields": f}).to_string());
                }
                _ => t.push_str(&l.url),
            }
            t.push('\n');
        }
        t
    }

    pub fn secrets(&self) -> Secrets {
        let mut s = Secrets::default();
        for l in &self.list {
            s.add_url(&l.url, l.service == Service::Https);
            if let Way::Form(f) = &l.way {
                for (k, v) in f {
                    if !k.eq_ignore_ascii_case("key") {
                        s.add(v);
                    }
                }
            }
        }
        s
    }
}

fn read_text(p: &Path) -> Result<String, String> {
    let f = std::fs::File::open(p).map_err(|e| e.to_string())?;
    let mut b = Vec::new();
    f.take(MOST_TEXT)
        .read_to_end(&mut b)
        .map_err(|e| e.to_string())?;
    crate::config::text(&b).map(str::to_string)
}

/// The links in a text: one a line, lines that begin with # left out; or one
/// signed form as JSON, which may run over many lines.
fn links_of(text: &str) -> Result<Vec<Link>, String> {
    if text.trim_start().starts_with('{') {
        if let Ok(v) = serde_json::from_str(text) {
            return Ok(vec![Link::form(&v)?]);
        }
    }
    let mut v = Vec::new();
    for (i, l) in std::io::Cursor::new(text).lines().enumerate() {
        let l = l.map_err(|e| e.to_string())?;
        let l = l.trim();
        if l.is_empty() || l.starts_with('#') {
            continue;
        }
        let one = if l.starts_with('{') {
            // the error of the JSON reader can quote what it read
            serde_json::from_str(l)
                .map_err(|_| "it is not whole JSON".to_string())
                .and_then(|x| Link::form(&x))
        } else {
            Link::parse(l)
        };
        v.push(one.map_err(|e| {
            if text.trim().lines().count() > 1 {
                format!("line {}: {e}", i + 1)
            } else {
                e
            }
        })?);
    }
    Ok(v)
}

// ----------------------------------------------------------- no secret out

/// Everything that must not be written or shown, longest first.
#[derive(Default, Clone)]
pub struct Secrets(Vec<String>);

impl Secrets {
    fn add(&mut self, s: &str) {
        // Shorter ones are no secret, and stand in ordinary words. Nor is
        // when the link was made, which can be the collection's own second.
        if s.len() >= 6 && timestamp(s).is_none() && !self.0.iter().any(|x| x == s) {
            self.0.push(s.to_string());
            self.0.sort_by_key(|s| std::cmp::Reverse(s.len()));
        }
    }

    /// An address; with `path`, its path is secret as well.
    pub fn add_url(&mut self, url: &str, path: bool) {
        let (base, query) = url.split_once('?').unwrap_or((url, ""));
        if !query.is_empty() {
            self.add(url);
            self.add(query);
        }
        for p in query.split('&') {
            let v = p.split_once('=').map_or(p, |x| x.1);
            self.add(v);
            // whoever repeats a signature may leave out how it is filled up
            self.add(decode(v).trim_end_matches('='));
        }
        if path {
            let after = base.find("://").map_or(0, |i| i + 3);
            for s in base[after..].split('/').skip(1) {
                self.add(s);
                self.add(&decode(s));
            }
        }
    }

    pub fn hide(&self, text: &str) -> String {
        let mut t = text.to_string();
        for s in &self.0 {
            if t.contains(s.as_str()) {
                t = t.replace(s.as_str(), "<hidden>");
            }
        }
        t
    }
}

/// Take whatever looks like a link out of a text, but for its host. For
/// what is said of arguments and settings before any link is known.
pub fn hide_links(text: &str) -> String {
    let mut out = String::new();
    let mut rest = text;
    while let Some(i) = rest.find("://") {
        out.push_str(&rest[..i + 3]);
        rest = &rest[i + 3..];
        let end = rest
            .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '`' | '<' | '>'))
            .unwrap_or(rest.len());
        let (link, after) = rest.split_at(end);
        let host = &link[..link.find(['/', '?', '#']).unwrap_or(link.len())];
        match host.rsplit_once('@') {
            Some((_, h)) => out.push_str(&format!("<hidden>@{h}")),
            None => out.push_str(host),
        }
        if link.len() > host.len() {
            out.push_str("/<hidden>");
        }
        rest = after;
    }
    out.push_str(rest);
    out
}

/// What `fuzz.rs` gives random bytes to.
#[cfg(fuzzing)]
pub fn fuzz(b: &[u8]) {
    let text = String::from_utf8_lossy(b);
    // `read` refuses a text without any
    if let Some(list) = links_of(&text).ok().filter(|l| !l.is_empty()) {
        let l = Links {
            list,
            files: Vec::new(),
        };
        (l.safe(), l.remarks(), l.to_lines());
        l.secrets().hide(&text);
    }
    hide_links(&text);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn one(s: &str) -> Link {
        Link::parse(s).unwrap_or_else(|e| panic!("{s}: {e}"))
    }

    #[test]
    fn a_link_says_itself_what_it_is_for() {
        // a container, with a folder in it; the names go into the path
        let l = one("https://a.blob.core.windows.net/box/case%201?sv=2024-11-04&sr=c&sp=c&se=2099-01-01T00:00Z&sig=abcdefgh%2B%3D");
        assert!(l.service == Service::Azure && l.folder);
        assert!(l.way == Way::Blocks { newest: true } && l.more.is_none());
        assert_eq!(l.until.unwrap().to_string(), "2099-01-01T00:00:00Z");
        assert_eq!(l.safe, "https://a.blob.core.windows.net/box/case%201");
        let o = l.object("x.tar.zst");
        assert!(o
            .url
            .starts_with("https://a.blob.core.windows.net/box/case%201/x.tar.zst?sv="));
        // a whole account's, which allows too much
        let l = one(
            "https://a.example/box?sv=2024-11-04&ss=b&srt=co&sp=rwdlc&se=2099-01-01&sig=abcdefgh",
        );
        assert!(l.folder && l.way == Way::Blocks { newest: false });
        assert_eq!(l.more.as_deref(), Some("sp=rdl"));
        // one blob
        assert!(!one("https://a.example/box/b?sv=1&sr=b&sp=cw&sig=abcdefgh").folder);

        let g = "https://storage.googleapis.com/b/o?X-Goog-Date=20990101T000000Z&X-Goog-Expires=3600&X-Goog-Signature=ab12cd34";
        let l = one(g);
        assert!(l.service == Service::Google && l.way == Way::Put && !l.folder);
        assert_eq!(l.until.unwrap().to_string(), "2099-01-01T01:00:00Z");
        assert!(
            one(&format!("{g}&X-Goog-SignedHeaders=host%3Bx-goog-resumable")).way == Way::Start
        );
        let l = one("https://storage.googleapis.com/b/o?upload_id=abcdefgh");
        assert!(l.way == Way::Session);

        let l = one("https://b.s3.amazonaws.com/k?X-Amz-Date=20990101T000000Z&X-Amz-Expires=60&X-Amz-SignedHeaders=host&X-Amz-Signature=ab12cd34");
        assert!(l.service == Service::Amazon && l.way == Way::Put && l.most == Some(S3_MOST));

        // any other: a folder when it ends like one, and its path is hidden
        let l = one("https://files.example:8443/in/tokentoken/?k=v");
        assert!(l.service == Service::Https && l.folder);
        assert_eq!(l.safe, "https://files.example:8443");
        assert_eq!(l.origin(), "https://files.example:8443/");
        assert_eq!(
            l.object("n").url,
            "https://files.example:8443/in/tokentoken/n?k=v"
        );
        assert!(!one("https://files.example/in").folder);
    }

    #[test]
    fn a_new_link_to_the_same_place_is_known_again() {
        let a = one("https://a.example/box?sv=1&sr=c&sp=c&sig=abcdefgh")
            .object("n")
            .id;
        assert_eq!(
            a,
            one("https://a.example/box/?sv=2&sr=c&sp=w&sig=hgfedcba")
                .object("n")
                .id
        );
        assert_ne!(
            a,
            one("https://a.example/bin?sv=1&sr=c&sp=c&sig=abcdefgh")
                .object("n")
                .id
        );
    }

    #[test]
    fn a_form_takes_a_name_into_its_key() {
        let of = |key: &str| {
            let policy = BASE64_STANDARD.encode(
                r#"{"expiration":"2099-01-01T00:00:00Z","conditions":[["starts-with","$key","c/"],["content-length-range",0,"1000"],{"bucket":"b"}]}"#,
            );
            let v = serde_json::json!({"url": "https://b.s3.amazonaws.com/", "fields":
                {"key": key, "policy": policy, "x-amz-signature": "ab12cd34"}});
            Link::form(&v).unwrap()
        };
        for key in ["c/${filename}", "c/"] {
            let l = of(key);
            assert!(l.folder && l.most == Some(1000) && l.until.is_some());
            assert_eq!(l.safe, "https://b.s3.amazonaws.com/c/");
            let Way::Form(f) = l.object("n.0001").way else {
                panic!()
            };
            assert_eq!(f[0].1, "c/n.0001");
        }
        assert!(!of("c/one").folder);
        // it reaches a detached copy whole
        let l = Links {
            list: vec![of("c/")],
            files: Vec::new(),
        };
        let again = links_of(&l.to_lines()).unwrap();
        assert!(again[0].way == l.list[0].way && again[0].url == l.list[0].url);
    }

    #[test]
    fn nothing_secret_is_left_in_a_text() {
        let l = Links::read(&[
            "https://a.example/box?sv=2024-11-04&sr=c&sp=c&sig=ab%2Bcdefg%3D".into(),
        ])
        .unwrap();
        let s = l.secrets();
        for t in [
            "bad uri https://a.example/box/n?sv=2024-11-04&sr=c&sp=c&sig=ab%2Bcdefg%3D&comp=block",
            "signature ab+cdefg= is wrong",
            "signature ab+cdefg is wrong",
        ] {
            let h = s.hide(t);
            assert!(!h.contains("cdefg"), "{h}");
        }
        // of an address nobody knows, the path as well
        let l = Links::read(&["https://a.example/up/tokentoken/".into()]).unwrap();
        assert_eq!(l.secrets().hide("/up/tokentoken/x"), "/up/<hidden>/x");
        // when it was made is no secret, and can be in the collection's name
        let l = Links::read(&["https://a.example/b/o?X-Amz-Date=20261225T032406Z&X-Amz-Expires=3600&X-Amz-Signature=abcdef12".into()]).unwrap();
        let name = "pounce_H_20261225T032406Z.tar.zst";
        assert_eq!(l.secrets().hide(name), name);
    }

    #[test]
    fn a_link_nobody_expected_is_hidden_too() {
        for (t, want) in [
            (
                "unknown option --upload=https://a.example/b?sig=x",
                "unknown option --upload=https://a.example/<hidden>",
            ),
            (
                "\"https://u:p@a.example\" and http://b/c d",
                "\"https://<hidden>@a.example\" and http://b/<hidden> d",
            ),
            ("it must begin with https://", "it must begin with https://"),
            ("no link", "no link"),
        ] {
            assert_eq!(hide_links(t), want);
        }
    }
}
