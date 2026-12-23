//! The lists that come from WMI. Each query runs on a thread of its own
//! with a time limit, because a provider that hangs never returns.

use std::sync::mpsc::{channel, RecvTimeoutError, Sender};
use std::time::{Duration, Instant};

use forensicat_core::live::{Hotfix, ShadowCopy, WmiObject, WmiPart, WmiSubscription};
use serde_json::{json, Map, Value};
use wmi::{IWbemClassWrapper, Variant, WMIConnection, WMIError};

use super::paths::cim_datetime_utc;
use super::sys::Accounts;
use super::Taken;

/// The longest wait for the next object, and for a whole list.
const QUIET: Duration = Duration::from_secs(60);
const TOTAL: Duration = Duration::from_secs(300);

const WBEM_E_NOT_FOUND: u32 = 0x8004_1002;
const WBEM_E_INVALID_NAMESPACE: u32 = 0x8004_100E;
const WBEM_E_INVALID_CLASS: u32 = 0x8004_1010;

/// A WMI object with nothing of COM left in it.
pub struct Object {
    pub namespace: String,
    pub class: String,
    pub rel_path: Option<String>,
    pub properties: Map<String, Value>,
    pub unread: forensicat_core::live::Unread,
}

impl Object {
    fn text(&self, k: &str) -> Option<String> {
        self.properties
            .get(k)?
            .as_str()
            .filter(|s| !s.is_empty())
            .map(str::to_string)
    }
}

enum Msg {
    /// The query now running, for the message if it never answers.
    At(String),
    Got(Box<Object>),
    Failed {
        namespace: String,
        what: String,
        code: Option<u32>,
        error: String,
    },
    Done,
}

fn code(e: &WMIError) -> Option<u32> {
    match e {
        WMIError::HResultError { hres } => Some(*hres as u32),
        _ => None,
    }
}

fn error(e: &WMIError) -> String {
    match code(e) {
        Some(c) => {
            let known = match c {
                0x8004_1003 | 0x8007_0005 => "access denied",
                WBEM_E_NOT_FOUND => "not found",
                WBEM_E_INVALID_NAMESPACE => "no such namespace",
                WBEM_E_INVALID_CLASS => "no such class",
                0x8004_1004 | 0x8004_1013 | 0x8004_1014 => "the provider failed",
                0x8007_0422 => "the WMI service is disabled",
                _ => "WMI error",
            };
            format!("{known} (0x{c:08X})")
        }
        None => e.to_string(),
    }
}

/// A WMI value as JSON; `None` for one that is not set.
fn value(v: &Variant, depth: u32) -> Option<Value> {
    Some(match v {
        Variant::Empty | Variant::Null | Variant::Unknown(_) => return None,
        Variant::String(s) => json!(s),
        Variant::I1(n) => json!(n),
        Variant::I2(n) => json!(n),
        Variant::I4(n) => json!(n),
        Variant::I8(n) => json!(n),
        Variant::R4(n) => json!(n),
        Variant::R8(n) => json!(n),
        Variant::Bool(b) => json!(b),
        Variant::UI1(n) => json!(n),
        Variant::UI2(n) => json!(n),
        Variant::UI4(n) => json!(n),
        Variant::UI8(n) => json!(n),
        // the library gives an array that is not set as an empty one
        Variant::Array(a) if a.is_empty() => return None,
        Variant::Array(a) => a
            .iter()
            .map(|v| value(v, depth).unwrap_or(Value::Null))
            .collect(),
        Variant::Object(o) => {
            if depth >= 8 {
                return Some(json!("(nested too deep)"));
            }
            Value::Object(properties(o, depth + 1).0)
        }
    })
}

fn properties(
    o: &IWbemClassWrapper,
    depth: u32,
) -> (Map<String, Value>, forensicat_core::live::Unread) {
    let (mut m, mut unread) = (Map::new(), forensicat_core::live::Unread::new());
    match o.list_properties() {
        Ok(names) => {
            for n in names {
                match o.get_property(&n) {
                    Ok(v) => {
                        if let Some(v) = value(&v, depth) {
                            m.insert(n, v);
                        }
                    }
                    Err(e) => {
                        unread.insert(n, error(&e));
                    }
                }
            }
        }
        Err(e) => {
            unread.insert("properties".into(), error(&e));
        }
    }
    (m, unread)
}

fn object(namespace: &str, o: &IWbemClassWrapper) -> Object {
    let (properties, unread) = properties(o, 0);
    Object {
        namespace: namespace.into(),
        class: o.class().unwrap_or_default(),
        rel_path: match o.get_property("__RelPath") {
            Ok(Variant::String(s)) => Some(s),
            _ => None,
        },
        properties,
        unread,
    }
}

fn send_all(con: &WMIConnection, ns: &str, class: &str, tx: &Sender<Msg>) {
    let _ = tx.send(Msg::At(format!("{class} in {ns}")));
    let fail = |e: &WMIError| {
        let _ = tx.send(Msg::Failed {
            namespace: ns.into(),
            what: class.into(),
            code: code(e),
            error: error(e),
        });
    };
    match con.exec_query(format!("SELECT * FROM {class}")) {
        Ok(it) => {
            for o in it {
                match o {
                    Ok(o) => {
                        let _ = tx.send(Msg::Got(Box::new(object(ns, &o))));
                    }
                    // after an error the enumerator only repeats it
                    Err(e) => return fail(&e),
                }
            }
        }
        Err(e) => fail(&e),
    }
}

/// What a query left behind.
#[derive(Default)]
struct Answer {
    objects: Vec<Object>,
    failed: Vec<(String, String, Option<u32>, String)>,
    /// It did not end: why.
    cut: Option<String>,
}

fn run(work: impl FnOnce(&Sender<Msg>) + Send + 'static) -> Answer {
    run_for(QUIET, work)
}

fn run_for(quiet: Duration, work: impl FnOnce(&Sender<Msg>) + Send + 'static) -> Answer {
    let (tx, rx) = channel();
    let mut a = Answer::default();
    let spawned = std::thread::Builder::new()
        .name("wmi".into())
        .spawn(move || {
            work(&tx);
            let _ = tx.send(Msg::Done);
        });
    if let Err(e) = spawned {
        a.cut = Some(format!("no thread for the WMI query: {e}"));
        return a;
    }
    let start = Instant::now();
    let mut at = "the connection".to_string();
    loop {
        let left = TOTAL.saturating_sub(start.elapsed());
        match rx.recv_timeout(quiet.min(left)) {
            Ok(Msg::At(s)) => at = s,
            Ok(Msg::Got(o)) => a.objects.push(*o),
            Ok(Msg::Failed {
                namespace,
                what,
                code,
                error,
            }) => a.failed.push((namespace, what, code, error)),
            Ok(Msg::Done) => return a,
            Err(RecvTimeoutError::Timeout) => {
                a.cut = Some(format!(
                    "stopped after {} s: WMI did not answer for {at}; what follows it is missing",
                    start.elapsed().as_secs()
                ));
                return a;
            }
            Err(RecvTimeoutError::Disconnected) => {
                a.cut = Some(format!("the WMI query ended early at {at}"));
                return a;
            }
        }
    }
}

/// `SELECT *` from classes of one namespace.
fn classes(ns: &'static str, names: &'static [&'static str]) -> Answer {
    run(move |tx| match WMIConnection::with_namespace_path(ns) {
        Ok(con) => {
            for c in names {
                send_all(&con, ns, c, tx);
            }
        }
        Err(e) => {
            let _ = tx.send(Msg::Failed {
                namespace: ns.into(),
                what: String::new(),
                code: code(&e),
                error: error(&e),
            });
        }
    })
}

fn problems<T>(a: &Answer, t: &mut Taken<T>) {
    for (ns, what, _, e) in &a.failed {
        let mut about = json!({ "namespace": ns });
        if !what.is_empty() {
            about["class"] = json!(what);
        }
        t.problem(about, e);
    }
    if let Some(c) = &a.cut {
        t.problem(json!({}), c);
    }
}

/// Every namespace is searched: a subscription works from any of them.
pub fn subscriptions(accounts: &mut Accounts) -> Result<Taken<WmiSubscription>, String> {
    let mut t = Taken::default();
    let mut a = run(|tx| {
        let mut todo = vec!["ROOT".to_string()];
        while let Some(ns) = todo.pop() {
            let _ = tx.send(Msg::At(format!("the namespace {ns}")));
            let con = match WMIConnection::with_namespace_path(&ns) {
                Ok(c) => c,
                Err(e) => {
                    let _ = tx.send(Msg::Failed {
                        namespace: ns,
                        what: String::new(),
                        code: code(&e),
                        error: error(&e),
                    });
                    continue;
                }
            };
            for c in [
                "__EventFilter",
                "__EventConsumer",
                "__FilterToConsumerBinding",
            ] {
                send_all(&con, &ns, c, tx);
            }
            match con.exec_query("SELECT * FROM __NAMESPACE") {
                Ok(it) => {
                    let mut below = Vec::new();
                    for o in it {
                        match o.and_then(|o| o.get_property("Name")) {
                            Ok(Variant::String(n)) => below.push(format!("{ns}\\{n}")),
                            Ok(_) => {}
                            Err(e) => {
                                let _ = tx.send(Msg::Failed {
                                    namespace: ns.clone(),
                                    what: "__NAMESPACE".into(),
                                    code: code(&e),
                                    error: error(&e),
                                });
                                break;
                            }
                        }
                    }
                    below.sort_by_key(|n| std::cmp::Reverse(n.to_lowercase()));
                    todo.extend(below);
                }
                Err(e) => {
                    let _ = tx.send(Msg::Failed {
                        namespace: ns.clone(),
                        what: "__NAMESPACE".into(),
                        code: code(&e),
                        error: error(&e),
                    });
                }
            }
        }
    });
    if a.objects.is_empty() {
        if let Some((ns, _, _, e)) = a.failed.iter().find(|f| f.0 == "ROOT") {
            return Err(format!("{ns}: {e}"));
        }
    }
    // a namespace removed while the walk was on its way to it
    a.failed
        .retain(|(_, _, c, _)| !matches!(c, Some(WBEM_E_INVALID_NAMESPACE | WBEM_E_NOT_FOUND)));
    problems(&a, &mut t);
    for mut o in a.objects {
        let part = if o.class == "__FilterToConsumerBinding" {
            WmiPart::Binding
        } else if o.class == "__EventFilter" {
            WmiPart::Filter
        } else {
            WmiPart::Consumer
        };
        let name = o.text("Name");
        let creator = match o.properties.remove("CreatorSID") {
            Some(Value::Array(b)) => {
                let bytes: Vec<u8> = b
                    .iter()
                    .filter_map(|x| x.as_u64().and_then(|n| u8::try_from(n).ok()))
                    .collect();
                accounts.of_bytes(&bytes)
            }
            _ => None,
        };
        t.rows.push(WmiSubscription {
            part,
            namespace: o.namespace,
            class: o.class,
            name,
            creator,
            object_path: o.rel_path,
            properties: o.properties,
            unread: o.unread,
            lossy: Default::default(),
        });
    }
    Ok(t)
}

/// `Ok(None)`: this Windows has no Defender interface.
pub fn defender() -> Result<Option<Taken<WmiObject>>, String> {
    const NS: &str = r"ROOT\Microsoft\Windows\Defender";
    let mut t = Taken::default();
    let a = classes(
        NS,
        &[
            "MSFT_MpComputerStatus",
            "MSFT_MpPreference",
            "MSFT_MpThreat",
            "MSFT_MpThreatDetection",
        ],
    );
    if a.objects.is_empty() && a.cut.is_none() {
        let gone = |c: &Option<u32>| {
            matches!(
                c,
                Some(WBEM_E_INVALID_NAMESPACE | WBEM_E_INVALID_CLASS | WBEM_E_NOT_FOUND)
            )
        };
        if !a.failed.is_empty() && a.failed.iter().all(|f| gone(&f.2)) {
            return Ok(None);
        }
        if let Some((_, what, _, e)) = a.failed.first() {
            return Err(format!("{NS} {what}: {e}"));
        }
    }
    problems(&a, &mut t);
    for o in a.objects {
        t.rows.push(WmiObject {
            namespace: o.namespace,
            class: o.class,
            properties: o.properties,
            unread: o.unread,
            lossy: Default::default(),
        });
    }
    Ok(Some(t))
}

const CIMV2: &str = r"ROOT\CIMV2";

fn whole<T>(a: &Answer, t: &mut Taken<T>) -> Result<(), String> {
    if a.objects.is_empty() {
        if let Some((ns, what, _, e)) = a.failed.first() {
            return Err(format!("{ns} {what}: {e}"));
        }
        if let Some(c) = &a.cut {
            return Err(c.clone());
        }
    }
    problems(a, t);
    Ok(())
}

pub fn hotfixes() -> Result<Taken<Hotfix>, String> {
    let mut t = Taken::default();
    let a = classes(CIMV2, &["Win32_QuickFixEngineering"]);
    whole(&a, &mut t)?;
    for o in a.objects {
        t.rows.push(Hotfix {
            id: o.text("HotFixID").unwrap_or_default(),
            description: o.text("Description"),
            installed_by: o.text("InstalledBy"),
            installed_on: o.text("InstalledOn"),
            unread: o.unread,
            ..Default::default()
        });
    }
    Ok(t)
}

/// `own` is the ID of the shadow copy this run made.
pub fn shadow_copies(own: Option<&str>) -> Result<Taken<ShadowCopy>, String> {
    let mut t = Taken::default();
    let a = classes(CIMV2, &["Win32_ShadowCopy"]);
    whole(&a, &mut t)?;
    for o in a.objects {
        let id = o.text("ID").unwrap_or_default();
        let mut s = ShadowCopy {
            own: own.is_some_and(|x| x.eq_ignore_ascii_case(&id)),
            id,
            volume: o.text("VolumeName").unwrap_or_default(),
            device: o.text("DeviceObject").unwrap_or_default(),
            persistent: o.properties.get("Persistent").and_then(Value::as_bool),
            client_accessible: o
                .properties
                .get("ClientAccessible")
                .and_then(Value::as_bool),
            ..Default::default()
        };
        if let Some(d) = o.text("InstallDate") {
            s.created_utc = cim_datetime_utc(&d);
            if s.created_utc.is_none() {
                s.unread
                    .insert("created_utc".into(), format!("not a time: {d}"));
            }
        }
        t.rows.push(s);
    }
    Ok(t)
}

/// How many objects a hung query keeps, and what it says of itself.
#[cfg(test)]
pub fn hang_for_test() -> (usize, Option<String>) {
    let a = run_for(Duration::from_millis(200), |tx| {
        let _ = tx.send(Msg::Got(Box::new(Object {
            namespace: "ROOT".into(),
            class: "Quick".into(),
            rel_path: None,
            properties: Map::new(),
            unread: Default::default(),
        })));
        let _ = tx.send(Msg::At("the slow class".into()));
        std::thread::sleep(Duration::from_secs(5));
    });
    (a.objects.len(), a.cut)
}
