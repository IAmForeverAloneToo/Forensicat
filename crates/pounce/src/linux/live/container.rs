//! Containers, from the files their engines keep, so that no engine has to
//! run or be asked, and a user's own (rootless) containers are found without
//! running anything as that user. Docker, Podman, CRI-O and containerd.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use forensicat_core::live::{Account, Container, Process};
use serde_json::{json, Value};

use super::process::Known;
use crate::linux::source;
use crate::live::Taken;

/// A home folder that can hold a user's own containers.
#[derive(Debug, Clone, Default)]
pub struct Home {
    pub path: PathBuf,
    pub owner: Account,
}

#[derive(Debug, Default)]
pub struct Places {
    /// Docker's data folders.
    pub docker: Vec<PathBuf>,
    pub homes: Vec<Home>,
}

fn text(v: &Value) -> Option<String> {
    v.as_str().filter(|s| !s.is_empty()).map(str::to_string)
}

fn words(v: &Value) -> Vec<String> {
    v.as_array()
        .into_iter()
        .flatten()
        .filter_map(text)
        .collect()
}

/// A time as the engines write it, in UTC. Year 1 is Go's word for never.
fn time(v: &Value) -> Option<String> {
    let t: jiff::Timestamp = v.as_str()?.parse().ok()?;
    (t.as_second() > 0).then(|| t.to_string())
}

fn mount(from: &str, to: &str, write: bool) -> String {
    format!("{from}:{to}:{}", if write { "rw" } else { "ro" })
}

fn load(p: &Path) -> Result<Value, String> {
    let b = source::read(p).map_err(|e| e.to_string())?;
    serde_json::from_slice(&b).map_err(|e| format!("not JSON: {e}"))
}

fn alive(pid: Option<u64>, known: &BTreeMap<u32, Known>) -> Option<u32> {
    let p = u32::try_from(pid?).ok()?;
    known.contains_key(&p).then_some(p)
}

/// Whether the kernel holds the process still, which is what pausing is.
fn frozen(pid: u32) -> bool {
    let Ok(groups) = fs::read_to_string(format!("/proc/{pid}/cgroup")) else {
        return false;
    };
    groups.lines().any(|l| {
        let mut f = l.splitn(3, ':');
        let (Some(_), Some(kind), Some(path)) = (f.next(), f.next(), f.next()) else {
            return false;
        };
        let read = |file: String| fs::read_to_string(file).unwrap_or_default();
        if kind.is_empty() {
            ["", "/unified"].iter().any(|v| {
                read(format!("/sys/fs/cgroup{v}{path}/cgroup.events"))
                    .lines()
                    .any(|l| l == "frozen 1")
            })
        } else {
            kind.split(',').any(|k| k == "freezer")
                && read(format!("/sys/fs/cgroup/freezer{path}/freezer.state")).trim() == "FROZEN"
        }
    })
}

/// What an engine gives a container that asks for nothing: Podman's
/// (containers.conf(5), `default_capabilities`), and what Docker and
/// containerd add to that.
const USUAL: [&str; 11] = [
    "CAP_CHOWN",
    "CAP_DAC_OVERRIDE",
    "CAP_FOWNER",
    "CAP_FSETID",
    "CAP_KILL",
    "CAP_NET_BIND_SERVICE",
    "CAP_SETFCAP",
    "CAP_SETGID",
    "CAP_SETPCAP",
    "CAP_SETUID",
    "CAP_SYS_CHROOT",
];
const USUAL_CONTAINERD: [&str; 3] = ["CAP_AUDIT_WRITE", "CAP_MKNOD", "CAP_NET_RAW"];

/// Docker's `config.v2.json` and `hostconfig.json`.
fn docker(c: &Value, h: &Value, known: &BTreeMap<u32, Known>) -> Option<Container> {
    let s = &c["State"];
    let on = |k: &str| s[k].as_bool() == Some(true);
    let pid = alive(s["Pid"].as_u64(), known);
    let state = if on("Dead") {
        "dead"
    } else if on("Running") && pid.is_none() {
        // the file says so and there is no such process: Docker was killed
        "not_running"
    } else if on("Paused") {
        "paused"
    } else if on("Restarting") {
        "restarting"
    } else if on("Running") {
        "running"
    } else if time(&s["StartedAt"]).is_none() {
        "created"
    } else {
        "exited"
    };
    let mut command = words(&json!([c["Path"]]));
    command.extend(words(&c["Args"]));
    let shared = |k: &str| h[k].as_str() == Some("host");
    let mut ports = Vec::new();
    for (inside, to) in c["NetworkSettings"]["Ports"]
        .as_object()
        .into_iter()
        .flatten()
    {
        for b in to.as_array().into_iter().flatten() {
            ports.push(format!(
                "{}:{}->{inside}",
                b["HostIp"].as_str().unwrap_or_default(),
                b["HostPort"].as_str().unwrap_or_default()
            ));
        }
    }
    Some(Container {
        engine: "docker".into(),
        id: text(&c["ID"])?,
        name: text(&c["Name"]).map(|n| n.trim_start_matches('/').to_string()),
        image: text(&c["Config"]["Image"]),
        image_id: text(&c["Image"]),
        state: Some(state.into()),
        pid: pid.filter(|_| on("Running")),
        exit_code: s["ExitCode"].as_i64().filter(|_| state == "exited"),
        created_utc: time(&c["Created"]),
        started_utc: time(&s["StartedAt"]),
        finished_utc: time(&s["FinishedAt"]),
        command: (!command.is_empty()).then(|| command.join(" ")),
        privileged: h["Privileged"].as_bool(),
        capabilities_added: words(&h["CapAdd"]),
        host_namespaces: [
            ("NetworkMode", "net"),
            ("PidMode", "pid"),
            ("IpcMode", "ipc"),
            ("UTSMode", "uts"),
            ("UsernsMode", "user"),
        ]
        .iter()
        .filter(|(k, _)| shared(k))
        .map(|(_, n)| n.to_string())
        .collect(),
        mounts: c["MountPoints"]
            .as_object()
            .into_iter()
            .flatten()
            .map(|(to, m)| {
                let from = text(&m["Source"]).or_else(|| text(&m["Name"]));
                mount(
                    &from.unwrap_or_default(),
                    to,
                    m["RW"].as_bool().unwrap_or(false),
                )
            })
            .collect(),
        ports,
        network_mode: text(&h["NetworkMode"]),
        restart_policy: text(&h["RestartPolicy"]["Name"]).filter(|p| p != "no"),
        ..Container::default()
    })
}

/// What an OCI runtime's `config.json` adds.
fn runtime_spec(s: &Value, c: &mut Container) {
    let args = words(&s["process"]["args"]);
    c.command = (!args.is_empty()).then(|| args.join(" "));
    let has: BTreeSet<&str> = s["linux"]["namespaces"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|n| n["type"].as_str())
        .collect();
    c.host_namespaces = [
        ("network", "net"),
        ("pid", "pid"),
        ("ipc", "ipc"),
        ("uts", "uts"),
    ]
    .iter()
    .filter(|(t, _)| !has.contains(t))
    .map(|(_, n)| n.to_string())
    .collect();
    c.mounts = s["mounts"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|m| m["type"].as_str() == Some("bind"))
        // the engine's own: its hosts, hostname and shm files
        .filter(|m| {
            let from = m["source"].as_str().unwrap_or_default();
            !from.contains(&format!("/{}/userdata/", c.id))
        })
        .map(|m| {
            mount(
                m["source"].as_str().unwrap_or_default(),
                m["destination"].as_str().unwrap_or_default(),
                !words(&m["options"]).iter().any(|o| o == "ro"),
            )
        })
        .collect();
    let a = &s["annotations"];
    let pod = |space: &str, name: &str| Some(format!("{}/{}", text(&a[space])?, text(&a[name])?));
    c.pod = pod(
        "io.kubernetes.cri.sandbox-namespace",
        "io.kubernetes.cri.sandbox-name",
    )
    .or_else(|| pod("io.kubernetes.pod.namespace", "io.kubernetes.pod.name"));
    c.name = c
        .name
        .take()
        .or_else(|| text(&a["io.kubernetes.cri.container-name"]))
        .or_else(|| text(&a["io.kubernetes.container.name"]));
    c.image = c
        .image
        .take()
        .or_else(|| text(&a["io.kubernetes.cri.image-name"]));
    // Podman says so; for the others it is a container that may do all that
    // the kernel's capability list has, on every device
    let said = text(&a["io.podman.annotations.privileged"]).map(|v| v.eq_ignore_ascii_case("true"));
    let everything = words(&s["process"]["capabilities"]["bounding"]).len() >= 38
        && words(&s["linux"]["maskedPaths"]).is_empty();
    let privileged = said.unwrap_or(everything);
    c.privileged = Some(privileged);
    if !privileged {
        c.capabilities_added = words(&s["process"]["capabilities"]["bounding"])
            .into_iter()
            .filter(|w| !USUAL.contains(&w.as_str()))
            .filter(|w| c.engine == "podman" || !USUAL_CONTAINERD.contains(&w.as_str()))
            .collect();
    }
}

/// `containers.json` of containers/storage, which Podman and CRI-O use.
fn storage(
    root: &Path,
    runs: &[PathBuf],
    owner: Option<&Account>,
    known: &BTreeMap<u32, Known>,
    t: &mut Taken<Container>,
) -> bool {
    let mut any = false;
    let Ok(rd) = fs::read_dir(root) else {
        return false;
    };
    for d in rd.flatten() {
        let layer = d.file_name().to_string_lossy().into_owned();
        // overlay-containers, vfs-containers: named after the storage driver
        if !layer.ends_with("-containers") {
            continue;
        }
        for list in ["containers.json", "volatile-containers.json"] {
            let p = d.path().join(list);
            if !p.exists() {
                continue;
            }
            any = true;
            let v = match load(&p) {
                Ok(v) => v,
                Err(e) => {
                    t.problem(json!({ "config_path": p.to_string_lossy() }), &e);
                    continue;
                }
            };
            for c in v.as_array().into_iter().flatten() {
                let Some(id) = text(&c["id"]) else { continue };
                let meta: Value = c["metadata"]
                    .as_str()
                    .and_then(|m| serde_json::from_str(m).ok())
                    .unwrap_or_default();
                let crio = meta.get("pod-id").is_some() || meta.get("pod-name").is_some();
                let mut r = Container {
                    engine: if crio { "cri-o" } else { "podman" }.into(),
                    name: text(&meta["name"]).or_else(|| c["names"].get(0).and_then(text)),
                    image: text(&meta["image-name"]),
                    image_id: text(&c["image"]),
                    user: owner.cloned(),
                    created_utc: time(&c["created"]),
                    config_path: Some(p.to_string_lossy().into_owned()),
                    id: id.clone(),
                    ..Container::default()
                };
                let spec = d.path().join(&id).join("userdata/config.json");
                let run = |f: &str| {
                    runs.iter().find_map(|r| {
                        let f = r.join(&layer).join(&id).join("userdata").join(f);
                        source::read_text(f).ok()
                    })
                };
                // under the storage folder, or for CRI-O and temporary
                // stores under the run folder
                let s = load(&spec)
                    .ok()
                    .or_else(|| run("config.json").and_then(|s| serde_json::from_str(&s).ok()));
                let started = s.is_some();
                if let Some(s) = &s {
                    runtime_spec(s, &mut r);
                    if meta["privileged"] == true {
                        // CRI-O's own word
                        r.privileged = Some(true);
                        r.capabilities_added.clear();
                    }
                }
                r.pid = alive(run("pidfile").and_then(|p| p.trim().parse().ok()), known)
                    .or_else(|| by_id(&id, known));
                r.state = Some(
                    match (r.pid.is_some(), started) {
                        (true, _) if r.pid.is_some_and(frozen) => "paused",
                        (true, _) => "running",
                        (false, true) => "not_running",
                        (false, false) => "created",
                    }
                    .into(),
                );
                t.rows.push(r);
            }
        }
    }
    any
}

/// The first process in the container's control group, or the one that its
/// monitor (`conmon -c <id>`) started.
fn by_id(id: &str, known: &BTreeMap<u32, Known>) -> Option<u32> {
    let oldest = |v: Vec<(&u32, &Known)>| {
        v.into_iter()
            .min_by_key(|(p, k)| (k.start_ticks, **p))
            .map(|(p, _)| *p)
    };
    oldest(
        known
            .iter()
            .filter(|(_, k)| k.container.as_deref() == Some(id))
            .collect(),
    )
    .or_else(|| {
        let monitor = known.iter().find(|(_, k)| {
            k.name == "conmon"
                && k.command
                    .windows(2)
                    .any(|w| w[0] == b"-c" && w[1] == id.as_bytes())
        })?;
        oldest(
            known
                .iter()
                .filter(|(_, k)| k.parent == *monitor.0)
                .collect(),
        )
    })
}

/// `graphroot = "/x"` and the like in a storage.conf.
fn setting(conf: &Path, key: &str) -> Option<PathBuf> {
    let t = source::read_text(conf).ok()?;
    t.lines()
        .filter_map(|l| l.split_once('='))
        .find(|(k, _)| k.trim() == key)
        .map(|(_, v)| PathBuf::from(v.trim().trim_matches(['"', '\''])))
        .filter(|p| p.is_absolute())
}

/// containerd's folder of each container that runs.
fn containerd(run: &Path, known: &BTreeMap<u32, Known>, t: &mut Taken<Container>) -> bool {
    let tasks = run.join("io.containerd.runtime.v2.task");
    let Ok(spaces) = fs::read_dir(&tasks) else {
        return false;
    };
    for s in spaces.flatten() {
        for d in fs::read_dir(s.path()).into_iter().flatten().flatten() {
            let id = d.file_name().to_string_lossy().into_owned();
            // Docker's are here too, under the name moby
            if t.rows.iter().any(|c| c.id == id) {
                continue;
            }
            let p = d.path().join("config.json");
            let mut c = Container {
                engine: "containerd".into(),
                id,
                config_path: Some(p.to_string_lossy().into_owned()),
                ..Container::default()
            };
            match load(&p) {
                Ok(v) => runtime_spec(&v, &mut c),
                Err(e) => {
                    c.unread.insert("command".into(), e);
                }
            }
            c.pid = alive(
                source::read_text(d.path().join("init.pid"))
                    .ok()
                    .and_then(|p| p.trim().parse().ok()),
                known,
            );
            c.state = Some(
                if c.pid.is_some_and(frozen) {
                    "paused"
                } else if c.pid.is_some() {
                    "running"
                } else {
                    "not_running"
                }
                .into(),
            );
            t.rows.push(c);
        }
    }
    true
}

/// Name the container of each process whose control group does not: rootless
/// ones can run in their user's group. The mount namespace tells, which every
/// container has to itself.
pub fn name_processes(rows: &mut [Process], containers: &[Container], host: Option<u64>) {
    let space = |p: &Process| p.namespaces.get("mnt").copied();
    let first: BTreeMap<u32, &str> = containers
        .iter()
        .filter_map(|c| Some((c.pid?, c.id.as_str())))
        .collect();
    let ids: BTreeMap<u64, String> = rows
        .iter()
        .filter_map(|p| Some((space(p)?, first.get(&p.pid)?.to_string())))
        .filter(|(s, _)| Some(*s) != host)
        .collect();
    for p in rows.iter_mut().filter(|p| p.container_id.is_none()) {
        p.container_id = space(p).and_then(|s| ids.get(&s).cloned());
    }
}

/// `None` when no engine has left anything here.
pub fn containers(at: &Places, known: &BTreeMap<u32, Known>) -> Option<Taken<Container>> {
    let mut t = Taken::default();
    let mut any = false;
    let mut roots: Vec<(PathBuf, Option<&Account>)> =
        at.docker.iter().map(|d| (d.clone(), None)).collect();
    roots.extend(
        at.homes
            .iter()
            .map(|h| (h.path.join(".local/share/docker"), Some(&h.owner))),
    );
    for (root, owner) in roots {
        let list = match fs::read_dir(root.join("containers")) {
            Ok(l) => l,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => {
                t.problem(
                    json!({ "config_path": root.to_string_lossy() }),
                    &e.to_string(),
                );
                continue;
            }
        };
        any = true;
        for d in list.flatten() {
            let p = d.path().join("config.v2.json");
            let host = load(&d.path().join("hostconfig.json")).unwrap_or_default();
            match load(&p).map(|c| docker(&c, &host, known)) {
                Ok(Some(mut c)) => {
                    c.user = owner.cloned();
                    c.config_path = Some(p.to_string_lossy().into_owned());
                    t.rows.push(c);
                }
                Ok(None) => t.problem(
                    json!({ "config_path": p.to_string_lossy() }),
                    "names no container",
                ),
                Err(e) => t.problem(json!({ "config_path": p.to_string_lossy() }), &e),
            }
        }
    }
    let etc = Path::new("/etc/containers/storage.conf");
    let mut graphs = vec![PathBuf::from("/var/lib/containers/storage")];
    let mut runs = vec![PathBuf::from("/run/containers/storage")];
    graphs.extend(setting(etc, "graphroot"));
    runs.extend(setting(etc, "runroot"));
    let mut seen = BTreeSet::new();
    let mut each = |g: PathBuf, r: &[PathBuf], o: Option<&Account>, t: &mut Taken<Container>| {
        let g = fs::canonicalize(&g).unwrap_or(g);
        seen.insert(g.clone()) && storage(&g, r, o, known, t)
    };
    for g in graphs {
        any |= each(g, &runs, None, &mut t);
    }
    for h in &at.homes {
        let conf = h.path.join(".config/containers/storage.conf");
        let mut graphs = vec![h.path.join(".local/share/containers/storage")];
        graphs.extend(setting(&conf, "graphroot"));
        let mut runs = Vec::new();
        if let Some(uid) = h.owner.uid {
            runs.push(PathBuf::from(format!("/run/user/{uid}/containers")));
            runs.push(PathBuf::from(format!(
                "/tmp/containers-user-{uid}/containers"
            )));
            runs.push(PathBuf::from(format!("/tmp/storage-run-{uid}/containers")));
        }
        runs.extend(setting(&conf, "runroot"));
        for g in graphs {
            any |= each(g, &runs, Some(&h.owner), &mut t);
        }
    }
    for r in ["/run/containerd", "/run/k3s/containerd"] {
        any |= containerd(Path::new(r), known, &mut t);
    }
    // whatever else runs in a container's control group: LXC, or an engine
    // whose files are somewhere else
    let ids: BTreeSet<&String> = known
        .values()
        .filter_map(|k| k.container.as_ref())
        .collect();
    for id in ids {
        if !t.rows.iter().any(|c| c.id == *id) {
            any = true;
            t.rows.push(Container {
                engine: "unknown".into(),
                id: id.clone(),
                state: Some("running".into()),
                pid: by_id(id, known),
                ..Container::default()
            });
        }
    }
    any.then_some(t)
}

/// What `fuzz.rs` gives random bytes to.
#[cfg(fuzzing)]
pub fn fuzz(b: &[u8]) {
    let Ok(v) = serde_json::from_slice::<Value>(b) else {
        return;
    };
    if let Some(mut c) = docker(&v[0], &v[1], &BTreeMap::new()) {
        runtime_spec(&v[2], &mut c);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn process(name: &str, parent: u32, container: Option<&str>, args: &[&str]) -> Known {
        Known {
            name: name.into(),
            parent,
            container: container.map(Into::into),
            command: args.iter().map(|a| a.as_bytes().to_vec()).collect(),
            ..Known::default()
        }
    }

    /// The names CRI-O 1.31 (internal/storage/runtime.go, SpecAddAnnotations)
    /// and containerd's CRI plugin give things.
    #[test]
    fn kubernetes_containers() {
        let d = std::env::temp_dir().join(format!("pounce-kube-{}", std::process::id()));
        let put = |p: &str, v: String| {
            let p = d.join(p);
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            fs::write(p, v).unwrap();
        };
        let meta = json!({
            "pod-name": "k8s_shop_default_u1_0", "pod-id": "p1", "image-name": "quay.io/a/shop:1",
            "image-id": "i1", "name": "k8s_web_shop_default_u1_0", "metadata-name": "web",
            "created-at": 1, "privileged": true,
        });
        put(
            "graph/overlay-containers/containers.json",
            json!([{"id": "c1", "names": ["k8s_web_shop_default_u1_0"], "image": "i1",
                    "metadata": meta.to_string(), "created": "2026-12-23T09:00:00Z"}])
            .to_string(),
        );
        put(
            "run/overlay-containers/c1/userdata/config.json",
            json!({"process": {"args": ["/shop"]}, "annotations": {
                "io.kubernetes.pod.namespace": "default", "io.kubernetes.pod.name": "shop",
                "io.kubernetes.container.name": "web"}})
            .to_string(),
        );
        put("run/overlay-containers/c1/userdata/pidfile", "50".into());
        put(
            "containerd/io.containerd.runtime.v2.task/k8s.io/c2/config.json",
            json!({"process": {"args": ["/pause"]}, "annotations": {
                "io.kubernetes.cri.sandbox-namespace": "kube-system",
                "io.kubernetes.cri.sandbox-name": "dns",
                "io.kubernetes.cri.container-name": "dnsd",
                "io.kubernetes.cri.image-name": "registry.example/dns:2"}})
            .to_string(),
        );
        put(
            "containerd/io.containerd.runtime.v2.task/k8s.io/c2/init.pid",
            "51".into(),
        );
        let known = BTreeMap::from([
            (50, process("shop", 1, Some("c1"), &[])),
            (51, process("pause", 1, None, &[])),
        ]);
        let mut t = Taken::default();
        assert!(storage(
            &d.join("graph"),
            &[d.join("run")],
            None,
            &known,
            &mut t
        ));
        assert!(containerd(&d.join("containerd"), &known, &mut t));
        fs::remove_dir_all(&d).unwrap();
        let [c, k] = &t.rows[..] else {
            panic!("{:?}", t.rows)
        };
        assert_eq!(
            (c.engine.as_str(), c.pod.as_deref(), c.pid, c.privileged),
            ("cri-o", Some("default/shop"), Some(50), Some(true))
        );
        assert_eq!(c.image.as_deref(), Some("quay.io/a/shop:1"));
        assert_eq!(
            (k.engine.as_str(), k.pod.as_deref(), k.pid),
            ("containerd", Some("kube-system/dns"), Some(51))
        );
        assert_eq!(
            (k.name.as_deref(), k.image.as_deref(), k.command.as_deref()),
            (Some("dnsd"), Some("registry.example/dns:2"), Some("/pause"))
        );
    }

    #[test]
    fn docker_and_podman_files() {
        let d = std::env::temp_dir().join(format!("pounce-containers-{}", std::process::id()));
        let put = |p: &str, v: &Value| {
            let p = d.join(p);
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            fs::write(p, v.to_string()).unwrap();
        };
        put(
            "docker/containers/aa/config.v2.json",
            &json!({
                "ID": "aa", "Name": "/web", "Created": "2026-12-23T10:00:00.5+01:00", "Image": "sha256:1",
                "Path": "sh", "Args": ["-c", "x"], "Config": {"Image": "nginx:1", "Env": ["PW=POUNCE_CANARY"]},
                "State": {"Running": true, "Pid": 77, "StartedAt": "2026-12-23T09:00:01Z", "FinishedAt": "0001-01-01T00:00:00Z"},
                "MountPoints": {"/host": {"Source": "/", "RW": true}},
                "NetworkSettings": {"Ports": {"80/tcp": [{"HostIp": "0.0.0.0", "HostPort": "8080"}], "81/tcp": null}},
            }),
        );
        put(
            "docker/containers/aa/hostconfig.json",
            &json!({
                "Privileged": true, "PidMode": "host", "NetworkMode": "bridge", "CapAdd": ["SYS_ADMIN"],
                "RestartPolicy": {"Name": "always"},
            }),
        );
        put(
            "docker/containers/bb/config.v2.json",
            &json!({"ID": "bb", "State": {"Running": true, "Pid": 78}}),
        );
        put("docker/containers/cc/config.v2.json", &json!([1]));
        let store = "ann/.local/share/containers/storage/overlay-containers";
        put(
            &format!("{store}/containers.json"),
            &json!([
                {"id": "dd", "names": ["old"], "image": "2", "created": "2026-12-23T09:00:00Z",
                 "metadata": "{\"image-name\":\"docker.io/library/alpine:3\",\"name\":\"mine\"}"},
                {"id": "ee", "names": ["never"], "metadata": "{}"},
            ]),
        );
        put(
            &format!("{store}/dd/userdata/config.json"),
            &json!({
                "process": {"args": ["sleep", "9"], "capabilities": {"bounding": ["CAP_CHOWN", "CAP_NET_RAW"]}},
                "linux": {"namespaces": [{"type": "pid"}, {"type": "ipc"}, {"type": "uts"}, {"type": "mount"}]},
                "mounts": [{"type": "proc"}, {"type": "bind", "source": "/run/x/dd/userdata/hosts", "destination": "/etc/hosts"}, {"type": "bind", "source": "/etc", "destination": "/e", "options": ["ro"]}],
            }),
        );
        let known = BTreeMap::from([
            (77, process("nginx", 1, None, &[])),
            (90, process("conmon", 1, None, &["conmon", "-c", "dd"])),
            (91, process("sleep", 90, None, &[])),
            (95, process("init", 1, Some("web2"), &[])),
        ]);
        let ann = Account {
            uid: Some(4001),
            name: Some("ann".into()),
            sid: None,
        };
        let at = Places {
            docker: vec![d.join("docker")],
            homes: vec![Home {
                path: d.join("ann"),
                owner: ann.clone(),
            }],
        };
        let t = containers(&at, &known).unwrap();
        let get = |id: &str| t.rows.iter().find(|c| c.id == id).unwrap();
        let a = get("aa");
        assert_eq!(
            (a.state.as_deref(), a.pid, a.name.as_deref()),
            (Some("running"), Some(77), Some("web"))
        );
        assert_eq!(a.created_utc.as_deref(), Some("2026-12-23T09:00:00.5Z"));
        assert_eq!(
            (a.command.as_deref(), a.finished_utc.as_deref()),
            (Some("sh -c x"), None)
        );
        assert_eq!(
            (a.mounts[0].as_str(), a.ports[0].as_str()),
            ("/:/host:rw", "0.0.0.0:8080->80/tcp")
        );
        assert_eq!(
            (a.privileged, a.host_namespaces.clone()),
            (Some(true), vec!["pid".to_string()])
        );
        assert!(!format!("{a:?}").contains("CANARY"));
        assert_eq!(get("bb").state.as_deref(), Some("not_running"));
        let b = get("dd");
        assert_eq!(
            (b.engine.as_str(), b.user.as_ref(), b.pid),
            ("podman", Some(&ann), Some(91))
        );
        assert_eq!(
            (b.name.as_deref(), b.command.as_deref()),
            (Some("mine"), Some("sleep 9"))
        );
        assert_eq!(
            (b.host_namespaces.clone(), b.mounts.clone()),
            (vec!["net".to_string()], vec!["/etc:/e:ro".to_string()])
        );
        assert_eq!(b.capabilities_added, ["CAP_NET_RAW"]);
        let at = |pid, mnt, id: Option<&str>| Process {
            pid,
            container_id: id.map(Into::into),
            namespaces: BTreeMap::from([("mnt".to_string(), mnt)]),
            ..Process::default()
        };
        let mut rows = [
            at(91, 5, None),
            at(92, 5, None),
            at(77, 1, None),
            at(78, 1, None),
            at(95, 6, Some("web2")),
        ];
        name_processes(&mut rows, &t.rows, Some(1));
        let ids: Vec<_> = rows.iter().map(|p| p.container_id.as_deref()).collect();
        assert_eq!(ids, [Some("dd"), Some("dd"), None, None, Some("web2")]);
        assert_eq!(get("ee").state.as_deref(), Some("created"));
        assert_eq!(get("web2").engine, "unknown");
        assert_eq!(t.problems.len(), 1);
        fs::remove_dir_all(&d).unwrap();
    }
}
