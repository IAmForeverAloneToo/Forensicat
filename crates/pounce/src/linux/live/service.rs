//! systemd's services, as `systemctl show` prints them.

use std::time::Duration;

use forensicat_core::live::{List, Service};

use super::files::Files;
use crate::linux::command::{find, output, NotFound};
use crate::live::Taken;

const PROPERTIES: &str = "Id,Description,Type,LoadState,ActiveState,SubState,UnitFileState,\
MainPID,User,ExecStart,FragmentPath,DropInPaths";

/// `path=` and `argv[]=` of `{ path=/x ; argv[]=/x -a ; ignore_errors=no ; ... }`.
fn command(v: &str) -> Option<(&str, &str)> {
    let v = v.strip_prefix("{ path=")?;
    let (path, v) = v.split_once(" ; argv[]=")?;
    let argv = v.split_once(" ; ignore_errors=").map_or(v, |(a, _)| a);
    Some((path, argv))
}

fn state(active: &str, sub: &str) -> String {
    match (active, sub) {
        ("active", "running") => "running",
        // it ended, and systemd counts it as on (a oneshot service)
        ("active", s) => s,
        ("activating", _) => "start_pending",
        ("deactivating", _) => "stop_pending",
        ("inactive", _) => "stopped",
        ("reloading", _) => "running",
        (a, _) => a,
    }
    .into()
}

fn parse(text: &str) -> Vec<Service> {
    let mut out = Vec::new();
    for block in text.split("\n\n") {
        let get = |k: &str| {
            block
                .lines()
                .find_map(|l| l.strip_prefix(k)?.strip_prefix('='))
                .filter(|v| !v.is_empty())
        };
        let Some(id) = get("Id") else { continue };
        let commands: Vec<(&str, &str)> = block
            .lines()
            .filter_map(|l| command(l.strip_prefix("ExecStart=")?))
            .collect();
        out.push(Service {
            name: id.into(),
            description: get("Description").filter(|d| *d != id).map(Into::into),
            service_type: get("Type").unwrap_or("unknown").into(),
            state: match get("LoadState") {
                Some("not-found") => "not_found".into(),
                _ => state(
                    get("ActiveState").unwrap_or("unknown"),
                    get("SubState").unwrap_or("unknown"),
                ),
            },
            start_type: get("UnitFileState").map(Into::into),
            pid: get("MainPID")
                .and_then(|p| p.parse().ok())
                .filter(|p| *p != 0),
            account: get("User").map(Into::into),
            command: (!commands.is_empty())
                .then(|| commands.iter().map(|c| c.1).collect::<Vec<_>>().join(" ; ")),
            image_path: commands.first().map(|c| c.0.into()),
            unit_file: get("FragmentPath").map(Into::into),
            drop_ins: get("DropInPaths")
                .unwrap_or_default()
                .split_whitespace()
                .map(Into::into)
                .collect(),
            ..Service::default()
        });
    }
    out
}

/// `Err(Ok(why))`: this host has none.
pub fn services(
    systemd: bool,
    files: &mut Files,
) -> Result<Taken<Service>, Result<String, String>> {
    if !systemd {
        return Err(Ok("systemd does not run here".into()));
    }
    let exe = find("systemctl").map_err(|e| match e {
        NotFound::Missing => Ok("systemctl is not on this host".into()),
        NotFound::Refused(w) => Err(w),
    })?;
    let mut t = Taken::default();
    let args = [
        "show",
        "--no-pager",
        "--all",
        "--type=service",
        "--property",
        PROPERTIES,
        "*",
    ];
    let b = output(&exe, &args, Duration::from_secs(60)).map_err(Err)?;
    t.rows = parse(&String::from_utf8_lossy(&b));
    for s in &mut t.rows {
        let Some(p) = s.image_path.clone().filter(|p| p.starts_with('/')) else {
            continue;
        };
        match files.host_file(&p, List::Service) {
            Ok(h) => s.image_sha256 = Some(h),
            Err(e) => {
                s.unread.insert("image_sha256".into(), e);
            }
        }
    }
    Ok(t)
}

/// What `fuzz.rs` gives random bytes to.
#[cfg(fuzzing)]
pub fn fuzz(b: &[u8]) {
    parse(&String::from_utf8_lossy(b));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_systemctl_prints() {
        let v = parse(
            "Type=notify\nExecStart={ path=/usr/sbin/sshd ; argv[]=/usr/sbin/sshd -D $SSHD_OPTS ; ignore_errors=no ; start_time=[n/a] ; stop_time=[n/a] ; pid=0 ; code=(null) ; status=0/0 }\nId=ssh.service\nDescription=OpenBSD Secure Shell server\nLoadState=loaded\nActiveState=active\nSubState=running\nUnitFileState=enabled\nMainPID=812\nUser=\nFragmentPath=/usr/lib/systemd/system/ssh.service\nDropInPaths=/etc/systemd/system/ssh.service.d/a.conf /run/x.conf\n\nType=oneshot\nExecStart={ path=/bin/a ; argv[]=/bin/a ; ignore_errors=no ; x }\nExecStart={ path=/bin/b ; argv[]=/bin/b ; c ; ignore_errors=yes ; x }\nId=once.service\nLoadState=loaded\nActiveState=active\nSubState=exited\nMainPID=0\nUser=ann\n\nId=no.service\nLoadState=not-found\nActiveState=inactive\nSubState=dead\n",
        );
        assert_eq!(v.len(), 3);
        assert_eq!((v[0].state.as_str(), v[0].pid), ("running", Some(812)));
        assert_eq!(
            v[0].command.as_deref(),
            Some("/usr/sbin/sshd -D $SSHD_OPTS")
        );
        assert_eq!(v[0].image_path.as_deref(), Some("/usr/sbin/sshd"));
        assert_eq!((v[0].drop_ins.len(), v[0].account.as_deref()), (2, None));
        assert_eq!((v[1].state.as_str(), v[1].pid), ("exited", None));
        assert_eq!(v[1].command.as_deref(), Some("/bin/a ; /bin/b ; c"));
        assert_eq!(v[1].account.as_deref(), Some("ann"));
        assert_eq!(v[2].state, "not_found");
        assert_eq!(state("inactive", "dead"), "stopped");
        assert_eq!(state("failed", "failed"), "failed");
        assert_eq!(state("activating", "auto-restart"), "start_pending");
    }
}
