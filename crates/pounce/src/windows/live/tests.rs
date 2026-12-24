//! The readers on the machine the tests run on, with things the tests make.

use forensicat_core::live::{Item, List, ParentStatus, Reader};
use sha2::{Digest, Sha256};

use super::process;
use super::sys::{device_map, Accounts};
use super::{cim, files::Files, service, socket};
use crate::engine::{LiveData, LiveOutcome};

#[test]
fn a_child_process_with_its_command_line() {
    let exe = r"C:\Windows\System32\cmd.exe";
    let mut child = std::process::Command::new(exe)
        .args(["/c", "pause", "né-planted"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let list = process::list().unwrap();
    let devices = device_map();
    let t = process::details(&list, &devices, &mut Accounts::default());
    let p = t.rows.iter().find(|p| p.pid == child.id()).cloned();
    drop(child.stdin.take());
    child.wait().unwrap();
    let p = p.expect("the child is in the list");
    assert!(p.unread.is_empty(), "{:?}", p.unread);
    assert_eq!(p.name, "cmd.exe");
    assert!(p.image_path.unwrap().eq_ignore_ascii_case(exe));
    assert!(p.command_line.unwrap().ends_with("/c pause né-planted"));
    let parent = p.parent.unwrap();
    assert_eq!(parent.pid, std::process::id());
    assert_eq!(parent.status, ParentStatus::Running);
    assert!(p.user.unwrap().sid.unwrap().starts_with("S-1-5-"));
}

#[test]
fn a_process_that_ended_is_said_to_have() {
    let mut child = std::process::Command::new(r"C:\Windows\System32\cmd.exe")
        .args(["/c", "pause"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let list = process::list().unwrap();
    let pid = child.id();
    child.kill().unwrap();
    child.wait().unwrap();
    drop(child); // the last handle, so the ID is free
    std::thread::sleep(std::time::Duration::from_millis(500));
    let t = process::details(&list, &device_map(), &mut Accounts::default());
    let p = t.rows.iter().find(|p| p.pid == pid).unwrap();
    assert_eq!(p.name, "cmd.exe");
    assert!(p.command_line.is_none());
    assert!(p.unread["command_line"].contains("ended"), "{:?}", p.unread);
}

#[test]
fn a_listening_socket_with_its_process() {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let u = std::net::UdpSocket::bind("[::1]:0").unwrap();
    let t = socket::sockets(&process::list().unwrap());
    let find = |proto: &str, a: &str, port| {
        t.rows
            .iter()
            .find(|s| s.protocol == proto && s.local_address == a && s.local_port == port)
            .unwrap_or_else(|| panic!("{proto} {a} {port}"))
    };
    let s = find("tcp", "127.0.0.1", l.local_addr().unwrap().port());
    assert_eq!(s.pid, Some(std::process::id()));
    assert_eq!(s.state.as_deref(), Some("listen"));
    assert!(s.remote_address.is_none() && s.process_name.is_some());
    let s = find("udp", "::1", u.local_addr().unwrap().port());
    assert_eq!(s.pid, Some(std::process::id()));
    assert!(s.state.is_none());
}

#[test]
fn own_modules_and_files() {
    let list: Vec<_> = process::list()
        .unwrap()
        .into_iter()
        .filter(|e| e.pid == std::process::id())
        .collect();
    let t = process::modules(&list, &device_map());
    assert!(t.problems.is_empty(), "{:?}", t.problems);
    let exe = std::env::current_exe().unwrap();
    let exe = crate::windows::strip_verbatim(exe);
    let m = t
        .rows
        .iter()
        .find(|m| m.path.eq_ignore_ascii_case(&exe.to_string_lossy()))
        .expect("this program is one of its modules");
    let want: String = Sha256::digest(std::fs::read(&exe).unwrap())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let mut f = Files::default();
    assert_eq!(f.sha256(&m.path, List::Module).unwrap(), want);
    // not opened: another machine, a folder, nothing there
    for (p, why) in [
        (r"\\server\share\a.exe", "network share"),
        (r"C:\Windows", "a folder"),
        (r"C:\no such file", "error 2"),
    ] {
        let e = f.sha256(p, List::Process).unwrap_err();
        assert!(e.contains(why), "{p}: {e}");
    }
}

#[test]
fn services_and_drivers() {
    let mut f = Files::default();
    let t = service::services(&device_map(), &mut f).unwrap();
    let s = t
        .rows
        .iter()
        .find(|s| s.name.eq_ignore_ascii_case("EventLog"))
        .unwrap();
    assert!(s
        .image_path
        .as_ref()
        .unwrap()
        .to_lowercase()
        .ends_with(r"\system32\svchost.exe"));
    assert!(s
        .service_dll
        .as_ref()
        .unwrap()
        .to_lowercase()
        .ends_with(r"\wevtsvc.dll"));
    assert!(s.image_sha256.is_some() && s.service_dll_sha256.is_some());
    assert!(t.rows.iter().any(|s| s.service_type == "kernel_driver"));
}

/// A WMI provider that hangs: what came before it is kept, the rest is said
/// to be missing, and the run goes on.
#[test]
fn a_query_that_hangs_is_given_up() {
    let (kept, cut) = cim::hang_for_test();
    assert_eq!(kept, 1);
    assert!(cut.unwrap().contains("did not answer for the slow class"));
}

/// Every list, written and read back.
const LINUX_ONLY: [List; 5] = [
    List::OpenFile,
    List::UnixSocket,
    List::PacketSocket,
    List::BpfProgram,
    List::Container,
];

#[test]
fn every_list_is_readable() {
    let dir = std::env::temp_dir().join(format!("pounce-live-{}.log", std::process::id()));
    let _ = std::fs::remove_file(&dir);
    let mut log = crate::log::Log::create(&dir).unwrap();
    let mut live = super::Live::capture(&List::ALL.iter().copied().collect(), true, &mut log);
    for &l in List::ALL {
        match live.list(l) {
            Ok(LiveOutcome::File(f)) => {
                let mut r = Reader::new(&f.bytes[..]).unwrap();
                assert_eq!(r.header().list, l);
                let mut n = 0;
                while let Some(i) = r.next_item() {
                    let i = i.unwrap();
                    n += u64::from(matches!(i, Item::Record(_)));
                }
                assert_eq!(n, f.records, "{l:?}");
                assert_eq!(r.end().map(|e| e.records), Some(n));
            }
            Ok(LiveOutcome::Absent(why)) if LINUX_ONLY.contains(&l) => {
                assert_eq!(why, "a list of Linux hosts")
            }
            Ok(LiveOutcome::Absent(why)) => assert_eq!(l, List::Defender, "{why}"),
            // these two need an administrator
            Err(e) => assert!(
                matches!(l, List::ShadowCopy | List::KernelModule),
                "{l:?}: {e}"
            ),
        }
    }
    drop(log);
    let _ = std::fs::remove_file(dir);
}
