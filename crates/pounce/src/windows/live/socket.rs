//! TCP and UDP sockets with their processes.

use std::net::{Ipv4Addr, Ipv6Addr};

use forensicat_core::live::{filetime_utc, utf16_text, Socket};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    GetExtendedTcpTable, GetExtendedUdpTable, GetOwnerModuleFromTcp6Entry,
    GetOwnerModuleFromTcpEntry, GetOwnerModuleFromUdp6Entry, GetOwnerModuleFromUdpEntry,
    MIB_TCP6ROW_OWNER_MODULE, MIB_TCPROW_OWNER_MODULE, MIB_UDP6ROW_OWNER_MODULE,
    MIB_UDPROW_OWNER_MODULE, TCPIP_OWNER_MODULE_BASIC_INFO, TCPIP_OWNER_MODULE_INFO_BASIC,
    TCP_TABLE_OWNER_MODULE_ALL, UDP_TABLE_OWNER_MODULE,
};

use super::process::Entry;
use super::sys::{error_text, pwstr, Buf};
use super::Taken;

const AF_INET: u32 = 2;
const AF_INET6: u32 = 23;
const ERROR_INSUFFICIENT_BUFFER: u32 = 122;

fn table(mut f: impl FnMut(*mut core::ffi::c_void, &mut u32) -> u32) -> Result<Buf, String> {
    let mut size = 64 << 10;
    for _ in 0..8 {
        let mut b = Buf::new(size);
        let mut n = b.len() as u32;
        match f(b.ptr(), &mut n) {
            0 => return Ok(b),
            ERROR_INSUFFICIENT_BUFFER => size = n as usize + (16 << 10),
            e => return Err(error_text(e)),
        }
    }
    Err("the table kept growing".into())
}

/// The rows of a table: a count, then the rows at their own alignment (8).
fn rows<T: Copy>(b: &Buf) -> Vec<T> {
    let n = b.at::<u32>(0).unwrap_or(0) as usize;
    (0..n)
        .map_while(|i| b.at::<T>(8 + i * std::mem::size_of::<T>()))
        .collect()
}

/// A port as these tables hold it: network byte order in the low half.
fn port(p: u32) -> u16 {
    u16::from_be(p as u16)
}

fn v4(a: u32) -> String {
    Ipv4Addr::from(a.to_ne_bytes()).to_string()
}

fn v6(a: [u8; 16], scope: u32) -> String {
    let ip = Ipv6Addr::from(a);
    if scope == 0 {
        ip.to_string()
    } else {
        format!("{ip}%{scope}")
    }
}

/// MIB_TCP_STATE in tcpmib.h.
fn state(s: u32) -> String {
    const NAMES: [&str; 12] = [
        "closed",
        "listen",
        "syn_sent",
        "syn_received",
        "established",
        "fin_wait_1",
        "fin_wait_2",
        "close_wait",
        "closing",
        "last_ack",
        "time_wait",
        "delete_tcb",
    ];
    match NAMES.get((s as usize).wrapping_sub(1)) {
        Some(n) => (*n).into(),
        None => format!("0x{s:x}"),
    }
}

/// The service or program Windows says opened the socket.
fn owner(s: &mut Socket, f: impl Fn(*mut core::ffi::c_void, &mut u32) -> u32) {
    const ERROR_NOT_FOUND: u32 = 1168;
    const ERROR_FILE_NOT_FOUND: u32 = 2;
    if s.pid.is_none() {
        return;
    }
    match table(f) {
        Ok(b) => {
            if let Some(i) = b.at::<TCPIP_OWNER_MODULE_BASIC_INFO>(0) {
                let n = unsafe { pwstr(i.pModuleName) };
                s.owner_module =
                    (!n.is_empty()).then(|| utf16_text(&n, "owner_module", &mut s.lossy));
            }
        }
        Err(e) if e == error_text(ERROR_NOT_FOUND) || e == error_text(ERROR_FILE_NOT_FOUND) => {}
        Err(e) => {
            s.unread.insert("owner_module".into(), e);
        }
    }
}

/// `all` is the process list read just before.
pub fn sockets(all: &[Entry]) -> Taken<Socket> {
    let mut t = Taken::default();
    let add = |mut s: Socket, pid: u32, created: i64| {
        s.created_utc = filetime_utc(created as u64);
        if pid != 0 {
            s.pid = Some(pid);
            match all.iter().find(|e| e.pid == pid) {
                Some(e) => {
                    s.process_name = Some(e.name.clone());
                    s.process_start_utc = filetime_utc(e.created);
                }
                None => {
                    s.unread.insert(
                        "process_name".into(),
                        "no process with this ID was in the list read just before".into(),
                    );
                }
            }
        }
        s
    };
    let mut problems = Vec::new();

    let tcp = |family| {
        table(move |p, n| unsafe {
            GetExtendedTcpTable(p, n, 0, family, TCP_TABLE_OWNER_MODULE_ALL, 0)
        })
    };
    let udp = |family| {
        table(move |p, n| unsafe {
            GetExtendedUdpTable(p, n, 0, family, UDP_TABLE_OWNER_MODULE, 0)
        })
    };
    // the four tables first, the slower owner lookups after
    let (t4, t6, u4, u6) = (tcp(AF_INET), tcp(AF_INET6), udp(AF_INET), udp(AF_INET6));

    match &t4 {
        Ok(b) => {
            for r in rows::<MIB_TCPROW_OWNER_MODULE>(b) {
                let s = Socket {
                    protocol: "tcp".into(),
                    family: "ipv4".into(),
                    local_address: v4(r.dwLocalAddr),
                    local_port: port(r.dwLocalPort),
                    ..Default::default()
                };
                let mut s = add(s, r.dwOwningPid, r.liCreateTimestamp);
                let st = state(r.dwState);
                if st != "listen" {
                    s.remote_address = Some(v4(r.dwRemoteAddr));
                    s.remote_port = Some(port(r.dwRemotePort));
                }
                s.state = Some(st);
                owner(&mut s, |p, n| unsafe {
                    GetOwnerModuleFromTcpEntry(&r, TCPIP_OWNER_MODULE_INFO_BASIC, p, n)
                });
                t.rows.push(s);
            }
        }
        Err(e) => problems.push(("tcp", "ipv4", e.clone())),
    }
    match &t6 {
        Ok(b) => {
            for r in rows::<MIB_TCP6ROW_OWNER_MODULE>(b) {
                let s = Socket {
                    protocol: "tcp".into(),
                    family: "ipv6".into(),
                    local_address: v6(r.ucLocalAddr, r.dwLocalScopeId),
                    local_port: port(r.dwLocalPort),
                    ..Default::default()
                };
                let mut s = add(s, r.dwOwningPid, r.liCreateTimestamp);
                let st = state(r.dwState);
                if st != "listen" {
                    s.remote_address = Some(v6(r.ucRemoteAddr, r.dwRemoteScopeId));
                    s.remote_port = Some(port(r.dwRemotePort));
                }
                s.state = Some(st);
                owner(&mut s, |p, n| unsafe {
                    GetOwnerModuleFromTcp6Entry(&r, TCPIP_OWNER_MODULE_INFO_BASIC, p, n)
                });
                t.rows.push(s);
            }
        }
        Err(e) => problems.push(("tcp", "ipv6", e.clone())),
    }
    match &u4 {
        Ok(b) => {
            for r in rows::<MIB_UDPROW_OWNER_MODULE>(b) {
                let s = Socket {
                    protocol: "udp".into(),
                    family: "ipv4".into(),
                    local_address: v4(r.dwLocalAddr),
                    local_port: port(r.dwLocalPort),
                    ..Default::default()
                };
                let mut s = add(s, r.dwOwningPid, r.liCreateTimestamp);
                owner(&mut s, |p, n| unsafe {
                    GetOwnerModuleFromUdpEntry(&r, TCPIP_OWNER_MODULE_INFO_BASIC, p, n)
                });
                t.rows.push(s);
            }
        }
        Err(e) => problems.push(("udp", "ipv4", e.clone())),
    }
    match &u6 {
        Ok(b) => {
            for r in rows::<MIB_UDP6ROW_OWNER_MODULE>(b) {
                let s = Socket {
                    protocol: "udp".into(),
                    family: "ipv6".into(),
                    local_address: v6(r.ucLocalAddr, r.dwLocalScopeId),
                    local_port: port(r.dwLocalPort),
                    ..Default::default()
                };
                let mut s = add(s, r.dwOwningPid, r.liCreateTimestamp);
                owner(&mut s, |p, n| unsafe {
                    GetOwnerModuleFromUdp6Entry(&r, TCPIP_OWNER_MODULE_INFO_BASIC, p, n)
                });
                t.rows.push(s);
            }
        }
        Err(e) => problems.push(("udp", "ipv6", e.clone())),
    }
    for (protocol, family, e) in problems {
        t.problem(
            serde_json::json!({"protocol": protocol, "family": family}),
            &e,
        );
    }
    t
}
