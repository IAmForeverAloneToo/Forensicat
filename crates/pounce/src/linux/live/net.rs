//! Sockets, from the tables in `/proc/<pid>/net`, one set for each network
//! namespace that has a process, and their owners, from what each process has
//! open.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{Ipv4Addr, Ipv6Addr};

use forensicat_core::live::{utf8_text, Account, Lossy, PacketSocket, Socket, UnixSocket};
use serde_json::json;

use super::process::{find_sockets, own_space, Pass};
use crate::linux::source::Ids;
use crate::live::Taken;

#[derive(Default)]
pub struct Sockets {
    pub inet: Taken<Socket>,
    pub unix: Taken<UnixSocket>,
    pub packet: Taken<PacketSocket>,
}

/// An address as the tables have it: 32-bit words in the machine's own byte
/// order, in hexadecimal, a colon, and the port.
fn address(s: &str) -> Option<(String, u16, bool)> {
    let (a, port) = s.split_once(':')?;
    let port = u16::from_str_radix(port, 16).ok()?;
    let word = |i: usize| -> Option<[u8; 4]> {
        Some(
            u32::from_str_radix(a.get(i * 8..i * 8 + 8)?, 16)
                .ok()?
                .to_ne_bytes(),
        )
    };
    match a.len() {
        8 => {
            let ip = Ipv4Addr::from(word(0)?);
            Some((ip.to_string(), port, ip.is_unspecified() && port == 0))
        }
        32 => {
            let mut b = [0u8; 16];
            for i in 0..4 {
                b[i * 4..i * 4 + 4].copy_from_slice(&word(i)?);
            }
            let ip = Ipv6Addr::from(b);
            Some((ip.to_string(), port, ip.is_unspecified() && port == 0))
        }
        _ => None,
    }
}

/// The kernel's include/net/tcp_states.h.
fn tcp_state(s: &str) -> String {
    match s {
        "01" => "established",
        "02" => "syn_sent",
        "03" | "0C" => "syn_received",
        "04" => "fin_wait_1",
        "05" => "fin_wait_2",
        "06" => "time_wait",
        "07" => "closed",
        "08" => "close_wait",
        "09" => "last_ack",
        "0A" => "listen",
        "0B" => "closing",
        s => s,
    }
    .into()
}

/// One line of `tcp`, `udp6`, `raw` and so on: the socket and its owner's ID.
fn inet_line(l: &str, protocol: &str, family: &str) -> Option<(Socket, u32)> {
    let f: Vec<&str> = l.split_ascii_whitespace().collect();
    let (local, local_port, _) = address(f.get(1)?)?;
    let (remote, remote_port, none) = address(f.get(2)?)?;
    let tcp = protocol == "tcp";
    let raw = protocol == "raw";
    let inode: u64 = f.get(9)?.parse().ok()?;
    let s = Socket {
        protocol: protocol.into(),
        family: family.into(),
        local_address: local,
        // a raw socket has no port: the table has its protocol there
        local_port: if raw { 0 } else { local_port },
        ip_protocol: if raw {
            local_port.try_into().ok()
        } else {
            None
        },
        remote_address: (!none).then_some(remote),
        remote_port: (!none && !raw).then_some(remote_port),
        state: tcp.then(|| tcp_state(f[3])),
        inode: (inode != 0).then_some(inode),
        ..Socket::default()
    };
    Some((s, f.get(7)?.parse().ok()?))
}

fn unix_line(l: &[u8]) -> Option<UnixSocket> {
    // Num: RefCount Protocol Flags Type St Inode Path
    let mut rest = l;
    let mut f = Vec::new();
    while f.len() < 7 {
        let a = rest.iter().position(|c| *c != b' ')?;
        let z = rest[a..]
            .iter()
            .position(|c| *c == b' ')
            .map_or(rest.len(), |i| a + i);
        f.push(std::str::from_utf8(&rest[a..z]).ok()?);
        rest = &rest[z..];
    }
    /// `__SO_ACCEPTCON` of include/linux/net.h: it listens.
    const LISTENS: u32 = 1 << 16;
    let flags = u32::from_str_radix(f[3], 16).ok()?;
    let mut lossy = Lossy::new();
    Some(UnixSocket {
        socket_type: match f[4] {
            "0001" => "stream",
            "0002" => "datagram",
            "0005" => "seqpacket",
            t => t,
        }
        .into(),
        state: match f[5] {
            _ if flags & LISTENS != 0 => "listen",
            "01" => "unconnected",
            "02" => "connecting",
            "03" => "connected",
            "04" => "disconnecting",
            s => s,
        }
        .into(),
        inode: f[6].parse().ok()?,
        path: rest
            .strip_prefix(b" ")
            .filter(|p| !p.is_empty())
            .map(|p| utf8_text(p, "path", &mut lossy)),
        lossy,
        ..UnixSocket::default()
    })
}

fn packet_line(l: &str, names: &BTreeMap<u32, String>) -> Option<(PacketSocket, u32)> {
    // sk RefCnt Type Proto Iface R Rmem User Inode
    let f: Vec<&str> = l.split_ascii_whitespace().collect();
    let interface: u32 = f.get(4)?.parse().ok()?;
    let s = PacketSocket {
        socket_type: match *f.get(2)? {
            "3" => "raw",
            "2" => "datagram",
            t => t,
        }
        .into(),
        protocol: format!("0x{}", f.get(3)?),
        interface: (interface != 0).then(|| {
            names
                .get(&interface)
                .cloned()
                .unwrap_or_else(|| interface.to_string())
        }),
        inode: f.get(8)?.parse().ok()?,
        ..PacketSocket::default()
    };
    Some((s, f.get(7)?.parse().ok()?))
}

/// Interface numbers and names, as the multicast tables of a namespace have
/// them.
fn interfaces(read: &dyn Fn(&str) -> Option<Vec<u8>>) -> BTreeMap<u32, String> {
    let mut m = BTreeMap::new();
    for t in ["dev_mcast", "igmp"] {
        let b = read(t).unwrap_or_default();
        for l in String::from_utf8_lossy(&b).lines() {
            let mut f = l.split_ascii_whitespace();
            if let (Some(Ok(i)), Some(n), false) = (
                f.next().map(str::parse::<u32>),
                f.next(),
                l.starts_with('\t'),
            ) {
                m.entry(i)
                    .or_insert_with(|| n.trim_end_matches(':').to_string());
            }
        }
    }
    m
}

const TABLES: [(&str, &str, &str); 10] = [
    ("tcp", "tcp", "ipv4"),
    ("tcp6", "tcp", "ipv6"),
    ("udp", "udp", "ipv4"),
    ("udp6", "udp", "ipv6"),
    ("udplite", "udplite", "ipv4"),
    ("udplite6", "udplite", "ipv6"),
    ("raw", "raw", "ipv4"),
    ("raw6", "raw", "ipv6"),
    ("icmp", "icmp", "ipv4"),
    ("icmp6", "icmp", "ipv6"),
];

/// Every socket of every network namespace a process is in.
pub fn sockets(p: &mut Pass, ids: &Ids) -> Sockets {
    let mut s = Sockets::default();
    let own = own_space("net");
    // namespace to its processes; pounce's own first, read as its own
    let mut spaces: BTreeMap<Option<u64>, Vec<String>> = BTreeMap::new();
    spaces.insert(None, vec!["self".into()]);
    for (pid, k) in &p.known {
        if let Some(n) = k.net.filter(|n| Some(*n) != own) {
            let v = spaces.entry(Some(n)).or_default();
            if v.len() < 8 {
                v.push(pid.to_string());
            }
        }
    }
    for (space, pids) in spaces {
        let read = |t: &str| {
            pids.iter()
                .find_map(|p| std::fs::read(format!("/proc/{p}/net/{t}")).ok())
        };
        // every namespace has this table, so its absence means no access
        if read("unix").is_none() && read("tcp").is_none() {
            let about = match space {
                Some(n) => json!({ "network_namespace": n }),
                None => json!({}),
            };
            s.inet
                .problem(about, "the tables of this network namespace were not read");
            continue;
        }
        let number = space.or(own);
        let account = |uid: u32| Account {
            uid: Some(uid),
            name: ids.users.get(&uid).filter(|_| space.is_none()).cloned(),
            sid: None,
        };
        for (table, protocol, family) in TABLES {
            let b = read(table).unwrap_or_default();
            for l in String::from_utf8_lossy(&b).lines().skip(1) {
                if let Some((mut x, uid)) = inet_line(l, protocol, family) {
                    x.user = x.inode.map(|_| account(uid));
                    x.network_namespace = number;
                    s.inet.rows.push(x);
                }
            }
        }
        for l in read("unix")
            .unwrap_or_default()
            .split(|c| *c == b'\n')
            .skip(1)
        {
            if let Some(mut x) = unix_line(l) {
                x.network_namespace = number;
                s.unix.rows.push(x);
            }
        }
        let names = interfaces(&read);
        let b = read("packet").unwrap_or_default();
        for l in String::from_utf8_lossy(&b).lines().skip(1) {
            if let Some((mut x, uid)) = packet_line(l, &names) {
                x.user = Some(account(uid));
                x.network_namespace = number;
                s.packet.rows.push(x);
            }
        }
    }
    // a socket opened after its process was read has no owner yet
    let missing: BTreeSet<u64> = s
        .inet
        .rows
        .iter()
        .filter_map(|x| x.inode)
        .chain(s.unix.rows.iter().map(|x| x.inode))
        .chain(s.packet.rows.iter().map(|x| x.inode))
        .filter(|i| *i != 0 && !p.sockets.contains_key(i))
        .collect();
    if !missing.is_empty() {
        find_sockets(p, &missing);
    }
    s
}

/// Fill in who holds each socket.
pub fn owners(p: &Pass, s: &mut Sockets) {
    macro_rules! own {
        ($rows:expr, $inode:expr) => {
            for x in $rows {
                let Some(i) = $inode(x) else { continue };
                match p.sockets.get(&i).and_then(|v| v.split_first()) {
                    Some((first, rest)) => {
                        x.pid = Some(*first);
                        if let Some(k) = p.known.get(first) {
                            x.process_name = Some(k.name.clone());
                            x.process_start_utc = k.start_utc.clone();
                        }
                        x.other_pids = rest.to_vec();
                    }
                    None if p.unseen > 0 => {
                        x.unread.insert(
                            "pid".into(),
                            "not held by any process whose open files could be read".into(),
                        );
                    }
                    None => {}
                }
            }
        };
    }
    own!(&mut s.inet.rows, |x: &Socket| x.inode);
    own!(&mut s.unix.rows, |x: &UnixSocket| Some(x.inode));
    own!(&mut s.packet.rows, |x: &PacketSocket| Some(x.inode));
}

/// What `fuzz.rs` gives random bytes to.
#[cfg(fuzzing)]
pub fn fuzz(b: &[u8]) {
    for l in b.split(|c| *c == b'\n') {
        let t = String::from_utf8_lossy(l);
        inet_line(&t, "tcp", "ipv6");
        unix_line(l);
        packet_line(&t, &BTreeMap::new());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lines_of_the_tables() {
        // written by a little-endian kernel
        #[cfg(target_endian = "little")]
        {
            let (s, uid) = inet_line(
                "   0: 0100007F:1F90 0200000A:C350 01 00000000:00000000 00:00000000 00000000  1000        0 34567 1 0000000000000000 20 4 30 10 -1",
                "tcp", "ipv4",
            )
            .unwrap();
            assert_eq!(
                (s.local_address.as_str(), s.local_port),
                ("127.0.0.1", 8080)
            );
            assert_eq!(
                (s.remote_address.as_deref(), s.remote_port),
                (Some("10.0.0.2"), Some(50000))
            );
            assert_eq!(
                (s.state.as_deref(), s.inode, uid),
                (Some("established"), Some(34567), 1000)
            );
            let (s, _) = inet_line(
                "   0: 00000000000000000000000001000000:0016 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 99 1 0 100 0 0 10 0",
                "tcp", "ipv6",
            )
            .unwrap();
            assert_eq!((s.local_address.as_str(), s.local_port), ("::1", 22));
            assert_eq!((s.remote_address, s.remote_port), (None, None));
            assert_eq!(s.state.as_deref(), Some("listen"));
            let (s, _) = inet_line(
                "    1: 00000000:0001 00000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 55 2 0 0",
                "raw", "ipv4",
            )
            .unwrap();
            assert_eq!((s.local_port, s.ip_protocol, s.state), (0, Some(1), None));
        }
        assert!(inet_line("nonsense", "tcp", "ipv4").is_none());
    }

    #[test]
    fn unix_and_packet_lines() {
        let u =
            unix_line(b"0000000000000000: 00000002 00000000 00010000 0001 01 21212 /run/a b.sock")
                .unwrap();
        assert_eq!(
            (u.state.as_str(), u.socket_type.as_str(), u.inode),
            ("listen", "stream", 21212)
        );
        assert_eq!(u.path.as_deref(), Some("/run/a b.sock"));
        let u = unix_line(b"0000000000000000: 00000003 00000000 00000000 0002 03 7").unwrap();
        assert_eq!((u.state.as_str(), u.path), ("connected", None));
        let u = unix_line(b"0: 2 0 0 0001 01 8 @\xffx").unwrap();
        assert_eq!(u.lossy["path"], "40ff78");
        let names = BTreeMap::from([(2, "eth0".to_string())]);
        let (p, uid) = packet_line(
            "0000000000000000 3      3    0003   2     1 0      0      4242",
            &names,
        )
        .unwrap();
        assert_eq!(
            (p.protocol.as_str(), p.socket_type.as_str()),
            ("0x0003", "raw")
        );
        assert_eq!(
            (p.interface.as_deref(), p.inode, uid),
            (Some("eth0"), 4242, 0)
        );
    }
}
