//! systemd journals built object by object: every format variant, values of
//! every kind, damage of every kind and hostile files. Real journals are
//! tested in tests/journal_samples.rs and compared with journalctl and Plaso
//! in .github/workflows/journal.yml.

mod common;
use common::*;
use forensicat::journal::hash::{jenkins64, siphash24};
use serde_json::{json, Value};
use std::fs;
use std::path::Path;

const T0: u64 = 1_662_000_000_123_456; // 2022-09-01T02:40:00.123456Z
const FILE_ID: [u8; 16] = *b"file-id-16-bytes";
const BOOT: [u8; 16] = [0xAB; 16];

#[derive(Clone, Copy, Default)]
struct Format {
    compact: bool,
    keyed: bool,
    boottime: bool,
    /// 1 XZ, 2 LZ4, 4 Zstandard for values over 100 bytes
    codec: u8,
}

struct Builder {
    f: Format,
    b: Vec<u8>,
    entries: Vec<u64>,
}

/// One LZ4 block that only copies its input: a run of literals.
fn lz4_literals(p: &[u8]) -> Vec<u8> {
    let mut v = (p.len() as u64).to_le_bytes().to_vec();
    assert!(p.len() >= 15);
    v.push(0xF0);
    let mut n = p.len() - 15;
    while n >= 255 {
        v.push(255);
        n -= 255;
    }
    v.push(n as u8);
    v.extend(p);
    v
}

impl Builder {
    fn new(f: Format) -> Builder {
        let mut b = vec![0u8; 272];
        b[..8].copy_from_slice(b"LPKSHHRH");
        b[8] = u8::from(f.boottime) << 3;
        b[12] = f.codec.min(3)
            | u8::from(f.keyed) << 2
            | u8::from(f.codec == 4) << 3
            | u8::from(f.compact) << 4;
        if f.codec == 4 {
            b[12] &= !3;
        }
        b[24..40].copy_from_slice(&FILE_ID);
        b[40..56].copy_from_slice(&[0xCD; 16]);
        b[72..88].copy_from_slice(&[0xEF; 16]);
        b[88..96].copy_from_slice(&272u64.to_le_bytes());
        Builder {
            f,
            b,
            entries: Vec::new(),
        }
    }

    fn object(&mut self, kind: u8, flags: u8, body: &[u8]) -> u64 {
        self.b.resize(self.b.len().next_multiple_of(8), 0);
        let at = self.b.len() as u64;
        self.b.extend([kind, flags, 0, 0, 0, 0, 0, 0]);
        self.b.extend((body.len() as u64 + 16).to_le_bytes());
        self.b.extend(body);
        at
    }

    fn hash(&self, p: &[u8]) -> u64 {
        if self.f.keyed {
            siphash24(p, &FILE_ID)
        } else {
            jenkins64(p)
        }
    }

    fn data(&mut self, p: &[u8]) -> u64 {
        let mut body = self.hash(p).to_le_bytes().to_vec();
        body.resize(if self.f.compact { 56 } else { 48 }, 0);
        let codec = if p.len() > 100 { self.f.codec } else { 0 };
        match codec {
            0 => body.extend(p),
            1 => {
                let mut x = liblzma::read::XzEncoder::new(p, 1);
                std::io::copy(&mut x, &mut body).unwrap();
            }
            2 => body.extend(lz4_literals(p)),
            _ => body.extend(zstd::encode_all(p, 1).unwrap()),
        }
        self.object(1, codec, &body)
    }

    fn item(&self, offset: u64) -> Vec<u8> {
        if self.f.compact {
            (offset as u32).to_le_bytes().to_vec()
        } else {
            offset.to_le_bytes().to_vec()
        }
    }

    /// An entry `n` seconds after the first one, with fields given as bytes.
    fn entry(&mut self, n: u64, fields: &[&[u8]]) -> u64 {
        let at: Vec<u64> = fields.iter().map(|p| self.data(p)).collect();
        let xor = fields.iter().fold(0, |a, p| a ^ jenkins64(p));
        self.entry_of(n, &at, xor)
    }

    fn entry_of(&mut self, n: u64, data: &[u64], xor: u64) -> u64 {
        let mut body = (n + 1).to_le_bytes().to_vec();
        body.extend((T0 + n * 1_000_000).to_le_bytes());
        body.extend((5_000_000 + n).to_le_bytes());
        body.extend(BOOT);
        body.extend(xor.to_le_bytes());
        for d in data {
            body.extend(self.item(*d));
            if !self.f.compact {
                body.extend([0; 8]);
            }
        }
        let at = self.object(3, 0, &body);
        self.entries.push(at);
        at
    }

    /// Writes the entry arrays (three entries each) and the header.
    fn finish(mut self) -> Vec<u8> {
        let entries = self.entries.clone();
        let mut previous = None;
        for (i, chunk) in entries.chunks(3).enumerate() {
            let mut body = vec![0u8; 8];
            for i in 0..3 {
                body.extend(self.item(chunk.get(i).copied().unwrap_or(0)));
            }
            let at = self.object(6, 0, &body);
            let link = previous.map_or(176, |p: usize| p + 16);
            self.b[link..link + 8].copy_from_slice(&at.to_le_bytes());
            previous = Some(at as usize);
            let _ = i;
        }
        self.b.resize(self.b.len().next_multiple_of(8), 0);
        let arena = self.b.len() as u64 - 272;
        self.b[96..104].copy_from_slice(&arena.to_le_bytes());
        self.b[152..160].copy_from_slice(&(entries.len() as u64).to_le_bytes());
        // space journald has allocated and not used yet
        self.b.resize(self.b.len() + 4096, 0);
        self.b
    }
}

/// Seven entries with one field in common.
fn seven(f: Format) -> Builder {
    let mut b = Builder::new(f);
    for i in 0..7u64 {
        let m = format!("MESSAGE=message {i}");
        b.entry(i, &[m.as_bytes(), b"_HOSTNAME=testhost", b"PRIORITY=6"]);
    }
    b
}

struct Read {
    exit: i32,
    file: Value,
    events: Vec<Value>,
    errors: Vec<Value>,
}

impl Read {
    fn codes(&self) -> Vec<&str> {
        let mut v: Vec<&str> = self
            .errors
            .iter()
            .map(|e| e["code"].as_str().unwrap())
            .collect();
        v.sort_unstable();
        v
    }
    fn messages(&self) -> Vec<String> {
        self.events
            .iter()
            .map(|e| {
                let f = &e["systemd_journal"]["fields"]["MESSAGE"];
                f.as_str().unwrap_or("-").to_string()
            })
            .collect()
    }
}

fn read_as(test: &str, name: &str, bytes: &[u8]) -> Read {
    let base = tmp(&format!("journal-{test}"));
    let (input, out) = (base.join("in"), base.join("out"));
    let path = input.join(name);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(&path, bytes).unwrap();
    let o = run(&input, &out, &[]);
    let m = manifest(&out);
    assert_eq!(m["status"], "complete", "{m:#}");
    let r = Read {
        exit: code(&o),
        file: m["files"][0].clone(),
        events: lines(&out.join("timeline.jsonl")),
        errors: lines(&out.join("errors.jsonl")),
    };
    assert_eq!(fs::read(&path).unwrap(), bytes, "input changed");
    let _ = fs::remove_dir_all(Path::new(&base));
    r
}

fn read(test: &str, bytes: &[u8]) -> Read {
    read_as(test, "system.journal", bytes)
}

const FORMATS: [Format; 7] = {
    let r = Format {
        compact: false,
        keyed: false,
        boottime: false,
        codec: 0,
    };
    [
        r,
        Format { codec: 1, ..r },
        Format { codec: 2, ..r },
        Format {
            keyed: true,
            codec: 4,
            ..r
        },
        Format {
            keyed: true,
            compact: true,
            codec: 4,
            ..r
        },
        Format {
            keyed: true,
            compact: true,
            codec: 2,
            ..r
        },
        Format {
            keyed: true,
            compact: true,
            boottime: true,
            codec: 4,
        },
    ]
};

#[test]
fn every_format_gives_the_same_entries() {
    let long = "MESSAGE=".to_string() + &"long text ".repeat(100);
    for (i, f) in FORMATS.into_iter().enumerate() {
        let mut b = seven(f);
        b.entry(7, &[long.as_bytes(), b"_HOSTNAME=testhost"]);
        let r = read(&format!("format{i}"), &b.finish());
        assert_eq!(r.exit, 0, "format {i}: {:?}", r.errors);
        assert_eq!(r.file["artifact"], "systemd_journal");
        assert_eq!(r.file["disposition"], "parsed_with_events");
        assert_eq!(r.events.len(), 8);
        let e = &r.events[2];
        assert_eq!(e["time"]["value"], "2022-09-01T02:40:02.1234560Z");
        let p = &e["systemd_journal"];
        assert_eq!(p["seqnum"], 3);
        assert_eq!(p["realtime_us"], T0 + 2_000_000);
        assert_eq!(p["monotonic_us"], 5_000_002);
        assert_eq!(p["boot_id"], "ab".repeat(16));
        assert_eq!(p["linked"], true);
        assert_eq!(p.get("boottime_us").is_some(), f.boottime);
        assert_eq!(
            p["fields"],
            json!({"MESSAGE": "message 2", "_HOSTNAME": "testhost", "PRIORITY": "6"})
        );
        assert_eq!(r.messages()[7], &long[8..]);
        let j = &r.file["details"]["journal"];
        assert_eq!(j["entries"], 8);
        assert_eq!(j["field_hashes"]["mismatch"], 0);
        assert_eq!(j["entry_hashes"], json!({"checked": 8, "mismatch": 0}));
        let codec = ["none", "xz", "lz4", "", "zstd"][f.codec as usize];
        assert_ne!(j["fields_by_compression"][codec], 0);
        assert!(j["fields_by_compression"][codec].is_u64());
        assert_eq!(j["boots"][0]["entries"], 8);
        assert_eq!(j["machine_id"], "cd".repeat(16));
    }
}

#[test]
fn values_of_every_kind_are_kept() {
    let big = [b"BIG=".as_slice(), &[b'v'; 70_000]].concat();
    let binary: Vec<u8> = b"BINARY=".iter().copied().chain(0..=255).collect();
    let (a, b2, same) = (b"TAG=one".as_slice(), b"TAG=two".as_slice(), b"SAME=x");
    let source = format!("_SOURCE_REALTIME_TIMESTAMP={}", T0 - 40);
    let mut b = Builder::new(FORMATS[4]);
    let f: Vec<&[u8]> = vec![
        b"MESSAGE=caf\xe9",
        &big,
        &binary,
        a,
        b2,
        b"EMPTY=",
        b"EQUALS=a=b=c",
        b"LINES=one\ntwo\n",
        source.as_bytes(),
    ];
    let at: Vec<u64> = f.iter().map(|p| b.data(p)).collect();
    let same_at = b.data(same);
    // journald hashes a field given twice twice and stores it once
    let xor = f.iter().fold(0, |x, p| x ^ jenkins64(p));
    b.entry_of(0, &[at.clone(), vec![same_at]].concat(), xor);
    let r = read("values", &b.finish());
    assert_eq!(r.exit, 0, "{:?}", r.errors);
    let p = &r.events[0]["systemd_journal"];
    let f = &p["fields"];
    assert_eq!(
        f["MESSAGE"],
        json!({"escaped": "caf\\xe9", "hex": "636166e9", "size": 4})
    );
    assert_eq!(f["BIG"]["text"], "v".repeat(65536));
    assert_eq!(f["BIG"]["truncated"], true);
    assert_eq!(f["BIG"]["size"], 70_000);
    assert_eq!(f["BIG"]["sha256"].as_str().unwrap().len(), 64);
    assert_eq!(f["BINARY"]["size"], 256);
    assert!(f["BINARY"].get("escaped").is_none());
    assert_eq!(f["TAG"], json!(["one", "two"]));
    assert_eq!(f["SAME"], "x");
    assert_eq!(f["EMPTY"], "");
    assert_eq!(f["EQUALS"], "a=b=c");
    assert_eq!(f["LINES"], "one\ntwo\n");
    assert_eq!(p["source_time"], "2022-09-01T02:40:00.1234160Z");
}

#[test]
fn a_value_too_large_to_hold_is_streamed() {
    let big = [b"COREDUMP=".as_slice(), &vec![7u8; 65 << 20]].concat();
    let mut b = Builder::new(FORMATS[3]);
    b.entry(0, &[b"MESSAGE=dumped", &big]);
    let r = read("streamed", &b.finish());
    assert_eq!(r.exit, 0, "{:?}", r.errors);
    let v = &r.events[0]["systemd_journal"]["fields"]["COREDUMP"];
    assert_eq!(v["size"], 65 << 20);
    use sha2::{Digest, Sha256};
    let sha: String = Sha256::digest(&big[9..])
        .iter()
        .map(|x| format!("{x:02x}"))
        .collect();
    assert_eq!(v["sha256"], sha);
    let h = &r.file["details"]["journal"]["field_hashes"];
    assert_eq!(*h, json!({"match": 1, "mismatch": 0, "not_checked": 1}));
}

#[test]
fn unclosed_and_growing_files() {
    // online: open when it was copied. One entry written, not yet linked.
    let mut b = seven(FORMATS[4]);
    b.b[16] = 1;
    let late = b.entry(7, &[b"MESSAGE=written, not linked"]);
    b.entries.pop();
    let r = read("online", &b.finish());
    assert_eq!(r.exit, 0);
    assert_eq!(r.events.len(), 8);
    assert_eq!(r.codes(), ["journal.entries_recovered"]);
    let e = &r.events[7]["systemd_journal"];
    assert_eq!(e["linked"], false);
    assert_eq!(e["fields"]["MESSAGE"], "written, not linked");
    assert_eq!(r.events[7]["locator"]["file_offset"], late);
    let j = &r.file["details"]["journal"];
    assert_eq!(j["state"], "online");
    assert_eq!(
        (&j["entries"], &j["entries_recovered"]),
        (&json!(7), &json!(1))
    );

    // linked, but the header does not count it yet
    let mut b = seven(FORMATS[0]).finish();
    b[152] = 6;
    let r = read("uncounted", &b);
    assert_eq!((r.exit, r.events.len()), (0, 7));
    assert_eq!(r.codes(), ["journal.entry_count"]);
    assert_eq!(r.errors[0]["severity"], "warning");

    // no entries at all
    let r = read("no-entries", &Builder::new(FORMATS[4]).finish());
    assert_eq!((r.exit, r.events.len()), (0, 0));
    assert_eq!(r.file["disposition"], "parsed_no_events");
}

#[test]
fn truncated_files_keep_what_is_left() {
    let whole = seven(FORMATS[0]);
    let cut_at = whole.entries[4] as usize + 10;
    let bytes = whole.finish();
    // the entry arrays are at the end, so the chain is gone too
    let r = read("cut", &bytes[..cut_at]);
    assert_eq!(r.exit, 3);
    assert_eq!(r.file["disposition"], "partial");
    assert_eq!(
        r.messages(),
        (0..4).map(|i| format!("message {i}")).collect::<Vec<_>>()
    );
    assert!(r.codes().contains(&"journal.truncated"));
    assert!(r.codes().contains(&"journal.entries_recovered"));
    assert!(r.codes().contains(&"journal.unreferenced_fields"));
    // at every length: no crash, never an entry that was not there
    for n in (0..bytes.len() - 4096).step_by(173) {
        let r = read("cut-n", &bytes[..n]);
        assert_eq!(r.exit, 3, "{n}");
        for (i, m) in r.messages().iter().enumerate() {
            assert!(*m == format!("message {i}") || m == "-", "{n}: {m}");
        }
    }
}

#[test]
fn changed_bytes_are_noticed() {
    let at_of = |b: &[u8], what: &[u8]| b.windows(what.len()).position(|w| w == what).unwrap();
    for (i, f) in FORMATS.into_iter().enumerate() {
        let clean = seven(f).finish();
        // a word of a message
        let mut b = clean.clone();
        let at = at_of(&b, b"message 3");
        b[at..at + 9].copy_from_slice(b"massage 3");
        let r = read(&format!("changed{i}"), &b);
        assert_eq!((r.exit, r.events.len()), (3, 7));
        assert_eq!(r.codes(), ["journal.field_hash_mismatch"]);
        assert_eq!(r.messages()[3], "massage 3");
        assert_eq!(r.events[3]["notes"].as_array().unwrap().len(), 1);
        assert!(r.events[2].get("notes").is_none_or(|n| n == &json!([])));
        // the word and its hash: the entry's own hash gives it away
        let head = at - 8 - if f.compact { 72 } else { 64 };
        let h = if f.keyed {
            siphash24(b"MESSAGE=massage 3", &FILE_ID)
        } else {
            jenkins64(b"MESSAGE=massage 3")
        };
        b[head + 16..head + 24].copy_from_slice(&h.to_le_bytes());
        let r = read(&format!("rehashed{i}"), &b);
        assert_eq!((r.exit, r.events.len()), (3, 7));
        assert_eq!(r.codes(), ["journal.entry_hash_mismatch"]);
        assert_eq!(r.file["details"]["journal"]["entry_hashes"]["mismatch"], 1);
    }
}

/// journalctl leaves out a field when the links between its object and others
/// cannot be right, and says nothing. The value is kept here, with a note.
#[test]
fn fields_that_damaged_links_hide_are_kept() {
    let clean = seven(FORMATS[0]).finish();
    let message = b"MESSAGE=message 3";
    let object = clean
        .windows(message.len())
        .position(|w| w == message)
        .unwrap()
        - 64;
    // next object of the hash chain and of the field, first entry, entry
    // array, number of entries
    for (what, at, value) in [
        ("chain", 24, 8u64),
        ("field", 32, u64::MAX - 7),
        ("entry", 40, 0x1000),
        ("array", 48, 3),
        ("count", 56, 1),
    ] {
        let mut b = clean.clone();
        b[object + at..object + at + 8].copy_from_slice(&value.to_le_bytes());
        let r = read(&format!("links-{what}"), &b);
        assert_eq!((r.exit, r.events.len()), (0, 7), "{what}");
        assert_eq!(r.codes(), ["journal.field_links_damaged"], "{what}");
        assert_eq!(r.messages()[3], "message 3");
        for (i, e) in r.events.iter().enumerate() {
            let notes = e["notes"].as_array().map_or(0, Vec::len);
            assert_eq!(notes, usize::from(i == 3), "{what}");
        }
    }
}

#[test]
fn an_entrys_own_numbers_are_held_against_the_rest() {
    let mut b = Builder::new(FORMATS[4]);
    let boot = format!("_BOOT_ID={}", "ab".repeat(16));
    for i in 0..3 {
        b.entry(i, &[format!("MESSAGE={i}").as_bytes(), boot.as_bytes()]);
    }
    let at = b.entries[1] as usize;
    let mut b = b.finish();
    b[at + 40] = 0; // boot ID
    b[at + 16] = 1; // sequence number, that of the entry before
    let r = read("numbers", &b);
    assert_eq!((r.exit, r.events.len()), (3, 3));
    assert_eq!(r.codes(), ["journal.entry_inconsistent"; 2]);
    assert_eq!(r.events[1]["notes"].as_array().unwrap().len(), 2);
}

#[test]
fn a_broken_chain_does_not_lose_entries() {
    let clean = seven(FORMATS[4]);
    let entries = clean.entries.clone();
    let clean = clean.finish();
    let first = u64::from_le_bytes(clean[176..184].try_into().unwrap()) as usize;
    let all: Vec<String> = (0..7).map(|i| format!("message {i}")).collect();
    // (what, where, bytes): the header's pointer, a link to nowhere, to
    // itself, back to an entry; an array destroyed
    let edits: [(&str, usize, Vec<u8>); 5] = [
        ("header", 176, vec![0; 8]),
        ("nowhere", first + 16, (1u64 << 40).to_le_bytes().to_vec()),
        ("itself", first + 16, (first as u64).to_le_bytes().to_vec()),
        ("entry", first + 16, entries[0].to_le_bytes().to_vec()),
        ("array", first, vec![0xFF; 32]),
    ];
    for (what, at, bytes) in edits {
        let mut b = clean.clone();
        b[at..at + bytes.len()].copy_from_slice(&bytes);
        let r = read(&format!("chain-{what}"), &b);
        assert_eq!(r.exit, 3, "{what}");
        assert_eq!(r.messages(), all, "{what}");
        assert!(r.codes().contains(&"journal.entries_recovered"), "{what}");
        let recovered = r
            .events
            .iter()
            .filter(|e| e["systemd_journal"]["linked"] == false)
            .count();
        assert_eq!(
            recovered,
            if first == at || at == 176 { 7 } else { 4 },
            "{what}"
        );
    }
    // and an entry whose size now covers all the following ones
    let mut b = clean.clone();
    b[176..184].fill(0);
    let at = entries[3] as usize;
    let size = (b.len() - at) as u64 / 4 * 4;
    b[at + 8..at + 16].copy_from_slice(&size.to_le_bytes());
    let r = read("chain-size", &b);
    assert_eq!(r.exit, 3);
    let read_at = |e: &Value| e["locator"]["file_offset"].as_u64().unwrap();
    for i in [0, 1, 2, 4, 5, 6] {
        let e = r.events.iter().find(|e| read_at(e) == entries[i]).unwrap();
        let p = &e["systemd_journal"];
        assert_eq!(p["fields"]["MESSAGE"], format!("message {i}"));
        assert_eq!(p["linked"], false);
    }
    // a destroyed entry is named, the others stay
    let mut b = clean.clone();
    let at = entries[3] as usize;
    b[at..at + 16].fill(0xEE);
    let r = read("chain-lost", &b);
    assert_eq!((r.exit, r.events.len()), (3, 6));
    assert!(r.codes().contains(&"journal.entry_unreadable"));
    assert!(r.codes().contains(&"journal.object_damaged"));
    // one field of an entry destroyed: the entry stays, the field is named
    let mut b = clean;
    let at = entries[3] as usize - 8;
    let start = b[..at].windows(9).rposition(|w| w == b"message 3").unwrap() - 8 - 72;
    b[start] = 9;
    let r = read("chain-field", &b);
    assert_eq!((r.exit, r.events.len()), (3, 7));
    let p = &r.events[3]["systemd_journal"];
    assert!(p["fields"].get("MESSAGE").is_none());
    assert_eq!(p["fields"]["_HOSTNAME"], "testhost");
    assert_eq!(p["undecoded"][0]["data_offset"], start);
    assert!(p["undecoded"][0]["reason"]
        .as_str()
        .unwrap()
        .contains("object type 9"));
}

#[test]
fn hostile_files_stay_bounded() {
    // One entry that lists the same field 300,000 times, in a file of 5 MB,
    // and a chain that lists the entry again and again.
    let mut b = Builder::new(FORMATS[0]);
    let big = [b"F=".as_slice(), &[b'x'; 60_000]].concat();
    let d = b.data(&big);
    let e = b.entry_of(0, &vec![d; 300_000], 0);
    b.entries = vec![e; 9000];
    let r = read("hostile", &b.finish());
    assert_eq!((r.exit, r.events.len()), (3, 1));
    assert!(r.codes().contains(&"journal.entry_too_many_fields"));
    assert!(r.codes().contains(&"journal.entry_array_broken"));
    assert!(r.events[0].to_string().len() < 40 << 20);

    // Entries that overlap: each one's items run over all the later ones.
    let mut b = Builder::new(FORMATS[4]);
    let d = b.data(b"MESSAGE=x") as u32;
    b.b.resize(b.b.len().next_multiple_of(8), 0);
    let start = b.b.len();
    let count = 3000usize;
    let end = start + count * 64;
    for i in 0..count {
        let at = start + i * 64;
        b.entries.push(at as u64);
        b.b.extend([3u8, 0, 0, 0, 0, 0, 0, 0]);
        b.b.extend(((end - at) as u64).to_le_bytes());
        for _ in 0..12 {
            b.b.extend(d.to_le_bytes());
        }
    }
    let r = read("overlap", &b.finish());
    assert_eq!(r.exit, 3);
    let unread = r
        .errors
        .iter()
        .filter(|e| e["message"].as_str().unwrap().contains("overlap"))
        .count();
    assert_eq!(unread, 100); // the rest in one line
    assert!(r.codes().contains(&"journal.more_problems"));
}

#[test]
fn what_is_a_journal() {
    let ok = seven(FORMATS[4]).finish();
    // by content, whatever its name
    let r = read_as("name", "carved/0001.bin", &ok);
    assert_eq!((r.exit, r.events.len()), (0, 7));
    // by journald's name, with nothing usable in it
    for (what, bytes, says) in [
        ("empty", vec![], "the file is empty"),
        ("zeros", vec![0u8; 8192], "only zeros"),
        ("other", b"something else".to_vec(), "LPKSHHRH"),
        ("header", ok[..100].to_vec(), "ends inside its header"),
    ] {
        let r = read_as(what, "user-1000.journal", &bytes);
        assert_eq!((r.exit, r.events.len()), (3, 0), "{what}");
        assert_eq!(r.file["disposition"], "failed");
        assert_eq!(r.codes(), ["journal.not_a_journal"]);
        let m = r.errors[0]["message"].as_str().unwrap();
        assert!(m.contains(says), "{what}: {m}");
    }
    // another program's .journal file is not one that failed
    let r = read_as("app", "app.journal", b"something else");
    assert_eq!(
        (r.exit, r.file["disposition"].as_str()),
        (0, Some("unsupported"))
    );
    // a format from the future: read, and said
    let mut b = ok;
    b[13] = 1;
    let r = read("future", &b);
    assert_eq!((r.exit, r.events.len()), (3, 7));
    assert_eq!(r.codes(), ["journal.unknown_flags"]);
}

#[test]
fn exports_and_report() {
    let mut b = Builder::new(FORMATS[4]);
    b.entry(
        0,
        &[
            b"MESSAGE=Accepted password for root",
            b"_HOSTNAME=web1",
            b"PRIORITY=6",
            b"SYSLOG_IDENTIFIER=sshd",
            b"_PID=812",
        ],
    );
    let base = tmp("journal-exports");
    let (input, out) = (base.join("in"), base.join("out"));
    fs::create_dir_all(&input).unwrap();
    fs::write(input.join("system.journal"), b.finish()).unwrap();
    assert_eq!(code(&run(&input, &out, &["--bodyfile"])), 0);
    let csv = fs::read_to_string(out.join("timeline.l2t.csv")).unwrap();
    let row = csv.lines().nth(1).unwrap();
    assert!(
        row.starts_with(
            "09/01/2022,02:40:00,UTC,M...,LOG,Systemd journal,Content Modification Time,-,web1,INFO web1 [sshd  pid: 812] Accepted password for root,"
        ),
        "{row}"
    );
    let report = fs::read_to_string(out.join("report.md")).unwrap();
    assert!(report.contains("## systemd journals"), "{report}");
    assert!(report.contains(
        "| `system.journal` | cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd | offline | 1 | 0 | 1 | 0 | 0 |"
    ));
}

#[test]
fn output_does_not_depend_on_the_worker_count() {
    let base = tmp("journal-workers");
    let input = base.join("in");
    fs::create_dir_all(&input).unwrap();
    for (i, f) in FORMATS.into_iter().enumerate() {
        let mut b = seven(f).finish();
        b[900 + i * 50] ^= 0x40; // some damaged
        fs::write(input.join(format!("{i}.bin")), b).unwrap();
    }
    let mut outs = Vec::new();
    for n in ["1", "4"] {
        let out = base.join(format!("out{n}"));
        run(&input, &out, &["--workers", n]);
        outs.push(comparable_outputs(&out));
    }
    assert!(outs[0] == outs[1]);
}

/// Messages are read as in the syslog files, and the login and command pivots
/// show them with what journald itself recorded about the sender.
#[test]
fn logins_and_commands_in_messages() {
    let mut b = Builder::new(FORMATS[4]);
    let login =
        b"MESSAGE=Accepted publickey for al from 198.51.100.7 port 4022 ssh2: ED25519 SHA256:x";
    b.entry(
        0,
        &[
            login,
            b"SYSLOG_IDENTIFIER=sshd",
            b"_COMM=sshd",
            b"_UID=0",
            b"_HOSTNAME=web1",
        ],
    );
    // anyone can call themselves sshd
    b.entry(
        1,
        &[
            login,
            b"SYSLOG_IDENTIFIER=sshd",
            b"_COMM=logger",
            b"_UID=1000",
            b"_HOSTNAME=web1",
        ],
    );
    // no identifier: journald's own name for the program; and a field given twice
    b.entry(
        2,
        &[
            b"MESSAGE=al : TTY=pts/0 ; PWD=/home/al ; USER=root ; COMMAND=/usr/bin/id",
            b"MESSAGE=another",
            b"_COMM=sudo",
        ],
    );
    b.entry(3, &[login, b"SYSLOG_IDENTIFIER=backup"]);
    b.entry(4, &[b"SYSLOG_IDENTIFIER=sshd"]);
    let base = tmp("journal-parsed");
    let (input, out) = (base.join("in"), base.join("out"));
    fs::create_dir_all(&input).unwrap();
    fs::write(input.join("system.journal"), b.finish()).unwrap();
    assert_eq!(code(&run(&input, &out, &[])), 0);

    let lines = |name: &str| -> Vec<Value> {
        fs::read_to_string(out.join(name))
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect()
    };
    let events = lines("timeline.jsonl");
    let parsed: Vec<_> = events
        .iter()
        .map(|e| &e["systemd_journal"]["parsed"])
        .collect();
    assert_eq!(parsed[0]["action"], "ssh_login_accepted");
    assert_eq!(parsed[0]["user"], "al");
    assert_eq!(parsed[0]["source_ip"], "198.51.100.7");
    assert_eq!(parsed[1], parsed[0]);
    assert_eq!(parsed[2]["action"], "sudo_command");
    assert_eq!(parsed[2]["command"], "/usr/bin/id");
    assert!(parsed[3].is_null() && parsed[4].is_null());

    let logons = lines("pivots/lateral_movement.jsonl");
    let who: Vec<_> = logons
        .iter()
        .map(|r| (&r["fields"]["_COMM"], &r["fields"]["_UID"]))
        .collect();
    assert_eq!(
        who,
        [
            (&json!("sshd"), &json!("0")),
            (&json!("logger"), &json!("1000"))
        ]
    );
    assert_eq!(lines("pivots/execution.jsonl").len(), 1);
}
