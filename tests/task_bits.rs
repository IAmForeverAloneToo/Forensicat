//! Scheduled task files and older BITS queue files built byte by byte, and
//! the ways they can be damaged. The public samples, the BITS databases
//! among them, are tested in tests/task_bits_samples.rs.

mod common;
use common::*;
use serde_json::Value;
use std::fs;
use std::path::Path;
use std::time::{Duration, Instant};

// ------------------------------------------------------------- builders --

fn units(s: &str) -> Vec<u8> {
    s.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

fn utf16(s: &str) -> Vec<u8> {
    [vec![0xFF, 0xFE], units(s)].concat()
}

const NS: &str = "http://schemas.microsoft.com/windows/2004/02/mit/task";

fn task_xml(date: &str, body: &str) -> String {
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-16\"?>\r\n<Task version=\"1.2\" xmlns=\"{NS}\">\r\n  \
         <RegistrationInfo>\r\n    {date}\r\n    <Author>HOST1\\alice</Author>\r\n    \
         <URI>\\Synthetic &amp; Co</URI>\r\n  </RegistrationInfo>\r\n  {body}\r\n</Task>"
    )
}

/// [MS-TSCH] 2.4.2.1: a count of characters with the NUL, then the text.
fn job_string(v: &mut Vec<u8>, s: &str) {
    if s.is_empty() {
        v.extend([0, 0]);
        return;
    }
    v.extend((s.encode_utf16().count() as u16 + 1).to_le_bytes());
    v.extend(units(s));
    v.extend([0, 0]);
}

/// [MS-TSCH] 2.4.2.11, 48 bytes.
fn trigger(begin: [u16; 5], end: Option<[u16; 3]>, kind: u32, specific: [u16; 3]) -> Vec<u8> {
    let mut t = Vec::new();
    t.extend(48u16.to_le_bytes());
    t.extend(0u16.to_le_bytes());
    let e = end.unwrap_or([2099, 1, 2]); // Windows leaves old dates here when the flag is not set
    for w in [
        begin[0], begin[1], begin[2], e[0], e[1], e[2], begin[3], begin[4],
    ] {
        t.extend(w.to_le_bytes());
    }
    t.extend(120u32.to_le_bytes()); // duration
    t.extend(15u32.to_le_bytes()); // interval
    t.extend(u32::from(end.is_some()).to_le_bytes());
    t.extend(kind.to_le_bytes());
    for w in specific {
        t.extend(w.to_le_bytes());
    }
    t.resize(48, 0);
    t
}

/// A .job file; `last_run` as a SYSTEMTIME.
fn job_file(last_run: [u16; 8], triggers: &[Vec<u8>]) -> Vec<u8> {
    let mut var = 0u16.to_le_bytes().to_vec(); // running instances
    job_string(&mut var, "C:\\Tools\\sync.exe");
    job_string(&mut var, "/quiet /log c:\\temp\\s.log");
    job_string(&mut var, "C:\\Tools");
    job_string(&mut var, "alice");
    job_string(&mut var, "Nightly sync");
    var.extend(0u16.to_le_bytes()); // user data
    var.extend(8u16.to_le_bytes());
    var.extend([0; 8]);
    let at = 68 + var.len();
    let mut b = Vec::new();
    b.extend(0x0601u16.to_le_bytes());
    b.extend(1u16.to_le_bytes());
    b.extend(1..=16u8);
    b.extend(70u16.to_le_bytes());
    b.extend((at as u16).to_le_bytes());
    b.extend(3u16.to_le_bytes()); // error retry count
    b.extend(5u16.to_le_bytes()); // and interval
    b.extend(60u16.to_le_bytes()); // idle deadline
    b.extend(10u16.to_le_bytes()); // idle wait
    b.extend(0x20u32.to_le_bytes()); // priority: normal
    b.extend(3_600_000u32.to_le_bytes()); // max run time
    b.extend(0u32.to_le_bytes()); // exit code
    b.extend(0x0004_1303u32.to_le_bytes()); // status: has not run
    b.extend(0x0100_0201u32.to_le_bytes()); // flags
    for w in last_run {
        b.extend(w.to_le_bytes());
    }
    assert_eq!(b.len(), 68);
    b.extend(var);
    b.extend((triggers.len() as u16).to_le_bytes());
    for t in triggers {
        b.extend(t);
    }
    b
}

const RAN: [u16; 8] = [2023, 5, 0, 21, 10, 44, 25, 794];

fn all_triggers() -> Vec<Vec<u8>> {
    let at = [2023, 5, 11, 13, 37];
    vec![
        trigger(at, None, 0, [0; 3]),
        trigger(at, Some([2023, 5, 12]), 1, [3, 0, 0]),
        trigger(at, None, 2, [2, 0b100_0010, 0]),
        trigger(at, None, 3, [1, 0x4000, 0b1000_0000_0001]),
        trigger(at, None, 4, [5, 0b1, 0b10]),
        trigger(at, None, 6, [0; 3]),
    ]
}

fn guid(s: &str) -> Vec<u8> {
    (0..16)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

const QUEUE_FILE: &str = "13f72bc84099124a9f1a3aaebd894eea";
const QUEUE: &str = "47445f00a9bdba449851c47bb6c07ace";
const XFER: &str = "36da56776f515a43acac44a248fff34d";
const JOB: &str = "93362035a00c104a84f3b17e7b499cd7";

/// A BITS string: a count of UTF-16 units with the NUL, then the text.
fn bits_string(v: &mut Vec<u8>, s: &str) {
    if s.is_empty() {
        v.extend(0u32.to_le_bytes());
        return;
    }
    v.extend((s.encode_utf16().count() as u32 + 1).to_le_bytes());
    v.extend(units(s));
    v.extend([0, 0]);
}

/// 2023-01-01T00:00:00Z plus `s` seconds.
fn at(s: u64) -> u64 {
    133_170_048_000_000_000 + s * 10_000_000
}

/// One job of an older queue file with one download.
fn bits_job(id: u8, name: &str, command: &str, url: &str, state: u32, created: u64) -> Vec<u8> {
    let mut v = guid(JOB);
    for n in [0u32, 0, state, 0] {
        v.extend(n.to_le_bytes()); // -, priority, state, type
    }
    v.extend([id; 16]);
    for s in [name, "", command, "", "S-1-5-21-1-2-3-1001"] {
        bits_string(&mut v, s);
    }
    v.extend(3u32.to_le_bytes()); // notify flags
    v.extend([0xAB; 40]); // security descriptor
    v.extend(guid(XFER));
    v.extend(1u32.to_le_bytes());
    bits_string(&mut v, "C:\\Temp\\out.bin");
    bits_string(&mut v, url);
    bits_string(&mut v, "C:\\Temp\\BIT1.tmp");
    v.extend(1000u64.to_le_bytes());
    v.extend(4000u64.to_le_bytes());
    v.push(0);
    bits_string(&mut v, "C:\\");
    bits_string(
        &mut v,
        "\\\\?\\Volume{00000000-0000-0000-0000-000000000001}\\",
    );
    v.extend(3u32.to_le_bytes()); // drive type
    v.extend(0x1234_ABCDu32.to_le_bytes()); // volume serial
    v.extend(4000u64.to_le_bytes());
    v.extend(0u32.to_le_bytes()); // attributes
    v.extend(0u32.to_le_bytes());
    v.push(0);
    v.extend(0u32.to_le_bytes()); // ranges
    v.extend(at(5).to_le_bytes()); // last modified at the server
    v.extend([0; 36]);
    v.extend(guid(XFER));
    v.extend(0u32.to_le_bytes()); // no error
    for n in [2u32, 600, 1_209_600] {
        v.extend(n.to_le_bytes()); // transient errors, retry delay, timeout
    }
    // created, last read by a program, modified, completed
    for t in [created, created + 200, created + 100, 0] {
        v.extend(t.to_le_bytes());
    }
    v.extend([0; 30]);
    v.extend(guid(JOB));
    v
}

fn queue_file(live: &[Vec<u8>], remnant: &[Vec<u8>], size: usize) -> Vec<u8> {
    let mut v = vec![0; 16];
    v.extend(guid(QUEUE_FILE));
    v.extend(guid(QUEUE));
    v.extend((live.len() as u32).to_le_bytes());
    live.iter().for_each(|j| v.extend(j));
    v.extend(guid(QUEUE));
    v.extend([0; 64]);
    remnant.iter().for_each(|j| v.extend(j));
    v.resize(size.max(v.len()), 0);
    v
}

fn two_jobs_and_a_remnant() -> Vec<u8> {
    let url = "http://files.example.test/a.bin";
    queue_file(
        &[
            bits_job(1, "First", "", url, 3, at(0)),
            bits_job(2, "Second", "C:\\Temp\\run.exe", url, 6, at(60)),
        ],
        &[bits_job(
            9,
            "Deleted",
            "",
            "http://files.example.test/old.bin",
            7,
            at(30),
        )],
        16384,
    )
}

// ------------------------------------------------------------- helpers --

fn write(root: &Path, rel: &str, b: &[u8]) {
    let p = root.join(rel);
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    fs::write(p, b).unwrap();
}

fn events_of<'a>(t: &'a [Value], rel: &str) -> Vec<&'a Value> {
    let mut v: Vec<&Value> = t
        .iter()
        .filter(|e| e["source"]["relative_path"] == rel)
        .collect();
    v.sort_by_key(|e| e["locator"]["item"].as_u64());
    v
}

fn file<'a>(m: &'a Value, rel: &str) -> &'a Value {
    m["files"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["relative_path"] == rel)
        .unwrap_or_else(|| panic!("{rel} not in manifest"))
}

fn complete(o: &std::process::Output, out: &Path, want: i32) -> Value {
    assert_eq!(code(o), want, "{}", String::from_utf8_lossy(&o.stderr));
    let m = manifest(out);
    assert_eq!(m["status"], "complete");
    assert_eq!(m["verification"]["readback"], "passed");
    m
}

// --------------------------------------------------------------- tests --

#[test]
fn task_xml_is_read_whatever_its_encoding_and_place() {
    let base = tmp("task-xml");
    let input = base.join("in");
    let body = "<Triggers><TimeTrigger><StartBoundary>2023-02-01T09:00:00</StartBoundary>\
                <EndBoundary>2023-03-01T09:00:00.5+02:00</EndBoundary></TimeTrigger>\
                <TimeTrigger><StartBoundary>2023-02-30T09:00:00Z</StartBoundary></TimeTrigger></Triggers>\
                <Settings><Enabled>false</Enabled><Hidden>1</Hidden></Settings>\
                <Principals><Principal id=\"A\"><UserId>S-1-5-18</UserId></Principal>\
                <Principal id=\"B\"><GroupId>S-1-5-32-544</GroupId></Principal></Principals>\
                <Actions Context=\"B\"><Exec><Command>cmd.exe</Command>\
                <Arguments><![CDATA[/c echo <hi> & exit]]></Arguments></Exec>\
                <ComHandler><ClassId>{00000000-0000-0000-0000-00000000000A}</ClassId></ComHandler></Actions>";
    let xml = task_xml("<Date>2023-01-31T23:59:59.1234567Z</Date>", body);
    write(&input, "System32/Tasks/A/Utf16", &utf16(&xml));
    write(
        &input,
        "exported.xml",
        xml.replace("UTF-16", "UTF-8").as_bytes(),
    );
    let prefixed = xml
        .replace("xmlns=", "xmlns:t=")
        .replace("</", "\u{1}")
        .replace("<?", "\u{2}")
        .replace("<![", "\u{3}")
        .replace("<hi>", "\u{4}")
        .replace('<', "<t:")
        .replace('\u{1}', "</t:")
        .replace('\u{2}', "<?")
        .replace('\u{3}', "<![")
        .replace('\u{4}', "<hi>");
    write(&input, "prefixed.xml", prefixed.as_bytes());
    let out = base.join("out");
    let o = run(&input, &out, &[]);
    let m = complete(&o, &out, 0);
    let t = lines(&out.join("timeline.jsonl"));
    assert_eq!(t.len(), 12);
    for rel in ["System32/Tasks/A/Utf16", "exported.xml", "prefixed.xml"] {
        let ev = events_of(&t, rel);
        assert_eq!(file(&m, rel)["artifact"], "scheduled_task");
        let kinds: Vec<&str> = ev
            .iter()
            .map(|e| e["scheduled_task"]["kind"].as_str().unwrap())
            .collect();
        assert_eq!(
            kinds,
            [
                "registered",
                "trigger_start",
                "trigger_end",
                "trigger_start"
            ],
            "{rel}"
        );
        let r = &ev[0];
        assert_eq!(r["time"]["value"], "2023-01-31T23:59:59.1234567Z");
        let b = &r["scheduled_task"];
        assert_eq!(b["uri"], "\\Synthetic & Co");
        assert_eq!(b["author"], "HOST1\\alice");
        assert_eq!(b["enabled"], false);
        assert_eq!(b["hidden"], true);
        assert_eq!(b["version"], "1.2");
        assert_eq!(b["commands"][0], "cmd.exe /c echo <hi> & exit");
        assert_eq!(
            b["commands"][1],
            "COM handler {00000000-0000-0000-0000-00000000000A}"
        );
        // the principal the actions name, not every principal
        assert_eq!(b["run_as"], serde_json::json!(["S-1-5-32-544"]));
        assert_eq!(b["principals"].as_array().unwrap().len(), 2);
        // no zone in the text and no SYSTEM hive: kept local
        assert_eq!(ev[1]["time"]["status"], "local");
        assert_eq!(
            ev[1]["time"]["local"]["wall_clock"],
            "2023-02-01T09:00:00.0000000"
        );
        // an offset is applied
        assert_eq!(ev[2]["time"]["value"], "2023-03-01T07:00:00.5000000Z");
        assert_eq!(
            ev[2]["locator"]["element"],
            "Triggers/TimeTrigger[1]/EndBoundary"
        );
        // 30 February is not a date
        assert_eq!(ev[3]["time"]["status"], "invalid");
        assert_eq!(ev[3]["time"]["raw"], "2023-02-30T09:00:00Z");
    }
    fs::remove_dir_all(&base).unwrap();
}

#[test]
fn line_ends_are_read_as_xml_reads_them() {
    let base = tmp("task-crlf");
    let input = base.join("in");
    let xml = task_xml(
        "",
        "<Actions><Exec><Command>a\r\nb\rc&#13;d</Command></Exec></Actions>",
    );
    write(&input, "t.xml", xml.as_bytes());
    let out = base.join("out");
    let o = run(&input, &out, &[]);
    complete(&o, &out, 0);
    let t = lines(&out.join("timeline.jsonl"));
    assert_eq!(t.len(), 1);
    assert_eq!(t[0]["time"]["status"], "missing");
    // XML 1.0 section 2.11: CR LF and CR become LF, a character reference stays
    assert_eq!(
        t[0]["scheduled_task"]["actions"][0]["Command"],
        "a\nb\nc\rd"
    );
    fs::remove_dir_all(&base).unwrap();
}

#[test]
fn job_files_are_read_with_every_trigger_type() {
    let base = tmp("task-job");
    let input = base.join("in");
    write(&input, "Tasks/sync.job", &job_file(RAN, &all_triggers()));
    // recognised by content under another name
    write(&input, "other.bin", &job_file([0; 8], &[]));
    let out = base.join("out");
    let o = run(&input, &out, &[]);
    complete(&o, &out, 0);
    let t = lines(&out.join("timeline.jsonl"));
    let ev = events_of(&t, "Tasks/sync.job");
    assert_eq!(ev.len(), 8); // last run, six starts, one end
    let b = &ev[0]["scheduled_task"];
    assert_eq!(b["kind"], "last_run");
    assert_eq!(
        ev[0]["time"]["local"]["wall_clock"],
        "2023-05-21T10:44:25.7940000"
    );
    assert_eq!(b["application"], "C:\\Tools\\sync.exe");
    assert_eq!(b["parameters"], "/quiet /log c:\\temp\\s.log");
    assert_eq!(b["working_directory"], "C:\\Tools");
    assert_eq!(b["author"], "alice");
    assert_eq!(b["description"], "Nightly sync");
    assert_eq!(b["product"], "Windows 7");
    assert_eq!(
        b["flags"],
        serde_json::json!(["interactive", "hidden", "application_name"])
    );
    assert_eq!(b["hidden"], true);
    let tr = b["triggers"].as_array().unwrap();
    let kinds: Vec<&str> = tr.iter().map(|t| t["type"].as_str().unwrap()).collect();
    assert_eq!(
        kinds,
        [
            "once",
            "daily",
            "weekly",
            "monthly_date",
            "monthly_day_of_week",
            "at_system_start"
        ]
    );
    // an end date counts only with its flag
    assert_eq!(tr[0]["end_date"], Value::Null);
    assert_eq!(tr[1]["end_date"], "2023-05-12");
    assert_eq!(tr[1]["days_interval"], 3);
    assert_eq!(
        tr[2]["days_of_week"],
        serde_json::json!(["Monday", "Saturday"])
    );
    assert_eq!(tr[3]["days_of_month"], serde_json::json!([1, 31]));
    assert_eq!(tr[3]["months"], serde_json::json!(["January", "December"]));
    assert_eq!(tr[4]["week_of_month"], 5);
    let never = events_of(&t, "other.bin");
    assert_eq!(never.len(), 1);
    assert_eq!(never[0]["time"]["status"], "missing");
    fs::remove_dir_all(&base).unwrap();
}

#[test]
fn older_bits_queues_give_live_and_deleted_jobs() {
    let base = tmp("bits-legacy");
    let input = base.join("in");
    let b = two_jobs_and_a_remnant();
    write(&input, "Downloader/qmgr0.dat", &b);
    // Windows keeps two copies; a byte-identical one is read once
    write(&input, "Downloader/qmgr1.dat", &b);
    let out = base.join("out");
    let o = run(&input, &out, &[]);
    let m = complete(&o, &out, 0);
    let info = &file(&m, "Downloader/qmgr0.dat")["details"]["bits"];
    assert_eq!(info["jobs"], 2, "{info}");
    assert_eq!(info["jobs_recovered"], 1);
    assert_eq!(file(&m, "Downloader/qmgr1.dat")["events"], 0);
    let t = lines(&out.join("timeline.jsonl"));
    let jobs: Vec<&Value> = t
        .iter()
        .filter(|e| e["bits"]["event"] == "job_created")
        .collect();
    assert_eq!(jobs.len(), 3);
    let by = |n: &str| *jobs.iter().find(|e| e["bits"]["name"] == n).unwrap();
    let second = &by("Second")["bits"];
    assert_eq!(second["state"], "transferred");
    assert_eq!(second["notify_command"], "C:\\Temp\\run.exe");
    assert_eq!(second["recovered"], false);
    assert_eq!(second["transient_error_count"], 2);
    // the first time after creation is not the one Windows calls the modification time
    let times: Vec<(&Value, &Value)> = t
        .iter()
        .filter(|e| e["bits"]["record"] == "job" && e["bits"]["name"] == "Second")
        .map(|e| (&e["bits"]["event"], &e["time"]["filetime"]))
        .collect();
    assert_eq!(times.len(), 3, "{times:?}");
    let ft = |k: &str| times.iter().find(|e| e.0 == k).unwrap().1.as_u64().unwrap();
    assert_eq!(ft("job_modified") - ft("job_created"), 100);
    assert_eq!(ft("job_accessed") - ft("job_created"), 200);
    let f = &second["files"][0];
    assert_eq!(f["remote_url"], "http://files.example.test/a.bin");
    assert_eq!(
        (&f["bytes_transferred"], &f["bytes_total"]),
        (&1000.into(), &4000.into())
    );
    assert_eq!(f["volume_serial"], "1234ABCD");
    assert_eq!(f["source_modified"], "2023-01-01T00:00:05.0000000Z");
    let d = by("Deleted");
    assert_eq!(d["bits"]["recovered"], true);
    assert_eq!(d["bits"]["state"], "acknowledged");
    assert_eq!(d["time"]["value"], "2023-01-01T00:00:30.0000000Z");
    let at = d["locator"]["file_offset"].as_u64().unwrap() as usize;
    assert_eq!(b[at..at + 16], guid(JOB)[..]);
    // the views an analyst opens
    let has = |p: &str, rule: &str| {
        lines(&out.join(format!("pivots/{p}.jsonl")))
            .iter()
            .filter(|r| r["rules"].as_array().unwrap().iter().any(|x| x == rule))
            .count()
    };
    assert!(has("network", "network.bits_job") >= 6);
    // created, modified and last read: the one job with a command
    let notify = has("persistence", "persistence.bits_notify_command");
    assert_eq!(
        notify,
        t.iter()
            .filter(|e| e["bits"]["has_notify_command"] == true)
            .count()
    );
    assert!(notify >= 2);
    fs::remove_dir_all(&base).unwrap();
}

#[test]
fn files_named_like_tasks_or_bits_that_are_not_are_reported() {
    let base = tmp("task-named");
    let input = base.join("in");
    write(&input, "Windows/Tasks/x.job", b"not a job file at all");
    write(&input, "Windows/System32/Tasks/Empty", b"");
    write(&input, "Windows/System32/Tasks/Text", b"hello");
    write(&input, "Downloader/qmgr.db", &b"not a database".repeat(20));
    write(&input, "Downloader/qmgr0.dat", &[7; 200]);
    write(&input, "Downloader/edb.log", &[7; 200]);
    write(&input, "elsewhere/edb.log", &[7; 200]);
    // an ESE header and nothing readable behind it
    let mut ese = vec![0u8; 8192];
    ese[4..8].copy_from_slice(&[0xef, 0xcd, 0xab, 0x89]);
    write(&input, "broken/qmgr.db", &ese);
    // and a good file beside them, which must still be read
    write(&input, "Windows/Tasks/good.job", &job_file(RAN, &[]));
    let out = base.join("out");
    let o = run(&input, &out, &[]);
    let m = complete(&o, &out, 3);
    for (rel, disposition, says) in [
        (
            "Windows/Tasks/x.job",
            "unsupported",
            "named like a scheduled task",
        ),
        ("Windows/System32/Tasks/Empty", "unsupported", "empty"),
        (
            "Windows/System32/Tasks/Text",
            "unsupported",
            "neither task XML",
        ),
        ("Downloader/qmgr.db", "unsupported", "BITS"),
        (
            "Downloader/qmgr0.dat",
            "unsupported",
            "named like a BITS queue file",
        ),
        ("Downloader/edb.log", "unsupported", "ESE transaction log"),
    ] {
        assert_eq!(disposition_of(&m, rel), disposition, "{rel}");
        let r = file(&m, rel)["reason"].as_str().unwrap();
        assert!(r.contains(says), "{rel}: {r}");
    }
    assert_eq!(disposition_of(&m, "broken/qmgr.db"), "failed");
    assert_eq!(
        disposition_of(&m, "Windows/Tasks/good.job"),
        "parsed_with_events"
    );
    let errors = lines(&out.join("errors.jsonl"));
    assert_eq!(errors.len(), 1, "{errors:?}");
    assert_eq!(errors[0]["code"], "bits.unreadable");
    fs::remove_dir_all(&base).unwrap();
}

/// Every cut of a .job file, every tenth cut of an XML task and of a queue
/// file, and byte changes from a fixed generator: each file is reported,
/// none stops the run or another file.
#[test]
fn damaged_files_are_reported_and_do_not_stop_the_others() {
    let base = tmp("task-damaged");
    let input = base.join("in");
    let job = job_file(RAN, &all_triggers());
    let xml = utf16(&task_xml(
        "<Date>2023-01-31T23:59:59Z</Date>",
        "<Triggers><BootTrigger/></Triggers><Actions><Exec><Command>a</Command></Exec></Actions>",
    ));
    let queue = two_jobs_and_a_remnant();
    let cut = |b: &[u8], step: usize, name: &str, ext: &str| {
        for n in (1..b.len()).step_by(step) {
            write(&input, &format!("cut-{name}/{n:05}{ext}"), &b[..n]);
        }
    };
    cut(&job, 1, "job", ".job");
    cut(&xml, 10, "xml", ".xml");
    for n in (1..3000).step_by(10) {
        write(&input, &format!("cut-bits/{n:05}/qmgr0.dat"), &queue[..n]);
    }
    let mut x: u64 = 0x9e37_79b9_7f4a_7c15;
    let mut next = move || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x
    };
    for k in 0..300 {
        for (b, within, name) in [
            (&job, job.len(), "a.job"),
            (&xml, xml.len(), "a.xml"),
            (&queue, 3000, "qmgr0.dat"),
        ] {
            let mut b = b.clone();
            for _ in 0..1 + k % 8 {
                let i = next() as usize % within;
                b[i] ^= 1 + (next() % 255) as u8;
            }
            write(&input, &format!("changed/{k:03}/{name}"), &b);
        }
    }
    write(&input, "whole/a.job", &job);
    write(&input, "whole/a.xml", &xml);
    write(&input, "whole/qmgr0.dat", &queue);
    let out = base.join("out");
    let started = Instant::now();
    let o = run(&input, &out, &[]);
    let took = started.elapsed();
    let m = complete(&o, &out, 3);
    assert!(took < Duration::from_secs(120), "took {took:?}");
    for whole in ["whole/a.job", "whole/a.xml", "whole/qmgr0.dat"] {
        assert_eq!(disposition_of(&m, whole), "parsed_with_events", "{whole}");
    }
    let errors = lines(&out.join("errors.jsonl"));
    assert!(errors
        .iter()
        .all(|e| e["code"] != "forensicat.decoder_panic"));
    // what a cut file still held is on the timeline, and its loss is an error
    for (n, name) in [(100, "job"), (job.len() - 1, "job")] {
        let rel = format!("cut-{name}/{n:05}.job");
        assert_eq!(disposition_of(&m, &rel), "partial", "{rel}");
    }
    for f in m["files"].as_array().unwrap() {
        let rel = f["relative_path"].as_str().unwrap();
        let Some(n) = rel
            .strip_prefix("cut-xml/")
            .and_then(|r| r[..5].parse::<usize>().ok())
        else {
            continue;
        };
        // from the closing tag's last character on, nothing is lost
        let lossless = n + 2 > xml.len();
        let d = f["disposition"].as_str().unwrap();
        assert!(
            d != "parsed_with_events" || lossless,
            "{rel} ({n} of {} bytes): {d}",
            xml.len()
        );
    }
    let queue_errors = errors
        .iter()
        .filter(|e| {
            e["source"]["relative_path"]
                .as_str()
                .is_some_and(|r| r.starts_with("cut-bits/"))
        })
        .count();
    assert!(queue_errors > 100, "{queue_errors}");
    fs::remove_dir_all(&base).unwrap();
}

/// The same files give the same timeline whatever the worker count, and from
/// a folder or a ZIP.
#[test]
fn worker_count_and_zip_input_change_nothing() {
    let base = tmp("task-same");
    let input = base.join("in");
    let entries = [
        ("Tasks/sync.job", job_file(RAN, &all_triggers())),
        (
            "System32/Tasks/T",
            utf16(&task_xml("<Date>2023-01-31T23:59:59Z</Date>", "")),
        ),
        ("Downloader/qmgr0.dat", two_jobs_and_a_remnant()),
    ];
    for (rel, b) in &entries {
        write(&input, rel, b);
    }
    let zip: Vec<zipw::Entry> = entries
        .iter()
        .map(|(n, b)| zipw::Entry::new(n, b))
        .collect();
    fs::write(base.join("in.zip"), zipw::build(&zip)).unwrap();
    let mut seen: Option<Vec<u8>> = None;
    for (from, workers) in [("in", "1"), ("in", "2"), ("in", "7"), ("in.zip", "3")] {
        let out = base.join(format!("out-{from}-{workers}"));
        let o = run(
            &base.join(from),
            &out,
            &["--workers", workers, "--evidence-instance", "x"],
        );
        complete(&o, &out, 0);
        let t = fs::read(out.join("timeline.jsonl")).unwrap();
        assert!(!t.is_empty());
        match &seen {
            None => seen = Some(t),
            Some(s) => assert!(*s == t, "{from} with {workers} workers differs"),
        }
    }
    fs::remove_dir_all(&base).unwrap();
}
