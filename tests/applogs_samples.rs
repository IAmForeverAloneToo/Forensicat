//! Windows application log tests on the pinned public samples
//! (tests/fixtures/applog-samples.lock): Defender support logs, AnyDesk,
//! TeamViewer, PowerShell history and CMTrace logs. ScreenConnect has no
//! public sample; tests/applogs.rs reads made-up files.
//!
//! `#[ignore]`d so a plain `cargo test` reports them as ignored, never as
//! passed. CI fetches the samples and runs them with `--include-ignored`,
//! where a missing tree makes them fail. The value-by-value comparisons are
//! tools/applog-eval (Plaso, dissect.target); tools/verify_output.py reads
//! every line again.

mod common;
use common::*;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

fn tree() -> PathBuf {
    let p = std::env::var_os("FORENSICAT_APPLOG_SAMPLES")
        .map(PathBuf::from)
        .unwrap_or_else(|| Path::new(env!("CARGO_MANIFEST_DIR")).join(".samples-applog"));
    assert!(
        p.join("defender/ctf/MPLog-20200801-144809.log").is_file(),
        "application log samples missing in {}: run scripts/fetch-samples.sh .samples-applog tests/fixtures/applog-samples.lock",
        p.display()
    );
    p
}

/// File, events, errors, warnings, disposition.
const FILES: [(&str, u64, u64, u64, &str); 25] = [
    (
        "Users/ctf/AppData/Roaming/Microsoft/Windows/PowerShell/PSReadLine/ConsoleHost_history.txt",
        9,
        0,
        0,
        "parsed_with_events",
    ),
    ("anydesk/dissect/ad.trace", 419, 0, 0, "parsed_with_events"),
    ("anydesk/dissect/ad_test.trace", 0, 0, 0, "unsupported"),
    (
        "anydesk/dissect/file_transfer_trace.txt",
        2,
        0,
        1,
        "parsed_with_events",
    ),
    ("anydesk/museum/ad.trace", 9, 0, 0, "parsed_with_events"),
    ("anydesk/museum/ad_svc.trace", 7, 0, 0, "parsed_with_events"),
    (
        "anydesk/museum/connection_trace.txt",
        2,
        0,
        0,
        "parsed_with_events",
    ),
    ("anydesk/museum/service.conf", 0, 0, 0, "unsupported"),
    (
        "cmtrace/cmtraceopen/ime/IntuneManagementExtension.log",
        1,
        0,
        0,
        "parsed_with_events",
    ),
    (
        "cmtrace/cmtraceopen/malformed/AppWorkload.log",
        4,
        1,
        0,
        "partial",
    ),
    (
        "cmtrace/cmtraceopen/split-1/AppWorkload-1.log",
        3,
        1,
        0,
        "partial",
    ),
    (
        "cmtrace/cmtraceopen/split-2/AppWorkload.log",
        2,
        1,
        0,
        "partial",
    ),
    (
        "cmtrace/plaso/sccm_various.log",
        10,
        0,
        0,
        "parsed_with_events",
    ),
    (
        "defender/ctf/MPDetection-20210213-115635.log",
        18,
        0,
        0,
        "parsed_with_events",
    ),
    (
        "defender/ctf/MPLog-20200801-144809.log",
        4818,
        0,
        0,
        "parsed_with_events",
    ),
    (
        "defender/dissect/bmtelemetry/MPLog-20240101-000000.log",
        1,
        0,
        0,
        "parsed_with_events",
    ),
    (
        "defender/dissect/lines/MPLog-20240101-000000.log",
        10,
        0,
        0,
        "parsed_with_events",
    ),
    (
        "defender/dissect/resourcescan/MPLog-20240101-000000.log",
        1,
        0,
        0,
        "parsed_with_events",
    ),
    (
        "defender/dissect/rtp/MPLog-20240101-000000.log",
        1,
        0,
        0,
        "parsed_with_events",
    ),
    (
        "defender/dissect/threatactions/MPLog-20240101-000000.log",
        1,
        0,
        0,
        "parsed_with_events",
    ),
    (
        "defender/server2022/MPLog-20231017-224350.log",
        939,
        0,
        0,
        "parsed_with_events",
    ),
    (
        "teamviewer/dissect/TeamViewer_Logfile.log",
        5,
        0,
        0,
        "parsed_with_events",
    ),
    (
        "teamviewer/plaso/Connections.txt",
        2,
        0,
        0,
        "parsed_with_events",
    ),
    (
        "teamviewer/plaso/TeamViewer15_Logfile.log",
        1013,
        0,
        0,
        "parsed_with_events",
    ),
    (
        "teamviewer/plaso/connections_incoming.txt",
        2,
        0,
        0,
        "parsed_with_events",
    ),
];

#[test]
#[ignore = "needs the application log samples (scripts/fetch-samples.sh .samples-applog tests/fixtures/applog-samples.lock)"]
fn public_application_logs_decode_with_exact_counts() {
    let t = tree();
    let before = snapshot(&t);
    let out = tmp("applog-samples").join("out");
    let o = run(&t, &out, &["--bodyfile"]);
    // 3: three samples are damaged on purpose
    assert_eq!(code(&o), 3, "{}", String::from_utf8_lossy(&o.stderr));
    assert_eq!(snapshot(&t), before, "inputs changed");
    let m = manifest(&out);
    assert_eq!(m["status"], "complete");
    assert_eq!(m["verification"]["readback"], "passed");
    let got: Vec<_> = m["files"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| {
            let n = |k: &str| f[k].as_u64().unwrap();
            let s = |k: &str| f[k].as_str().unwrap();
            (
                s("relative_path"),
                n("events"),
                n("errors"),
                n("warnings"),
                s("disposition"),
            )
        })
        .collect();
    assert_eq!(got, FILES);

    let mut kinds = BTreeMap::new();
    for e in lines(&out.join("timeline.jsonl")) {
        let a = e["source"]["artifact"].as_str().unwrap();
        let status = e["time"]["status"].as_str().unwrap();
        // no sample says which zone it is from: only an offset the log
        // states makes a local time UTC
        if status == "local" {
            assert!(e["time"]["value"].is_null());
            assert!(!e["time"]["reason"].as_str().unwrap().is_empty());
        }
        *kinds
            .entry(format!("{a}/{}/{status}", e[a]["kind"].as_str().unwrap()))
            .or_insert(0u64) += 1;
    }
    let want: BTreeMap<String, u64> = [
        ("anydesk_log/files_prepared/valid", 2),
        ("anydesk_log/incoming_session/valid", 2),
        ("anydesk_log/message/valid", 413),
        ("anydesk_log/own_address/valid", 2),
        ("anydesk_log/own_id/valid", 2),
        ("anydesk_log/program_started/valid", 6),
        ("anydesk_log/remote_address/valid", 2),
        ("anydesk_log/remote_client/valid", 2),
        ("anydesk_log/transfer_finished/valid", 1),
        ("anydesk_log/transfer_started/valid", 1),
        ("anydesk_log/version/valid", 6),
        ("cmtrace_log/message/local", 2),
        ("cmtrace_log/message/valid", 18),
        ("defender_log/behavior_telemetry/local", 1),
        ("defender_log/behavior_telemetry/valid", 12),
        ("defender_log/command_line_lowfi/valid", 1),
        ("defender_log/command_line_threat/valid", 1),
        ("defender_log/detection/valid", 6),
        ("defender_log/detection_added/valid", 7),
        ("defender_log/detection_cleaned/valid", 1),
        ("defender_log/engine_result/valid", 28),
        ("defender_log/exclusion/valid", 1),
        ("defender_log/file_blocked/valid", 6),
        ("defender_log/first_scan_on_volume/valid", 26),
        ("defender_log/log_started/valid", 26),
        ("defender_log/log_stopped/valid", 4),
        ("defender_log/memory_scan/valid", 45),
        ("defender_log/message/valid", 4487),
        ("defender_log/original_file_name/valid", 302),
        ("defender_log/process_exclusion/valid", 220),
        ("defender_log/protection_counters/missing", 1),
        ("defender_log/protection_counters/valid", 49),
        ("defender_log/reputation_query/valid", 5),
        ("defender_log/resource_scan/local", 1),
        ("defender_log/resource_scan/valid", 9),
        ("defender_log/scan_time/valid", 139),
        ("defender_log/scan_unsuccessful/valid", 135),
        ("defender_log/service_started/valid", 8),
        ("defender_log/service_stopped/valid", 2),
        ("defender_log/signature_match/valid", 191),
        ("defender_log/tamper_protection/valid", 35),
        ("defender_log/threat_actions/local", 1),
        ("defender_log/threat_actions/valid", 1),
        ("defender_log/versions/valid", 38),
        ("powershell_history/command/missing", 9),
        ("teamviewer_log/authentication/valid", 1),
        ("teamviewer_log/incoming_session/valid", 1),
        ("teamviewer_log/log_started/valid", 3),
        ("teamviewer_log/message/local", 4),
        ("teamviewer_log/message/valid", 990),
        ("teamviewer_log/participant_added/valid", 10),
        ("teamviewer_log/partner_connected/valid", 5),
        ("teamviewer_log/program_started/local", 1),
        ("teamviewer_log/program_started/valid", 2),
        ("teamviewer_log/session_ended/valid", 3),
        ("teamviewer_log/session_started/valid", 2),
    ]
    .into_iter()
    .map(|(k, n)| (k.to_string(), n))
    .collect();
    assert_eq!(kinds, want);
}
