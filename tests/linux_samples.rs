//! Linux tests on the pinned public samples (tests/fixtures/linux-samples.lock:
//! Plaso's login record, audit, syslog, shell history and package log files).
//!
//! `#[ignore]`d so a plain `cargo test` reports them as ignored, never as
//! passed. CI fetches the samples and runs them with `--include-ignored`,
//! where a missing tree makes them fail. The value-by-value comparisons are
//! tools/linux-eval: compare_tools.py (last, lastb, lastlog, utmpdump,
//! ausearch, bash, zsh, fish) and plaso_linux.py; tools/verify_output.py
//! reads every record and line again.

mod common;
use common::*;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

fn tree() -> PathBuf {
    let p = std::env::var_os("FORENSICAT_LINUX_SAMPLES")
        .map(PathBuf::from)
        .unwrap_or_else(|| Path::new(env!("CARGO_MANIFEST_DIR")).join(".samples-linux"));
    assert!(
        p.join("utmp/wtmp.1").is_file(),
        "Linux samples missing in {}: run scripts/fetch-samples.sh .samples-linux tests/fixtures/linux-samples.lock",
        p.display()
    );
    p
}

/// File, events, errors, warnings.
const FILES: [(&str, u64, u64, u64); 33] = [
    ("apt_history.log", 20, 0, 0),
    ("audit.log", 11, 0, 0),
    ("audit_avc.log", 6, 0, 0),
    ("audit_corrupted.log", 6, 0, 0),
    ("audit_enriched.log", 14, 0, 0),
    ("bash_history", 4, 0, 0),
    ("bash_history_desync", 5, 0, 0),
    ("dpkg.log", 4, 0, 0),
    ("fish_history", 10, 0, 0),
    ("selinux.log", 6, 4, 0),
    ("syslog/syslog", 16, 0, 0),
    ("syslog/syslog_chromeos", 8, 0, 0),
    ("syslog/syslog_cron.log", 9, 0, 0),
    ("syslog/syslog_cron_debian.log", 15, 0, 0),
    ("syslog/syslog_crond.log", 42, 0, 0),
    ("syslog/syslog_cronie.log", 33, 0, 0),
    ("syslog/syslog_osx", 2, 0, 0),
    ("syslog/syslog_rsyslog", 5, 0, 0),
    ("syslog/syslog_rsyslog_SysklogdFileFormat", 9, 0, 0),
    ("syslog/syslog_rsyslog_SyslogProtocol23Format", 9, 0, 0),
    ("syslog/syslog_rsyslog_traditional", 8, 0, 0),
    ("syslog/syslog_ssh.log", 10, 0, 0),
    ("syslog/syslog_sshd_connection_end.log", 23, 0, 0),
    ("syslog/syslog_sshd_session.log", 8, 0, 0),
    ("syslog/syslog_sudo.log", 29, 0, 0),
    ("syslog/syslog_sudo_traditional.log", 9, 0, 0),
    ("utmp/utmp", 14, 0, 0),
    ("utmp/utmp_aarch64", 6, 0, 0),
    ("utmp/utmp_corrupted", 2, 3, 0),
    ("utmp/utmp_s390", 6, 0, 0),
    ("utmp/utmp_x86_64", 6, 0, 0),
    ("utmp/wtmp.1", 2, 1, 1),
    ("zsh_extended_history.txt", 4, 0, 0),
];

#[test]
#[ignore = "needs the Linux samples (scripts/fetch-samples.sh .samples-linux tests/fixtures/linux-samples.lock)"]
fn public_linux_samples_decode_with_exact_counts() {
    let t = tree();
    let before = snapshot(&t);
    let out = tmp("linux-samples").join("out");
    let o = run(&t, &out, &["--bodyfile"]);
    // 3: damaged files among them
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
            let rel = f["relative_path"].as_str().unwrap();
            let disposition = if n("errors") > 0 {
                "partial"
            } else {
                "parsed_with_events"
            };
            assert_eq!(f["disposition"], disposition, "{rel}");
            (rel, n("events"), n("errors"), n("warnings"))
        })
        .collect();
    assert_eq!(got, FILES);

    let mut kinds = BTreeMap::new();
    for e in lines(&out.join("timeline.jsonl")) {
        let a = e["source"]["artifact"].as_str().unwrap();
        let status = e["time"]["status"].as_str().unwrap();
        // no sample says which zone or year it is from: none is converted
        if status == "local" {
            assert!(e["time"]["value"].is_null());
            assert!(!e["time"]["reason"].as_str().unwrap().is_empty());
        }
        *kinds
            .entry(format!("{a}/{}/{status}", e[a]["kind"].as_str().unwrap()))
            .or_insert(0u64) += 1;
    }
    let want: BTreeMap<String, u64> = [
        ("linux_audit/access_control/valid", 8),
        ("linux_audit/account_change/valid", 4),
        ("linux_audit/account_check/valid", 5),
        ("linux_audit/authentication/valid", 3),
        ("linux_audit/login_session/valid", 2),
        ("linux_audit/program_executed/valid", 9),
        ("linux_audit/record/valid", 6),
        ("linux_audit/service_started/valid", 1),
        ("linux_audit/session_started/valid", 2),
        ("linux_audit/sudo_command/valid", 1),
        ("linux_audit/system_call/valid", 2),
        ("linux_login_records/boot/valid", 1),
        ("linux_login_records/clock_new_time/valid", 3),
        ("linux_login_records/clock_old_time/valid", 3),
        ("linux_login_records/empty/valid", 3),
        ("linux_login_records/login/valid", 15),
        ("linux_login_records/login_process/valid", 6),
        ("linux_login_records/logout/valid", 4),
        ("linux_login_records/runlevel/valid", 1),
        ("linux_syslog/anacron_job_ended/local", 5),
        ("linux_syslog/anacron_job_started/local", 5),
        ("linux_syslog/authentication_failure/local", 2),
        ("linux_syslog/authentication_failure/valid", 3),
        ("linux_syslog/cron_command/local", 17),
        ("linux_syslog/cron_command/valid", 2),
        ("linux_syslog/crontab_deleted/local", 2),
        ("linux_syslog/crontab_deleted/valid", 1),
        ("linux_syslog/crontab_edited/local", 2),
        ("linux_syslog/crontab_edited/valid", 2),
        ("linux_syslog/crontab_listed/local", 2),
        ("linux_syslog/crontab_listed/valid", 2),
        ("linux_syslog/crontab_replaced/local", 3),
        ("linux_syslog/crontab_replaced/valid", 2),
        ("linux_syslog/message/local", 85),
        ("linux_syslog/message/valid", 30),
        ("linux_syslog/session_closed/local", 1),
        ("linux_syslog/session_closed/valid", 2),
        ("linux_syslog/session_opened/local", 1),
        ("linux_syslog/session_opened/valid", 2),
        ("linux_syslog/ssh_connection/local", 1),
        ("linux_syslog/ssh_connection_closed/valid", 9),
        ("linux_syslog/ssh_disconnected/local", 2),
        ("linux_syslog/ssh_disconnected/valid", 8),
        ("linux_syslog/ssh_invalid_user/valid", 2),
        ("linux_syslog/ssh_login_accepted/local", 9),
        ("linux_syslog/ssh_login_accepted/valid", 1),
        ("linux_syslog/ssh_login_failed/local", 5),
        ("linux_syslog/ssh_login_failed/valid", 2),
        ("linux_syslog/sudo_command/local", 3),
        ("linux_syslog/sudo_command/valid", 18),
        ("linux_syslog/sudo_command_continued/valid", 1),
        ("linux_syslog/sudo_denied/local", 1),
        ("linux_syslog/sudo_denied/valid", 2),
        ("package_log/package_installed/local", 1),
        ("package_log/package_log/local", 2),
        ("package_log/package_status/local", 1),
        ("package_log/package_transaction_ended/local", 10),
        ("package_log/package_transaction_started/local", 10),
        ("shell_history/command/missing", 1),
        ("shell_history/command/valid", 22),
    ]
    .into_iter()
    .map(|(k, n)| (k.to_string(), n))
    .collect();
    assert_eq!(kinds, want);
}
