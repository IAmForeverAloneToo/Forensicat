//! Windows databases and files on the pinned public samples
//! (tests/fixtures/windb-samples.lock): User Access Logging, EventTranscript,
//! app permissions, Notepad and error reports. Recall has no public sample;
//! tests/windb.rs reads a made-up one.
//!
//! `#[ignore]`d so a plain `cargo test` reports them as ignored, never as
//! passed. CI fetches the samples and runs them with `--include-ignored`,
//! where a missing tree makes them fail. The value-by-value comparisons are
//! tools/windb-eval (Plaso, dissect.target); tools/verify_output.py reads
//! every event again.

mod common;
use common::*;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

fn tree() -> PathBuf {
    let p = std::env::var_os("FORENSICAT_WINDB_SAMPLES")
        .map(PathBuf::from)
        .unwrap_or_else(|| Path::new(env!("CARGO_MANIFEST_DIR")).join(".samples-windb"));
    assert!(
        p.join("eventtranscript/EventTranscript.db").is_file(),
        "Windows database samples missing in {}: run scripts/fetch-samples.sh .samples-windb tests/fixtures/windb-samples.lock",
        p.display()
    );
    p
}

/// File, events, errors, warnings, disposition.
#[rustfmt::skip]
const FILES: [(&str, u64, u64, u64, &str); 89] = [
("eventtranscript/EventTranscript.db", 2526, 0, 0, "parsed_with_events"),
("notepad/dissect/tabstate_1/TabState/3d0cc86e-dfc9-4f16-b74a-918c2c24188c.bin", 1, 0, 0, "parsed_with_events"),
("notepad/dissect/tabstate_1/TabState/3f915e17-cf6c-462b-9bd1-2f23314cb979.bin", 1, 0, 0, "parsed_with_events"),
("notepad/dissect/tabstate_1/TabState/85167c9d-aac2-4469-ae44-db5dccf8f7f4.bin", 1, 0, 0, "parsed_with_events"),
("notepad/dissect/tabstate_1/TabState/appclosed_saved_and_deletions.bin", 1, 0, 0, "parsed_with_events"),
("notepad/dissect/tabstate_1/TabState/appclosed_unsaved.bin", 1, 0, 0, "parsed_with_events"),
("notepad/dissect/tabstate_1/TabState/ba291ccd-f1c3-4ca8-949c-c01f6633789d.bin", 1, 0, 0, "parsed_with_events"),
("notepad/dissect/tabstate_1/TabState/c515e86f-08b3-4d76-844a-cddfcd43fcbb.bin", 1, 0, 0, "parsed_with_events"),
("notepad/dissect/tabstate_1/TabState/cfe38135-9dca-4480-944f-d5ea0e1e589f.bin", 1, 0, 0, "parsed_with_events"),
("notepad/dissect/tabstate_1/TabState/dae80df8-e1e5-4996-87fe-b453f63fcb19.bin", 1, 0, 0, "parsed_with_events"),
("notepad/dissect/tabstate_1/TabState/e609218e-94f2-45fa-84e2-f29df2190b26.bin", 1, 0, 0, "parsed_with_events"),
("notepad/dissect/tabstate_1/TabState/lots-of-deletions.bin", 1, 0, 0, "parsed_with_events"),
("notepad/dissect/tabstate_1/TabState/new-format.bin", 1, 0, 0, "parsed_with_events"),
("notepad/dissect/tabstate_1/TabState/saved.bin", 1, 0, 0, "parsed_with_events"),
("notepad/dissect/tabstate_1/TabState/stored_unsaved_with_new_data.bin", 1, 0, 0, "parsed_with_events"),
("notepad/dissect/tabstate_1/TabState/unsaved-with-deletions.bin", 1, 0, 0, "parsed_with_events"),
("notepad/dissect/tabstate_1/TabState/unsaved.bin", 1, 0, 0, "parsed_with_events"),
("notepad/dissect/tabstate_1/TabState/wrong-checksum.bin", 1, 1, 0, "partial"),
("notepad/dissect/tabstate_2/TabState/397a9517-0945-41f4-9e33-39465b1f2c34.0.bin", 1, 0, 0, "parsed_with_events"),
("notepad/dissect/tabstate_2/TabState/397a9517-0945-41f4-9e33-39465b1f2c34.bin", 1, 0, 0, "parsed_with_events"),
("notepad/dissect/tabstate_2/TabState/cf38be48-975f-4900-89bd-9c335c279ff7.0.bin", 1, 0, 0, "parsed_with_events"),
("notepad/dissect/tabstate_2/TabState/cf38be48-975f-4900-89bd-9c335c279ff7.bin", 1, 0, 0, "parsed_with_events"),
("notepad/dissect/tabstate_2/TabState/d312d65e-1cfa-4ed6-b50c-ceec704893aa.0.bin", 1, 0, 0, "parsed_with_events"),
("notepad/dissect/tabstate_2/TabState/d312d65e-1cfa-4ed6-b50c-ceec704893aa.bin", 1, 0, 0, "parsed_with_events"),
("notepad/dissect/tabstate_2/TabState/f3db536b-f5f2-4396-a860-6ec098c3ef0a.0.bin", 1, 0, 0, "parsed_with_events"),
("notepad/dissect/tabstate_2/TabState/f3db536b-f5f2-4396-a860-6ec098c3ef0a.bin", 1, 0, 0, "parsed_with_events"),
("notepad/ogmini/testapp/CarriageReturn/TabState/MacintoshCR.bin", 1, 0, 0, "parsed_with_events"),
("notepad/ogmini/testapp/CarriageReturn/TabState/UnixLF.bin", 1, 0, 0, "parsed_with_events"),
("notepad/ogmini/testapp/CarriageReturn/TabState/WindowsCRLF.bin", 1, 0, 0, "parsed_with_events"),
("notepad/ogmini/testapp/Encoding/TabState/EncodingANSI.bin", 1, 0, 0, "parsed_with_events"),
("notepad/ogmini/testapp/Encoding/TabState/EncodingUTF16BE.bin", 1, 0, 0, "parsed_with_events"),
("notepad/ogmini/testapp/Encoding/TabState/EncodingUTF16LE.bin", 1, 0, 0, "parsed_with_events"),
("notepad/ogmini/testapp/Encoding/TabState/EncodingUTF8.bin", 1, 0, 0, "parsed_with_events"),
("notepad/ogmini/testapp/Encoding/TabState/EncodingUTF8BOM.bin", 1, 0, 0, "parsed_with_events"),
("notepad/ogmini/testapp/SavedFile/TabState/SavedFile-LargeCopyPaste-Closed.bin", 1, 0, 0, "parsed_with_events"),
("notepad/ogmini/testapp/SavedFile/TabState/SavedFile-LargeCopyPaste-NotClosed.bin", 1, 0, 0, "parsed_with_events"),
("notepad/ogmini/testapp/SavedFile/TabState/SavedFile-Long.0.bin", 1, 0, 0, "parsed_with_events"),
("notepad/ogmini/testapp/SavedFile/TabState/SavedFile-Long.1.bin", 0, 0, 0, "unsupported"),
("notepad/ogmini/testapp/SavedFile/TabState/SavedFile-Long.bin", 1, 0, 0, "parsed_with_events"),
("notepad/ogmini/testapp/SavedFile/TabState/SavedFile-Selection.0.bin", 1, 0, 0, "parsed_with_events"),
("notepad/ogmini/testapp/SavedFile/TabState/SavedFile-Selection.1.bin", 0, 0, 0, "unsupported"),
("notepad/ogmini/testapp/SavedFile/TabState/SavedFile-Selection.bin", 1, 0, 0, "parsed_with_events"),
("notepad/ogmini/testapp/SavedFile/TabState/SavedFile-Short.0.bin", 1, 0, 0, "parsed_with_events"),
("notepad/ogmini/testapp/SavedFile/TabState/SavedFile-Short.1.bin", 0, 0, 0, "unsupported"),
("notepad/ogmini/testapp/SavedFile/TabState/SavedFile-Short.bin", 1, 0, 0, "parsed_with_events"),
("notepad/ogmini/testapp/SavedFile/TabState/SavedFile-UnsavedChanges-Closed.bin", 1, 0, 0, "parsed_with_events"),
("notepad/ogmini/testapp/SavedFile/TabState/SavedFile-UnsavedChanges-NotClosed.bin", 1, 0, 0, "parsed_with_events"),
("notepad/ogmini/testapp/TabState/WordWrapOff.0.bin", 1, 0, 0, "parsed_with_events"),
("notepad/ogmini/testapp/TabState/WordWrapOff.1.bin", 0, 0, 0, "unsupported"),
("notepad/ogmini/testapp/TabState/WordWrapOff.bin", 1, 0, 0, "parsed_with_events"),
("notepad/ogmini/testapp/TabState/WordWrapOn.bin", 1, 0, 0, "parsed_with_events"),
("notepad/ogmini/xunit/11.2504.62.0/TabState/00bc8eb6-b8bb-459b-973a-a998b734b47c.0.bin", 1, 0, 0, "parsed_with_events"),
("notepad/ogmini/xunit/11.2504.62.0/TabState/00bc8eb6-b8bb-459b-973a-a998b734b47c.1.bin", 0, 0, 0, "unsupported"),
("notepad/ogmini/xunit/11.2504.62.0/TabState/00bc8eb6-b8bb-459b-973a-a998b734b47c.bin", 1, 0, 0, "parsed_with_events"),
("notepad/ogmini/xunit/11.2504.62.0/TabState/1d971dfe-9e67-4849-a7e5-a46f4100ad0b.0.bin", 1, 0, 0, "parsed_with_events"),
("notepad/ogmini/xunit/11.2504.62.0/TabState/1d971dfe-9e67-4849-a7e5-a46f4100ad0b.1.bin", 1, 0, 0, "parsed_with_events"),
("notepad/ogmini/xunit/11.2504.62.0/TabState/1d971dfe-9e67-4849-a7e5-a46f4100ad0b.bin", 1, 0, 0, "parsed_with_events"),
("notepad/ogmini/xunit/11.2504.62.0/TabState/215c7345-13c2-440a-b6bb-df737db3f327.bin", 1, 0, 0, "parsed_with_events"),
("notepad/ogmini/xunit/11.2504.62.0/TabState/3249c0ef-a5ef-4dc6-bb00-b84a1dab317f.bin", 1, 0, 0, "parsed_with_events"),
("notepad/ogmini/xunit/11.2504.62.0/TabState/8508552a-b3e8-46d6-9203-9c75dd0b24a5.0.bin", 1, 0, 0, "parsed_with_events"),
("notepad/ogmini/xunit/11.2504.62.0/TabState/8508552a-b3e8-46d6-9203-9c75dd0b24a5.1.bin", 0, 0, 0, "unsupported"),
("notepad/ogmini/xunit/11.2504.62.0/TabState/8508552a-b3e8-46d6-9203-9c75dd0b24a5.bin", 1, 0, 0, "parsed_with_events"),
("notepad/ogmini/xunit/11.2504.62.0/TabState/abb3d672-e5d2-4994-9bc3-483a44805b16.bin", 1, 0, 0, "parsed_with_events"),
("notepad/ogmini/xunit/11.2504.62.0/WindowState/7e53e928-c430-4045-95f5-0619f1d906dd.0.bin", 1, 0, 0, "parsed_with_events"),
("notepad/ogmini/xunit/11.2504.62.0/WindowState/7e53e928-c430-4045-95f5-0619f1d906dd.1.bin", 1, 0, 0, "parsed_with_events"),
("permissions/CapabilityAccessManager.db", 5, 0, 0, "parsed_with_events"),
("permissions/NTUSER_BAGMRU.DAT", 6744, 1, 0, "partial"),
("ual/dissect/Current.mdb", 56, 0, 0, "parsed_with_events"),
("ual/dissect/SystemIdentity.mdb", 4, 0, 0, "parsed_with_events"),
("ual/plaso/SystemIdentity.mdb", 4, 0, 0, "parsed_with_events"),
("ual/win2012r2/Current.mdb", 0, 0, 1, "parsed_no_events"),
("ual/win2012r2/SystemIdentity.mdb", 6, 0, 0, "parsed_with_events"),
("ual/win2016/Current.jfm", 0, 0, 0, "unsupported"),
("ual/win2016/Current.mdb", 6, 0, 1, "parsed_with_events"),
("ual/win2016/Svc.chk", 0, 0, 0, "unsupported"),
("ual/win2016/SystemIdentity.mdb", 6, 0, 0, "parsed_with_events"),
("ual/win2016/{8FA5CCA3-2D3D-446F-95F7-984E0701F416}.mdb", 6, 0, 0, "parsed_with_events"),
("ual/win2019/Current.jfm", 0, 0, 0, "unsupported"),
("ual/win2019/Current.mdb", 2, 0, 0, "parsed_with_events"),
("ual/win2019/Svc.chk", 0, 0, 0, "unsupported"),
("ual/win2019/SystemIdentity.mdb", 2, 0, 0, "parsed_with_events"),
("ual/win2019/{32D77B8F-140E-4668-8289-F964D6E7C2F3}.mdb", 0, 0, 0, "parsed_no_events"),
("wer/dissect/wer_test.tmp.WERInternalMetadata.xml", 0, 0, 0, "unsupported"),
("wer/dissect/wer_test.wer", 1, 0, 0, "parsed_with_events"),
("wer/dissect/wer_test_no_bom.wer", 2, 0, 0, "parsed_with_events"),
("wer/museum/Critical_10.0.19041.1371__9b9b6f9bd62bf20cf5cc69b27928aa740b8f32_00000000_4318f466-4848-4745-bb07-3d7718c6d5df/Report.wer", 2, 0, 0, "parsed_with_events"),
("wer/museum/Critical_10.0.19041.1525__c8347ab5e3814d3ba2ce6b79a36172f8ebb873a6_00000000_f645636f-91b0-4fa5-8f72-f4c27e9e99ce/Report.wer", 2, 0, 0, "parsed_with_events"),
("wer/museum/NonCritical_Update;_183f775fdf90f6db3692fe79fbdbf166d394f_00000000_28961b78-8919-41e1-9d52-b51e097f127a/Report.wer", 2, 0, 0, "parsed_with_events"),
("wer/museum/NonCritical_Update;_183f775fdf90f6db3692fe79fbdbf166d394f_00000000_2a4190e6-61ae-491a-a9e1-60a1eea50d0d/Report.wer", 2, 0, 0, "parsed_with_events"),
];

#[test]
#[ignore = "needs the Windows database samples (scripts/fetch-samples.sh .samples-windb tests/fixtures/windb-samples.lock)"]
fn public_windows_databases_decode_with_exact_counts() {
    let t = tree();
    let before = snapshot(&t);
    let out = tmp("windb-samples").join("out");
    let o = run(&t, &out, &["--bodyfile"]);
    // 3: a Notepad tab damaged on purpose, and a hive without its logs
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
        let kind = match a {
            "registry_hive" => &e["registry"]["event_type"],
            "user_access_logging" => &e[a]["event"],
            _ => &e[a]["kind"],
        };
        // the hive's other events are tests/registry_samples.rs's
        if a == "registry_hive" && kind != "app_permission_use" {
            continue;
        }
        let status = e["time"]["status"].as_str().unwrap();
        *kinds
            .entry(format!("{a}/{}/{status}", kind.as_str().unwrap()))
            .or_insert(0u64) += 1;
    }
    let want: BTreeMap<String, u64> = [
        ("registry_hive/app_permission_use/valid", 8),
        ("user_access_logging/client_first_access/valid", 21),
        ("user_access_logging/client_last_access/valid", 21),
        ("user_access_logging/dns_last_seen/valid", 12),
        ("user_access_logging/role_first_seen/valid", 8),
        ("user_access_logging/role_last_seen/valid", 8),
        ("user_access_logging/system_boot/valid", 11),
        ("user_access_logging/system_identity_recorded/valid", 11),
        ("windows_app_permissions/permission_use_started/valid", 2),
        ("windows_app_permissions/permission_use_stopped/valid", 2),
        ("windows_app_permissions/program_last_observed/valid", 1),
        ("windows_error_report/error_report/valid", 6),
        ("windows_error_report/error_report_sent/valid", 5),
        ("windows_event_transcript/diagnostic_event/valid", 2526),
        ("windows_notepad/notepad_file_tab/missing", 6),
        ("windows_notepad/notepad_file_tab/valid", 19),
        ("windows_notepad/notepad_tab_state/missing", 12),
        ("windows_notepad/notepad_unsaved_tab/missing", 19),
        ("windows_notepad/notepad_window/missing", 2),
    ]
    .into_iter()
    .map(|(k, n)| (k.to_string(), n))
    .collect();
    assert_eq!(kinds, want);
}

/// A server's database cut short is an error with what could be read, never
/// a clean result.
#[test]
#[ignore = "needs the Windows database samples (scripts/fetch-samples.sh .samples-windb tests/fixtures/windb-samples.lock)"]
fn a_cut_server_log_is_reported() {
    let t = tree();
    let d = tmp("windb-cut");
    let input = d.join("in");
    std::fs::create_dir_all(&input).unwrap();
    let whole = std::fs::read(t.join("ual/dissect/Current.mdb")).unwrap();
    std::fs::write(input.join("Current.mdb"), &whole[..60 * 4096]).unwrap();
    let out = d.join("out");
    assert_eq!(code(&run(&input, &out, &[])), 3);
    let m = manifest(&out);
    assert_eq!(disposition_of(&m, "Current.mdb"), "partial");
    // the role table is before the cut; the tables of the clients, the DNS
    // names and the virtual machines are not
    assert_eq!(lines(&out.join("timeline.jsonl")).len(), 6);
    let e = lines(&out.join("errors.jsonl"));
    assert_eq!(e.len(), 3);
    assert!(e.iter().all(|e| e["code"] == "ual.damaged"));
}
