//! The other files of a browser profile on the pinned public samples
//! (tests/fixtures/browser-files-samples.lock: test data of Plaso, Hindsight and
//! dissect.target).
//!
//! `#[ignore]`d so a plain `cargo test` reports them as ignored, never as
//! passed. CI fetches the samples and runs them with `--include-ignored`,
//! where a missing tree makes them fail. The event-by-event comparisons are
//! tools/browser-eval/run_profile.sh; tools/verify_output.py reads every event
//! again; tests/browser_files.rs has made-up and damaged files.

mod common;
use common::*;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

fn tree() -> PathBuf {
    let p = std::env::var_os("FORENSICAT_BROWSER_FILES_SAMPLES")
        .map(PathBuf::from)
        .unwrap_or_else(|| Path::new(env!("CARGO_MANIFEST_DIR")).join(".samples-browser-files"));
    assert!(
        p.join("plaso/Preferences").is_file(),
        "browser file samples missing in {}: run scripts/fetch-samples.sh .samples-browser-files tests/fixtures/browser-files-samples.lock",
        p.display()
    );
    p
}

/// File, events, disposition.
#[rustfmt::skip]
const FILES: [(&str, u64, &str); 38] = [
("dissect/chrome/dpapi/windows_10/User_Data/Default/Login Data", 4, "parsed_with_events"),
("dissect/chrome/dpapi/windows_10/User_Data/Default/Preferences", 4, "parsed_with_events"),
("dissect/chrome/dpapi/windows_10/User_Data/Default/Secure Preferences", 8, "parsed_with_events"),
("dissect/chrome/dpapi/windows_11/User_Data/Default/Login Data", 4, "parsed_with_events"),
("dissect/chrome/generic/Login Data", 4, "parsed_with_events"),
("dissect/chrome/generic/Preferences", 21, "parsed_with_events"),
("dissect/chrome/generic/Secure Preferences", 16, "parsed_with_events"),
("dissect/chromium/Login Data", 4, "parsed_with_events"),
("dissect/chromium/Preferences", 12, "parsed_with_events"),
("dissect/chromium/Secure Preferences", 8, "parsed_with_events"),
("dissect/chromium/unix/basic/Login Data", 4, "parsed_with_events"),
("dissect/chromium/unix/gnome/Login Data", 2, "parsed_with_events"),
("dissect/edge/Login Data", 4, "parsed_with_events"),
("dissect/edge/Preferences", 51, "parsed_with_events"),
("dissect/edge/Secure Preferences", 53, "parsed_with_events"),
("dissect/firefox/android/org.mozilla.vrbrowser/files/mozilla/act660uy.default/extensions.json", 5, "parsed_with_events"),
("dissect/firefox/generic/extensions.json", 4, "parsed_with_events"),
("dissect/firefox/generic/logins.json", 6, "parsed_with_events"),
("dissect/firefox/passwords/144.0/logins.json", 6, "parsed_with_events"),
("dissect/firefox/passwords/primary/logins.json", 3, "parsed_with_events"),
("dissect/opera/Login Data", 3, "parsed_with_events"),
("dissect/opera/Secure Preferences", 67, "parsed_with_events"),
("hindsight/firefox/cache2/entries/FIXTUREENTRY00000000000000000000FIXTURE0", 3, "parsed_with_events"),
("hindsight/firefox/extensions.json", 2, "parsed_with_events"),
("hindsight/firefox/logins.json", 3, "parsed_with_events"),
("plaso/Preferences", 33, "parsed_with_events"),
("plaso/chrome_cache/data_0", 0, "parsed_no_events"),
("plaso/chrome_cache/data_1", 0, "parsed_no_events"),
("plaso/chrome_cache/data_2", 0, "parsed_no_events"),
("plaso/chrome_cache/data_3", 0, "parsed_no_events"),
("plaso/chrome_cache/f_000001", 0, "unsupported"),
("plaso/chrome_cache/index", 651, "parsed_with_events"),
("plaso/firefox_cache/cache2/0EDDF8C091E2FED62E44BEDDDC1723F5BF38FE4F", 2, "parsed_with_events"),
("plaso/firefox_cache/cache2/0FC75AE83A9F7CAEFD982F3A793D9CDE5166ECD2", 2, "parsed_with_events"),
("plaso/firefox_cache/cache2/1F4B3A4FC81FB19C530758231FA54313BE8F6FA2", 3, "parsed_with_events"),
("plaso/firefox_cache/cache2/9E599395B8E39ED759C56FC9CD6BBD80FBB426DC", 2, "parsed_with_events"),
("plaso/firefox_cache/cache2/C966EB70794E44E7E3E8A260106D0C72439AF65B", 0, "unsupported"),
("plaso/firefox_cache/firefox28/_CACHE_001_", 0, "unsupported"),
];

#[test]
#[ignore = "needs the browser file samples (scripts/fetch-samples.sh .samples-browser-files tests/fixtures/browser-files-samples.lock)"]
fn public_browser_files_decode_with_exact_counts() {
    let t = tree();
    let before = snapshot(&t);
    let out = tmp("browser-files-samples").join("out");
    let o = run(&t, &out, &["--bodyfile"]);
    assert_eq!(code(&o), 0, "{}", String::from_utf8_lossy(&o.stderr));
    assert_eq!(snapshot(&t), before, "inputs changed");
    let m = manifest(&out);
    assert_eq!(m["status"], "complete");
    assert_eq!(m["verification"]["readback"], "passed");
    assert_eq!(m["totals"]["error_lines"], 0);
    assert_eq!(m["totals"]["warning_lines"], 0);
    let got: Vec<_> = m["files"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| {
            let s = |k: &str| f[k].as_str().unwrap();
            (
                s("relative_path"),
                f["events"].as_u64().unwrap(),
                s("disposition"),
            )
        })
        .collect();
    assert_eq!(got, FILES);

    let mut kinds = BTreeMap::new();
    for e in lines(&out.join("timeline.jsonl")) {
        let a = e["source"]["artifact"].as_str().unwrap();
        let (kind, status) = (
            e[a]["kind"].as_str().unwrap(),
            e["time"]["status"].as_str().unwrap(),
        );
        *kinds.entry(format!("{a}/{kind}/{status}")).or_insert(0u64) += 1;
    }
    let want: BTreeMap<String, u64> = [
        ("chromium_cache/cache_entry_created/valid", 217),
        ("chromium_cache/cache_entry_used/valid", 217),
        ("chromium_cache/cache_response/valid", 217),
        ("chromium_logins/login_password_changed/valid", 14),
        ("chromium_logins/login_saved/valid", 14),
        ("chromium_logins/login_used/valid", 1),
        ("chromium_preferences/browser_closed/valid", 1),
        ("chromium_preferences/browser_session/valid", 38),
        ("chromium_preferences/browsing_data_cleared/valid", 1),
        ("chromium_preferences/download_completed/valid", 3),
        ("chromium_preferences/extension_installed/missing", 25),
        ("chromium_preferences/extension_installed/valid", 83),
        ("chromium_preferences/extension_update_check/valid", 2),
        ("chromium_preferences/extension_updated/valid", 63),
        ("chromium_preferences/profile_created/missing", 2),
        ("chromium_preferences/profile_created/valid", 4),
        ("chromium_preferences/profile_last_used/valid", 3),
        ("chromium_preferences/site_permission_set/valid", 31),
        ("chromium_preferences/site_permission_used/valid", 7),
        ("chromium_preferences/site_used/valid", 10),
        ("firefox_addons/extension_installed/valid", 8),
        ("firefox_addons/extension_updated/valid", 3),
        ("firefox_cache/cache_entry_expires/valid", 2),
        ("firefox_cache/cache_entry_fetched/valid", 5),
        ("firefox_cache/cache_entry_modified/valid", 5),
        ("firefox_logins/login_password_changed/valid", 6),
        ("firefox_logins/login_saved/valid", 6),
        ("firefox_logins/login_used/valid", 6),
    ]
    .iter()
    .map(|(k, n)| (k.to_string(), *n))
    .collect();
    assert_eq!(kinds, want);
}
