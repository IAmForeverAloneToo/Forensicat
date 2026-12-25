//! Gives what libFuzzer makes to one parser of pounce or of the library that
//! both programs share. `FUZZ_READER` is `pounce_` and its name.
#![no_main]

use std::path::PathBuf;
use std::sync::OnceLock;

use forensicat_core::{manifest::Manifest, status::Status, tar, targets};
use libfuzzer_sys::fuzz_target;

static R: OnceLock<(String, PathBuf)> = OnceLock::new();

fuzz_target!(|data: &[u8]| {
    let (what, dir) = R.get_or_init(|| {
        let r = std::env::var("FUZZ_READER").expect("FUZZ_READER names a parser");
        let base = std::env::var_os("FUZZ_DIR").map_or_else(std::env::temp_dir, PathBuf::from);
        let dir = base.join(format!("pounce-fuzz-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        (r.strip_prefix("pounce_").unwrap_or(&r).to_string(), dir)
    });
    match what.as_str() {
        "tar" => {
            let mut t = tar::Reader::new(data);
            // a header is 512 bytes, so there are never more entries
            for n in 0.. {
                assert!(n <= data.len() / 512, "more entries than there are headers");
                match t.next_item() {
                    Ok(Some(_)) if t.copy_data(&mut std::io::sink()).is_ok() => {}
                    _ => break,
                }
            }
        }
        "manifest" => {
            if let Ok(m) = serde_json::from_slice::<Manifest>(data) {
                forensicat_core::unread::reasons(&m);
                m.to_bytes();
            }
        }
        "status" => {
            let _ = serde_json::from_slice::<Status>(data);
        }
        "targets" => {
            let _ = targets::parse_list(&String::from_utf8_lossy(data));
        }
        _ => pounce::fuzz::one(what, data, dir),
    }
});
