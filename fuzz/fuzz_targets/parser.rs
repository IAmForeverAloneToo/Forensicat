//! Runs `forensicat timeline` on what libFuzzer makes, once per input: the
//! same code as the program, from finding the files to checking what was
//! written. `FUZZ_READER` names the entry of `readers.json` that says which
//! files the input becomes.
#![no_main]

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use forensicat::run::{self, Options};
use libfuzzer_sys::fuzz_target;
use serde_json::Value;

struct Reader {
    /// The files, relative to the input folder.
    files: Vec<String>,
    /// The file given as the input, when it is not the folder.
    input: Option<String>,
    dir: PathBuf,
}

fn reader() -> &'static Reader {
    static R: OnceLock<Reader> = OnceLock::new();
    R.get_or_init(|| {
        let name =
            std::env::var("FUZZ_READER").expect("FUZZ_READER names an entry of readers.json");
        let all: Value = serde_json::from_str(include_str!("../readers.json")).unwrap();
        let r = &all[&name];
        assert!(r.is_object(), "readers.json has no {name}");
        let input = r["input"].as_str().map(str::to_string);
        let files = match r["files"].as_array() {
            Some(f) => f.iter().map(|f| f.as_str().unwrap().to_string()).collect(),
            None => vec![input.clone().unwrap()],
        };
        let base = std::env::var_os("FUZZ_DIR").map_or_else(std::env::temp_dir, PathBuf::from);
        Reader {
            files,
            input,
            dir: base.join(format!("forensicat-fuzz-{name}-{}", std::process::id())),
        }
    })
}

/// Every file but the last has its length in front, as 32 bits each.
fn unpack(mut data: &[u8], n: usize) -> Option<Vec<&[u8]>> {
    let head = 4 * (n - 1);
    let lens = data.get(..head)?;
    data = &data[head..];
    let mut out = Vec::new();
    for l in lens.chunks(4) {
        let l = u32::from_le_bytes(l.try_into().unwrap()) as usize;
        let (a, b) = data.split_at(l.min(data.len()));
        out.push(a);
        data = b;
    }
    out.push(data);
    Some(out)
}

fn fresh(dir: &Path) {
    let _ = fs::remove_dir_all(dir);
    fs::create_dir_all(dir).unwrap();
}

fuzz_target!(|data: &[u8]| {
    let r = reader();
    let Some(parts) = unpack(data, r.files.len()) else {
        return;
    };
    let (input, out) = (r.dir.join("in"), r.dir.join("out"));
    fresh(&input);
    fresh(&out);
    for (i, (name, bytes)) in r.files.iter().zip(parts).enumerate() {
        if i > 0 && bytes.is_empty() {
            continue;
        }
        let p = input.join(name);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, bytes).unwrap();
    }
    let mut exports = forensicat::export::Options::default();
    exports.bodyfile = true;
    let code = run::timeline(&Options {
        input: r.input.as_ref().map_or(input.clone(), |f| input.join(f)),
        out: out.clone(),
        workers: 1,
        evidence_instance: Some("fuzz".into()),
        sort_memory_bytes: 8 << 20,
        exports,
        image: forensicat::image::Options::default(),
        sigma: Vec::new(),
        identity: Vec::new(),
    });
    // a folder is always read to its end, whatever the files in it hold; a
    // file given as the input may be refused
    let fine = code == run::EXIT_OK
        || code == run::EXIT_INPUT_PROBLEMS
        || (code == run::EXIT_USAGE && r.input.is_some());
    if !fine {
        let why = fs::read_to_string(out.join("manifest.json")).unwrap_or_default();
        panic!("the run ended with {code}: {why}");
    }
});
