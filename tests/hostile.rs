//! Input that is made to break the parser: every find of the fuzzing
//! (docs/hostile-input.md), and evidence whose names are written to mean
//! something in the outputs.

mod common;
use common::*;
use serde_json::Value;
use std::fs;
use std::path::Path;

/// Writes a find as the files that `fuzz_targets/parser.rs` makes of it, and
/// returns what to give the program.
fn lay_out(reader: &Value, data: &[u8], dir: &Path) -> (std::path::PathBuf, bool) {
    let input = reader["input"].as_str();
    let files: Vec<&str> = match reader["files"].as_array() {
        Some(f) => f.iter().map(|f| f.as_str().unwrap()).collect(),
        None => vec![input.unwrap()],
    };
    let (head, mut rest) = data.split_at(4 * (files.len() - 1));
    let mut lens: Vec<usize> = head
        .chunks(4)
        .map(|l| u32::from_le_bytes(l.try_into().unwrap()) as usize)
        .collect();
    lens.push(usize::MAX);
    for (i, (name, n)) in files.iter().zip(lens).enumerate() {
        let (a, b) = rest.split_at(n.min(rest.len()));
        rest = b;
        if i > 0 && a.is_empty() {
            continue;
        }
        let p = dir.join(name);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, a).unwrap();
    }
    match input {
        Some(f) => (dir.join(f), true),
        None => (dir.to_path_buf(), false),
    }
}

#[test]
fn every_find_is_read_to_the_end() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let readers: Value =
        serde_json::from_slice(&fs::read(root.join("fuzz/readers.json")).unwrap()).unwrap();
    let mut n = 0;
    for dir in fs::read_dir(root.join("tests/fixtures/hostile")).unwrap() {
        let dir = dir.unwrap();
        let name = dir.file_name().into_string().unwrap();
        let reader = &readers[&name];
        assert!(reader.is_object(), "readers.json has no {name}");
        for f in fs::read_dir(dir.path()).unwrap() {
            let f = f.unwrap().path();
            let t = tmp(&format!("hostile-{name}-{n}"));
            let (input, single) = lay_out(reader, &fs::read(&f).unwrap(), &t.join("in"));
            let o = run(&input, &t.join("out"), &["--bodyfile"]);
            let said = String::from_utf8_lossy(&o.stderr);
            assert!(
                matches!(code(&o), 0 | 3) || single && code(&o) == 64,
                "{}: {said}",
                f.display()
            );
            let errors = fs::read_to_string(t.join("out/errors.jsonl")).unwrap_or_default();
            assert!(
                !said.contains("panicked") && !errors.contains("decoder_panic"),
                "{}: {said}{errors}",
                f.display()
            );
            let _ = fs::remove_dir_all(t);
            n += 1;
        }
    }
    assert!(n > 0);
}

/// Names a file can have on the system that runs this test.
#[cfg(unix)]
#[test]
fn names_do_not_become_markup() {
    let t = tmp("hostile-names");
    let names = [
        "a`<img src=x>`.evtx",
        "a\\|<img src=x>.evtx",
        "![a](x).evtx",
        "a\n\n# Forensicat timeline report\n<script>x<",
        "\u{1b}[2J\u{202e}gpj.evtx",
        "=cmd|'calc'!A0.evtx",
        "%s%n{}{0}.evtx",
        "-rf",
    ];
    let input = t.join("in");
    fs::create_dir_all(&input).unwrap();
    for n in names {
        fs::write(input.join(n), b"ElfFile\0junk").unwrap();
    }
    let o = run(&input, &t.join("out"), &["--bodyfile"]);
    assert_eq!(code(&o), 3, "{}", String::from_utf8_lossy(&o.stderr));
    let said = String::from_utf8_lossy(&o.stderr).into_owned();
    let report = fs::read_to_string(t.join("out/report.md")).unwrap();
    for text in [&said, &report] {
        assert!(!text.contains(['\u{1b}', '\u{202e}']));
    }
    assert_eq!(report.matches("\n# Forensicat timeline report").count(), 0);
    // what is not in code (where it is text) holds no HTML and no link
    for line in report.lines() {
        let mut code = false;
        let bare: String = line
            .chars()
            .filter(|&c| {
                code ^= c == '`';
                !code
            })
            .collect();
        for bad in ["<img", "<script", "](x)"] {
            assert!(!bare.contains(bad), "{line}");
        }
    }
    let m = manifest(&t.join("out"));
    let all: Vec<&str> = m["files"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["relative_path"].as_str().unwrap())
        .collect();
    for n in names {
        assert!(all.contains(&n), "{n:?} is not in the manifest as it is");
    }
    let _ = fs::remove_dir_all(t);
}
