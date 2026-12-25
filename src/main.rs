use std::path::PathBuf;
use std::process::ExitCode;

use forensicat::run::{self, Options, EXIT_USAGE};

const USAGE: &str = "\
usage: forensicat timeline <input-directory | collection.zip | disk-image | pounce collection> --out <output-directory> [options]
       forensicat verify <pounce collection> [--manifest-sha256 <hex>] [--identity <key-file>]

Reads already-collected Windows artifacts under <input-directory> (recursively),
or inside a ZIP of a collection, read in place: each member gets the path it
would have once extracted. Or reads an acquired disk image in place (E01,
raw or split raw, VHD, VHDX, VMDK): every NTFS, FAT and exFAT volume, and
each NTFS volume's shadow copies as evidence instances of their own; files
are named <volume>/<path>, the volume being p<N> (partition N) or
p<N>-vss<M> (its M-th shadow copy, oldest first). Writes timeline.jsonl, timeline.l2t.csv,
errors.jsonl, report.md and manifest.json to <output-directory>, which must
not exist yet or be empty.
A pounce collection (<name>.tar.zst or .tar.xz with <name>.manifest.json beside
it) is verified against its manifest while it is unpacked into the output's
work folder, and read like the folder it unpacks to; one that does not verify
is not read. One in parts (<name>.tar.zst.0001 and so on) is named by any of
them; an encrypted one (.age) needs --identity. forensicat verify runs the same
check on its own (exit 0 intact, 3 intact but the collector recorded partial or
failed files, 2 not intact, 4 encrypted and no key given, so that its files were
only compared with the hashes in the status file). When something is damaged it
names every file that is affected.
timeline.jsonl is authoritative; the l2tcsv and body file exports hold whole
seconds in UTC and keep the full time in a text column.

options:
  --out <dir>                  output directory (required)
  --workers <n>                threads that decode files, write the exports and
                               build the pivots (default: CPU count, max 16)
  --evidence-instance <label>  label stored on every event and error
                               (default: the input directory's name, or the
                               ZIP's or image's name without its extension)
  --sort-memory-mb <n>         memory for sorting before spilling to disk (default 256)
  --no-l2tcsv                  do not write timeline.l2t.csv (Plaso l2tcsv, UTC)
  --bodyfile                   also write timeline.body (TSK 3 body file, UTC seconds)
  --image-files <artifacts|all>  from a disk image, read the files pounce would
                               collect and those Forensicat decodes, chosen by
                               path (default), or every allocated file
  --identity <key-file>        the private key that opens an encrypted pounce
                               collection, as age-keygen wrote it (repeatable)
  --no-vss                     from a disk image, do not read shadow copies
  --sigma <file-or-directory>  run the Sigma rules there over the event log
                               records (repeatable; *.yml and *.yaml, read
                               recursively); writes sigma/hits.jsonl and
                               sigma/rules.jsonl
  -h, --help                   this help
  -V, --version                version

exit status: 0 complete; 3 complete but some inputs failed, were partial or
unreadable, or a Sigma rule document was invalid; 2 failed (output not
usable); 64 usage error.";

/// See Cargo.toml: musl's own allocator is slow with several threads.
#[cfg(target_env = "musl")]
#[global_allocator]
static ALLOCATOR: mimalloc::MiMalloc = mimalloc::MiMalloc;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    ExitCode::from(real_main(args) as u8)
}

fn real_main(args: Vec<String>) -> i32 {
    if args.iter().any(|a| a == "-h" || a == "--help") || args.is_empty() {
        println!("{USAGE}");
        return if args.is_empty() { EXIT_USAGE } else { 0 };
    }
    if args.iter().any(|a| a == "-V" || a == "--version") {
        println!(
            "forensicat {} (EVTX decoder: {} {}; $MFT decoder: {} {}; $LogFile decoder: {} {})",
            run::TOOL_VERSION,
            run::DECODER,
            run::DECODER_SOURCE,
            forensicat::mft_source::DECODER,
            forensicat::mft_source::DECODER_SOURCE,
            forensicat::ntfs::LOG_DECODER,
            forensicat::ntfs::LOG_DECODER_SOURCE
        );
        return 0;
    }
    if args[0] == "verify" {
        return verify_cmd(&args[1..]);
    }
    if args[0] != "timeline" {
        eprintln!("forensicat: unknown command {:?}\n\n{USAGE}", args[0]);
        return EXIT_USAGE;
    }
    let mut input = None;
    let mut out = None;
    let mut workers = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1)
        .min(16);
    let mut evidence_instance = None;
    let mut sort_mb: usize = 256;
    let mut exports = forensicat::export::Options::default();
    let mut image = forensicat::image::Options::default();
    let mut sigma = Vec::new();
    let mut identity = Vec::new();
    let mut it = args[1..].iter();
    while let Some(a) = it.next() {
        let mut val = |name: &str| -> Result<String, i32> {
            it.next().cloned().ok_or_else(|| {
                eprintln!("forensicat: {name} needs a value");
                EXIT_USAGE
            })
        };
        match a.as_str() {
            "--out" => match val("--out") {
                Ok(v) => out = Some(PathBuf::from(v)),
                Err(c) => return c,
            },
            "--workers" => match val("--workers").map(|v| v.parse::<usize>()) {
                Ok(Ok(n)) if (1..=256).contains(&n) => workers = n,
                Ok(_) => {
                    eprintln!("forensicat: --workers must be 1..256");
                    return EXIT_USAGE;
                }
                Err(c) => return c,
            },
            "--evidence-instance" => match val("--evidence-instance") {
                Ok(v) if !v.is_empty() => evidence_instance = Some(v),
                Ok(_) => {
                    eprintln!("forensicat: --evidence-instance must not be empty");
                    return EXIT_USAGE;
                }
                Err(c) => return c,
            },
            "--sort-memory-mb" => match val("--sort-memory-mb").map(|v| v.parse::<usize>()) {
                Ok(Ok(n)) if n >= 1 => sort_mb = n,
                Ok(_) => {
                    eprintln!("forensicat: --sort-memory-mb must be at least 1");
                    return EXIT_USAGE;
                }
                Err(c) => return c,
            },
            "--sigma" => match val("--sigma") {
                Ok(v) if !v.is_empty() => sigma.push(PathBuf::from(v)),
                Ok(_) => {
                    eprintln!("forensicat: --sigma must not be empty");
                    return EXIT_USAGE;
                }
                Err(c) => return c,
            },
            "--identity" => match val("--identity") {
                Ok(v) => identity.push(PathBuf::from(v)),
                Err(c) => return c,
            },
            "--no-l2tcsv" => exports.l2tcsv = false,
            "--no-vss" => image.shadow_copies = false,
            "--image-files" => match val("--image-files").as_deref() {
                Ok("artifacts") => image.all_files = false,
                Ok("all") => image.all_files = true,
                Ok(_) => {
                    eprintln!("forensicat: --image-files must be artifacts or all");
                    return EXIT_USAGE;
                }
                Err(c) => return *c,
            },
            "--bodyfile" => exports.bodyfile = true,
            s if s.starts_with('-') => {
                eprintln!("forensicat: unknown option {s}\n\n{USAGE}");
                return EXIT_USAGE;
            }
            s => {
                if input.is_some() {
                    eprintln!("forensicat: more than one input given");
                    return EXIT_USAGE;
                }
                input = Some(PathBuf::from(s));
            }
        }
    }
    let (Some(input), Some(out)) = (input, out) else {
        eprintln!(
            "forensicat: timeline needs <input-directory, ZIP or disk image> and --out <output-directory>\n\n{USAGE}"
        );
        return EXIT_USAGE;
    };
    run::timeline(&Options {
        input,
        out,
        workers,
        evidence_instance,
        sort_memory_bytes: sort_mb * 1024 * 1024,
        exports,
        image,
        sigma,
        identity,
    })
}

/// `forensicat verify <collection> [--manifest-sha256 <hex>] [--identity <file>]`.
fn verify_cmd(args: &[String]) -> i32 {
    let mut path = None;
    let mut expected = None;
    let mut identity = Vec::new();
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--manifest-sha256" => match it.next() {
                Some(v) => expected = Some(v.clone()),
                None => {
                    eprintln!("forensicat: --manifest-sha256 needs a value");
                    return EXIT_USAGE;
                }
            },
            "--identity" => match it.next() {
                Some(v) => identity.push(PathBuf::from(v)),
                None => {
                    eprintln!("forensicat: --identity needs a value");
                    return EXIT_USAGE;
                }
            },
            _ if a.starts_with('-') => {
                eprintln!("forensicat: unknown option {a}");
                return EXIT_USAGE;
            }
            _ if path.is_none() => path = Some(PathBuf::from(a)),
            _ => {
                eprintln!("forensicat: verify takes one collection");
                return EXIT_USAGE;
            }
        }
    }
    let Some(path) = path else {
        eprintln!("forensicat: verify needs a collection (<name>.tar.zst or .tar.xz)");
        return EXIT_USAGE;
    };
    let ids = match forensicat_core::crypt::Identities::read_all(&identity) {
        Ok(i) => i,
        Err(e) => {
            eprintln!("forensicat: --identity {e}");
            return EXIT_USAGE;
        }
    };
    let rep = forensicat_core::verify::verify_with(&path, expected.as_deref(), ids.as_ref());
    println!("{}", serde_json::to_string_pretty(&rep).unwrap_or_default());
    if rep.intact() {
        eprintln!(
            "forensicat: {} is intact: {} segment(s), {} entries, {} bytes checked; {} partial and {} failed file(s) recorded by the collector",
            path.display(),
            rep.segments_checked,
            rep.entries_checked,
            rep.bytes_checked,
            rep.files_partial,
            rep.files_failed
        );
    } else if !rep.contents_checked {
        eprintln!("forensicat: {}: {}", path.display(), rep.unchecked_note());
    } else {
        eprintln!(
            "forensicat: {} is NOT intact ({} problem(s), {} collected file(s) affected: see files_affected)",
            path.display(),
            rep.problems.len(),
            rep.files_affected.len()
        );
    }
    rep.exit_code()
}
