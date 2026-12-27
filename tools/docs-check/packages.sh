#!/usr/bin/env bash
# Packages of this commit's programs for this computer, named as a release names them. The quick
# starts need them only while the version in Cargo.toml is not published (docs_check.py, `published`):
# then nothing else has the version they name.
# usage: packages.sh <new folder>
set -euo pipefail
out=$1
python=$(command -v python3 || command -v python)
if "$python" -I tools/docs-check/docs_check.py published; then exit 0; fi
work=$(mktemp -d)
case "$(uname -s)" in
  Linux) platform=linux-x86_64 target=x86_64-unknown-linux-gnu exe="" ;;
  *) platform=windows-x64 target=x86_64-pc-windows-msvc exe=.exe work=$(cygpath -m "$work") ;;
esac
cargo build --locked --release --workspace
when=$(TZ=UTC git log -1 --format=%cd --date=format-local:%Y-%m-%dT%H:%M:%SZ)
for p in pounce forensicat; do
  manifest=Cargo.toml
  [ $p = forensicat ] || manifest=crates/pounce/Cargo.toml
  mkdir "$work/$p"
  cp "target/release/$p$exe" "$work/$p/"
  bash scripts/ci/build-info.sh "$work/$p/$p$exe" "cargo build --locked --release --workspace" > /dev/null
  cargo metadata --format-version 1 --locked --filter-platform "$target" --manifest-path "$manifest" > "$work/metadata.json"
  "$python" -I tools/third_party_licenses.py "$work/metadata.json" "$target" "$work/licenses.txt"
  "$python" -I tools/package_release.py build --package "$p-$platform" --exe "$work/$p/$p$exe" --licenses "$work/licenses.txt" \
    --build-info "$work/$p/BUILD-INFO.txt" --timestamp "$when" --out-dir "$out"
done
rm -r "$work"
