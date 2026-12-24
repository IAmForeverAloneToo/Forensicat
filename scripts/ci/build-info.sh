#!/usr/bin/env bash
# Writes BUILD-INFO.txt beside a program that a release ships: the commit and tree it was
# built from, the workflow run, the machine, the compiler and the program's SHA-256.
# usage: build-info.sh <program> <build command, as text>
set -euo pipefail
program=$1 command=$2
name=$(basename "$program")
out=$(dirname "$program")/BUILD-INFO.txt
{
  echo "$name build information"
  echo
  echo "version: $("$program" --version)"
  echo "commit: $GITHUB_SHA"
  echo "tree: $(git rev-parse "$GITHUB_SHA^{tree}")"
  echo "ref: $GITHUB_REF"
  echo "repository: https://github.com/$GITHUB_REPOSITORY"
  echo "workflow run: https://github.com/$GITHUB_REPOSITORY/actions/runs/$GITHUB_RUN_ID (attempt $GITHUB_RUN_ATTEMPT)"
  echo "built on: GitHub-hosted runner ${ImageOS:-} ${ImageVersion:-}"
  echo "command: $command"
  echo "$name sha256: $(sha256sum "$program" | cut -d' ' -f1)"
  echo
  echo "rustc -vV:"
  rustc -vV
  echo
  echo "cargo -V: $(cargo -V)"
} > "$out"
cat "$out"
