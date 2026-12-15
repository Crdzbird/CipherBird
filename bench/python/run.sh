#!/usr/bin/env bash
# Builds the Python harness's virtual environment and runs it.
#   bench/python/run.sh           full run into bench/results/raw/python.jsonl
#   bench/python/run.sh --quick   about 0.1 s per operation into bench/results/quick/python.jsonl
# CIPHERBIRD_LIBRARY defaults to the attested engine committed with the Dart package.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
root="$(cd "$here/../.." && pwd)"
export CIPHERBIRD_LIBRARY="${CIPHERBIRD_LIBRARY:-$root/bridge/bindings/cipherbird_dart/native/darwin-arm64/libcipherbird.dylib}"
mode=raw
flags=()
if [[ "${1:-}" == "--quick" ]]; then
  mode=quick
  flags=(--quick)
fi
mkdir -p "$root/bench/results/$mode"
cd "$here"
[[ -x .venv/bin/python ]] || python3.12 -m venv .venv
.venv/bin/pip install --quiet --disable-pip-version-check -r requirements.lock
# The binding is copied out first: pip builds a local project in place and
# would leave build/ and egg-info/ in the source tree.
staging="$(mktemp -d)"
trap 'rm -rf "$staging"' EXIT
cp -R "$root/bridge/bindings/cipherbird-python/." "$staging/"
.venv/bin/pip install --quiet --disable-pip-version-check --no-deps --force-reinstall "$staging"
.venv/bin/python bench.py ${flags[@]+"${flags[@]}"} "$root/bench/results/$mode/python.jsonl"
