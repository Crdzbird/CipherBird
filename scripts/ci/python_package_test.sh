#!/usr/bin/env bash
# Packs the Python wheels from whatever engines are staged under
# bridge/bindings/cipherbird-python/cipherbird/_native/, installs the one pip
# picks for this machine into a new environment, and runs the package's tests
# against it with no CIPHERBIRD_LIBRARY. Fails if there is no wheel for this
# machine.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
VERSION="$(cat "$ROOT/VERSION")"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
unset CIPHERBIRD_LIBRARY CRYPTOLIB_DYLIB
if command -v cygpath > /dev/null 2>&1; then WORK="$(cygpath -m "$WORK")"; fi
export PIP_DISABLE_PIP_VERSION_CHECK=1
"${PYTHON:-python3}" -m venv "$WORK/venv"
bin="$WORK/venv/bin"
[[ -d "$bin" ]] || bin="$WORK/venv/Scripts"
PYTHON="$bin/python" bash "$ROOT/scripts/release/pack_wheels.sh" "$WORK/wheels"
"$bin/python" -m pip install --quiet --no-index --find-links "$WORK/wheels" "cipherbird==$VERSION"
# The tests put their parent folder first on the path, so they run from a
# copy that has no package next to it.
mkdir "$WORK/app"
cp -R "$ROOT/bridge/bindings/cipherbird-python/tests" "$ROOT/bridge/bindings/cipherbird-python/examples" "$WORK/app/"
cd "$WORK/app"
"$bin/python" -c "import cipherbird, sys; assert 'site-packages' in cipherbird.__file__, cipherbird.__file__; assert cipherbird.__version__ == '$VERSION'"
"$bin/python" tests/test_smoke.py | tail -1
"$bin/python" tests/test_recipe.py | tail -1
"$bin/python" examples/quickstart.py > /dev/null
"$bin/python" -m pip show --files cipherbird | grep -E "NOTICE|LICENSE|libcipherbird"
echo "the wheel installs and loads its engine"
