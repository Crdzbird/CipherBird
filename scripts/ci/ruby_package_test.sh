#!/usr/bin/env bash
# Packs the gems from whatever engines are staged under
# bridge/bindings/cipherbird-ruby/lib/cipherbird/native/, installs the one for
# this machine into a new gem folder, and runs the gem's tests against it with
# no CIPHERBIRD_LIBRARY. Fails if there is no gem for this machine.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
VERSION="$(cat "$ROOT/VERSION")"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
unset CIPHERBIRD_LIBRARY CRYPTOLIB_DYLIB
if command -v cygpath > /dev/null 2>&1; then WORK="$(cygpath -m "$WORK")"; fi
bash "$ROOT/scripts/release/pack_gems.sh" "$WORK/gems"
gem="$(ruby -rrubygems/package -e '
  puts Dir[File.join(ARGV[0], "*.gem")].find { |f| Gem::Platform.match_spec?(Gem::Package.new(f).spec) }' "$WORK/gems")"
[[ -n "$gem" ]] || { echo "no gem for $(ruby -e 'puts Gem::Platform.local')" >&2; exit 1; }
export GEM_HOME="$WORK/home" GEM_PATH="$WORK/home"
gem install --silent --no-document ffi -v '~> 1.16'
gem install --silent --no-document --local "$gem"
mkdir "$WORK/app"
cp -R "$ROOT/bridge/bindings/cipherbird-ruby/test" "$ROOT/bridge/bindings/cipherbird-ruby/examples" "$WORK/app/"
cd "$WORK/app"
ruby -e 'require "cipherbird"
  path = $LOADED_FEATURES.grep(/cipherbird\.rb$/).first
  abort "loaded #{path}" unless path.include?("/gems/cipherbird-")
  abort CipherBird::VERSION unless CipherBird::VERSION == ARGV[0]' "$VERSION"
ruby test/smoke.rb | tail -1
ruby test/recipe.rb | tail -1
ruby examples/quickstart.rb > /dev/null
echo "$(basename "$gem") installs and loads its engine"
