#!/usr/bin/env bash
# Packs a module's signed local Maven repository (build/maven, written by
# publishAllPublicationsToLocalRepository with a signing key) into the bundle
# the Maven Central Portal accepts, after checking that every artifact has
# its PGP signature and its MD5 and SHA-1 checksums and that the POM carries
# the metadata Central requires.
#
#   maven_central_bundle.sh <module-dir> <bundle.zip>
#
# Upload the bundle with the Central Portal's publisher API (see PUBLISHING.md).
set -euo pipefail
MODULE="$(cd "${1:?usage: maven_central_bundle.sh <module-dir> <bundle.zip>}" && pwd)"
OUT="${2:?usage: maven_central_bundle.sh <module-dir> <bundle.zip>}"
REPO="$MODULE/build/maven"
die() { echo "ERROR: $*" >&2; exit 1; }

[[ -d "$REPO" ]] || die "no $REPO: run ./gradlew -Pcipherbird.release publishAllPublicationsToLocalRepository first"
artifacts=()
while IFS= read -r f; do artifacts+=("$f"); done < <(find "$REPO" -type f \( -name '*.jar' -o -name '*.aar' -o -name '*.pom' -o -name '*.module' \) | sort)
(( ${#artifacts[@]} > 0 )) || die "$REPO holds no artifacts"
for f in "${artifacts[@]}"; do
    for ext in asc md5 sha1; do
        [[ -f "$f.$ext" ]] || die "$(basename "$f") has no .$ext"
    done
    if command -v gpg > /dev/null 2>&1 && gpg --list-keys > /dev/null 2>&1; then
        gpg --verify "$f.asc" "$f" > /dev/null 2>&1 || echo "note: $(basename "$f").asc does not verify against this machine's keyring"
    fi
    echo "signed    ${f#"$REPO"/}"
done
while IFS= read -r pom; do
    for tag in '<name>' '<description>' '<url>' '<license>' '<developer>' '<scm>'; do
        grep -q "$tag" "$pom" || die "$(basename "$pom") has no $tag, which Central requires"
    done
done < <(find "$REPO" -type f -name '*.pom')

case "$OUT" in /*) ;; *) OUT="$PWD/$OUT" ;; esac
rm -f "$OUT"
(cd "$REPO" && find . -type f ! -name 'maven-metadata.xml*' | sed 's|^\./||' | sort | zip -q -X "$OUT" -@)
echo "bundle    $OUT ($(unzip -l "$OUT" | tail -1 | awk '{print $2}') files)"
