#!/usr/bin/env bash
# Signs a module's Maven repository (build/maven) with gpg, checks and packs it
# with maven_central_bundle.sh, and uploads the bundle to the Central Portal.
# The upload is only validated: publish it, or drop it, at
# https://central.sonatype.com/publishing/deployments.
#
#   maven_central_publish.sh <module-dir> [<module-dir> ...]
#
# The signing key is gpg's default key, or the one CIPHERBIRD_SIGNING_KEY
# names; gpg asks for its passphrase. The Portal token is read from the macOS
# Keychain (services cipherbird-central-user and cipherbird-central-token,
# account cipherbird) and never appears in an argument list.
# With CIPHERBIRD_SIGN_ONLY=1 nothing is uploaded.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
(( $# > 0 )) || { echo "usage: maven_central_publish.sh <module-dir> [<module-dir> ...]" >&2; exit 2; }
die() { echo "ERROR: $*" >&2; exit 1; }
if tty > /dev/null 2>&1; then
    GPG_TTY="$(tty)"
    export GPG_TTY
fi

secret() {
    security find-generic-password -s "$1" -a cipherbird -w 2> /dev/null \
        || die "the Keychain holds no $1: security add-generic-password -U -s $1 -a cipherbird -w"
}

if [[ "${CIPHERBIRD_SIGN_ONLY:-0}" != 1 ]]; then
    user="$(secret cipherbird-central-user)"
    token="$(secret cipherbird-central-token)"
    bearer="$(printf '%s:%s' "$user" "$token" | base64 | tr -d '\n')"
    unset user token
fi

mkdir -p "$ROOT/build/central"
for module in "$@"; do
    repo="$module/build/maven"
    [[ -d "$repo" ]] || die "no $repo"
    pom="$(find "$repo" -name '*.pom')"
    [[ "$(wc -l <<< "$pom")" -eq 1 && -f "$pom" ]] || die "$repo must hold one publication"
    name="$(basename "$pom" .pom)"
    while IFS= read -r file; do
        gpg --batch --yes --armor --detach-sign ${CIPHERBIRD_SIGNING_KEY:+--local-user "$CIPHERBIRD_SIGNING_KEY"} "$file"
        gpg --verify "$file.asc" "$file" > /dev/null 2>&1 || die "the signature of $(basename "$file") does not verify"
    done < <(find "$repo" -type f \( -name '*.jar' -o -name '*.aar' -o -name '*.pom' -o -name '*.module' \) | sort)
    bundle="$ROOT/build/central/$name.zip"
    bash "$ROOT/scripts/release/maven_central_bundle.sh" "$module" "$bundle"
    [[ "${CIPHERBIRD_SIGN_ONLY:-0}" == 1 ]] && continue
    id="$(printf 'header = "Authorization: Bearer %s"\n' "$bearer" | curl --config - --silent --show-error --fail \
        --form "bundle=@$bundle" \
        "https://central.sonatype.com/api/v1/publisher/upload?name=$name&publishingType=USER_MANAGED")" \
        || die "the Portal refused $name"
    echo "uploaded  $name, deployment $id"
done
[[ "${CIPHERBIRD_SIGN_ONLY:-0}" == 1 ]] || echo "Review and publish at https://central.sonatype.com/publishing/deployments"
