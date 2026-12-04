#!/usr/bin/env bash
# Check the Windows engine and its static archive against the C ABI header.
#
#   check_exports.sh <cipherbird.dll> <libcipherbird_c.a> [objdump]
#
# cipherbird.dll must export every cipherbird_ function the header declares
# (the _for_testing ones excepted) and nothing else. libcipherbird_c.a must
# carry no -export: linker directive in any .drectve section: GNU ld honors
# those whenever the member is linked into a DLL, so a consumer's own DLL
# would re-export the CipherBird API. The objdump defaults to the mingw-w64
# one of the host, x86_64-w64-mingw32-objdump, or plain objdump when that
# name is not installed (an MSYS2 shell).
set -euo pipefail
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
DLL="${1:?usage: check_exports.sh <dll> <archive> [objdump]}"
ARCHIVE="${2:?usage: check_exports.sh <dll> <archive> [objdump]}"
OBJDUMP="${3:-}"
if [[ -z "$OBJDUMP" ]]; then
    OBJDUMP=x86_64-w64-mingw32-objdump
    command -v "$OBJDUMP" > /dev/null 2>&1 || OBJDUMP=objdump
fi
HEADER="$REPO_ROOT/bridge/cipherbird_c.h"
die() { echo "ERROR: $*" >&2; exit 1; }

WANT="$(grep '^CRYPTO_API' "$HEADER" | grep -v _for_testing \
    | sed -E 's/^[^(]*[^A-Za-z0-9_](cipherbird_[A-Za-z0-9_]*)\(.*/\1/' | sort -u)"
WANT_COUNT="$(grep '^CRYPTO_API' "$HEADER" | grep -vc _for_testing)"
[[ "$(echo "$WANT" | grep -c '^cipherbird_')" == "$WANT_COUNT" ]] \
    || die "could not read every function name of $HEADER"

TABLE="$("$OBJDUMP" -p "$DLL")" || die "$OBJDUMP could not read $DLL"
HAVE="$(echo "$TABLE" | awk '/\[Ordinal\/Name Pointer\] Table/ {t=1; next} t && NF==0 {t=0} t && /\]/ {print $NF}' | sort -u)"
MISSING="$(comm -23 <(echo "$WANT") <(echo "$HAVE"))"
[[ -z "$MISSING" ]] || die "$DLL does not export: $(echo "$MISSING" | head -10 | tr '\n' ' ')"
EXTRA="$(comm -13 <(echo "$WANT") <(echo "$HAVE"))"
[[ -z "$EXTRA" ]] || die "$DLL exports more than the header: $(echo "$EXTRA" | head -10 | tr '\n' ' ')"
echo "$DLL exports all $WANT_COUNT functions of the header and nothing else"

DUMP="$("$OBJDUMP" -s -j .drectve "$ARCHIVE")" || die "$OBJDUMP could not read $ARCHIVE"
DIRECTIVES="$(echo "$DUMP" | awk '
    /^Contents of section / { print ""; next }
    /^ [0-9a-f]+ / { printf "%s", substr($0, length($1) + 40) }
    END { print "" }')"
EXPORTS="$(echo "$DIRECTIVES" | grep -o -- '-export:[^ ]*' || true)"
[[ -z "$EXPORTS" ]] || die "$ARCHIVE carries $(echo "$EXPORTS" | wc -l | tr -d ' ') -export: directives, e.g. $(echo "$EXPORTS" | head -3 | tr '\n' ' ')"
echo "$ARCHIVE carries no -export: directive"
