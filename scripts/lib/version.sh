# The engine version, read from the CIPHERBIRD_VERSION_MAJOR, _MINOR and
# _PATCH macros of bridge/cipherbird_c.h. That header is the one place the
# version is set: CMake, the build scripts and cipherbird_version() all read
# it from there.
#
# Usage: source this file, then call cipherbird_engine_version, which prints
# MAJOR.MINOR.PATCH. REPO_ROOT must point at the repository root.
cipherbird_engine_version() {
    local header="$REPO_ROOT/bridge/cipherbird_c.h" part value version=""
    for part in MAJOR MINOR PATCH; do
        value="$(sed -n "s/^#define CIPHERBIRD_VERSION_${part}[[:space:]]\{1,\}\([0-9]\{1,\}\).*/\1/p" "$header")"
        if [[ -z "$value" ]]; then
            echo "ERROR: CIPHERBIRD_VERSION_${part} not found in $header" >&2
            return 1
        fi
        version="${version:+$version.}$value"
    done
    printf '%s\n' "$version"
}
