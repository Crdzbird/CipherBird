#!/usr/bin/env bash
# Build the CipherBird Android AAR (bridge/bindings/cipherbird-android).
#   ./build_aar.sh                 # engines + AAR + local Maven repository
#   SKIP_ENGINES=1 ./build_aar.sh  # reuse build/android/<abi>/libcipherbird_c.so
#   CIPHERBIRD_RELEASE=1 ./build_aar.sh  # refuse to publish without a PGP signature
#                                        # (see the Maven Central steps in PUBLISHING.md)
#
# The engine, libcipherbird_c.so, is built per ABI by build_all.sh exactly as
# for the Flutter plugin and staged into the module's engines/<abi>/ folder;
# the AAR carries it next to libcipherbird_jni.so, the JNI glue that links it.
set -euo pipefail
_SDIR="$( cd "$( dirname "${BASH_SOURCE[0]}" )" && pwd )"
source "$_SDIR/lib/common.sh"

ABIS=(arm64-v8a armeabi-v7a x86_64)
MODULE="$REPO_ROOT/bridge/bindings/cipherbird-android"

if [[ "${SKIP_ENGINES:-0}" != "1" ]]; then
    "$_SDIR/build_all.sh" "${ABIS[@]}"
fi

for abi in "${ABIS[@]}"; do
    src="$BUILD_ROOT/$abi/libcipherbird_c.so"
    [[ -f "$src" ]] || die "missing $src (run without SKIP_ENGINES=1)"
    mkdir -p "$MODULE/engines/$abi"
    cp "$src" "$MODULE/engines/$abi/libcipherbird_c.so"
    ok "staged engine for $abi"
done

SDK="${ANDROID_HOME:-${ANDROID_SDK_ROOT:-}}"
if [[ -z "$SDK" && "$(uname -s)" == "Darwin" ]]; then
    SDK="$HOME/Library/Android/sdk"
fi
[[ -n "$SDK" && -d "$SDK" ]] || die "no Android SDK at '${SDK}': set ANDROID_HOME"
echo "sdk.dir=$SDK" > "$MODULE/local.properties"

log "Building the AAR and publishing it to the module's local Maven repository"
RELEASE_ARGS=()
[[ "${CIPHERBIRD_RELEASE:-0}" == 1 ]] && RELEASE_ARGS=(-Pcipherbird.release)
(cd "$MODULE" && ./gradlew --no-daemon ${RELEASE_ARGS[@]+"${RELEASE_ARGS[@]}"} assembleRelease publishReleasePublicationToLocalRepository)

AAR="$MODULE/build/outputs/aar/cipherbird-android-release.aar"
[[ -f "$AAR" ]] || die "expected $AAR not found"
ok "Built $AAR ($(du -h "$AAR" | awk '{print $1}'))"
unzip -l "$AAR" | awk '/jni\//{print "   " $4}'
echo "   Maven repository: $MODULE/build/maven"
