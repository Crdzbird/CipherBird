#!/usr/bin/env bash
# Checks the Swift package. The root Package.swift must parse and name the
# version in VERSION. Then a small executable package takes the committed
# zip of the Flutter plugin, the one the Engines workflow made, as its binary
# target, imports CipherBird, links and calls the engine. The release gate
# separately checks the published zip against the checksum in Package.swift.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
(cd "$ROOT" && swift package dump-package > "$WORK/package.json")
python3 - "$WORK/package.json" "$(cat "$ROOT/VERSION")" <<'PY'
import json, sys
package = json.load(open(sys.argv[1]))
target = package['targets'][0]
url, version = target['url'], sys.argv[2]
assert target['type'] == 'binary' and target['name'] == 'CipherBird', target
assert f'/releases/download/v{version}/CipherBird.xcframework.zip' in url, url
assert len(target['checksum']) == 64, target['checksum']
print(f'manifest  {url}')
PY
mkdir -p "$WORK/app/Sources/App"
ZIP="$ROOT/bridge/bindings/cipherbird/macos/cipherbird/CipherBird.xcframework.zip"
grep -q "checksum: \"$(shasum -a 256 < "$ZIP" | cut -d' ' -f1)\"" "$ROOT/Package.swift" \
    || { echo "the Flutter plugin's zip is not the one Package.swift pins" >&2; exit 1; }
cp "$ZIP" "$WORK/app/CipherBird.xcframework.zip"
ditto -x -k "$ZIP" "$WORK/zip"
listing() { (cd "$1" && find . -type f -exec shasum -a 256 {} + | sort -k 2); }
diff <(listing "$WORK/zip/CipherBird.xcframework") \
     <(listing "$ROOT/bridge/bindings/cipherbird/ios/cipherbird/CipherBird.xcframework") \
    || { echo "the iOS framework differs from the macOS zip" >&2; exit 1; }
cat > "$WORK/app/Package.swift" <<'SWIFT'
// swift-tools-version: 5.9
import PackageDescription
let package = Package(
    name: "App",
    platforms: [.macOS(.v14)],
    targets: [
        .binaryTarget(name: "CipherBird", path: "CipherBird.xcframework.zip"),
        .executableTarget(
            name: "App",
            dependencies: ["CipherBird"],
            linkerSettings: [.unsafeFlags(["-Xlinker", "-rpath", "-Xlinker", "@loader_path"])]
        ),
    ]
)
SWIFT
cat > "$WORK/app/Sources/App/main.swift" <<'SWIFT'
import CipherBird
import Foundation

guard cipherbird_init() == CIPHERBIRD_OK else { exit(1) }
guard cipherbird_abi_version() >> 16 == 4 else {
    print("the framework's engine speaks ABI \(cipherbird_abi_version() >> 16), not 4")
    exit(1)
}
let message: [UInt8] = Array("abc".utf8)
var digest = CryptoBuffer()
guard cipherbird_sha256(message, message.count, &digest) == CIPHERBIRD_OK, let data = digest.data else {
    print("sha256 failed: \(String(cString: cipherbird_last_error()))")
    exit(1)
}
defer { cipherbird_buffer_free(&digest) }
let hex = (0..<digest.len).map { String(format: "%02x", data[$0]) }.joined()
let shortKey = [UInt8](repeating: 0, count: 5)
var sealed = CryptoBuffer()
let status = cipherbird_xchacha20_encrypt(message, message.count, shortKey, shortKey.count, nil, 0, &sealed)
guard status == CIPHERBIRD_E_ARGUMENT, !String(cString: cipherbird_last_error()).isEmpty else {
    print("a 5-byte key gave status \(status), not CIPHERBIRD_E_ARGUMENT")
    exit(1)
}
print("engine \(String(cString: cipherbird_version())), sha256(abc) \(hex)")
exit(hex == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad" ? 0 : 1)
SWIFT
(cd "$WORK/app" && swift run -q App)
echo "the Swift package's framework imports, links and runs"
