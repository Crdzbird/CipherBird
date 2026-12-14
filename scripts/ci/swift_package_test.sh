#!/usr/bin/env bash
# Checks the Swift package. The root Package.swift must parse and name the
# version in VERSION. Then a small executable package takes the committed
# xcframework, zipped the way the Engines workflow zips it, as its binary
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
ditto -c -k --keepParent "$ROOT/bridge/bindings/cipherbird/macos/cipherbird/CipherBird.xcframework" "$WORK/app/CipherBird.xcframework.zip"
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

guard cipherbird_init() == 0 else { exit(1) }
let message: [UInt8] = Array("abc".utf8)
var result = cipherbird_sha256(message, message.count)
defer { cipherbird_buffer_result_free(&result) }
guard let data = result.buf.data else { exit(1) }
let digest = (0..<result.buf.len).map { String(format: "%02x", data[$0]) }.joined()
print("engine \(String(cString: cipherbird_version())), sha256(abc) \(digest)")
exit(digest == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad" ? 0 : 1)
SWIFT
(cd "$WORK/app" && swift run -q App)
echo "the Swift package's framework imports, links and runs"
