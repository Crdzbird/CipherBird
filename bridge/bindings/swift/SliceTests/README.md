# CipherBird slice tests

A companion test package for the demo package one directory up, which links
the `CipherBird.xcframework` that `scripts/ios/build_all.sh` writes at the
repository root. (The published Swift package is the one at the repository
root; its tests are in `tests/swift`.) It runs every dependency bundled in
`CipherBird.xcframework` once, through the C ABI, on the slice the test host
loads: libsodium, BLAKE3, OpenSSL libcrypto,
liboqs, blst, secp256k1, the dr_flac decoder behind FLAC steganography and
the zstd decoder behind `cipherbird_zstd_decompress`. It
lives apart from that package because its scheme would otherwise also build
the macOS-only SwiftUI demo, which cannot compile for iOS or watchOS.

```bash
swift test
```

```bash
xcodebuild test -scheme CipherBirdSliceTests-Package -destination 'platform=iOS Simulator,name=<iPhone>'
```

```bash
xcodebuild test -scheme CipherBirdSliceTests-Package -destination 'platform=watchOS Simulator,name=<Apple Watch>'
```

The watchOS runs need the watchOS slices in the XCFramework (see
`PUBLISHING.md`, "watchOS slices"). The watchOS simulator runs arm64 only, so
the arm64_32 code that real Series 4 to 8, SE and Ultra 1 watches run is only
exercised with a paired watch as the destination:

```bash
xcodebuild test -scheme CipherBirdSliceTests-Package -destination 'platform=watchOS,name=<watch>'
```

`Tests/CipherBirdSliceTests/Fixtures/carrier.flac` is one second of a 440 Hz
tone mixed with pink noise, 16-bit mono at 44.1 kHz, made with ffmpeg;
`carrier.pcm` is the same audio decoded to raw 16-bit little-endian samples,
the reference the FLAC test compares the decoded carrier against.

`Tests/CipherBirdSliceTests/Fixtures/zstd_vectors.json` is a copy of
`tests/vectors/zstd/vectors.json`, written by the same generator
(`tests/vectors/zstd/generate.py`) because a test bundle that runs on a watch
needs the file itself; the C++ suite fails if the two ever differ.

## Errors (C ABI v4)

Every fallible C function returns a `CryptoStatus` (`CIPHERBIRD_OK` or one of
the `CIPHERBIRD_E_*` constants, which Swift imports as `Int32` values) and
writes its result through an out-parameter. The message of a failure comes
from `cipherbird_last_error()`, read on the same thread right after the call.
The Swift code in this folder turns a nonzero status into an error that
carries it: `EngineError` in these tests, `CipherBirdError` in the demo app
(`Sources/CipherBirdDemo/CipherBirdBridge.swift`) and in each command-line
tool under `cli/`. Each has `status` (the `CryptoStatus`), `name` (such as
`CIPHERBIRD_E_VERIFY`) and `message`; the demo app's error also has `kind`,
a `CipherBirdStatus` enum case. Branch on `status`, not on the message.
Check functions (`*_verify`, `secure_equal`) answer `CIPHERBIRD_OK` when the
check holds and `CIPHERBIRD_E_VERIFY` when it does not.
