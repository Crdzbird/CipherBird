# CipherBird slice tests

A companion test package for the CipherBird Swift package one directory up.
It runs every dependency bundled in `CipherBird.xcframework` once, through the
C ABI, on the slice the test host loads: libsodium, BLAKE3, OpenSSL libcrypto,
liboqs, blst, secp256k1 and the dr_flac decoder behind FLAC steganography. It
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
