# Publishing CipherBird bindings

This document is the checklist for releasing CipherBird's language bindings so
that **consumers get the native library bundled and loaded automatically** — no
manual path, no manual library placement.

Each ecosystem's package and its auto-integration mechanism are below, followed
by the cross-cutting prerequisites and the per-registry publish steps you must
run with your own accounts/credentials.

---

## Status

| Ecosystem | Package | How it auto-loads | Local verification |
|---|---|---|---|
| **Flutter** | `bridge/bindings/cipherbird` | xcframework via podspec (iOS/macOS), `.so` in `jniLibs` (Android); loader picks `process()`/soname | ✅ Pixel 7 + iOS sim |
| **Node** | `bridge/bindings/cipherbird-node` | `libcipherbird` in `prebuilds/<plat>-<arch>/` (committed), resolved relative to package | `npm test` |
| **JVM** (Java/Kotlin) | `bridge/bindings/cipherbird-jvm` | binary in JAR under `/native/<os>-<arch>/`, extracted to temp + `SymbolLookup` | ✅ `java -jar` |
| **Android** (Kotlin, JNI) | `bridge/bindings/cipherbird-android` | AAR with `jni/<abi>/libcipherbird_c.so` + `libcipherbird_jni.so`; the app packages them, `CipherBird()` loads them | connected tests on Wear OS 5 and Android 16 emulators |
| **Swift** (SPM) | `bridge/bindings/swift` | `binaryTarget` xcframework (SPM embeds automatically) | ✅ macOS slice links + runs |
| **.NET** | `bridge/bindings/cipherbird-dotnet` | binary under `runtimes/<rid>/native/` (NuGet auto-probes) + `DllImportResolver` | ✅ `dotnet run` |
| **Go** | `bridge/bindings/go` | cgo links at consumer build time — see Go note below | dev build ✅; portable module pending |

All five bundled-binary ecosystems were verified to load the native library and
round-trip the post-quantum hybrid KEM with **no path supplied**.

---

## Cross-cutting prerequisites (do these before any publish)

### 0. Refresh every binding's bundled binary — `make bundle`
The native libraries bundled in each binding are **git-ignored** (binaries don't
belong in git); they are produced on demand and packed by each registry from the
working tree. **Always run this first** so every package ships the *current* C ABI:

```
make bundle        # → scripts/bundle_native.sh
```

It builds one self-contained dylib + one merged static archive and distributes
them to every binding's host slot: npm `prebuilds/`, Python `_native/`, Ruby
`native/`, Rust `native/`, .NET `runtimes/<rid>/native/`, JVM `native/`, the
standalone Dart `native/`, the Go vendored `cipherbird/native/` (archive + header),
and the macOS slice of the Flutter/Swift xcframeworks. Each binding then loads its
**own** bundled library by default — no C++ source tree, no build step:

- **npm** — `package.json` `files` includes `prebuilds/`; the loader resolves
  `prebuilds/<platform>-<arch>/` (CIPHERBIRD_LIBRARY overrides for dev).
- **standalone Dart** — a `.pubignore` keeps `native/` in the package; `CipherBird.load()`
  resolves `native/<os>-<arch>/` automatically.
- **Go** — build with `-tags cipherbird_vendored` to link the module-internal
  `cipherbird/native/libcipherbird.a` (+ header). Because `go get` reads the git
  tree, the per-platform archives must be **committed on the release tag** (they
  are ignored on `main`); run `make bundle` then force-add them when tagging.

`make bundle` is host-arch only; CI / `make ios` / `make android` fill the
cross-platform matrix (section 2). `scripts/build_static_archive.sh` builds the
full profile by default and the bank profile with `CIPHERBIRD_PROFILE=bank`
(into `build/static-bank`); the Go binding links the bank library with
`-tags cipherbird_bank`.

### 1. Self-contained binaries
The bundled binary must statically link every dependency (libsodium, liboqs,
blst, OpenSSL, BLAKE3) so it runs on a machine without them installed.

- iOS / macOS xcframework and Android `.so` are self-contained (merged static
  archive / merged `.so`).
- **macOS desktop: done.** `scripts/build_selfcontained.sh` static-links every
  dep (building `libblake3.a` from the vendored source) into a dylib whose only
  dependencies are `/usr/lib/libc++` and `/usr/lib/libSystem`:
  ```
  bash scripts/build_selfcontained.sh
  otool -L build/selfcontained/libcipherbird.dylib   # → only /usr/lib/*
  ```
  This is the binary the npm / JVM / .NET bundles now ship (verified: all three
  package smokes pass against it, and `SHA256SUMS` shows they are byte-identical).
- **Linux/Windows desktop:** the Flutter plugin commits no desktop binary.
  The Engines workflow builds `libcipherbird.so` (Linux x64 and arm64,
  `scripts/linux/build_so.sh`, glibc only) and `cipherbird.dll` (Windows x64,
  `scripts/windows/build_dll.sh` under MSYS2, system DLLs only) on native
  runners, attests them and tests them on their own OS.
  `scripts/release/import_engines.sh <run-id>` pins their SHA-256 in
  `bridge/bindings/cipherbird/desktop_engines.sha256` (and the run id in
  `desktop_engines.run`); commit that before tagging. The Release workflow
  attaches exactly the pinned files to the tag, and the plugin downloads and
  checks them at app build time (see the plugin README, "Linux and
  Windows"). The run's artifacts must still exist when the tag is pushed
  (90 days). The same jobs build the static archive `libcipherbird_c.a`
  (the C ABI and every dependency merged, for programs that link the engine
  in, such as the Go binding with `-tags cipherbird_static`) for Linux x64
  and arm64 and, as a MinGW archive, for Windows x64. Each is attested,
  linked into `tests/static/static_link_check.c` and run on its own OS, and
  on Linux the Go suite runs against it; the release attaches them as
  `libcipherbird_c-linux-x64.a`, `libcipherbird_c-linux-arm64.a` and
  `libcipherbird_c-windows-x64-mingw.a`, pinned and checked like the
  engines. On Windows define `CIPHERBIRD_STATIC` when compiling against the
  header so the functions are not declared `dllimport`. The archive's own
  objects are compiled the same way, so they carry no `-export:` directive
  and a DLL that links the archive exports only its own API
  (`scripts/windows/check_exports.sh` checks both files in CI). The other
  bindings still ship only the host slice (section 2).

### 2. Cross-arch / cross-OS prebuilt matrix (needs CI)
Each package currently ships only the host slice (`darwin-arm64`). Publishing
requires building every target on CI runners:
`darwin-arm64`, `darwin-x64`, `linux-x64`, `linux-arm64`, `win-x64`
(and `armeabi-v7a` for Android if 32-bit devices are targeted).

### 3. iOS universal simulator slice
The xcframework ships an **arm64-only** iOS-simulator slice. Real arm64
sims/devices work; a generic `flutter build ios --simulator` (which also wants
x86_64) needs either a universal sim slice (arm64+x86_64 lipo) or a consumer
`post_install` `EXCLUDED_ARCHS[sdk=iphonesimulator*] = x86_64` (see the plugin
README).

### 4. watchOS slices (opt-in)
`scripts/ios/build_all.sh iphoneos iphonesimulator macosx watchos watchsimulator`
adds two slices to `CipherBird.xcframework`: `watchos-arm64_arm64_32` (device,
one fat binary) and `watchos-arm64-simulator`, both with a watchOS 10 minimum
(the arm64 device code itself is marked watchOS 26, the first release that runs
arm64 on a watch; arm64_32 covers watchOS 10 and later). The default slice set
is unchanged, so the Engines workflow does not build or attest them yet, and
the Flutter plugin's xcframework does not carry them.

On arm64_32 (64-bit registers, 32-bit pointers) the assembly of OpenSSL, liboqs
and blst is not used, because it assumes 64-bit pointers: OpenSSL is built
`no-asm` with its constant-time C AES (`OPENSSL_AES_CONST_TIME`), liboqs takes
its portable C code, and blst its 32-bit portable C path. Those choices live in
`scripts/ios/deps/` (`openssl_watchos.conf`, `build_liboqs.sh`,
`build_blst.sh`). One cost of `no-asm`: OpenSSL's C GHASH and POLYVAL (the
AES-GCM and AES-GCM-SIV authenticators) use 4-bit lookup tables, which are not
constant-time against cache-timing attacks the way the ARMv8 PMULL assembly is.
On arm64_32 that reaches every AES-GCM and AES-GCM-SIV call that goes through
OpenSSL:

- MolecularVault's AES-256-GCM-SIV layer, and the Suite and Flagship tiers
  built on it;
- HPKE with an AES-128-GCM or AES-256-GCM suite;
- the fips profile's AES-256-GCM and its P-256 HPKE;
- `Aes256Gcm` whenever libsodium reports no hardware AES-GCM and the OpenSSL
  fallback runs.

XChaCha20-Poly1305, ChaCha20-Poly1305 and SecretStream use no lookup tables
and are unaffected, so on a watch prefer them wherever there is a choice, for
example the ChaCha20-Poly1305 AEAD for HPKE.

The simulator runs arm64 only, so the arm64_32 code is built and linked here
but runs only on a real watch. The slice build treats an inline assembly
operand width mismatch as an error, which is how 32-bit ARM assembly compiled
for arm64_32 shows itself, and `SliceTests` includes a FLAC steganography
round trip; run it on a watch (`xcodebuild test` with a paired arm64_32 watch
as the destination) before shipping a change to the engine.

---

## Per-registry publish steps (require YOUR accounts)

> These are deliberately left for you to run — publishing is irreversible and
> needs registry credentials this repo does not (and should not) hold.

- **pub.dev (Flutter):** `cd bridge/bindings/cipherbird && flutter pub publish`
  (`--dry-run` first; the archive must list `libcipherbird.so` ×2 and the
  `CipherBird` framework binaries, ~28 MB compressed). The prebuilt binaries
  are **committed** for this package and re-included via its `.pubignore`;
  rebuild them after any C ABI change (README → "Updating the bundled
  binaries") or the eager symbol lookup fails at load. Requires a pub.dev
  account linked to your Google identity.
  **Consumer proof before publishing:** `make flutter-consumer DEVICE=<id>`
  (`scripts/verify_pub_consumer.sh`) installs the exact archive as a hosted
  package in a fresh app and runs the package's 79-test suite on that device;
  run it for macOS, an iOS simulator and an Android device.
- **npm:** the package is `cipherbird`. `cd bridge/bindings/cipherbird-node && npm test && npm publish --access public`.
  Requires `npm login` (and the one-time password when two-factor publishing is on).
  Published versions: 1.3.0.
- **Maven Central (JVM):** wrap `cipherbird-jvm` in a Gradle/Maven build, then
  publish to Sonatype Central with GPG-signed artifacts (`./gradlew publish`).
  Requires a Sonatype namespace + signing key.
- **Maven (Android AAR):** `scripts/android/build_aar.sh` builds the engines,
  the AAR and a local Maven repository (`bridge/bindings/cipherbird-android/build/maven`,
  coordinates `io.github.crdzbird:cipherbird-android`). For Maven Central, add
  signing and a Sonatype repository to that module's `publishing` block, as for
  the JVM binding.
- **Swift Package Manager:** SPM consumes from git — tag a release
  (`git tag 3.0.0 && git push --tags`). For a standalone distribution, host the
  xcframework as a release asset and switch the manifest to
  `.binaryTarget(url:checksum:)` (compute with `swift package compute-checksum`).
- **NuGet (.NET):** `cd bridge/bindings/cipherbird-dotnet && dotnet pack -c Release`
  then `dotnet nuget push bin/Release/CipherBird.3.0.0.nupkg -k <API_KEY> -s https://api.nuget.org/v3/index.json`.
- **Go:** tag the module (`git tag bridge/bindings/go/v3.0.0`). See note below —
  Go needs the native code available at the consumer's build time.

## Supply-chain integrity (signing, SBOM, provenance)

`.github/workflows/release.yml` runs on a `v*` tag (or by `gh workflow run release.yml -f tag=v1.2.0` for an existing tag) and:
1. builds the self-contained artifacts (`scripts/build_selfcontained.sh`),
2. writes `SHA256SUMS` (`scripts/release/checksums.sh` — runnable locally too),
3. generates an SPDX SBOM (syft / `anchore/sbom-action`),
4. **keyless-signs** the checksums with cosign (Sigstore OIDC, bundle `SHA256SUMS.sigstore.json`),
5. emits **SLSA build provenance** (`slsa-github-generator`) for the artifacts.

Consumers verify with:
```
cosign verify-blob --bundle SHA256SUMS.sigstore.json \
  --certificate-identity-regexp '^https://github.com/Crdzbird/CipherBird/' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com SHA256SUMS
sha256sum -c SHA256SUMS
slsa-verifier verify-artifact <artifact> --provenance-path <prov> --source-uri github.com/<org>/cipherbird
```
Requires the repo on GitHub with `id-token: write` (keyless signing + provenance).
Reproducible builds: pin the toolchain and set `SOURCE_DATE_EPOCH`; note macOS
Mach-O carries a per-link UUID, so bit-identical reproducibility is easier on the
Linux artifacts.

---

## Go note

Go's cgo links the native code at the **consumer's** `go build`, so a published
module must carry what the build needs. Two options:

1. **Vendor a self-contained static archive + header per platform** and select
   it with cgo build tags:
   ```go
   /*
   #cgo CFLAGS: -I${SRCDIR}/include
   #cgo darwin,arm64 LDFLAGS: ${SRCDIR}/lib/darwin_arm64/libcipherbird_c_merged.a -lc++ -framework Security
   #cgo linux,amd64  LDFLAGS: ${SRCDIR}/lib/linux_amd64/libcipherbird_c.a
   #include "cipherbird_c.h"
   */
   import "C"
   ```
   The merged static archives already produced for iOS/macOS
   (`CipherBird.xcframework/macos-arm64/libcipherbird_c_merged.a`) are exactly the
   self-contained inputs this needs; the same must be produced per Go target on CI.
2. **Require a system install** of `libcipherbird_c` + headers (Homebrew/apt) and
   link via `pkg-config`. Simpler module, heavier consumer setup.

The current `bridge/bindings/go` binding uses a local build path (option for
development); switch it to vendored static archives (option 1) before tagging a
public module.
