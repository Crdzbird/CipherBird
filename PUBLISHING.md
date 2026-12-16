# Publishing CipherBird

How a CipherBird release is cut, what each package carries, and the
registry steps that need the owner's accounts. Every engine a package ships
is the attested build of the Engines workflow; nothing built on a
workstation is committed or published.

## Packages

| Package | Registry name | Engines it carries | Checked in CI by |
|---|---|---|---|
| Flutter plugin `bridge/bindings/cipherbird` | pub.dev `cipherbird` | iOS, macOS, Android (arm64-v8a, x86_64) and web committed; Linux and Windows downloaded at app build time, pinned by SHA-256 | Engines `desktop-check` and `example` |
| Dart `bridge/bindings/cipherbird_dart` | pub.dev `cipherbird_dart` | macOS arm64 and web committed; Linux x64 and arm64, Windows x64 and Intel macOS by `dart run cipherbird_dart:install_engine`, pinned by SHA-256 | CI `bindings` |
| npm `bridge/bindings/cipherbird-node` | npm `cipherbird` | `prebuilds/` for darwin-arm64 (committed), darwin-x64, linux-x64, linux-arm64, win32-x64 (staged before publish) | CI `bindings`, Engines `desktop-check` |
| .NET `bridge/bindings/cipherbird-dotnet/CipherBird` | NuGet `CipherBird` | `runtimes/<rid>/native/` for osx-arm64, osx-x64, linux-x64, linux-arm64, win-x64 (staged before pack) | CI `bindings` (package test), Engines `desktop-check` |
| JVM `bridge/bindings/cipherbird-jvm` | Maven `io.github.crdzbird:cipherbird-jvm` | `/native/<os>-<arch>/` in the jar for darwin-arm64, darwin-x64, linux-x64, linux-arm64, windows-x64 (staged before the build) | CI `bindings` (jar test), Engines `desktop-check` |
| Android `bridge/bindings/cipherbird-android` | Maven `io.github.crdzbird:cipherbird-android` | AAR with arm64-v8a, armeabi-v7a and x86_64 engines and the JNI glue | Engines `aar` (lint, unit tests, emulator suite) |
| Swift (`CipherBirdKit`), the repository root `Package.swift` | SwiftPM, this repository | `CipherBird.xcframework.zip` attached to the release, pinned by SHA-256 in the manifest | CI `bindings` (package test, `swift test`, typecheck) |
| Python `bridge/bindings/cipherbird-python` | PyPI `cipherbird` | one wheel per platform (macOS arm64 and x64, Linux x64 and arm64, Windows x64), each with its engine under `_native/` (staged before packing) | CI `bindings` (wheel test), Engines `desktop-check` |
| Ruby `bridge/bindings/cipherbird-ruby` | RubyGems `cipherbird` | one gem per platform, the same five, each with its engine under `lib/cipherbird/native/` (staged before packing) | CI `bindings` (gem test), Engines `desktop-check` |
| Rust `bridge/bindings/cipherbird-rust` | crates.io `cipherbird` and five `cipherbird-engine-<platform>` | static archives for macOS and Linux and the Windows DLL, one per engine crate (staged before packing) | CI `bindings` (crate test), Engines `desktop-check` |
| Go `bridge/bindings/go` | Go module `github.com/Crdzbird/CipherBird/bridge/bindings/go/v2` | static archives for macOS arm64 and amd64, Linux amd64 and arm64, and Windows amd64, committed | CI `bindings` and `go_module`, Engines `desktop-check` |

## One version

`VERSION` holds the package version every package states: both pubspecs,
`package.json` and its lockfile, the .NET project, both Gradle builds, the
Python project, the gemspec, the six Rust crates and their lockfile, the
Flutter plugin's Android module, `Package.swift`, the Go README and the newest
changelog entries. The engine has its own version, the `CIPHERBIRD_VERSION_*`
macros in `bridge/cipherbird_c.h`, which moves with the C ABI.

```bash
python3 scripts/release/versions.py check
python3 scripts/release/versions.py set 1.8.0
```

`set` writes every package; the changelog entries are written by hand. CI
(`release_hygiene`) runs `check` on every push, and the release refuses a
tag that is not `v` followed by `VERSION`.

The Flutter plugin alone may be a later patch than `VERSION`, for a change to
the package itself, such as its README. Set the version in its `pubspec.yaml`
and `android/build.gradle.kts`, add the changelog entry, and publish only the
plugin: no tag, no release and no Engines run. Its
`desktop_engines.release` keeps naming `VERSION`, the release its Linux and
Windows engines are downloaded from. The next version of all packages has to
be later than the plugin's, and `set` refuses one that is not.

## Cutting a release

1. **Engines.** Run the Engines workflow on the commit to release
   (`gh workflow run engines.yml --ref <branch>`) and wait for every job.
2. **Import.** `scripts/release/import_engines.sh <run-id>` replaces the
   committed engines with that run's attested ones, regenerates the web
   integrity table, checks every committed engine's attestation, pins the
   run's Linux and Windows engines and static archives
   (`desktop_engines.sha256`, `desktop_engines.run`), pins the Swift
   package's zip (`Package.swift`), syncs the Dart package and updates the Go
   module's archives if their code changed. Commit the result. After a C ABI change, regenerate the Dart web registry first
   (`python3 scripts/web/gen_dart.py build/web/gen bridge/bindings/cipherbird`).
3. **Version.** `python3 scripts/release/versions.py set X.Y.Z` and the
   changelog entries; merge to `main` once CI is green.
4. **Tag.** Push `vX.Y.Z`. The Release workflow requires a green CI run for
   the commit, the tag to equal `VERSION`, an attestation on every committed
   engine, and the pinned engines, the Swift zip and the Android AAR of the
   pinned run with their attestations. It attaches all of them, the C
   header, an SPDX SBOM, `SHA256SUMS` with a keyless cosign signature, and
   SLSA provenance for the checksums. The run's artifacts expire after 90
   days, so tag within that window.
5. **Registries.** The steps below, with the owner's accounts.
   A package with no change for its users since the version on its registry
   can skip one. Then set the Maven versions in the main `README.md` and in the JVM and
   Android READMEs to the ones on Maven Central: they name published versions,
   so `versions.py` leaves them alone.

`scripts/release/stage_desktop.sh <node|dotnet|jvm|python|ruby|rust> <package-dir>` puts the
five desktop engines into a package under the names its loader expects:

| Platform | npm `prebuilds/` | NuGet `runtimes/` | jar `native/` |
|---|---|---|---|
| darwin-arm64 | `darwin-arm64/libcipherbird.dylib` | `osx-arm64/native/libcipherbird.dylib` | `darwin-arm64/libcipherbird.dylib` |
| darwin-x64 | `darwin-x64/libcipherbird.dylib` | `osx-x64/native/libcipherbird.dylib` | `darwin-x64/libcipherbird.dylib` |
| linux-x64 | `linux-x64/libcipherbird.so` | `linux-x64/native/libcipherbird.so` | `linux-x64/libcipherbird.so` |
| linux-arm64 | `linux-arm64/libcipherbird.so` | `linux-arm64/native/libcipherbird.so` | `linux-arm64/libcipherbird.so` |
| windows-x64 | `win32-x64/libcipherbird.dll` | `win-x64/native/cipherbird.dll` | `windows-x64/libcipherbird.dll` |

Python (`cipherbird/_native/`) and Ruby (`lib/cipherbird/native/`) use the
npm names. Rust has a crate per platform under `engines/`: the macOS and Linux
ones get the static archives of the Go module, the Windows one the DLL. They
are separate crates because crates.io takes at most 10 MB per crate.
`scripts/release/pack_wheels.sh`, `pack_gems.sh` and `pack_crates.sh` then
write the packages to a folder of your choice.

The Apple silicon macOS engine is the committed one; the others are the pinned run's,
checked against their pins and attestations (`gh` with access to the
repository). `CIPHERBIRD_STAGE_HOST_ONLY=1` stages only macOS, with no
network.

`scripts/bundle_native.sh` (`make bundle`) still refreshes the host slot of
the bindings outside this list for local development. It never overwrites
an engine listed in `scripts/release/shipped_blobs.txt`.

## Per-registry publish steps (the owner's accounts)

Publishing is irreversible and needs credentials this repository does not
hold, so these are run by hand after the release exists. NuGet, PyPI, RubyGems
and crates.io are started by hand too, but run in GitHub Actions.

- **pub.dev, `cipherbird`:** `cd bridge/bindings/cipherbird && flutter pub
  publish --dry-run`, then without `--dry-run`. `make flutter-consumer
  DEVICE=<id>` (`scripts/verify_pub_consumer.sh`) installs the exact archive
  in a fresh app and runs the suite on that device first.
- **pub.dev, `cipherbird_dart`:** `cd bridge/bindings/cipherbird_dart && dart
  pub publish --dry-run`, then without it.
- **npm, `cipherbird`:** `cd bridge/bindings/cipherbird-node && npm publish
  --access public`. `prepublishOnly` stages the Linux and Windows engines.
  Requires `npm login` and the one-time password.
- **NuGet, `CipherBird`:** the `NuGet` workflow (`.github/workflows/nuget.yml`)
  publishes a released tag with Trusted Publishing, so no API key is stored.
  Once per account: on nuget.org add a Trusted Publishing policy with
  repository owner `Crdzbird`, repository `CipherBird`, workflow file
  `nuget.yml` and no environment, and set the repository variable
  `NUGET_USER` to the nuget.org profile name (not the email). Then, from
  main: `gh workflow run nuget.yml --ref main -f tag=v<version> -f
  publish=true`. Without `publish=true` it only builds and tests the
  package. The workflow packs unsigned, which nuget.org accepts and
  repository-signs.

  To pack by hand with an author signature instead: `bash
  scripts/release/stage_desktop.sh dotnet
  bridge/bindings/cipherbird-dotnet/CipherBird`, then pack it signed:
  `CIPHERBIRD_SIGNING_PASSWORD=<password> dotnet pack
  bridge/bindings/cipherbird-dotnet/CipherBird -c Release
  -p:CipherBirdSigningCertificate=<code-signing.pfx>`. The project's
  `SignCipherBirdPackage` target runs `dotnet nuget sign` after the pack with
  an RFC 3161 timestamp (`-p:CipherBirdTimestamper=<url>` picks another
  authority) and keeps the password out of the build log. Run `dotnet test
  bridge/bindings/cipherbird-dotnet` before packing. `dotnet pack` also
  writes `CipherBird.<version>.snupkg`, the symbols package, which `dotnet
  nuget push` uploads with the .nupkg when both are in the same folder.
  Check the package with `dotnet nuget verify --all <nupkg>`, then `dotnet nuget push <nupkg> -k
  <API_KEY> -s https://api.nuget.org/v3/index.json`. Without the property the
  package is packed unsigned, which nuget.org accepts and repository-signs.
  Once a version is on nuget.org, set `<PackageValidationBaselineVersion>`
  in CipherBird.csproj to it, so the next pack fails on an unintended
  breaking change.
- **PyPI, `cipherbird`:** the `PyPI` workflow (`.github/workflows/pypi.yml`)
  publishes the five wheels of a released tag with Trusted Publishing, so no
  token is stored. Once per account, before the first version: at
  https://pypi.org/manage/account/publishing/ add a pending publisher for
  GitHub with project name `cipherbird`, owner `Crdzbird`, repository
  `CipherBird`, workflow `pypi.yml` and no environment. The first run creates
  the project; a pending publisher does not reserve the name until then.
  ```bash
  gh workflow run pypi.yml --ref main -f tag=v<version> -f publish=true
  ```
  Without `publish=true` it only builds and tests the wheels; the same holds
  for the two below.
- **RubyGems, `cipherbird`:** the `RubyGems` workflow
  (`.github/workflows/rubygems.yml`) publishes the five gems the same way.
  Once per account, before the first version: at
  https://rubygems.org/profile/oidc/pending_trusted_publishers add a publisher
  for GitHub Actions with gem name `cipherbird`, repository owner `Crdzbird`,
  repository `CipherBird`, workflow `rubygems.yml` and no environment. That
  page shows the account ID; store it as the repository variable
  `RUBYGEMS_OWNER`, which the first push needs. A run that stopped halfway can
  be started again: it skips the gems that are already there.
  ```bash
  gh workflow run rubygems.yml --ref main -f tag=v<version> -f publish=true
  ```
- **crates.io, `cipherbird` and the five engine crates:** crates.io takes the
  first version of a crate only with an API token, so that one is published
  by hand, from a clean checkout of the release tag. `cargo login` asks for a
  token from https://crates.io/settings/tokens with the scopes `publish-new`
  and `publish-update`:
  ```bash
  bash scripts/release/stage_desktop.sh rust bridge/bindings/cipherbird-rust
  bash scripts/release/pack_crates.sh build/crates
  cargo login
  (cd build/crates && cargo publish --workspace)
  ```
  crates.io takes five new crates at once and then one every ten minutes, and
  these are six. If it refuses `cipherbird`, wait and publish that one alone:
  `(cd build/crates && cargo publish -p cipherbird)`. Then run `cargo logout`
  and delete the token.

  For later versions, add a Trusted Publisher in the settings of each of the
  six crates, with repository owner `Crdzbird`, repository `CipherBird`,
  workflow `crates.yml` and no environment, and run the `crates.io` workflow:
  ```bash
  gh workflow run crates.yml --ref main -f tag=v<version> -f publish=true
  ```
- **Maven Central, JVM and Android:** one command signs, checks and uploads
  both packages. Once per machine, store a Central Portal user token in the
  macOS Keychain; each command asks for its value, so the token stays out of
  the shell history:
  ```bash
  security add-generic-password -U -s cipherbird-central-user -a cipherbird -w
  security add-generic-password -U -s cipherbird-central-token -a cipherbird -w
  ```
  The signing key is gpg's default key, or the one `CIPHERBIRD_SIGNING_KEY`
  names. Its public half must be on a key server Central reads
  (keyserver.ubuntu.com or keys.openpgp.org).

  From a clean checkout of the release tag, build the JVM files with the
  desktop engines in the jar, and take the Android files from the pinned
  Engines run, so the AAR is the attested one:
  ```bash
  bash scripts/release/stage_desktop.sh jvm bridge/bindings/cipherbird-jvm
  (cd bridge/bindings/cipherbird-jvm && ./gradlew publishAllPublicationsToLocalRepository)
  gh run download "$(cat bridge/bindings/cipherbird/desktop_engines.run)" \
    --repo Crdzbird/CipherBird --name aar-android --dir build/central/android/build/maven
  gh attestation verify --repo Crdzbird/CipherBird \
    build/central/android/build/maven/io/github/crdzbird/cipherbird-android/*/*.aar
  ```
  Then sign and upload. gpg asks for the key's passphrase:
  ```bash
  bash scripts/release/maven_central_publish.sh \
    bridge/bindings/cipherbird-jvm build/central/android
  ```
  `CIPHERBIRD_SIGN_ONLY=1` in front of it signs and packs without uploading.
  The script runs `scripts/release/maven_central_bundle.sh`, which checks
  every signature, checksum and required POM field. The Portal only validates
  the upload: press Publish on both deployments at
  https://central.sonatype.com/publishing/deployments. To publish one
  package, pass only its folder.

  Off macOS, Gradle can sign instead: pass the ASCII-armoured key in
  `ORG_GRADLE_PROJECT_signingInMemoryKey` and its passphrase in
  `ORG_GRADLE_PROJECT_signingInMemoryKeyPassword` with
  `-Pcipherbird.release`, which fails the build when the key is missing, then
  pack with `maven_central_bundle.sh <module-dir> <bundle.zip>` and upload
  the bundle on the Portal's deployments page.
- **SwiftPM:** nothing to upload. The tag and the attached
  `CipherBird.xcframework.zip` are the package.
- **Go:** tag the module on a commit of `main` with green CI:
  ```bash
  git tag -s -m "CipherBird for Go X.Y.Z" bridge/bindings/go/vX.Y.Z <commit>
  git push origin refs/tags/bridge/bindings/go/vX.Y.Z
  go list -m github.com/Crdzbird/CipherBird/bridge/bindings/go/v2@vX.Y.Z
  ```
  The last command, run outside the repository, makes the Go module proxy
  fetch the version. The proxy keeps it for good: a tag can't be moved or
  reused afterwards. See "Go note".

## Supply-chain integrity

Consumers verify a release with:

```bash
cosign verify-blob --bundle SHA256SUMS.sigstore.json \
  --certificate-identity-regexp '^https://github.com/Crdzbird/CipherBird/' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com SHA256SUMS
sha256sum -c SHA256SUMS
gh attestation verify <file> --repo Crdzbird/CipherBird
```

## Platform notes

### iOS universal simulator slice
The xcframework ships an **arm64-only** iOS-simulator slice. Real arm64
sims/devices work; a generic `flutter build ios --simulator` (which also wants
x86_64) needs either a universal sim slice (arm64+x86_64 lipo) or a consumer
`post_install` `EXCLUDED_ARCHS[sdk=iphonesimulator*] = x86_64` (see the plugin
README).

### watchOS slices (opt-in)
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

## Go note

cgo links the native code at the **consumer's** `go build`, so the module
carries it: one static archive per platform and the C header, in
`bridge/bindings/go/cipherbird`. They sit next to the Go files because `go mod
vendor` copies only the folders of packages. `cgo_embedded.go` links the one
for the target platform, with no build tag.

`scripts/release/go_engines.py import <dir>` copies them from a run's
artifacts; `import_engines.sh` runs it. It keeps an archive whose code is the
same, because two builds of one source differ only in OpenSSL's build date and
the five archives add about 21 MB to the repository each time they change.
`go_engines.py check` (CI `release_hygiene`) fails when the header is stale or
an archive lacks one of its functions, and the release requires an
attestation on each archive like on every other committed engine.

`scripts/ci/go_module_test.sh` installs the module of the current commit into
a new project the way `go get` does, then builds and runs it, with and without
a vendor folder. CI runs it on macOS arm64, Linux x64 and arm64, and Windows.

The module path is `github.com/Crdzbird/CipherBird/bridge/bindings/go/v2`: Go
accepts tags of major version 2 only for a path that ends in `/v2`. The folder
stays `bridge/bindings/go`, and so does the tag prefix, so version 2.0.0 is the
tag `bridge/bindings/go/v2.0.0`. A future 3.0.0 changes the path to `/v3` in
`go.mod` and in every import.
