## 2.0.3

- First release on RubyGems. Each gem carries the engine of its system, for
  macOS (Apple silicon and Intel), Linux (x64 and arm64, glibc 2.34 or later)
  and Windows x64, so no environment variable and no engine build is needed.
- An installation with no engine says so when the package is required, in
  place of the error of the system's library loader.

## 2.0.1

- No changes in this package. The version follows the Flutter plugin, whose
  macOS framework changed.

## 2.0.0

- The version follows the rest of the CipherBird packages, which are all at
  2.0.0; the gem said 3.0.0 before but was never released.
- Built on C ABI 4 (engine 4.0.0): a failed call raises `CipherBird::Error`
  with `status`, `status_name` and `engine_message`; compare `status` with
  `CipherBird::Status`.
- Breaking for a bundled engine: the folder for Intel machines is now
  `lib/cipherbird/native/<os>-x64/`, the name `make bundle` writes, in place
  of `<os>-x86_64/`. `CIPHERBIRD_LIBRARY` is unaffected.
- Accurate gem metadata (homepage, source and issue links) and a README with
  install, engine lookup, quick start, errors and secret handling, and
  `examples/quickstart.rb`.
- SHA-256, HMAC-SHA256 and SHA-512 use the SHA instructions of the processor
  where it has them. On an Apple M3 Max SHA-256 is about 6 times faster and
  SHA-512 about 2.4 times; the digests are the same as before.
