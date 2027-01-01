## 2.1.0

- New: true random bytes. `true_random_bytes(n)` returns bytes made from
  physical noise measured during the call: the processor's timing, checked
  with health tests, extracted with a Toeplitz matrix and mixed with the
  system generator, so the result is never weaker than the ordinary random
  bytes. It takes about 2 ms plus 1 ms per 32 bytes, so use it for keys and
  seeds. `true_random_available?` says whether the platform can do it; the web cannot.
  `docs/TRUE_RANDOM.md` explains what is measured and what is proven.
- Faster encryption of small messages on Apple and Android, where the nonce
  is now drawn without a kernel call: AES-256-GCM on 64 bytes takes 0.35 us
  instead of 1.39 us on an M3 Max.
- Engine 4.1.0: two new functions in the C ABI, none changed or removed.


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
