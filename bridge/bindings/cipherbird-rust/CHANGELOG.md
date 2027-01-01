## 2.1.0

- New: true random bytes. `true_random_bytes(n)` returns bytes made from
  physical noise measured during the call: the processor's timing, checked
  with health tests, extracted with a Toeplitz matrix and mixed with the
  system generator, so the result is never weaker than the ordinary random
  bytes. It takes about 2 ms plus 1 ms per 32 bytes, so use it for keys and
  seeds. `true_random_available()` says whether the platform can do it; the web cannot.
  `docs/TRUE_RANDOM.md` explains what is measured and what is proven.
- Faster encryption of small messages on Apple and Android, where the nonce
  is now drawn without a kernel call: AES-256-GCM on 64 bytes takes 0.35 us
  instead of 1.39 us on an M3 Max.
- Engine 4.1.0: two new functions in the C ABI, none changed or removed.


## 2.0.3

- First release on crates.io. The engine comes with the crate, in one
  `cipherbird-engine-<system>` crate each for macOS (Apple silicon and Intel),
  Linux (x64 and arm64, glibc 2.35 or later) and Windows x64, so no
  environment variable and no engine build is needed.
- On macOS and Linux the engine is linked into the program. Before, every
  program needed the shared library beside it.
- Windows x64 is supported.
- `native/<os>-<arch>/` in the crate is no longer read. `CIPHERBIRD_LIBRARY`
  and `CIPHERBIRD_LIB_DIR` work as before and link your own shared library.

## 2.0.1

- No changes in this package. The version follows the Flutter plugin, whose
  macOS framework changed.

## 2.0.0

- The version follows the rest of the CipherBird packages, which are all at
  2.0.0; the crate said 3.0.0 before but was never released.
- Built on C ABI 4 (engine 4.0.0): a failed call returns `cipherbird::Error`
  with `status`, `status_name` and `message`; compare `status` with the
  constants in `cipherbird::status`.
- The build script finds the engine through `CIPHERBIRD_LIBRARY` (a file),
  `CIPHERBIRD_LIB_DIR` (a directory) or `native/<os>-<arch>/`, links it
  under either install name (`libcipherbird` or `libcipherbird_c`), and adds
  an rpath, so `cargo test` and `cargo run` need no library path. Before, an
  engine from a release or the Engines workflow linked but failed to load.
- Every public item is documented; a README and `examples/quickstart.rs`.
- SHA-256, HMAC-SHA256 and SHA-512 use the SHA instructions of the processor
  where it has them. On an Apple M3 Max SHA-256 is about 6 times faster and
  SHA-512 about 2.4 times; the digests are the same as before.
