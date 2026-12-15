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
