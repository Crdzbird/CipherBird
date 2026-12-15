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
