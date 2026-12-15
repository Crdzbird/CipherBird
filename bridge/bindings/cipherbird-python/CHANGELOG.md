## 2.0.0

- The version follows the rest of the CipherBird packages, which are all at
  2.0.0; the package said 3.0.0 before but was never released.
- Built on C ABI 4 (engine 4.0.0): a failed call raises `CipherBirdError`
  with `status`, `status_name` and `message`; compare `status` with
  `cipherbird.Status`.
- Requires Python 3.10 or later, which the code already needed.
- Breaking for a bundled engine: the folder for Intel machines is now
  `cipherbird/_native/<os>-x64/`, the name `make bundle` writes, in place of
  `<os>-x86_64/`. `CIPHERBIRD_LIBRARY` is unaffected.
- A README with install, engine lookup, quick start, errors and secret
  handling, and `examples/quickstart.py`.
