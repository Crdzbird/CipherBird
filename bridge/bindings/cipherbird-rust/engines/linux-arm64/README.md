# cipherbird-engine-linux-arm64

The compiled [CipherBird](https://github.com/Crdzbird/CipherBird) engine for
Linux arm64 (glibc). The [cipherbird](https://crates.io/crates/cipherbird) crate depends
on it and links it; there is nothing to call here, so depend on `cipherbird`.

The file under `native/` is built by the Engines workflow of the repository and
carries a build provenance attestation:

```bash
gh attestation verify native/libcipherbird_c.a --repo Crdzbird/CipherBird
```

MIT. `NOTICE` lists the libraries compiled into the engine and their licenses.
