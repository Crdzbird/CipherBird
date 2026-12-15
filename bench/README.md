# CipherBird benchmarks

Speed and capability of CipherBird, the C++ core and every binding, against
the libraries each ecosystem already uses. The numbers are a baseline for
future work: they show where CipherBird is fast, where the language
boundary costs time, and which features other libraries have that it lacks.
`docs/BENCHMARKS.md` is the published summary, generated from the raw
results by `bench/aggregate.py`.

## Layout

| Path | What it measures |
|---|---|
| `bench/core/` | the C++ core (header-only API) against OpenSSL libcrypto, libsodium, liboqs, BLAKE3 and blst called directly |
| `bench/c-abi/` | the C ABI (`libcipherbird_c`), the layer every binding crosses |
| `bench/go/` | the Go binding against the standard library, `golang.org/x/crypto` and Cloudflare CIRCL |
| `bench/node/` | the npm package against `node:crypto`, the `@noble` libraries and `libsodium-wrappers` |
| `bench/python/` | the Python binding against `hashlib`, `cryptography`, PyNaCl and `argon2-cffi` |
| `bench/rust/` | the Rust binding against the RustCrypto crates and `ring` |
| `bench/jvm/` | the JVM binding against the JDK's providers and Bouncy Castle |
| `bench/dotnet/` | the .NET binding against `System.Security.Cryptography` and Bouncy Castle |
| `bench/swift/` | the Swift binding against CryptoKit |
| `bridge/bindings/cipherbird_dart/benchmark/` | the Dart packages against `package:cryptography` and PointyCastle (the existing suite; it also writes this format with `--emit-jsonl`) |
| `bench/aggregate.py` | reads `bench/results/raw/*.jsonl`, writes `docs/BENCHMARKS.md` |
| `bench/capabilities/<harness>.json` | what each library can and cannot do, the source of the capability tables |
| `bench/run_all.sh` | runs every harness in turn and then the aggregator |

## The operations

Every harness measures the operations its libraries offer from this list,
with these exact names and sizes, so rows line up across languages. An
operation a library does not have is left out, not approximated. A library
is measured on every listed operation it offers, including ones the
CipherBird binding of that language does not wrap: those rows show what the
binding is missing.

| `op` | `size` (bytes) | Unit of one iteration |
|---|---|---|
| `sha256` | 64, 1024, 1048576 | hash the message |
| `sha512` | 1024, 1048576 | hash the message |
| `blake2b-256` | 1024, 1048576 | hash the message |
| `blake3-256` | 1024, 1048576 | hash the message |
| `hmac-sha256` | 1024 | MAC the message with a 32-byte key |
| `chacha20poly1305-ietf` | 64, 1024, 1048576 | encrypt (12-byte nonce, no AAD) |
| `xchacha20poly1305` | 64, 1024, 1048576 | encrypt (24-byte nonce, no AAD) |
| `aes256gcm` | 64, 1024, 1048576 | encrypt (12-byte nonce, no AAD) |
| `aes256gcm-open` | 1048576 | decrypt and verify |
| `ed25519-keygen` | 0 | one key pair |
| `ed25519-sign` | 64 | sign the message |
| `ed25519-verify` | 64 | verify one signature |
| `x25519` | 0 | one shared secret from a fixed key pair |
| `p256-sign` | 64 | ECDSA P-256 with SHA-256 |
| `p256-verify` | 64 | verify one signature |
| `secp256k1-sign` | 32 | sign a 32-byte digest |
| `mlkem768-keygen` | 0 | one key pair |
| `mlkem768-encaps` | 0 | one encapsulation |
| `mlkem768-decaps` | 0 | one decapsulation |
| `mldsa65-keygen` | 0 | one key pair |
| `mldsa65-sign` | 64 | sign the message |
| `mldsa65-verify` | 64 | verify one signature |
| `hybrid-kem-x25519-mlkem768` | 0 | one encapsulation and decapsulation |
| `bls12381-sign` | 64 | sign the message |
| `bls12381-verify` | 64 | verify one signature |
| `argon2id` | 32 | derive 32 bytes from a 32-byte password, t=3, m=65536 KiB, p=1, 16-byte salt |

## The scenarios

Single operations do not show what an application waits for, so every
harness also runs whole workflows, as operations whose names start with
`flow-`. AES-256-GCM is always the cipher, with a fresh random 12-byte nonce
per encryption and no AAD; Argon2id uses the parameters of the `argon2id`
row.

| `op` | `size` | One iteration |
|---|---|---|
| `flow-signed-message` | 1024 | encrypt the message under a shared key, sign the ciphertext with Ed25519; verify, decrypt |
| `flow-pq-message` | 1024 | encapsulate to the recipient's X25519 and ML-KEM-768 key, encrypt under the new key, sign the ciphertext with Ed25519; verify, decapsulate, decrypt |
| `flow-token-es256` | 256 | sign a 256-byte token with ECDSA P-256 and SHA-256, verify it |
| `flow-password-file` | 1048576 | derive a key from the password with Argon2id, encrypt the file; derive the key again, decrypt |
| `flow-encrypted-backup` | 16777216 | encrypt in 256 chunks of 64 KiB, SHA-256 over all the ciphertext, sign the digest with Ed25519; hash again, verify, decrypt every chunk into one buffer |
| `flow-merkle-tree` | 65536 | the SHA-256 tree root of 1024 leaves of 64 bytes: hash each leaf, then each pair of digests, 2047 calls in all |
| `flow-parallel-api` | 1024 | one request of 1 KiB: decrypt it, SHA-256 of the plaintext, encrypt the plaintext again, sign the ciphertext with Ed25519. 8 threads share the requests, so the time per iteration is the elapsed time divided by the requests of all threads |

- The workflow is written once per harness, over a small interface (derive,
  seal, open, sha256, sign, verify, encaps, decaps, sign and verify with
  P-256), and every library gets an adapter for it. `bench/core/src/flows.hpp`
  is the reference. An adapter returns fresh buffers, sets the AEAD key per
  message and holds signing keys in the form the library recommends.
- A library without a part of a workflow leaves that row out. Libraries an
  application would normally combine count as one, named `a + b`, for
  example `go stdlib + x/crypto`; a part is taken from the second only when
  the first lacks it, and the note says which part.
- The hybrid KEM is the library's own when it has one (X-Wing,
  X25519MLKEM768). Otherwise the adapter does an X25519 exchange with a fresh
  key and an ML-KEM-768 encapsulation, and derives 32 bytes with
  HKDF-SHA256 from both secrets. The note says which.
- Before timing, the adapter's round trips are checked, and the tree root of
  1024 leaves of 64 zero bytes must be
  `6cf04127db05441cd833107a52be852868890e4317e6a02ab47683aa75964220`.
- `flow-parallel-api` is only for languages whose threads run in parallel:
  C++, C, Go, Rust, Java, .NET and Swift.

## The record

Each harness writes one JSON object per line to
`bench/results/raw/<harness>.jsonl`, for example `core.jsonl` or `node.jsonl`:

```json
{"harness":"node","lang":"node","lib":"cipherbird","lib_version":"2.0.0","op":"sha256","size":1024,"iters":200000,"ns_per_op":812.4,"mb_per_s":1260.5,"notes":""}
```

| Field | Meaning |
|---|---|
| `harness` | the file name without `.jsonl` |
| `lang` | the calling language: `cpp`, `c`, `go`, `node`, `python`, `rust`, `java`, `dotnet`, `swift`, `dart` |
| `lib` | `cipherbird` for CipherBird, otherwise the library's usual name (`openssl`, `libsodium`, `node:crypto`, `@noble/hashes`, `ring`, `CryptoKit`) |
| `lib_version` | the version actually loaded, read at run time where the library exposes it; for CipherBird, the binding's version and the engine's, as `2.0.0 (engine 4.0.0)` |
| `op`, `size` | from the table above |
| `iters` | iterations in the measured batch |
| `ns_per_op` | median nanoseconds per iteration over the batches |
| `mb_per_s` | `size / ns_per_op * 1000`, decimal MB per second, `null` when `size` is 0 |
| `notes` | anything a reader must know, such as "hardware AES" or "pure JavaScript" |

## The capability data

Each harness also writes `bench/capabilities/<harness>.json`: one entry for
CipherBird as that language's binding exposes it (a feature the engine has
but the binding does not wrap is "no: not wrapped"), and one per library it
compares with.

```json
{"libraries": [
  {"name": "cipherbird", "ecosystem": "Node.js", "version": "2.0.0",
   "source": "bridge/bindings/cipherbird-node/index.d.ts",
   "features": {"sha2": true, "blake3": true, "fips": "no: native engines only"}},
  {"name": "@noble/hashes", "ecosystem": "Node.js", "version": "2.0.1",
   "source": "https://github.com/paulmillr/noble-hashes#readme",
   "features": {"sha2": true, "blake3": true, "argon2id": "yes, pure JavaScript"}}
]}
```

The feature keys are the ones `FEATURES` in `bench/aggregate.py` lists; a
key left out reads as "no". A value is `true`, `false` or a short string
that starts with "yes" or "no" and says why ("no: not wrapped", "yes, via
OpenSSL 3.5"). Every answer must be checked against the library's own
documentation or source at the version measured, and `source` says where.

## The rules

- Same work on both sides: the same message, key and nonce sizes, fresh
  random inputs created outside the timed loop, outputs consumed so nothing
  is optimised away. A library that only offers a one-shot API is called
  one-shot on both sides.
- Warm up for at least 0.2 s, then time batches until 1 s has passed and at
  least 5 batches ran; report the median batch. Argon2id and other slow
  operations use at least 5 single iterations instead.
- Use each library's recommended public API, not internals, and the build a
  user gets from its registry or package manager.
- CipherBird is measured through the binding a user of that language would
  install, against the engine `CIPHERBIRD_LIBRARY` names (default: the
  binding's bundled engine).
- One harness at a time on an idle machine (`ps -Ao %cpu -r | head` shows
  nothing busy); `bench/run_all.sh` enforces the order and records the
  machine, OS and load in `bench/results/raw/machine.json`. `--force`
  runs on a busy machine: comparisons still hold when the gap is large, and
  the report then says to treat gaps under about 20 percent as a tie.
