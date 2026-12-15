Measured on 2026-12-15 with the 2.0.0 engine, Apple M3 Max, macOS 27.2.1,
Dart 3.14.2. Another process used about three of the 14 cores; see the
README for the conditions.

| Operation | cipherbird (native) | pointycastle | cryptography | crypto |
|---|---|---|---|---|
| SHA-256, 1 MiB | 2363 MB/s, 423.2 us | 111 MB/s, 9.01 ms (21.3x slower, +8.59 ms) | 131 MB/s, 7.66 ms (18.1x slower, +7.23 ms) | 139 MB/s, 7.18 ms (17.0x slower, +6.76 ms) |
| BLAKE2b-512, 1 MiB | 1164 MB/s, 859.0 us | 42 MB/s, 24.0 ms (27.9x slower, +23.1 ms) | n/a | n/a |
| BLAKE3, 1 MiB | 1823 MB/s, 548.5 us | n/a | n/a | n/a |
| XChaCha20/ChaCha20-Poly1305 encrypt, 1 MiB | 482 MB/s, 2.08 ms | 72 MB/s, 13.9 ms (6.7x slower, +11.8 ms) | 35 MB/s, 28.7 ms (13.8x slower, +26.6 ms) | n/a |
| AES-256-GCM encrypt, 1 MiB | 1955 MB/s, 511.5 us | 1 MB/s, 676.7 ms (1323.0x slower, +676.2 ms) | 17 MB/s, 57.5 ms (112.5x slower, +57.0 ms) | n/a |
| Ed25519 sign, 1 KiB | 68811 ops/s, 14.5 us | n/a | 566 ops/s, 1.77 ms (121.6x slower, +1.75 ms) | n/a |
| Ed25519 verify, 1 KiB | 30524 ops/s, 32.8 us | n/a | 561 ops/s, 1.78 ms (54.4x slower, +1.75 ms) | n/a |
| X25519 shared secret | 37331 ops/s, 26.8 us | n/a | 2017 ops/s, 495.8 us (18.5x slower, +469.0 us) | n/a |
| Argon2id, 64 MiB, 2 passes | 19.7 ops/s, 50.7 ms | 2.4 ops/s, 412.9 ms (8.1x slower, +362.2 ms) | 3.4 ops/s, 295.4 ms (5.8x slower, +244.7 ms) | n/a |
| ML-KEM-768 keygen + encapsulate + decapsulate | 27296 ops/s, 36.6 us | n/a | n/a | n/a |
| Hybrid X25519 + ML-KEM-768 keygen + encapsulate + decapsulate | 7907 ops/s, 126.5 us | n/a | n/a | n/a |
| ML-DSA-65 sign, 1 KiB | 11004 ops/s, 90.9 us | n/a | n/a | n/a |
| ML-DSA-65 verify, 1 KiB | 25839 ops/s, 38.7 us | n/a | n/a | n/a |
| Hybrid Ed25519 + ML-DSA-65 sign + verify, 1 KiB | 5596 ops/s, 178.7 us | n/a | n/a | n/a |
| X-Wing keygen + encapsulate + decapsulate | 7021 ops/s, 142.4 us | n/a | n/a | n/a |
| HPKE X-Wing seal + open, 1 KiB | 7735 ops/s, 129.3 us | n/a | n/a | n/a |
| Suite v2 seal + open, 1 KiB | 2972 ops/s, 336.5 us | n/a | n/a | n/a |
| Session v2 handshake (prekey, initiate, accept) | 1450 ops/s, 689.5 us | n/a | n/a | n/a |
| Session v2 message encrypt + decrypt, 1 KiB | 43432 ops/s, 23.0 us | n/a | n/a | n/a |

| Operation | cipherbird (native) | fastest alternative | time per operation | difference |
|---|---|---|---|---|
| SHA-256, 1 MiB | 423.2 us | crypto | 7.18 ms | +6.76 ms |
| BLAKE2b-512, 1 MiB | 859.0 us | pointycastle | 24.0 ms | +23.1 ms |
| BLAKE3, 1 MiB | 548.5 us | none | | |
| XChaCha20/ChaCha20-Poly1305 encrypt, 1 MiB | 2.08 ms | pointycastle | 13.9 ms | +11.8 ms |
| AES-256-GCM encrypt, 1 MiB | 511.5 us | cryptography | 57.5 ms | +57.0 ms |
| Ed25519 sign, 1 KiB | 14.5 us | cryptography | 1.77 ms | +1.75 ms |
| Ed25519 verify, 1 KiB | 32.8 us | cryptography | 1.78 ms | +1.75 ms |
| X25519 shared secret | 26.8 us | cryptography | 495.8 us | +469.0 us |
| Argon2id, 64 MiB, 2 passes | 50.7 ms | cryptography | 295.4 ms | +244.7 ms |
| ML-KEM-768 keygen + encapsulate + decapsulate | 36.6 us | none | | |
| Hybrid X25519 + ML-KEM-768 keygen + encapsulate + decapsulate | 126.5 us | none | | |
| ML-DSA-65 sign, 1 KiB | 90.9 us | none | | |
| ML-DSA-65 verify, 1 KiB | 38.7 us | none | | |
| Hybrid Ed25519 + ML-DSA-65 sign + verify, 1 KiB | 178.7 us | none | | |
| X-Wing keygen + encapsulate + decapsulate | 142.4 us | none | | |
| HPKE X-Wing seal + open, 1 KiB | 129.3 us | none | | |
| Suite v2 seal + open, 1 KiB | 336.5 us | none | | |
| Session v2 handshake (prekey, initiate, accept) | 689.5 us | none | | |
| Session v2 message encrypt + decrypt, 1 KiB | 23.0 us | none | | |

In Chrome 159 (dart2js), against the 3.00 MB SIMD WebAssembly engine;
`cryptography` uses the browser's Web Crypto API where available. The
engine's AES-256-GCM is slower than in the figures of 2026-10-24 because it
is now built with constant-time AES.

| Operation | cipherbird (WebAssembly) | pointycastle | cryptography | crypto |
|---|---|---|---|---|
| SHA-256, 1 MiB | 142 MB/s, 7.06 ms | 6 MB/s, 170.4 ms (24.1x slower, +163.3 ms) | 2020 MB/s, 495.1 us (14.3x faster, -6.56 ms) | 164 MB/s, 6.11 ms (1.2x faster, -951.0 us) |
| BLAKE2b-512, 1 MiB | 191 MB/s, 5.22 ms | 4 MB/s, 283.7 ms (54.3x slower, +278.5 ms) | n/a | n/a |
| BLAKE3, 1 MiB | 180 MB/s, 5.55 ms | n/a | n/a | n/a |
| XChaCha20/ChaCha20-Poly1305 encrypt, 1 MiB | 147 MB/s, 6.82 ms | error: PlatformException | 50 MB/s, 20.1 ms (2.9x slower, +13.2 ms) | n/a |
| AES-256-GCM encrypt, 1 MiB | 14 MB/s, 69.3 ms | 1 MB/s, 1.11 s (16.0x slower, +1.04 s) | 2131 MB/s, 469.2 us (147.7x faster, -68.8 ms) | n/a |
| Ed25519 sign, 1 KiB | 28032 ops/s, 35.7 us | n/a | 20010 ops/s, 50.0 us (1.4x slower, +14.3 us) | n/a |
| Ed25519 verify, 1 KiB | 12254 ops/s, 81.6 us | n/a | 24765 ops/s, 40.4 us (2.0x faster, -41.2 us) | n/a |
| X25519 shared secret | 15724 ops/s, 63.6 us | n/a | 15331 ops/s, 65.2 us (1.0x slower, +1.63 us) | n/a |
| Argon2id, 64 MiB, 2 passes | 22.9 ops/s, 43.7 ms | 0.1 ops/s, 12.54 s (286.9x slower, +12.50 s) | 0.4 ops/s, 2.75 s (63.0x slower, +2.71 s) | n/a |
| ML-KEM-768 keygen + encapsulate + decapsulate | 9452 ops/s, 105.8 us | n/a | n/a | n/a |
| Hybrid X25519 + ML-KEM-768 keygen + encapsulate + decapsulate | 3365 ops/s, 297.2 us | n/a | n/a | n/a |
| ML-DSA-65 sign, 1 KiB | 3199 ops/s, 312.6 us | n/a | n/a | n/a |
| ML-DSA-65 verify, 1 KiB | 9291 ops/s, 107.6 us | n/a | n/a | n/a |
| Hybrid Ed25519 + ML-DSA-65 sign + verify, 1 KiB | 1923 ops/s, 520.1 us | n/a | n/a | n/a |
| X-Wing keygen + encapsulate + decapsulate | 3191 ops/s, 313.4 us | n/a | n/a | n/a |
| HPKE X-Wing seal + open, 1 KiB | 2292 ops/s, 436.4 us | n/a | n/a | n/a |
| Suite v2 seal + open, 1 KiB | 1188 ops/s, 842.1 us | n/a | n/a | n/a |
| Session v2 handshake (prekey, initiate, accept) | 575 ops/s, 1.74 ms | n/a | n/a | n/a |
| Session v2 message encrypt + decrypt, 1 KiB | 12953 ops/s, 77.2 us | n/a | n/a | n/a |

| Operation | cipherbird (WebAssembly) | fastest alternative | time per operation | difference |
|---|---|---|---|---|
| SHA-256, 1 MiB | 7.06 ms | cryptography | 495.1 us | -6.56 ms |
| BLAKE2b-512, 1 MiB | 5.22 ms | pointycastle | 283.7 ms | +278.5 ms |
| BLAKE3, 1 MiB | 5.55 ms | none | | |
| XChaCha20/ChaCha20-Poly1305 encrypt, 1 MiB | 6.82 ms | cryptography | 20.1 ms | +13.2 ms |
| AES-256-GCM encrypt, 1 MiB | 69.3 ms | cryptography | 469.2 us | -68.8 ms |
| Ed25519 sign, 1 KiB | 35.7 us | cryptography | 50.0 us | +14.3 us |
| Ed25519 verify, 1 KiB | 81.6 us | cryptography | 40.4 us | -41.2 us |
| X25519 shared secret | 63.6 us | cryptography | 65.2 us | +1.63 us |
| Argon2id, 64 MiB, 2 passes | 43.7 ms | cryptography | 2.75 s | +2.71 s |
| ML-KEM-768 keygen + encapsulate + decapsulate | 105.8 us | none | | |
| Hybrid X25519 + ML-KEM-768 keygen + encapsulate + decapsulate | 297.2 us | none | | |
| ML-DSA-65 sign, 1 KiB | 312.6 us | none | | |
| ML-DSA-65 verify, 1 KiB | 107.6 us | none | | |
| Hybrid Ed25519 + ML-DSA-65 sign + verify, 1 KiB | 520.1 us | none | | |
| X-Wing keygen + encapsulate + decapsulate | 313.4 us | none | | |
| HPKE X-Wing seal + open, 1 KiB | 436.4 us | none | | |
| Suite v2 seal + open, 1 KiB | 842.1 us | none | | |
| Session v2 handshake (prekey, initiate, accept) | 1.74 ms | none | | |
| Session v2 message encrypt + decrypt, 1 KiB | 77.2 us | none | | |

### WebAssembly SIMD (2026-10-24)

The engine and every dependency are now compiled with `-msimd128`. Measured
in the same Chrome session against the scalar build, 1 MiB inputs:

| Operation | scalar | SIMD | change |
|---|---|---|---|
| SHA-256 | 65 MB/s | 64 MB/s | none |
| BLAKE2b-512 | 76 MB/s | 76 MB/s | none |
| BLAKE3 | 75 MB/s | 73 MB/s | none |
| XChaCha20-Poly1305 | 65 MB/s | 63 MB/s | none |
| AES-256-GCM | 40 MB/s | 40 MB/s | none |
| Argon2id 64 MiB, 2 passes | 83.8 ms | 52.3 ms | 38% less time |
| ML-KEM-768 round trip | 190.7 us | 169.7 us | 11% less time |
| Hybrid X25519 + ML-KEM-768 | 477.4 us | 446.6 us | 6% less time |
| ML-DSA-65 sign | 445.4 us | 434.3 us | 2% less time |

The portable C of the hashes and ciphers has no wasm SIMD paths, so they
do not move; Argon2id and the lattice arithmetic vectorise. The engine
grows from 4.54 MB to 4.78 MB. WebCrypto stays the fast path for bulk
SHA-2 and AES-GCM in the browser (23x and 40x), reached through
`DeviceFips` there.

### WebAssembly engine size (2026-10-24)

| Build | wasm | code section | data section |
|---|---|---|---|
| SIMD, untrimmed dependencies | 4.78 MB | 2.99 MB | 1.77 MB |
| SIMD, OpenSSL trimmed as natively, small secp256k1 tables | 2.99 MB | 2.47 MB | 0.50 MB |

The data section held the default secp256k1 precomputed tables; the
window-12 and 22 KB generator tables the native builds use remove 1.27 MB,
and the OpenSSL trim removes about half a megabyte of code. Performance is
unchanged from the SIMD table above (Argon2id 52.9 ms, ML-KEM-768 169 us,
SHA-256 65 MB/s, AES-256-GCM 39 MB/s). A first attempt that exported the
SIMD flag without an optimisation level built libsodium unoptimised
(Argon2id 997 ms); the build driver now exports both.
A profiling link attributes the remaining code to the engine's own C++
(0.70 MB), OpenSSL (0.49 MB), liboqs (0.25 MB for ML-KEM, ML-DSA, sntrup
and all twelve SLH-DSA sets, which share their code), the Emscripten
runtime (0.24 MB), secp256k1 (0.19 MB), libsodium (0.19 MB), blst and
BLAKE3 (0.05 MB), with 0.85 MB in functions whose names do not match a
library prefix. Splitting the SLH-DSA parameter sets into a second module
would save little and is not planned.
