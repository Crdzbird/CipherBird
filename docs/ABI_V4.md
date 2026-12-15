# C ABI v4

Version 4 of the CipherBird C ABI replaces the nine error conventions of v3
with one. Every function that can fail returns a `CryptoStatus`, writes its
results through out-parameters, and leaves a message for
`cipherbird_last_error()`. The engine version becomes 4.0.0 and
`CIPHERBIRD_ABI_VERSION` becomes `0x40000`; a binding built for v3 refuses a
v4 engine through its ABI check.

## Status codes

`typedef int32_t CryptoStatus;`

| Code | Value | Meaning |
|---|---|---|
| `CIPHERBIRD_OK` | 0 | Success. Every out-parameter is set. |
| `CIPHERBIRD_E_ARGUMENT` | 1 | An argument is wrong: a NULL pointer with a nonzero length, a key or nonce of the wrong size, a value out of range, an unknown selector or format name. |
| `CIPHERBIRD_E_VERIFY` | 2 | A check did not hold: a signature, MAC or proof is invalid, AEAD authentication failed, a passphrase or key is wrong, a token was rejected, two values differ. |
| `CIPHERBIRD_E_FORMAT` | 3 | Input is malformed: bad magic or version, truncated, not canonical, not an encoding the function reads. |
| `CIPHERBIRD_E_UNAVAILABLE` | 4 | The feature is not in this build profile, or the platform or hardware lacks it. |
| `CIPHERBIRD_E_NOMEM` | 5 | An allocation failed. |
| `CIPHERBIRD_E_BUFFER` | 6 | A caller-provided buffer is too small. The required size is written to the `out_len` parameter. |
| `CIPHERBIRD_E_STATE` | 7 | A handle is in the wrong state (finished, consumed, not unlocked), or the engine is not initialized. |
| `CIPHERBIRD_E_IO` | 8 | A file could not be read or written. |
| `CIPHERBIRD_E_LIMIT` | 9 | A limit was exceeded: maximum output size, counter or capacity exhausted. |
| `CIPHERBIRD_E_FAILED` | 10 | The operation failed for another reason; the message says which. |
| `CIPHERBIRD_E_INTERNAL` | 11 | An unexpected internal error. |

New codes may be added in a minor version; a binding treats an unknown
nonzero code as a failure. `cipherbird_status_name(status)` returns the
constant's name as a static string.

## Messages

`const char* cipherbird_last_error(void)` returns the message of the most
recent failure on the calling thread, or an empty string. The pointer stays
valid until the next engine call on that thread; copy it if it must live
longer. A successful call clears it. Messages are for people and logs: plain
ASCII, never secret material, and not a stable interface. Programs branch on
the status, not the text.

## Results

- **Bytes** go to a `CryptoBuffer* out`. On success `out->data` is non-NULL
  (even for zero bytes) and the caller releases it with
  `cipherbird_buffer_free`, which wipes it. On failure `*out` is `{NULL, 0}`.
- **Structs** (key pairs, packets, reports) go to a `T* out` and are released
  with that type's `*_free`. On failure `*out` is zeroed, so freeing it is
  always safe. Structs no longer carry an `error` field.
- **Handles** go to a `H* out`. On failure `*out` is NULL.
- **Counts and selectors** that can fail go to a `size_t*`, `int*` or
  `uint32_t*` out-parameter.
- **Caller buffers** use `uint8_t* out, size_t out_cap, size_t* out_len`.
  When `out_cap` is too small the call returns `CIPHERBIRD_E_BUFFER` with the
  required size in `*out_len` and writes nothing else.
- Out-pointers must not be NULL; a NULL out-pointer is
  `CIPHERBIRD_E_ARGUMENT`.

## Checks

A function that checks something (`*_verify`, `secure_equal`,
`sealed_addressed_to`, `argon2id_verify_str`) returns `CIPHERBIRD_OK` when the
check holds and `CIPHERBIRD_E_VERIFY` when it does not. Any other code means
the check could not be made, so "invalid" is never confused with "not
compiled in" or "out of memory".

## Functions that do not return a status

They cannot fail, so they return their value directly:

- `cipherbird_version`, `cipherbird_abi_version`, `cipherbird_features`,
  `cipherbird_status_name`, `cipherbird_last_error`;
- the capability queries `cipherbird_*_available`;
- the size calculators `*_len` and `*_cap` that depend only on their numeric
  arguments;
- queries on a handle that only read it: `noise_handshake_finished`,
  `keyring_slot_count`, `fips_envelope_slot_count`,
  `fortuna_reseed_count` (a NULL handle reads as 0);
- every `*_free`, which accepts NULL.

## Caller-provided output

Functions ending in `_into` write into a caller buffer instead of allocating,
so a binding can place the result where it will live and the engine holds no
second copy. They exist where the engine writes the output directly: the
XChaCha20-Poly1305, ChaCha20-Poly1305 and AES-256-GCM encrypt and decrypt
calls, SecretStream push and pull, and the SecureVault seal and open. Each
has a `*_len` or `*_cap` calculator for the buffer size.

## Removed

`CryptoResult`, `CryptoBufferResult`, `cipherbird_result_free`,
`cipherbird_buffer_result_free`, every `char** out_error` parameter, the
`error` fields of the report structs, and the per-family codes
`CIPHERBIRD_PASETO_*`, `CIPHERBIRD_TOKEN_ERR_*` and `CIPHERBIRD_ZSTD_ERR_*`
(their cases map to the codes above: an invalid or expired token is
`CIPHERBIRD_E_VERIFY`, a malformed one `CIPHERBIRD_E_FORMAT`, a zstd frame over
the limit `CIPHERBIRD_E_LIMIT`).

## Migrating a call

```c
/* v3 */
CryptoBufferResult r = cipherbird_sha256(msg, len);
if (r.error) { log(r.error); cipherbird_buffer_result_free(&r); return; }
use(r.buf.data, r.buf.len);
cipherbird_buffer_result_free(&r);

/* v4 */
CryptoBuffer digest;
CryptoStatus s = cipherbird_sha256(msg, len, &digest);
if (s != CIPHERBIRD_OK) { log(cipherbird_last_error()); return; }
use(digest.data, digest.len);
cipherbird_buffer_free(&digest);
```

## Bindings

Every binding keeps its public API. Internally each maps a nonzero status to
its own error type carrying the code and the message (for example
`CipherBirdException` with a `status` property), so callers can branch on
`verify` versus `argument` without parsing text. Each binding's package
version moves to 2.0.0, since the Swift, Go and C surfaces expose the C
functions directly.
