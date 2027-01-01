"""
CipherBird for Python: ctypes bindings over the C ABI (v4).

The native library is bundled in the package under
``cipherbird/_native/<plat>-<arch>/`` and loaded automatically; consumers never
provide a path:

    >>> import cipherbird
    >>> cipherbird.init()
    >>> cipherbird.version()
    '4.0.0'
    >>> cipherbird.sha256(b'abc').hex()
    'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad'

Errors: a failed engine call raises ``CipherBirdError`` (a RuntimeError) with
``status`` (the CryptoStatus code; compare it with the ``Status`` enum, for
example ``Status.E_VERIFY`` for a tampered ciphertext or ``Status.E_ARGUMENT``
for a key of the wrong size), ``status_name`` (``"CIPHERBIRD_E_VERIFY"``) and
``message`` (the engine's ASCII description). Signature checks keep returning
a bool: False for an invalid signature.
"""

import ctypes as _C
import enum as _enum
import os as _os
import platform as _platform
import sys as _sys
from ctypes import (
    POINTER, Structure, c_char_p, c_int, c_int32, c_size_t, c_uint8, c_uint32, c_void_p,
)

__version__ = "2.0.3"


def _resolve_lib_path() -> str:
    env = _os.environ.get("CIPHERBIRD_LIBRARY") or _os.environ.get("CRYPTOLIB_DYLIB")
    if env:
        return env
    sysname = {"darwin": "darwin", "linux": "linux", "win32": "win32"}.get(
        _sys.platform, _sys.platform
    )
    arch = _platform.machine().lower()
    arch = {"x86_64": "x64", "amd64": "x64", "arm64": "arm64", "aarch64": "arm64"}.get(arch, arch)
    ext = {"darwin": "dylib", "win32": "dll"}.get(sysname, "so")
    here = _os.path.dirname(_os.path.abspath(__file__))
    path = _os.path.join(here, "_native", f"{sysname}-{arch}", f"libcipherbird.{ext}")
    if not _os.path.isfile(path):
        raise ImportError(
            f"cipherbird: this installation has no engine for {sysname}-{arch}. Install the "
            "package from PyPI, or set CIPHERBIRD_LIBRARY to the engine file (see the README)."
        )
    return path


_lib = _C.CDLL(_resolve_lib_path())


# C structs (ABI v4: results go to out-parameters; structs carry no error field)
class _CryptoBuffer(Structure):
    _fields_ = [("data", c_void_p), ("len", c_size_t)]


class _CryptoKeyPair(Structure):
    _fields_ = [("public_key", _CryptoBuffer), ("secret_key", _CryptoBuffer)]


class _CryptoKemEncapsResult(Structure):
    _fields_ = [("ciphertext", _CryptoBuffer), ("shared_secret", _CryptoBuffer)]


# Function signatures
def _bind(name, restype, argtypes):
    fn = getattr(_lib, name)
    fn.restype = restype
    fn.argtypes = argtypes
    return fn


_U8 = POINTER(c_uint8)
_ST = c_int32
_BUF = POINTER(_CryptoBuffer)
_KP = POINTER(_CryptoKeyPair)
_AEAD_ARGS = [_U8, c_size_t, _U8, c_size_t, _U8, c_size_t, _BUF]

_init        = _bind("cipherbird_init",          _ST, [])
_version     = _bind("cipherbird_version",       c_char_p, [])
_abi_version = _bind("cipherbird_abi_version",   c_uint32, [])
_last_error  = _bind("cipherbird_last_error",    c_char_p, [])
_status_name = _bind("cipherbird_status_name",   c_char_p, [_ST])
_random      = _bind("cipherbird_random_bytes",  _ST, [c_size_t, _BUF])
_true_random = _bind("cipherbird_true_random_bytes", _ST, [c_size_t, _BUF])
_true_random_available = _bind("cipherbird_true_random_available", c_int32, [])
_sha256      = _bind("cipherbird_sha256",        _ST, [_U8, c_size_t, _BUF])
_hyKg        = _bind("cipherbird_hybrid_kem_keygen",       _ST, [_KP])
_hyEn        = _bind("cipherbird_hybrid_kem_encapsulate",  _ST,
                     [_U8, c_size_t, POINTER(_CryptoKemEncapsResult)])
_hyDe        = _bind("cipherbird_hybrid_kem_decapsulate",  _ST, [_U8, c_size_t, _U8, c_size_t, _BUF])
_buffer_free = _bind("cipherbird_buffer_free",       None, [_BUF])
_kp_free     = _bind("cipherbird_keypair_free",      None, [_KP])
_kem_free    = _bind("cipherbird_kem_encaps_free",   None, [POINTER(_CryptoKemEncapsResult)])

# Primitives the composable Recipe pipeline is built from.
_argon2id   = _bind("cipherbird_argon2id_derive", _ST,
                    [c_char_p, _U8, c_size_t, c_size_t, _C.c_uint64, c_size_t, _BUF])
_hkdf       = _bind("cipherbird_hkdf_derive", _ST,
                    [_U8, c_size_t, _U8, c_size_t, _U8, c_size_t, c_size_t, _BUF])
_xenc       = _bind("cipherbird_xchacha20_encrypt", _ST, _AEAD_ARGS)
_xdec       = _bind("cipherbird_xchacha20_decrypt", _ST, _AEAD_ARGS)
_aesenc     = _bind("cipherbird_aes256gcm_encrypt", _ST, _AEAD_ARGS)
_aesdec     = _bind("cipherbird_aes256gcm_decrypt", _ST, _AEAD_ARGS)
_cmtenc     = _bind("cipherbird_committing_encrypt", _ST, _AEAD_ARGS)
_cmtdec     = _bind("cipherbird_committing_decrypt", _ST, _AEAD_ARGS)
_molseal    = _bind("cipherbird_molecular_seal_with_key", _ST, _AEAD_ARGS)
_molopen    = _bind("cipherbird_molecular_open_with_key", _ST, _AEAD_ARGS)
_edkg       = _bind("cipherbird_ed25519_keygen", _ST, [_KP])
_edkgseed   = _bind("cipherbird_ed25519_keygen_from_seed", _ST, [_U8, c_size_t, _KP])
_edsign     = _bind("cipherbird_ed25519_sign", _ST, [_U8, c_size_t, _U8, c_size_t, _BUF])
_edverify   = _bind("cipherbird_ed25519_verify", _ST, [_U8, c_size_t, _U8, c_size_t, _U8, c_size_t])
_hysigkg    = _bind("cipherbird_hybrid_sig_keygen", _ST, [_KP])
_hysign     = _bind("cipherbird_hybrid_sig_sign", _ST, [_U8, c_size_t, _U8, c_size_t, _BUF])
_hyverify   = _bind("cipherbird_hybrid_sig_verify", _ST, [_U8, c_size_t, _U8, c_size_t, _U8, c_size_t])
_entdet     = _bind("cipherbird_entropy_from_file_deterministic", _ST, [c_char_p, POINTER(c_void_p)])
_entsym     = _bind("cipherbird_entropy_symmetric_key", _ST, [c_void_p, _BUF])
_entfree    = _bind("cipherbird_entropy_free", None, [c_void_p])
_stegoemb   = _bind("cipherbird_stego_embed", _ST, [c_char_p, _U8, c_size_t, c_char_p])
_stegoext   = _bind("cipherbird_stego_extract", _ST, [c_char_p, _BUF])
_fecenc     = _bind("cipherbird_fec_encode", _ST, [_U8, c_size_t, c_int, _BUF])
_fecdec     = _bind("cipherbird_fec_decode", _ST, [_U8, c_size_t, c_int, c_size_t, _BUF])


# Status codes and the error type
class Status(_enum.IntEnum):
    """The engine's CryptoStatus codes (docs/ABI_V4.md)."""

    OK = 0
    E_ARGUMENT = 1
    E_VERIFY = 2
    E_FORMAT = 3
    E_UNAVAILABLE = 4
    E_NOMEM = 5
    E_BUFFER = 6
    E_STATE = 7
    E_IO = 8
    E_LIMIT = 9
    E_FAILED = 10
    E_INTERNAL = 11


class CipherBirdError(RuntimeError):
    """A failed engine call.

    ``status`` is the CryptoStatus code (an int; compare it with ``Status``),
    ``status_name`` its name such as ``"CIPHERBIRD_E_VERIFY"``, and ``message``
    the engine's description from ``cipherbird_last_error()``. It subclasses
    RuntimeError, so code that caught RuntimeError keeps working."""

    def __init__(self, status: int, status_name: str, message: str) -> None:
        self.status = int(status)
        self.status_name = status_name
        self.message = message
        super().__init__(f"{status_name}: {message}" if message else status_name)


def _error(status: int) -> CipherBirdError:
    message = (_last_error() or b"").decode("ascii", errors="replace")
    name = (_status_name(status) or b"CIPHERBIRD_E_UNKNOWN").decode("ascii", errors="replace")
    return CipherBirdError(status, name, message)


def _check(status: int) -> None:
    """Raise CipherBirdError for a nonzero status, reading the message on the
    calling thread right after the call."""
    if status != 0:
        raise _error(status)


def _verdict(status: int) -> bool:
    """A check's status as a bool: OK is True; E_VERIFY and E_ARGUMENT (a key
    or signature of the wrong size, which returned False before ABI v4) are
    False; anything else raises."""
    if status == 0:
        return True
    if status in (Status.E_VERIFY, Status.E_ARGUMENT):
        return False
    raise _error(status)


# Helpers
def _read_buf(cb: _CryptoBuffer) -> bytes:
    if not cb.data or cb.len == 0:
        return b""
    return bytes((c_uint8 * cb.len).from_address(cb.data))


def _call_buf(fn, *args) -> bytes:
    """Call an engine function whose last parameter is a CryptoBuffer* out,
    raise on failure, and return the bytes (the native buffer is wiped and
    freed)."""
    out = _CryptoBuffer()
    _check(fn(*args, _C.byref(out)))
    try:
        return _read_buf(out)
    finally:
        _buffer_free(_C.byref(out))


def _call_keypair(fn, *args) -> tuple[bytes, bytes]:
    kp = _CryptoKeyPair()
    _check(fn(*args, _C.byref(kp)))
    try:
        return _read_buf(kp.public_key), _read_buf(kp.secret_key)
    finally:
        _kp_free(_C.byref(kp))


class _Scratch:
    """A native copy of caller bytes that is overwritten with zeros when it is
    released, so key and password copies handed to the engine do not linger.
    CPython frees it deterministically when the last reference goes away."""

    __slots__ = ("arr", "size")

    def __init__(self, b: bytes, nul: bool = False) -> None:
        self.size = len(b) + (1 if nul else 0)
        self.arr = (c_uint8 * max(self.size, 1))()
        _C.memmove(self.arr, b, len(b))

    def ptr(self):
        return _C.cast(self.arr, POINTER(c_uint8))

    def wipe(self) -> None:
        _C.memset(self.arr, 0, len(self.arr))

    def __del__(self) -> None:
        self.wipe()


def _u8p(b: bytes):
    scratch = _Scratch(b)
    return scratch.ptr(), scratch  # keep the scratch alive; it wipes on release


class SecretBytes:
    """Secret material with a definite end of life: wipe() overwrites the bytes
    with zeros and every later access raises, so a key copy cannot linger on
    the heap unnoticed. Usable as a context manager."""

    __slots__ = ("_buf", "_wiped")

    def __init__(self, data: bytes | bytearray) -> None:
        self._buf = bytearray(data)
        self._wiped = False

    @property
    def bytes(self) -> bytearray:
        if self._wiped:
            raise ValueError("cipherbird: this secret was wiped")
        return self._buf

    @property
    def wiped(self) -> bool:
        return self._wiped

    def wipe(self) -> None:
        if self._wiped:
            return
        self._wiped = True
        for i in range(len(self._buf)):
            self._buf[i] = 0

    def __enter__(self) -> "SecretBytes":
        return self

    def __exit__(self, *exc) -> None:
        self.wipe()

    def __len__(self) -> int:
        return len(self._buf)


# Public API
def init() -> None:
    """Initialise libsodium / liboqs runtime state. Idempotent. Raises
    CipherBirdError on failure."""
    _check(_init())


def version() -> str:
    """The native library version, e.g. '4.0.0'."""
    return _version().decode("ascii")


def abi_version() -> int:
    """The engine's ABI version: major in the high 16 bits, minor in the low."""
    return int(_abi_version())


def abi_major() -> int:
    """The engine's ABI major version (4 for the v4 status-code ABI)."""
    return abi_version() >> 16


def status_name(status: int) -> str:
    """The name of a status code, such as 'CIPHERBIRD_E_VERIFY'."""
    return _status_name(int(status)).decode("ascii")


def random_bytes(n: int) -> bytes:
    """`n` cryptographically secure random bytes."""
    return _call_buf(_random, n)


def true_random_available() -> bool:
    """Whether this platform can measure physical noise for `true_random_bytes`."""
    return _true_random_available() == 1


def true_random_bytes(n: int) -> bytes:
    """`n` bytes (1 to 65536) made from physical noise measured during the call.

    Processor timing, health-tested, extracted and mixed with the system
    generator, so the result is never weaker than `random_bytes`. It takes
    about 2 ms plus 1 ms per 32 bytes: use it for keys and seeds. Raises
    `CipherBirdError` where the platform cannot measure noise or the noise
    fails its tests."""
    return _call_buf(_true_random, n)


def sha256(message: bytes) -> bytes:
    """SHA-256 digest of `message` (32 bytes)."""
    p, _keep = _u8p(message)
    return _call_buf(_sha256, p, len(message))


def hybrid_kem_keygen() -> tuple[bytes, bytes]:
    """Generate an X25519 + ML-KEM-768 hybrid keypair; returns (public, secret)."""
    return _call_keypair(_hyKg)


def hybrid_kem_encapsulate(public_key: bytes) -> tuple[bytes, bytes]:
    """Encapsulate to a hybrid public key; returns (ciphertext, 32-byte
    shared_secret)."""
    p, _keep = _u8p(public_key)
    r = _CryptoKemEncapsResult()
    _check(_hyEn(p, len(public_key), _C.byref(r)))
    try:
        return _read_buf(r.ciphertext), _read_buf(r.shared_secret)
    finally:
        _kem_free(_C.byref(r))


def hybrid_kem_decapsulate(ciphertext: bytes, secret_key: bytes) -> bytes:
    """Recover the 32-byte shared secret from a hybrid ciphertext + secret key."""
    cp, _k1 = _u8p(ciphertext)
    sp, _k2 = _u8p(secret_key)
    return _call_buf(_hyDe, cp, len(ciphertext), sp, len(secret_key))




# Primitives used by Recipe
def argon2id_derive(password: str, salt: bytes, key_len: int = 32,
                    ops: int = 2, memory_bytes: int = 67108864) -> bytes:
    """Stretch a passphrase into a key with Argon2id. A str cannot be wiped;
    prefer argon2id_derive_bytes with a bytearray you clear afterwards."""
    return argon2id_derive_bytes(password.encode(), salt, key_len, ops, memory_bytes)


def argon2id_derive_bytes(password: bytes | bytearray, salt: bytes, key_len: int = 32,
                          ops: int = 2, memory_bytes: int = 67108864) -> bytes:
    """argon2id_derive for a passphrase held as bytes. The NUL-terminated copy
    handed to the engine is wiped afterwards."""
    pw = _Scratch(bytes(password), nul=True)
    sp, _k = _u8p(salt)
    try:
        return _call_buf(_argon2id, _C.cast(pw.arr, c_char_p), sp, len(salt), key_len, ops, memory_bytes)
    finally:
        pw.wipe()


def hkdf_derive(ikm: bytes, salt: bytes = b"", info: bytes = b"", out_len: int = 32) -> bytes:
    """One-shot HKDF: extract + expand to `out_len` bytes."""
    ip, _k1 = _u8p(ikm)
    sp, _k2 = _u8p(salt)
    fp, _k3 = _u8p(info)
    return _call_buf(_hkdf, ip, len(ikm), sp, len(salt), fp, len(info), out_len)


def _aead(fn, data: bytes, key: bytes, aad: bytes) -> bytes:
    dp, _k1 = _u8p(data)
    kp, _k2 = _u8p(key)
    ap, _k3 = _u8p(aad)
    return _call_buf(fn, dp, len(data), kp, len(key), ap, len(aad))


def xchacha20_encrypt(pt: bytes, key: bytes, aad: bytes = b"") -> bytes:
    """XChaCha20-Poly1305 AEAD encryption."""
    return _aead(_xenc, pt, key, aad)


def xchacha20_decrypt(ct: bytes, key: bytes, aad: bytes = b"") -> bytes:
    """XChaCha20-Poly1305 AEAD decryption. Fails closed."""
    return _aead(_xdec, ct, key, aad)


def aes256gcm_encrypt(pt: bytes, key: bytes, aad: bytes = b"") -> bytes:
    """AES-256-GCM AEAD encryption."""
    return _aead(_aesenc, pt, key, aad)


def aes256gcm_decrypt(ct: bytes, key: bytes, aad: bytes = b"") -> bytes:
    """AES-256-GCM AEAD decryption. Fails closed."""
    return _aead(_aesdec, ct, key, aad)


def committing_encrypt(pt: bytes, key: bytes, aad: bytes = b"") -> bytes:
    """Key-committing AEAD (UtC): binds the ciphertext to exactly one key."""
    return _aead(_cmtenc, pt, key, aad)


def committing_decrypt(ct: bytes, key: bytes, aad: bytes = b"") -> bytes:
    """Key-committing AEAD decryption. Fails closed."""
    return _aead(_cmtdec, ct, key, aad)


def molecular_seal_with_key(pt: bytes, master_key: bytes, aad: bytes = b"") -> bytes:
    """MolecularVault cascade under a raw 32-byte master key."""
    return _aead(_molseal, pt, master_key, aad)


def molecular_open_with_key(ct: bytes, master_key: bytes, aad: bytes = b"") -> bytes:
    """Open a MolecularVault envelope. Fails closed."""
    return _aead(_molopen, ct, master_key, aad)


def ed25519_keygen() -> tuple[bytes, bytes]:
    """Ed25519 keypair from the OS CSPRNG; returns (public, secret)."""
    return _call_keypair(_edkg)


def ed25519_keygen_from_seed(seed: bytes) -> tuple[bytes, bytes]:
    """Ed25519 keypair derived deterministically from a 32-byte seed."""
    p, _k = _u8p(seed)
    return _call_keypair(_edkgseed, p, len(seed))


def ed25519_sign(msg: bytes, secret_key: bytes) -> bytes:
    """Ed25519 signature. `secret_key` is the 64-byte secret, not the seed."""
    mp, _k1 = _u8p(msg)
    sp, _k2 = _u8p(secret_key)
    return _call_buf(_edsign, mp, len(msg), sp, len(secret_key))


def ed25519_verify(msg: bytes, sig: bytes, public_key: bytes) -> bool:
    """Verify an Ed25519 signature: True if valid, False if not (or if a key or
    signature has the wrong size). Raises CipherBirdError for other failures."""
    mp, _k1 = _u8p(msg)
    gp, _k2 = _u8p(sig)
    pp, _k3 = _u8p(public_key)
    return _verdict(_edverify(mp, len(msg), gp, len(sig), pp, len(public_key)))


def hybrid_sig_keygen() -> tuple[bytes, bytes]:
    """Ed25519 + ML-DSA-65 keypair: a forgery needs breaking both families."""
    return _call_keypair(_hysigkg)


def hybrid_sig_sign(msg: bytes, secret_key: bytes) -> bytes:
    """Hybrid Ed25519 + ML-DSA-65 signature."""
    mp, _k1 = _u8p(msg)
    sp, _k2 = _u8p(secret_key)
    return _call_buf(_hysign, mp, len(msg), sp, len(secret_key))


def hybrid_sig_verify(msg: bytes, sig: bytes, public_key: bytes) -> bool:
    """Verify a hybrid signature; both legs must hold. False for an invalid
    or wrong-size signature or key; raises CipherBirdError for other failures."""
    mp, _k1 = _u8p(msg)
    gp, _k2 = _u8p(sig)
    pp, _k3 = _u8p(public_key)
    return _verdict(_hyverify(mp, len(msg), gp, len(sig), pp, len(public_key)))


def key_from_file_deterministic(path: str) -> bytes:
    """
    Derive a 32-byte key deterministically from a media file - "the file is the
    key". Reproducible on any machine; nothing is stored.

    Uses the deterministic entropy path deliberately: ``key_from_file`` mixes in
    fresh system entropy and so could never reopen its own envelope.
    """
    h = c_void_p()
    _check(_entdet(path.encode(), _C.byref(h)))
    try:
        return _call_buf(_entsym, h)
    finally:
        _entfree(h)


def stego_embed(cover_path: str, payload: bytes, output_path: str) -> None:
    """Hide `payload` inside a media carrier."""
    pp, _k = _u8p(payload)
    _check(_stegoemb(cover_path.encode(), pp, len(payload), output_path.encode()))


def stego_extract(stego_path: str) -> bytes:
    """Recover a payload hidden by `stego_embed`."""
    return _call_buf(_stegoext, stego_path.encode())


def fec_encode(data: bytes, scheme: int) -> bytes:
    """Forward-error-correct `data` under a `FecScheme` value."""
    p, _k = _u8p(data)
    return _call_buf(_fecenc, p, len(data), scheme)


def fec_decode(data: bytes, scheme: int, original_length: int) -> bytes:
    """Reverse `fec_encode`, recovering `original_length` bytes."""
    p, _k = _u8p(data)
    return _call_buf(_fecdec, p, len(data), scheme, original_length)


from ._security import (  # noqa: E402
    CascadeLayer, Ed25519Signature, FecScheme, HybridSignature, KeyFileSource, KeySource,
    PassphraseKeySource, ProtectionLayer, RawKeySource, Recipe, SecurityProfile, SignatureAlgorithm,
    SignatureScheme, maximum_security, recipe,
)

__all__ = [
    "init", "version", "abi_version", "abi_major", "status_name", "random_bytes", "sha256",
    "true_random_bytes", "true_random_available",
    "Status", "CipherBirdError",
    "hybrid_kem_keygen", "hybrid_kem_encapsulate", "hybrid_kem_decapsulate",
    # Recipe primitives
    "argon2id_derive", "hkdf_derive",
    "xchacha20_encrypt", "xchacha20_decrypt",
    "aes256gcm_encrypt", "aes256gcm_decrypt",
    "committing_encrypt", "committing_decrypt",
    "molecular_seal_with_key", "molecular_open_with_key",
    "ed25519_keygen", "ed25519_keygen_from_seed", "ed25519_sign", "ed25519_verify",
    "hybrid_sig_keygen", "hybrid_sig_sign", "hybrid_sig_verify",
    "key_from_file_deterministic", "stego_embed", "stego_extract",
    "fec_encode", "fec_decode",
    # Composition
    "SecurityProfile", "ProtectionLayer", "CascadeLayer", "KeySource", "RawKeySource",
    "PassphraseKeySource", "KeyFileSource", "SignatureScheme", "Ed25519Signature", "HybridSignature",
    "SignatureAlgorithm", "FecScheme", "Recipe", "recipe", "maximum_security",
]
