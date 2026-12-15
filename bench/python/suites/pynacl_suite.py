"""PyNaCl: its bundled libsodium through cffi. Its libsodium reports no
AES-256-GCM on Apple silicon (crypto_aead_aes256gcm_is_available() is 0), so
that row is absent and the flow-* workflows are not run (only the hash tree
could do without AES)."""
import platform
import sys
from importlib.metadata import version

import nacl.bindings as nb
import nacl.encoding
import nacl.hash
import nacl.pwhash.argon2id
import nacl.signing

from harness.cases import ARGON2_LEN, ARGON2_M_KIB, ARGON2_T, Case, Suite, argon2_password, fresh, sized
from harness.check import ABC, KAT, KAT_ARGON2, expect_hex, expect_raises, expect_same, tampered

RAW = nacl.encoding.RawEncoder
AEADS = (
    ("chacha20poly1305-ietf", nb.crypto_aead_chacha20poly1305_ietf_encrypt, nb.crypto_aead_chacha20poly1305_ietf_decrypt, 12),
    ("xchacha20poly1305", nb.crypto_aead_xchacha20poly1305_ietf_encrypt, nb.crypto_aead_xchacha20poly1305_ietf_decrypt, 24),
)


def _argon2(password: bytes, salt: bytes, t: int, m_kib: int) -> bytes:
    return nacl.pwhash.argon2id.kdf(ARGON2_LEN, password, salt, opslimit=t, memlimit=m_kib * 1024, encoder=RAW)


def _check() -> None:
    k = KAT_ARGON2
    expect_hex("sha256", nacl.hash.sha256(ABC, encoder=RAW), KAT["sha256"])
    expect_hex("sha512", nacl.hash.sha512(ABC, encoder=RAW), KAT["sha512"])
    expect_hex("blake2b-256", nacl.hash.blake2b(ABC, digest_size=32, encoder=RAW), KAT["blake2b256"])
    expect_hex("argon2id", _argon2(k["password"], k["salt"], k["t"], k["m_kib"]), KAT["argon2id"])
    key = fresh(32)
    for name, enc, dec, nonce_len in AEADS:
        nonce = fresh(nonce_len)
        ct = enc(ABC, None, nonce, key)
        expect_same(name, dec(ct, None, nonce, key), ABC)
        expect_raises(name, lambda: dec(tampered(ct), None, nonce, key))
    sk = nacl.signing.SigningKey.generate()
    expect_same("ed25519", sk.verify_key.verify(sk.sign(ABC)), ABC)
    a, b = fresh(32), fresh(32)
    expect_same("x25519", nb.crypto_scalarmult(a, nb.crypto_scalarmult_base(b)),
                nb.crypto_scalarmult(b, nb.crypto_scalarmult_base(a)))


def _aead_cases(key: bytes) -> list[Case]:
    cases = []
    for op, enc, _, nonce_len in AEADS:
        nonce = fresh(nonce_len)
        cases += sized(op, lambda m, enc=enc, nonce=nonce: lambda: enc(m, None, nonce, key))
    return cases


def _cases() -> list[Case]:
    m = fresh(64)
    sk = nacl.signing.SigningKey.generate()
    vk = sk.verify_key
    sig = sk.sign(m).signature
    xa, xb = fresh(32), nb.crypto_scalarmult_base(fresh(32))
    salt = fresh(16)
    password = argon2_password()
    combined = "PyNaCl signs and verifies in combined mode (signature||message)"
    return [
        *sized("sha256", lambda msg: lambda: nacl.hash.sha256(msg, encoder=RAW)),
        *sized("sha512", lambda msg: lambda: nacl.hash.sha512(msg, encoder=RAW)),
        *sized("blake2b-256", lambda msg: lambda: nacl.hash.blake2b(msg, digest_size=32, encoder=RAW)),
        *_aead_cases(fresh(32)),
        Case("argon2id", 32, lambda: _argon2(password, salt, ARGON2_T, ARGON2_M_KIB)),
        Case("ed25519-keygen", 0, nacl.signing.SigningKey.generate),
        Case("ed25519-sign", 64, lambda: sk.sign(m), combined),
        Case("ed25519-verify", 64, lambda: vk.verify(m, sig), combined),
        Case("x25519", 0, lambda: nb.crypto_scalarmult(xa, xb)),
    ]


def _notes() -> str:
    notes = "bundled libsodium through cffi"
    if sys.platform == "darwin" and platform.machine() == "arm64":
        notes += "; the universal2 wheel's arm64 libsodium is unoptimised (-O0 code under otool)"
    return notes


def load() -> Suite:
    """The PyNaCl suite."""
    return Suite("PyNaCl", version("PyNaCl"), _notes(), _check, _cases)
