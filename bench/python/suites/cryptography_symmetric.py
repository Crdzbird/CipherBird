"""cryptography (pyca), hashes, HMAC, AEADs and Argon2id over its bundled OpenSSL."""
import cryptography
from cryptography.hazmat.backends.openssl.backend import backend
from cryptography.hazmat.primitives import hashes, hmac
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id

from harness.cases import ARGON2_LEN, ARGON2_M_KIB, ARGON2_P, ARGON2_T, Case, Suite, argon2_password, fresh, sized
from harness.check import (ABC, HMAC_KEY, HMAC_MESSAGE, KAT, KAT_ARGON2, expect_hex, expect_raises, expect_same,
                           tampered)


def _digest(algorithm: hashes.HashAlgorithm, m: bytes) -> bytes:
    h = hashes.Hash(algorithm)
    h.update(m)
    return h.finalize()


def _hmac(key: bytes, m: bytes) -> bytes:
    h = hmac.HMAC(key, hashes.SHA256())
    h.update(m)
    return h.finalize()


def _argon2(password: bytes, salt: bytes, t: int, m_kib: int) -> bytes:
    return Argon2id(salt=salt, length=ARGON2_LEN, iterations=t, lanes=ARGON2_P, memory_cost=m_kib).derive(password)


def _check() -> None:
    k = KAT_ARGON2
    expect_hex("sha256", _digest(hashes.SHA256(), ABC), KAT["sha256"])
    expect_hex("sha512", _digest(hashes.SHA512(), ABC), KAT["sha512"])
    expect_hex("hmac-sha256", _hmac(HMAC_KEY, HMAC_MESSAGE), KAT["hmac_sha256"])
    expect_hex("argon2id", _argon2(k["password"], k["salt"], k["t"], k["m_kib"]), KAT["argon2id"])
    nonce = fresh(12)
    for name, aead in (("chacha20poly1305", ChaCha20Poly1305(fresh(32))), ("aes256gcm", AESGCM(fresh(32)))):
        ct = aead.encrypt(nonce, ABC, None)
        expect_same(name, aead.decrypt(nonce, ct, None), ABC)
        expect_raises(name, lambda: aead.decrypt(nonce, tampered(ct), None))


def _cases() -> list[Case]:
    hmac_key = fresh(32)
    nonce = fresh(12)
    chacha = ChaCha20Poly1305(fresh(32))
    gcm = AESGCM(fresh(32))
    salt = fresh(16)
    password = argon2_password()

    def open_case(m: bytes):
        ct = gcm.encrypt(nonce, m, None)
        return lambda: gcm.decrypt(nonce, ct, None)

    return [
        *sized("sha256", lambda m: lambda: _digest(hashes.SHA256(), m)),
        *sized("sha512", lambda m: lambda: _digest(hashes.SHA512(), m)),
        *sized("hmac-sha256", lambda m: lambda: _hmac(hmac_key, m)),
        *sized("chacha20poly1305-ietf", lambda m: lambda: chacha.encrypt(nonce, m, None)),
        *sized("aes256gcm", lambda m: lambda: gcm.encrypt(nonce, m, None), "hardware AES"),
        *sized("aes256gcm-open", open_case, "hardware AES"),
        Case("argon2id", 32, lambda: _argon2(password, salt, ARGON2_T, ARGON2_M_KIB)),
    ]


def load() -> Suite:
    """The cryptography suite for symmetric operations."""
    return Suite("cryptography", cryptography.__version__, backend.openssl_version_text(), _check, _cases)
