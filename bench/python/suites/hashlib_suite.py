"""hashlib from the Python standard library: SHA-2 through OpenSSL, BLAKE2b
from CPython's own implementation."""
import hashlib
import platform
import ssl

from harness.cases import Suite, sized
from harness.check import ABC, KAT, expect_hex


def _check() -> None:
    if hashlib.sha256.__name__ != "openssl_sha256":
        raise AssertionError("hashlib.sha256 is not the OpenSSL one")
    expect_hex("sha256", hashlib.sha256(ABC).digest(), KAT["sha256"])
    expect_hex("sha512", hashlib.sha512(ABC).digest(), KAT["sha512"])
    expect_hex("blake2b-256", hashlib.blake2b(ABC, digest_size=32).digest(), KAT["blake2b256"])


def _cases():
    return [
        *sized("sha256", lambda m: lambda: hashlib.sha256(m).digest()),
        *sized("sha512", lambda m: lambda: hashlib.sha512(m).digest()),
        *sized("blake2b-256", lambda m: lambda: hashlib.blake2b(m, digest_size=32).digest(),
               "CPython built-in BLAKE2, not OpenSSL"),
    ]


def load() -> Suite:
    """The hashlib suite."""
    return Suite("hashlib", platform.python_version(), ssl.OPENSSL_VERSION, _check, _cases)
