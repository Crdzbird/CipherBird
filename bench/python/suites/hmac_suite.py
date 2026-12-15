"""hmac from the Python standard library, its one-shot digest() over OpenSSL."""
import hmac
import platform
import ssl

from harness.cases import Suite, fresh, sized
from harness.check import HMAC_KEY, HMAC_MESSAGE, KAT, expect_hex


def _check() -> None:
    expect_hex("hmac-sha256", hmac.digest(HMAC_KEY, HMAC_MESSAGE, "sha256"), KAT["hmac_sha256"])


def _cases():
    key = fresh(32)
    return sized("hmac-sha256", lambda m: lambda: hmac.digest(key, m, "sha256"))


def load() -> Suite:
    """The hmac suite."""
    return Suite("hmac", platform.python_version(), ssl.OPENSSL_VERSION, _check, _cases)
