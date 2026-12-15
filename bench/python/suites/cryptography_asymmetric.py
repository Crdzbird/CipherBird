"""cryptography (pyca), signatures, X25519 and the post-quantum keys over its bundled OpenSSL."""
import cryptography
from cryptography.hazmat.backends.openssl.backend import backend
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, mldsa, mlkem
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.utils import Prehashed
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

from harness.cases import Case, Suite, fresh
from harness.check import ABC, expect_same, expect_true, verifies

ES256 = ec.ECDSA(hashes.SHA256())
PREHASHED = ec.ECDSA(Prehashed(hashes.SHA256()))


def _check() -> None:
    ed = Ed25519PrivateKey.generate()
    expect_true("ed25519", verifies(lambda: ed.public_key().verify(ed.sign(ABC), ABC)))
    a, b = X25519PrivateKey.generate(), X25519PrivateKey.generate()
    expect_same("x25519", a.exchange(b.public_key()), b.exchange(a.public_key()))
    p = ec.generate_private_key(ec.SECP256R1())
    expect_true("p256", verifies(lambda: p.public_key().verify(p.sign(ABC, ES256), ABC, ES256)))
    s = ec.generate_private_key(ec.SECP256K1())
    digest = fresh(32)
    expect_true("secp256k1", verifies(lambda: s.public_key().verify(s.sign(digest, PREHASHED), digest, PREHASHED)))
    kem = mlkem.MLKEM768PrivateKey.generate()
    ss, ct = kem.public_key().encapsulate()
    expect_same("ml-kem-768", kem.decapsulate(ct), ss)
    dsa = mldsa.MLDSA65PrivateKey.generate()
    expect_true("ml-dsa-65", verifies(lambda: dsa.public_key().verify(dsa.sign(ABC), ABC)))


def _cases() -> list[Case]:
    m = fresh(64)
    ed = Ed25519PrivateKey.generate()
    ed_pub, ed_sig = ed.public_key(), ed.sign(m)
    xa, xb = X25519PrivateKey.generate(), X25519PrivateKey.generate().public_key()
    p = ec.generate_private_key(ec.SECP256R1())
    p_pub, p_sig = p.public_key(), p.sign(m, ES256)
    s = ec.generate_private_key(ec.SECP256K1())
    digest = fresh(32)
    kem = mlkem.MLKEM768PrivateKey.generate()
    kem_pub = kem.public_key()
    _, kem_ct = kem_pub.encapsulate()
    dsa = mldsa.MLDSA65PrivateKey.generate()
    dsa_pub, dsa_sig = dsa.public_key(), dsa.sign(m)
    key_objects = "keys are key objects, nothing exported to bytes"
    return [
        Case("ed25519-keygen", 0, Ed25519PrivateKey.generate, key_objects),
        Case("ed25519-sign", 64, lambda: ed.sign(m)),
        Case("ed25519-verify", 64, lambda: ed_pub.verify(ed_sig, m)),
        Case("x25519", 0, lambda: xa.exchange(xb)),
        Case("p256-sign", 64, lambda: p.sign(m, ES256), "random nonce, DER signature"),
        Case("p256-verify", 64, lambda: p_pub.verify(p_sig, m, ES256), "DER signature"),
        Case("secp256k1-sign", 32, lambda: s.sign(digest, PREHASHED), "random nonce, DER signature, no recovery id"),
        Case("mlkem768-keygen", 0, mlkem.MLKEM768PrivateKey.generate, key_objects),
        Case("mlkem768-encaps", 0, kem_pub.encapsulate),
        Case("mlkem768-decaps", 0, lambda: kem.decapsulate(kem_ct)),
        Case("mldsa65-keygen", 0, mldsa.MLDSA65PrivateKey.generate, key_objects),
        Case("mldsa65-sign", 64, lambda: dsa.sign(m)),
        Case("mldsa65-verify", 64, lambda: dsa_pub.verify(dsa_sig, m)),
    ]


def load() -> Suite:
    """The cryptography suite for public-key operations."""
    return Suite("cryptography", cryptography.__version__, backend.openssl_version_text(), _check, _cases)
