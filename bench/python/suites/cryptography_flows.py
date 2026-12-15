"""cryptography (pyca) as a Stack for the flow-* workflows. Its X-Wing KEM is
reachable only inside HPKE, which encrypts in the same call, so the hybrid KEM
is built from X25519 and ML-KEM-768."""
import os

import cryptography
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.backends.openssl.backend import backend
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.hashes import SHA256, Hash
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from harness.cases import ARGON2_LEN, ARGON2_M_KIB, ARGON2_P, ARGON2_T, Suite
from harness.flow_suite import flow_suite

NONCE = 12
X25519_PUBLIC = 32
ES256 = ec.ECDSA(SHA256())


def _combine(pq: bytes, classical: bytes) -> bytes:
    """32 bytes with HKDF-SHA256 from the ML-KEM and the X25519 secret."""
    return HKDF(algorithm=SHA256(), length=32, salt=None, info=None).derive(pq + classical)


class CryptographyStack:
    """Signing keys are key objects; the AES key is set per message."""

    def __init__(self) -> None:
        self.ed = Ed25519PrivateKey.generate()
        self.ed_pub = self.ed.public_key()
        self.p256 = ec.generate_private_key(ec.SECP256R1())
        self.p256_pub = self.p256.public_key()
        self.x = X25519PrivateKey.generate()
        self.x_pub = self.x.public_key()
        self.ml = MLKEM768PrivateKey.generate()
        self.ml_pub = self.ml.public_key()

    def derive(self, password: bytes, salt: bytes) -> bytes:
        kdf = Argon2id(salt=salt, length=ARGON2_LEN, iterations=ARGON2_T, lanes=ARGON2_P, memory_cost=ARGON2_M_KIB)
        return kdf.derive(password)

    def seal(self, key: bytes, message: bytes) -> bytes:
        nonce = os.urandom(NONCE)
        return nonce + AESGCM(key).encrypt(nonce, message, None)

    def open(self, key: bytes, sealed: bytes) -> bytes:
        return AESGCM(key).decrypt(sealed[:NONCE], sealed[NONCE:], None)

    def sha256(self, message: bytes) -> bytes:
        return Hash.hash(SHA256(), message)

    def sign(self, message: bytes) -> bytes:
        return self.ed.sign(message)

    def verify(self, message: bytes, signature: bytes) -> bool:
        try:
            self.ed_pub.verify(signature, message)
        except InvalidSignature:
            return False
        return True

    def encaps(self) -> tuple[bytes, bytes]:
        ephemeral = X25519PrivateKey.generate()
        classical = ephemeral.exchange(self.x_pub)
        pq, ciphertext = self.ml_pub.encapsulate()
        return ephemeral.public_key().public_bytes_raw() + ciphertext, _combine(pq, classical)

    def decaps(self, ciphertext: bytes) -> bytes:
        classical = self.x.exchange(X25519PublicKey.from_public_bytes(ciphertext[:X25519_PUBLIC]))
        return _combine(self.ml.decapsulate(ciphertext[X25519_PUBLIC:]), classical)

    def sign_p256(self, message: bytes) -> bytes:
        return self.p256.sign(message, ES256)

    def verify_p256(self, message: bytes, signature: bytes) -> bool:
        try:
            self.p256_pub.verify(signature, message, ES256)
        except InvalidSignature:
            return False
        return True


def load() -> Suite:
    """The cryptography workflows."""
    notes = (f"{backend.openssl_version_text()}; SHA-256 is the package's own one-shot Hash.hash, not hashlib; "
             "the hybrid KEM is X25519 with a fresh key and ML-KEM-768, combined with HKDF-SHA256, "
             "as its X-Wing is reachable only inside HPKE")
    return flow_suite("cryptography", cryptography.__version__, notes, CryptographyStack())
