"""The cipherbird Python package as a Stack for the flow-* workflows. The
package does not wrap P-256, so the token workflow is absent."""
import cipherbird as cb

from harness.cases import ARGON2_LEN, ARGON2_M_KIB, ARGON2_T, Suite
from harness.flow_suite import flow_suite


class CipherBirdStack:
    """Every call goes through the package's public functions."""

    def __init__(self) -> None:
        self.ed_pk, self.ed_sk = cb.ed25519_keygen()
        self.kem_pk, self.kem_sk = cb.hybrid_kem_keygen()

    def derive(self, password: bytes, salt: bytes) -> bytes:
        return cb.argon2id_derive_bytes(password, salt, ARGON2_LEN, ARGON2_T, ARGON2_M_KIB * 1024)

    def seal(self, key: bytes, message: bytes) -> bytes:
        return cb.aes256gcm_encrypt(message, key)

    def open(self, key: bytes, sealed: bytes) -> bytes:
        return cb.aes256gcm_decrypt(sealed, key)

    def sha256(self, message: bytes) -> bytes:
        return cb.sha256(message)

    def sign(self, message: bytes) -> bytes:
        return cb.ed25519_sign(message, self.ed_sk)

    def verify(self, message: bytes, signature: bytes) -> bool:
        return cb.ed25519_verify(message, signature, self.ed_pk)

    def encaps(self) -> tuple[bytes, bytes]:
        return cb.hybrid_kem_encapsulate(self.kem_pk)

    def decaps(self, ciphertext: bytes) -> bytes:
        return cb.hybrid_kem_decapsulate(ciphertext, self.kem_sk)


def load() -> Suite:
    """The cipherbird workflows."""
    cb.init()
    notes = (f"engine {cb.version()} through ctypes; the hybrid KEM is CipherBird's own "
             "(X25519 and ML-KEM-768, not X-Wing); the package does not wrap P-256")
    return flow_suite("cipherbird", cb.__version__, notes, CipherBirdStack())
