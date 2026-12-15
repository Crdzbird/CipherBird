"""The flow-* workflows of bench/README.md, written once over a Stack, so each
library does the same work in the same order. Messages are sliced as bytes,
which every library accepts."""
from typing import Protocol

from harness.check import expect_true

LEAVES = 1024
LEAF = 64
CHUNK = 65536


class Stack(Protocol):
    """What a library has to offer. A stack without P-256 leaves out
    sign_p256 and verify_p256, and the token workflow is then not run."""

    def derive(self, password: bytes, salt: bytes) -> bytes:
        """32 bytes from Argon2id with the README parameters."""

    def seal(self, key: bytes, message: bytes) -> bytes:
        """AES-256-GCM: nonce || ciphertext || tag, with a fresh random nonce."""

    def open(self, key: bytes, sealed: bytes) -> bytes:
        """The message; raises when the tag is wrong."""

    def sha256(self, message: bytes) -> bytes:
        """The 32-byte digest."""

    def sign(self, message: bytes) -> bytes:
        """An Ed25519 signature with the stack's own key."""

    def verify(self, message: bytes, signature: bytes) -> bool:
        """Whether the Ed25519 signature is valid."""

    def encaps(self) -> tuple[bytes, bytes]:
        """Ciphertext and 32-byte secret of the hybrid KEM."""

    def decaps(self, ciphertext: bytes) -> bytes:
        """The secret of encaps()."""


def password_file(s: Stack, password: bytes, salt: bytes, file: bytes) -> bytes:
    """Derive a key from a password, encrypt the file; derive again and decrypt."""
    sealed = s.seal(s.derive(password, salt), file)
    back = s.open(s.derive(password, salt), sealed)
    expect_true("flow-password-file", len(back) == len(file))
    return back


def signed_message(s: Stack, key: bytes, message: bytes) -> bytes:
    """Encrypt and sign a message; verify and decrypt it."""
    sealed = s.seal(key, message)
    signature = s.sign(sealed)
    expect_true("flow-signed-message", s.verify(sealed, signature))
    return s.open(key, sealed)


def pq_message(s: Stack, message: bytes) -> bytes:
    """The same message under a fresh key from a hybrid post-quantum KEM."""
    ciphertext, secret = s.encaps()
    sealed = s.seal(secret, message)
    signature = s.sign(sealed)
    expect_true("flow-pq-message verifies", s.verify(sealed, signature))
    back = s.open(s.decaps(ciphertext), sealed)
    expect_true("flow-pq-message opens", len(back) == len(message))
    return back


def encrypted_backup(s: Stack, key: bytes, data: bytes) -> bytes:
    """Encrypt in chunks, hash and sign the result; then check and restore it."""
    sealed = [s.seal(key, data[i:i + CHUNK]) for i in range(0, len(data), CHUNK)]
    archive = b"".join(sealed)
    signature = s.sign(s.sha256(archive))
    expect_true("flow-encrypted-backup", s.verify(s.sha256(archive), signature))
    size = len(archive) // len(sealed)
    restored = b"".join([s.open(key, archive[i:i + size]) for i in range(0, len(archive), size)])
    expect_true("flow-encrypted-backup restores", len(restored) == len(data))
    return restored


def merkle_root(s: Stack, leaves: bytes) -> bytes:
    """The root of a binary SHA-256 tree."""
    level = b"".join([s.sha256(leaves[i:i + LEAF]) for i in range(0, len(leaves), LEAF)])
    while len(level) > 32:
        level = b"".join([s.sha256(level[i:i + 64]) for i in range(0, len(level), 64)])
    return level


def token_es256(s, token: bytes) -> bytes:
    """Sign a token with ECDSA P-256 and verify it."""
    signature = s.sign_p256(token)
    expect_true("flow-token-es256", s.verify_p256(token, signature))
    return signature
