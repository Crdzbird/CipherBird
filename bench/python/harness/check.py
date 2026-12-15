"""Correctness checks run before anything is timed. Every check raises on
failure, so a library that is wrong on this machine aborts the run."""
from typing import Callable

ABC = b"abc"
KAT = {
    "sha256": "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
    "sha512": "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a"
              "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
    "blake2b256": "bddd813c634239723171ef3fee98579b94964e3bb1cb3e427262c8c068d52319",
    "blake3": "6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85",
    "hmac_sha256": "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54",
    "argon2id": "f663220e2d954b93588ebcbcdbe308ae6b2dbb62d317b6d6feff63535b6e3a6e",
    "flow_argon2id": "7664ad4ba1a3c999fcdd0991ffc2270f78302d2383233db5e7befc85d1bb1819",
    "merkle_zero_root": "6cf04127db05441cd833107a52be852868890e4317e6a02ab47683aa75964220",
}
"""Known answers: the hashes of "abc", HMAC-SHA-256 test case 6 of RFC 4231
and Argon2id of KAT_ARGON2. flow_argon2id is the same password and salt with
the parameters of bench/README.md; merkle_zero_root is the SHA-256 tree root of
1024 leaves of 64 zero bytes."""

HMAC_KEY = b"\xaa" * 131
HMAC_MESSAGE = b"Test Using Larger Than Block-Size Key - Hash Key First"
KAT_ARGON2 = {"password": b"password", "salt": b"somesaltsomesalt", "t": 3, "m_kib": 1024}


def expect_hex(label: str, got: bytes, want: str) -> None:
    """Raises unless got is the known answer want (hex)."""
    if got.hex() != want:
        raise AssertionError(f"{label}: got {got.hex()}, want {want}")


def expect_same(label: str, a: bytes, b: bytes) -> None:
    """Raises unless the two byte strings are equal."""
    if bytes(a) != bytes(b):
        raise AssertionError(f"{label}: the two sides differ")


def expect_true(label: str, ok: object) -> None:
    """Raises unless ok is True."""
    if ok is not True:
        raise AssertionError(f"{label}: check failed")


def expect_raises(label: str, fn: Callable[[], object]) -> None:
    """Raises unless fn raises, as a tampered ciphertext or signature must."""
    try:
        fn()
    except Exception:
        return
    raise AssertionError(f"{label}: accepted a tampered input")


def tampered(data: bytes) -> bytes:
    """A copy of data with its last bit flipped."""
    return data[:-1] + bytes([data[-1] ^ 1])


def verifies(verify: Callable[[], object]) -> bool:
    """True when a raising verify() call (the cryptography style) accepts."""
    try:
        verify()
    except Exception:
        return False
    return True
