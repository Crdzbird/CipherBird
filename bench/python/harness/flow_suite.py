"""Turns a Stack (harness/flows.py) into a Suite: its checks and the flow-* cases."""
from typing import Callable

from harness.cases import Case, Suite, argon2_password, fresh
from harness.check import ABC, KAT, KAT_ARGON2, expect_hex, expect_raises, expect_same, expect_true, tampered
from harness.flows import (CHUNK, LEAF, LEAVES, Stack, encrypted_backup, merkle_root, password_file, pq_message,
                           signed_message, token_es256)

KIB = 1024
MIB = 1048576


def _has_p256(s: Stack) -> bool:
    return hasattr(s, "sign_p256")


def _check_signature(name: str, sign: Callable[[bytes], bytes], verify: Callable[[bytes, bytes], bool]) -> None:
    m = fresh(256)
    signature = sign(m)
    expect_true(name, verify(m, signature))
    expect_true(f"{name} tampered", not verify(tampered(m), signature))


def _check_parts(s: Stack) -> None:
    expect_hex("flow argon2id", s.derive(KAT_ARGON2["password"], KAT_ARGON2["salt"]), KAT["flow_argon2id"])
    expect_hex("flow sha256", s.sha256(ABC), KAT["sha256"])
    key = fresh(32)
    sealed = s.seal(key, ABC)
    expect_true("flow seal size", len(sealed) == 12 + len(ABC) + 16)
    expect_same("flow open", s.open(key, sealed), ABC)
    expect_raises("flow open", lambda: s.open(key, tampered(sealed)))
    expect_true("flow nonce is fresh", sealed != s.seal(key, ABC))
    _check_signature("flow ed25519", s.sign, s.verify)
    if _has_p256(s):
        _check_signature("flow p256", s.sign_p256, s.verify_p256)
    ciphertext, secret = s.encaps()
    expect_true("flow kem secret size", len(secret) == 32)
    expect_same("flow kem", s.decaps(ciphertext), secret)
    expect_true("flow kem secret is fresh", secret != s.encaps()[1])


def _check(s: Stack) -> None:
    _check_parts(s)
    key = fresh(32)
    message = fresh(KIB)
    expect_same("flow-signed-message", signed_message(s, key, message), message)
    expect_same("flow-pq-message", pq_message(s, message), message)
    expect_same("flow-password-file", password_file(s, argon2_password(), fresh(16), message), message)
    data = fresh(3 * CHUNK)
    expect_same("flow-encrypted-backup", encrypted_backup(s, key, data), data)
    expect_hex("flow-merkle-tree", merkle_root(s, bytes(LEAVES * LEAF)), KAT["merkle_zero_root"])


def _cases(s: Stack) -> list[Case]:
    key = fresh(32)
    message = fresh(KIB)
    password = argon2_password()
    salt = fresh(16)
    file = fresh(MIB)
    data = fresh(16 * MIB)
    leaves = fresh(LEAVES * LEAF)
    token = fresh(256)
    cases = [
        Case("flow-password-file", MIB, lambda: password_file(s, password, salt, file)),
        Case("flow-signed-message", KIB, lambda: signed_message(s, key, message)),
        Case("flow-pq-message", KIB, lambda: pq_message(s, message)),
        Case("flow-encrypted-backup", 16 * MIB, lambda: encrypted_backup(s, key, data)),
        Case("flow-merkle-tree", LEAVES * LEAF, lambda: merkle_root(s, leaves)),
    ]
    if _has_p256(s):
        cases.append(Case("flow-token-es256", 256, lambda: token_es256(s, token)))
    return cases


def flow_suite(lib: str, version: str, notes: str, stack: Stack) -> Suite:
    """The suite of one stack."""
    return Suite(lib, version, notes, lambda: _check(stack), lambda: _cases(stack))
