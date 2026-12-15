"""argon2-cffi: the reference Argon2 C implementation through cffi."""
from importlib.metadata import version

from argon2.low_level import Type, hash_secret_raw

from harness.cases import ARGON2_LEN, ARGON2_M_KIB, ARGON2_P, ARGON2_T, Case, Suite, argon2_password, fresh
from harness.check import KAT, KAT_ARGON2, expect_hex


def _argon2(password: bytes, salt: bytes, t: int, m_kib: int) -> bytes:
    return hash_secret_raw(password, salt, time_cost=t, memory_cost=m_kib, parallelism=ARGON2_P,
                           hash_len=ARGON2_LEN, type=Type.ID)


def _check() -> None:
    k = KAT_ARGON2
    expect_hex("argon2id", _argon2(k["password"], k["salt"], k["t"], k["m_kib"]), KAT["argon2id"])


def _cases() -> list[Case]:
    salt = fresh(16)
    password = argon2_password()
    return [Case("argon2id", 32, lambda: _argon2(password, salt, ARGON2_T, ARGON2_M_KIB), "low_level.hash_secret_raw")]


def load() -> Suite:
    """The argon2-cffi suite."""
    return Suite("argon2-cffi", version("argon2-cffi"), "reference C implementation", _check, _cases)
