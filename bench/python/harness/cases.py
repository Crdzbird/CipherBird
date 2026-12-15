"""Builders for the benchmark cases: the sizes of bench/README.md and fresh inputs."""
import os
from dataclasses import dataclass
from typing import Callable

SIZES = {
    "sha256": [64, 1024, 1048576],
    "sha512": [1024, 1048576],
    "blake2b-256": [1024, 1048576],
    "blake3-256": [1024, 1048576],
    "hmac-sha256": [1024],
    "chacha20poly1305-ietf": [64, 1024, 1048576],
    "xchacha20poly1305": [64, 1024, 1048576],
    "aes256gcm": [64, 1024, 1048576],
    "aes256gcm-open": [1048576],
}

ARGON2_T = 3
ARGON2_M_KIB = 65536
ARGON2_P = 1
ARGON2_LEN = 32


@dataclass
class Case:
    """One timed operation: its README name, message size and the call to time."""

    op: str
    size: int
    run: Callable[[], object]
    notes: str = ""


@dataclass
class Suite:
    """One library: its name and version, its checks and the cases it can run."""

    lib: str
    version: str
    notes: str
    check: Callable[[], None]
    cases: Callable[[], list[Case]]


def fresh(n: int) -> bytes:
    """Fresh random bytes, made outside every timed loop."""
    return os.urandom(n)


def argon2_password() -> bytes:
    """A fresh 32-byte printable password; CipherBird takes it as a C string."""
    return fresh(16).hex().encode("ascii")


def sized(op: str, make: Callable[[bytes], Callable[[], object]], notes: str = "") -> list[Case]:
    """One case per README size of op; make(message) returns the call to time."""
    return [Case(op, size, make(fresh(size)), notes) for size in SIZES[op]]
