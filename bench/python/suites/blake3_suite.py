"""blake3 from PyPI: Python bindings to the official Rust blake3 crate."""
from importlib.metadata import version

from blake3 import blake3

from harness.cases import Suite, sized
from harness.check import ABC, KAT, expect_hex


def _check() -> None:
    expect_hex("blake3", blake3(ABC).digest(), KAT["blake3"])


def _cases():
    return sized("blake3-256", lambda m: lambda: blake3(m).digest())


def load() -> Suite:
    """The blake3 suite."""
    return Suite("blake3", version("blake3"), "Rust blake3 crate with SIMD, one thread", _check, _cases)
