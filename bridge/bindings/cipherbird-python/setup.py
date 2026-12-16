"""Tags a wheel with the platform of the engine inside it.

scripts/release/pack_wheels.sh sets CIPHERBIRD_WHEEL_PLATFORM to the platform
tag. Everything else is in pyproject.toml.
"""
import os

from setuptools import setup
from setuptools.command.bdist_wheel import bdist_wheel

PLATFORM = os.environ.get("CIPHERBIRD_WHEEL_PLATFORM")


class PlatformWheel(bdist_wheel):
    """A wheel for one platform and any Python 3: ctypes needs no extension."""

    def finalize_options(self):
        super().finalize_options()
        self.root_is_pure = False

    def get_tag(self):
        return "py3", "none", PLATFORM


setup(cmdclass={"bdist_wheel": PlatformWheel} if PLATFORM else {})
