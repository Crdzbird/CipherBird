#!/usr/bin/env python3
"""Fails if a Linux engine needs a newer glibc than a package promises.

  glibc_check.py <major.minor> <library>...
"""
import re
import sys
from pathlib import Path


def newest(path):
    found = re.findall(rb'GLIBC_(\d+)\.(\d+)', Path(path).read_bytes())
    return max((int(major), int(minor)) for major, minor in found)


def main(argv):
    if len(argv) < 3:
        print(__doc__)
        return 2
    limit = tuple(int(n) for n in argv[1].split('.'))
    bad = [path for path in argv[2:] if newest(path) > limit]
    for path in bad:
        print(f'{path} needs glibc {".".join(map(str, newest(path)))}, newer than {argv[1]}', file=sys.stderr)
    return 1 if bad else 0


if __name__ == '__main__':
    sys.exit(main(sys.argv))
