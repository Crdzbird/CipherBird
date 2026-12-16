#!/usr/bin/env python3
"""The engines the Go module ships: one static archive per platform and the C
header, in the package folder bridge/bindings/go/cipherbird.

  go_engines.py import <dir>   copy the archives of <dir>, named as the release
                               assets or as a run's artifact folders
                               (static-linux-x64/libcipherbird_c.a), and the
                               current header into the module
  go_engines.py check          fail unless the module holds every archive, its
                               header is the current one, and every archive
                               defines every function of the header

import keeps a committed archive whose code is the same. Two builds of one
source differ only in the build date inside OpenSSL's version object, and the
older archive is attested too, so replacing it would only grow the repository.
"""
import re
import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PACKAGE = ROOT / 'bridge/bindings/go/cipherbird'
HEADER = ROOT / 'bridge/cipherbird_c.h'

# module file: (release asset, artifact folder)
ARCHIVES = {
    'libcipherbird_c_darwin_arm64.a': ('libcipherbird_c-darwin-arm64.a', 'static-darwin-arm64'),
    'libcipherbird_c_darwin_amd64.a': ('libcipherbird_c-darwin-x64.a', 'static-darwin-x64'),
    'libcipherbird_c_linux_arm64.a': ('libcipherbird_c-linux-arm64.a', 'static-linux-arm64'),
    'libcipherbird_c_linux_amd64.a': ('libcipherbird_c-linux-x64.a', 'static-linux-x64'),
    'libcipherbird_c_windows_amd64.a': ('libcipherbird_c-windows-x64-mingw.a', 'static-windows-x64'),
}
BUILD_DATE_OBJECT = 'cversion.o'
MAGIC = b'!<arch>\n'


def members(path):
    """Yields (name, content) of every object in a GNU or BSD ar archive."""
    data = path.read_bytes()
    if not data.startswith(MAGIC):
        raise SystemExit(f'ERROR: {path} is not an ar archive')
    offset, long_names = len(MAGIC), b''
    while offset + 60 <= len(data):
        header = data[offset:offset + 60]
        name, size = header[:16].decode().rstrip(), int(header[48:58])
        body = data[offset + 60:offset + 60 + size]
        offset += 60 + size + (size & 1)
        if name.startswith('#1/'):
            length = int(name[3:])
            name, body = body[:length].rstrip(b'\0').decode(), body[length:]
        if name == '//':
            long_names = body
            continue
        if name in ('/', '/SYM64/') or name.startswith('__.SYMDEF'):
            continue
        if name[:1] == '/' and name[1:].isdigit():
            start = int(name[1:])
            name = long_names[start:long_names.index(b'/', start)].decode()
        yield name.rstrip('/'), body


def code(path):
    return [(name, None if BUILD_DATE_OBJECT in name else body) for name, body in members(path)]


def functions():
    text = re.sub(r'/\*.*?\*/', '', HEADER.read_text(), flags=re.S)
    names = re.findall(r'^CRYPTO_API[^;(]*?\b(cipherbird_\w+)\s*\(', text, re.M)
    return [n for n in names if not n.endswith('_for_testing')]


def import_from(folder):
    for name, (asset, artifact) in ARCHIVES.items():
        source = next((p for p in (folder / asset, folder / artifact / 'libcipherbird_c.a') if p.is_file()), None)
        if source is None:
            raise SystemExit(f'ERROR: {folder} holds no {asset}')
        target = PACKAGE / name
        if target.is_file() and code(target) == code(source):
            print(f'kept      {name} (same code)')
            continue
        shutil.copyfile(source, target)
        print(f'imported  {name}')
    shutil.copyfile(HEADER, PACKAGE / HEADER.name)
    return 0


def check():
    problems = []
    copy = PACKAGE / HEADER.name
    if not copy.is_file() or copy.read_bytes() != HEADER.read_bytes():
        problems.append(f'stale {copy.relative_to(ROOT)}: run scripts/release/import_engines.sh')
    wanted = functions()
    for name in ARCHIVES:
        path = PACKAGE / name
        if not path.is_file():
            problems.append(f'missing {path.relative_to(ROOT)}')
            continue
        symbols = set(re.findall(rb'cipherbird_\w+', path.read_bytes()))
        missing = [f for f in wanted if f.encode() not in symbols]
        if missing:
            problems.append(f'{name} lacks {len(missing)} functions of the header, such as {missing[0]}')
    for problem in problems:
        print(problem, file=sys.stderr)
    if not problems:
        print(f'the Go module ships {len(ARCHIVES)} engines with all {len(wanted)} functions')
    return 1 if problems else 0


def main(argv):
    if argv[1:] == ['check']:
        return check()
    if len(argv) == 3 and argv[1] == 'import':
        return import_from(Path(argv[2]))
    print(__doc__)
    return 2


if __name__ == '__main__':
    sys.exit(main(sys.argv))
