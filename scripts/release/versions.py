#!/usr/bin/env python3
"""One version line for every CipherBird package.

VERSION at the repository root is the package version that the Dart
packages, npm, NuGet, the Android AAR, the JVM jar and the Swift tag carry.
It is not the engine version: that is CIPHERBIRD_VERSION_* in
bridge/cipherbird_c.h, which changes with the C ABI.

  versions.py check        fail if any package states another version
  versions.py set X.Y.Z    write X.Y.Z into VERSION and every package
"""
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
B = 'bridge/bindings'

PATTERNS = [
    (f'{B}/cipherbird/pubspec.yaml', r'^version: *(\S+)$'),
    (f'{B}/cipherbird_dart/pubspec.yaml', r'^version: *(\S+)$'),
    (f'{B}/cipherbird-android/gradle.properties', r'^cipherbird\.version=(\S+)$'),
    (f'{B}/cipherbird-jvm/gradle.properties', r'^cipherbird\.version=(\S+)$'),
    (f'{B}/cipherbird/android/build.gradle.kts', r'^version = "([^"]+)"$'),
    (f'{B}/cipherbird-dotnet/CipherBird/CipherBird.csproj', r'<Version>([^<]+)</Version>'),
    ('Package.swift', r'^let version = "([^"]+)"$'),
    ('README.md', r'^ +cipherbird: \^(\S+)$'),
    ('README.md', r'io\.github\.crdzbird:cipherbird-android:([0-9][^`\s]*)'),
    ('README.md', r'io\.github\.crdzbird:cipherbird-jvm:([0-9][^`\s]*)'),
    (f'{B}/cipherbird-jvm/README.md', r'io\.github\.crdzbird:cipherbird-jvm:([0-9][^"\s]*)'),
    (f'{B}/cipherbird-jvm/README.md', r'^  <version>([^<]+)</version>$'),
    (f'{B}/cipherbird-android/README.md', r'io\.github\.crdzbird:cipherbird-android:([0-9][^"\s]*)'),
    (f'{B}/cipherbird-android/README.md', r'^  <version>([^<]+)</version>$'),
    (f'{B}/go/README.md', r'^go mod edit -require=\S+/go/v2@v(\S+)$'),
    (f'{B}/cipherbird-python/pyproject.toml', r'^version = "([^"]+)"$'),
    (f'{B}/cipherbird-python/cipherbird/__init__.py', r'^__version__ = "([^"]+)"$'),
    (f'{B}/cipherbird-rust/Cargo.toml', r'^version = "([^"]+)"$'),
    (f'{B}/cipherbird-rust/Cargo.lock', r'^name = "cipherbird"\nversion = "([^"]+)"$'),
    (f'{B}/cipherbird-ruby/cipherbird.gemspec', r"^  s\.version += '([^']+)'$"),
    (f'{B}/cipherbird-ruby/lib/cipherbird.rb', r"^  VERSION = '([^']+)'$"),
]

CHANGELOGS = [
    f'{B}/cipherbird/CHANGELOG.md',
    f'{B}/cipherbird_dart/CHANGELOG.md',
    f'{B}/cipherbird-node/CHANGELOG.md',
    f'{B}/cipherbird-jvm/CHANGELOG.md',
    f'{B}/cipherbird-android/CHANGELOG.md',
    'Sources/CipherBirdKit/CHANGELOG.md',
    f'{B}/go/CHANGELOG.md',
    f'{B}/cipherbird-python/CHANGELOG.md',
    f'{B}/cipherbird-rust/CHANGELOG.md',
    f'{B}/cipherbird-ruby/CHANGELOG.md',
]

NPM = f'{B}/cipherbird-node/package.json'
NPM_LOCK = f'{B}/cipherbird-node/package-lock.json'
SEMVER = re.compile(r'^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$')


def wanted():
    return (ROOT / 'VERSION').read_text().strip()


def stated():
    """Yields (place, version) for every version statement that exists."""
    for rel, pattern in PATTERNS:
        path = ROOT / rel
        if not path.exists():
            continue
        for m in re.finditer(pattern, path.read_text(), re.M):
            yield f'{rel}: {m.group(0).strip()}', m.group(1)
    for rel in CHANGELOGS:
        heading = re.search(r'^## +(\S+)', (ROOT / rel).read_text(), re.M)
        if heading and heading.group(1).lower() != 'unreleased':
            yield f'{rel}: newest entry', heading.group(1)
    yield NPM, json.loads((ROOT / NPM).read_text())['version']
    lock = json.loads((ROOT / NPM_LOCK).read_text())
    yield f'{NPM_LOCK}: version', lock['version']
    yield f'{NPM_LOCK}: packages[""]', lock['packages']['']['version']


def check():
    want = wanted()
    if not SEMVER.match(want):
        print(f'VERSION is not a version: {want!r}')
        return 1
    bad = [(place, v) for place, v in stated() if v != want]
    for place, v in bad:
        print(f'drift  {place} says {v}, VERSION says {want}')
    if not bad:
        print(f'every package is at {want}')
    return 1 if bad else 0


def set_version(new):
    if not SEMVER.match(new):
        print(f'not a version: {new!r}')
        return 1
    (ROOT / 'VERSION').write_text(new + '\n')
    for rel, pattern in PATTERNS:
        path = ROOT / rel
        if not path.exists():
            continue
        text = path.read_text()
        text = re.sub(pattern, lambda m: m.group(0).replace(m.group(1), new), text, flags=re.M)
        path.write_text(text)
    for rel in (NPM, NPM_LOCK):
        path = ROOT / rel
        data = json.loads(path.read_text())
        data['version'] = new
        if rel == NPM_LOCK:
            data['packages']['']['version'] = new
        path.write_text(json.dumps(data, indent=2) + '\n')
    print(f'set every package to {new}; add the changelog entries by hand')
    return 0


def main(argv):
    if argv[1:2] == ['check']:
        return check()
    if len(argv) == 3 and argv[1] == 'set':
        return set_version(argv[2])
    print(__doc__)
    return 2


if __name__ == '__main__':
    sys.exit(main(sys.argv))
