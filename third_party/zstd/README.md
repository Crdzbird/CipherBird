# zstd decoder (vendored)

The decompression half of the official zstd library, zstd 1.6.0
(https://github.com/facebook/zstd, release v1.6.0 of 2026-11-23, which fixes
CVE-2026-124851), behind `cipherbird_zstd_decompress` in `bridge/cipherbird_c.h`.
It is not cryptography and no cryptographic code depends on it.

| File | What it is |
| --- | --- |
| `zstddeclib.c` | zstd's own single-file decoder, produced by its `build/single_file_libs/combine.py` exactly as zstd's README describes, unmodified |
| `zstd_names.h` | `#define`s that give each of the decoder's 109 external symbols a `cbzstd_` prefix |
| `LICENSE` | zstd's BSD license (zstd is dual BSD or GPLv2; CipherBird uses it under BSD) |
| `update.sh` | regenerates the three files above from the release tarball |

Pins:

- `zstd-1.6.0.tar.gz`: sha256
  `2ba599ae2a257976278e7e71e998433a387bfd18aa7b78678229fd5d84f5e9b8`, in
  `scripts/lib/sources.sha256` with the other source tarballs. It matches the
  `.sha256` file published with the release. The tarball itself is not
  committed; only its generated decoder is.
- `zstddeclib.c`: sha256
  `4cfed1bbf0c884e2974c6a1229f22f9ed9e9181254bae6208e3844c579437b6c`, pinned
  in `update.sh`, which refuses any other output.

Regenerate (after downloading the release tarball from the URL above):

```bash
third_party/zstd/update.sh /path/to/zstd-1.6.0.tar.gz
```

How it is built: `bridge/src/zstd.cpp`, a translation unit of its own,
includes `zstd_names.h` and then `zstddeclib.c`, so every build of the engine
(CMake on every platform, the self-contained and static archive scripts, the
iOS, watchOS and Android slices, Emscripten) compiles it with the rest of
`bridge/src`, and zstd's macros reach no other file. The decoder's settings are zstd's own for the single-file
decoder: no legacy formats, no assembly, no tracing, error strings stripped.
Its C symbols carry the `cbzstd_` prefix and are hidden, so the shared engines
export only `cipherbird_*` and the static engines (the XCFramework, the Go
archive) cannot clash with a zstd an application links itself.

Known answers: `tests/vectors/zstd/vectors.json`, written by
`tests/vectors/zstd/generate.py` from the reference zstd command line tool,
crafted refusals and ojo's cipherpack golden files.
