"""Writes tests/vectors/zstd/vectors.json, the known answers of
cipherbird_zstd_decompress.

Usage:
    python3 -I tests/vectors/zstd/generate.py <ojo cipherpack vectors dir> <libsodium dylib>

<ojo cipherpack vectors dir> is ojo's testdata/vectors/cipherpack (read
only). The same file is also written as the Swift slice tests' fixture,
which must be a real file to reach a watch; tests/test_zstd.cpp checks the
two are identical. Three sources:

- frames the reference zstd command line tool writes (zstd on PATH);
- frames crafted here from those, for every refusal;
- the zstd chunk bodies of ojo's cipherpack golden files, written by the Go
  cipherpack library and by ojo_crypto in Dart. They are decrypted here with
  libsodium's secretstream (the files' public test key, bytes 0 to 31), and
  each expected output is the matching slice of ojo's original input, so no
  zstd decoder decides what is expected.
"""

import ctypes
import hashlib
import json
import os
import struct
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(os.path.dirname(HERE)))
SWIFT_FIXTURE = os.path.join(
    REPO, "bridge", "bindings", "swift", "SliceTests", "Tests", "CipherBirdSliceTests",
    "Fixtures", "zstd_vectors.json",
)
ONE_FRAME = 1
REQUIRE_CONTENT_SIZE = 2
CODES = {
    "ok": 0,
    "argument": -1,
    "malformed": -2,
    "too_large": -3,
    "no_content_size": -4,
    "trailing_data": -5,
    "frame_count": -6,
    "dictionary": -7,
    "internal": -8,
}


def zstd(data, *args):
    """Compresses data, which reaches the tool on stdin, so the frame declares
    its content size only when asked with --stream-size."""
    return subprocess.run(
        ["zstd", "-q", "-c", *args], input=data, capture_output=True, check=True
    ).stdout


def sized_zstd(data, *args):
    return zstd(data, "--stream-size=%d" % len(data), *args)


def declares_size(frame):
    return bool(frame[4] >> 6 or frame[4] & 0x20)


def text(size):
    out = bytearray()
    seq = 0
    while len(out) < size:
        out += (
            '{"seq":%d,"event":"motion","zone":%d,"note":"the quick brown fox"}\n'
            % (seq, seq % 7)
        ).encode()
        seq += 1
    return bytes(out[:size])


def skippable(payload):
    return struct.pack("<II", 0x184D2A50, len(payload)) + payload


def vector(name, source, frame, flags, max_output, result, output=None):
    entry = {
        "name": name,
        "source": source,
        "flags": flags,
        "max_output": max_output,
        "result": result,
        "frame": frame.hex(),
    }
    if output is not None:
        entry["output_len"] = len(output)
        entry["output_sha256"] = hashlib.sha256(output).hexdigest()
    return entry


def cli_vectors():
    plain = text(20000)
    sized = sized_zstd(plain, "-3")
    level19 = sized_zstd(plain, "-19")
    no_check = sized_zstd(plain, "-3", "--no-check")
    unsized = zstd(plain, "-3")
    empty = sized_zstd(b"", "-3")
    second = text(7000)[::-1]
    two = sized + sized_zstd(second, "-3")
    bomb_sized = sized_zstd(b"\0" * (256 << 20), "-19", "--no-check")
    bomb_unsized = zstd(b"\0" * (64 << 20), "-19", "--no-check")
    for frame in (sized, level19, no_check, empty, bomb_sized):
        assert declares_size(frame), "expected a declared content size"
    for frame in (unsized, bomb_unsized):
        assert not declares_size(frame), "expected no content size"
    assert sized[4] & 0x04 and not no_check[4] & 0x04, "expected the checksum flag as asked"

    corrupt_block = bytearray(sized)
    corrupt_block[len(sized) // 2] ^= 0x01
    bad_checksum = bytearray(sized)
    bad_checksum[-1] ^= 0x01
    reserved = bytearray(empty)
    header_end = len(empty) - 3 - (4 if empty[4] & 0x04 else 0)
    reserved[header_end] |= 0x06
    tiny = sized_zstd(b"dictionary", "-3", "--no-check")
    with_dict = bytearray(tiny)
    with_dict[4] |= 0x01
    with_dict.insert(5, 7)

    src = "zstd-cli"
    return [
        vector("level3_sized_checksum", src, sized, 0, 20000, "ok", plain),
        vector("level3_one_frame", src, sized, ONE_FRAME | REQUIRE_CONTENT_SIZE, 20000, "ok", plain),
        vector("level19", src, level19, ONE_FRAME, 1 << 24, "ok", plain),
        vector("no_checksum", src, no_check, ONE_FRAME, 20000, "ok", plain),
        vector("unsized_allowed", src, unsized, ONE_FRAME, 20000, "ok", plain),
        vector("unsized_refused", src, unsized, ONE_FRAME | REQUIRE_CONTENT_SIZE, 20000, "no_content_size"),
        vector("unsized_over_max", src, unsized, 0, 19999, "too_large"),
        vector("empty_frame", src, empty, ONE_FRAME | REQUIRE_CONTENT_SIZE, 0, "ok", b""),
        vector("max_output_one_short", src, sized, 0, 19999, "too_large"),
        vector("two_frames_joined", src, two, 0, 27000, "ok", plain + second),
        vector("two_frames_one_wanted", src, two, ONE_FRAME, 27000, "frame_count"),
        vector("two_frames_over_max", src, two, 0, 26999, "too_large"),
        vector("skippable_then_frame", "crafted", skippable(b"meta") + sized, 0, 20000, "ok", plain),
        vector("skippable_one_wanted", "crafted", skippable(b"meta") + sized, ONE_FRAME, 20000, "frame_count"),
        vector("frame_then_skippable", "crafted", sized + skippable(b""), 0, 20000, "ok", plain),
        vector("frame_then_skippable_one_wanted", "crafted", sized + skippable(b""), ONE_FRAME, 20000, "frame_count"),
        vector("skippable_only", "crafted", skippable(b"x"), 0, 0, "ok", b""),
        vector("trailing_byte", "crafted", sized + b"\0", ONE_FRAME, 20000, "trailing_data"),
        vector("trailing_bytes_joined", "crafted", sized + b"junk!", 0, 20000, "trailing_data"),
        vector("truncated", "crafted", sized[:-1], ONE_FRAME, 20000, "malformed"),
        vector("header_only", "crafted", sized[:6], ONE_FRAME, 20000, "malformed"),
        vector("corrupt_block", "crafted", bytes(corrupt_block), ONE_FRAME, 20000, "malformed"),
        vector("bad_checksum", "crafted", bytes(bad_checksum), ONE_FRAME, 20000, "malformed"),
        vector("reserved_block_type", "crafted", bytes(reserved), ONE_FRAME, 20000, "malformed"),
        vector("not_zstd", "crafted", b"hello, world", 0, 20000, "malformed"),
        vector("empty_input", "crafted", b"", 0, 20000, "malformed"),
        vector("needs_dictionary", "crafted", bytes(with_dict), ONE_FRAME, 20000, "dictionary"),
        vector("bomb_declared_256_mib", src, bomb_sized, ONE_FRAME, 1 << 24, "too_large"),
        vector("bomb_unsized_64_mib", src, bomb_unsized, ONE_FRAME, 1 << 20, "too_large"),
    ]


class Pull:
    def __init__(self, sodium, header, key):
        self.sodium = sodium
        self.state = ctypes.create_string_buffer(
            sodium.crypto_secretstream_xchacha20poly1305_statebytes()
        )
        if sodium.crypto_secretstream_xchacha20poly1305_init_pull(self.state, header, key):
            raise ValueError("bad stream header")

    def pull(self, ciphertext):
        out = ctypes.create_string_buffer(len(ciphertext))
        out_len = ctypes.c_ulonglong()
        tag = ctypes.c_ubyte()
        if self.sodium.crypto_secretstream_xchacha20poly1305_pull(
            self.state, out, ctypes.byref(out_len), ctypes.byref(tag),
            ciphertext, ctypes.c_ulonglong(len(ciphertext)), None, ctypes.c_ulonglong(0),
        ):
            raise ValueError("frame does not authenticate")
        return out.raw[: out_len.value]


def cipherpack_bodies(sodium, path):
    data = open(path, "rb").read()
    assert data[:4] == b"CPK1"
    stream = Pull(sodium, data[4:28], bytes(range(32)))
    pos = 28
    frames = []
    while pos < len(data):
        (length,) = struct.unpack(">I", data[pos : pos + 4])
        frames.append(stream.pull(data[pos + 4 : pos + 4 + length]))
        pos += 4 + length
    preamble, chunks = frames[0], frames[1:]
    (chunk_size,) = struct.unpack(">I", preamble[2:6])
    return chunk_size, chunks


def ojo_vectors(root, sodium):
    out = []
    for writer in ("go", "dart"):
        manifest = json.load(open(os.path.join(root, writer, "vectors.json")))
        for v in manifest["valid"]:
            if v["compressor"] != "zstd" or v["name"].startswith("mixed"):
                continue
            original = open(os.path.join(root, writer, v["input"]), "rb").read()
            chunk_size, chunks = cipherpack_bodies(sodium, os.path.join(root, writer, v["file"]))
            for i, chunk in enumerate(chunks):
                if chunk[0] != 1:
                    continue
                want = original[i * chunk_size : (i + 1) * chunk_size]
                out.append(vector(
                    "ojo_%s_%s_chunk_%d" % (writer, v["name"], i), "ojo-cipherpack-" + writer,
                    chunk[1:], ONE_FRAME, chunk_size, "ok", want,
                ))
        for v in manifest["invalid"]:
            expect = {"zstd_corrupt": "malformed", "zstd_chunk_too_long": "too_large"}.get(v["name"])
            if expect is None:
                continue
            chunk_size, chunks = cipherpack_bodies(sodium, os.path.join(root, writer, v["file"]))
            out.append(vector(
                "ojo_%s_%s" % (writer, v["name"]), "ojo-cipherpack-" + writer,
                chunks[0][1:], ONE_FRAME, chunk_size, expect,
            ))
    return out


def main():
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    sodium = ctypes.CDLL(sys.argv[2])
    if sodium.sodium_init() < 0:
        sys.exit("sodium_init failed")
    version = subprocess.run(["zstd", "--version"], capture_output=True, text=True).stdout
    doc = {
        "description": "Known answers of cipherbird_zstd_decompress. Each vector is one call: "
        "frame (hex), flags, max_output, and the result it must return; on ok, the output "
        "length and SHA-256. Generated by generate.py.",
        "reference_tool": version.strip(),
        "flags": {"one_frame": ONE_FRAME, "require_content_size": REQUIRE_CONTENT_SIZE},
        "codes": CODES,
        "vectors": cli_vectors() + ojo_vectors(sys.argv[1], sodium),
    }
    text = json.dumps(doc, indent=1) + "\n"
    for path in (os.path.join(HERE, "vectors.json"), SWIFT_FIXTURE):
        with open(path, "w") as f:
            f.write(text)
    print("wrote %d vectors" % len(doc["vectors"]))


if __name__ == "__main__":
    main()
