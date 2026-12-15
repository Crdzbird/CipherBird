#!/usr/bin/env python3
"""Builds docs/BENCHMARKS.md from the harness results and the capability data.

Reads bench/results/raw/*.jsonl (one record per line, see bench/README.md),
bench/results/raw/machine.json and bench/capabilities/*.json, and writes one
speed table per harness, a cross-language table of CipherBird through every
binding, and the capability tables.

    python3 bench/aggregate.py [--raw bench/results/raw] [--out docs/BENCHMARKS.md]

--raw bench/results/quick builds the same document from quick runs, to check
a harness's output; quick numbers are not for publishing.
"""
import argparse
import json
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
RAW = ROOT / "bench" / "results" / "raw"
CAPS = ROOT / "bench" / "capabilities"

FEATURES = [
    ("hash", "sha2", "SHA-256 and SHA-512"),
    ("hash", "sha3", "SHA-3, SHAKE or Keccak-256"),
    ("hash", "blake2b", "BLAKE2b"),
    ("hash", "blake3", "BLAKE3"),
    ("kdf", "hkdf", "HKDF"),
    ("kdf", "argon2id", "Argon2id password hashing"),
    ("aead", "chacha20poly1305", "ChaCha20-Poly1305 (IETF)"),
    ("aead", "xchacha20poly1305", "XChaCha20-Poly1305"),
    ("aead", "aes256gcm", "AES-256-GCM"),
    ("aead", "aes256gcmsiv", "AES-256-GCM-SIV"),
    ("aead", "secretstream", "Streaming AEAD for large data"),
    ("sig", "ed25519", "Ed25519"),
    ("sig", "p256", "ECDSA P-256"),
    ("sig", "secp256k1", "secp256k1 ECDSA with recovery"),
    ("sig", "bls12381", "BLS12-381 signatures and aggregation"),
    ("kex", "x25519", "X25519"),
    ("pq", "mlkem", "ML-KEM (FIPS 203)"),
    ("pq", "mldsa", "ML-DSA (FIPS 204)"),
    ("pq", "slhdsa", "SLH-DSA (FIPS 205)"),
    ("pq", "hybrid_kem", "Hybrid KEM (X25519 with ML-KEM, X-Wing)"),
    ("pq", "hybrid_sig", "Hybrid signature (Ed25519 with ML-DSA)"),
    ("protocol", "hpke", "HPKE (RFC 9180)"),
    ("protocol", "noise", "Noise protocol handshakes"),
    ("protocol", "ratchet", "Forward-secret messaging ratchet"),
    ("protocol", "opaque", "OPAQUE password-authenticated key exchange"),
    ("protocol", "oprf", "OPRF (RFC 9497)"),
    ("protocol", "ecvrf", "ECVRF (RFC 9381)"),
    ("protocol", "frost", "FROST threshold signatures (RFC 9591)"),
    ("protocol", "bbs", "BBS signatures with selective disclosure"),
    ("protocol", "tokens", "PASETO or similar authenticated tokens"),
    ("high", "envelope", "Sealed envelopes or vaults with versioned formats"),
    ("high", "keyring", "Key slots unlocked by passphrase, device or hardware"),
    ("high", "stego", "Steganography in images, audio and video"),
    ("high", "media_entropy", "Entropy from camera and microphone input"),
    ("platform", "fips", "A FIPS 140-3 validated mode"),
    ("platform", "web", "Runs in the browser"),
    ("platform", "mobile", "iOS and Android packages"),
]

SPEED_ORDER = [
    "sha256", "sha512", "blake2b-256", "blake3-256", "hmac-sha256",
    "chacha20poly1305-ietf", "xchacha20poly1305", "aes256gcm", "aes256gcm-open",
    "ed25519-keygen", "ed25519-sign", "ed25519-verify", "x25519",
    "p256-sign", "p256-verify", "secp256k1-sign",
    "mlkem768-keygen", "mlkem768-encaps", "mlkem768-decaps",
    "mldsa65-keygen", "mldsa65-sign", "mldsa65-verify",
    "hybrid-kem-x25519-mlkem768", "bls12381-sign", "bls12381-verify", "argon2id",
]

FLOWS = [
    ("flow-signed-message", "Signed and encrypted message, 1 KiB",
     "AES-256-GCM and Ed25519: encrypt, sign, verify, decrypt."),
    ("flow-pq-message", "Post-quantum message, 1 KiB",
     "The same under a fresh key from X25519 with ML-KEM-768: encapsulate, encrypt, sign, verify, decapsulate, decrypt."),
    ("flow-token-es256", "API token, 256 B",
     "ECDSA P-256 with SHA-256: issue and verify."),
    ("flow-password-file", "Password-protected file, 1 MiB",
     "Argon2id (64 MiB, 3 passes) and AES-256-GCM: derive, encrypt, derive again, decrypt."),
    ("flow-encrypted-backup", "Encrypted and signed backup, 16 MiB",
     "256 chunks with AES-256-GCM, SHA-256 over the archive and an Ed25519 signature: create, check, restore."),
    ("flow-merkle-tree", "Hash tree of 1024 records",
     "2047 small SHA-256 calls, which shows the cost of each call into a library."),
    ("flow-parallel-api", "API server on 8 threads, per request",
     "Decrypt 1 KiB, hash, encrypt and sign the answer; elapsed time divided by the requests of all threads."),
]
FLOW_OPS = [f[0] for f in FLOWS]

NO_VERDICT = {"hybrid-kem-x25519-mlkem768"}
BUSY_LOAD = 50
TIE = 1.2

LANG_NAMES = {
    "cpp": "C++", "c": "C", "go": "Go", "node": "Node.js", "python": "Python",
    "rust": "Rust", "java": "Java", "dotnet": ".NET", "swift": "Swift", "dart": "Dart",
}


def load_records(raw):
    records = []
    for path in sorted(raw.glob("*.jsonl")):
        for n, line in enumerate(path.read_text().splitlines(), 1):
            line = line.strip()
            if not line:
                continue
            try:
                r = json.loads(line)
            except json.JSONDecodeError as e:
                sys.exit(f"{path.name}:{n}: {e}")
            missing = {"harness", "lang", "lib", "op", "size", "ns_per_op"} - r.keys()
            if missing:
                sys.exit(f"{path.name}:{n}: missing {sorted(missing)}")
            if r["op"] not in SPEED_ORDER and r["op"] not in FLOW_OPS:
                sys.exit(f"{path.name}:{n}: unknown op {r['op']!r}; bench/README.md lists the operations")
            records.append(r)
    return records


def fmt_time(ns):
    if ns < 1e3:
        return f"{ns:.0f} ns"
    if ns < 1e6:
        return f"{ns / 1e3:.2f} us"
    if ns < 1e9:
        return f"{ns / 1e6:.2f} ms"
    return f"{ns / 1e9:.2f} s"


def fmt_cell(r):
    if r is None:
        return "-"
    if r["size"] >= 1048576 and r.get("mb_per_s"):
        return f"{fmt_time(r['ns_per_op'])} ({r['mb_per_s']:.0f} MB/s)"
    return fmt_time(r["ns_per_op"])


def size_label(size):
    if size == 0:
        return ""
    if size >= 1048576:
        return f" {size // 1048576} MiB"
    if size >= 1024:
        return f" {size // 1024} KiB"
    return f" {size} B"


def op_key(r):
    op_rank = SPEED_ORDER.index(r["op"]) if r["op"] in SPEED_ORDER else len(SPEED_ORDER)
    return (op_rank, r["op"], r["size"])


def verdict(ours, others):
    """CipherBird against the fastest of the others, as text."""
    best = min(others, key=lambda r: r["ns_per_op"])
    ratio = best["ns_per_op"] / ours["ns_per_op"]
    if 1 / TIE < ratio < TIE:
        return f"about the same ({best['lib']})"
    text = f"{ratio:.1f}x faster" if ratio >= 1 else f"{1 / ratio:.1f}x slower"
    return f"{text} ({best['lib']})"


def flow_tables(records):
    """One table per scenario: every language, CipherBird and every other library."""
    out = []
    for op, title, text in FLOWS:
        rows = [r for r in records if r["op"] == op]
        if not rows:
            continue
        out += [f"### {title}\n", text + "\n", "| Language | CipherBird | Other libraries | CipherBird vs fastest other |",
                "|---|---|---|---|"]
        for h in sorted({r["harness"] for r in rows}, key=lambda h: (h not in ("core", "c-abi"), h)):
            group = [r for r in rows if r["harness"] == h]
            ours = next((r for r in group if r["lib"] == "cipherbird"), None)
            others = sorted((r for r in group if r["lib"] != "cipherbird"), key=lambda r: r["ns_per_op"])
            listed = ", ".join(f"{r['lib']} {fmt_time(r['ns_per_op'])}" for r in others) or "-"
            out.append(f"| {LANG_NAMES.get(group[0]['lang'], h)} | {fmt_time(ours['ns_per_op']) if ours else '-'} | {listed} | "
                       f"{verdict(ours, others) if ours and others else '-'} |")
        out.append("")
    notes = sorted({(r["harness"], r["lib"], r["notes"]) for r in records if r["op"] in FLOW_OPS and r.get("notes")})
    if notes:
        out.append("How each library was used:\n")
        out += [f"- {h}, {lib}: {note}" for h, lib, note in notes]
        out.append("")
    return out


def harness_tables(records):
    out = []
    harnesses = sorted({r["harness"] for r in records})
    for h in harnesses:
        rows = [r for r in records if r["harness"] == h]
        libs = sorted({r["lib"] for r in rows}, key=lambda lib: (not lib.startswith("cipherbird"), lib))
        libs = [lib for lib in libs if any(r["lib"] == lib for r in rows)]
        versions = {}
        for r in rows:
            if r.get("lib_version"):
                versions.setdefault(r["lib"], set()).add(r["lib_version"])
        header = {lib: next(iter(versions[lib])) if len(versions.get(lib, ())) == 1 else "" for lib in libs}
        lang = LANG_NAMES.get(rows[0]["lang"], rows[0]["lang"])
        out.append(f"### {lang} (`{h}`)\n")
        out.append("| Operation | " + " | ".join(f"{lib} {header[lib]}".strip() for lib in libs)
                   + " | CipherBird vs fastest other |")
        out.append("|---|" + "---|" * len(libs) + "---|")
        cells = {}
        for r in rows:
            cells[(r["op"], r["size"], r["lib"])] = r
        for op, size in sorted({(r["op"], r["size"]) for r in rows}, key=lambda k: op_key({"op": k[0], "size": k[1]})):
            line = [f"{op}{size_label(size)}"]
            for lib in libs:
                line.append(fmt_cell(cells.get((op, size, lib))))
            ours = cells.get((op, size, "cipherbird"))
            others = [cells[(op, size, lib)] for lib in libs if not lib.startswith("cipherbird") and (op, size, lib) in cells]
            if ours and others and op not in NO_VERDICT:
                line.append(verdict(ours, others))
            else:
                line.append("-")
            out.append("| " + " | ".join(line) + " |")
        grouped = {}
        for r in sorted(rows, key=op_key):
            if r.get("notes"):
                ops = grouped.setdefault((r["lib"], r["notes"]), [])
                if r["op"] not in ops:
                    ops.append(r["op"])
        several = [f"- {lib} versions: {', '.join(sorted(versions[lib]))}" for lib in libs if len(versions.get(lib, ())) > 1]
        if grouped or several:
            out.append("")
            out.extend(several)
            for (lib, note), ops in sorted(grouped.items()):
                out.append(f"- {lib} ({', '.join(ops)}): {note}")
        out.append("")
    return out


def binding_table(records):
    ours = [r for r in records if r["lib"] == "cipherbird"]
    if not ours:
        return []
    harnesses = sorted({r["harness"] for r in ours}, key=lambda h: (h not in ("core", "c-abi"), h))
    out = ["| Operation | " + " | ".join(harnesses) + " |", "|---|" + "---|" * len(harnesses)]
    cells = {(r["op"], r["size"], r["harness"]): r for r in ours}
    for op, size in sorted({(r["op"], r["size"]) for r in ours}, key=lambda k: op_key({"op": k[0], "size": k[1]})):
        out.append("| " + " | ".join([f"{op}{size_label(size)}"] + [fmt_cell(cells.get((op, size, h))) for h in harnesses]) + " |")
    return out


def load_caps():
    libs = []
    for path in sorted(CAPS.glob("*.json")):
        data = json.loads(path.read_text())
        for lib in data["libraries"]:
            unknown = set(lib["features"]) - {f[1] for f in FEATURES}
            if unknown:
                sys.exit(f"{path.name}: {lib['name']}: unknown features {sorted(unknown)}")
            libs.append(lib)
    return libs


def cap_cell(value):
    if value is True or value == "yes":
        return "yes"
    if value is False or value == "no" or value is None:
        return "no"
    return str(value)


def capability_tables(libs):
    if not libs:
        return []
    out = []
    ecosystems = []
    for lib in libs:
        if lib["ecosystem"] not in ecosystems:
            ecosystems.append(lib["ecosystem"])
    for eco in ecosystems:
        group = sorted((lib for lib in libs if lib["ecosystem"] == eco), key=lambda lib: lib["name"] != "cipherbird")
        out.append(f"### {eco}\n")
        out.append("| Feature | " + " | ".join(f"{lib['name']} {lib.get('version', '')}".strip() for lib in group) + " |")
        out.append("|---|" + "---|" * len(group))
        for _, key, label in FEATURES:
            out.append("| " + " | ".join([label] + [cap_cell(lib["features"].get(key)) for lib in group]) + " |")
        sources = [f"- {lib['name']}: {lib['source']}" for lib in group if lib.get("source")]
        if sources:
            out.append("")
            out.extend(sources)
        out.append("")
    return out


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--raw", default=str(RAW))
    parser.add_argument("--out", default=str(ROOT / "docs" / "BENCHMARKS.md"))
    args = parser.parse_args()
    raw = pathlib.Path(args.raw)
    records = load_records(raw)
    machine_path = raw / "machine.json"
    machine = json.loads(machine_path.read_text()) if machine_path.exists() else {}
    doc = ["# Benchmarks", ""]
    doc.append("How CipherBird compares with the libraries each ecosystem already uses: speed through")
    doc.append("the C++ core and every binding, and what each library can and cannot do. Generated by")
    doc.append("`bench/aggregate.py` from the raw results in `bench/results/raw/`; `bench/README.md`")
    doc.append("describes the operations, the method and how to run them.")
    doc.append("")
    if machine:
        doc.append("Measured on " + ", ".join(f"{k}: {v}" for k, v in machine.items()) + ".")
        doc.append("")
    if machine.get("cpu_load_percent", 0) > BUSY_LOAD:
        doc.append("The machine was in use during this run (`cpu_load_percent` is summed over all cores).")
        doc.append("Every library ran under that load, one after another, so large differences are")
        doc.append("meaningful. Absolute times may be slower than on an idle machine.")
        doc.append("")
    doc.append("Times are the median per operation, for every library; from 1 MiB the throughput follows.")
    doc.append("\"CipherBird vs fastest other\" compares CipherBird with the fastest other library in the")
    doc.append("same harness for that row; a gap under 20 percent counts as \"about the same\".")
    doc.append("")
    doc.append("## Real-world scenarios\n")
    doc.append("Whole workflows, with the same steps for every library. A library that lacks a step is left")
    doc.append("out of that table.")
    doc.append("")
    doc.extend(flow_tables(records))
    single = [r for r in records if r["op"] not in FLOW_OPS]
    doc.append("## Single operations by language\n")
    doc.extend(harness_tables(single))
    doc.append("## CipherBird through each layer\n")
    doc.extend(binding_table(single))
    doc.append("")
    doc.append("## What each library can do\n")
    doc.append("\"yes\" means the library offers the feature through its public API; anything else says")
    doc.append("what is missing or partial. The sources list where each answer was checked.")
    doc.append("")
    doc.extend(capability_tables(load_caps()))
    text = "\n".join(doc).rstrip() + "\n"
    bad = sorted({c for c in text if ord(c) > 127})
    if bad:
        sys.exit(f"non-ASCII characters in the output: {bad}")
    pathlib.Path(args.out).write_text(text)
    print(f"wrote {args.out} from {len(records)} results")


if __name__ == "__main__":
    main()
