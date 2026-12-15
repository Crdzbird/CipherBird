"""The Python harness: checks every library, then times every case and writes
one JSON line per result (bench/README.md "The record").

    python bench.py [--quick] <output.jsonl>
"""
import json
import sys

from harness.cases import Case, Suite
from harness.measure import measure, plan
from suites import (argon2_cffi_suite, blake3_suite, cipherbird_flows, cipherbird_suite, cryptography_asymmetric,
                    cryptography_flows, cryptography_symmetric, hashlib_suite, hmac_suite, pynacl_suite)

MODULES = (cipherbird_suite, hashlib_suite, hmac_suite, cryptography_symmetric, cryptography_asymmetric,
           pynacl_suite, argon2_cffi_suite, blake3_suite, cipherbird_flows, cryptography_flows)


def to_record(suite: Suite, case: Case, iters: int, ns_per_op: float) -> dict:
    """One result in the shape bench/README.md fixes."""
    return {
        "harness": "python",
        "lang": "python",
        "lib": suite.lib,
        "lib_version": suite.version,
        "op": case.op,
        "size": case.size,
        "iters": iters,
        "ns_per_op": round(ns_per_op, 1),
        "mb_per_s": round(case.size / ns_per_op * 1000, 1) if case.size else None,
        "notes": "; ".join(n for n in (suite.notes, case.notes) if n),
    }


def main() -> None:
    quick = "--quick" in sys.argv[1:]
    outs = [a for a in sys.argv[1:] if not a.startswith("--")]
    if not outs:
        sys.exit("usage: python bench.py [--quick] <output.jsonl>")
    suites = []
    for module in MODULES:
        suite = module.load()
        suite.check()
        print(f"checked {suite.lib} {suite.version}", file=sys.stderr)
        suites.append(suite)
    p = plan(quick)
    lines = []
    for suite in suites:
        for case in suite.cases():
            iters, ns = measure(case.run, p)
            record = to_record(suite, case, iters, ns)
            print(f"{record['lib']} {record['op']} {record['size']}: {record['ns_per_op']} ns", file=sys.stderr)
            lines.append(json.dumps(record))
    with open(outs[0], "w", encoding="ascii") as f:
        f.write("\n".join(lines) + "\n")
    print(f"wrote {len(lines)} results to {outs[0]}", file=sys.stderr)


if __name__ == "__main__":
    main()
