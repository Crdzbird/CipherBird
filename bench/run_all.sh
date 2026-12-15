#!/usr/bin/env bash
# Runs every benchmark harness in turn, then builds docs/BENCHMARKS.md.
#
#   bench/run_all.sh            full runs into bench/results/raw/, then bench/aggregate.py
#   bench/run_all.sh --quick    quick runs into bench/results/quick/, no aggregation
#   bench/run_all.sh --force    start even when the machine is busy
#
# The machine (CPU, cores, memory, macOS version, CPU load, date) is
# recorded first in machine.json of the results directory (raw/, or quick/
# with --quick). A summed CPU load
# (ps -Ao %cpu) above 50 percent refuses the run unless --force is given:
# the numbers are only meaningful on an idle machine. Every argument except
# --force is passed to each harness's run.sh. The JVM harness is run from
# bench/java/ or bench/jvm/, whichever exists.
set -euo pipefail

bench="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
root="$(cd "$bench/.." && pwd)"
force=0
quick=0
pass=()
for arg in "$@"; do
    case "$arg" in
        --force) force=1 ;;
        --quick) quick=1; pass+=("$arg") ;;
        *) pass+=("$arg") ;;
    esac
done

load="$(ps -Ao %cpu | awk 'NR > 1 { s += $1 } END { printf "%.1f", s }')"
results="$bench/results/raw"
if [[ "$quick" -eq 1 ]]; then results="$bench/results/quick"; fi
mkdir -p "$results"
python3 - "$results/machine.json" "$load" <<'PY'
import json, subprocess, sys, datetime
def sh(*cmd):
    return subprocess.run(cmd, capture_output=True, text=True, check=True).stdout.strip()
machine = {
    "cpu": sh("sysctl", "-n", "machdep.cpu.brand_string"),
    "cores": int(sh("sysctl", "-n", "hw.ncpu")),
    "memory_gb": round(int(sh("sysctl", "-n", "hw.memsize")) / 2**30),
    "os": "macOS " + sh("sw_vers", "-productVersion"),
    "cpu_load_percent": float(sys.argv[2]),
    "date": datetime.date.today().isoformat(),
}
with open(sys.argv[1], "w") as f:
    json.dump(machine, f, indent=2)
    f.write("\n")
PY
echo "machine recorded in $results/machine.json (summed CPU load $load%)"

if [[ "$force" -eq 0 ]] && awk -v l="$load" 'BEGIN { exit !(l > 50) }'; then
    echo "the summed CPU load is $load%, above 50%: stop what is running or pass --force" >&2
    exit 1
fi

for harness in core c-abi go rust node python java jvm dotnet swift; do
    script="$bench/$harness/run.sh"
    if [[ -f "$script" ]]; then
        echo "== $harness"
        bash "$script" ${pass[@]+"${pass[@]}"}
    fi
done

dart_suite="$root/bridge/bindings/cipherbird_dart/benchmark/run.sh"
if [[ -f "$dart_suite" ]]; then
    echo "== dart"
    bash "$dart_suite" ${pass[@]+"${pass[@]}"}
fi

if [[ "$quick" -eq 1 ]]; then
    echo "quick results are in $bench/results/quick/; bench/aggregate.py reads only $bench/results/raw/, so nothing was aggregated"
    exit 0
fi
python3 "$bench/aggregate.py"
