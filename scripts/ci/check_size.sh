#!/usr/bin/env bash
# Checks shipped engines against scripts/ci/size_budgets.txt.
#
#   check_size.sh <asset-name>=<file> ...
#
# Prints the size of every file, and fails when one with a budget is larger
# than it. A file without a budget is reported but never fails the check.
set -euo pipefail
BUDGETS="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/size_budgets.txt"
status=0
for pair in "$@"; do
    asset="${pair%%=*}"
    file="${pair#*=}"
    [[ -f "$file" ]] || { echo "ERROR: $file does not exist" >&2; exit 2; }
    size="$(wc -c < "$file" | tr -d ' ')"
    max="$(awk -v a="$asset" '$1 == a {print $2}' "$BUDGETS")"
    if [[ -z "$max" ]]; then
        printf '%-42s %10s bytes (no budget)\n' "$asset" "$size"
    elif (( size > max )); then
        printf '%-42s %10s bytes, OVER the budget of %s\n' "$asset" "$size" "$max"
        status=1
    else
        printf '%-42s %10s bytes, budget %s\n' "$asset" "$size" "$max"
    fi
done
exit "$status"
