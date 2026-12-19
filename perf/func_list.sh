#!/bin/sh
# Deterministic counters for an agent session that lists and sorts the functions.
# `perf/func_list.jsonl` opens `large.gcc-O2`, then sends 200 `func_list` calls with limit 50.
# The calls use each of the 5 sorts with 10 filters, 4 times. The filters include no filter.
# The project exists before the measured run (warm), so the run reads the snapshot. No clock.
# Prints callgrind Ir and memcheck heap counts.
# Set IR_INCL to a grep pattern to also print the inclusive Ir of the functions that match it.
# Usage: cargo build --release -p ghidorah && [IR_INCL='metrics::priority$'] perf/func_list.sh
set -eu
root=$(cd "$(dirname "$0")/.." && pwd)
bin="$root/target/release/ghidorah"
fix="$root/fixtures/bin"
reqs="$root/perf/func_list.jsonl"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$work"
export XDG_DATA_HOME="$work/data"
"$bin" call binary_load '{"path":"large.gcc-O2"}' --root "$fix" >/dev/null
valgrind --tool=callgrind --callgrind-out-file="$work/cg.out" "$bin" jsonl --root "$fix" \
  <"$reqs" 2>&1 >"$work/replies" | grep 'Collected' | sed 's/^==[0-9]*== *//' \
  | sed 's/^/func_list callgrind /'
echo "func_list replies ok $(grep -c '"ok":true' "$work/replies") of $(wc -l <"$reqs")"
echo "func_list replies sha256 $(sha256sum <"$work/replies" | cut -d' ' -f1)"
if [ -n "${IR_INCL:-}" ]; then
  callgrind_annotate --inclusive=yes "$work/cg.out" 2>/dev/null | sed 's/ \[.*//' \
    | grep -E "^ *[0-9,]+ .*($IR_INCL)" | sed 's/^ */func_list incl /' || true
fi
valgrind --tool=memcheck "$bin" jsonl --root "$fix" <"$reqs" 2>&1 >/dev/null \
  | grep 'total heap usage' | sed 's/^==[0-9]*== *//' | sed 's/^/func_list /'
