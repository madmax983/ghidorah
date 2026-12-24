#!/bin/sh
# Deterministic counters for an agent session that triages every function.
# `perf/func_get.jsonl` opens `large.gcc-O2`, then sends 685 `func_get` calls.
# The first 652 calls read the default section (`summary`) of one function each. The last 33 calls
# read `summary`, `callers` and `callees` of 20 functions each, so they cover all functions again.
# The project exists before the measured run (warm), so the run reads the snapshot. No clock.
# Prints callgrind Ir and memcheck heap counts.
# Set IR_INCL to a grep pattern to also print the inclusive Ir of the functions that match it.
# Usage: cargo build --release -p ghidorah && [IR_INCL='CallGraph>::build$'] perf/func_get.sh
set -eu
root=$(cd "$(dirname "$0")/.." && pwd)
bin="$root/target/release/ghidorah"
fix="$root/fixtures/bin"
reqs="$root/perf/func_get.jsonl"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$work"
export XDG_DATA_HOME="$work/data"
"$bin" call binary_load '{"path":"large.gcc-O2"}' --root "$fix" >/dev/null
valgrind --tool=callgrind --callgrind-out-file="$work/cg.out" "$bin" jsonl --root "$fix" \
  <"$reqs" 2>&1 >"$work/replies" | grep 'Collected' | sed 's/^==[0-9]*== *//' \
  | sed 's/^/func_get callgrind /'
echo "func_get replies ok $(grep -c '"ok":true' "$work/replies") of $(wc -l <"$reqs")"
echo "func_get replies sha256 $(sha256sum <"$work/replies" | cut -d' ' -f1)"
if [ -n "${IR_INCL:-}" ]; then
  callgrind_annotate --inclusive=yes "$work/cg.out" 2>/dev/null | sed 's/ \[.*//' \
    | grep -E "^ *[0-9,]+ .*($IR_INCL)" | sed 's/^ */func_get incl /' || true
fi
valgrind --tool=memcheck "$bin" jsonl --root "$fix" <"$reqs" 2>&1 >/dev/null \
  | grep 'total heap usage' | sed 's/^==[0-9]*== *//' | sed 's/^/func_get /'
