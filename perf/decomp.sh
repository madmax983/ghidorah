#!/bin/sh
# Deterministic counters for an agent session that reads the C text of each function.
# `perf/decomp.jsonl` opens `large.gcc-O2`, then sends one `func_get` with `decomp` for each
# of its 652 functions, one target in each call. Prints callgrind Ir and memcheck heap counts.
# The project exists before the measured run (warm), so the run reads the snapshot. No clock.
# Set IR_INCL to a grep pattern to also print the inclusive Ir of the functions that match it.
# Usage: cargo build --release -p ghidorah && [IR_INCL='CallGraph>::build$'] perf/decomp.sh
set -eu
root=$(cd "$(dirname "$0")/.." && pwd)
bin="$root/target/release/ghidorah"
fix="$root/fixtures/bin"
reqs="$root/perf/decomp.jsonl"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$work"
export XDG_DATA_HOME="$work/data"
"$bin" call binary_load '{"path":"large.gcc-O2"}' --root "$fix" >/dev/null
valgrind --tool=callgrind --callgrind-out-file="$work/cg.out" "$bin" jsonl --root "$fix" \
  <"$reqs" 2>&1 >"$work/replies" | grep 'Collected' | sed 's/^==[0-9]*== *//' \
  | sed 's/^/decomp callgrind /'
echo "decomp replies ok $(grep -c '"ok":true' "$work/replies") of $(wc -l <"$reqs")"
if [ -n "${IR_INCL:-}" ]; then
  callgrind_annotate --inclusive=yes "$work/cg.out" 2>/dev/null | sed 's/ \[.*//' \
    | grep -E "^ *[0-9,]+ .*($IR_INCL)" | sed 's/^ */decomp incl /' || true
fi
valgrind --tool=memcheck "$bin" jsonl --root "$fix" <"$reqs" 2>&1 >/dev/null \
  | grep 'total heap usage' | sed 's/^==[0-9]*== *//' | sed 's/^/decomp /'
