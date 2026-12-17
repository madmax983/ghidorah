#!/bin/sh
# Deterministic counters for an agent session that names the functions of a stripped binary.
# `perf/rename.jsonl` opens `large.gcc-O2.stripped`, then sends one `symbol_rename` for each of
# its 652 functions. Each rename appends a journal line, and each 256th line writes a snapshot.
# The session close writes the last snapshot. Prints callgrind Ir, memcheck heap counts and the
# massif peak heap. The 3 blocked renames make the exit code 1, so the script ignores it.
# The project exists before the measured run (warm), so the run reads the snapshot. No clock.
# Set IR_INCL to a grep pattern to also print the inclusive Ir of the functions that match it.
# Usage: cargo build --release -p ghidorah && [IR_INCL='snapshot::layer_jcs$'] perf/rename.sh
set -eu
root=$(cd "$(dirname "$0")/.." && pwd)
bin="$root/target/release/ghidorah"
fix="$root/fixtures/bin"
reqs="$root/perf/rename.jsonl"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$work"
export XDG_DATA_HOME="$work/data"
"$bin" call binary_load '{"path":"large.gcc-O2.stripped"}' --root "$fix" >/dev/null
# Each run changes the project, so each run starts from a copy of the warm project.
cp -R "$work/data" "$work/warm"
fresh() { rm -rf "$work/data" && cp -R "$work/warm" "$work/data"; }
valgrind --tool=callgrind --callgrind-out-file="$work/cg.out" "$bin" jsonl --root "$fix" \
  <"$reqs" 2>&1 >"$work/replies" | grep 'Collected' | sed 's/^==[0-9]*== *//' \
  | sed 's/^/rename callgrind /'
echo "rename replies ok $(grep -c '"ok":true' "$work/replies") of $(wc -l <"$reqs")"
echo "rename replies sha256 $(sha256sum <"$work/replies" | cut -d' ' -f1)"
if [ -n "${IR_INCL:-}" ]; then
  callgrind_annotate --inclusive=yes "$work/cg.out" 2>/dev/null | sed 's/ \[.*//' \
    | grep -E "^ *[0-9,]+ .*($IR_INCL)" | sed 's/^ */rename incl /' || true
fi
fresh
valgrind --tool=memcheck "$bin" jsonl --root "$fix" <"$reqs" 2>&1 >/dev/null \
  | grep 'total heap usage' | sed 's/^==[0-9]*== *//' | sed 's/^/rename /'
fresh
valgrind --tool=massif --massif-out-file="$work/ms.out" "$bin" jsonl --root "$fix" <"$reqs" \
  >/dev/null 2>&1 || true
echo "rename peak heap bytes $(sed -n 's/^mem_heap_B=//p' "$work/ms.out" | sort -n | tail -1)"
