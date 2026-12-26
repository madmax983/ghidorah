#!/bin/sh
# Deterministic counters for an agent session that corrects the analysis with `func_edit`.
# `perf/func_edit.jsonl` opens `large.gcc-O2`, then sends 12 edits: `set_noreturn` and `add_ref`
# in turn. Each edit runs the analysis again from its first band, then publishes the set.
# The project exists before the measured run (warm), so the run reads the snapshot. No clock.
# Prints callgrind Ir and memcheck heap counts. The two tools run at the same time on their own
# copy of the project, because the counters do not depend on the load of the host.
# Set IR_INCL to a grep pattern to also print the inclusive Ir of the functions that match it.
# Usage: cargo build --release -p ghidorah && [IR_INCL='cc::run$'] perf/func_edit.sh
set -eu
root=$(cd "$(dirname "$0")/.." && pwd)
bin="$root/target/release/ghidorah"
fix="$root/fixtures/bin"
reqs="$root/perf/func_edit.jsonl"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$work"
XDG_DATA_HOME="$work/ir" "$bin" call binary_load '{"path":"large.gcc-O2"}' --root "$fix" >/dev/null
# Each run changes the project, so each run has its own copy.
cp -R "$work/ir" "$work/heap"
XDG_DATA_HOME="$work/heap" valgrind --tool=memcheck "$bin" jsonl --root "$fix" \
  <"$reqs" >/dev/null 2>"$work/heap.log" &
heap=$!
XDG_DATA_HOME="$work/ir" valgrind --tool=callgrind --callgrind-out-file="$work/cg.out" \
  "$bin" jsonl --root "$fix" <"$reqs" >"$work/replies" 2>"$work/ir.log"
wait "$heap"
sed -n 's/^==[0-9]*== *\(Collected.*\)/func_edit callgrind \1/p' "$work/ir.log"
echo "func_edit replies ok $(grep -c '"ok":true' "$work/replies") of $(wc -l <"$reqs")"
echo "func_edit replies sha256 $(sha256sum <"$work/replies" | cut -d' ' -f1)"
if [ -n "${IR_INCL:-}" ]; then
  callgrind_annotate --inclusive=yes "$work/cg.out" 2>/dev/null | sed 's/ \[.*//' \
    | grep -E "^ *[0-9,]+ .*($IR_INCL)" | sed 's/^ */func_edit incl /' || true
fi
sed -n 's/^==[0-9]*== *\(total heap usage.*\)/func_edit \1/p' "$work/heap.log"
