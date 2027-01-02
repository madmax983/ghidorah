#!/bin/sh
# Deterministic counters for an agent session of batches with edits: 20 `batch_run` calls on a
# warm project. Each batch takes 10 functions of the stripped large fixture. For each function
# it reads the summary and the disassembly, renames it and sets its plate comment (30 steps).
# Prints callgrind instructions (Ir), memcheck heap-allocation counts and a checksum of the
# replies. No clock. The checksum is the same when the replies do not change.
# Set IR_INCL to a grep pattern to also print the inclusive Ir of the functions that match it.
# Usage: cargo build --release -p ghidorah && [IR_INCL='Program as .*Clone'] perf/batch.sh
set -eu
root=$(cd "$(dirname "$0")/.." && pwd)
bin="$root/target/release/ghidorah"
fix="$root/fixtures/bin"
reqs="$root/perf/batch.jsonl"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$work"
XDG_DATA_HOME="$work/cg" "$bin" call binary_load '{"path":"large.gcc-O2.stripped"}' \
  --root "$fix" >/dev/null
# A run changes the project, so each tool has its own copy of the warm project.
cp -R "$work/cg" "$work/mc"
# The two tools count separate processes, so they can run at the same time.
XDG_DATA_HOME="$work/mc" valgrind --tool=memcheck "$bin" jsonl --root "$fix" \
  <"$reqs" >/dev/null 2>"$work/mc.err" &
mc=$!
XDG_DATA_HOME="$work/cg" valgrind --tool=callgrind --callgrind-out-file="$work/cg.out" \
  "$bin" jsonl --root "$fix" <"$reqs" 2>"$work/cg.err" >"$work/replies"
wait "$mc"
sed -n 's/^==[0-9]*== *\(Collected.*\)/batch callgrind \1/p' "$work/cg.err"
echo "batch replies ok $(grep -c '^{"id":[0-9]*,"ok":true' "$work/replies") of $(wc -l <"$reqs")"
echo "batch replies sha256 $(sha256sum <"$work/replies" | cut -d' ' -f1)"
if [ -n "${IR_INCL:-}" ]; then
  callgrind_annotate --inclusive=yes --threshold=100 "$work/cg.out" 2>/dev/null \
    | sed 's/ \[.*//' | grep -E "^ *[0-9,]+ .*($IR_INCL)" | sed 's/^ */batch incl /' || true
fi
sed -n 's/^==[0-9]*== *\(total heap usage.*\)/batch \1/p' "$work/mc.err"
