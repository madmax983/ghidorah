#!/bin/sh
# Deterministic counters for an agent session that declares the prototypes of functions.
# `perf/type_edit.jsonl` opens `large.gcc-O2`, then sends one `type_edit` with `signature` for
# each 32nd of its 652 functions. Each edit runs the re-analysis from band 800 and publishes.
# The project exists before each measured run (warm), so the run reads the snapshot. No clock.
# Prints callgrind Ir and memcheck heap counts. The two tools run at the same time, each on its
# own copy of the warm project.
# Set IR_INCL to a grep pattern to also print the inclusive Ir of the functions that match it.
# Usage: cargo build --release -p ghidorah && [IR_INCL='analysis::cc::run$'] perf/type_edit.sh
set -eu
root=$(cd "$(dirname "$0")/.." && pwd)
bin="$root/target/release/ghidorah"
fix="$root/fixtures/bin"
reqs="$root/perf/type_edit.jsonl"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$work"
XDG_DATA_HOME="$work/cg" "$bin" call binary_load '{"path":"large.gcc-O2"}' --root "$fix" >/dev/null
cp -R "$work/cg" "$work/mc"
XDG_DATA_HOME="$work/mc" valgrind --tool=memcheck "$bin" jsonl --root "$fix" \
  <"$reqs" >/dev/null 2>"$work/mc.err" &
XDG_DATA_HOME="$work/cg" valgrind --tool=callgrind --callgrind-out-file="$work/cg.out" \
  "$bin" jsonl --root "$fix" <"$reqs" >"$work/replies" 2>"$work/cg.err"
wait $!
sed -n 's/^==[0-9]*== *\(Collected.*\)/type_edit callgrind \1/p' "$work/cg.err"
echo "type_edit replies ok $(grep -c '"ok":true' "$work/replies") of $(wc -l <"$reqs")"
echo "type_edit replies sha256 $(sha256sum <"$work/replies" | cut -d' ' -f1)"
if [ -n "${IR_INCL:-}" ]; then
  callgrind_annotate --inclusive=yes "$work/cg.out" 2>/dev/null | sed 's/ \[.*//' \
    | grep -E "^ *[0-9,]+ .*($IR_INCL)" | sed 's/^ */type_edit incl /' || true
fi
sed -n 's/^==[0-9]*== *\(total heap usage.*\)/type_edit \1/p' "$work/mc.err"
