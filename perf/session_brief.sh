#!/bin/sh
# Deterministic counters for a long project that many short agent contexts share.
# `perf/session_brief.jsonl` opens `large.gcc-O2.stripped`, then sends 41 rounds.
# A round is 16 `symbol_rename` calls, one finding and one `session_brief`. The last round has 9
# renames. The renames cover the 649 functions that an agent can rename.
# The project exists before the measured run (warm), so the run reads the snapshot. No clock.
# Prints callgrind Ir and memcheck heap counts. The two runs go at the same time.
# Set IR_INCL to a grep pattern to also print the inclusive Ir of the functions that match it.
# Usage: cargo build --release -p ghidorah && [IR_INCL='Facts>::gather$'] perf/session_brief.sh
set -eu
root=$(cd "$(dirname "$0")/.." && pwd)
bin="$root/target/release/ghidorah"
fix="$root/fixtures/bin"
reqs="$root/perf/session_brief.jsonl"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$work"
XDG_DATA_HOME="$work/cg" "$bin" call binary_load '{"path":"large.gcc-O2.stripped"}' \
  --root "$fix" >/dev/null
# Each run changes the project, so each run has its own copy of the warm project.
cp -r "$work/cg" "$work/mc"
XDG_DATA_HOME="$work/mc" valgrind --tool=memcheck "$bin" jsonl --root "$fix" \
  <"$reqs" 2>"$work/mc.err" >/dev/null &
XDG_DATA_HOME="$work/cg" valgrind --tool=callgrind --callgrind-out-file="$work/cg.out" \
  "$bin" jsonl --root "$fix" <"$reqs" 2>"$work/cg.err" >"$work/replies"
wait $!
grep 'Collected' "$work/cg.err" | sed 's/^==[0-9]*== */session_brief callgrind /'
echo "session_brief replies ok $(grep -c '"ok":true' "$work/replies") of $(wc -l <"$reqs")"
echo "session_brief replies sha256 $(sha256sum <"$work/replies" | cut -d' ' -f1)"
if [ -n "${IR_INCL:-}" ]; then
  callgrind_annotate --inclusive=yes "$work/cg.out" 2>/dev/null | sed 's/ \[.*//' \
    | grep -E "^ *[0-9,]+ .*($IR_INCL)" | sed 's/^ */session_brief incl /' || true
fi
grep 'total heap usage' "$work/mc.err" | sed 's/^==[0-9]*== */session_brief /'
