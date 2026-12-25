#!/bin/sh
# Deterministic counters for an agent session that comments a binary and reads its coverage.
# `perf/survey.jsonl` opens `large.gcc-O2` and sends one full `binary_survey`. Then it sends
# 22 rounds. Each round comments 30 functions with one `comment_set` call. Then it reads the
# coverage and the worklist with `binary_survey { include: ["coverage", "notes"] }`.
# The project exists before the measured run (warm), so the run reads the snapshot. No clock.
# Prints callgrind Ir and memcheck heap counts.
# Set IR_INCL to a grep pattern to also print the inclusive Ir of the functions that match it.
# Usage: cargo build --release -p ghidorah && [IR_INCL='metrics::worklist$'] perf/survey.sh
set -eu
root=$(cd "$(dirname "$0")/.." && pwd)
bin="$root/target/release/ghidorah"
fix="$root/fixtures/bin"
reqs="$root/perf/survey.jsonl"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$work"
# Each tool gets its own project, because the session writes comments to the project.
for tool in callgrind memcheck; do
  XDG_DATA_HOME="$work/$tool" "$bin" call binary_load '{"path":"large.gcc-O2"}' \
    --root "$fix" >/dev/null
done
XDG_DATA_HOME="$work/memcheck" valgrind --tool=memcheck "$bin" jsonl --root "$fix" \
  <"$reqs" >/dev/null 2>"$work/memcheck.log" &
XDG_DATA_HOME="$work/callgrind" valgrind --tool=callgrind \
  --callgrind-out-file="$work/cg.out" "$bin" jsonl --root "$fix" \
  <"$reqs" 2>&1 >"$work/replies" | grep 'Collected' | sed 's/^==[0-9]*== *//' \
  | sed 's/^/survey callgrind /'
wait
grep 'total heap usage' "$work/memcheck.log" | sed 's/^==[0-9]*== *//' | sed 's/^/survey /'
echo "survey replies ok $(grep -c '"ok":true' "$work/replies") of $(wc -l <"$reqs")"
echo "survey replies sha256 $(sha256sum <"$work/replies" | cut -d' ' -f1)"
if [ -n "${IR_INCL:-}" ]; then
  callgrind_annotate --inclusive=yes "$work/cg.out" 2>/dev/null | sed 's/ \[.*//' \
    | grep -E "^ *[0-9,]+ .*($IR_INCL)" | sed 's/^ */survey incl /' || true
fi
