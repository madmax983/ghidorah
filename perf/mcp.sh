#!/bin/sh
# Deterministic counters for an agent session on the MCP server, the entry point of an agent.
# The script sends the calls of a `perf/<session>.jsonl` file as `tools/call` requests to
# `ghidorah mcp`. It waits for each reply before the next request, as an agent does.
# Prints callgrind Ir, the reply count, the reply hash and memcheck heap counts. No clock.
# The project exists before the measured run (warm), so the run reads the snapshot.
# Set MCP_CONTENT to `both` (the default), `structured` or `text` to select the content mode.
# Set IR_INCL to a grep pattern to also print the inclusive Ir of the functions that match it.
# Usage: cargo build --release -p ghidorah && [IR_INCL='content::'] perf/mcp.sh [session ..]
# The default sessions are `disasm`, `func_get`, `func_list` and `search`. They run at the same time.
set -eu
root=$(cd "$(dirname "$0")/.." && pwd)
bin="$root/target/release/ghidorah"
fix="$root/fixtures/bin"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$work"
init='{"jsonrpc":"2.0","id":"init","method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"perf","version":"1"}}}'
drive() { # request file, reply file, data directory, then the command prefix
  reqs=$1; replies=$2; data=$3; shift 3
  rm -f "$replies.in" "$replies.out"
  mkfifo "$replies.in" "$replies.out"
  XDG_DATA_HOME="$data" "$@" "$bin" mcp --root "$fix" --content "${MCP_CONTENT:-both}" \
    <"$replies.in" >"$replies.out" 2>"$replies.err" &
  exec 3>"$replies.in" 4<"$replies.out"
  while IFS= read -r line; do
    printf '%s\n' "$line" >&3
    case $line in *'"id":'*) IFS= read -r reply <&4 && printf '%s\n' "$reply" ;; esac
  done <"$reqs" >"$replies"
  exec 3>&- 4<&-
  wait $! || true
}
session() { # session name
  name=$1; dir="$work/$name"
  mkdir "$dir"
  # One spelling for all files: no space after `:` and `,`, and the member `id` first.
  sed -e 's/": /":/g; s/, "/,"/g' -e 's/^{\(.*\),"id":\([0-9]*\)}$/{"id":\2,\1}/' \
    "$root/perf/$name.jsonl" >"$dir/calls"
  {
    printf '%s\n' "$init" '{"jsonrpc":"2.0","method":"notifications/initialized"}'
    sed 's/^{"id":\([0-9]*\),"tool":\("[a-z_]*"\),"args":\(.*\)}$/{"jsonrpc":"2.0","id":\1,"method":"tools\/call","params":{"name":\2,"arguments":\3}}/' \
      "$dir/calls"
  } >"$dir/reqs"
  load=$(sed -n 's/.*"tool":"binary_load","args":\({[^}]*}\).*/\1/p' "$dir/calls")
  XDG_DATA_HOME="$dir/cg" "$bin" call binary_load "$load" --root "$fix" >/dev/null
  cp -R "$dir/cg" "$dir/mc"
  drive "$dir/reqs" "$dir/replies" "$dir/cg" \
    valgrind --tool=callgrind --callgrind-out-file="$dir/cg.out" &
  drive "$dir/reqs" "$dir/replies.mc" "$dir/mc" valgrind --tool=memcheck &
  wait
  {
    sed -n 's/^==[0-9]*== *\(Collected.*\)/callgrind \1/p' "$dir/replies.err"
    echo "replies ok $(grep -c '"isError":false' "$dir/replies") of $(grep -c '"id":' "$dir/calls")"
    echo "replies sha256 $(sha256sum <"$dir/replies" | cut -d' ' -f1)"
    if [ -n "${IR_INCL:-}" ]; then
      callgrind_annotate --inclusive=yes "$dir/cg.out" 2>/dev/null | sed 's/ \[.*//' \
        | grep -E "^ *[0-9,]+ .*($IR_INCL)" | sed 's/^ */incl /' || true
    fi
    sed -n 's/^==[0-9]*== *\(total heap usage.*\)/\1/p' "$dir/replies.mc.err"
  } | sed "s/^/mcp $name /" >"$dir/report"
}
[ $# -gt 0 ] || set -- disasm func_get func_list search
for name in "$@"; do session "$name" & done
wait
for name in "$@"; do cat "$work/$name/report"; done
