#!/bin/bash
# tests/rust/budgets.sh <dir with ca and ca-link> [<dir with the agents>] — fail when a binary grows
# past its budget or starts slowly (docs/rust/contract.md, "Lightness targets").
# The binaries must also be fully static: no interpreter, no shared libraries.

set -euo pipefail
dir="${1:?usage: budgets.sh <dir with ca> [<dir with ca-agent, ca-agent-priv>]}"
# the agents are built with the release-agent profile (Cargo.toml)
agents="${2:-$dir}"
fail=0

check_size() {   # <dir> <binary> <budget in bytes>
  local f="$1/$2" size
  shift
  size="$(stat -c %s "$f")"
  if (( size > $2 )); then
    echo "[✗] $1: $size bytes, budget $2"; fail=1
  else
    echo "[✓] $1: $size bytes (budget $2)"
  fi
  if readelf -lW "$f" | grep -q 'INTERP' || readelf -dW "$f" | grep -q 'NEEDED'; then
    echo "[✗] $1 is not static (it needs a loader or shared libraries)"; fail=1
  fi
}

check_size "$dir"    ca            $((15 * 1024 * 1024))
check_size "$dir"    ca-link       $((4 * 1024 * 1024))
check_size "$agents" ca-agent      $((3 * 1024 * 1024))
check_size "$agents" ca-agent-priv $((3 * 1024 * 1024))

# start-up: best of 20 runs of `ca version`, in milliseconds
best=999999
for _ in $(seq 20); do
  t0="$(date +%s%N)"; "$dir/ca" version >/dev/null; t1="$(date +%s%N)"
  ms=$(( (t1 - t0) / 1000000 ))
  (( ms < best )) && best=$ms
done
if (( best > 10 )); then echo "[✗] ca version takes ${best} ms (budget 10)"; fail=1
else echo "[✓] ca version: ${best} ms (budget 10)"; fi

exit "$fail"
