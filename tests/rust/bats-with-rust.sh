#!/bin/bash
# tests/rust/bats-with-rust.sh — the unit suites (tests/unit) against the Rust ca and agent.
#
# Usage: CA_BIN=<ca built with --features test-backend> bash tests/rust/bats-with-rust.sh [suite.bats...]
#
# A test build calls the suites' fake ssh (CA_SSH_TEST_BACKEND) and their fake curl
# (CA_HTTP_TEST_BACKEND); the fake nodes run the Rust agent from CA_AGENT_RUST (default: next to
# CA_BIN). See tests/unit/helpers.bash.
#
# Every test must pass.
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
[[ -n "${CA_BIN:-}" && -x "${CA_BIN:-}" ]] || { echo "set CA_BIN to a test build of the Rust ca" >&2; exit 64; }
export CA_BIN
# the node agent a test build bundles (release builds carry it inside), and the one on the fake nodes
export CA_AGENT_DIR="${CA_AGENT_DIR:-$(dirname "$CA_BIN")}"
export CA_AGENT_RUST="${CA_AGENT_RUST:-$CA_AGENT_DIR}"


if (( $# )); then
  suites=("$@")
else
  # get.bats tests the installer (get.sh), not ca
  suites=()
  for f in "$ROOT"/tests/unit/*.bats; do
    [[ "$f" == */get.bats ]] || suites+=("tests/unit/${f##*/}")
  done
fi

out="$(mktemp -d)"
trap 'rm -rf "$out"' EXIT
pids=()
for s in "${suites[@]}"; do
  # a real interactive zsh is timing-sensitive: it runs alone, after the others
  [[ "$s" == */completion.bats ]] && continue
  ( cd "$ROOT" && timeout 1800 bats "$s" > "$out/$(basename "$s").tap" 2>&1 ) &
  pids+=($!)
done
for p in "${pids[@]}"; do wait "$p" || true; done
for s in "${suites[@]}"; do
  [[ "$s" == */completion.bats ]] && ( cd "$ROOT" && timeout 1800 bats "$s" > "$out/$(basename "$s").tap" 2>&1 )
done

fail=0 total=0 passed=0
for s in "${suites[@]}"; do
  b="$(basename "$s")" tap="$out/$(basename "$s").tap"
  n_ok="$(grep -c '^ok ' "$tap" || true)" n_bad="$(grep -c '^not ok ' "$tap" || true)"
  total=$((total + n_ok + n_bad)) passed=$((passed + n_ok))
  plan="$(sed -n 's/^1\.\.\([0-9]*\)$/\1/p' "$tap" | head -1)"
  if [[ -z "$plan" || $((n_ok + n_bad)) -ne "${plan:-0}" ]]; then
    echo "FAIL  $b: ran $((n_ok + n_bad)) of ${plan:-?} tests"; tail -20 "$tap" | sed 's/^/      /'; fail=1
  fi
  while IFS= read -r line; do
    echo "FAIL  $b: ${line#not ok * }"
    awk -v l="$line" 'f && /^(not )?ok /{exit} f{print "      " $0} $0 == l {f=1}' "$tap"
    fail=1
  done < <(grep '^not ok ' "$tap")
done

echo "== $passed of $total passed =="
exit "$fail"
