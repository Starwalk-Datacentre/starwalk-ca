#!/bin/bash
# tests/rust/bats-with-rust.sh — the 1.2.x control plane's own unit suites (tests/unit),
# run against the Rust ca.
#
# Usage: CA_BIN=<ca built with --features test-backend> bash tests/rust/bats-with-rust.sh [suite.bats...]
#
# A test build hands the commands it does not have yet to the Bash ca (CA_FALLBACK),
# calls the suites' fake ssh as lib/ssh.sh calls ssh (CA_SSH_TEST_BACKEND) and their
# fake curl as lib/notify.sh calls curl (CA_HTTP_TEST_BACKEND); see tests/unit/helpers.bash.
#
# Every test must pass, except the ones in KNOWN below, each with its reason. A known
# test that starts to pass fails the run as well: the list may only shrink.
# CA_AGENT_RUST=<dir> also puts the Rust agent on the fake nodes (as in the agent job).
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
[[ -n "${CA_BIN:-}" && -x "${CA_BIN:-}" ]] || { echo "set CA_BIN to a test build of the Rust ca" >&2; exit 64; }
export CA_BIN
# the node agent a test build bundles (release builds carry it inside)
export CA_AGENT_DIR="${CA_AGENT_DIR:-$(dirname "$CA_BIN")}"

# suite|test name|why it differs
KNOWN=(
  "backup.bats|backup writes an encrypted archive (no plaintext inside)|2.0 writes v2 backups (docs/rust/contract.md); --format legacy writes 1.2's"
  "commands.bats|version and help|the version is 2.x"
  "operations.bats|node upgrade records an agent that was updated by hand|2.0 nodes run the 2.0 agent release (<ca version>+<hash>); the test computes 1.x's"
  "update.bats|update --check reports a newer release and changes nothing|the test's \$CUR is 1.2's lib/core.sh version; the running ca reports its own (2.0.x)"
  "update.bats|update --check: up to date, ahead of the newest release, and the API when there is no redirect|same \$CUR-vs-own-VERSION mismatch"
  "update.bats|update of a .deb install: the release's package, verified, installed with apt-get|same \$CUR-vs-own-VERSION mismatch"
  "update.bats|update of an .rpm install uses dnf; --force reinstalls the current release|same \$CUR-vs-own-VERSION mismatch"
  "update.bats|package installs: no rollback, no --file, and no going back to a release from before the rename|same \$CUR-vs-own-VERSION mismatch"
  "update.bats|upgrade without a version offers the newest release and installs it only after a yes|same \$CUR-vs-own-VERSION mismatch"
)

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
  ( cd "$ROOT" && timeout 1800 bats "$s" > "$out/$(basename "$s").tap" 2>&1 ) &
  pids+=($!)
done
for p in "${pids[@]}"; do wait "$p" || true; done

fail=0 total=0 passed=0
known_hit=()
for s in "${suites[@]}"; do
  b="$(basename "$s")" tap="$out/$(basename "$s").tap"
  n_ok="$(grep -c '^ok ' "$tap" || true)" n_bad="$(grep -c '^not ok ' "$tap" || true)"
  total=$((total + n_ok + n_bad)) passed=$((passed + n_ok))
  plan="$(sed -n 's/^1\.\.\([0-9]*\)$/\1/p' "$tap" | head -1)"
  if [[ -z "$plan" || $((n_ok + n_bad)) -ne "${plan:-0}" ]]; then
    echo "FAIL  $b: ran $((n_ok + n_bad)) of ${plan:-?} tests"; tail -20 "$tap" | sed 's/^/      /'; fail=1
  fi
  while IFS= read -r line; do
    name="$(sed -E 's/^not ok [0-9]+ //' <<< "$line")"
    why=""
    for k in "${KNOWN[@]}"; do
      [[ "$k" == "$b|$name|"* ]] && why="${k##*|}"
    done
    if [[ -n "$why" ]]; then
      echo "known $b: $name — $why"; known_hit+=("$b|$name")
    else
      echo "FAIL  $b: $name"
      awk -v l="$line" 'f && /^(not )?ok /{exit} f{print "      " $0} $0 == l {f=1}' "$tap"
      fail=1
    fi
  done < <(grep '^not ok ' "$tap")
done

# a known failure that no longer fails: take it off the list
for k in "${KNOWN[@]}"; do
  key="${k%|*}" suite="${k%%|*}"
  printf '%s\n' "${suites[@]}" | grep -q "/$suite\$\|^$suite\$" || continue
  printf '%s\n' "${known_hit[@]+"${known_hit[@]}"}" | grep -qxF "$key" \
    || { echo "FAIL  now passes, remove it from KNOWN: $key"; fail=1; }
done

echo "== $passed of $total passed, ${#known_hit[@]} known differences =="
exit "$fail"
