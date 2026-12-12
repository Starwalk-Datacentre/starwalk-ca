#!/bin/bash
# tests/golden/capture.sh — record what `ca` prints, as the compatibility contract
# for the Rust rewrite (docs/rust/contract.md).
#
#   bash tests/golden/capture.sh                 # rewrite tests/golden/expected/
#   bash tests/golden/capture.sh --check         # compare instead; exit 1 on a difference
#   CA_BIN=/usr/local/bin/ca-rs bash tests/golden/capture.sh --check
#                                                # the same captures from another binary
#   ONLY='help|version|err-' ...                 # compare only recordings whose name matches
#   KEEP_LAB=1 ...; REUSE_LAB=1 ...              # leave the lab up; use the one left up
#
# The scenario (a CA, two enrolled nodes, a cert, a route, one renewal) is always
# built with the Bash ca in the docker lab (tests/lab). Only the captured commands run
# through CA_BIN. Each capture records stdout, stderr and the exit code, normalized
# by normalize.sh so time, keys and serials don't differ between runs.
# Needs docker and Linux; KEEP_LAB=1 leaves the containers up.

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
HERE="$ROOT/tests/golden"
EXPECTED="$HERE/expected"
CHECK=false
[[ "${1:-}" == --check ]] && CHECK=true
CA_BIN="${CA_BIN:-ca}"

dc() { docker compose -p cagolden -f "$ROOT/tests/lab/docker-compose.yml" "$@"; }
on() { local svc="$1"; shift; dc exec -T "$svc" bash -c "$*"; }
cpca() { dc exec -T cp ca "$@"; }

cleanup() { [[ -n "${KEEP_LAB:-}" ]] || dc down -v --remove-orphans >/dev/null 2>&1 || true; }
trap cleanup EXIT

enroll() {   # <service> <ip> [ca node add flags...]
  local svc="$1" ip="$2"; shift 2
  local out user pass
  out="$(on "$svc" 'bash /src/node/install.sh' 2>&1)" || { echo "$out" >&2; return 1; }
  user="$(grep -o 'bootstrap-[0-9a-f]\{8\}' <<< "$out" | head -1)"
  pass="$(sed -n "s/.*printf '%s\\\\n' '\([^']*\)' > \/root\/bootstrap.pass.*/\1/p" <<< "$out")"
  [[ -n "$user" && -n "$pass" ]] || { echo "could not parse the node installer's output" >&2; return 1; }
  dc exec -T cp bash -c "umask 077; cat > /root/$svc.pass" <<< "$pass"
  cpca node add "$svc" --ip "$ip" --port 2222 --user "$user" --pass-file "/root/$svc.pass" "$@" >/dev/null
}

# ── the scenario ──────────────────────────────────────────────────────────────
if [[ -n "${REUSE_LAB:-}" && -n "$(dc ps -q cp 2>/dev/null)" ]]; then
  echo "[*] Reusing the running lab"
  KEEP_LAB=1
else
echo "[*] Starting the lab (cp, node1, node2)"
dc down -v --remove-orphans >/dev/null 2>&1 || true
dc up -d --build cp node1 node2 >/dev/null 2>&1
sleep 2
on cp 'cd /src && bash install.sh >/dev/null \
       && umask 077 && head -c 24 /dev/urandom | od -An -tx1 | tr -d " \n" > /root/.capass \
       && printf "name = \"Golden CA\"\ndns = ca.golden.test\npassphrase-file = /root/.capass\n" > /root/init.answers \
       && ca init --answers /root/init.answers --yes >/dev/null'
fp="$(on node1 'ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub' | awk '{print $2}')"
enroll node1 172.30.0.11 --host-key-fp "$fp"
enroll node2 172.30.0.12 --yes
for n in node1 node2; do cpca service add nginx --node "$n" -q; done
cpca cert add api-tls --node node2 --service nginx --type server --san api.golden.test --san 172.30.0.12 -q
cpca route add web --domain web.golden.test --outreach node1 --app node2 --app-ip 172.30.0.12 -q
cpca renew --all -q >/dev/null
on cp 'cp -a /var/lib/ca/audit.jsonl /root/audit.scenario'
echo "[✓] Scenario ready"
fi
# commands run against a reused lab are audited too: start from the scenario's own log
on cp '[ ! -f /root/audit.scenario ] || cp -a /root/audit.scenario /var/lib/ca/audit.jsonl'

if [[ "$CA_BIN" != ca ]]; then
  # next to the installed release, so paths under it (shipped templates) read the same
  # shellcheck disable=SC2016  # expanded in the container
  code_dir="$(on cp 'dirname "$(readlink -f "$(command -v ca)")"')"
  docker cp "$CA_BIN" "$(dc ps -q cp)":"$code_dir/ca-under-test"
  CA_BIN="$code_dir/ca-under-test"
fi

# ── the captures ──────────────────────────────────────────────────────────────
OUT="$(mktemp -d)"
n=0
capture() {   # <name> <ca arguments...>
  local name="$1"; shift
  n=$((n + 1))
  local base; base="$(printf '%03d' "$n")-$name"
  local rc=0
  dc exec -T -e NO_COLOR=1 -e COLUMNS=120 cp "$CA_BIN" "$@" > "$OUT/raw.out" 2> "$OUT/raw.err" < /dev/null || rc=$?
  {
    printf '$ ca %s\n' "$*"
    printf '[exit %s]\n' "$rc"
    echo '── stdout'
    bash "$HERE/normalize.sh" < "$OUT/raw.out"
    echo '── stderr'
    bash "$HERE/normalize.sh" < "$OUT/raw.err"
  } > "$OUT/$base.txt"
}

# help: every command path, from its declaration in commands/
capture help help
capture version version
capture no-args
while IFS= read -r path; do
  # shellcheck disable=SC2086
  capture "help-${path// /-}" $path --help
done < <({ grep -ho 'cli_begin "[^"$]*"' "$ROOT"/commands/*.sh | sed -E 's/^cli_begin "//; s/"$//'
           printf '%s\n' "route member add" "route member rm"; } | sort -u)

# read-only commands, plain and --json
for args in "list" "node ls" "node show node1" "cert ls" "cert show api-tls" \
            "route ls" "route show web" "template ls" "profile ls" "profile show default" \
            "status" "pki status" "trust show" "ha status" "audit"; do
  # shellcheck disable=SC2086
  capture "${args// /-}" $args
  # shellcheck disable=SC2086
  capture "${args// /-}-json" $args --json
done
capture template-show-nginx template show services nginx
capture metrics metrics
capture completion-bash completion bash
capture completion-zsh completion zsh
capture status-live status --live
capture doctor doctor

# usage errors
capture err-unknown-command frobnicate
capture err-unknown-verb node frobnicate
capture err-unknown-flag node ls --frobnicate
capture err-missing-arg node show
capture err-unknown-node node show nosuchnode
capture err-removed-verb add-node

# ── write or compare ──────────────────────────────────────────────────────────
if $CHECK; then
  rm -f "$OUT"/raw.*
  # another ca is held to 1.2.2's recordings, except where 2.0 changes on purpose
  # (expected-2.0/, each file listed in docs/rust/contract.md)
  mkdir -p "$OUT/expected"
  cp "$EXPECTED"/*.txt "$OUT/expected/"
  [[ "$CA_BIN" == ca ]] || cp "$HERE"/expected-2.0/*.txt "$OUT/expected/"
  if [[ -n "${ONLY:-}" ]]; then
    for f in "$OUT"/expected/*.txt "$OUT"/*.txt; do
      [[ "$(basename "$f")" =~ ${ONLY} ]] || rm -f "$OUT/$(basename "$f")" "$OUT/expected/$(basename "$f")"
    done
  fi
  compare_from="$OUT/expected"
  if diff -ru "$compare_from" "$OUT" --exclude expected > "$OUT/../golden.diff"; then
    echo "[✓] $(find "$compare_from" -name '*.txt' | wc -l) captures match tests/golden/expected/${ONLY:+ (only: $ONLY)}"
  else
    echo "[✗] differences (full diff: $OUT/../golden.diff):"
    head -80 "$OUT/../golden.diff"
    exit 1
  fi
else
  rm -rf "$EXPECTED"; mkdir -p "$EXPECTED"
  cp "$OUT"/[0-9]*.txt "$EXPECTED/"
  echo "[✓] Wrote $n captures to tests/golden/expected/"
fi
rm -rf "$OUT"
