#!/bin/bash
# tests/rust/backup-vs-bash.sh — `ca backup` / `ca restore` of the Bash ca (1.2.2) and
# of another ca (the Rust one), on this host:
#
#   - side by side, from the same snapshot: what they print, exit codes, the files a
#     restore leaves (mode, owner, contents) — for good archives and for every refusal
#   - across versions: the Rust ca restores 1.2.2's backups; 1.2.2 restores the Rust
#     ca's `--format legacy` backups, and refuses its v2 ones cleanly
#   - v2 backups: a changed byte, a wrong passphrase are refused
#   - hostile archives (a path with .., an absolute path, a symlink, a file not in
#     SHA256SUMS) are refused by the Rust ca before anything is written
#
#   CA_BIN=<rust ca> bash tests/rust/backup-vs-bash.sh
#
# DESTRUCTIVE: replaces /etc/ca and /var/lib/ca. Run it only in the golden lab's cp
# container (or a throwaway machine) with the Bash ca installed.

set -uo pipefail
[[ -n "${CA_BIN:-}" ]] || { echo "set CA_BIN to the ca to compare" >&2; exit 64; }
[[ $EUID -eq 0 ]] || { echo "run as root (in the lab's cp container)" >&2; exit 64; }
command -v ca >/dev/null || { echo "the Bash ca is not installed" >&2; exit 3; }
CODE="$(dirname "$(readlink -f "$(command -v ca)")")"
install -m 0755 "$CA_BIN" "$CODE/ca-under-test"
OTHER="$CODE/ca-under-test"
W="$(mktemp -d)"; S="$W/snap"
umask 022

pass=0 fail=0
ok()  { echo "[✓] $*"; pass=$((pass + 1)); }
bad() { echo "[✗] $*"; fail=$((fail + 1)); }
check()   { local l="$1"; shift; if "$@" > "$W/out" 2>&1; then ok "$l"; else bad "$l: $(tail -3 "$W/out" | tr '\n' ' ')"; fi; }
refused() { local l="$1"; shift; if "$@" > "$W/out" 2>&1; then bad "$l: accepted"; else ok "$l ($(tail -1 "$W/out"))"; fi; }

printf 'backup passphrase 1\n' > "$W/bp"; printf 'wrong passphrase 2\n' > "$W/wrong"; printf 'short\n' > "$W/short"
printf 'correct horse battery\n' > "$W/cap"
chmod 600 "$W"/*

# ── a CA with something in it: made by 1.2.2, a node registered by hand ──
had_ca=false; [[ -f /etc/ca/ca.conf ]] && had_ca=true
if $had_ca; then mkdir -p "$W/orig" && cp -a /etc/ca "$W/orig/etc" && cp -a /var/lib/ca "$W/orig/var"; fi
rm -rf /etc/ca /var/lib/ca /run/ca
ca init --name "Golden CA" --dns ca.golden.test --passphrase-file "$W/cap" --yes >/dev/null 2>&1 || { echo "ca init failed" >&2; exit 1; }
CA_HA_BYPASS=1 ca service add web --reload "systemctl reload nginx" >/dev/null 2>&1 || true
jq '.nodes += [{"name":"node1","ip":"172.30.0.11","port":22,"user":"ca-agent","added":"2026-01-01T00:00:00Z"}]' \
  /var/lib/ca/registry.json > "$W/r" && cat "$W/r" > /var/lib/ca/registry.json
mkdir -p /var/lib/ca/ssh && printf 'k\n' > /var/lib/ca/ssh/node1 && chmod 600 /var/lib/ca/ssh/node1 && chown -R ca:ca /var/lib/ca/ssh
mkdir -p "$S" && cp -a /etc/ca "$S/etc" && cp -a /var/lib/ca "$S/var"
snap() { rm -rf /etc/ca /var/lib/ca /var/lib/ca.pre-restore-* /etc/ca.pre-restore-* /root/b; cp -a "$S/etc" /etc/ca; cp -a "$S/var" /var/lib/ca; mkdir -p /root/b; }
empty() { rm -rf /etc/ca /var/lib/ca /var/lib/ca.pre-restore-* /etc/ca.pre-restore-* /run/ca; mkdir -p /root/b; }
finish() {
  rm -rf /etc/ca /var/lib/ca /var/lib/ca.pre-restore-* /etc/ca.pre-restore-* /root/b
  if $had_ca; then cp -a "$W/orig/etc" /etc/ca; cp -a "$W/orig/var" /var/lib/ca; fi
  rm -rf "$W"
}
trap finish EXIT

ca backup --output "$W/bash.bak" --passphrase-file "$W/bp" >/dev/null 2>&1 || { echo "1.2.2's backup failed" >&2; exit 1; }
"$OTHER" backup --output "$W/rust-legacy.bak" --format legacy --passphrase-file "$W/bp" >/dev/null 2>&1
"$OTHER" backup --output "$W/rust-v2.bak" --passphrase-file "$W/bp" >/dev/null 2>&1

# what a restore leaves
after() {
  echo "## tree"
  find /etc/ca /var/lib/ca /run/ca -printf '%p %m %u:%g %y\n' 2>/dev/null | sort
  find / -maxdepth 3 -name '*.pre-restore-*' 2>/dev/null | sed -E 's/[0-9]{8}T[0-9]{6}Z/<TS>/' | sort
  echo "## conf"; cat /etc/ca/ca.conf 2>/dev/null
  echo "## files"
  for f in $(find /var/lib/ca -type f 2>/dev/null | sort); do
    case "$f" in */audit.jsonl) continue ;; esac
    echo "$f $(sha256sum < "$f" | cut -c1-16)"
  done
}
norm() {
  sed -E -e 's/created [0-9TZ:-]+/created <TS>/' -e 's/"created": "[^"]*"/"created": "<TS>"/' \
         -e 's/pre-restore-[0-9]{8}T[0-9]{6}Z/pre-restore-<TS>/g' -e 's/\(([0-9.]+[KMG]?), encrypted\)/(<SIZE>, encrypted)/' \
         -e 's/ca (1\.2\.2|2\.0\.0-dev) ·/ca <V> ·/' -e 's/"ca_version": "[^"]*"/"ca_version": "<V>"/'
}
# run <label> <setup: snap|empty> <ca arguments...>
run() {
  local label="$1" setup="$2"; shift 2
  local a b
  "$setup"; a="$(NO_COLOR=1 ca "$@" 2>&1 < /dev/null; echo "[exit $?]"; after)"
  "$setup"; b="$(NO_COLOR=1 "$OTHER" "$@" 2>&1 < /dev/null; echo "[exit $?]"; after)"
  a="$(norm <<< "$a")"; b="$(norm <<< "$b")"
  if [[ "$a" == "$b" ]]; then ok "$label"
  else bad "$label: ca $*"; diff <(echo "$a") <(echo "$b") | head -30; fi
}

# a 1.2.x-format archive made from a directory, for the refusals
mk() {  # <stage dir> <out> [tar flags...]
  local d="$1" out="$2"; shift 2
  (cd "$d" && tar "$@" -czf - . | openssl enc -aes-256-cbc -pbkdf2 -iter 600000 -salt -pass "file:$W/bp" -out "$out")
}
unpack() {  # <archive> <dir>
  rm -rf "$2"; mkdir -p "$2"
  openssl enc -d -aes-256-cbc -pbkdf2 -iter 600000 -pass "file:$W/bp" -in "$1" | tar -C "$2" -xzf -
}
resum() { (cd "$1" && find . -type f ! -name SHA256SUMS -print0 | sort -z | xargs -0 sha256sum > SHA256SUMS); }

unpack "$W/bash.bak" "$W/x"; echo '{"tampered":1}' > "$W/x/state/registry.json"; mk "$W/x" "$W/badsum.bak"
unpack "$W/bash.bak" "$W/x"; sed -i 's/"format": 1/"format": 9/' "$W/x/meta.json"; resum "$W/x"; mk "$W/x" "$W/fmt9.bak"
unpack "$W/bash.bak" "$W/x"; sed -i 's/"layout": "fhs"/"layout": "single"/' "$W/x/meta.json"; resum "$W/x"; mk "$W/x" "$W/single.bak"
unpack "$W/bash.bak" "$W/x"; rm "$W/x/meta.json"; mk "$W/x" "$W/nometa.bak"
unpack "$W/bash.bak" "$W/x"; printf 'other passphrase\n' > "$W/x/secrets/ca-pass"; resum "$W/x"; mk "$W/x" "$W/wrongkey.bak"
unpack "$W/bash.bak" "$W/x"; rm "$W/x/state/keys/root_ca_key.enc"; resum "$W/x"; mk "$W/x" "$W/nokey.bak"
printf 'not a backup at all\n' > "$W/junk.bak"

echo "--- backup, side by side"
run bk-noout snap backup; run bk-exists snap backup --output "$W/bash.bak" --passphrase-file "$W/bp"
run bk-short snap backup --output /root/b/x.bak --passphrase-file "$W/short"
run bk-nopassfile snap backup --output /root/b/x.bak --passphrase-file "$W/nope"
run bk-noterm snap backup --output /root/b/x.bak
run bk-json-stdout snap backup --output - --passphrase-file "$W/bp" --json
run bk-noca empty backup --output /root/b/x.bak --passphrase-file "$W/bp"
run bk-ok snap backup --output /root/b/x.bak --passphrase-file "$W/bp"
run bk-json snap backup --output /root/b/x.bak --passphrase-file "$W/bp" --json
run bk-q snap backup --output /root/b/x.bak --passphrase-file "$W/bp" -q

echo "--- restore, side by side (1.2.2's archive)"
run rs-verify snap restore --input "$W/bash.bak" --passphrase-file "$W/bp" --verify-only
run rs-verify-json snap restore --input "$W/bash.bak" --passphrase-file "$W/bp" --verify-only --json
run rs-exists snap restore --input "$W/bash.bak" --passphrase-file "$W/bp" --yes
run rs-force snap restore --input "$W/bash.bak" --passphrase-file "$W/bp" --force --yes
run rs-force-json snap restore --input "$W/bash.bak" --passphrase-file "$W/bp" --force --yes --json
run rs-empty empty restore --input "$W/bash.bak" --passphrase-file "$W/bp" --yes
run rs-noconfirm empty restore --input "$W/bash.bak" --passphrase-file "$W/bp"
run rs-noinput snap restore --input "$W/nope.bak" --passphrase-file "$W/bp"
run rs-wrongpass snap restore --input "$W/bash.bak" --passphrase-file "$W/wrong" --verify-only
run rs-junk snap restore --input "$W/junk.bak" --passphrase-file "$W/bp" --verify-only
run rs-badsum snap restore --input "$W/badsum.bak" --passphrase-file "$W/bp" --verify-only
run rs-fmt9 snap restore --input "$W/fmt9.bak" --passphrase-file "$W/bp" --verify-only
run rs-layout snap restore --input "$W/single.bak" --passphrase-file "$W/bp" --verify-only
run rs-nometa snap restore --input "$W/nometa.bak" --passphrase-file "$W/bp" --verify-only
run rs-wrongkey snap restore --input "$W/wrongkey.bak" --passphrase-file "$W/bp" --verify-only
run rs-nokey snap restore --input "$W/nokey.bak" --passphrase-file "$W/bp" --verify-only
run rs-legacy-from-rust empty restore --input "$W/rust-legacy.bak" --passphrase-file "$W/bp" --yes

echo "--- across versions"
check "1.2.2 verifies the Rust ca's --format legacy backup" ca restore --input "$W/rust-legacy.bak" --passphrase-file "$W/bp" --verify-only
empty; check "1.2.2 restores it" ca restore --input "$W/rust-legacy.bak" --passphrase-file "$W/bp" --yes
check "and 1.2.2's ca pki use-intermediate opens the restored keys" ca pki use-intermediate --yes
check "the restored registry is the original" bash -c "diff <(jq -S . $S/var/registry.json) <(jq -S . /var/lib/ca/registry.json)"
empty; check "the Rust ca restores 1.2.2's backup" "$OTHER" restore --input "$W/bash.bak" --passphrase-file "$W/bp" --yes
check "and 1.2.2 works on what it restored" ca pki use-intermediate --yes
check "keys and node keys came back byte for byte" bash -c \
  "cmp $S/var/keys/root_ca_key.enc /var/lib/ca/keys/root_ca_key.enc && cmp $S/var/ssh/node1 /var/lib/ca/ssh/node1 && cmp $S/var/pki/secrets/intermediate_ca_key /var/lib/ca/pki/secrets/intermediate_ca_key"
empty; check "the Rust ca restores its own v2 backup" "$OTHER" restore --input "$W/rust-v2.bak" --passphrase-file "$W/bp" --yes
check "a v2 backup starts with its magic, not openssl's" bash -c "[ \"\$(head -c 8 $W/rust-v2.bak)\" = SWCABAK2 ]"
check "the backup file is 0600" bash -c "[ \"\$(stat -c %a $W/rust-v2.bak)\" = 600 ]"
snap; refused "1.2.2 refuses a v2 backup (it cannot read it)" ca restore --input "$W/rust-v2.bak" --passphrase-file "$W/bp" --verify-only
refused "a v2 backup with a wrong passphrase" "$OTHER" restore --input "$W/rust-v2.bak" --passphrase-file "$W/wrong" --verify-only
for off in 0 12 40 200 -1; do
  cp "$W/rust-v2.bak" "$W/t.bak"; size=$(stat -c %s "$W/t.bak"); at=$(( off < 0 ? size + off : off ))
  printf "\\x$(printf %02x $(( ( $(od -An -tu1 -j "$at" -N1 "$W/t.bak") ^ 1 ) )))" | dd of="$W/t.bak" bs=1 seek="$at" conv=notrunc status=none
  refused "a v2 backup with byte $at changed" "$OTHER" restore --input "$W/t.bak" --passphrase-file "$W/bp" --verify-only
done
check "--format legacy, from stdout to a file, restores from stdin" bash -c \
  "$OTHER backup --output - --format legacy --passphrase-file $W/bp > $W/s.bak && $OTHER restore --input - --passphrase-file $W/bp --verify-only < $W/s.bak"
refused "--format bogus" "$OTHER" backup --output /root/b/y.bak --format bogus --passphrase-file "$W/bp"
# root key taken offline: 1.2.2 cannot restore such a backup; 2.0 checks the intermediate key instead
snap; mkdir -p /root/off; "$OTHER" pki root export --output /root/off/k.enc --remove --yes >/dev/null 2>&1
"$OTHER" backup --output "$W/offline.bak" --passphrase-file "$W/bp" >/dev/null 2>&1
check "a CA whose root key is offline backs up and restores (1.2.2 could not)" "$OTHER" restore --input "$W/offline.bak" --passphrase-file "$W/bp" --verify-only
rm -rf /root/off

echo "--- hostile archives: refused, nothing written"
mkdir -p "$W/h1/sub" && unpack "$W/bash.bak" "$W/h1/sub"
hostile() {  # <label> <archive>
  snap; local before after
  before="$(after)"
  refused "$1" "$OTHER" restore --input "$2" --passphrase-file "$W/bp" --force --yes
  after="$(after)"
  [[ "$before" == "$after" ]] && ok "$1: nothing changed on disk" || bad "$1: files changed"
}
unpack "$W/bash.bak" "$W/x"; ln -s /etc/shadow "$W/x/state/evil"; resum "$W/x"; mk "$W/x" "$W/symlink.bak"
hostile "a symlink in the archive" "$W/symlink.bak"
unpack "$W/bash.bak" "$W/x"; (cd "$W/x" && tar -czf - . --transform 's,^\./state/registry.json,../../../tmp/evil,' -P) \
  | openssl enc -aes-256-cbc -pbkdf2 -iter 600000 -salt -pass "file:$W/bp" -out "$W/dotdot.bak"
hostile "a path with .." "$W/dotdot.bak"
unpack "$W/bash.bak" "$W/x"; (cd "$W/x" && tar -czf - . --transform 's,^\./state/known_hosts,/tmp/evil-abs,' -P) \
  | openssl enc -aes-256-cbc -pbkdf2 -iter 600000 -salt -pass "file:$W/bp" -out "$W/abs.bak"
hostile "an absolute path" "$W/abs.bak"
unpack "$W/bash.bak" "$W/x"; printf 'extra\n' > "$W/x/state/unlisted"; mk "$W/x" "$W/unlisted.bak"
hostile "a file SHA256SUMS does not list" "$W/unlisted.bak"
hostile "a file with the wrong checksum" "$W/badsum.bak"
[[ ! -e /tmp/evil && ! -e /tmp/evil-abs ]] && ok "nothing was written outside the CA's directories" || bad "a file escaped"

echo "pass=$pass fail=$fail"
(( fail == 0 ))
