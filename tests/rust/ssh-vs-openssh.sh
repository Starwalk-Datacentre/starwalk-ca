#!/bin/bash
# tests/rust/ssh-vs-openssh.sh — the built-in SSH client (crates/ca-ssh, through its
# example `sshtool`) against OpenSSH as lib/ssh.sh runs it (the same options, through
# _ssh_guard, sshpass for passwords), on a throwaway sshd. For each case the stdout, the
# exit code, the last line of stderr (what 1.2.x shows an operator) and the known_hosts
# afterwards must match.
#
#   CA_SSHTOOL=<path to sshtool> bash tests/rust/ssh-vs-openssh.sh
#
# DESTRUCTIVE: run as root on a throwaway host. It starts an sshd on port 2299 and makes
# a user 'catest' (refusing if either exists), and removes both when done.

set -uo pipefail
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
TOOL="$(readlink -f "${CA_SSHTOOL:?CA_SSHTOOL=<path to the sshtool example>}")"
PORT=2299 U=catest

[[ "$(id -u)" == 0 ]] || { echo "ssh-vs-openssh: run as root (on a throwaway host)"; exit 2; }
id "$U" >/dev/null 2>&1 && { echo "ssh-vs-openssh: user $U exists — refusing"; exit 2; }
(exec 3<>/dev/tcp/127.0.0.1/$PORT) 2>/dev/null && { echo "ssh-vs-openssh: port $PORT in use"; exit 2; }
for c in ssh ssh-keygen ssh-keyscan sshpass scp timeout; do
  command -v "$c" >/dev/null || { echo "ssh-vs-openssh: needs $c"; exit 2; }
done
SSHD="$(command -v sshd || echo /usr/sbin/sshd)"

W="$(mktemp -d)"
chmod 755 "$W"
cleanup() {
  [[ -s "$W/sshd.pid" ]] && kill "$(cat "$W/sshd.pid")" 2>/dev/null
  [[ -s "$W/sshd2.pid" ]] && kill "$(cat "$W/sshd2.pid")" 2>/dev/null
  pkill -u "$U" 2>/dev/null; userdel -r "$U" 2>/dev/null
  rm -rf "$W"
  return 0
}
trap cleanup EXIT

# ── the server: three host keys, a user with a key and a password ───────────
mkdir -p "$W/hk" "$W/hk2"
for t in ed25519 ecdsa rsa; do
  ssh-keygen -q -t "$t" -N '' -f "$W/hk/host_$t" -C ''
  ssh-keygen -q -t "$t" -N '' -f "$W/hk2/host_$t" -C ''
done
useradd -m -s /bin/bash "$U"
printf '%s:%s\n' "$U" 'correct horse battery' | chpasswd
ssh-keygen -q -t ed25519 -N '' -f "$W/id_ed25519" -C ''
ssh-keygen -q -t rsa -b 3072 -N '' -f "$W/id_rsa" -C ''
ssh-keygen -q -t ecdsa -N '' -f "$W/id_ecdsa" -C ''
ssh-keygen -q -t ed25519 -N '' -f "$W/id_other" -C ''
install -d -m 700 -o "$U" -g "$U" "/home/$U/.ssh"
cat "$W/id_ed25519.pub" "$W/id_rsa.pub" "$W/id_ecdsa.pub" > "/home/$U/.ssh/authorized_keys"
chown "$U:$U" "/home/$U/.ssh/authorized_keys"; chmod 600 "/home/$U/.ssh/authorized_keys"
mkdir -p /run/sshd
sshd_conf() {   # <host key dir> <pid file>
  printf 'Port %s\nListenAddress 127.0.0.1\nPidFile %s\nPasswordAuthentication yes\nKbdInteractiveAuthentication no\nUsePAM no\nPermitRootLogin no\nAllowUsers %s\nStrictModes no\n' \
    "$PORT" "$2" "$U"
  for t in ed25519 ecdsa rsa; do echo "HostKey $1/host_$t"; done
}
sshd_conf "$W/hk" "$W/sshd.pid" > "$W/sshd_config"
sshd_conf "$W/hk2" "$W/sshd2.pid" > "$W/sshd2_config"
"$SSHD" -t -f "$W/sshd_config" || { echo "ssh-vs-openssh: sshd config does not validate"; exit 1; }
start_sshd() {   # <config>
  "$SSHD" -f "$1"
  local _
  for _ in 1 2 3 4 5 6 7 8 9 10; do (exec 3<>/dev/tcp/127.0.0.1/$PORT) 2>/dev/null && return 0; sleep 0.3; done
  echo "ssh-vs-openssh: sshd did not start"; exit 1
}
start_sshd "$W/sshd_config"
printf 'correct horse battery\n' > "$W/pass.good"; printf 'wrong\n' > "$W/pass.bad"
chmod 600 "$W"/pass.* "$W"/id_*

# ── the two clients ─────────────────────────────────────────────────────────
export CA_RUN_DIR="$W/run" CA_KNOWN_HOSTS
# shellcheck source=lib/ssh.sh
source "$REPO/lib/ssh.sh"
warn() { echo "$*" >&2; }

# openssh <strict> <auth: key file | pass:<file>> <port> <command...> — as lib/ssh.sh does
openssh() {
  local strict="$1" auth="$2" port="$3"; shift 3
  _ssh_prepare
  if [[ "$auth" == pass:* ]]; then
    SSHPASS="$(cat "${auth#pass:}")" _ssh_guard sshpass -e ssh "${SSH_SAFE_OPTS[@]}" \
      -o "UserKnownHostsFile=$CA_KNOWN_HOSTS" -o "GlobalKnownHostsFile=/dev/null" \
      -o "StrictHostKeyChecking=$strict" -o ConnectTimeout=10 -o BatchMode=no -o PubkeyAuthentication=no \
      -o PreferredAuthentications=password,keyboard-interactive -o NumberOfPasswordPrompts=1 \
      -o LogLevel=ERROR -p "$port" "$U@${HOST:-127.0.0.1}" "$@"
  else
    _ssh_opts "$strict" no
    _ssh_guard ssh -i "$auth" "${SSH_OPTS[@]}" -p "$port" "$U@${HOST:-127.0.0.1}" "$@"
  fi
}
rust() {
  local strict="$1" auth="$2" port="$3"; shift 3
  local a=(--key "$auth"); [[ "$auth" == pass:* ]] && a=(--pass-file "${auth#pass:}")
  "$TOOL" exec --strict "$strict" --known-hosts "$CA_KNOWN_HOSTS" "${a[@]}" -p "$port" "$U@${HOST:-127.0.0.1}" "$*"
}
openssh_scp() {   # <local> <remote>
  _ssh_prepare; _ssh_opts accept-new no
  _ssh_guard scp -O -q -i "$W/id_ed25519" "${SSH_OPTS[@]}" -P "$PORT" "$1" "$U@127.0.0.1:$2"
}
rust_scp() { "$TOOL" scp --known-hosts "$CA_KNOWN_HOSTS" --key "$W/id_ed25519" -p "$PORT" "$U@127.0.0.1" "$1" "$2"; }

# record <label> <client> <args...>: stdout, exit, last stderr line, known_hosts
record() {
  local label="$1" who="$2"; shift 2
  local out err rc
  out="$("$@" 2>"$W/err" < "${STDIN:-/dev/null}")"; rc=$?
  err="$(grep -v '^[[:space:]]*$' "$W/err" | tail -1)"
  printf '== %s\n[exit %s]\n%s\n[stderr] %s\n' "$label" "$rc" "$out" "$err"
  [[ -f "$CA_KNOWN_HOSTS" ]] && sed 's/^/[known] /' "$CA_KNOWN_HOSTS"
  : "$who"
}

fail=0 n=0
case_() {   # <label> <setup fn or -> <client args...>: run with each client from the same start
  local label="$1" setup="$2"; shift 2
  local who
  for who in openssh rust; do
    CA_KNOWN_HOSTS="$W/kh-$who"
    rm -f "$CA_KNOWN_HOSTS"
    [[ "$setup" == - ]] || "$setup"
    record "$label" "$who" "$who" "$@" > "$W/$who.txt"
  done
  n=$((n + 1))
  [[ -n "${KEEP:-}" ]] && cat "$W/rust.txt" >> "$KEEP"
  if ! diff -u "$W/openssh.txt" "$W/rust.txt" > "$W/diff"; then
    cat "$W/diff"; fail=1
  fi
}

pin_good() { ssh-keyscan -p "$PORT" 127.0.0.1 2>/dev/null | sed "s/^127.0.0.1/[127.0.0.1]:$PORT/" | grep ed25519 > "$CA_KNOWN_HOSTS"; }
pin_rsa() { ssh-keyscan -t rsa -p "$PORT" 127.0.0.1 2>/dev/null | sed "s/^127.0.0.1/[127.0.0.1]:$PORT/" > "$CA_KNOWN_HOSTS"; }
pin_wrong() { awk -v p="[127.0.0.1]:$PORT" '{print p, $1, $2}' "$W/hk2/host_ed25519.pub" > "$CA_KNOWN_HOSTS"; }
pin_other_host() { echo "10.9.9.9 ssh-ed25519 $(awk '{print $2}' "$W/hk2/host_ed25519.pub")" > "$CA_KNOWN_HOSTS"; }

# connections and host keys
case_ first-contact-accept-new - accept-new "$W/id_ed25519" "$PORT" echo hello
case_ pinned-strict pin_good yes "$W/id_ed25519" "$PORT" echo hello
case_ pinned-rsa-only pin_rsa yes "$W/id_ed25519" "$PORT" echo hello
case_ strict-not-pinned - yes "$W/id_ed25519" "$PORT" echo hello
case_ strict-other-host-pinned pin_other_host yes "$W/id_ed25519" "$PORT" echo hello
case_ changed-key-strict pin_wrong yes "$W/id_ed25519" "$PORT" echo hello
case_ changed-key-accept-new pin_wrong accept-new "$W/id_ed25519" "$PORT" echo hello
case_ refused - accept-new "$W/id_ed25519" 2298 echo hello
HOST=no-such-host.invalid case_ no-such-host - accept-new "$W/id_ed25519" "$PORT" echo hello
# user keys
case_ rsa-user-key pin_good yes "$W/id_rsa" "$PORT" echo rsa
case_ ecdsa-user-key pin_good yes "$W/id_ecdsa" "$PORT" echo ecdsa
case_ unknown-user-key pin_good yes "$W/id_other" "$PORT" echo hello
case_ missing-key-file pin_good yes "$W/id_missing" "$PORT" echo hello
# passwords
case_ password pin_good yes "pass:$W/pass.good" "$PORT" id -un
case_ wrong-password pin_good yes "pass:$W/pass.bad" "$PORT" id -un
# commands
case_ exit-code pin_good yes "$W/id_ed25519" "$PORT" 'exit 3'
case_ not-found pin_good yes "$W/id_ed25519" "$PORT" no-such-command-here
case_ stderr pin_good yes "$W/id_ed25519" "$PORT" 'echo out; echo err >&2; echo err2 >&2'
case_ signal pin_good yes "$W/id_ed25519" "$PORT" 'kill -9 $$'
case_ control-chars pin_good yes "$W/id_ed25519" "$PORT" "printf 'a\\033[31mb\\007c\\r\\n\\302\\233d\\tz\\n'"
case_ long-line pin_good yes "$W/id_ed25519" "$PORT" "head -c 9000 /dev/zero | tr '\\0' x; echo; echo after"
case_ quoting pin_good yes "$W/id_ed25519" "$PORT" "printf '%s|' 'a b' \"c'd\" \$HOME; echo"
printf 'line one\nline two\n' > "$W/stdin.txt"
STDIN="$W/stdin.txt" case_ stdin pin_good yes "$W/id_ed25519" "$PORT" 'cat; echo done'
head -c 300000 /dev/urandom | base64 > "$W/big.txt"
STDIN="$W/big.txt" case_ big-stdin pin_good yes "$W/id_ed25519" "$PORT" 'sha256sum'
CA_SSH_MAX_OUTPUT=100 case_ output-cap pin_good yes "$W/id_ed25519" "$PORT" 'seq 1000'
CA_SSH_COMMAND_TIMEOUT=2 case_ timeout pin_good yes "$W/id_ed25519" "$PORT" 'echo started; sleep 6; echo late'
# scp
printf 'certificate\n' > "$W/up.crt"; chmod 644 "$W/up.crt"
printf 'key\n' > "$W/up.key"; chmod 600 "$W/up.key"
for who in openssh rust; do
  CA_KNOWN_HOSTS="$W/kh-$who"; pin_good
  d="/home/$U/scp-$who"; install -d -o "$U" -g "$U" "$d"
  {
    "${who}_scp" "$W/up.crt" "$d/new.crt"; echo "[exit $?]"
    "${who}_scp" "$W/up.key" "$d/new.key"; echo "[exit $?]"
    install -m 640 -o "$U" -g "$U" /dev/null "$d/existing.key"
    "${who}_scp" "$W/up.key" "$d/existing.key"; echo "[exit $?]"
    "${who}_scp" "$W/up.crt" "$d/missing-dir/x.crt" 2>&1 | tail -1 | sed "s#$d#DIR#"; echo "[exit ${PIPESTATUS[0]}]"
    "${who}_scp" "$W/up.crt" "/root/forbidden.crt" 2>&1 | tail -1; echo "[exit ${PIPESTATUS[0]}]"
    for f in new.crt new.key existing.key; do echo "$f $(stat -c '%a %U' "$d/$f") $(cat "$d/$f")"; done
  } > "$W/scp-$who.txt" 2>&1
done
n=$((n + 1))
diff -u "$W/scp-openssh.txt" "$W/scp-rust.txt" || fail=1

# key scan
n=$((n + 1))
diff -u <(ssh-keyscan -p "$PORT" 127.0.0.1 2>/dev/null | awk '!/^#/ && NF >= 3 {print $2, $3}' | sort -u) \
        <("$TOOL" scan 127.0.0.1 "$PORT") || { echo "key scan differs"; fail=1; }

# a rebuilt host (new keys) is refused after a pin
kill "$(cat "$W/sshd.pid")"; sleep 0.5; start_sshd "$W/sshd2_config"
case_ rebuilt-host pin_good accept-new "$W/id_ed25519" "$PORT" echo hello

if (( fail )); then echo "ssh-vs-openssh: differences (of $n cases)"; exit 1; fi
echo "ssh-vs-openssh: $n cases, identical"
