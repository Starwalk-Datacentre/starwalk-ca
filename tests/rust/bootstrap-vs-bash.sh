#!/bin/bash
# tests/rust/bootstrap-vs-bash.sh — node/install.sh (1.2.x) and `ca-agent bootstrap` side by
# side, for real: each opens the enrollment window on this host, a password login on port
# 2222 must work and give root through sudo, a second run must close the first window
# (stale cleanup) and open a new one, and cleanup.sh must close it again. What each prints
# and what each leaves behind (the window's files, the accounts, the sudo rule, /etc/certs
# with its ACL, the cert user's ~/.ssh) must be identical once the random user name,
# password, address and dates are taken out.
#
#   CA_AGENT_RUST=<dir with ca-agent> bash tests/rust/bootstrap-vs-bash.sh
#   CA_BOOTSTRAP_EXPIRY=1 ...   also wait out a one-minute TTL and check the window closed
#
# DESTRUCTIVE: run as root on a throwaway host (a lab container, a CI runner). It refuses
# to start if /etc/certs, a 'cert' user, port 2222 or a bootstrap window exist, and
# removes what it made when done.

set -uo pipefail
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
RUST="$(cd "${CA_AGENT_RUST:?CA_AGENT_RUST=<dir with the Rust ca-agent>}" && pwd)"
DIR=/run/ca-bootstrap CERTS=/etc/certs SUDOERS=/etc/sudoers.d/bootstrap-window

[[ "$(id -u)" == 0 ]] || { echo "bootstrap-vs-bash: run as root (on a throwaway host)"; exit 2; }
for p in "$CERTS" "$DIR" "$SUDOERS"; do
  [[ -e "$p" ]] && { echo "bootstrap-vs-bash: $p exists — refusing to touch this host"; exit 2; }
done
id cert >/dev/null 2>&1 && { echo "bootstrap-vs-bash: a 'cert' user exists — refusing"; exit 2; }
(exec 3<>/dev/tcp/127.0.0.1/2222) 2>/dev/null && { echo "bootstrap-vs-bash: port 2222 is in use"; exit 2; }
for c in sudo visudo openssl useradd sshpass ssh setfacl getfacl; do
  command -v "$c" >/dev/null || { echo "bootstrap-vs-bash: needs $c"; exit 2; }
done
ls /etc/ssh/ssh_host_*_key >/dev/null 2>&1 || ssh-keygen -A >/dev/null

W="$(mktemp -d)"
cleanup() {
  [[ -f "$DIR/cleanup.sh" ]] && bash "$DIR/cleanup.sh" >/dev/null 2>&1
  local u
  for u in $(awk -F: '/^bootstrap-[0-9a-f]{8}:/{print $1}' /etc/passwd); do userdel -r "$u" 2>/dev/null; done
  id cert >/dev/null 2>&1 && userdel -r cert 2>/dev/null
  rm -rf -- "$CERTS" "$SUDOERS" "$DIR" "$W"
  return 0
}
trap cleanup EXIT

fail=0
ip="$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="src"){print $(i+1); exit}}')"

# normalize <file>: the random user names and password, the address
normalize() {
  sed -E -e 's/bootstrap-[0-9a-f]{8}/bootstrap-XXXXXXXX/g' \
    -e "s#printf '%s\\\\n' '[A-Za-z0-9+/=]{32}'#printf '%s\\\\n' 'PASSWORD'#" \
    ${ip:+-e "s/--ip ${ip//./\\.} /--ip IP /"} "$1"
}

# state: what a window leaves on the host
state() {
  local u f
  u="$(awk -F: '/^bootstrap-[0-9a-f]{8}:/{print $1}' /etc/passwd)"
  echo "== users: $(awk -F: '/^bootstrap-[0-9a-f]{8}:|^cert:/{print $1":"$6":"$7}' /etc/passwd | tr '\n' ' ')"
  if [[ -n "$u" ]]; then
    echo "== expires: $(( ( $(getent shadow "$u" | cut -d: -f8) * 86400 - $(date -u -d "$(date -u +%F)" +%s) ) / 86400 )) days from today"
    echo "== home: $(stat -c '%a %U:%G' "/home/$u")"
  fi
  for f in "$DIR" "$DIR"/* "$SUDOERS" "$CERTS" /home/cert/.ssh /home/cert/.ssh/authorized_keys; do
    [[ -e "$f" ]] || continue
    echo "== $f $(stat -c '%a %U:%G %F' "$f")"
    case "$f" in *.pid) ;; *) [[ -f "$f" ]] && cat "$f" ;; esac
  done
  [[ -d "$CERTS" ]] && getfacl -p "$CERTS" 2>/dev/null
}

# login <user> <pass>: a password login on 2222 that can use sudo
login() {
  SSHPASS="$2" sshpass -e ssh -p 2222 -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
    -o PreferredAuthentications=password -o PubkeyAuthentication=no -o LogLevel=ERROR \
    "$1@127.0.0.1" 'sudo -n id -u' 2>&1
}

window_user() { sed -nE 's/.*--user (bootstrap-[0-9a-f]{8}) .*/\1/p' "$1"; }
window_pass() { sed -nE "s/.*printf '%s\\\\n' '([A-Za-z0-9+\\/=]+)'.*/\\1/p" "$1"; }

# session <name> <command...>: open, log in, reopen (stale cleanup), log in, close
session() {
  local out="$W/$1"; shift
  mkdir -p "$out"
  {
    echo "### first window"
    CA_BOOTSTRAP_TTL=3 "$@" >"$out/run1" 2>&1; echo "exit $?"
    cat "$out/run1"
    state
    local u1 p1 u2 p2
    u1="$(window_user "$out/run1")" p1="$(window_pass "$out/run1")"
    echo "### login: $(login "$u1" "$p1")"
    echo "### wrong password: $(login "$u1" "not-the-password" | grep -c 'denied')"

    echo "### second window (the first is stale)"
    CA_BOOTSTRAP_TTL=3 "$@" >"$out/run2" 2>&1; echo "exit $?"
    cat "$out/run2"
    u2="$(window_user "$out/run2")" p2="$(window_pass "$out/run2")"
    [[ "$u1" != "$u2" ]] && echo "### a new user"
    id "$u1" >/dev/null 2>&1 && echo "### the stale user $u1 is still there"
    state
    echo "### login: $(login "$u2" "$p2")"

    echo "### close"
    bash "$DIR/cleanup.sh"; echo "exit $?"
    sleep 1
    state
    (exec 3<>/dev/tcp/127.0.0.1/2222) 2>/dev/null && echo "### port 2222 still open"
    echo "### done"
  } >"$out/raw" 2>&1
  normalize "$out/raw" >"$out/transcript"
  userdel -r cert 2>/dev/null; rm -rf -- "$CERTS"
}

session bash bash "$REPO/node/install.sh"
session rust "$RUST/ca-agent" bootstrap

if diff -u "$W/bash/transcript" "$W/rust/transcript" >"$W/diff"; then
  echo "bootstrap-vs-bash: transcripts identical ($(grep -c '' "$W/rust/transcript") lines)"
else
  echo "bootstrap-vs-bash: transcripts differ"; cat "$W/diff"; fail=1
fi
grep -q '^### login: 0$' "$W/rust/transcript" || { echo "bootstrap-vs-bash: the Rust window did not give a sudo login"; fail=1; }
[[ "$(grep -c '^### login: 0$' "$W/rust/transcript")" == 2 ]] || { echo "bootstrap-vs-bash: expected two good logins"; fail=1; }

# a window must close by itself when its TTL ends
if [[ "${CA_BOOTSTRAP_EXPIRY:-}" == 1 ]]; then
  CA_BOOTSTRAP_TTL=1 "$RUST/ca-agent" bootstrap >"$W/expiry" 2>&1 || { cat "$W/expiry"; fail=1; }
  u="$(window_user "$W/expiry")"
  sleep 66
  if (exec 3<>/dev/tcp/127.0.0.1/2222) 2>/dev/null || id "$u" >/dev/null 2>&1 || [[ -e "$DIR" || -e "$SUDOERS" ]]; then
    echo "bootstrap-vs-bash: the window did not close at the end of its TTL"; fail=1
  else
    echo "bootstrap-vs-bash: the window closed by itself at the end of its TTL"
  fi
fi

# refusals: not root; a bad TTL; the port taken
out="$(CA_BOOTSTRAP_TTL=0 "$RUST/ca-agent" bootstrap 2>&1)"; rc=$?
[[ $rc == 1 && "$out" == "[!] CA_BOOTSTRAP_TTL must be a number of minutes" ]] || { echo "bad TTL: $rc $out"; fail=1; }
out="$(setpriv --reuid=65534 --regid=65534 --clear-groups "$RUST/ca-agent" bootstrap 2>&1)"; rc=$?
[[ $rc == 1 && "$out" == *"run as root"* ]] || { echo "not root: $rc $out"; fail=1; }
exit "$fail"
