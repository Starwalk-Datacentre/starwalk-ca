#!/bin/bash
# tests/vm/selinux.sh: enroll a real server that has SELinux switched on.
#
#   bash tests/vm/selinux.sh <release tarball> [lima template]      (default: template:rocky-9)
#
# A container never has SELinux, so the Docker lab cannot see what the policy refuses: up to 2.5.0
# no server with SELinux on could be enrolled, and every test was green. This starts a virtual
# machine with Lima (https://lima-vm.io), makes it control plane and node at once, and checks with
# SELinux enforcing:
#
#   - node/install.sh and `ca-agent bootstrap` open the enrollment window, `ca node add` enrolls
#     the server, and nothing of the window is left
#   - nginx on that server gets its certificates
#   - after a power cut with the window open, its account can neither log in nor become root
#
# The machine is deleted at the end; CA_VM_KEEP=1 keeps it. It needs limactl, about 4 GB of disk
# and the network. CI runs it in .github/workflows/selinux.yml.

set -euo pipefail

# ---- on the server ---------------------------------------------------------------------------

T=/root/selinux-test
WINDOW_RULE=/etc/sudoers.d/bootstrap-window
failed=0

same() {   # <what> <expected> <got>
  if [[ "$2" == "$3" ]]; then echo "  ok    $1"
  else echo "  FAIL  $1: expected [$2], got [$3]"; failed=1; fi
}

finish() {
  same "SELinux is enforcing" Enforcing "$(getenforce)"
  (( failed == 0 )) && return 0
  echo "--- the installer's last lines"; grep -v 'bootstrap\.pass' "$T/window.log" 2>/dev/null | tail -15 || true
  echo "--- what SELinux refused"
  # with auditd running it is in the audit log, otherwise in the journal
  { cat /var/log/audit/audit.log; journalctl --no-pager -o cat; } 2>/dev/null \
    | grep -oE 'avc: +denied .*' | sed -E 's/ (pid|ino)=[0-9]+//g' | sort -u | tail -15 || true
  exit 1
}

accounts() { grep -c '^bootstrap-' /etc/passwd || true; }

# open_window <sh|agent>: sets user and pass, as the person at the screen reads them
open_window() {
  local cmd=(bash "$T/release/node/install.sh")
  [[ "$1" == agent ]] && cmd=(/usr/local/lib/ca-agent/ca-agent bootstrap)
  local rc=0; "${cmd[@]}" > "$T/window.log" 2>&1 || rc=$?
  same "the installer ($1) opens the window" 0 "$rc"
  user="$(grep -o 'bootstrap-[0-9a-f]\{8\}' "$T/window.log" | head -1 || true)"
  pass="$(sed -n "s/.*printf '%s\\\\n' '\([^']*\)' > \/root\/bootstrap.pass.*/\1/p" "$T/window.log")"
  [[ -n "$user" && -n "$pass" ]] || { failed=1; echo "  FAIL  no account and password on the screen"; finish; }
  same "there is one temporary account" 1 "$(accounts)"
}

# login <port> <command>: what the command prints over ssh with the account's password, or nothing
login() {
  printf '#!/bin/sh\nprintf "%%s\\n" "$WINDOW_PASS"\n' > "$T/askpass"; chmod 700 "$T/askpass"
  WINDOW_PASS="$pass" SSH_ASKPASS="$T/askpass" SSH_ASKPASS_REQUIRE=force timeout 20 \
    ssh -n -p "$1" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o PubkeyAuthentication=no \
    -o NumberOfPasswordPrompts=1 "$user@$ip" "$2" 2>/dev/null || true
}

on_server() {
  export PATH="$PATH:/usr/local/bin:/usr/sbin"
  cd "$T"
  # Lima gives its own user a range of ids that leaves none for new accounts on Rocky 10
  : > /etc/subuid; : > /etc/subgid
  ip="$(ip -4 route get 1.1.1.1 | sed -n 's/.*src \([0-9.]*\).*/\1/p')"
  local user='' pass=''
  case "$1" in
    prepare)
      . /etc/os-release; echo "$PRETTY_NAME, SELinux $(getenforce)"
      mkdir -p release; tar -xzf release.tar.gz -C release --strip-components=1
      bash release/install.sh --yes > install.log 2>&1 || { tail -15 install.log; exit 1; }
      (umask 077; echo "a passphrase for this test only" > ca.pass)
      ca init --name "SELinux test" --passphrase-file "$T/ca.pass" --yes > init.log 2>&1 || { tail -15 init.log; exit 1; }
      ca version
      local i; for i in 1 2 3; do dnf install -y -q nginx > dnf.log 2>&1 && break; sleep 5; done
      systemctl start nginx
      # the case the power cut is about: a server whose own ssh takes passwords
      echo 'PasswordAuthentication yes' > /etc/ssh/sshd_config.d/00-selinux-test.conf
      systemctl reload sshd
      ;;
    enroll)
      open_window "$2"
      same "the login on port 2222 becomes root, in an administrator's context" "0 unconfined_t" \
        "$(login 2222 'echo "$(sudo -n id -u) $(id -Z | cut -d: -f3)"')"
      same "the server's own sshd stays confined" sshd_t \
        "$(ps -o label= -p "$(systemctl show -p MainPID --value sshd)" | cut -d: -f3)"
      (umask 077; printf '%s\n' "$pass" > node.pass)
      local rc=0
      timeout 120 ca node add "by-$2" --ip "$ip" --port 2222 --user "$user" --pass-file "$T/node.pass" --yes > add.log 2>&1 || rc=$?
      same "ca node add enrolls the server" 0 "$rc"; (( rc == 0 )) || tail -15 add.log
      local i; for i in {1..20}; do [[ "$(accounts)" == 0 && ! -e /run/ca-bootstrap ]] && break; sleep 1; done
      same "the temporary account is gone" 0 "$(accounts)"
      same "its sudo rule is gone" gone "$([[ -e $WINDOW_RULE || -L $WINDOW_RULE ]] && echo there || echo gone)"
      ;;
    certificates)
      { ca service add nginx --node "$2" && ca route add t --domain t.test --outreach "$2" --app "$2" --app-ip "$ip" --yes; } \
        > route.log 2>&1 || tail -15 route.log
      systemctl start ca-renew.service || true
      same "nginx gets its certificates" "2 renewed, 0 failed" \
        "$(journalctl -u ca-renew.service --no-pager -o cat | grep -oE '[0-9]+ renewed, [0-9]+ failed' | tail -1)"
      ;;
    before-power-cut)
      open_window "$2"
      same "with the window open, the server's own ssh takes the account too" 0 "$(login 22 'sudo -n id -u')"
      printf '%s\n%s\n%s\n' "$user" "$pass" "$(cat /proc/sys/kernel/random/boot_id)" > state
      sync
      ;;
    after-power-cut)
      local boot; { read -r user; read -r pass; read -r boot; } < state
      same "the server started again" yes "$([[ "$(cat /proc/sys/kernel/random/boot_id)" != "$boot" ]] && echo yes || echo no)"
      same "the account was still there when the power went" 1 "$(accounts)"
      same "it cannot log in" "" "$(login 22 'echo in')"
      same "it cannot become root, not even with a shell" "" "$(su -s /bin/bash "$user" -c 'sudo -n id -u' 2>/dev/null || true)"
      ;;
    *) echo "unknown step: $1" >&2; exit 64 ;;
  esac
  finish
}

if [[ "${1:-}" == --on-server ]]; then shift; on_server "$@"; exit 0; fi

# ---- on the host -----------------------------------------------------------------------------

[[ $# -ge 1 && -f "$1" ]] || { sed -n '4p' "$0" >&2; exit 64; }
command -v limactl >/dev/null || { echo "limactl is missing: https://lima-vm.io/docs/installation/" >&2; exit 69; }
tarball="$1" template="${2:-template:rocky-9}" vm="${CA_VM_NAME:-starwalk-selinux}"
# never touch a machine this script did not make
machines="$(limactl list -q)" || { echo "limactl cannot list its machines" >&2; exit 69; }
if [[ $'\n'"$machines"$'\n' == *$'\n'"$vm"$'\n'* ]]; then
  echo "There is a machine named $vm already; set CA_VM_NAME to use another name" >&2; exit 73
fi

vm_run() { limactl shell --workdir / "$vm" sudo "$@"; }

# boot <seconds>: start the machine. Lima sometimes hangs while it connects to a machine that is
# up; stopping and starting it again helps.
boot() {
  local i
  for i in 1 2 3; do
    if timeout "$1" limactl start --tty=false "$vm" >> "$log" 2>&1 && timeout 30 limactl shell --workdir / "$vm" true 2>> "$log"; then return 0; fi
    echo "  the machine did not come up (try $i of 3)"
    limactl stop --force "$vm" >> "$log" 2>&1 || true
  done
  tail -20 "$log"; return 1
}

step() { echo "--- $*"; vm_run timeout 300 bash "$T/selinux.sh" --on-server "$@"; }

log="$(mktemp)"
# --plain: no shared folders, no port forwarding, no containerd: as close to a plain server as it gets
# (this step also downloads the system's image, about 500 MB)
timeout 1800 limactl create --tty=false --name="$vm" --plain --cpus=2 --memory=2 --disk=12 "$template" >> "$log" 2>&1 || {
  tail -20 "$log"; echo "The machine could not be made. If a part of it is left: limactl delete $vm" >&2; exit 1
}
# only now: the machine is ours to delete
[[ "${CA_VM_KEEP:-}" == 1 ]] || trap 'limactl delete --force "$vm" >/dev/null 2>&1 || true' EXIT
boot 600
vm_run mkdir -p "$T"
vm_run sh -c "cat > $T/release.tar.gz" < "$tarball"
vm_run sh -c "cat > $T/selinux.sh" < "$0"

step prepare
step enroll sh
step certificates by-sh
step enroll agent
for how in sh agent; do
  step before-power-cut "$how"
  echo "--- the power goes"
  limactl stop --force "$vm" >> "$log" 2>&1
  boot 180
  step after-power-cut
done
echo "SELinux: all checks passed on $template"
