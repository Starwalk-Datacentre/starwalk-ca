#!/bin/bash
# tests/package/check.sh <expected-version> — run inside a clean container with the packages in /pkg
# and the repository at /src (read-only). Installs the .deb or .rpm, checks what it put where,
# creates a CA with `ca init --answers`, uses it, removes the package and checks the CA survives.
#
#   docker run --rm -v "$PWD/dist:/pkg:ro" -v "$PWD:/src:ro" debian:trixie-slim bash /src/tests/package/check.sh 2.5.1
#   docker run --rm -v "$PWD/dist:/pkg:ro" -v "$PWD:/src:ro" rockylinux:9      bash /src/tests/package/check.sh 2.5.1
set -euo pipefail
want="$1"
say() { printf '[package] %s\n' "$*"; }
fail() { printf '[package] FAIL: %s\n' "$*" >&2; exit 1; }

id="$(. /etc/os-release && echo "$ID")"
case "$id" in
  debian|ubuntu)
    apt-get update -qq
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq /pkg/*.deb curl ca-certificates >/dev/null
    zsh_file=/usr/share/zsh/vendor-completions/_ca
    remove() { apt-get remove -y -qq starwalk-ca >/dev/null; }
    install() { DEBIAN_FRONTEND=noninteractive apt-get install -y -qq "$@" /pkg/*.deb >/dev/null; }
    over() { install --reinstall; } ;;
  rocky|rhel|almalinux|fedora|centos)
    dnf install -y -q /pkg/*.rpm tar >/dev/null
    zsh_file=/usr/share/zsh/site-functions/_ca
    remove() { dnf remove -y -q starwalk-ca >/dev/null; }
    install() { dnf install -y -q /pkg/*.rpm >/dev/null; }
    over() { rpm -U --replacepkgs /pkg/*.rpm >/dev/null; } ;;
  *) fail "no package type for $id" ;;
esac
say "installed on $id"

# what the package put in place
id ca >/dev/null || fail "no 'ca' user"
id ca-link >/dev/null || fail "no 'ca-link' user"
[[ "$(ca-link version)" == "ca-link v$want" ]] || fail "ca-link version"
for u in ca-export.service ca-link.service ca-link.timer; do [[ -f /usr/lib/systemd/system/$u ]] || fail "no $u"; done
[[ "$(stat -c %U:%a /var/lib/ca)" == ca:700 ]] || fail "/var/lib/ca is $(stat -c %U:%a /var/lib/ca)"
[[ "$(ca version)" == "ca v$want" ]] || fail "ca version says '$(ca version)', want $want"
[[ -f /usr/share/bash-completion/completions/ca ]] || fail "no bash completion"
[[ -f "$zsh_file" ]] || fail "no zsh completion at $zsh_file"
[[ -f /usr/share/fish/vendor_completions.d/ca.fish ]] || fail "no fish completion"
# (slim Debian images drop /usr/share/doc on purpose: ask the package database what it ships)
if command -v dpkg >/dev/null; then dpkg -L starwalk-ca | grep -q '/usr/share/doc/starwalk-ca/docs/security.md' || fail "no docs in the package"
else [[ -f /usr/share/doc/starwalk-ca/docs/security.md ]] || fail "no docs"; fi
[[ -f /usr/share/licenses/starwalk-ca/LICENSE ]] || fail "no licence"
[[ -f /usr/share/licenses/starwalk-ca/NOTICE ]] || fail "no NOTICE"
[[ -f /usr/share/licenses/starwalk-ca/THIRD_PARTY_LICENSES.md ]] || fail "no third party licences"
ca completion bash | grep -q 'complete -F _ca ca' || fail "ca completion bash"
say "files, account and completions ok"

doc="$(ca doctor --offline --all 2>&1 || true)"   # --all: the passing checks are listed too
# one static binary; the package installs none of the 1.2.x tools or code
for t in step gum jq sshpass; do
  command -v "$t" >/dev/null 2>&1 && fail "the package brought in $t, which ca never runs"
done
for gone in commands lib/cli.sh node/agent; do
  [[ -e /usr/lib/starwalk-ca/$gone ]] && fail "the package ships $gone, which ca does not use"
done
[[ -x /usr/lib/starwalk-ca/node/install.sh ]] || fail "no node/install.sh (the README has users copy it to nodes)"
[[ "$doc" == *"one static binary"* ]] || fail "doctor does not report the static binary"
ca template show services nginx >/dev/null || fail "templates are not readable"
say "no 1.2.x tools or code, node/install.sh and templates in place"

# a CA from an answers file, then use it
umask 077
head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n' > /root/ca.pass
printf '# test answers\nname = "Package Test CA"\ndns = ca.pkg.test\npassphrase-file = /root/ca.pass\nno-timer = yes\n' > /root/answers
ca init --answers /root/answers --yes >/dev/null || fail "ca init --answers"
grep -q '^CA_NAME="Package Test CA"' /etc/ca/ca.conf || fail "ca.conf has no CA_NAME"
ca pki status --json | grep -q '"signing"' || fail "pki status"
ca status --json | grep -q '"summary"' || fail "status"
ca doctor --offline --json >/tmp/doctor.json || true
grep -q '"checks"' /tmp/doctor.json || fail "doctor"
say "ca init --answers and the CA work"

# removing the package keeps the CA
remove
[[ ! -e /usr/bin/ca ]] || fail "/usr/bin/ca is still there after removing the package"
[[ -f /etc/ca/ca.conf && -d /var/lib/ca/pki ]] || fail "the CA did not survive package removal"
say "removed; the CA is kept"

# Removing it turned the timers off. Installed again, the CA renews again; and installing over it
# leaves the timers alone, because somebody may have turned one off. (This container runs no systemd: a
# stand-in for systemctl writes down what the package asks for.)
[[ ! -d /run/systemd/system ]] || fail "this check needs a container without systemd"
mkdir -p /run/systemd/system
[[ ! -e /usr/bin/systemctl ]] || mv /usr/bin/systemctl /usr/bin/systemctl.real
printf '#!/bin/sh\necho "$*" >> /tmp/systemctl.calls\ncase "$1" in is-enabled|is-active) exit 1 ;; esac\nexit 0\n' > /usr/bin/systemctl
chmod 755 /usr/bin/systemctl
: > /tmp/systemctl.calls
install || fail "installing it again"
grep -qx 'enable --now ca-renew.timer' /tmp/systemctl.calls || fail "installed again after it was removed: ca-renew.timer stays off"
! grep -qE 'enable .*(ca-ha|ca-link)' /tmp/systemctl.calls || fail "a timer this CA does not use was turned on"
: > /tmp/systemctl.calls
over || fail "installing it over itself"
! grep -q '^enable' /tmp/systemctl.calls || fail "installing over it turned a timer on: $(cat /tmp/systemctl.calls)"
remove
: > /tmp/systemctl.calls
install || fail "installing it a third time"
grep -qx 'enable --now ca-renew.timer' /tmp/systemctl.calls || fail "removed and installed a second time: ca-renew.timer stays off"
say "installed again: the timer is back on, and an install over it leaves it alone"
echo PACKAGE-OK
