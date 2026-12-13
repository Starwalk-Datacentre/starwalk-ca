#!/bin/bash
# tests/package/check.sh <expected-version> — run inside a clean container with the packages in /pkg
# and the repository at /src (read-only). Installs the .deb or .rpm, checks what it put where,
# creates a CA with `ca init --answers`, uses it, removes the package and checks the CA survives.
#
#   docker run --rm -v "$PWD/dist:/pkg:ro" -v "$PWD:/src:ro" debian:trixie-slim bash /src/tests/package/check.sh 1.2.0
#   docker run --rm -v "$PWD/dist:/pkg:ro" -v "$PWD:/src:ro" rockylinux:9      bash /src/tests/package/check.sh 1.2.0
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
    remove() { apt-get remove -y -qq starwalk-ca >/dev/null; } ;;
  rocky|rhel|almalinux|fedora|centos)
    dnf install -y -q /pkg/*.rpm tar >/dev/null
    zsh_file=/usr/share/zsh/site-functions/_ca
    remove() { dnf remove -y -q starwalk-ca >/dev/null; } ;;
  *) fail "no package type for $id" ;;
esac
say "installed on $id"

# what the package put in place
id ca >/dev/null || fail "no 'ca' user"
[[ "$(stat -c %U:%a /var/lib/ca)" == ca:700 ]] || fail "/var/lib/ca is $(stat -c %U:%a /var/lib/ca)"
[[ "$(ca version)" == "ca v$want" ]] || fail "ca version says '$(ca version)', want $want"
[[ -f /usr/share/bash-completion/completions/ca ]] || fail "no bash completion"
[[ -f "$zsh_file" ]] || fail "no zsh completion at $zsh_file"
# (slim Debian images drop /usr/share/doc on purpose: ask the package database what it ships)
if command -v dpkg >/dev/null; then dpkg -L starwalk-ca | grep -q '/usr/share/doc/starwalk-ca/docs/security.md' || fail "no docs in the package"
else [[ -f /usr/share/doc/starwalk-ca/docs/security.md ]] || fail "no docs"; fi
[[ -f /usr/share/licenses/starwalk-ca/LICENSE ]] || fail "no licence"
# NOTICE and the third party licences are in the 2.x packages (packaging/nfpm-2.0.yaml), not 1.2.x's
if [[ "$want" != 1.* ]]; then
  [[ -f /usr/share/licenses/starwalk-ca/NOTICE ]] || fail "no NOTICE"
  [[ -f /usr/share/licenses/starwalk-ca/THIRD_PARTY_LICENSES.md ]] || fail "no third party licences"
fi
ca completion bash | grep -q 'complete -F _ca ca' || fail "ca completion bash"
say "files, account and completions ok"

doc="$(ca doctor --offline 2>&1 || true)"
if [[ -f /usr/lib/starwalk-ca/packaging/install-tools.sh ]]; then
  # 1.2.x: the postinstall fetched step and gum (pinned, checksum-verified) because neither was on PATH
  for t in step gum; do
    [[ -x /usr/local/bin/$t ]] || fail "the package did not install $t (postinstall: packaging/install-tools.sh)"
    "/usr/local/bin/$t" --version >/dev/null 2>&1 || "/usr/local/bin/$t" version >/dev/null 2>&1 || fail "$t does not run"
  done
  say "step and gum installed by the package"
  again="$(bash /usr/lib/starwalk-ca/packaging/install-tools.sh)"
  [[ "$again" == *"step CLI present"* && "$again" == *"gum present"* && "$again" != *installing* ]] || fail "install-tools.sh is not idempotent: $again"
  [[ "$doc" == *"gum v"* ]] || fail "doctor does not see gum"
else
  # 2.0: one static binary; the package installs none of the 1.2.x tools or code
  for t in step gum jq sshpass; do
    command -v "$t" >/dev/null 2>&1 && fail "the 2.0 package brought in $t, which 2.0 never runs"
  done
  for gone in commands lib node/agent; do
    [[ -e /usr/lib/starwalk-ca/$gone ]] && fail "the 2.0 package ships $gone, which 2.0 does not use"
  done
  [[ -x /usr/lib/starwalk-ca/node/install.sh ]] || fail "no node/install.sh (the README has users copy it to nodes)"
  [[ "$doc" == *"one static binary"* ]] || fail "doctor does not report the static binary"
  ca template show services nginx >/dev/null || fail "templates are not readable"
  say "no 1.2.x tools or code, node/install.sh and templates in place"
fi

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
echo PACKAGE-OK
