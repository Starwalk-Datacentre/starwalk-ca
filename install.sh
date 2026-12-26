#!/bin/bash
# install.sh — install or update Starwalk CA from this directory.
#
# Installs software only, and is safe to re-run:
#   code       /opt/starwalk-ca/releases/<version>, `current` symlink, /usr/bin/ca, shell completions
#   accounts   'ca', and 'ca-link', which only sends what 'ca link' gives it (sysusers.d)
#   dirs       /etc/ca, /var/lib/ca, /run/ca (tmpfiles.d)
#   units      ca-renew.service + ca-renew.timer, ca-ha.service + ca-ha.timer (hardened, run as 'ca')
#   deps       curl (for `ca upgrade` and mail notifications), nothing else
#
# A release tarball holds the compiled `ca` and `ca-link`, which need no other tools.
#
# It never creates or touches a CA. After installing:  sudo ca init --name "<name>"
# A v0.1/0.2 install in /opt/ca keeps working; move it with:  sudo ca migrate --layout
#
# Usage: sudo bash install.sh [--no-deps] [--yes]

set -euo pipefail

SRC_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PREFIX="/opt/starwalk-ca"
BIN_LINK="/usr/bin/ca"
SENDER_LINK="/usr/bin/ca-link"   # for ca-link.service
LEGACY_LINK="/usr/local/bin/ca"

INSTALL_DEPS=true
for a in "$@"; do
  case "$a" in
    --no-deps) INSTALL_DEPS=false ;;
    --yes|-y)  ;;   # accepted for scripts; the installer never prompts
    --help|-h) sed -n '2,20p' "$0"; exit 0 ;;
    *) echo "Unknown option: $a" >&2; exit 64 ;;
  esac
done

# >>> installer output: the same block is in install.sh, packaging/get.sh, node/get.sh and
# node/install.sh (tests/unit/installer-ui.bats checks they match). docs/output.md has the rules.
# Steps are numbered ([2/5] ✔ Installing v2.1.0), with a spinner on a terminal and plain lines
# when piped or in CI. The output of system tools is kept (quiet) and shown only when one fails.
if [[ -t 1 && -z "${NO_COLOR:-}" ]]; then
  RED=$'\033[31m' GREEN=$'\033[32m' YELLOW=$'\033[33m' DIM=$'\033[2m' BOLD=$'\033[1m' RESET=$'\033[0m'
else
  RED="" GREEN="" YELLOW="" DIM="" BOLD="" RESET=""
fi
# marks: ✔ ▲ ✖ ●, or + ! x * where the locale is not UTF-8
case "${LC_ALL:-${LC_CTYPE:-${LANG:-}}}" in
  *[Uu][Tt][Ff]-8*|*[Uu][Tt][Ff]8*) M_OK="✔" M_WARN="▲" M_ERR="✖" M_INFO="●" UI_FRAMES="⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏" ;;
  *) M_OK="+" M_WARN="!" M_ERR="x" M_INFO="*" UI_FRAMES="|/-\\" ;;
esac
UI_SPIN=false
[[ -t 1 && "${TERM:-dumb}" != dumb && -z "${CI:-}" ]] && UI_SPIN=true
UI_STEP="${CA_UI_STEP:-0}" UI_TOTAL="${CA_UI_TOTAL:-0}" UI_TITLE="" UI_PID="" UI_LATER=()

ui_label() { if (( UI_TOTAL > 0 )); then printf '[%s/%s] ' "$UI_STEP" "$UI_TOTAL"; fi; }
ui_spin_stop() {
  [[ -n "$UI_PID" ]] || return 0
  kill "$UI_PID" 2>/dev/null || true
  { wait "$UI_PID"; } 2>/dev/null || true
  UI_PID=""
  printf '\r\033[K'
}
ui_spin_start() {
  [[ "$UI_SPIN" == true ]] || return 0
  ui_spin_stop
  (
    i=0
    while :; do
      printf '\r\033[K%s%s%s %s' "$(ui_label)" "${UI_FRAMES:i%${#UI_FRAMES}:1}" "${RESET}" "$UI_TITLE"
      i=$((i + 1)); sleep 0.1
    done
  ) &
  UI_PID=$!
}
# step <title>: a step begins (the spinner runs until stepdone)
step() { UI_STEP=$((UI_STEP + 1)); UI_TITLE="$1"; ui_spin_start; }
# stepdone [detail]: the step is over; the notes and warnings it collected follow its line
stepdone() {
  ui_spin_stop
  printf '%s%s%s%s %s' "$(ui_label)" "$GREEN" "$M_OK" "$RESET" "$UI_TITLE"
  [[ -z "${1:-}" ]] || printf '  %s%s%s' "$DIM" "$1" "$RESET"
  printf '\n'
  local i
  for (( i = 0; i < ${#UI_LATER[@]}; i++ )); do
    case "${UI_LATER[i]}" in
      W*) echo "    ${YELLOW}${M_WARN}${RESET} ${UI_LATER[i]#W}" >&2 ;;
      *)  echo "    ${DIM}${M_INFO}${RESET} ${UI_LATER[i]#N}" ;;
    esac
  done
  UI_LATER=()
}
# a line for what happened in the step, printed under its line
ui_note() { UI_LATER+=("N$*"); }
ui_warn() { UI_LATER+=("W$*"); }
# a heading, and a line that says it worked
ui_title() { echo "${BOLD}$*${RESET}"; }
ui_done()  { echo "${GREEN}${M_OK}${RESET} ${BOLD}$*${RESET}"; }
fail()    { ui_spin_stop; echo "${RED}${M_ERR}${RESET} $*" >&2; exit 1; }
# quiet <command...>: runs it with its output kept; shown, indented, only if it fails
quiet() {
  local out rc=0
  out="$("$@" 2>&1)" || rc=$?
  (( rc == 0 )) && return 0
  ui_spin_stop
  echo "${RED}${M_ERR}${RESET} ${UI_TITLE:+$UI_TITLE: }$1 failed (exit $rc)" >&2
  [[ -z "$out" ]] || printf '%s\n' "$out" | sed 's/^/    /' >&2
  exit 1
}
ui_cleanup() { ui_spin_stop; }
trap ui_cleanup EXIT
# <<< installer output

VERSION="$(sed -n 's/^CA_VERSION="\(.*\)"$/\1/p' "$SRC_DIR/lib/core.sh")"
[[ -n "$VERSION" ]] || fail "Cannot read CA_VERSION from $SRC_DIR/lib/core.sh"
RELEASE_DIR="$PREFIX/releases/$VERSION"

[[ "$(LC_ALL=C head -c 4 "$SRC_DIR/ca" 2>/dev/null || true)" == $'\177ELF' ]] \
  || fail "$SRC_DIR/ca is not a compiled ca: run this from a release tarball (https://github.com/Starwalk-Datacentre/starwalk-ca/releases)"

# get.sh numbers its own steps first and passes on where it got to
UI_TOTAL="${CA_UI_TOTAL:-4}"
if [[ -z "${CA_UI_STEP:-}" ]]; then
  echo ""
  echo "${BOLD}StarWalk CA installer${RESET}  ${DIM}v$VERSION${RESET}"
  echo ""
fi

# ── Preflight ───────────────────────────────────────────────────────────────
step "Checking this host"

[[ "$EUID" -eq 0 ]] || fail "Run as root: sudo bash install.sh"
(( BASH_VERSINFO[0] > 4 || (BASH_VERSINFO[0] == 4 && BASH_VERSINFO[1] >= 4) )) || fail "bash >= 4.4 required (found $BASH_VERSION)"

PKG=""
if   command -v apt-get >/dev/null 2>&1; then PKG=apt
elif command -v dnf     >/dev/null 2>&1; then PKG=dnf
elif command -v pacman  >/dev/null 2>&1; then PKG=pacman
fi
# Subshell: os-release defines VERSION, which must not clobber ours
OS_NAME="$( (. /etc/os-release 2>/dev/null && echo "${PRETTY_NAME:-}") || true)"
HOST_DETAIL="${OS_NAME:-unknown OS}"

SYSTEMD=false
if [[ -d /run/systemd/system ]] && command -v systemctl >/dev/null 2>&1; then
  SYSTEMD=true
  HOST_DETAIL="$HOST_DETAIL, systemd $(systemctl --version | awk 'NR==1{print $2}')"
else
  ui_warn "systemd is not running (container?): the units are installed, nothing is enabled"
fi

if [[ "$SYSTEMD" == true ]] && command -v timedatectl >/dev/null 2>&1; then
  if [[ "$(timedatectl show -p NTPSynchronized --value 2>/dev/null)" != yes ]]; then
    ui_warn "The clock is not NTP-synchronised. Short-lived certificates need accurate time: enable chrony or systemd-timesyncd before production"
  fi
fi

avail_mb="$(df -Pm /opt 2>/dev/null | awk 'NR==2{print $4}')"
[[ -n "$avail_mb" && "$avail_mb" -lt 100 ]] && fail "Less than 100 MB free under /opt"
stepdone "$HOST_DETAIL"

# ── Dependencies ────────────────────────────────────────────────────────────
step "Checking tools"

# The binary signs, talks SSH, draws `ca tui` and parses JSON itself. It runs curl
# only to download a release (`ca upgrade`) and to send mail notifications.
if [[ "$INSTALL_DEPS" == true ]] && ! command -v curl >/dev/null 2>&1; then
  case "$PKG" in
    apt)    DEBIAN_FRONTEND=noninteractive quiet apt-get update -q
            DEBIAN_FRONTEND=noninteractive quiet apt-get install -y -q --no-install-recommends curl ca-certificates ;;
    dnf)    quiet dnf install -y -q curl ca-certificates ;;
    pacman) quiet pacman -S --noconfirm --needed curl ca-certificates ;;
  esac
fi
if command -v curl >/dev/null 2>&1; then TOOLS_DETAIL="ca is one static binary; curl is there for ca upgrade and mail"
else
  TOOLS_DETAIL="ca is one static binary"
  ui_warn "curl is not installed: 'ca upgrade' and mail notifications need it, nothing else does"
fi
# 1.2.x put step and gum in /usr/local/bin. They are left alone because something else may
# use them; ca never runs them.
left=()
for t in step gum; do [[ -x "/usr/local/bin/$t" ]] && left+=("/usr/local/bin/$t"); done
if (( ${#left[@]} )); then
  ui_note "1.2.x installed ${left[*]}, which ca never runs. If nothing else here needs it: sudo rm ${left[*]}"
fi
stepdone "$TOOLS_DETAIL"

# ── Code ────────────────────────────────────────────────────────────────────
step "Installing v$VERSION"

mkdir -p "$PREFIX/releases"
staging="$PREFIX/releases/.$VERSION.new"
rm -rf "$staging"
mkdir -p "$staging"
# Only what ca uses (packaging/release-tarball.sh lists why each one is needed). The release
# directory stays complete enough to run this installer again: `ca upgrade --rollback` does.
mkdir -p "$staging/lib" "$staging/node" "$staging/packaging"
cp -R "$SRC_DIR/ca" "$SRC_DIR/ca-link" "$SRC_DIR/install.sh" "$SRC_DIR/templates" "$SRC_DIR/completions" "$staging/"
cp "$SRC_DIR/lib/core.sh" "$staging/lib/"
cp "$SRC_DIR/node/install.sh" "$staging/node/"
cp -R "$SRC_DIR/packaging/systemd" "$SRC_DIR/packaging/sysusers.d" "$SRC_DIR/packaging/tmpfiles.d" "$staging/packaging/"
cp "$SRC_DIR/packaging/repair-credential.sh" "$SRC_DIR/packaging/restore-timers.sh" "$staging/packaging/"
for f in README.md LICENSE NOTICE THIRD_PARTY_LICENSES.md CHANGELOG.md SECURITY.md; do [[ -f "$SRC_DIR/$f" ]] && cp "$SRC_DIR/$f" "$staging/"; done
[[ -d "$SRC_DIR/docs" ]] && cp -R "$SRC_DIR/docs" "$staging/"
chown -R root:root "$staging"
find "$staging" -type d -exec chmod 755 {} +
find "$staging" -type f -exec chmod 644 {} +
chmod 755 "$staging/ca" "$staging/ca-link" "$staging/install.sh" "$staging/node/install.sh" "$staging/packaging/"*.sh 2>/dev/null || true
rm -rf "$RELEASE_DIR"
mv "$staging" "$RELEASE_DIR"

# Flip `current` atomically; remember what it pointed at for `ca upgrade --rollback`
prev="$(readlink "$PREFIX/current" 2>/dev/null || true)"
if [[ -n "$prev" && "$prev" != "releases/$VERSION" ]]; then
  ln -sfn "$prev" "$PREFIX/previous"
fi
ln -sfn "releases/$VERSION" "$PREFIX/current.new"
mv -T "$PREFIX/current.new" "$PREFIX/current"
ln -sfn "$PREFIX/current/ca" "$BIN_LINK"
ln -sfn "$PREFIX/current/ca-link" "$SENDER_LINK"
# v0.1/0.2 put the CLI in /usr/local/bin (earlier in PATH, used by their cron line)
if [[ -L "$LEGACY_LINK" || -e "$LEGACY_LINK" ]]; then
  ln -sfn "$PREFIX/current/ca" "$LEGACY_LINK"
fi

# Shell completion: symlinks into `current`, so an upgrade updates them too. zsh: the
# /usr/local site-functions directory is in every distribution's default $fpath (Debian's
# zsh does not search /usr/share/zsh/site-functions)
# fish: its vendor directory (a release before fish support has no ca.fish: nothing to link)
install -d /usr/share/bash-completion/completions /usr/local/share/zsh/site-functions
ln -sfn "$PREFIX/current/completions/ca.bash" /usr/share/bash-completion/completions/ca
ln -sfn "$PREFIX/current/completions/_ca" /usr/local/share/zsh/site-functions/_ca
if [[ -f "$PREFIX/current/completions/ca.fish" ]]; then
  install -d /usr/share/fish/vendor_completions.d
  ln -sfn "$PREFIX/current/completions/ca.fish" /usr/share/fish/vendor_completions.d/ca.fish
fi
stepdone "$RELEASE_DIR"

# ── System integration ──────────────────────────────────────────────────────
step "Setting up the accounts, directories and timers"

install -D -m 644 "$SRC_DIR/packaging/sysusers.d/starwalk-ca.conf" /etc/sysusers.d/starwalk-ca.conf
install -D -m 644 "$SRC_DIR/packaging/tmpfiles.d/starwalk-ca.conf" /etc/tmpfiles.d/starwalk-ca.conf
install -D -m 644 "$SRC_DIR/packaging/systemd/ca-renew.service" /etc/systemd/system/ca-renew.service
install -D -m 644 "$SRC_DIR/packaging/systemd/ca-renew.timer"   /etc/systemd/system/ca-renew.timer
install -D -m 644 "$SRC_DIR/packaging/systemd/ca-ha.service"    /etc/systemd/system/ca-ha.service
install -D -m 644 "$SRC_DIR/packaging/systemd/ca-ha.timer"      /etc/systemd/system/ca-ha.timer
install -D -m 644 "$SRC_DIR/packaging/systemd/ca-export.service" /etc/systemd/system/ca-export.service
install -D -m 644 "$SRC_DIR/packaging/systemd/ca-link.service"   /etc/systemd/system/ca-link.service
install -D -m 644 "$SRC_DIR/packaging/systemd/ca-link.timer"     /etc/systemd/system/ca-link.timer
# an existing CA keeps its sealed passphrase, but `ca uninstall` removed the drop-in that hands it to the timer
if ! repair_out="$(sh "$SRC_DIR/packaging/repair-credential.sh" 2>&1)"; then
  ui_warn "could not restore the passphrase drop-in for ca-renew.service: see packaging/repair-credential.sh"
fi
[[ -z "${repair_out:-}" ]] || ui_note "${repair_out#* }"

if command -v systemd-sysusers >/dev/null 2>&1; then
  quiet systemd-sysusers /etc/sysusers.d/starwalk-ca.conf
else
  for u in ca ca-link; do
    id "$u" >/dev/null 2>&1 \
      || quiet useradd --system --user-group --home-dir "/var/lib/$u" --no-create-home --shell /usr/sbin/nologin --comment "StarWalk CA" "$u"
  done
fi
for u in ca ca-link; do id "$u" >/dev/null 2>&1 || fail "Could not create the '$u' system user"; done

if command -v systemd-tmpfiles >/dev/null 2>&1 && [[ "$SYSTEMD" == true ]]; then
  quiet systemd-tmpfiles --create /etc/tmpfiles.d/starwalk-ca.conf
else
  install -d -m 750 -o root -g ca /etc/ca
  install -d -m 700 -o ca -g ca /var/lib/ca /run/ca
fi

# Before 0.6 `ca init --renew-at` wrote a daily schedule drop-in; the timer now runs
# every 15 minutes and renews what is due, so a leftover daily override is removed.
SCHEDULE_DROPIN=/etc/systemd/system/ca-renew.timer.d/10-schedule.conf
if [[ -f "$SCHEDULE_DROPIN" ]] && grep -q '^# Written by ca init' "$SCHEDULE_DROPIN"; then
  rm -f "$SCHEDULE_DROPIN"; rmdir /etc/systemd/system/ca-renew.timer.d 2>/dev/null || true
  ui_note "Removed the old daily schedule override: the timer now runs every 15 minutes"
fi

if [[ "$SYSTEMD" == true ]]; then
  quiet systemctl daemon-reload
  # `ca uninstall` (without --purge) left a note of the timers that were running
  if [[ -f /var/lib/ca/.timers-enabled && -f /etc/ca/ca.conf ]]; then
    while IFS= read -r unit; do
      case "$unit" in
        ca-renew.timer|ca-ha.timer|ca-link.timer)
          if systemctl enable --now "$unit" >/dev/null 2>&1; then ui_note "Re-enabled $unit (it ran before the uninstall)"
          else ui_warn "Could not re-enable $unit: run systemctl enable --now $unit"; fi ;;
      esac
    done < /var/lib/ca/.timers-enabled
    rm -f /var/lib/ca/.timers-enabled
  fi
fi
stepdone "the 'ca' and 'ca-link' users, /etc/ca, /var/lib/ca, ca-renew.timer, ca-ha.timer, ca-link.timer"

# ── What next ───────────────────────────────────────────────────────────────
echo ""
ui_done "StarWalk CA v$VERSION is installed"
echo ""
echo "  Program   $BIN_LINK, run from $PREFIX/current"
echo "  Config    /etc/ca"
echo "  Data      /var/lib/ca"
echo ""
if [[ -f /etc/ca/ca.conf ]]; then
  echo "  The CA in /etc/ca was updated in place; nothing else changed."
  if [[ "$SYSTEMD" == true ]]; then
    echo "  Renewal timer: $(systemctl is-enabled ca-renew.timer 2>/dev/null || echo disabled)"
  fi
  echo ""
  ui_title "Next"
  echo "  sudo ca doctor"
elif [[ -f /opt/ca/config/ca.conf ]]; then
  echo "  A v0.1/0.2 CA was found in /opt/ca. It keeps working with this release"
  echo "  (its cron job now runs v$VERSION). Move it to the new layout when ready:"
  echo ""
  ui_title "Next"
  echo "  sudo ca migrate --layout --dry-run"
  echo "  sudo ca migrate --layout"
else
  ui_title "Next"
  echo "  sudo ca init"
  echo "  ${DIM}asks for a name, DNS name, admin e-mail and where to keep the passphrase${RESET}"
fi
echo ""
