#!/bin/bash
# install.sh — install or update Starwalk CA from this directory.
#
# Installs software only, and is safe to re-run:
#   code       /opt/starwalk-ca/releases/<version>, `current` symlink, /usr/bin/ca, shell completions
#   account    'ca' system user (sysusers.d)
#   dirs       /etc/ca, /var/lib/ca, /run/ca (tmpfiles.d)
#   units      ca-renew.service + ca-renew.timer, ca-ha.service + ca-ha.timer (hardened, run as 'ca')
#   deps       a 2.0 release: curl (for `ca upgrade` and mail notifications), nothing else
#
# A 2.0 release tarball holds the compiled `ca`, which needs no other tools. A source checkout
# holds the 1.2.x Bash `ca` instead (the reference the test suites compare 2.0 with): installing
# that still pulls in what 1.2.x needs (jq, openssh client, openssl, sshpass, util-linux; step
# and gum as checksum-pinned downloads).
#
# It never creates or touches a CA. After installing:  sudo ca init --name "<name>"
# Up to 1.1.x the project was called CA-Control-Plane: an install of that name is moved to the new
# paths, with links left at the old ones.
# A v0.1/0.2 install in /opt/ca keeps working; move it with:  sudo ca migrate --layout
#
# Usage: sudo bash install.sh [--no-deps] [--yes]

set -euo pipefail

SRC_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PREFIX="/opt/starwalk-ca"
OLD_PREFIX="/opt/ca-control-plane"            # 1.1.x and earlier
SNAPSHOTS="/var/backups/starwalk-ca"
OLD_SNAPSHOTS="/var/backups/ca-control-plane"
BIN_LINK="/usr/bin/ca"
LEGACY_LINK="/usr/local/bin/ca"

INSTALL_DEPS=true
for a in "$@"; do
  case "$a" in
    --no-deps) INSTALL_DEPS=false ;;
    --yes|-y)  ;;   # accepted for scripts; the installer never prompts
    --help|-h) sed -n '2,22p' "$0"; exit 0 ;;
    *) echo "Unknown option: $a" >&2; exit 64 ;;
  esac
done

if [[ -t 1 && -z "${NO_COLOR:-}" ]]; then
  RED=$'\033[0;31m' GREEN=$'\033[0;32m' YELLOW=$'\033[1;33m' CYAN=$'\033[0;36m' BOLD=$'\033[1m' RESET=$'\033[0m'
else
  RED="" GREEN="" YELLOW="" CYAN="" BOLD="" RESET=""
fi
info()    { echo "${CYAN}[*]${RESET} $*"; }
ok()      { echo "${GREEN}[✓]${RESET} $*"; }
warn()    { echo "${YELLOW}[!]${RESET} $*" >&2; }
fail()    { echo "${RED}[✗]${RESET} $*" >&2; exit 1; }
heading() { echo ""; echo "${BOLD}$*${RESET}"; }

VERSION="$(sed -n 's/^CA_VERSION="\(.*\)"$/\1/p' "$SRC_DIR/lib/core.sh")"
[[ -n "$VERSION" ]] || fail "Cannot read CA_VERSION from $SRC_DIR/lib/core.sh"
RELEASE_DIR="$PREFIX/releases/$VERSION"

# BINARY=true: a 2.0 release (`ca` is the compiled binary). false: the 1.2.x Bash `ca`.
BINARY=false
[[ "$(LC_ALL=C head -c 4 "$SRC_DIR/ca" 2>/dev/null || true)" == $'\177ELF' ]] && BINARY=true

echo ""
echo "${BOLD}Starwalk CA installer — v$VERSION${RESET}"

# ── Preflight ───────────────────────────────────────────────────────────────
heading "Preflight"

[[ "$EUID" -eq 0 ]] || fail "Run as root: sudo bash install.sh"
(( BASH_VERSINFO[0] > 4 || (BASH_VERSINFO[0] == 4 && BASH_VERSINFO[1] >= 4) )) || fail "bash >= 4.4 required (found $BASH_VERSION)"

PKG=""
if   command -v apt-get >/dev/null 2>&1; then PKG=apt
elif command -v dnf     >/dev/null 2>&1; then PKG=dnf
elif command -v pacman  >/dev/null 2>&1; then PKG=pacman
fi
# Subshell: os-release defines VERSION, which must not clobber ours
OS_NAME="$( (. /etc/os-release 2>/dev/null && echo "${PRETTY_NAME:-}") || true)"
ok "OS: ${OS_NAME:-unknown} (package manager: ${PKG:-none})"

SYSTEMD=false
if [[ -d /run/systemd/system ]] && command -v systemctl >/dev/null 2>&1; then
  SYSTEMD=true
  ok "systemd $(systemctl --version | awk 'NR==1{print $2}')"
else
  warn "systemd is not running (container?) — units are installed but nothing is enabled"
fi

if [[ "$SYSTEMD" == true ]] && command -v timedatectl >/dev/null 2>&1; then
  if [[ "$(timedatectl show -p NTPSynchronized --value 2>/dev/null)" == yes ]]; then
    ok "Clock synchronised (NTP)"
  else
    warn "Clock is not NTP-synchronised. Short-lived certificates need accurate time:"
    warn "  enable chrony or systemd-timesyncd before going to production"
  fi
fi

avail_mb="$(df -Pm /opt 2>/dev/null | awk 'NR==2{print $4}')"
[[ -n "$avail_mb" && "$avail_mb" -lt 100 ]] && fail "Less than 100 MB free under /opt"

# ── Dependencies ────────────────────────────────────────────────────────────
heading "Dependencies"

if [[ "$BINARY" == true ]]; then
  # The 2.0 binary signs, talks SSH, draws `ca tui` and parses JSON itself. It runs curl
  # only to download a release (`ca upgrade`) and to send mail notifications.
  if [[ "$INSTALL_DEPS" == true ]] && ! command -v curl >/dev/null 2>&1; then
    case "$PKG" in
      apt)    DEBIAN_FRONTEND=noninteractive apt-get update -q >/dev/null
              DEBIAN_FRONTEND=noninteractive apt-get install -y -q --no-install-recommends curl ca-certificates >/dev/null ;;
      dnf)    dnf install -y -q curl ca-certificates >/dev/null ;;
      pacman) pacman -S --noconfirm --needed curl ca-certificates >/dev/null ;;
    esac
  fi
  if command -v curl >/dev/null 2>&1; then ok "curl present (ca upgrade, mail notifications)"
  else warn "curl is not installed: 'ca upgrade' and mail notifications need it, nothing else does"; fi
  ok "No other tools needed: ca is one static binary"
  # 1.2.x put step and gum here (packaging/install-tools.sh). They are left alone because
  # something else may use them; 2.0 never runs them.
  left=()
  for t in step gum; do [[ -x "/usr/local/bin/$t" ]] && left+=("/usr/local/bin/$t"); done
  if (( ${#left[@]} )); then
    info "1.2.x installed ${left[*]}, which 2.0 never runs. If nothing else here needs it: sudo rm ${left[*]}"
  fi
else
  if [[ "$INSTALL_DEPS" == true ]]; then
    case "$PKG" in
      apt)
        DEBIAN_FRONTEND=noninteractive apt-get update -q >/dev/null
        DEBIAN_FRONTEND=noninteractive apt-get install -y -q --no-install-recommends \
          jq openssh-client openssl sshpass util-linux bsdextrautils curl ca-certificates >/dev/null ;;
      dnf)
        # Rocky/RHEL 9 images carry curl-minimal, which conflicts with the full curl package
        dnf_pkgs=(jq openssh-clients openssl util-linux ca-certificates)
        command -v curl >/dev/null 2>&1 || dnf_pkgs+=(curl)
        dnf install -y -q "${dnf_pkgs[@]}" >/dev/null
        dnf install -y -q sshpass >/dev/null 2>&1 || warn "sshpass not found — enable EPEL (dnf install epel-release) for node enrollment" ;;
      pacman)
        pacman -S --noconfirm --needed jq openssh openssl sshpass util-linux curl ca-certificates >/dev/null ;;
      *) warn "No supported package manager — install jq, openssh client, openssl, sshpass, util-linux yourself" ;;
    esac
  fi

  missing=()
  for c in jq ssh ssh-keygen ssh-keyscan openssl flock setpriv column timeout curl; do
    command -v "$c" >/dev/null 2>&1 || missing+=("$c")
  done
  (( ${#missing[@]} == 0 )) || fail "Missing commands: ${missing[*]}"
  command -v sshpass >/dev/null 2>&1 || warn "sshpass missing — needed only to enroll nodes"
  ok "Base tools present"

  # step signs the certificates (required); gum draws `ca tui` (everything else works without it).
  # Both come from packaging/install-tools.sh: pinned versions, SHA-256 checked, /usr/local/bin,
  # and only when not already on PATH (so this is a no-op on a re-run or an upgrade). --no-deps
  # skips the distribution packages above, not these; CA_SKIP_TOOLS=1 skips them too (air-gapped).
  bash "$SRC_DIR/packaging/install-tools.sh" step || true
  bash "$SRC_DIR/packaging/install-tools.sh" gum  || warn "gum not installed — 'ca tui' needs it; retry: sudo bash $PREFIX/current/packaging/install-tools.sh gum"
  command -v step >/dev/null 2>&1 || fail "The step CLI is not installed — put it on PATH (https://smallstep.com/docs/step-cli/installation) and re-run"
  ok "step CLI: $(step version 2>/dev/null | head -1)"
  if command -v gum >/dev/null 2>&1; then ok "gum: $(gum --version 2>/dev/null | head -1)  (ca tui)"
  else warn "gum is not installed — optional, only 'ca tui' needs it"; fi
fi

# ── Code ────────────────────────────────────────────────────────────────────
heading "Install v$VERSION"

# move_renamed <old> <new> — a directory that carried the project's former name moves to the new
# one. The link left behind keeps a running `ca upgrade` (it started under the old path), cron lines
# and scripts working.
move_renamed() {
  local old="$1" new="$2"
  [[ -d "$old" && ! -L "$old" ]] || return 0
  # after `ca upgrade --rollback` to 1.1.x the new path is the link and the old one the directory
  if [[ -L "$new" && "$(readlink "$new")" == "$old" ]]; then rm -f "$new"; fi
  [[ ! -e "$new" && ! -L "$new" ]] || fail "Both $old and $new exist — move one of them away, then run this again"
  mv -T "$old" "$new" || fail "Could not move $old to $new — nothing was changed"
  ln -s "$new" "$old"
  ok "Moved $old → $new (the old path now links to it)"
}
move_renamed "$OLD_PREFIX" "$PREFIX"
move_renamed "$OLD_SNAPSHOTS" "$SNAPSHOTS"

mkdir -p "$PREFIX/releases"
staging="$PREFIX/releases/.$VERSION.new"
rm -rf "$staging"
mkdir -p "$staging"
if [[ "$BINARY" == true ]]; then
  # Only what 2.0 uses (packaging/release-tarball.sh lists why each one is needed). The release
  # directory stays complete enough to run this installer again: `ca upgrade --rollback` does.
  mkdir -p "$staging/lib" "$staging/node" "$staging/packaging"
  cp -R "$SRC_DIR/ca" "$SRC_DIR/install.sh" "$SRC_DIR/templates" "$SRC_DIR/completions" "$staging/"
  cp "$SRC_DIR/lib/core.sh" "$staging/lib/"
  cp "$SRC_DIR/node/install.sh" "$staging/node/"
  cp -R "$SRC_DIR/packaging/systemd" "$SRC_DIR/packaging/sysusers.d" "$SRC_DIR/packaging/tmpfiles.d" "$staging/packaging/"
  cp "$SRC_DIR/packaging/repair-credential.sh" "$SRC_DIR/packaging/restore-timers.sh" "$staging/packaging/"
else
  cp -R "$SRC_DIR/ca" "$SRC_DIR/install.sh" "$SRC_DIR/commands" "$SRC_DIR/lib" "$SRC_DIR/node" "$SRC_DIR/packaging" "$SRC_DIR/templates" "$SRC_DIR/completions" "$staging/"
fi
for f in README.md LICENSE CHANGELOG.md SECURITY.md; do [[ -f "$SRC_DIR/$f" ]] && cp "$SRC_DIR/$f" "$staging/"; done
[[ -d "$SRC_DIR/docs" ]] && cp -R "$SRC_DIR/docs" "$staging/"
chown -R root:root "$staging"
find "$staging" -type d -exec chmod 755 {} +
find "$staging" -type f -exec chmod 644 {} +
chmod 755 "$staging/ca" "$staging/install.sh" "$staging/node/install.sh" "$staging/packaging/"*.sh 2>/dev/null || true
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
# v0.1/0.2 put the CLI in /usr/local/bin (earlier in PATH, used by their cron line)
if [[ -L "$LEGACY_LINK" || -e "$LEGACY_LINK" ]]; then
  ln -sfn "$PREFIX/current/ca" "$LEGACY_LINK"
fi
ok "Release $RELEASE_DIR is current; $BIN_LINK → $PREFIX/current/ca"

# Shell completion: symlinks into `current`, so an upgrade updates them too. zsh: the
# /usr/local site-functions directory is in every distribution's default $fpath (Debian's
# zsh does not search /usr/share/zsh/site-functions)
install -d /usr/share/bash-completion/completions /usr/local/share/zsh/site-functions
ln -sfn "$PREFIX/current/completions/ca.bash" /usr/share/bash-completion/completions/ca
ln -sfn "$PREFIX/current/completions/_ca" /usr/local/share/zsh/site-functions/_ca
# 1.0.0 release candidates linked it here, where Debian's zsh never looks
rc_link="$(readlink /usr/share/zsh/site-functions/_ca 2>/dev/null || true)"
if [[ "$rc_link" == "$PREFIX"/* || "$rc_link" == "$OLD_PREFIX"/* ]]; then
  rm -f /usr/share/zsh/site-functions/_ca
fi

# ── System integration ──────────────────────────────────────────────────────
heading "System integration"

install -D -m 644 "$SRC_DIR/packaging/sysusers.d/starwalk-ca.conf" /etc/sysusers.d/starwalk-ca.conf
install -D -m 644 "$SRC_DIR/packaging/tmpfiles.d/starwalk-ca.conf" /etc/tmpfiles.d/starwalk-ca.conf
rm -f /etc/sysusers.d/ca-control-plane.conf /etc/tmpfiles.d/ca-control-plane.conf
install -D -m 644 "$SRC_DIR/packaging/systemd/ca-renew.service" /etc/systemd/system/ca-renew.service
install -D -m 644 "$SRC_DIR/packaging/systemd/ca-renew.timer"   /etc/systemd/system/ca-renew.timer
install -D -m 644 "$SRC_DIR/packaging/systemd/ca-ha.service"    /etc/systemd/system/ca-ha.service
install -D -m 644 "$SRC_DIR/packaging/systemd/ca-ha.timer"      /etc/systemd/system/ca-ha.timer
# an existing CA keeps its sealed passphrase, but `ca uninstall` removed the drop-in that hands it to the timer
sh "$SRC_DIR/packaging/repair-credential.sh" || warn "could not restore the passphrase drop-in for ca-renew.service — see packaging/repair-credential.sh"

if command -v systemd-sysusers >/dev/null 2>&1; then
  systemd-sysusers /etc/sysusers.d/starwalk-ca.conf
elif ! id ca >/dev/null 2>&1; then
  useradd --system --home-dir /var/lib/ca --no-create-home --shell /usr/sbin/nologin --comment "Starwalk CA" ca
fi
id ca >/dev/null 2>&1 || fail "Could not create the 'ca' system user"
ok "System user: $(id ca)"

# 1.2.x: renewals run as 'ca', so step must be executable by it. Installers before
# v0.3 used a bare `chmod +x`, which honours the umask and can leave step 0700.
STEP_BIN=""
[[ "$BINARY" == true ]] || STEP_BIN="$(command -v step || true)"
if [[ -n "$STEP_BIN" ]] && ! (cd / && setpriv --reuid=ca --regid=ca --clear-groups env HOME=/var/lib/ca "$STEP_BIN" version >/dev/null 2>&1); then
  if [[ -f "$STEP_BIN" && ! -L "$STEP_BIN" && "$STEP_BIN" == /usr/local/bin/* ]]; then
    old_mode="$(stat -c %a "$STEP_BIN" 2>/dev/null || echo "?")"
    chmod 755 "$STEP_BIN"
    ok "Made $STEP_BIN executable for the ca user (was $old_mode)"
  else
    warn "$STEP_BIN is not executable by the 'ca' user — renewals will fail until that is fixed"
  fi
fi

if command -v systemd-tmpfiles >/dev/null 2>&1 && [[ "$SYSTEMD" == true ]]; then
  systemd-tmpfiles --create /etc/tmpfiles.d/starwalk-ca.conf
else
  install -d -m 750 -o root -g ca /etc/ca
  install -d -m 700 -o ca -g ca /var/lib/ca /run/ca
fi
ok "Directories: /etc/ca /var/lib/ca /run/ca"

# Before 0.6 `ca init --renew-at` wrote a daily schedule drop-in; the timer now runs
# every 15 minutes and renews what is due, so a leftover daily override is removed.
SCHEDULE_DROPIN=/etc/systemd/system/ca-renew.timer.d/10-schedule.conf
if [[ -f "$SCHEDULE_DROPIN" ]] && grep -q '^# Written by ca init' "$SCHEDULE_DROPIN"; then
  rm -f "$SCHEDULE_DROPIN"; rmdir /etc/systemd/system/ca-renew.timer.d 2>/dev/null || true
  ok "Removed the old daily schedule override — the timer now runs every 15 minutes"
fi

if [[ "$SYSTEMD" == true ]]; then
  systemctl daemon-reload
  ok "Units installed: ca-renew.service/.timer, ca-ha.service/.timer (the HA timer is enabled by: ca ha standby add)"
  # `ca uninstall` (without --purge) left a note of the timers that were running
  if [[ -f /var/lib/ca/.timers-enabled && -f /etc/ca/ca.conf ]]; then
    while IFS= read -r unit; do
      case "$unit" in
        ca-renew.timer|ca-ha.timer) systemctl enable --now "$unit" >/dev/null 2>&1 && ok "Re-enabled $unit (it ran before the uninstall)" \
                                      || warn "Could not re-enable $unit — run: systemctl enable --now $unit" ;;
      esac
    done < /var/lib/ca/.timers-enabled
    rm -f /var/lib/ca/.timers-enabled
  fi
fi

# ── What next ───────────────────────────────────────────────────────────────
heading "Done — ca v$VERSION"
echo ""
if [[ -f /etc/ca/ca.conf ]]; then
  echo "  Existing CA in /etc/ca + /var/lib/ca: updated in place, nothing else changed."
  [[ "$SYSTEMD" == true ]] && echo "  Timer: $(systemctl is-enabled ca-renew.timer 2>/dev/null || echo disabled)"
elif [[ -f /opt/ca/config/ca.conf ]]; then
  echo "  A v0.1/0.2 CA was found in /opt/ca. It keeps working with this release"
  echo "  (its cron job now runs v$VERSION). Move it to the new layout when ready:"
  echo ""
  echo "    sudo ca migrate --layout --dry-run"
  echo "    sudo ca migrate --layout"
else
  echo "  Create the CA:"
  echo ""
  echo "    sudo ca init --name \"<your datacenter>\""
fi
echo ""
