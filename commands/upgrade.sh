#!/bin/bash
# commands/upgrade.sh — ca upgrade: move a tarball install to another release
#
#   ca upgrade 0.4.0                         download from GitHub releases, verify, install
#   ca upgrade --file starwalk-ca-1.2.0.tar.gz [--sha256 <hex> | --checksums SHA256SUMS]
#   ca upgrade --rollback                    back to the previous release
#   ca upgrade --list
#
# Every release tarball is checked against SHA256SUMS (and its sigstore
# signature when cosign is installed) before anything runs. State is
# snapshotted to /var/backups/starwalk-ca first. Package installs
# (.deb/.rpm) upgrade through apt/dnf instead.
#
# Up to 1.1.x the project was called CA-Control-Plane. Those releases keep their old file names and
# signatures, and only run from the old paths: going back to one moves the directories back first.

: "${CA_PREFIX:=/opt/starwalk-ca}"
: "${CA_OLD_PREFIX:=/opt/ca-control-plane}"
: "${CA_RELEASE_REPO:=Starwalk-Datacentre/starwalk-ca}"
: "${CA_SNAPSHOT_DIR:=/var/backups/starwalk-ca}"
: "${CA_OLD_SNAPSHOT_DIR:=/var/backups/ca-control-plane}"
CA_RENAMED_IN="1.2.0"        # the first release called Starwalk CA

cmd_upgrade() {
  local VERSION FILE SHA CHECKSUMS ROLLBACK LIST FORCE
  cli_begin "upgrade" "Upgrade (or roll back) a tarball install, verifying the release first (run as root)." "json dry-run yes"
  cli_arg VERSION
  cli_opt --version   str  VERSION   "Release to install from GitHub, e.g. 1.2.0"
  cli_opt --file      str  FILE      "Local release tarball instead of downloading"
  cli_opt --sha256    str  SHA       "Expected SHA-256 of --file"
  cli_opt --checksums str  CHECKSUMS "SHA256SUMS file listing --file"
  cli_opt --rollback  bool ROLLBACK  "Switch back to the previous release"
  cli_opt --list      bool LIST      "List installed releases"
  cli_opt --force     bool FORCE     "Reinstall even if that version is already current"
  cli_example "sudo ca upgrade 1.2.0"
  cli_example "sudo ca upgrade --file ./starwalk-ca-1.2.0.tar.gz --checksums ./SHA256SUMS"
  cli_example "sudo ca upgrade --rollback"
  cli_parse "$@"

  _upgrade_require_tarball_install
  local current previous
  current="$(readlink "$CA_PREFIX/current" 2>/dev/null || true)"; current="${current#releases/}"
  previous="$(readlink "$CA_PREFIX/previous" 2>/dev/null || true)"; previous="${previous#releases/}"

  if [[ "$LIST" == true ]]; then
    local r mark list=()
    for r in "$CA_PREFIX"/releases/*/; do
      r="$(basename "$r")"; mark=""
      [[ "$r" == "$current" ]] && mark=" (current)"
      [[ "$r" == "$previous" ]] && mark=" (previous)"
      say "  $r$mark"; list+=("$r")
    done
    [[ "$CA_JSON" == true ]] && json_out '{current: $c, previous: $p, releases: $r}' --arg c "$current" --arg p "$previous" \
      --argjson r "$(printf '%s\n' "${list[@]}" | jq -R . | jq -sc 'map(select(. != ""))')"
    return 0
  fi

  if [[ "$ROLLBACK" == true ]]; then
    [[ -n "$previous" && -f "$CA_PREFIX/releases/$previous/install.sh" ]] || die "$EX_PRECOND" "No previous release to roll back to"
    say "  Roll back: $current → $previous"
    [[ "$CA_DRY_RUN" == true ]] && { say "[dry-run] nothing changed"; return 0; }
    confirm "Roll back to $previous?" || { say "Aborted."; return 0; }
    _upgrade_snapshot "$current" "$previous"
    _upgrade_install "$CA_PREFIX/releases/$previous" || die "Rollback installer failed"
    _upgrade_completion_links
    ok "Rolled back to $previous (snapshot: $_UPGRADE_SNAPSHOT)"
    [[ "$CA_JSON" == true ]] && json_out '{ok: true, from: $f, to: $t}' --arg f "$current" --arg t "$previous"
    return 0
  fi

  [[ -n "$VERSION" || -n "$FILE" ]] || _cli_usage_error "Give a version, --file, --rollback or --list"
  require_cmd tar sha256sum
  local work; work="$(mktemp -d)"; _UPGRADE_WORK="$work"
  trap 'rm -rf "$_UPGRADE_WORK"' EXIT

  local tarball
  if [[ -n "$FILE" ]]; then
    [[ -r "$FILE" ]] || die "$EX_USAGE" "Cannot read $FILE"
    tarball="$FILE"
    [[ -z "$SHA" && -z "$CHECKSUMS" && -f "$(dirname "$FILE")/SHA256SUMS" ]] && CHECKSUMS="$(dirname "$FILE")/SHA256SUMS"
    [[ -n "$SHA" || -n "$CHECKSUMS" ]] || die "$EX_USAGE" "Give --sha256 or --checksums: release tarballs are never installed unverified"
  else
    VERSION="${VERSION#v}"
    [[ "$VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+([.-][A-Za-z0-9.]+)?$ ]] || die "$EX_USAGE" "Not a version: $VERSION"
    require_cmd curl
    local base="https://github.com/$CA_RELEASE_REPO/releases/download/v$VERSION"
    local asset signer="$CA_RELEASE_REPO"
    asset="starwalk-ca-$VERSION.tar.gz"
    if _upgrade_before_rename "$VERSION"; then
      asset="ca-control-plane-$VERSION.tar.gz"
      # signed under the repository's former name
      [[ "$CA_RELEASE_REPO" != Starwalk-Datacentre/starwalk-ca ]] || signer="($CA_RELEASE_REPO|Starwalk-Datacentre/CA-Control-Plane)"
    fi
    tarball="$work/$asset"
    info "Downloading v$VERSION from $CA_RELEASE_REPO..."
    curl -fsSL -o "$tarball" "$base/$asset" || die "Download failed: $base/$asset"
    curl -fsSL -o "$work/SHA256SUMS" "$base/SHA256SUMS" || die "Download failed: $base/SHA256SUMS"
    CHECKSUMS="$work/SHA256SUMS"
    if command -v cosign >/dev/null 2>&1; then
      curl -fsSL -o "$work/SHA256SUMS.sigstore.json" "$base/SHA256SUMS.sigstore.json" || die "Release has no signature bundle"
      cosign verify-blob --bundle "$work/SHA256SUMS.sigstore.json" \
        --certificate-identity-regexp "^https://github.com/$signer/\.github/workflows/release\.yml@refs/tags/v" \
        --certificate-oidc-issuer https://token.actions.githubusercontent.com \
        "$work/SHA256SUMS" >/dev/null 2>&1 || die "SHA256SUMS signature does not verify — refusing to upgrade"
      ok "Release signature verified (sigstore)"
    else
      warn "cosign not installed: checksums verified, signature not checked"
    fi
  fi

  # ── Verify ──
  local actual expected
  actual="$(sha256sum "$tarball" | awk '{print $1}')"
  if [[ -n "$SHA" ]]; then
    expected="$SHA"
  else
    expected="$(awk -v f="$(basename "$tarball")" '$2 == f || $2 == "*"f {print $1}' "$CHECKSUMS" | head -1)"
    [[ -n "$expected" ]] || die "$(basename "$tarball") is not listed in $CHECKSUMS"
  fi
  [[ "$actual" == "${expected,,}" ]] || die "Checksum mismatch for $(basename "$tarball") — refusing to install it"
  ok "Checksum verified"

  # ── Unpack and inspect ──
  tar -xzf "$tarball" -C "$work" || die "Not a valid tarball"
  local top
  top="$(find "$work" -mindepth 2 -maxdepth 2 -name install.sh -path '*/install.sh' -printf '%h\n' | head -1)"
  [[ -n "$top" && -f "$top/lib/core.sh" ]] || die "Tarball does not contain a Starwalk CA release"
  local new
  new="$(sed -n 's/^CA_VERSION="\(.*\)"$/\1/p' "$top/lib/core.sh")"
  [[ -n "$new" ]] || die "Cannot read the release version"
  [[ "$new" == "$current" && "$FORCE" != true ]] && { ok "Already on $new (use --force to reinstall)"; return 0; }

  say "  Upgrade: $current → $new"
  [[ "$CA_DRY_RUN" == true ]] && { say "[dry-run] verified, nothing installed"; return 0; }
  confirm "Install $new?" || { say "Aborted."; return 0; }

  _upgrade_snapshot "$current" "$new"
  _upgrade_install "$top" || die "Installer for $new failed — still on $current. Snapshot: $_UPGRADE_SNAPSHOT"
  _upgrade_completion_links
  _upgrade_prune
  ok "Upgraded $current → $new (rollback: sudo ca upgrade --rollback)"
  say "    State snapshot: $_UPGRADE_SNAPSHOT"
  [[ "$CA_JSON" == true ]] && json_out '{ok: true, from: $f, to: $t, snapshot: $s}' --arg f "$current" --arg t "$new" --arg s "$_UPGRADE_SNAPSHOT"
  return 0
}

# _upgrade_completion_links — a release before 1.0 has no completions/: going back to one
# would leave the shell completion links dangling, so remove ours
_upgrade_completion_links() {
  [[ -d "$CA_PREFIX/current/completions" ]] && return 0
  local link
  for link in /usr/share/bash-completion/completions/ca /usr/local/share/zsh/site-functions/_ca; do
    [[ -L "$link" && ( "$(readlink "$link")" == "$CA_PREFIX"/* || "$(readlink "$link")" == "$CA_OLD_PREFIX"/* ) ]] && rm -f "$link"
  done
  return 0
}

_upgrade_require_tarball_install() {
  local real; real="$(readlink -f "$CA_CODE_DIR")"
  case "$real" in
    "$CA_PREFIX"/releases/*|"$CA_OLD_PREFIX"/releases/*) return 0 ;;
    /usr/lib/starwalk-ca*|/usr/lib/ca-control-plane*) die "$EX_PRECOND" "Installed from a package — upgrade with apt/dnf" ;;
    *) die "$EX_PRECOND" "Running from $real, not an install.sh release — update the checkout and re-run install.sh" ;;
  esac
}

# _upgrade_before_rename <version> — released while the project was still CA-Control-Plane
_upgrade_before_rename() {
  [[ "$1" != "$CA_RENAMED_IN" && "$(printf '%s\n' "$1" "$CA_RENAMED_IN" | sort -V | head -1)" == "$1" ]]
}

# _upgrade_swap <from> <to> — move a real directory and leave a link where it was
_upgrade_swap() {
  local from="$1" to="$2"
  [[ -d "$from" && ! -L "$from" ]] || return 0
  if [[ -L "$to" ]]; then rm -f "$to"; fi
  [[ ! -e "$to" ]] || die "$EX_PRECOND" "Both $from and $to exist — move one of them away, then run this again"
  mv -T "$from" "$to" && ln -s "$to" "$from" || die "Could not move $from to $to"
}

# _upgrade_install <release dir> — run that release's installer. One from before the rename only
# knows the old paths (and its own upgrade and uninstall insist on them), so the directories move
# back first; the links left at the new paths keep this running command working.
_upgrade_install() {
  local dir="$1"
  if ! grep -qx 'PREFIX="/opt/ca-control-plane"' "$dir/install.sh" 2>/dev/null; then
    bash "$dir/install.sh" --no-deps >/dev/null
    return
  fi
  _upgrade_swap "$CA_PREFIX" "$CA_OLD_PREFIX"
  _upgrade_swap "$CA_SNAPSHOT_DIR" "$CA_OLD_SNAPSHOT_DIR"
  [[ "$dir" != "$CA_PREFIX"/* ]] || dir="$CA_OLD_PREFIX${dir#"$CA_PREFIX"}"
  if ! bash "$dir/install.sh" --no-deps >/dev/null; then
    _upgrade_swap "$CA_OLD_PREFIX" "$CA_PREFIX"
    _upgrade_swap "$CA_OLD_SNAPSHOT_DIR" "$CA_SNAPSHOT_DIR"
    return 1
  fi
  rm -f "${CA_SYSTEM_ETC:-/etc}/sysusers.d/starwalk-ca.conf" "${CA_SYSTEM_ETC:-/etc}/tmpfiles.d/starwalk-ca.conf" 2>/dev/null || true
}

# Local, same-host snapshot of state (not a portable backup: sealed
# credentials stay sealed). Keeps the newest 5.
_upgrade_snapshot() {
  local from="$1" to="$2" paths=() p
  for p in "$CA_ETC_DIR" "$CA_STATE_DIR"; do [[ -e "$p" ]] && paths+=("$p"); done
  install -d -m 700 "$CA_SNAPSHOT_DIR"
  _UPGRADE_SNAPSHOT="$CA_SNAPSHOT_DIR/pre-upgrade-$from-to-$to-$(date -u +%Y%m%dT%H%M%SZ).tar"
  if (( ${#paths[@]} )); then
    (umask 077; tar -cf "$_UPGRADE_SNAPSHOT" "${paths[@]}" 2>/dev/null) || die "Could not snapshot state to $_UPGRADE_SNAPSHOT"
  else
    (umask 077; tar -cf "$_UPGRADE_SNAPSHOT" --files-from /dev/null)
  fi
  find "$CA_SNAPSHOT_DIR" -maxdepth 1 -name 'pre-upgrade-*.tar' -printf '%T@ %p\n' | sort -rn | awk 'NR > 5 {print $2}' | xargs -r rm -f
}

# Keep current, previous and the two newest others
_upgrade_prune() {
  local cur prev r keep=()
  cur="$(readlink "$CA_PREFIX/current")"; cur="${cur#releases/}"
  prev="$(readlink "$CA_PREFIX/previous" 2>/dev/null || true)"; prev="${prev#releases/}"
  while IFS= read -r r; do keep+=("$r"); done < <(ls -1t "$CA_PREFIX/releases" | head -2)
  for r in "$CA_PREFIX"/releases/*/; do
    r="$(basename "$r")"
    [[ "$r" == "$cur" || "$r" == "$prev" || " ${keep[*]} " == *" $r "* ]] && continue
    rm -rf "${CA_PREFIX:?}/releases/$r"
  done
}
