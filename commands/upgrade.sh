#!/bin/bash
# commands/upgrade.sh — ca upgrade: move an install to another release
#
#   ca upgrade                               the newest release: show it, ask, install
#   ca upgrade 1.2.0                         that one: download from GitHub releases, verify, install
#   ca upgrade --file starwalk-ca-1.2.0.tar.gz [--sha256 <hex> | --checksums SHA256SUMS]
#   ca upgrade --rollback                    back to the previous release (tarball installs)
#   ca upgrade --list
#
# Tarball installs switch to another release directory. Package installs (.deb/.rpm) get
# that release's package from GitHub, installed with apt or dnf: there is no package
# repository yet. Either way the download is checked against SHA256SUMS (and its sigstore
# signature when cosign is installed) before anything runs, and state is snapshotted to
# /var/backups/starwalk-ca first. With no version named, commands/update.sh (also 'ca update')
# finds the newest release and comes back through here.
#
# Up to 1.1.x the project was called CA-Control-Plane. Those releases keep their old file names and
# signatures, and only run from the old paths: going back to one moves the directories back first.

: "${CA_PREFIX:=/opt/starwalk-ca}"
: "${CA_OLD_PREFIX:=/opt/ca-control-plane}"
: "${CA_RELEASE_REPO:=Starwalk-Datacentre/starwalk-ca}"
: "${CA_SNAPSHOT_DIR:=/var/backups/starwalk-ca}"
: "${CA_OLD_SNAPSHOT_DIR:=/var/backups/ca-control-plane}"
: "${CA_PACKAGE_DIR:=/usr/lib/starwalk-ca}"     # where the .deb/.rpm put the code
CA_RENAMED_IN="1.2.0"        # the first release called Starwalk CA

cmd_upgrade() {
  local VERSION FILE SHA CHECKSUMS ROLLBACK LIST FORCE
  cli_begin "upgrade" "Install the newest release, or the version you name, after verifying it and asking you; roll back a tarball install (run as root)." "json dry-run yes"
  cli_arg VERSION
  cli_opt --version   str  VERSION   "Release to install, e.g. 1.2.0 (default: the newest)"
  cli_opt --file      str  FILE      "Local release tarball instead of downloading (tarball installs)"
  cli_opt --sha256    str  SHA       "Expected SHA-256 of --file"
  cli_opt --checksums str  CHECKSUMS "SHA256SUMS file listing --file"
  cli_opt --rollback  bool ROLLBACK  "Switch back to the previous release (tarball installs)"
  cli_opt --list      bool LIST      "List installed releases"
  cli_opt --force     bool FORCE     "Reinstall even if that version is already current"
  cli_example "sudo ca upgrade                   # the newest release"
  cli_example "sudo ca upgrade 1.2.0"
  cli_example "sudo ca upgrade --file ./starwalk-ca-1.2.0.tar.gz --checksums ./SHA256SUMS"
  cli_example "sudo ca upgrade --rollback"
  cli_parse "$@"

  # no version named: find the newest, say what it is, and ask before installing
  if [[ -z "$VERSION$FILE" && "$ROLLBACK" != true && "$LIST" != true ]]; then
    [[ -z "$SHA$CHECKSUMS" ]] || _cli_usage_error "--sha256 and --checksums go with --file"
    local latest_args=()
    [[ "$FORCE" == true ]] && latest_args+=(--force)
    # shellcheck source=update.sh
    source "$CA_CODE_DIR/commands/update.sh"
    cmd_update "${latest_args[@]}"
    return
  fi

  local kind; kind="$(_upgrade_install_kind)"
  if [[ "$kind" == deb || "$kind" == rpm ]]; then
    [[ "$ROLLBACK" != true ]] || die "$EX_PRECOND" "A package install keeps one version: go back by installing the one you want: sudo ca upgrade <version>"
    if [[ -n "$FILE" ]]; then
      if [[ "$kind" == deb ]]; then die "$EX_USAGE" "--file is for tarball installs; install a downloaded package with: sudo apt install ./<file>.deb"
      else die "$EX_USAGE" "--file is for tarball installs; install a downloaded package with: sudo dnf install ./<file>.rpm"; fi
    fi
    if [[ "$LIST" == true ]]; then
      say "  $CA_VERSION (installed $kind package)"
      [[ "$CA_JSON" == true ]] && json_out '{current: $c, previous: null, releases: [$c], package: $k}' --arg c "$CA_VERSION" --arg k "$kind"
      return 0
    fi
    _upgrade_package "$kind" "$VERSION" "$FORCE"
    return
  fi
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
    local asset signer=""
    asset="starwalk-ca-$VERSION.tar.gz"
    if _upgrade_before_rename "$VERSION"; then
      asset="ca-control-plane-$VERSION.tar.gz"
      # signed under the repository's former name
      [[ "$CA_RELEASE_REPO" != Starwalk-Datacentre/starwalk-ca ]] || signer="($CA_RELEASE_REPO|Starwalk-Datacentre/CA-Control-Plane)"
    fi
    tarball="$work/$asset"
    info "Downloading v$VERSION from $CA_RELEASE_REPO..."
    curl -fsSL -o "$tarball" "$base/$asset" || die "Download failed: $base/$asset"
    _upgrade_fetch_sums "$VERSION" "$work" "$signer"
    CHECKSUMS="$work/SHA256SUMS"
  fi

  # ── Verify ──
  _upgrade_check_sum "$tarball" "$CHECKSUMS" "$SHA"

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

# _upgrade_install_kind — how this copy of ca was installed: tarball (install.sh release),
# deb or rpm (the package), package (a package neither dpkg nor rpm owns) or source
_upgrade_install_kind() {
  local real pkg
  real="$(readlink -f "$CA_CODE_DIR")"
  pkg="$(readlink -f "$CA_PACKAGE_DIR" 2>/dev/null || printf '%s' "$CA_PACKAGE_DIR")"
  case "$real" in
    "$CA_PREFIX"/releases/*|"$CA_OLD_PREFIX"/releases/*) echo tarball ;;
    "$pkg"|"$pkg"/*|/usr/lib/starwalk-ca*|/usr/lib/ca-control-plane*)
      if [[ "$(dpkg-query -W -f='${db:Status-Status}' starwalk-ca 2>/dev/null || true)" == installed ]]; then echo deb
      elif command -v rpm >/dev/null 2>&1 && rpm -q starwalk-ca >/dev/null 2>&1; then echo rpm
      else echo package; fi ;;
    *) echo source ;;
  esac
}

# _upgrade_newer <a> <b> — is release a newer than b?
_upgrade_newer() {
  [[ "$1" != "$2" && "$(printf '%s\n' "$1" "$2" | sort -V | tail -1)" == "$1" ]]
}

# _upgrade_latest — the newest release (not a pre-release) of $CA_RELEASE_REPO. GitHub's
# releases/latest page redirects to its tag; that costs no API quota. The API is the fallback.
_upgrade_latest() {
  local url tag=""
  url="$(curl -fsSIL --max-time 30 -o /dev/null -w '%{url_effective}' "https://github.com/$CA_RELEASE_REPO/releases/latest" 2>/dev/null)" || url=""
  [[ "$url" == */releases/tag/* ]] && tag="${url##*/releases/tag/}"
  if [[ -z "$tag" ]]; then
    tag="$(curl -fsSL --max-time 30 "https://api.github.com/repos/$CA_RELEASE_REPO/releases/latest" 2>/dev/null \
           | jq -r '.tag_name // empty' 2>/dev/null)" || tag=""
  fi
  tag="${tag#v}"
  [[ "$tag" =~ ^[0-9]+\.[0-9]+\.[0-9]+([.-][A-Za-z0-9.]+)?$ ]] || return 1
  printf '%s\n' "$tag"
}

# _upgrade_fetch_sums <version> <dir> [signer] — the release's SHA256SUMS into <dir>, its sigstore
# signature checked when cosign is installed. signer: the repository the signature must name
# (a regex; default $CA_RELEASE_REPO).
_upgrade_fetch_sums() {
  local version="$1" dir="$2" signer="${3:-$CA_RELEASE_REPO}"
  local base="https://github.com/$CA_RELEASE_REPO/releases/download/v$version"
  curl -fsSL -o "$dir/SHA256SUMS" "$base/SHA256SUMS" || die "Download failed: $base/SHA256SUMS"
  if command -v cosign >/dev/null 2>&1; then
    curl -fsSL -o "$dir/SHA256SUMS.sigstore.json" "$base/SHA256SUMS.sigstore.json" || die "Release has no signature bundle"
    cosign verify-blob --bundle "$dir/SHA256SUMS.sigstore.json" \
      --certificate-identity-regexp "^https://github.com/$signer/\.github/workflows/release\.yml@refs/tags/v" \
      --certificate-oidc-issuer https://token.actions.githubusercontent.com \
      "$dir/SHA256SUMS" >/dev/null 2>&1 || die "SHA256SUMS signature does not verify — refusing to upgrade"
    ok "Release signature verified (sigstore)"
  else
    warn "cosign not installed: checksums verified, signature not checked"
  fi
}

# _upgrade_check_sum <file> <SHA256SUMS> [expected sha] — the file matches its listed checksum
_upgrade_check_sum() {
  local file="$1" sums="$2" expected="${3:-}" actual
  actual="$(sha256sum "$file" | awk '{print $1}')"
  if [[ -z "$expected" ]]; then
    expected="$(awk -v f="$(basename "$file")" '$2 == f || $2 == "*"f {print $1}' "$sums" | head -1)"
    [[ -n "$expected" ]] || die "$(basename "$file") is not listed in $sums"
  fi
  [[ "$actual" == "${expected,,}" ]] || die "Checksum mismatch for $(basename "$file") — refusing to install it"
  ok "Checksum verified"
}

# _upgrade_package <deb|rpm> <version> [force] — install that release's package from GitHub:
# found in its SHA256SUMS, checked, and installed with apt-get or dnf (yum) so that its
# dependencies are resolved. A package upgrade keeps the timers as they are.
_upgrade_package() {
  local kind="$1" version="${2#v}" force="${3:-false}" current="$CA_VERSION"
  [[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+([.-][A-Za-z0-9.]+)?$ ]] || die "$EX_USAGE" "Not a version: $version"
  if _upgrade_before_rename "$version"; then
    die "$EX_PRECOND" "Releases before $CA_RENAMED_IN were packaged as ca-control-plane, and installing one would replace this package and leave the renewal timer disabled. Install it by hand if you must (docs/migration.md), then: sudo systemctl enable --now ca-renew.timer"
  fi
  if [[ "$version" == "$current" && "$force" != true ]]; then
    ok "Already on $version (use --force to reinstall)"
    [[ "$CA_JSON" == true ]] && json_out '{ok: true, from: $c, to: $c, changed: false}' --arg c "$current"
    return 0
  fi
  require_cmd curl sha256sum
  local pm="" re
  if [[ "$kind" == deb ]]; then
    require_cmd apt-get dpkg-deb
    re='^starwalk-ca_[^ /]+_all\.deb$'
  else
    require_cmd rpm
    if command -v dnf >/dev/null 2>&1; then pm=dnf; elif command -v yum >/dev/null 2>&1; then pm=yum
    else die "$EX_PRECOND" "Neither dnf nor yum is installed"; fi
    re='^starwalk-ca-[^ /]+\.noarch\.rpm$'
  fi

  local work; work="$(mktemp -d)"; _UPGRADE_WORK="$work"
  trap 'rm -rf "$_UPGRADE_WORK"' EXIT
  chmod 755 "$work"            # apt fetches local files as its _apt user
  info "Downloading the v$version $kind package from $CA_RELEASE_REPO..."
  _upgrade_fetch_sums "$version" "$work"
  local asset file
  asset="$(awk '{f = $2; sub(/^\*/, "", f); print f}' "$work/SHA256SUMS" | grep -E "$re" | head -1 || true)"
  [[ -n "$asset" ]] || die "Release v$version has no $kind package"
  file="$work/$asset"
  curl -fsSL -o "$file" "https://github.com/$CA_RELEASE_REPO/releases/download/v$version/$asset" \
    || die "Download failed: $asset"
  _upgrade_check_sum "$file" "$work/SHA256SUMS"
  chmod 644 "$file"

  # it must be the package it claims to be
  local name pv
  if [[ "$kind" == deb ]]; then
    name="$(dpkg-deb -f "$file" Package 2>/dev/null || true)"; pv="$(dpkg-deb -f "$file" Version 2>/dev/null || true)"
  else
    name="$(rpm -qp --qf '%{NAME}' "$file" 2>/dev/null || true)"; pv="$(rpm -qp --qf '%{VERSION}' "$file" 2>/dev/null || true)"
  fi
  [[ "$name" == starwalk-ca ]] || die "$asset is not the starwalk-ca package (it says '${name:-nothing}') — refusing to install it"
  [[ "${pv//\~/-}" == "${version%%[-+]*}"* ]] || die "$asset is version '$pv', not $version — refusing to install it"

  local how=upgrade
  if [[ "$version" == "$current" ]]; then how=reinstall
  elif _upgrade_newer "$current" "$version"; then how=downgrade; fi
  local verb=Upgrade done=Upgraded
  [[ "$how" == downgrade ]] && verb=Downgrade done=Downgraded
  [[ "$how" == reinstall ]] && verb=Reinstall done=Reinstalled
  say "  $verb: $current → $version ($kind package)"
  [[ "$CA_DRY_RUN" == true ]] && { say "[dry-run] verified, nothing installed"; return 0; }
  confirm "Install $version?" || { say "Aborted."; return 0; }

  _upgrade_snapshot "$current" "$version"
  local log="$work/install.log" rc=0
  if [[ "$kind" == deb ]]; then
    local opts=(-y -q --allow-downgrades)
    [[ "$how" == reinstall ]] && opts+=(--reinstall)
    DEBIAN_FRONTEND=noninteractive apt-get install "${opts[@]}" "$file" >"$log" 2>&1 || rc=$?
  else
    local op=install
    [[ "$how" == downgrade ]] && op=downgrade
    [[ "$how" == reinstall ]] && op=reinstall
    "$pm" "$op" -y -q "$file" >"$log" 2>&1 || rc=$?
  fi
  if (( rc != 0 )); then
    tail -n 20 "$log" >&2
    die "Installing $asset failed — still on $current. Snapshot: $_UPGRADE_SNAPSHOT"
  fi
  ok "$done $current → $version ($kind package)"
  say "    State snapshot: $_UPGRADE_SNAPSHOT"
  say "    To go back: sudo ca upgrade $current"
  [[ "$CA_JSON" == true ]] && json_out '{ok: true, from: $f, to: $t, changed: true, package: $k, snapshot: $s}' \
    --arg f "$current" --arg t "$version" --arg k "$kind" --arg s "$_UPGRADE_SNAPSHOT"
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
    /usr/lib/starwalk-ca*|/usr/lib/ca-control-plane*) die "$EX_PRECOND" "Installed from a package that neither dpkg nor rpm knows — reinstall it" ;;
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
