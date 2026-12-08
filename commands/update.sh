#!/bin/bash
# commands/update.sh — ca update: install the newest release from GitHub
#
#   ca update --check     is there a newer release? (changes nothing)
#   ca update             install it: a tarball install switches release, a .deb/.rpm
#                         install gets the new package through apt/dnf
#
# The newest release is what github.com/<repo>/releases/latest points at (pre-releases are
# never picked). Installing goes through 'ca upgrade <version>', so the download is verified
# (SHA256SUMS, and its sigstore signature when cosign is installed) and state is snapshotted
# before anything changes. Until the packages are in an apt/dnf repository, this is how a
# package install stays current.

cmd_update() {
  local CHECK FORCE
  cli_begin "update" "Install the newest release from GitHub, verified first: a tarball install or a .deb/.rpm package (run as root). --check only looks." "json dry-run yes"
  cli_opt --check bool CHECK "Only say whether a newer release exists; change nothing"
  cli_opt --force bool FORCE "Reinstall the newest release even if it is installed already"
  cli_example "sudo ca update --check"
  cli_example "sudo ca update"
  cli_example "sudo ca update --yes     # unattended"
  cli_parse "$@"
  # shellcheck source=upgrade.sh
  source "$CA_CODE_DIR/commands/upgrade.sh"
  require_cmd curl

  local kind latest current="$CA_VERSION" available=false ahead=false
  kind="$(_upgrade_install_kind)"
  latest="$(_upgrade_latest)" \
    || die "$EX_FAIL" "Could not find the newest release of $CA_RELEASE_REPO on GitHub (no network, or GitHub unreachable). A given release: sudo ca upgrade <version>"
  if _upgrade_newer "$latest" "$current"; then available=true
  elif _upgrade_newer "$current" "$latest"; then ahead=true; fi
  local notes="https://github.com/$CA_RELEASE_REPO/releases/tag/v$latest"

  if [[ "$CHECK" == true ]]; then
    if [[ "$CA_JSON" == true ]]; then
      json_out '{current: $c, latest: $l, update_available: $a, install: $k, release_notes: $n}' \
        --arg c "$current" --arg l "$latest" --argjson a "$available" --arg k "$kind" --arg n "$notes"
    elif [[ "$available" == true ]]; then
      say "  Update available: $current → $latest"
      say "    Release notes: $notes"
      say "    Install it:    sudo ca update"
    elif [[ "$ahead" == true ]]; then
      ok "Ahead of the newest release ($current; newest is $latest)"
    else
      ok "Up to date ($current)"
    fi
    return 0
  fi

  case "$kind" in
    tarball|deb|rpm) ;;
    package) die "$EX_PRECOND" "Installed from a package that neither dpkg nor rpm knows — reinstall it" ;;
    *) die "$EX_PRECOND" "Running from $(readlink -f "$CA_CODE_DIR"), not an installed release — update the checkout and re-run install.sh" ;;
  esac
  if [[ "$ahead" == true || ( "$available" != true && "$FORCE" != true ) ]]; then
    if [[ "$ahead" == true ]]; then ok "Ahead of the newest release ($current; newest is $latest) — nothing to do"
    else ok "Up to date ($current)"; fi
    [[ "$CA_JSON" == true ]] && json_out '{ok: true, from: $c, to: $c, latest: $l, changed: false}' --arg c "$current" --arg l "$latest"
    return 0
  fi

  [[ "$available" == true ]] && say "  Newest release: $latest (installed: $current) — notes: $notes"
  local args=("$latest")
  [[ "$FORCE" == true ]] && args+=(--force)
  # --yes, --dry-run and --json are global and carry over
  cmd_upgrade "${args[@]}"
}
