#!/bin/bash
# commands/uninstall.sh — ca uninstall: remove an install.sh installation
#
# Keeps the CA (/etc/ca, /var/lib/ca) unless --purge: re-installing later
# picks it straight back up. Package installs use apt/dnf remove (purge).

cmd_uninstall() {
  local PURGE
  : "${CA_PREFIX:=/opt/starwalk-ca}"
  : "${CA_OLD_PREFIX:=/opt/ca-control-plane}"     # 1.1.x and earlier; a link to CA_PREFIX after the rename
  cli_begin "uninstall" "Remove the software; keep the CA unless --purge (run as root)." "json dry-run yes"
  cli_opt --purge bool PURGE "Also delete /etc/ca, /var/lib/ca and the 'ca' user — the CA is gone for good"
  cli_example "sudo ca uninstall"
  cli_example "sudo ca backup --output /root/final.cabackup && sudo ca uninstall --purge"
  cli_parse "$@"

  local real; real="$(readlink -f "$CA_CODE_DIR")"
  case "$real" in
    "$CA_PREFIX"/releases/*|"$CA_OLD_PREFIX"/releases/*) ;;
    /usr/lib/starwalk-ca*) die "$EX_PRECOND" "Installed from a package — use: apt remove starwalk-ca (or dnf remove starwalk-ca)" ;;
    *) die "$EX_PRECOND" "Running from $real, not an install.sh installation" ;;
  esac

  say ""
  say "  Will remove: $CA_PREFIX, /usr/bin/ca, shell completions, ca-renew and ca-ha services/timers, sysusers/tmpfiles entries"
  if [[ "$PURGE" == true ]]; then
    say "  ${C_RED}AND DELETE THE CA:${C_RESET} $CA_ETC_DIR $CA_STATE_DIR /run/ca and the '$CA_USER' user"
    say "  The root key and every node key are destroyed. Take a backup first: sudo ca backup"
  else
    say "  Keeps:       $CA_ETC_DIR $CA_STATE_DIR (re-install to pick the CA back up)"
  fi
  say ""
  [[ "$CA_DRY_RUN" == true ]] && { say "[dry-run] nothing removed"; return 0; }
  local question="Uninstall?"
  [[ "$PURGE" == true ]] && question="Uninstall and purge the CA?"
  confirm "$question" || { say "Aborted."; return 0; }
  if [[ "$PURGE" == true && "$CA_YES" != true ]]; then
    local typed
    read -rp "  Type PURGE to delete the CA permanently: " typed
    [[ "$typed" == PURGE ]] || { say "Aborted."; return 0; }
  fi

  if [[ -d /run/systemd/system ]] && command -v systemctl >/dev/null 2>&1; then
    # remember which timers ran, so that re-installing picks the CA back up *with* its schedule
    local unit was=()
    for unit in ca-renew.timer ca-ha.timer; do
      systemctl is-enabled --quiet "$unit" 2>/dev/null && was+=("$unit")
    done
    if [[ "$PURGE" != true && -d "$CA_STATE_DIR" ]] && (( ${#was[@]} )); then
      printf '%s\n' "${was[@]}" > "$CA_STATE_DIR/.timers-enabled"
    fi
    systemctl disable --now ca-renew.timer ca-ha.timer >/dev/null 2>&1 || true
    systemctl stop ca-renew.service ca-ha.service >/dev/null 2>&1 || true
  fi
  rm -f /etc/systemd/system/ca-renew.service /etc/systemd/system/ca-renew.timer /etc/systemd/system/ca-ha.service /etc/systemd/system/ca-ha.timer
  rm -rf /etc/systemd/system/ca-renew.service.d /etc/systemd/system/ca-renew.timer.d
  [[ -d /run/systemd/system ]] && systemctl daemon-reload 2>/dev/null || true
  local link
  for link in /usr/bin/ca /usr/local/bin/ca /usr/share/bash-completion/completions/ca /usr/local/share/zsh/site-functions/_ca /usr/share/zsh/site-functions/_ca; do
    [[ -L "$link" && ( "$(readlink "$link")" == "$CA_PREFIX"/* || "$(readlink "$link")" == "$CA_OLD_PREFIX"/* ) ]] && rm -f "$link"
  done
  rm -f /etc/sysusers.d/starwalk-ca.conf /etc/tmpfiles.d/starwalk-ca.conf /etc/sysusers.d/ca-control-plane.conf /etc/tmpfiles.d/ca-control-plane.conf
  rm -rf "${CA_PREFIX:?}" "${CA_OLD_PREFIX:?}"
  ok "Software removed"

  if [[ "$PURGE" == true ]]; then
    rm -rf "${CA_ETC_DIR:?}" "${CA_STATE_DIR:?}" /run/ca
    id "$CA_USER" >/dev/null 2>&1 && userdel "$CA_USER" 2>/dev/null || true
    ok "CA purged"
  else
    say "    CA kept in $CA_ETC_DIR and $CA_STATE_DIR"
  fi
  [[ "$CA_JSON" == true ]] && json_out '{ok: true, purged: $p}' --argjson p "$PURGE"
  return 0
}
