#!/bin/bash
# commands/tui.sh — ca tui [--once] [--refresh N]
#
# The interactive terminal UI (lib/tui.sh). It is a client of the CLI: reads go
# through `ca ... --json`, changes are ordinary `ca` commands (confirmed first,
# audited as usual). Run it as root (sudo ca tui) or as the ca user: it does not
# drop privileges itself, every command it starts goes through the normal gate.
#
# --once prints the dashboard from stored state and exits. It needs neither gum
# nor a terminal, so it also works in `watch`, over a pipe, or in a script.

# shellcheck source=lib/tui.sh
source "$CA_CODE_DIR/lib/tui.sh"

cmd_tui() {
  local ONCE REFRESH
  cli_begin "tui" "Interactive terminal UI: dashboard, nodes, services, certs, routes, renew, HA, doctor, audit (needs gum)." ""
  cli_opt --once    bool ONCE    "Print the dashboard once (no gum, no terminal needed) and exit"
  cli_opt --refresh int  REFRESH "Seconds between dashboard refreshes; 0 = only after you act" 30
  cli_example "sudo ca tui"
  cli_example "ca tui --once                 # the dashboard as plain text"
  cli_example "watch -c -n 10 'ca tui --once'"
  cli_parse "$@"
  valid_int "$REFRESH" || _cli_usage_error "--refresh must be a number of seconds"
  TUI_REFRESH=$((10#$REFRESH))
  require_cmd jq

  if [[ "$ONCE" == true ]]; then
    local out
    out="$(tui_dashboard_text)" || { printf '%s\n' "$out"; return "$EX_PRECOND"; }
    printf '%s\n' "$out"
    return 0
  fi

  if ! command -v "$TUI_GUM" >/dev/null 2>&1; then
    err "ca tui needs gum, the terminal toolkit it is drawn with."
    cat >&2 <<HINT

    Linux            sudo bash $CA_CODE_DIR/packaging/install-tools.sh gum
                     (a pinned, checksum-verified release into /usr/local/bin;
                      install.sh and the .deb/.rpm do this for you unless CA_SKIP_TOOLS=1 was set)
    macOS            brew install gum
    anywhere         a release binary from https://github.com/charmbracelet/gum/releases

    Everything the TUI does is also a plain command (ca help); 'ca tui --once' needs no gum.
HINT
    return "$EX_PRECOND"
  fi
  if [[ -z "${CA_TUI_NOTTY:-}" ]] && ! { [[ -t 0 ]] && [[ -t 1 ]]; }; then
    die "$EX_PRECOND" "ca tui needs a terminal (use 'ca tui --once' for plain text)"
  fi
  tui_main
}
