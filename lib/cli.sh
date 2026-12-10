#!/bin/bash
# lib/cli.sh — one flag parser and help generator for every ca command.
#
#   cli_begin "node add" "Enroll a new node"
#   cli_arg   NAME                                   # first positional → $NAME
#   cli_opt   --name  name!  NAME  "Node name"
#   cli_opt   --ip    host!  IP    "IP or hostname"
#   cli_opt   --port  port   PORT  "SSH port" 22
#   cli_opt   --san   list   SANS  "Subject alternative name (repeatable)"
#   cli_opt   --purge bool   PURGE "Also delete the keypair"
#   cli_example "ca node add web-01 --ip 10.0.0.5 --port 2222 --user bootstrap-1a2b3c4d"
#   cli_parse "$@"
#
# Types: str name host user port int bool list. A trailing "!" marks the flag
# required. Values may be given as "--flag value" or "--flag=value".
# Global flags understood everywhere: --json --dry-run --yes/-y --quiet/-q
# --no-color --help/-h.

# The CA_* flags set here are globals defined in core.sh.
# shellcheck disable=SC2034

[[ -n "${_CA_CLI_LOADED:-}" ]] && return 0
_CA_CLI_LOADED=1

CLI_CMD="" CLI_DESC=""
CLI_FLAGS=() CLI_TYPES=() CLI_VARS=() CLI_HELPS=()
CLI_POS_VARS=() CLI_EXAMPLES=() CLI_GLOBALS_SUPPORTED=""

# cli_begin <command words> <description> [globals]
# globals: space-separated subset of "json dry-run yes" the command honours
# (shown in help). The others are still *accepted* so scripts never break — except
# --dry-run: a command that cannot honour it refuses, rather than doing the real thing.
cli_begin() {
  CLI_CMD="$1" CLI_DESC="$2" CLI_GLOBALS_SUPPORTED="${3:-}"
  CLI_FLAGS=() CLI_TYPES=() CLI_VARS=() CLI_HELPS=()
  CLI_POS_VARS=() CLI_EXAMPLES=()
}

# cli_opt <--flag> <type[!]> <VAR> <help> [default]
cli_opt() {
  local flag="$1" type="$2" var="$3" help="$4" default="${5-}"
  CLI_FLAGS+=("$flag") CLI_TYPES+=("$type") CLI_VARS+=("$var") CLI_HELPS+=("$help")
  case "${type%!}" in
    list) declare -g -a "$var"; local -n _ref="$var"; _ref=() ;;
    bool) printf -v "$var" '%s' "${default:-false}" ;;
    *)    printf -v "$var" '%s' "$default" ;;
  esac
}

# cli_arg <VAR> — positional arguments fill these vars in order
cli_arg() { CLI_POS_VARS+=("$1"); }

cli_example() { CLI_EXAMPLES+=("$1"); }

cli_help() {
  local i flag type label
  printf '\nUsage:\n  ca %s' "$CLI_CMD"
  for i in "${CLI_POS_VARS[@]}"; do printf ' [%s]' "${i,,}"; done
  printf ' [flags]\n\n  %s\n\nFlags:\n' "$CLI_DESC"
  for i in "${!CLI_FLAGS[@]}"; do
    flag="${CLI_FLAGS[$i]}" type="${CLI_TYPES[$i]}"
    case "${type%!}" in
      bool) label="$flag" ;;
      list) label="$flag <${type%!}…>" ;;
      *)    label="$flag <${type%!}>" ;;
    esac
    [[ "$type" == *"!" ]] && label="$label  (required)"
    printf '  %-34s %s\n' "$label" "${CLI_HELPS[$i]}"
  done
  printf '\nGlobal flags:\n'
  [[ " $CLI_GLOBALS_SUPPORTED " == *" json "* ]]    && printf '  %-34s %s\n' "--json" "Machine-readable output on stdout"
  [[ " $CLI_GLOBALS_SUPPORTED " == *" dry-run "* ]] && printf '  %-34s %s\n' "--dry-run" "Show what would change, change nothing"
  [[ " $CLI_GLOBALS_SUPPORTED " == *" yes "* ]]     && printf '  %-34s %s\n' "--yes, -y" "Do not ask for confirmation"
  printf '  %-34s %s\n' "--quiet, -q" "Only print warnings and errors"
  printf '  %-34s %s\n' "--no-color" "Disable colored output"
  if (( ${#CLI_EXAMPLES[@]} )); then
    printf '\nExamples:\n'
    for i in "${CLI_EXAMPLES[@]}"; do printf '  %s\n' "$i"; done
  fi
  printf '\n'
}

_cli_usage_error() {
  err "$*"
  printf '    Run: ca %s --help\n' "$CLI_CMD" >&2
  exit "$EX_USAGE"
}

_cli_check_type() {
  local flag="$1" type="$2" val="$3"
  case "$type" in
    name) valid_name "$val" || _cli_usage_error "$flag: '$val' is not a valid name (letters, digits, '.', '_', '-')" ;;
    host) valid_host "$val" || _cli_usage_error "$flag: '$val' is not a valid address or hostname" ;;
    user) valid_user "$val" || _cli_usage_error "$flag: '$val' is not a valid username" ;;
    port) valid_port "$val" || _cli_usage_error "$flag: '$val' is not a port (1-65535)" ;;
    int)  valid_int  "$val" || _cli_usage_error "$flag: '$val' is not a number" ;;
  esac
}

_cli_index_of() {
  local i
  for i in "${!CLI_FLAGS[@]}"; do
    [[ "${CLI_FLAGS[$i]}" == "$1" ]] && { printf '%s' "$i"; return 0; }
  done
  return 1
}

cli_parse() {
  local arg flag val idx type var pos_i=0 has_val
  while (( $# )); do
    arg="$1"; shift
    case "$arg" in
      --json)       CA_JSON=true;  continue ;;
      --dry-run)    [[ " $CLI_GLOBALS_SUPPORTED " == *" dry-run "* ]] \
                      || _cli_usage_error "'ca $CLI_CMD' has no --dry-run — nothing was done"
                    CA_DRY_RUN=true; continue ;;
      --yes|-y)     CA_YES=true;   continue ;;
      --quiet|-q)   CA_QUIET=true; continue ;;
      --no-color)   CA_COLOR=never; continue ;;
      --help|-h)    cli_help; exit "$EX_OK" ;;
      --)           break ;;
    esac

    if [[ "$arg" == --* ]]; then
      has_val=false
      if [[ "$arg" == *=* ]]; then flag="${arg%%=*}" val="${arg#*=}" has_val=true; else flag="$arg"; fi
      idx="$(_cli_index_of "$flag")" || _cli_usage_error "Unknown flag: $flag"
      type="${CLI_TYPES[$idx]%!}" var="${CLI_VARS[$idx]}"
      if [[ "$type" == bool ]]; then
        [[ "$has_val" == true ]] && _cli_usage_error "$flag takes no value"
        printf -v "$var" '%s' true
        continue
      fi
      if [[ "$has_val" != true ]]; then
        (( $# )) || _cli_usage_error "$flag needs a value"
        val="$1"; shift
      fi
      _cli_check_type "$flag" "$type" "$val"
      if [[ "$type" == list ]]; then
        local -n _list="$var"; _list+=("$val"); unset -n _list
      else
        printf -v "$var" '%s' "$val"
      fi
    elif [[ "$arg" == -* && "$arg" != "-" ]]; then
      _cli_usage_error "Unknown flag: $arg"
    else
      (( pos_i < ${#CLI_POS_VARS[@]} )) || _cli_usage_error "Unexpected argument: $arg"
      var="${CLI_POS_VARS[$pos_i]}"; pos_i=$((pos_i + 1))
      # A positional fills the same variable as its flag; type-check it too
      if idx="$(_cli_var_index "$var")"; then _cli_check_type "${CLI_FLAGS[$idx]}" "${CLI_TYPES[$idx]%!}" "$arg"; fi
      printf -v "$var" '%s' "$arg"
    fi
  done
  (( $# )) && _cli_usage_error "Unexpected argument: $1"

  # Required flags
  for idx in "${!CLI_FLAGS[@]}"; do
    [[ "${CLI_TYPES[$idx]}" == *"!" ]] || continue
    var="${CLI_VARS[$idx]}"
    if [[ "${CLI_TYPES[$idx]}" == list! ]]; then
      local -n _req="$var"; (( ${#_req[@]} )) || _cli_usage_error "${CLI_FLAGS[$idx]} is required"; unset -n _req
    else
      [[ -n "${!var}" ]] || _cli_usage_error "${CLI_FLAGS[$idx]} is required"
    fi
  done
  [[ "$CA_JSON" == true ]] && core_enter_json_mode
  core_init_colors
}

_cli_var_index() {
  local i
  for i in "${!CLI_VARS[@]}"; do
    [[ "${CLI_VARS[$i]}" == "$1" ]] && { printf '%s' "$i"; return 0; }
  done
  return 1
}
