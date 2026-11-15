# shellcheck shell=bash
# lib/remote/activate.sh — puts staged certs live on a node, safely.
#
# Usage: bash activate.sh <dir> <key_mode> <cert_mode> <format> <validate> <reload> <health> <id>...
#
# Runs on a node as the cert user, either piped over SSH (legacy nodes) or by
# the node agent (node/agent/ca-agent activate|rollback).
#
# Puts the staged <id>.crt.tmp / <id>.key.tmp (and root_ca.crt.tmp) in place,
# then validate → reload → health. If any step fails, the previous files are
# restored (and the service reloaded again if it already picked up the new
# ones), so a bad cert or config never stays live. The replaced set is kept
# as <file>.prev for 'rollback'.
#
# validate / reload:
#   "@validate" / "@reload"  agent mode: sudo -n $CA_AGENT_PRIV <step> <service> <template>
#                            (commands come from root-owned templates on the node)
#   "<command line>"         legacy mode: sudo -n when sudoers allows exactly that
#                            command; a validate that is not permitted is skipped
# CA_ACTIVATE_MODE=rollback  restore <id>.*.prev instead of installing .tmp files
#
# Output lines:  STEP|<step>|ok|skip|fail|<detail>   then   RESULT|ok|-   or   RESULT|fail|<step>
set -u
dir="$1" key_mode="$2" cert_mode="$3" format="$4" validate="$5" reload="$6" health="$7"
shift 7
ids=("$@")     # may be empty: then only a staged trust bundle (root_ca.crt.tmp) goes live
mode="${CA_ACTIVATE_MODE:-install}"
PATH="$PATH:/usr/local/sbin:/usr/sbin:/sbin"

step()   { echo "STEP|$1|$2|${3:-}"; }
result() { echo "RESULT|$1|$2"; exit "$3"; }
last()   { grep -v '^[[:space:]]*$' <<< "$1" | tail -1 | tr '|' '/'; }

# priv <command line | @validate | @reload> — 126 not permitted · 125 nothing to run · 127 not installed
priv() {
  if [[ "$1" == @* ]]; then
    [[ -n "${CA_AGENT_PRIV:-}" ]] || return 126
    ${CA_AGENT_SUDO-sudo -n} "$CA_AGENT_PRIV" "${1#@}" "$CA_AGENT_SERVICE" "$CA_AGENT_TEMPLATE"
    return
  fi
  local -a w
  read -ra w <<< "$1"
  local bin
  bin="$(command -v "${w[0]}")" || return 127
  w[0]="$bin"
  if [[ "$(id -u)" == 0 ]]; then "${w[@]}"; return; fi
  sudo -n -l "${w[@]}" >/dev/null 2>&1 || return 126
  sudo -n "${w[@]}"
}

do_reload() {
  local out rc
  out="$(priv "$reload" 2>&1)"; rc=$?
  if (( rc == 126 )) && [[ "$reload" != @* ]]; then
    local -a w
    read -ra w <<< "$reload"
    out="$("${w[@]}" 2>&1)"; rc=$?
  fi
  RELOAD_OUT="$out"
  return "$rc"
}

# ── what will be touched ──
files=()
for id in "${ids[@]}"; do
  if [[ "$mode" == rollback ]]; then
    [[ -f "$dir/$id.crt.prev" ]] || { step rollback fail "$id: no previous version"; result fail rollback 2; }
  else
    [[ -f "$dir/$id.crt.tmp" && -f "$dir/$id.key.tmp" ]] || { step install fail "$id: staged files missing"; result fail install 2; }
  fi
  files+=("$dir/$id.crt" "$dir/$id.key")
  [[ "$format" == combined ]] && files+=("$dir/$id.pem")
done
[[ "$mode" != rollback && -f "$dir/root_ca.crt.tmp" ]] && files+=("$dir/root_ca.crt")

if [[ "$mode" == rollback ]]; then
  # swap current <-> .prev, so a second rollback goes forward again
  for f in "${files[@]}"; do
    [[ -e "$f.prev" ]] || continue
    if [[ -e "$f" ]]; then mv -f "$f" "$f.swap" && mv -f "$f.prev" "$f" && mv -f "$f.swap" "$f.prev"
    else mv -f "$f.prev" "$f"; fi
  done
  step rollback ok "${#ids[@]} cert(s) back to their previous version"
  if do_reload; then step reload ok "$reload"; result ok - 0; fi
  step reload fail "$(last "$RELOAD_OUT")"
  result fail reload 11
fi

# ── move the current set aside as .prev (rename: works whoever owns the key) ──
declare -A had
for f in "${files[@]}"; do
  rm -f -- "$f.prev.new"
  if [[ -e "$f" ]]; then had[$f]=1; fi
done
restore() {
  local f
  for f in "${files[@]}"; do
    if [[ -n "${had[$f]:-}" ]]; then
      [[ -e "$f.prev" ]] && mv -f "$f.prev" "$f"
      [[ -e "$f.prev.old" ]] && mv -f "$f.prev.old" "$f.prev"
    else
      rm -f -- "$f"
    fi
  done
  step rollback ok "previous certs restored"
}

install_all() {
  local id f
  # keep one older generation while the new one is tried
  for f in "${files[@]}"; do
    [[ -n "${had[$f]:-}" ]] || continue
    if [[ -e "$f.prev" ]]; then mv -f "$f.prev" "$f.prev.old" || return 1; fi
    mv -f "$f" "$f.prev" || return 1
  done
  for id in "${ids[@]}"; do
    chmod "$cert_mode" "$dir/$id.crt.tmp" && chmod "$key_mode" "$dir/$id.key.tmp" || return 1
    if [[ "$format" == combined ]]; then
      ( umask 077; cat "$dir/$id.crt.tmp" "$dir/$id.key.tmp" > "$dir/$id.pem.tmp" ) && chmod "$key_mode" "$dir/$id.pem.tmp" || return 1
    fi
    mv -f "$dir/$id.crt.tmp" "$dir/$id.crt" && mv -f "$dir/$id.key.tmp" "$dir/$id.key" || return 1
    if [[ "$format" == combined ]]; then mv -f "$dir/$id.pem.tmp" "$dir/$id.pem" || return 1; fi
  done
  if [[ -f "$dir/root_ca.crt.tmp" ]]; then
    chmod 0644 "$dir/root_ca.crt.tmp" && mv -f "$dir/root_ca.crt.tmp" "$dir/root_ca.crt" || return 1
  fi
  if [[ -n "${CA_AGENT_OWN:-}" ]] && (( ${#ids[@]} )); then
    ${CA_AGENT_SUDO-sudo -n} "$CA_AGENT_PRIV" own "$CA_AGENT_SERVICE" "$CA_AGENT_TEMPLATE" "${ids[@]}" || return 1
  fi
}
if ! install_all; then
  restore
  result fail install 2
fi
if (( ${#ids[@]} )); then step install ok "${#ids[@]} cert(s)"; else step install ok "trust bundle"; fi

# ── validate ──
if [[ -n "$validate" ]]; then
  out="$(priv "$validate" 2>&1)"; rc=$?
  case "$rc" in
    0)   step validate ok "${validate#@}" ;;
    125) step validate skip "no validate command" ;;
    126) if [[ "$validate" == @* ]]; then
           step validate fail "the agent's root helper cannot run (sudo rule /etc/sudoers.d/ca-agent missing?)"
           restore; result fail validate 10
         fi
         step validate skip "not permitted by sudoers: $validate" ;;
    127) step validate skip "not installed: ${validate%% *}" ;;
    *)   step validate fail "$(last "$out")"; restore; result fail validate 10 ;;
  esac
else
  step validate skip "no validate command"
fi

# ── reload ──
if ! do_reload; then
  step reload fail "$(last "$RELOAD_OUT")"
  restore
  result fail reload 11
fi
step reload ok "${reload#@}"

# ── health ──
if [[ -n "$health" ]]; then
  read -ra w <<< "$health"
  ok=false out=""
  for _ in 1 2 3; do
    sleep 1
    if out="$("${w[@]}" 2>&1)"; then ok=true; break; fi
  done
  if [[ "$ok" != true ]]; then
    step health fail "$(last "${out:-$health failed}")"
    restore
    do_reload >/dev/null 2>&1 || step reload fail "reload after rollback failed"
    result fail health 12
  fi
  step health ok "$health"
fi

# the try succeeded: drop the older generation
for f in "${files[@]}"; do rm -f -- "$f.prev.old"; done
result ok - 0
