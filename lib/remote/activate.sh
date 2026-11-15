# shellcheck shell=bash
# lib/remote/activate.sh — runs on a node as the cert user (piped to bash).
#
# Usage: bash -s -- <dir> <key_mode> <cert_mode> <format> <validate> <reload> <health> <id>...
#
# Puts the staged <id>.crt.tmp / <id>.key.tmp (and root_ca.crt.tmp) in place,
# then validate → reload → health. If any step fails, the previous files are
# restored (and the service reloaded again if it already picked up the new
# ones), so a bad cert or config never stays live. The last good set is kept
# as <file>.prev.
#
# validate/reload run through 'sudo -n' when sudoers allows that exact
# command; a validate that is not permitted is skipped (and reported).
#
# Output lines:  STEP|<step>|ok|skip|fail|<detail>   then   RESULT|ok|-   or   RESULT|fail|<step>
set -u
dir="$1" key_mode="$2" cert_mode="$3" format="$4" validate="$5" reload="$6" health="$7"
shift 7
ids=("$@")
PATH="$PATH:/usr/local/sbin:/usr/sbin:/sbin"

step()   { echo "STEP|$1|$2|${3:-}"; }
result() { echo "RESULT|$1|$2"; exit "$3"; }
last()   { grep -v '^[[:space:]]*$' <<< "$1" | tail -1 | tr '|' '/'; }

# priv <command line> — sudo -n if allowed (or already root); 126 if not permitted
priv() {
  local -a w
  read -ra w <<< "$1"
  local bin
  bin="$(command -v "${w[0]}")" || return 127
  w[0]="$bin"
  if [[ "$(id -u)" == 0 ]]; then "${w[@]}"; return; fi
  sudo -n -l "${w[@]}" >/dev/null 2>&1 || return 126
  sudo -n "${w[@]}"
}

# ── what will be touched ──
files=()
for id in "${ids[@]}"; do
  [[ -f "$dir/$id.crt.tmp" && -f "$dir/$id.key.tmp" ]] || { step install fail "$id: staged files missing"; result fail install 2; }
  files+=("$dir/$id.crt" "$dir/$id.key")
  [[ "$format" == combined ]] && files+=("$dir/$id.pem")
done
[[ -f "$dir/root_ca.crt.tmp" ]] && files+=("$dir/root_ca.crt")

declare -A had
restore() {
  local f
  for f in "${files[@]}"; do
    if [[ -n "${had[$f]:-}" ]]; then mv -f "$f.prev" "$f"; else rm -f "$f"; fi
  done
  step rollback ok "previous certs restored"
}

# ── keep the current set as .prev ──
for f in "${files[@]}"; do
  if [[ -e "$f" ]]; then
    cp -p "$f" "$f.prev" || { step install fail "cannot back up $f"; result fail install 2; }
    had[$f]=1
  fi
done

# ── install ──
install_all() {
  local id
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
}
if ! install_all; then
  restore
  result fail install 2
fi
step install ok "${#ids[@]} cert(s)"

# ── validate ──
if [[ -n "$validate" ]]; then
  out="$(priv "$validate" 2>&1)"; rc=$?
  case "$rc" in
    0)   step validate ok "$validate" ;;
    126) step validate skip "not permitted by sudoers: $validate" ;;
    127) step validate skip "not installed: ${validate%% *}" ;;
    *)   step validate fail "$(last "$out")"; restore; result fail validate 10 ;;
  esac
else
  step validate skip "no validate command"
fi

# ── reload ──
out="$(priv "$reload" 2>&1)"; rc=$?
if (( rc == 126 )); then
  read -ra w <<< "$reload"
  out="$("${w[@]}" 2>&1)"; rc=$?
fi
if (( rc != 0 )); then
  step reload fail "$(last "$out")"
  restore
  result fail reload 11
fi
step reload ok "$reload"

# ── health ──
if [[ -n "$health" ]]; then
  read -ra w <<< "$health"
  ok=false
  for _ in 1 2 3; do
    sleep 1
    if out="$("${w[@]}" 2>&1)"; then ok=true; break; fi
  done
  if [[ "$ok" != true ]]; then
    step health fail "$(last "${out:-$health failed}")"
    restore
    priv "$reload" >/dev/null 2>&1 || { read -ra w <<< "$reload"; "${w[@]}" >/dev/null 2>&1; } \
      || step reload fail "reload after rollback failed"
    result fail health 12
  fi
  step health ok "$health"
fi

result ok - 0
