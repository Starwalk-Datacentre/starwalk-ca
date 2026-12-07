#!/bin/bash
# lib/templates.sh — service templates, cert profiles and config snippets.
#
#   templates/services/<name>.conf   how to validate / reload / health-check a service
#   templates/profiles/<name>.conf   lifetime, renewal window, key type, EKU
#   templates/snippets/<svc>/<role>.tmpl   config to paste on outreach / app nodes
#
# A file in $CA_TEMPLATE_DIR (e.g. /etc/ca/templates) overrides the shipped one
# with the same path. .conf files are parsed, never sourced: one "key = value"
# per line, keys [a-z_], values restricted to plain words so nothing in a
# template can become shell syntax on the control plane or on a node.

[[ -n "${_CA_TEMPLATES_LOADED:-}" ]] && return 0
_CA_TEMPLATES_LOADED=1

TPL_SAFE_VALUE='^[A-Za-z0-9 ._:/=,@+-]*$'
TPL_SERVICE_KEYS=" description validate reload health format owner group key_mode cert_mode default_port include_dir "
TPL_PROFILE_KEYS=" description lifetime renew_before key_type eku san_patterns "
# san_patterns may also hold "*" (wildcard patterns); nothing else is widened
TPL_PATTERN_VALUE='^[A-Za-z0-9 ._:/,*-]*$'

# tpl_path <kind> <name> — path of the template, override first; fails if none
tpl_path() {
  local kind="$1" name="$2" ext=".conf" f
  [[ "$kind" == snippets ]] && ext=".tmpl"
  [[ "$name" =~ ^[A-Za-z0-9][A-Za-z0-9._-]*(/[A-Za-z0-9][A-Za-z0-9._-]*)?$ ]] || return 1
  for f in "$CA_TEMPLATE_DIR/$kind/$name$ext" "$CA_CODE_DIR/templates/$kind/$name$ext"; do
    [[ -f "$f" ]] && { printf '%s\n' "$f"; return 0; }
  done
  return 1
}

# tpl_shipped <kind> <name> — the shipped template's path, or empty (there is no
# shipped one: the name exists only as a local override, or not at all)
tpl_shipped() {
  local kind="$1" name="$2" ext=".conf"
  [[ "$kind" == snippets ]] && ext=".tmpl"
  [[ -f "$CA_CODE_DIR/templates/$kind/$name$ext" ]] && printf '%s\n' "$CA_CODE_DIR/templates/$kind/$name$ext"
}

# tpl_override <kind> <name> — the local override's path, or empty
tpl_override() {
  local kind="$1" name="$2" ext=".conf"
  [[ "$kind" == snippets ]] && ext=".tmpl"
  [[ -f "$CA_TEMPLATE_DIR/$kind/$name$ext" ]] && printf '%s\n' "$CA_TEMPLATE_DIR/$kind/$name$ext"
}

# ── Template lock ─────────────────────────────────────────────────────────────
# Writes to the template directory (ca profile new|set|rm|reset) take this lock;
# readers never take it, because every write lands atomically (temp file + mv) and
# a half-written template can never be seen. One writer at a time.
: "${CA_TEMPLATE_LOCK:=$CA_RUN_DIR/templates.lock}"
tpl_lock() {
  command -v flock >/dev/null 2>&1 || { err "flock (util-linux) is required"; return 1; }
  mkdir -p "$CA_RUN_DIR"
  exec {_CA_TEMPLATE_LOCK_FD}>"$CA_TEMPLATE_LOCK"
  flock -w 30 "$_CA_TEMPLATE_LOCK_FD" || { err "Templates are locked by another ca process (waited 30s)"; return 1; }
  return 0
}

tpl_unlock() {
  [[ -z "${_CA_TEMPLATE_LOCK_FD:-}" ]] || { exec {_CA_TEMPLATE_LOCK_FD}>&-; _CA_TEMPLATE_LOCK_FD=""; }
  return 0
}

# tpl_names <kind> — available template names (overrides merged in), sorted
tpl_names() {
  local kind="$1" d f
  for d in "$CA_CODE_DIR/templates/$kind" "$CA_TEMPLATE_DIR/$kind"; do
    [[ -d "$d" ]] || continue
    if [[ "$kind" == snippets ]]; then
      for f in "$d"/*/; do [[ -d "$f" ]] && basename "$f"; done
    else
      for f in "$d"/*.conf; do [[ -f "$f" ]] && basename "$f" .conf; done
    fi
  done | sort -u
}

# tpl_conf_json <file> <allowed-keys> — the file as a JSON object of strings.
# Rejects unknown keys, malformed lines and unsafe values with the line number.
tpl_conf_json() {
  local file="$1" allowed="$2" line key val n=0 args=()
  while IFS= read -r line || [[ -n "$line" ]]; do
    n=$((n + 1))
    line="${line%$'\r'}"
    [[ "$line" =~ ^[[:space:]]*(#|$) ]] && continue
    if [[ ! "$line" =~ ^[[:space:]]*([a-z_]+)[[:space:]]*=[[:space:]]*(.*)$ ]]; then
      err "$file:$n: expected 'key = value'"; return 1
    fi
    key="${BASH_REMATCH[1]}" val="${BASH_REMATCH[2]}"
    val="${val%"${val##*[![:space:]]}"}"          # trim trailing blanks
    [[ "$allowed" == *" $key "* ]] || { err "$file:$n: unknown key '$key'"; return 1; }
    if [[ "$key" == description ]]; then
      [[ "$val" != *[[:cntrl:]]* ]] || { err "$file:$n: control characters in 'description'"; return 1; }
    elif [[ "$key" == san_patterns ]]; then
      [[ "$val" =~ $TPL_PATTERN_VALUE ]] || { err "$file:$n: unsafe characters in '$key'"; return 1; }
    else
      [[ "$val" =~ $TPL_SAFE_VALUE ]] || { err "$file:$n: unsafe characters in '$key'"; return 1; }
    fi
    args+=(--arg "$key" "$val")
  done < "$file"
  jq -nc '$ARGS.named' ${args[@]+"${args[@]}"}
}

# tpl_service <name> — service template as JSON (with defaults), or fail
tpl_service() {
  local f j
  f="$(tpl_path services "$1")" || { err "No service template '$1' (see: ca template ls)"; return 1; }
  j="$(tpl_conf_json "$f" "$TPL_SERVICE_KEYS")" || return 1
  jq -c --arg n "$1" '{name: $n, validate: "", reload: "", health: "", format: "separate",
                       key_mode: "0600", cert_mode: "0644"} + .' <<< "$j" | _tpl_check_service "$f"
}

_tpl_check_service() {
  local f="$1" j
  j="$(cat)"
  jq -e '.format == "separate" or .format == "combined"' <<< "$j" >/dev/null \
    || { err "$f: format must be 'separate' or 'combined'"; return 1; }
  jq -e '(.key_mode | test("^0?[0-7]{3}$")) and (.cert_mode | test("^0?[0-7]{3}$"))' <<< "$j" >/dev/null \
    || { err "$f: key_mode/cert_mode must be octal modes like 0600"; return 1; }
  printf '%s\n' "$j"
}

# _tpl_profile_check <file> — a profile file as the engine reads it: parsed strictly,
# defaults filled, durations/key_type/eku/san_patterns checked, lifetime_s and
# renew_before_s added. Fails with the file and line number on any problem. This is
# the single bar for a profile, so what ca profile writes is what renew can use.
_tpl_profile_check() {
  local file="$1" j life before
  j="$(tpl_conf_json "$file" "$TPL_PROFILE_KEYS")" || return 1
  j="$(jq -c '{lifetime: "7d", renew_before: "56h", key_type: "ec-p256", eku: "auto"} + .' <<< "$j")"
  life="$(dur_seconds "$(jq -r .lifetime <<< "$j")")"       || { err "$file: bad lifetime"; return 1; }
  before="$(dur_seconds "$(jq -r .renew_before <<< "$j")")" || { err "$file: bad renew_before"; return 1; }
  (( before < life )) || { err "$file: renew_before must be shorter than lifetime"; return 1; }
  (( life >= 3600 ))  || { err "$file: lifetime must be at least 1h"; return 1; }
  jq -e '.key_type | test("^(ec-p256|ec-p384|rsa-2048|rsa-3072|rsa-4096|ed25519)$")' <<< "$j" >/dev/null \
    || { err "$file: key_type must be ec-p256, ec-p384, rsa-2048, rsa-3072, rsa-4096 or ed25519"; return 1; }
  jq -e '.eku | test("^(auto|server|client|both)$")' <<< "$j" >/dev/null \
    || { err "$file: eku must be auto, server, client or both"; return 1; }
  # san_patterns: which names this profile may sign (empty: any)
  local raw p pats=()
  IFS=, read -ra raw <<< "$(jq -r '.san_patterns // ""' <<< "$j")"
  for p in ${raw[@]+"${raw[@]}"}; do
    p="${p#"${p%%[![:space:]]*}"}"; p="${p%"${p##*[![:space:]]}"}"; p="${p,,}"
    [[ -n "$p" ]] || continue
    _tpl_pattern_ok "$p" || { err "$file: san_patterns: '$p' is not a name, *.domain, IPv4 address or IPv4 CIDR"; return 1; }
    pats+=("$p")
  done
  jq -c --argjson l "$life" --argjson b "$before" \
    --argjson p "$(printf '%s\n' ${pats[@]+"${pats[@]}"} | jq -Rsc 'split("\n") | map(select(. != ""))')" \
    '. + {lifetime_s: $l, renew_before_s: $b, san_patterns: $p}' <<< "$j"
}

# tpl_profile <name> — cert profile as JSON with lifetime/renew_before in seconds
tpl_profile() {
  local f j
  f="$(tpl_path profiles "$1")" || { err "No cert profile '$1' (see: ca template ls)"; return 1; }
  j="$(_tpl_profile_check "$f")" || return 1
  jq -c --arg n "$1" '{name: $n} + .' <<< "$j"
}

# tpl_profile_write <name> <values-json> — create or replace a cert profile override
# (ca profile new|set). values-json holds the complete profile as strings: description?,
# lifetime, renew_before, key_type, eku, san_patterns? (comma separated). Rendered,
# validated by re-reading the file through the engine's own check, then moved into
# place atomically under the template lock — a concurrent 'ca renew --due' can never
# see a half-written or invalid profile. Fails without touching the old file.
tpl_profile_write() {
  local name="$1" values="$2" dir="$CA_TEMPLATE_DIR/profiles" final tmp out
  [[ "$name" =~ ^[A-Za-z0-9][A-Za-z0-9._-]*$ ]] || { err "Invalid profile name '$name'"; return 1; }
  mkdir -p "$dir"
  # renewals read profiles as the 'ca' user: keep the template dirs traversable by it
  # (root:ca 750, like /etc/ca itself), whatever the calling shell's umask was
  if [[ $EUID -eq 0 && "${CA_LAYOUT:-}" == fhs ]]; then
    chown root:"$CA_USER" "$CA_TEMPLATE_DIR" "$dir" 2>/dev/null || true
    chmod 750 "$CA_TEMPLATE_DIR" "$dir" 2>/dev/null || true
  fi
  final="$dir/$name.conf"
  tpl_lock || return 1
  tmp="$(mktemp "$dir/.$name.conf.XXXXXX")"
  if ! jq -r --arg n "$name" '
      "# cert profile: \($n) — managed with ca profile",
      (if (.description // "") != "" then "description  = \(.description)" else "# (no description)" end),
      "lifetime     = \(.lifetime)",
      "renew_before = \(.renew_before)",
      "key_type     = \(.key_type)",
      "eku          = \(.eku)",
      (if (.san_patterns // "") != "" then "san_patterns  = \(.san_patterns)" else empty end)' \
    <<< "$values" > "$tmp" 2>/dev/null; then
    rm -f "$tmp"; tpl_unlock
    err "Profile '$name': could not render the override"; return 1
  fi
  if ! out="$(_tpl_profile_check "$tmp" 2>&1)"; then
    err "Profile '$name' failed validation:"
    printf '%s\n' "$out" >&2
    rm -f "$tmp"; tpl_unlock
    return 1
  fi
  chmod 640 "$tmp"
  [[ -f "$final" ]] && { chown --reference="$final" "$tmp" 2>/dev/null || true; }
  [[ $EUID -eq 0 && "${CA_LAYOUT:-}" == fhs ]] && chown root:"$CA_USER" "$tmp" 2>/dev/null || true
  mv -f "$tmp" "$final"
  tpl_unlock
  return 0
}

# _tpl_pattern_ok <pattern> — a name, *.domain, an IPv4 address or CIDR, or an IPv6 address
_tpl_pattern_ok() {
  local p="$1" ip pre o
  if [[ "$p" =~ ^\*\.[a-z0-9_]([a-z0-9_.-]*[a-z0-9_])?$ ]]; then return 0; fi
  if [[ "$p" =~ ^([0-9]{1,3}(\.[0-9]{1,3}){3})(/([0-9]{1,2}))?$ ]]; then
    ip="${BASH_REMATCH[1]}" pre="${BASH_REMATCH[4]:-32}"
    (( 10#$pre <= 32 )) || return 1
    IFS=. read -ra o <<< "$ip"
    for p in "${o[@]}"; do (( 10#$p <= 255 )) || return 1; done
    return 0
  fi
  [[ "$p" =~ ^[0-9a-f:]+$ && "$p" == *:* ]] && return 0
  [[ "$p" =~ ^[a-z0-9_]([a-z0-9_.-]*[a-z0-9_])?$ ]]
}

_tpl_ip4_int() { local a b c d; IFS=. read -r a b c d <<< "$1"; echo $(( (10#$a << 24) + (10#$b << 16) + (10#$c << 8) + 10#$d )); }

# tpl_name_allowed <profile-json> <name> — may this profile sign <name>?
#   name.example  exact (case-insensitive)     *.example.com  any name below example.com (not the domain itself)
#   10.0.0.5      exact address                10.0.0.0/8     any address in the block
tpl_name_allowed() {
  local name="${2,,}" p net bits mask
  local -a pats
  mapfile -t pats < <(jq -r '.san_patterns // [] | .[]' <<< "$1")
  (( ${#pats[@]} )) || return 0
  for p in "${pats[@]}"; do
    if [[ "$p" == "*."* ]]; then
      [[ "$name" == ?*"${p:1}" ]] && return 0
    elif [[ "$p" == */* ]]; then
      [[ "$name" =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]] || continue
      net="${p%/*}" bits="${p#*/}"
      (( 10#$bits == 0 )) && return 0
      mask=$(( (0xFFFFFFFF << (32 - 10#$bits)) & 0xFFFFFFFF ))
      (( ($(_tpl_ip4_int "$name") & mask) == ($(_tpl_ip4_int "$net") & mask) )) && return 0
    else
      [[ "$name" == "$p" ]] && return 0
    fi
  done
  return 1
}

# tpl_names_check <profile-json> <names...> — true if the profile may sign every name;
# otherwise false, with the reason in TPL_NAMES_ERR (the caller says it in its own words)
TPL_NAMES_ERR=""
# shellcheck disable=SC2034  # TPL_NAMES_ERR is read by the callers
tpl_names_check() {
  local prof="$1" n; shift
  TPL_NAMES_ERR=""
  for n in "$@"; do
    [[ -n "$n" ]] || continue
    tpl_name_allowed "$prof" "$n" && continue
    TPL_NAMES_ERR="'$n' is not allowed by profile '$(jq -r .name <<< "$prof")' (san_patterns: $(jq -r '.san_patterns | join(", ")' <<< "$prof"))"
    return 1
  done
}

# dur_seconds <30s|15m|25h|7d|N> — duration in seconds
dur_seconds() {
  [[ "$1" =~ ^([0-9]{1,7})([smhd]?)$ ]] || return 1
  local n=$((10#${BASH_REMATCH[1]}))
  case "${BASH_REMATCH[2]}" in
    s|"") echo "$n" ;;
    m) echo $((n * 60)) ;;
    h) echo $((n * 3600)) ;;
    d) echo $((n * 86400)) ;;
  esac
}

# tpl_render <file> <vars-json> — replace {{var}} placeholders.
# Every placeholder must have a value; values may not contain anything that
# could end a directive or open a block in the target config (; { } quotes,
# whitespace, newlines), so registry data can't inject config.
#
# Blocks, each on a line of its own:
#   {{#app}} … {{/app}}            once per app node of the route; inside: {{node}} {{ip}} {{cert}}
#   {{#outreach}} … {{/outreach}}  once per outreach node; inside: {{node}} {{cert}}
#   {{#pool}} … {{/pool}}          only if the route has more than one app node
# vars-json may hold app_members / outreach_members arrays and app_count for these.
tpl_render() {
  local file="$1" vars="$2"
  jq -e '[.. | scalars | tostring] | all(test("^[A-Za-z0-9._:/@*,-]*$"))' <<< "$vars" >/dev/null \
    || { err "Refusing to render $file: a value contains unsafe characters"; return 1; }
  mapfile -t _TPL_LINES < "$file"
  _TPL_FILE="$file"
  _tpl_block "$vars" 0 "${#_TPL_LINES[@]}"
}

# _tpl_line <text> <vars-json> — one line with its placeholders filled in
_tpl_line() {
  local missing
  missing="$({ grep -o '{{[a-z_]*}}' <<< "$1" || true; } | tr -d '{}' | sort -u \
             | jq -Rr --argjson v "$2" 'select($v[.] == null)' | paste -sd, -)"
  [[ -z "$missing" ]] || { err "$_TPL_FILE: no value for placeholder(s): $missing"; return 1; }
  jq -Rr --argjson v "$2" 'gsub("\\{\\{(?<k>[a-z_]+)\\}\\}"; $v[.k] | tostring)' <<< "$1"
}

# _tpl_block <vars-json> <first-line> <end-line> — expand lines [first, end) of _TPL_LINES
_tpl_block() {
  local vars="$1" i="$2" end="$3" line name j depth member
  while (( i < end )); do
    line="${_TPL_LINES[$i]}"
    if [[ "$line" =~ ^[[:space:]]*\{\{#([a-z_]+)\}\}[[:space:]]*$ ]]; then
      name="${BASH_REMATCH[1]}"
      depth=1 j=$((i + 1))
      while (( j < end )); do
        [[ "${_TPL_LINES[$j]}" =~ ^[[:space:]]*\{\{#$name\}\}[[:space:]]*$ ]] && depth=$((depth + 1))
        if [[ "${_TPL_LINES[$j]}" =~ ^[[:space:]]*\{\{/$name\}\}[[:space:]]*$ ]]; then
          depth=$((depth - 1)); (( depth == 0 )) && break
        fi
        j=$((j + 1))
      done
      (( j < end )) || { err "$_TPL_FILE: {{#$name}} is never closed"; return 1; }
      case "$name" in
        app|outreach)
          while IFS= read -r member; do
            _tpl_block "$(jq -c --argjson m "$member" '. + $m' <<< "$vars")" $((i + 1)) "$j" || return 1
          done < <(jq -c --arg k "${name}_members" '.[$k] // [] | .[]' <<< "$vars") ;;
        pool)
          if [[ "$(jq -r '(.app_count // 1) > 1' <<< "$vars")" == true ]]; then
            _tpl_block "$vars" $((i + 1)) "$j" || return 1
          fi ;;
        *) err "$_TPL_FILE: unknown block {{#$name}}"; return 1 ;;
      esac
      i=$((j + 1))
      continue
    fi
    _tpl_line "$line" "$vars" || return 1
    i=$((i + 1))
  done
}
