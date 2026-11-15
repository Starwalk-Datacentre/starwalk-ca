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
TPL_SERVICE_KEYS=" description validate reload health format owner group key_mode cert_mode default_port "
TPL_PROFILE_KEYS=" description lifetime renew_before key_type eku "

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

# tpl_profile <name> — cert profile as JSON with lifetime/renew_before in seconds
tpl_profile() {
  local f j life before
  f="$(tpl_path profiles "$1")" || { err "No cert profile '$1' (see: ca template ls)"; return 1; }
  j="$(tpl_conf_json "$f" "$TPL_PROFILE_KEYS")" || return 1
  j="$(jq -c --arg n "$1" '{name: $n, lifetime: "7d", renew_before: "56h", key_type: "ec-p256", eku: "auto"} + .' <<< "$j")"
  life="$(dur_seconds "$(jq -r .lifetime <<< "$j")")"       || { err "$f: bad lifetime"; return 1; }
  before="$(dur_seconds "$(jq -r .renew_before <<< "$j")")" || { err "$f: bad renew_before"; return 1; }
  (( before < life )) || { err "$f: renew_before must be shorter than lifetime"; return 1; }
  (( life >= 3600 ))  || { err "$f: lifetime must be at least 1h"; return 1; }
  jq -e '.key_type | test("^(ec-p256|ec-p384|rsa-2048|rsa-3072|rsa-4096|ed25519)$")' <<< "$j" >/dev/null \
    || { err "$f: key_type must be ec-p256, ec-p384, rsa-2048, rsa-3072, rsa-4096 or ed25519"; return 1; }
  jq -e '.eku | test("^(auto|server|client|both)$")' <<< "$j" >/dev/null \
    || { err "$f: eku must be auto, server, client or both"; return 1; }
  jq -c --argjson l "$life" --argjson b "$before" '. + {lifetime_s: $l, renew_before_s: $b}' <<< "$j"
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
tpl_render() {
  local file="$1" vars="$2" missing
  jq -e 'to_entries | all(.value | tostring | test("^[A-Za-z0-9._:/@*-]*$"))' <<< "$vars" >/dev/null \
    || { err "Refusing to render $file: a value contains unsafe characters"; return 1; }
  missing="$({ grep -o '{{[a-z_]*}}' "$file" || true; } | tr -d '{}' | sort -u \
             | jq -Rr --argjson v "$vars" 'select($v[.] == null)' | paste -sd, -)"
  [[ -z "$missing" ]] || { err "$file: no value for placeholder(s): $missing"; return 1; }
  jq -Rr --argjson v "$vars" 'gsub("\\{\\{(?<k>[a-z_]+)\\}\\}"; $v[.k] | tostring)' "$file"
}
