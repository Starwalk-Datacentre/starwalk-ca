#!/bin/bash
# commands/profile.sh — ca profile ls | show | new | set | rm | reset | apply
#
# A cert profile decides how long its certs are valid and how much warning a
# renewal needs (templates/profiles/<name>.conf). The shipped profiles come with
# the release; everything here edits a local override in $CA_TEMPLATE_DIR/profiles
# (/etc/ca/templates/profiles in the FHS layout) — the very file the renewal engine
# reads and HA replicates, so a change is live at the next 'ca renew --due' and
# reaches the standby on the next sync.
#
# Changing a profile only affects certs issued after the change. 'ca profile apply'
# re-points existing certs/routes at a profile, and with --renew re-issues them
# under it through the normal renewal engine.

profile_usage() {
  cat <<USAGE_EOF

Usage:
  ca profile ls
  ca profile show <name>
  ca profile new <name> --from <base> [--lifetime <d>] [--renew-before <d>] [--key-type <t>] [--eku <e>] [--description <text>] [--san-patterns <p>...] [--clear-san-patterns]
  ca profile set <name> [--lifetime <d>] [--renew-before <d>] [--key-type <t>] [--eku <e>] [--description <text>] [--san-patterns <p>...] [--clear-san-patterns]
  ca profile rm <name>
  ca profile reset <name>
  ca profile apply <name> [--cert <id>... | --route <route>... | --all] [--renew]

Profiles: $(tpl_names profiles | paste -sd' ' -)   (details: ca profile show <name>)
Overrides live in $CA_TEMPLATE_DIR/profiles and are replicated to a standby.

USAGE_EOF
}

_profile_usage_error() {
  err "$*"
  printf '    Run: ca profile <verb> --help\n' >&2
  exit "$EX_USAGE"
}

# _profile_changes <lifetime> <renew-before> <key-type> <eku> <description> <san-patterns> <clear-san> —
# the values the flag set gives, as a JSON object (empty strings = not set)
_profile_changes() {
  jq -nc --arg l "$1" --arg r "$2" --arg k "$3" --arg e "$4" --arg d "$5" --arg sp "$6" --argjson c "$7" \
    '{lifetime: $l, renew_before: $r, key_type: $k, eku: $e, description: $d, san_patterns: $sp, clear_san: $c}'
}

# _profile_merge <base-profile-json> <changes-json> — the values-json to write: the base
# profile's file keys, with non-empty changes applied on top (--clear-san-patterns empties san_patterns)
_profile_merge() {
  jq -c --argjson ch "$2" '
    {description: (.description // ""), lifetime, renew_before, key_type, eku,
     san_patterns: ((.san_patterns // []) | join(", "))}
    | . + ($ch | del(.clear_san) | with_entries(select(.value != "")))
    | if $ch.clear_san then .san_patterns = "" else . end' <<< "$1"
}

# _profile_changes_json — the flags common to new and set, as the changes object
_profile_changes_json() {
  _profile_changes "$LIFETIME" "$RENEW_BEFORE" "$KEY_TYPE" "$EKU" "$DESCRIPTION" \
    "$(IFS=,; echo "${SAN_PATTERNS[*]}")" "$CLEAR_SAN"
}

profile_ls() {
  cli_begin "profile ls" "List cert profiles: lifetime, renewal window, key type, EKU. Local overrides are marked *." "json"
  cli_parse "$@"
  local name f j items=() all
  while IFS= read -r name; do
    [[ -n "$name" ]] || continue
    f="$(tpl_path profiles "$name")" || continue
    if j="$(tpl_profile "$name" 2>/dev/null)"; then
      items+=("$(jq -c --arg n "$name" --arg p "$f" \
               --argjson o "$([[ "$f" == "$CA_TEMPLATE_DIR"/* ]] && echo true || echo false)" \
               '{name: $n, path: $p, override: $o} + $j' --argjson j "$j" <<< '{}')")
    fi
  done < <(tpl_names profiles)
  all="$(printf '%s\n' ${items[@]+"${items[@]}"} | jq -sc .)"
  [[ "$CA_JSON" == true ]] && { json_print <<< "$all"; return 0; }
  [[ "$all" == "[]" ]] && { say "  No cert profiles found"; return 0; }
  { printf 'NAME\tLIFETIME\tRENEW-BEFORE\tKEY\tEKU\tDESCRIPTION\n'
    jq -r '.[] | [.name + (if .override then " *" else "" end), .lifetime, .renew_before, .key_type, .eku,
                  (.description // "-")] | @tsv' <<< "$all"
  } | column -t -s $'\t'
  say ""
  say "  * = local override in $CA_TEMPLATE_DIR (upgrades never touch it)"
}

profile_show() {
  local NAME
  cli_begin "profile show" "Show one cert profile as the renewal engine reads it (parsed and validated)." "json"
  cli_arg NAME
  cli_opt --profile name! NAME "Profile name"
  cli_parse "$@"
  local j f
  f="$(tpl_path profiles "$NAME")" || die "$EX_PRECOND" "No cert profile '$NAME' (see: ca profile ls)"
  j="$(tpl_profile "$NAME")" || exit "$EX_PRECOND"
  if [[ "$CA_JSON" == true ]]; then
    json_out '$j + {path: $p, override: $o}' --argjson j "$j" --arg p "$f" \
      --argjson o "$([[ "$f" == "$CA_TEMPLATE_DIR"/* ]] && echo true || echo false)"
    return 0
  fi
  say "  # $f"
  jq -r 'to_entries[] | select(.key != "lifetime_s" and .key != "renew_before_s" and .key != "san_patterns" and .key != "name")
         | "  \(.key | (. + "                ")[0:16]) \(.value)"' <<< "$j"
  say "  san_patterns    $(jq -r '.san_patterns | join(", ")' <<< "$j")"
}

# _profile_write_or_die <name> <values-json> — tpl_profile_write, with the house failure line
_profile_write_or_die() {
  tpl_profile_write "$1" "$2" || die "$EX_FAIL" "Could not write profile '$1' — the old one is still in place"
}

# _profile_render <name> <values-json> — the profile as it would be written, for dry-run
_profile_render() {
  jq -r --arg n "$1" '
    (if (.description // "") != "" then "description = \(.description)" else empty end),
    "lifetime = \(.lifetime)", "renew_before = \(.renew_before)",
    "key_type = \(.key_type)", "eku = \(.eku)",
    (if (.san_patterns // "") != "" then "san_patterns = \(.san_patterns)" else empty end)' <<< "$2"
}

profile_new() {
  local NAME FROM LIFETIME RENEW_BEFORE KEY_TYPE EKU DESCRIPTION
  local -a SAN_PATTERNS
  local CLEAR_SAN
  cli_begin "profile new" "Create a local cert profile, starting from another profile's values." "json dry-run yes"
  cli_arg NAME
  cli_opt --profile            name! NAME            "Profile name (also the file name in the templates profiles dir)"
  cli_opt --from               name! FROM            "Profile to copy the values from"
  cli_opt --lifetime           str   LIFETIME        "Validity of each issued cert (e.g. 14d, 48h)"
  cli_opt --renew-before       str   RENEW_BEFORE    "Renew once less than this is left (must be shorter than lifetime)"
  cli_opt --key-type           str   KEY_TYPE        "ec-p256 | ec-p384 | rsa-2048 | rsa-3072 | rsa-4096 | ed25519"
  cli_opt --eku                str   EKU             "server | client | both | auto"
  cli_opt --description        str   DESCRIPTION     "One line describing the profile"
  cli_opt --san-patterns       list  SAN_PATTERNS    "Only these names may be signed (comma separated; repeatable)"
  cli_opt --clear-san-patterns bool  CLEAR_SAN       "Sign any name (drop the base's san_patterns)"
  cli_example "ca profile new app-standard --from default --lifetime 14d --renew-before 48h --description '14-day certs'"
  cli_parse "$@"
  tpl_path profiles "$FROM" >/dev/null || die "$EX_USAGE" "No profile '$FROM' to copy from (see: ca profile ls)"
  if tpl_path profiles "$NAME" >/dev/null 2>&1; then
    die "$EX_USAGE" "Profile '$NAME' already exists — change it with: ca profile set $NAME ..."
  fi
  local base merged
  base="$(tpl_profile "$FROM")" || exit "$EX_USAGE"
  merged="$(_profile_merge "$base" "$(_profile_changes_json)")"
  [[ "$CA_DRY_RUN" == true ]] && { say "[dry-run] would write $CA_TEMPLATE_DIR/profiles/$NAME.conf:"; _profile_render "$NAME" "$merged" | sed 's/^/    /'; return 0; }
  _profile_write_or_die "$NAME" "$merged"
  [[ "$CA_JSON" == true ]] && { json_out '{ok: true, profile: $p, values: $v}' --arg p "$NAME" --argjson v "$(tpl_profile "$NAME")"; return 0; }
  ok "Profile '$NAME' created (from '$FROM', lifetime $(jq -r .lifetime <<< "$merged"), renew at $(jq -r .renew_before <<< "$merged") left)"
  say "    Use it: ca cert add <id> --node <n> --service <s> --profile $NAME   or   ca route add ... --profile $NAME"
}

profile_set() {
  local NAME LIFETIME RENEW_BEFORE KEY_TYPE EKU DESCRIPTION
  local -a SAN_PATTERNS
  local CLEAR_SAN
  cli_begin "profile set" "Change a cert profile's lifetime, renewal window, key type or EKU. Creates a local override when only the shipped profile exists." "json dry-run yes"
  cli_arg NAME
  cli_opt --profile            name! NAME            "Profile name"
  cli_opt --lifetime           str   LIFETIME        "Validity of each issued cert (e.g. 14d, 48h)"
  cli_opt --renew-before       str   RENEW_BEFORE    "Renew once less than this is left (must be shorter than lifetime)"
  cli_opt --key-type           str   KEY_TYPE        "ec-p256 | ec-p384 | rsa-2048 | rsa-3072 | rsa-4096 | ed25519"
  cli_opt --eku                str   EKU             "server | client | both | auto"
  cli_opt --description        str   DESCRIPTION     "One line describing the profile"
  cli_opt --san-patterns       list  SAN_PATTERNS    "Only these names may be signed (comma separated; repeatable)"
  cli_opt --clear-san-patterns bool  CLEAR_SAN       "Sign any name (drop the san_patterns)"
  cli_example "ca profile set default --lifetime 14d --renew-before 48h"
  cli_parse "$@"
  [[ -n "$LIFETIME$RENEW_BEFORE$KEY_TYPE$EKU$DESCRIPTION" || ${#SAN_PATTERNS[@]} -gt 0 || "$CLEAR_SAN" == true ]] \
    || _profile_usage_error "Nothing to change: give --lifetime, --renew-before, --key-type, --eku, --description, --san-patterns or --clear-san-patterns"
  tpl_path profiles "$NAME" >/dev/null || die "$EX_USAGE" "No cert profile '$NAME' (see: ca profile ls)"
  local base merged
  base="$(tpl_profile "$NAME")" || exit "$EX_USAGE"
  merged="$(_profile_merge "$base" "$(_profile_changes_json)")"
  [[ "$CA_DRY_RUN" == true ]] && { say "[dry-run] would update $CA_TEMPLATE_DIR/profiles/$NAME.conf:"; _profile_render "$NAME" "$merged" | sed 's/^/    /'; return 0; }
  _profile_write_or_die "$NAME" "$merged"
  [[ "$CA_JSON" == true ]] && { json_out '{ok: true, profile: $p, values: $v}' --arg p "$NAME" --argjson v "$(tpl_profile "$NAME")"; return 0; }
  ok "Profile '$NAME' updated: lifetime $(jq -r .lifetime <<< "$merged"), renew at $(jq -r .renew_before <<< "$merged") left, $(jq -r .key_type <<< "$merged")"
  say "    Note: certs already issued keep their current validity; they are re-issued with the new profile at their next renewal (now: ca profile apply $NAME --all --renew)"
}

# _profile_drop <name> <verb> — remove a local override (rm: entirely; reset: back to the
# shipped profile). Refused when the profile only exists as the override and certs or
# routes still reference it — those would become unusable.
_profile_drop() {
  local NAME="$1" verb="$2" f shipped users q
  f="$(tpl_override profiles "$NAME")"
  [[ -n "$f" ]] || die "$EX_PRECOND" "No local override for profile '$NAME' to $verb — it ships unmodified (ca profile ls marks overrides with *)"
  shipped="$(tpl_shipped profiles "$NAME")"
  if [[ -z "$shipped" && -f "$REGISTRY" ]]; then
    users="$(registry_certs 'map(select(.profile == $p) | if .route then "route \(.route)" else "cert \(.id)" end) | unique | join(", ")' --arg p "$NAME" 2>/dev/null || true)"
    [[ -z "$users" ]] || die "Profile '$NAME' exists only as a local override and is used by: $users — re-point them first: ca profile apply <other> ..."
  fi
  if [[ "$CA_DRY_RUN" == true ]]; then
    say "[dry-run] would remove $f$([[ -n "$shipped" ]] && echo " — the shipped profile takes over")"
    return 0
  fi
  if [[ "$verb" == reset ]]; then q="Reset profile '$NAME' (back to the shipped one)?"
  elif [[ -n "$shipped" ]]; then q="Remove the local override for profile '$NAME' (back to the shipped one)?"
  else q="Remove profile '$NAME' entirely (it exists only as a local override)?"; fi
  confirm "$q" || { say "Aborted."; return 0; }
  tpl_lock
  rm -f -- "$f"
  tpl_unlock
  [[ "$CA_JSON" == true ]] && { json_out '{ok: true, profile: $p, removed_override: $f, falls_back_to: (if $s == "" then null else $s end)}' --arg p "$NAME" --arg f "$f" --arg s "$shipped"; return 0; }
  if [[ -n "$shipped" ]]; then ok "Profile '$NAME' restored to the shipped one"
  else ok "Profile '$NAME' removed"; fi
}

profile_rm() {
  local NAME
  cli_begin "profile rm" "Remove a local profile override; the shipped profile (if any) takes over again. Refused while certs or routes reference a profile that would then disappear." "json dry-run yes"
  cli_arg NAME
  cli_opt --profile name! NAME "Profile name"
  cli_parse "$@"
  _profile_drop "$NAME" "remove"
}

profile_reset() {
  local NAME
  cli_begin "profile reset" "Discard a local override and go back to the shipped profile's values." "json dry-run yes"
  cli_arg NAME
  cli_opt --profile name! NAME "Profile name"
  cli_parse "$@"
  tpl_shipped profiles "$NAME" >/dev/null || die "$EX_PRECOND" "Profile '$NAME' has no shipped version to reset to — remove it entirely with: ca profile rm $NAME"
  _profile_drop "$NAME" "reset"
}

# _profile_affected <profile> <all> <routes-json> <certs-json> — the registry certs
# (route-expanded) a 'profile apply' would re-point: every cert when --all, else the
# certs of the named routes and standalone certs that are not already on the profile
_profile_affected() {
  registry_certs 'map(. as $c | select(
      ($all or (.route != null and ($routes | index($c.route))) or (.route == null and ($certs | index($c.id))))
      and .profile != $p))' -c \
    --arg p "$1" --argjson all "$2" --argjson routes "$3" --argjson certs "$4"
}

profile_apply() {
  local NAME RENEW ALL
  local -a CERTS ROUTES
  cli_begin "profile apply" "Point certs or routes at a cert profile, and optionally re-issue them under it. Without a selector it only lists what would change." "json dry-run yes"
  cli_arg NAME
  cli_opt --profile name! NAME        "Profile to apply"
  cli_opt --cert   list  CERTS        "Standalone cert to re-point (repeatable)"
  cli_opt --route  list  ROUTES       "Route to re-point (both of its certs follow; repeatable)"
  cli_opt --all    bool  ALL          "Re-point every cert and route"
  cli_opt --renew  bool  RENEW        "Also re-issue the re-pointed certs now (via ca renew)"
  cli_example "ca profile apply long --all --dry-run"
  cli_example "ca profile apply long --all --renew"
  cli_example "ca profile apply mtls-short --cert api-gateway --renew"
  cli_parse "$@"
  local selectors=0 id c route
  [[ -n "${CERTS[*]}" ]] && selectors=$((selectors + 1))
  [[ -n "${ROUTES[*]}" ]] && selectors=$((selectors + 1))
  [[ "$ALL" == true ]] && selectors=$((selectors + 1))
  (( selectors <= 1 )) || _profile_usage_error "Give one of --cert, --route and --all"
  [[ "$RENEW" != true || $selectors -gt 0 ]] || _profile_usage_error "--renew goes with --cert, --route or --all"
  tpl_profile "$NAME" >/dev/null || exit "$EX_USAGE"

  registry_require
  local prof
  prof="$(tpl_profile "$NAME")" || exit "$EX_USAGE"

  # a named --cert must be a standalone cert (route certs follow their route)
  for id in ${CERTS[@]+"${CERTS[@]}"}; do
    c="$(registry_certs 'map(select(.id == $id)) | first // empty' -c --arg id "$id")"
    [[ -n "$c" ]] || die "$EX_PRECOND" "Cert '$id' not found (see: ca cert ls)"
    route="$(jq -r '.route // empty' <<< "$c")"
    [[ -z "$route" ]] || die "$EX_USAGE" "Cert '$id' belongs to route '$route' — re-point the route: ca profile apply $NAME --route $route"
  done

  for route in ${ROUTES[@]+"${ROUTES[@]}"}; do
    route_exists "$route" || die "$EX_PRECOND" "Route '$route' not found (see: ca route ls)"
  done

  local routes_json certs_json
  routes_json="$(printf '%s\n' ${ROUTES[@]+"${ROUTES[@]}"} | jq -Rsc 'split("\n") | map(select(. != ""))')"
  certs_json="$(printf '%s\n' ${CERTS[@]+"${CERTS[@]}"} | jq -Rsc 'split("\n") | map(select(. != ""))')"
  # with no selector the listing covers every cert/route not already on the profile;
  # with a selector (or --all) it covers exactly what was picked
  local affected
  affected="$(_profile_affected "$NAME" "$([[ $selectors -eq 0 || "$ALL" == true ]] && echo true || echo false)" "$routes_json" "$certs_json")"

  if [[ $selectors -eq 0 ]]; then
    if [[ "$CA_JSON" == true ]]; then
      json_out '{profile: $p, lifetime: $l, renew_before: $r, affected: $a}' \
        --arg p "$NAME" --arg l "$(jq -r .lifetime <<< "$prof")" --arg r "$(jq -r .renew_before <<< "$prof")" --argjson a "$affected"
      return 0
    fi
    say "  Profile $NAME: lifetime $(jq -r .lifetime <<< "$prof"), renew at $(jq -r .renew_before <<< "$prof") left"
    if [[ "$affected" == "[]" ]]; then
      say "  No certs or routes use a different profile — everything is already on '$NAME'."
    else
      say "  Would re-point $(jq length <<< "$affected") cert(s):"
      jq -r --arg p "$NAME" '.[] | "    \(.id)  (\(.node)/\(.service))\(if .route then "  [route \(.route)]" else "" end)  \(.profile) → \($p)"' <<< "$affected"
      say "  Apply it: ca profile apply $NAME --all   (or --cert <id> / --route <name> to pick)"
    fi
    return 0
  fi

  # the target profile must allow every name these certs carry, or their next renewal fails
  local c names
  while IFS= read -r c; do
    names=()
    mapfile -t names < <(jq -r '[.cn] + (.sans // []) | .[] | select(. != null and . != "")' <<< "$c")
    tpl_names_check "$prof" ${names[@]+"${names[@]}"} || die "$EX_USAGE" "$TPL_NAMES_ERR"
  done < <(jq -c '.[]' <<< "$affected")
  [[ "$affected" == "[]" ]] && { say "  Nothing to change — every selected cert/route is already on '$NAME'."; return 0; }

  # re-point: routes by name, standalone certs by id (route certs follow their route)
  registry_write '
    .routes |= map(. as $r | if ($all or ($routes | index($r.name))) then .profile = $p else . end)
    | .certs |= map(. as $c | if ($all or ($certs | index($c.id))) then .profile = $p else . end)' \
    --arg p "$NAME" --argjson all "$ALL" --argjson routes "$routes_json" --argjson certs "$certs_json"
  [[ "$CA_DRY_RUN" == true ]] && return 0

  local n_renewed=0 n_failed=0 n_skipped=0 rc rflags=() id pass="" pfd
  [[ "$CA_QUIET" == true ]] && rflags+=(-q)
  if [[ "$RENEW" == true ]]; then
    # root hands the sealed passphrase down on a pipe, which only one reader can drain:
    # take it once here and give every 'ca renew' below its own copy
    if [[ -n "${CA_PASS_FD:-}" ]]; then pass="$(read_secret "/dev/fd/$CA_PASS_FD")" || pass=""; fi
    while IFS= read -r id; do
      if jq -e --arg i "$id" '.[] | select(.id == $i) | .enabled != false' <<< "$affected" >/dev/null; then
        set +e
        if [[ -n "$pass" ]]; then
          exec {pfd}<<< "$pass"
          CA_PASS_FD="$pfd" "$CA_CODE_DIR/ca" renew --cert "$id" ${rflags[@]+"${rflags[@]}"} >&2
          rc=$?
          exec {pfd}<&-
        else
          "$CA_CODE_DIR/ca" renew --cert "$id" ${rflags[@]+"${rflags[@]}"} >&2
          rc=$?
        fi
        set -e
        if (( rc == 0 )); then n_renewed=$((n_renewed + 1)); else n_failed=$((n_failed + 1)); fi
      else
        n_skipped=$((n_skipped + 1))
      fi
    done < <(jq -r '.[].id' <<< "$affected")
    pass=""
  fi

  if [[ "$CA_JSON" == true ]]; then
    json_out '{ok: ($f == 0), profile: $p, re_pointed: $n, renewed: $m, failed: $f, skipped_disabled: $s}' \
      --argjson f "$n_failed" --arg p "$NAME" --argjson n "$(jq length <<< "$affected")" --argjson m "$n_renewed" --argjson s "$n_skipped"
    (( n_failed == 0 )) || return "$EX_FAIL"
    return 0
  fi
  ok "Re-pointed $(jq length <<< "$affected") cert(s) to profile '$NAME'"
  if [[ "$RENEW" == true ]]; then
    (( n_renewed == 0 )) || ok "$n_renewed re-issued under the new profile"
    (( n_failed == 0 ))  || err "$n_failed could not be re-issued — see above; they keep their old cert until the next renewal"
    (( n_skipped == 0 )) || say "  $n_skipped disabled cert(s) skipped — ca cert enable <id> to renew them"
  fi
  [[ "$RENEW" != true ]] && say "    They are re-issued at their next renewal, or now: ca profile apply $NAME --all --renew"
  (( n_failed == 0 )) || return "$EX_FAIL"
  return 0
}
