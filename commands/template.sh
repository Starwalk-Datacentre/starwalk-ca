#!/bin/bash
# commands/template.sh — ca template ls | show
#
# Templates ship in $CA_CODE_DIR/templates; a file with the same path under
# $CA_TEMPLATE_DIR (/etc/ca/templates) overrides it — copy one there to change it.

template_usage() {
  cat <<USAGE_EOF

Usage:
  ca template ls
  ca template show services <name>     how a service is validated / reloaded
  ca template show profiles <name>     lifetime, renewal window, key type
  ca template show snippets <svc>/<role>   e.g. nginx/app

Overrides: $CA_TEMPLATE_DIR/<kind>/<name> (same file name as the shipped one)

USAGE_EOF
}

template_ls() {
  cli_begin "template ls" "List service templates, cert profiles and snippet sets." "json"
  cli_parse "$@"
  local kind name f items=() desc
  for kind in services profiles snippets; do
    while IFS= read -r name; do
      [[ -n "$name" ]] || continue
      if [[ "$kind" == snippets ]]; then
        f="$CA_CODE_DIR/templates/snippets/$name"
        [[ -d "$CA_TEMPLATE_DIR/snippets/$name" ]] && f="$CA_TEMPLATE_DIR/snippets/$name"
        desc="roles: $(cd "$f" && ls -- *.tmpl 2>/dev/null | sed 's/\.tmpl$//' | paste -sd, -)"
      else
        f="$(tpl_path "$kind" "$name")"
        desc="$( { grep -E '^[[:space:]]*description[[:space:]]*=' "$f" || true; } | head -1 | sed -E 's/^[^=]*=[[:space:]]*//')"
      fi
      items+=("$(jq -nc --arg k "$kind" --arg n "$name" --arg p "$f" --arg d "$desc" \
        --argjson o "$([[ "$f" == "$CA_TEMPLATE_DIR"/* ]] && echo true || echo false)" \
        '{kind: $k, name: $n, path: $p, override: $o, description: $d}')")
    done < <(tpl_names "$kind")
  done
  local all
  all="$(printf '%s\n' ${items[@]+"${items[@]}"} | jq -sc .)"
  [[ "$CA_JSON" == true ]] && { json_print <<< "$all"; return 0; }
  { printf 'KIND\tNAME\tDESCRIPTION\n'
    jq -r '.[] | [.kind, .name + (if .override then " *" else "" end), .description] | @tsv' <<< "$all"
  } | column -t -s $'\t'
  say ""
  say "  * = local override in $CA_TEMPLATE_DIR"
}

template_show() {
  local KIND NAME
  cli_begin "template show" "Show a template, parsed and validated." "json"
  cli_arg KIND
  cli_arg NAME
  cli_opt --kind str!  KIND "services | profiles | snippets"
  cli_opt --name str!  NAME "Template name (snippets: <service>/<role>)"
  cli_parse "$@"
  local f j
  case "$KIND" in
    services|service) KIND=services; j="$(tpl_service "$NAME")" || exit "$EX_PRECOND" ;;
    profiles|profile) KIND=profiles; j="$(tpl_profile "$NAME")" || exit "$EX_PRECOND" ;;
    snippets|snippet) KIND=snippets ;;
    *) _cli_usage_error "kind must be services, profiles or snippets" ;;
  esac
  f="$(tpl_path "$KIND" "$NAME")" || die "$EX_PRECOND" "No $KIND template '$NAME' (see: ca template ls)"
  if [[ "$CA_JSON" == true ]]; then
    if [[ "$KIND" == snippets ]]; then
      json_out '{kind: $k, name: $n, path: $p, text: $t}' --arg k "$KIND" --arg n "$NAME" --arg p "$f" --arg t "$(cat "$f")"
    else
      json_out '{kind: $k, name: $n, path: $p} + $j' --arg k "$KIND" --arg n "$NAME" --arg p "$f" --argjson j "$j"
    fi
    return 0
  fi
  say "  # $f"
  if [[ "$KIND" == snippets ]]; then cat "$f"; else jq -r 'to_entries[] | "  \(.key | (. + "                ")[0:16]) \(.value)"' <<< "$j"; fi
}
