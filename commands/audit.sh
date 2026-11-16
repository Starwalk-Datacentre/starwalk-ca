#!/bin/bash
# commands/audit.sh — ca audit [--tail N] [--since T] [--verb v] [--user u] [--failed] [--all]
#
# Reads the append-only audit log (lib/audit.sh): every command that can change
# something, who ran it (sudo user, login or systemd), with which arguments, and
# whether it worked.

cmd_audit() {
  local TAIL SINCE VERB USER_F FAILED ALLF
  cli_begin "audit" "Show the audit log: who ran which changing command, and the result." "json"
  cli_opt --tail   int  TAIL   "Last N entries" 30
  cli_opt --since  str  SINCE  "Only entries at or after this time (e.g. 2026-11-16 or 2026-11-16T08:00:00Z)"
  cli_opt --verb   str  VERB   "Only this verb (e.g. 'renew', 'node add')"
  cli_opt --user   str  USER_F "Only this user"
  cli_opt --failed bool FAILED "Only commands that failed"
  cli_opt --all    bool ALLF   "Include the rotated files (audit.jsonl.1 …)"
  cli_example "ca audit --tail 10"
  cli_example "ca audit --verb 'node add' --since 2026-11-01 --json"
  cli_parse "$@"

  local file="${CA_AUDIT_FILE:-$CA_DATA_DIR/audit.jsonl}" rows files=()
  if [[ "$ALLF" == true ]]; then mapfile -t files < <(audit_files)
  elif [[ -r "$file" ]]; then files=("$file"); fi
  if (( ${#files[@]} == 0 )); then
    [[ "$CA_JSON" == true ]] && { json_out '[]'; return 0; }
    say "  No audit entries yet ($file)"; return 0
  fi
  rows="$(jq -cs --arg since "$SINCE" --arg verb "$VERB" --arg user "$USER_F" --argjson failed "$FAILED" --argjson tail "$((10#$TAIL))" '
    map(select(($since == "" or .ts >= $since) and ($verb == "" or .verb == $verb)
               and ($user == "" or .user == $user) and (($failed | not) or .result == "fail")))
    | .[-$tail:]' "${files[@]}")"
  if [[ "$CA_JSON" == true ]]; then json_print <<< "$rows"; return 0; fi
  [[ "$rows" != "[]" ]] || { say "  No matching audit entries"; return 0; }
  { printf 'TIME\tUSER\tVIA\tVERB\tARGS\tRESULT\n'
    jq -r '.[] | [.ts, .user, .via, .verb, (.args | join(" ") | if length > 48 then .[0:45] + "..." else . end),
                  (if .result == "ok" then "ok" else "FAILED (\(.exit))" end)
                  + (if .detail then "  \(.detail.renewed) renewed, \(.detail.failed) failed" else "" end)] | @tsv' <<< "$rows"
  } | column -t -s $'\t'
}
