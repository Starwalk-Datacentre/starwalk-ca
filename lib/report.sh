#!/bin/bash
# lib/report.sh — Prometheus metrics from the registry and state.json.
#
# `ca metrics` prints them; with CA_METRICS_FILE set in ca.conf every renew run
# (the 15-minute timer included) rewrites that file atomically, for node_exporter's
# textfile collector:   --collector.textfile.directory=<dir of the file>
# (The hardened ca-renew.service may only write /var/lib/ca; for another
# directory add  ReadWritePaths=<dir>  in a systemd drop-in.)
#
#   ca_cert_expiry_timestamp_seconds{cert,node,service}     when the issued cert expires
#   ca_cert_last_success_timestamp_seconds{cert,node,service}
#   ca_cert_renew_failures{cert,node,service}               consecutive failed renewals
#   ca_cert_status{cert,node,service,status}                1 for the cert's current status
#   ca_renew_last_tick_timestamp_seconds                    the timer is alive
#   ca_renew_last_run_timestamp_seconds / ca_renew_last_success_timestamp_seconds
#   ca_renew_last_run_certs{result="renewed|failed|halted"}
#   ca_node_reachable{node}  ca_node_last_seen_timestamp_seconds{node}  ca_node_clock_skew_seconds{node}
#   ca_ca_expiry_timestamp_seconds{role="root|intermediate"}
#   ca_info{version,signing}

[[ -n "${_CA_REPORT_LOADED:-}" ]] && return 0
_CA_REPORT_LOADED=1

# report_metrics — the metrics text on stdout
report_metrics() {
  local classified ca_exp
  classified="$(renew_classify "$(registry_certs 'map(select(.enabled != false))' -c)")"
  ca_exp="$(_report_ca_expiry)"
  state_json | jq -r --argjson certs "$classified" --argjson ca "$ca_exp" --arg ver "$CA_VERSION" \
    --arg signing "$([[ -n "${CA_INTERMEDIATE_CERT:-}" ]] && echo intermediate || echo root)" '
    def esc: tostring | gsub("\\\\"; "\\\\") | gsub("\""; "\\\"") | gsub("\n"; "\\n");
    def lbl($o): "{" + ($o | to_entries | map("\(.key)=\"\(.value | esc)\"") | join(",")) + "}";
    def ts: if . == null then null else fromdateiso8601 end;
    def metric($name; $help; $type; $rows):
      if ($rows | length) == 0 then empty
      else "# HELP \($name) \($help)", "# TYPE \($name) \($type)", ($rows[] | "\($name)\(.l) \(.v)") end;
    . as $st
    | metric("ca_info"; "Control plane version and signing CA"; "gauge"; [{l: lbl({version: $ver, signing: $signing}), v: 1}]),
      metric("ca_cert_expiry_timestamp_seconds"; "Expiry of the cert issued for this id"; "gauge";
        [$certs[] | select(.not_after != null) | {l: lbl({cert: .id, node: .node, service: .service}), v: (.not_after | ts)}]),
      metric("ca_cert_last_success_timestamp_seconds"; "Last successful renewal"; "gauge";
        [$certs[] | select(.last_success != null) | {l: lbl({cert: .id, node: .node, service: .service}), v: (.last_success | ts)}]),
      metric("ca_cert_renew_failures"; "Consecutive failed renewals"; "gauge";
        [$certs[] | {l: lbl({cert: .id, node: .node, service: .service}), v: .failures}]),
      metric("ca_cert_status"; "1 for the status each cert is in (ok, due, expiring, expired, never)"; "gauge";
        [$certs[] | {l: lbl({cert: .id, node: .node, service: .service, status: .status}), v: 1}]),
      metric("ca_renew_last_tick_timestamp_seconds"; "Last time a renew run looked at the certs"; "gauge";
        [if $st.last_tick then {l: "", v: ($st.last_tick | ts)} else empty end]),
      metric("ca_renew_last_run_timestamp_seconds"; "Last renewal run that had work"; "gauge";
        [if $st.last_run then {l: "", v: ($st.last_run.finished | ts)} else empty end]),
      metric("ca_renew_last_success_timestamp_seconds"; "Last renewal run in which nothing failed"; "gauge";
        [if $st.last_ok then {l: "", v: ($st.last_ok | ts)} else empty end]),
      metric("ca_renew_last_run_certs"; "Certs in the last renewal run by result"; "gauge";
        [if $st.last_run then ("renewed", "failed", "halted") as $r | {l: lbl({result: $r}), v: ($st.last_run[$r] // 0)} else empty end]),
      metric("ca_node_reachable"; "1 if the last contact with the node worked"; "gauge";
        [($st.nodes // {}) | to_entries[] | select(.value.reachable != null) | {l: lbl({node: .key}), v: (if .value.reachable then 1 else 0 end)}]),
      metric("ca_node_last_seen_timestamp_seconds"; "Last successful contact with the node"; "gauge";
        [($st.nodes // {}) | to_entries[] | select(.value.last_seen != null) | {l: lbl({node: .key}), v: (.value.last_seen | ts)}]),
      metric("ca_node_clock_skew_seconds"; "Node clock minus control plane clock at the last live check"; "gauge";
        [($st.nodes // {}) | to_entries[] | select(.value.clock_skew_s != null) | {l: lbl({node: .key}), v: .value.clock_skew_s}]),
      metric("ca_ca_expiry_timestamp_seconds"; "Expiry of the CA certificates"; "gauge";
        [$ca[] | {l: lbl({role: .role}), v: .expiry}])'
}

# _report_ca_expiry — [{role, expiry}] for the root and the intermediate (empty if unreadable)
_report_ca_expiry() {
  local rows=() role file d e
  for role in root intermediate; do
    file="$CA_CERT"; [[ "$role" == intermediate ]] && file="${CA_INTERMEDIATE_CERT:-}"
    [[ -n "$file" && -r "$file" ]] || continue
    d="$(openssl x509 -in "$file" -noout -enddate 2>/dev/null | cut -d= -f2)" || continue
    e="$(date -d "$d" +%s 2>/dev/null)" || continue
    rows+=("$(jq -nc --arg r "$role" --argjson e "$e" '{role: $r, expiry: $e}')")
  done
  printf '%s\n' ${rows[@]+"${rows[@]}"} | jq -sc .
}

# report_metrics_write — refresh CA_METRICS_FILE (if configured). Never fails the caller.
report_metrics_write() {
  [[ -n "${CA_METRICS_FILE:-}" ]] || return 0
  [[ "${CA_DRY_RUN:-false}" == true ]] && return 0
  local dir tmp
  dir="$(dirname "$CA_METRICS_FILE")"
  tmp="$(mktemp "$dir/.ca.prom.XXXXXX" 2>/dev/null)" || { warn "metrics: cannot write in $dir (see the note in lib/report.sh about ReadWritePaths)"; return 0; }
  if report_metrics > "$tmp" 2>/dev/null; then
    chmod 644 "$tmp"           # node_exporter runs as another user
    mv -f "$tmp" "$CA_METRICS_FILE"
  else
    rm -f "$tmp"; warn "metrics: could not render the metrics"
  fi
  return 0
}
