#!/bin/bash
# commands/metrics.sh — ca metrics [--write]
#
# Prometheus text exposition of cert expiry, renewal results and node health
# (see lib/report.sh for the metric list). --write refreshes CA_METRICS_FILE the
# way every renew run does.

cmd_metrics() {
  local WRITE
  cli_begin "metrics" "Print Prometheus metrics (cert expiry, renewals, node health)." ""
  cli_opt --write bool WRITE "Write CA_METRICS_FILE (node_exporter textfile collector) instead of printing"
  cli_example "ca metrics | grep expiry"
  cli_parse "$@"
  registry_require
  [[ -f "$CA_CONF" ]] && core_load_config
  # shellcheck source=lib/renew.sh
  source "$CA_CODE_DIR/lib/renew.sh"
  if [[ "$WRITE" == true ]]; then
    [[ -n "${CA_METRICS_FILE:-}" ]] || die "$EX_PRECOND" "CA_METRICS_FILE is not set in $CA_CONF"
    report_metrics_write
    ok "Wrote $CA_METRICS_FILE"
    return 0
  fi
  report_metrics
}
