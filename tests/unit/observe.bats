#!/usr/bin/env bats
# Phase 5: status (stored + live drift), metrics, notifications, audit, doctor.
# Real agent behind a fake ssh (see helpers.bash); curl is faked.

load helpers

setup() {
  setup_ca_home
  seed_nodes outreach-01 app-01
  make_pki
  setup_fake_nodes 10.0.0.1 10.0.0.2
  setup_fake_curl
  agent_nodes
  "$CA" route add web --domain web.test --outreach outreach-01 --app app-01 --app-ip 10.0.0.2 -q
}

doctor() { "$CA" doctor "$@" --json 2>/dev/null; }
check() { jq -r --arg id "$1" '[.checks[] | select(.id == $id) | .status] | first // "absent"' <<< "$out"; }
renewed() { "$CA" renew --all -q; }
conf() { printf '%s\n' "$@" >> "$CA_HOME/config/ca.conf"; }

# ── state observations ──

@test "renew records node contact, the tick and the last clean run" {
  renewed
  [ "$(state -c '[.nodes["outreach-01"].reachable, .nodes["app-01"].reachable]')" = '[true,true]' ]
  [ -n "$(state -r '.last_tick')" ]; [ -n "$(state -r '.last_ok')" ]
  state -r '.last_tick' > "$BATS_TEST_TMPDIR/t1"; sleep 1
  run "$CA" renew --due; [[ "$output" == *"Nothing is due"* ]]
  [ "$(state -r '.last_tick')" != "$(cat "$BATS_TEST_TMPDIR/t1")" ]           # a quiet tick still shows the timer is alive
  touch "$FAKE/down.10.0.0.1"; "$CA" renew --all -q || true
  [ "$(state -c '[.nodes["outreach-01"].reachable, (.nodes["outreach-01"].last_error | length > 0)]')" = '[false,true]' ]
}

# ── status ──

@test "status reads stored state and asks nobody" {
  renewed; : > "$FAKE/calls"
  run --separate-stderr "$CA" status --json
  [ "$status" -eq 0 ]
  [ "$(jq -c '[.live, .summary.certs.ok, .summary.certs.total, .problems]' <<< "$output")" = '[false,2,2,0]' ]
  [ "$(jq -c '[.nodes[] | .reachable]' <<< "$output")" = '[true,true]' ]
  [ ! -s "$FAKE/calls" ]                                                       # no ssh at all
  run "$CA" status;  [ "$status" -eq 0 ]; [[ "$output" == *"stored state"* ]]; grep -qE "^ok +" <<< "$output"
}

@test "status classifies certs: never issued, due, expiring, expired" {
  run --separate-stderr "$CA" status --json
  [ "$(jq -c '[.certs[].status] | unique' <<< "$output")" = '["never"]' ]
  renewed
  edit() { jq --arg t "$(date -u -d "$2" +%Y-%m-%dT%H:%M:%SZ)" ".certs.app_web.not_after = \$t" "$CA_HOME/config/state.json" > "$BATS_TEST_TMPDIR/s"; mv "$BATS_TEST_TMPDIR/s" "$CA_HOME/config/state.json"; }
  st() { "$CA" status --json 2>/dev/null | jq -r '.certs[] | select(.id == "app_web") | .status'; }
  edit x "+40 hours"; [ "$(st)" = due ]          # inside 56h, outside 28h
  edit x "+20 hours"; [ "$(st)" = expiring ]
  edit x "-1 hour";   [ "$(st)" = expired ]
  run "$CA" status --check; [ "$status" -eq 1 ]
}

@test "status --live finds no drift on a healthy setup, and records what it saw" {
  renewed
  run --separate-stderr "$CA" status --live --json
  [ "$status" -eq 0 ]
  [ "$(jq -c '[.drift[] | select(.type != "service_down" and .type != "agent_outdated")] | length' <<< "$output")" = 0 ]
  [ "$(jq -c '[.nodes[] | .ssh_ok]' <<< "$output")" = '[true,true]' ]
  [ "$(jq -r '[.routes[].certs[] | select(.missing or .node_hours_left < 160)] | length' <<< "$output")" = 0 ]
  [ "$(jq -r '.nodes[0].agent_version' <<< "$output")" = 9.9.9 ]
}

@test "status --live reports missing, replaced, stray certs and skewed clocks" {
  renewed
  rm "$FAKE/nodes/10.0.0.2/etc/certs/app_web.crt"
  cp "$FAKE/nodes/10.0.0.2/etc/certs/root_ca.crt" "$FAKE/nodes/10.0.0.2/etc/certs/stray.crt"
  # a different cert in place of the issued one
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$BATS_TEST_TMPDIR/k" \
    -out "$FAKE/nodes/10.0.0.1/etc/certs/outreach_web.test.crt" -subj "/CN=other" -days 3 >/dev/null 2>&1
  echo 90 > "$FAKE/skew.10.0.0.1"
  run --separate-stderr "$CA" status --live --json
  [ "$status" -eq 0 ]
  types() { jq -r '[.drift[] | select(.type != "service_down" and .type != "agent_outdated") | "\(.type):\(.severity)"] | sort | join(",")' <<< "$output"; }
  [ "$(types)" = "clock_skew:warning,missing:critical,serial_mismatch:warning,unmanaged_cert:info" ]
  echo 400 > "$FAKE/skew.10.0.0.1"
  run --separate-stderr "$CA" status --live --json
  [ "$(jq -r '[.drift[] | select(.type == "clock_skew") | .severity] | first' <<< "$output")" = critical ]
  run "$CA" status --live --check;  [ "$status" -eq 1 ]
}

@test "status --live and doctor: an unreachable node is critical drift; a fenced control plane is too" {
  renewed
  touch "$FAKE/down.10.0.0.2"
  run --separate-stderr "$CA" status --live --json
  [ "$(jq -c '[.drift[] | select(.node == "app-01" and .type == "node_unreachable") | .severity]' <<< "$output")" = '["critical"]' ]
  [ "$(state -c '.nodes["app-01"].reachable')" = false ]
  rm "$FAKE/down.10.0.0.2"
  printf '9\n' > "$FAKE/nodes/10.0.0.1/var/lib/ca-agent/epoch"                 # a newer control plane has been here
  run --separate-stderr "$CA" status --live --json
  [ "$(jq -r '[.drift[] | select(.type == "fenced" and .node == "outreach-01")] | length' <<< "$output")" = 1 ]
  out="$(doctor || true)"; [ "$(check "outreach-01.epoch")" = fail ]
}

# ── metrics ──

@test "metrics expose expiry, renewal and node health" {
  renewed
  run "$CA" metrics
  [ "$status" -eq 0 ]
  [[ "$output" == *'# TYPE ca_cert_expiry_timestamp_seconds gauge'* ]]
  [[ "$output" =~ ca_cert_expiry_timestamp_seconds\{cert=\"app_web\",node=\"app-01\",service=\"nginx\"\}\ [0-9]{10} ]]
  [[ "$output" == *'ca_node_reachable{node="app-01"} 1'* ]]
  [[ "$output" == *'ca_cert_status{cert="app_web",node="app-01",service="nginx",status="ok"} 1'* ]]
  [[ "$output" == *'ca_renew_last_run_certs{result="renewed"} 2'* ]]
  [[ "$output" == *'ca_ca_expiry_timestamp_seconds{role="intermediate"}'* && "$output" == *'signing="intermediate"'* ]]
  [[ "$output" =~ ca_renew_last_tick_timestamp_seconds\ [0-9]{10} ]]
  # every sample line is well formed
  run bash -c "'$CA' metrics | grep -v '^#' | grep -vE '^[a-z_]+(\{[^}]*\})? [0-9.]+\$'"
  [ "$status" -eq 1 ]
}

@test "every renew run rewrites CA_METRICS_FILE atomically; ca metrics --write does too" {
  conf "CA_METRICS_FILE=\"$BATS_TEST_TMPDIR/ca.prom\""
  renewed
  grep -q 'ca_node_reachable{node="outreach-01"} 1' "$BATS_TEST_TMPDIR/ca.prom"
  [ "$(stat -c %a "$BATS_TEST_TMPDIR/ca.prom")" = 644 ]
  [ -z "$(ls -A "$BATS_TEST_TMPDIR" | grep '^\.ca\.prom')" ]
  touch "$FAKE/down.10.0.0.1"; "$CA" renew --all -q || true
  grep -q 'ca_node_reachable{node="outreach-01"} 0' "$BATS_TEST_TMPDIR/ca.prom"
  rm "$BATS_TEST_TMPDIR/ca.prom"; run "$CA" metrics --write; [ "$status" -eq 0 ]; [ -s "$BATS_TEST_TMPDIR/ca.prom" ]
}

# ── notifications ──

@test "a failure is reported once, repeated only after the interval, and its recovery is announced" {
  conf 'NOTIFY_WEBHOOKS="https://hooks.example/T0K3N"'
  rm "$FAKE/nodes/10.0.0.2/valid"
  "$CA" renew --all -q || true
  [ "$(notified renew_failed)" -eq 1 ]
  grep -q 'app_web' "$FAKE/curl.log"
  "$CA" renew --all -q || true;           [ "$(notified renew_failed)" -eq 1 ]   # deduplicated
  conf 'NOTIFY_REPEAT_HOURS=0'
  "$CA" renew --all -q || true;           [ "$(notified renew_failed)" -eq 2 ]   # repeat interval passed
  touch "$FAKE/nodes/10.0.0.2/valid"
  "$CA" renew --all -q
  [ "$(notified renew_recovered)" -eq 1 ]
  [ "$(state -c '.notified // {} | keys')" = '[]' ]
  "$CA" renew --all -q;                   [ "$(notified renew_recovered)" -eq 1 ]   # once
}

@test "webhook URLs never appear in argv; JSON for plain URLs, plain text for text+ URLs" {
  conf 'NOTIFY_WEBHOOKS="https://hooks.example/T0K3N text+https://ntfy.example/topic"'
  rm "$FAKE/nodes/10.0.0.2/valid"
  "$CA" renew --all -q || true
  [ "$(notified renew_failed)" -eq 2 ]                                          # one call per destination
  [ -z "$(cut -d'|' -f1 "$FAKE/curl.log" | grep -E 'T0K3N|ntfy.example')" ]
  grep -q '^.*Content-Type: application/json.*|https://hooks.example/T0K3N|{' "$FAKE/curl.log"
  grep -q 'Title: ca renew_failed.*Priority: urgent.*|https://ntfy.example/topic|\[' "$FAKE/curl.log"
  jq -e '.event == "renew_failed" and (.text | startswith("[")) and .content == .text' <<< "$(grep T0K3N "$FAKE/curl.log" | cut -d'|' -f3-)"
}

@test "an unreachable node and its return are each announced once" {
  conf 'NOTIFY_WEBHOOKS="https://hooks.example/x"'
  touch "$FAKE/down.10.0.0.1"
  "$CA" renew --all -q || true;  "$CA" renew --all -q || true
  [ "$(notified node_unreachable)" -eq 1 ]
  rm "$FAKE/down.10.0.0.1"
  "$CA" renew --all -q
  [ "$(notified node_recovered)" -eq 1 ]
}

@test "certs close to expiry are announced even when nothing renews them" {
  conf 'NOTIFY_WEBHOOKS="https://hooks.example/x"'
  renewed
  jq --arg t "$(date -u -d '+5 hours' +%Y-%m-%dT%H:%M:%SZ)" '.certs.app_web.not_after = $t' "$CA_HOME/config/state.json" > "$BATS_TEST_TMPDIR/s"
  mv "$BATS_TEST_TMPDIR/s" "$CA_HOME/config/state.json"
  touch "$FAKE/down.10.0.0.2"
  "$CA" renew --due -q || true
  [ "$(notified expiring_soon)" -eq 1 ]; grep -q 'app_web (app-01/nginx): 4h left\|app_web (app-01/nginx): 5h left' "$FAKE/curl.log"
  "$CA" renew --due -q || true;  [ "$(notified expiring_soon)" -eq 1 ]
}

@test "NOTIFY_EVENTS filters; a dead webhook only warns; nothing is sent without a destination" {
  renewed; : > "$FAKE/curl.log"
  rm "$FAKE/nodes/10.0.0.2/valid"; "$CA" renew --all -q || true
  [ "$(notified .)" -eq 0 ]
  [ "$(state -c '.notified // {} | length')" = 0 ]                              # nothing recorded either
  conf 'NOTIFY_WEBHOOKS="https://hooks.example/x"' 'NOTIFY_EVENTS="expiring_soon"'
  "$CA" renew --all -q || true;  [ "$(notified .)" -eq 0 ]
  conf 'NOTIFY_EVENTS="renew_failed"'
  touch "$FAKE/curl.fail"
  run "$CA" renew --all;  [ "$status" -eq 1 ]; [[ "$output" == *"could not deliver 'renew_failed'"* ]]
}

@test "notify show masks secrets; notify test sends; bad URLs are refused" {
  run "$CA" notify show; [[ "$output" == *"No destination"* ]]
  run "$CA" notify test; [ "$status" -eq 3 ]
  conf 'NOTIFY_WEBHOOKS="https://hooks.example/T0K3N"' 'NOTIFY_MAIL="ops@example.com"'
  run "$CA" notify show; [[ "$output" == *"https://hooks.example/…"* && "$output" != *T0K3N* && "$output" == *"mail:ops@example.com"* ]]
  run "$CA" notify test --event renew_failed; [ "$status" -eq 0 ]; [ "$(notified renew_failed)" -eq 1 ]
  run "$CA" notify test --event nope; [ "$status" -eq 64 ]
  conf 'NOTIFY_WEBHOOKS="http://x; rm -rf /"'
  run "$CA" doctor --offline --json
  [[ "$(jq -r '[.checks[] | select(.id == "webhooks") | .status] | first' <<< "$output")" == fail ]]
}

# ── audit ──

@test "changing commands are audited with who, args and result; reads and dry runs are not" {
  "$CA" cert add c1 --node app-01 --service nginx --type server --san c1.test -q
  "$CA" cert add c1 --node app-01 --service nginx --type server --san c1.test -q || true
  "$CA" cert ls >/dev/null; "$CA" status >/dev/null; "$CA" cert add c2 --node app-01 --service nginx --type server --dry-run -q
  run --separate-stderr "$CA" audit --json
  [ "$status" -eq 0 ]
  [ "$(jq -c '[.[] | select(.verb == "cert add") | .result]' <<< "$output")" = '["ok","fail"]' ]
  [ "$(jq -r '[.[] | select(.verb == "route add")] | length' <<< "$output")" = 1 ]    # from setup
  [ "$(jq -r '[.[] | select(.verb == "cert ls" or .verb == "status")] | length' <<< "$output")" = 0 ]
  [ "$(jq -r '[.[] | select(.args | index("c2"))] | length' <<< "$output")" = 0 ]
  [ "$(jq -r '.[-1] | [.user, .via, .exit] | map(tostring) | join(",")' <<< "$output")" = "$(logname 2>/dev/null || id -un),login,1" ] || \
    [ "$(jq -r '.[-1].exit' <<< "$output")" = 1 ]
  run "$CA" audit --failed;            [[ "$output" == *"FAILED"* && "$output" != *" ok"* ]]
  run --separate-stderr "$CA" audit --verb "route add" --json; [ "$(jq length <<< "$output")" = 1 ]
  [ "$(stat -c %a "$CA_HOME/audit.jsonl")" = 600 ]
}

@test "the audit log cannot be moved or switched off from the environment" {
  CA_AUDIT_FILE="$BATS_TEST_TMPDIR/elsewhere.jsonl" "$CA" cert add c1 --node app-01 --service nginx --type server --san c1.test -q
  CA_AUDIT_FILE=/dev/null "$CA" cert add c2 --node app-01 --service nginx --type server --san c2.test -q
  [ ! -e "$BATS_TEST_TMPDIR/elsewhere.jsonl" ]
  run --separate-stderr "$CA" audit --verb "cert add" --json
  [ "$(jq -r '[.[] | select(.args | index("c1") or index("c2"))] | length' <<< "$output")" = 2 ]
}

@test "renew is audited with its outcome; quiet timer ticks are not" {
  renewed
  "$CA" renew --due -q
  run --separate-stderr "$CA" audit --verb renew --json
  [ "$(jq length <<< "$output")" = 1 ]
  [ "$(jq -c '.[0].detail' <<< "$output")" = '{"renewed":2,"failed":0,"halted":0}' ]
  touch "$FAKE/down.10.0.0.1"; "$CA" renew --all -q || true
  run --separate-stderr "$CA" audit --verb renew --json
  [ "$(jq -c '[.[].result]' <<< "$output")" = '["ok","fail"]' ]
}

@test "audit: a damaged line is skipped and counted, and the entries after it are still shown" {
  for c in c1 c2 c3; do "$CA" cert add $c --node app-01 --service nginx --type server --san $c.test -q; done
  f="$CA_HOME/audit.jsonl"; n="$(wc -l < "$f")"
  { head -n 2 "$f"; echo '{ this is not json'; tail -n +3 "$f"; } > "$BATS_TEST_TMPDIR/a"; cat "$BATS_TEST_TMPDIR/a" > "$f"
  run --separate-stderr "$CA" audit --json
  [ "$status" -eq 0 ]; [ "$(jq length <<< "$output")" -eq "$n" ]
  [[ "$stderr" == *"1 damaged line(s) in the audit log were skipped"* ]]
  [ "$(jq -r '.[-1].args | index("c3") != null' <<< "$output")" = true ]            # the last entry, after the damage
  # two entries on one line are both kept; an entry followed by junk is kept and its line counted
  e='{"ts":"2026-12-22T00:00:00Z","user":"u","via":"login","verb":"cert add","args":["x1"],"exit":0,"result":"ok","version":"t"}'
  printf '%s%s\n%s junk\n' "$e" "$e" "$e" >> "$f"
  run --separate-stderr "$CA" audit --json
  [ "$(jq length <<< "$output")" -eq "$((n + 3))" ]
  [[ "$stderr" == *"2 damaged line(s)"* ]]
}

@test "a renew that stops before it starts records no counts, not the ones of the run before it" {
  renewed                                                                           # a clean run: 2 renewed
  echo "not the passphrase" > "$PKI/pass"                                           # the signing key can no longer be opened
  run "$CA" renew --all
  [ "$status" -ne 0 ]
  run --separate-stderr "$CA" audit --verb renew --json
  [ "$(jq length <<< "$output")" -eq 2 ]
  [ "$(jq -c '.[0].detail' <<< "$output")" = '{"renewed":2,"failed":0,"halted":0}' ]
  [ "$(jq -c '.[1] | [.result, (.detail // "none")]' <<< "$output")" = '["fail","none"]' ]
}

# ── doctor ──


@test "doctor: a healthy setup passes; warnings say what to do" {
  renewed
  out="$(doctor || true)"
  [ "$(jq -r .ok <<< "$out")" = true ]
  [ "$(check signing)" = ok ]; [ "$(check signing_key)" = ok ]; [ "$(check refs)" = ok ]; [ "$(check certs)" = ok ]
  [ "$(check "outreach-01.reach")" = ok ]; [ "$(check "app-01.clock")" = ok ]
  [ "$(check none)" = warn ]                                                    # no notification destination
  [ "$(check passphrase)" = warn ]                                              # plain file in the test setup
  [ "$(jq -r '[.checks[] | select(.status == "warn") | .hint] | all(. != null)' <<< "$out")" = true ]
  run "$CA" doctor --offline --strict;   [ "$status" -eq 1 ]
  run env LC_ALL=C.UTF-8 "$CA" doctor --offline;  [ "$status" -eq 0 ]
  [[ "$output" == *"CA doctor ·"* && "$output" == *"▲ "*" warning"* && "$output" == *" passed"* ]]
  [[ "$output" == *"→"* && "$output" == *"Warnings"* ]]
  [[ "$output" == *"passing checks not shown: ca doctor --all"* ]]
  run env LC_ALL=C "$CA" doctor --offline;        [ "$status" -eq 0 ]; [[ "$output" == *"->"* && "$output" != *"→"* ]]
}

@test "doctor: the passing checks are listed with --all, and --json always has them" {
  renewed
  run env LC_ALL=C.UTF-8 "$CA" doctor --offline --all
  [ "$status" -eq 0 ]
  [[ "$output" == *"Passed"* && "$output" == *"✔ "* && "$output" != *"not shown"* ]]
  [ "$(jq '[.checks[] | select(.status == "ok")] | length' <<< "$(doctor --offline)")" -gt 0 ]
}

@test "doctor --json: the document docs/rust/contract.md promises" {
  renewed
  out="$(doctor || true)"
  # the documented keys, in order, first: a key added at the end is allowed (docs/rust/contract.md)
  [ "$(jq -c 'keys_unsorted[:3]' <<< "$out")" = '["ok","summary","checks"]' ]
  [ "$(jq -c '.summary | keys_unsorted[:4]' <<< "$out")" = '["ok","warn","fail","info"]' ]
  [ "$(jq -c '[.checks[] | keys_unsorted[:5]] | unique' <<< "$out")" = '[["section","status","id","message","hint"]]' ]
  [ "$(jq -r '[.checks[].status] | unique | all(. == "ok" or . == "warn" or . == "fail" or . == "info")' <<< "$out")" = true ]
  [ "$(jq -r '[.checks[].section] | unique | all(. == "Tools" or . == "Config" or . == "PKI" or . == "Registry" or . == "State" or . == "Certs" or . == "Nodes" or . == "Scheduling" or . == "HA" or . == "Host" or . == "Notifications")' <<< "$out")" = true ]
  # the checks a reader can rely on keep their id and their section: new ones may appear, these may not go
  [ "$(jq -r '[.checks[] | "\(.section)/\(.id)"] as $have
      | ["Tools/binary","Config/conf","PKI/signing","PKI/signing_key","PKI/passphrase","Registry/refs","Certs/certs",
         "Notifications/none","Nodes/outreach-01.reach","Nodes/outreach-01.clock","Nodes/app-01.reach","Nodes/app-01.clock"]
      | all(. as $want | $have | index($want) != null)' <<< "$out")" = true ]
  # ok follows the failures, not the warnings; the summary counts the checks
  [ "$(jq -r '.ok == (.summary.fail == 0)' <<< "$out")" = true ]
  [ "$(jq -r '.summary.ok + .summary.warn + .summary.fail + .summary.info == (.checks | length)' <<< "$out")" = true ]
  # a warn and a fail always say what to do
  [ "$(jq -r '[.checks[] | select(.status == "warn" or .status == "fail") | .hint] | all(. != null)' <<< "$out")" = true ]
  # the exit code: warnings alone are 0, --strict makes them 1
  run "$CA" doctor --offline;           [ "$status" -eq 0 ]
  run "$CA" doctor --offline --strict;  [ "$status" -eq 1 ]
  # a failure: ok is false, the exit code is 1, and the failing check has its hint
  touch "$FAKE/down.10.0.0.1"
  run --separate-stderr "$CA" doctor --json
  [ "$status" -eq 1 ]
  [ "$(jq -r '.ok' <<< "$output")" = false ]
  [ "$(jq -r '[.checks[] | select(.status == "fail") | .hint] | all(. != null)' <<< "$output")" = true ]
}

@test "doctor: finds a wrong key, expired certs, dangling references, unreachable and skewed nodes" {
  renewed
  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -aes256 -pass "file:$PKI/pass" -out "$PKI/other.key" 2>/dev/null
  cp "$CA_HOME/config/ca.conf" "$BATS_TEST_TMPDIR/ca.conf.good"
  sed -i "s#int.key#other.key#" "$CA_HOME/config/ca.conf"
  out="$(doctor --offline || true)"; [ "$(check signing_key)" = fail ]; [ "$(jq -r .ok <<< "$out")" = false ]
  cp "$BATS_TEST_TMPDIR/ca.conf.good" "$CA_HOME/config/ca.conf"

  jq --arg t "$(date -u -d '-2 hours' +%Y-%m-%dT%H:%M:%SZ)" '.certs.app_web.not_after = $t' "$CA_HOME/config/state.json" > "$BATS_TEST_TMPDIR/s" && mv "$BATS_TEST_TMPDIR/s" "$CA_HOME/config/state.json"
  out="$(doctor --offline || true)"; [ "$(check expired)" = fail ]

  jq '.certs += [{id: "ghost", node: "nowhere", service: "nginx", type: "server", cn: "g", sans: ["g"]}]' "$CA_HOME/config/nodes.json" > "$BATS_TEST_TMPDIR/r" && mv "$BATS_TEST_TMPDIR/r" "$CA_HOME/config/nodes.json"
  out="$(doctor --offline || true)"; [ "$(jq -r '[.checks[] | select(.id == "refs" and .status == "fail")] | length' <<< "$out")" -ge 1 ]
  jq '.certs = []' "$CA_HOME/config/nodes.json" > "$BATS_TEST_TMPDIR/r" && mv "$BATS_TEST_TMPDIR/r" "$CA_HOME/config/nodes.json"

  touch "$FAKE/down.10.0.0.1"; echo 120 > "$FAKE/skew.10.0.0.2"
  out="$(doctor || true)"
  [ "$(check "outreach-01.reach")" = fail ]; [ "$(check "app-01.clock")" = warn ]
}

@test "doctor: a signing key without a passphrase is a warning that names the command that says how to encrypt it" {
  openssl pkey -in "$PKI/int.key" -passin "file:$PKI/pass" -out "$PKI/plain.key" 2>/dev/null
  sed -i "s#int.key#plain.key#" "$CA_HOME/config/ca.conf"
  out="$(doctor --offline || true)"; [ "$(check signing_key)" = warn ]
  [[ "$(jq -r '.checks[] | select(.id == "signing_key") | .hint' <<< "$out")" == *"ca pki use-intermediate --cert $PKI/int.crt --key $PKI/plain.key" ]]
  # it takes no passphrase to see that
  mv "$PKI/pass" "$PKI/away"; out="$(doctor --offline || true)"; [ "$(check signing_key)" = warn ]; mv "$PKI/away" "$PKI/pass"
  # a plain key of some other certificate cannot sign at all
  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$PKI/plain.key" 2>/dev/null
  out="$(doctor --offline || true)"; [ "$(check signing_key)" = fail ]
}

@test "doctor: a stale timer tick, a legacy node and a root-signed setup are flagged" {
  renewed
  jq '.last_tick = "2020-01-01T00:00:00Z"' "$CA_HOME/config/state.json" > "$BATS_TEST_TMPDIR/s" && mv "$BATS_TEST_TMPDIR/s" "$CA_HOME/config/state.json"
  out="$(doctor --offline || true)"; [ "$(check tick)" = fail ]
  jq '.nodes[0] |= del(.agent)' "$CA_HOME/config/nodes.json" > "$BATS_TEST_TMPDIR/r" && mv "$BATS_TEST_TMPDIR/r" "$CA_HOME/config/nodes.json"
  out="$(doctor || true)"; [ "$(check "outreach-01.agent")" = warn ]
  make_pki root
  out="$(doctor --offline || true)"; [ "$(check signing)" = warn ]; [ "$(check signing_key)" = ok ]
}

@test "doctor lists the nodes where config or self-update is switched on, and says nothing when both are off" {
  out="$(doctor || true)"
  [ "$(check "outreach-01.optins")" = absent ]; [ "$(check "app-01.optins")" = absent ]
  printf 'cert_dir = /etc/certs\nallow_config = yes\n' > "$FAKE/nodes/10.0.0.1/etc/ca-agent/agent.conf"
  printf 'cert_dir = /etc/certs\nallow_config = yes\nallow_self_update = yes\n' > "$FAKE/nodes/10.0.0.2/etc/ca-agent/agent.conf"
  out="$(doctor || true)"
  [ "$(check "outreach-01.optins")" = info ]; [ "$(check "app-01.optins")" = info ]
  [ "$(jq -r '.checks[] | select(.id == "outreach-01.optins") | .message' <<< "$out")" = "outreach-01: allow_config on" ]
  [ "$(jq -r '.checks[] | select(.id == "app-01.optins") | .message' <<< "$out")" = "app-01: allow_config and allow_self_update on" ]
  # an opt-in is a choice, not a problem: nothing turns into a warning or a failure
  [ "$(jq -c '[.checks[] | select(.id | endswith(".optins")) | .status] | unique' <<< "$out")" = '["info"]' ]
}

@test "doctor compares the root a node pins with this CA's root" {
  mine="$("$CA" trust show --pin | cut -d' ' -f1)"
  other="sha256:$(printf 'x' | openssl dgst -sha256 -r | cut -d' ' -f1)"
  pinfile() { printf '%s\n' "$2" > "$FAKE/nodes/$1/etc/ca-agent/root.pin"; }
  # no pin yet on an agent that has the feature: a note, not a problem
  out="$(doctor || true)"
  [ "$(check "outreach-01.rootpin")" = info ]; [ "$(check "app-01.rootpin")" = info ]
  # this CA's root: nothing to say
  pinfile 10.0.0.1 "$mine"; pinfile 10.0.0.2 "$mine"
  out="$(doctor || true)"
  [ "$(check "outreach-01.rootpin")" = absent ]; [ "$(check "app-01.rootpin")" = absent ]
  # another root: a warning that says what to do
  pinfile 10.0.0.1 "$other"
  out="$(doctor || true)"
  [ "$(check "outreach-01.rootpin")" = warn ]; [ "$(check "app-01.rootpin")" = absent ]
  [[ "$(jq -r '.checks[] | select(.id == "outreach-01.rootpin") | .hint' <<< "$out")" == *"trust show --pin"* ]]
  # two pins, one of them this CA's: fine (a rotation in progress)
  printf '%s\n%s\n' "$other" "$mine" > "$FAKE/nodes/10.0.0.1/etc/ca-agent/root.pin"
  out="$(doctor || true)"; [ "$(check "outreach-01.rootpin")" = absent ]
  # a file the agent cannot use: every trust push would be refused
  pinfile 10.0.0.2 "garbage"
  out="$(doctor || true)"; [ "$(check "app-01.rootpin")" = fail ]
}

@test "renew refuses nothing when the node pins this CA's root, and a node that pins another root keeps its trust" {
  mine="$("$CA" trust show --pin | cut -d' ' -f1)"
  printf '%s\n' "$mine" > "$FAKE/nodes/10.0.0.1/etc/ca-agent/root.pin"
  run "$CA" renew --all -q; [ "$status" -eq 0 ]
  [ -f "$FAKE/nodes/10.0.0.1/etc/certs/root_ca.crt" ]
  before="$(cat "$FAKE/nodes/10.0.0.1/etc/certs/root_ca.crt")"
  # the node now pins another root: the CA's bundle is refused there, the old trust stays, the other node is unaffected
  printf 'sha256:%s\n' "$(printf 'y' | openssl dgst -sha256 -r | cut -d' ' -f1)" > "$FAKE/nodes/10.0.0.1/etc/ca-agent/root.pin"
  run "$CA" renew --all; [ "$status" -ne 0 ]; [[ "$output" == *"does not hold the root this node pins"* ]]
  [ "$(cat "$FAKE/nodes/10.0.0.1/etc/certs/root_ca.crt")" = "$before" ]
}

@test "doctor notes the nodes where the cert user can change its own ssh files, and nothing where it cannot" {
  out="$(doctor || true)"
  [ "$(check "outreach-01.sshfiles")" = absent ]                           # no home for it on this node: nothing to say
  h="$FAKE/nodes/10.0.0.1/home/cert"; mkdir -p "$h/.ssh"; echo 'ssh-ed25519 AAAA' > "$h/.ssh/authorized_keys"
  chmod 0755 "$h" "$h/.ssh"; chmod 0664 "$h/.ssh/authorized_keys"
  out="$(doctor || true)"
  [ "$(check "outreach-01.sshfiles")" = info ]; [ "$(check "app-01.sshfiles")" = absent ]
  [[ "$(jq -r '.checks[] | select(.id == "outreach-01.sshfiles") | .hint' <<< "$out")" == *"ca node upgrade outreach-01"* ]]
  if [ "$(id -u)" -eq 0 ]; then
    chmod 0644 "$h/.ssh/authorized_keys"
    out="$(doctor || true)"; [ "$(check "outreach-01.sshfiles")" = absent ]
  fi
}
