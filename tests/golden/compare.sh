#!/bin/bash
# tests/golden/compare.sh — run command lines side by side, Bash ca vs another ca
# (the Rust one), in the golden lab, from the same snapshot of the CA's files. Output,
# exit code, the files afterwards (registry, state, known_hosts, templates, keys) and
# the audit entry must be identical after normalization.
#
#   CA_BIN=<rust ca> bash tests/golden/compare.sh      # needs the lab: run capture.sh with KEEP_LAB=1 first
#   LOCAL=1 CA_BIN=... ONLY='^(ui|re)-' bash tests/golden/compare.sh
#                                                     # on this host; only labels matching ONLY
#
# The recordings in expected/ show the usual case; these are the edge cases: filters,
# errors, empty and broken files, overrides, failing certs, HA roles, and every
# command that changes something, with and without --dry-run and --json.

set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
dc() { docker compose -p cagolden -f "$ROOT/tests/lab/docker-compose.yml" "$@"; }
# LOCAL=1: this host is the control plane (a throwaway machine or container with
# the Bash ca installed and a CA made by `ca init`); otherwise the lab's cp
if [[ -n "${LOCAL:-}" ]]; then
  on() { bash -c "$1" < /dev/null; }
  xc() { env NO_COLOR=1 bash -c '"$0" "$@" 2>&1; echo "[exit $?]"' "$@" < /dev/null; }
  xj() { env NO_COLOR=1 bash -c 'f="$1"; shift; "$0" "$@" 2>/dev/null | jq -S "$f"; echo "[exit ${PIPESTATUS[0]}]"' "$@" < /dev/null; }
else
  on() { dc exec -T cp bash -c "$1" < /dev/null; }
  xc() { dc exec -T -e NO_COLOR=1 cp bash -c '"$0" "$@" 2>&1; echo "[exit $?]"' "$@" < /dev/null; }
  xj() { dc exec -T -e NO_COLOR=1 cp bash -c 'f="$1"; shift; "$0" "$@" 2>/dev/null | jq -S "$f"; echo "[exit ${PIPESTATUS[0]}]"' "$@" < /dev/null; }
fi

[[ -n "${CA_BIN:-}" ]] || { echo "set CA_BIN to the ca to compare" >&2; exit 64; }
[[ -n "${LOCAL:-}" || -n "$(dc ps -q cp 2>/dev/null)" ]] || { echo "the golden lab is not running (KEEP_LAB=1 bash tests/golden/capture.sh)" >&2; exit 3; }
# shellcheck disable=SC2016  # expanded in the container
code_dir="$(on 'dirname "$(readlink -f "$(command -v ca)")"')"
if [[ -n "${LOCAL:-}" ]]; then install -m 0755 "$CA_BIN" "$code_dir/ca-under-test"
else docker cp "$CA_BIN" "$(dc ps -q cp)":"$code_dir/ca-under-test"; fi
OTHER="$code_dir/ca-under-test"

on 'rm -rf /root/snap && mkdir -p /root/snap/etc /root/snap/var && cp -a /etc/ca /root/snap/etc/ && cp -a /var/lib/ca /root/snap/var/'
restore() { on 'rm -rf /etc/ca /var/lib/ca && cp -a /root/snap/etc/ca /etc/ca && cp -a /root/snap/var/ca /var/lib/ca'; }
trap restore EXIT

# what a run leaves behind
# shellcheck disable=SC2016  # expanded in the container
STATE='cd /; for f in /var/lib/ca/registry.json /var/lib/ca/registry.json.bak /var/lib/ca/state.json /var/lib/ca/known_hosts; do
         echo "## $f $(stat -c "%a %U:%G" "$f" 2>/dev/null)"; cat "$f" 2>/dev/null; done
       echo "## audit"; tail -n +$(( $(wc -l < /root/snap/var/ca/audit.jsonl) + 1 )) /var/lib/ca/audit.jsonl | sed -E "s/\"version\":\"[^\"]*\"//"
       echo "## templates"; find /etc/ca/templates -type f -printf "%p %m %u:%g\n" 2>/dev/null | sort
       for f in $(find /etc/ca/templates -type f 2>/dev/null | sort); do echo "# $f"; cat "$f"; done
       echo "## keys"; ls /var/lib/ca/keys
       echo "## conf"; grep -v "^#" /etc/ca/ca.conf; stat -c "%a %U:%G" /etc/ca/ca.conf
       echo "## exported"; for f in /root/exp/*; do [ -e "$f" ] && echo "$f $(stat -c "%a" "$f") $(sha256sum < "$f")"; done'

PRE=":"
# JQ: when set, only stdout is compared, through this jq filter (it takes out what differs on purpose)
JQ=""
# metrics_sorted — the metrics text in a fixed order. 1.2.x leaves the node-keyed series
# in whatever order its live probe's race produced (state.json's key order), and 2.0 sorts
# them by node name (docs/rust/contract.md); the text format gives a series' order no
# meaning, so `metrics` is compared sorted. The state dump after it ("## <file>") is not.
metrics_sorted() {
  local t h
  t="$(cat)"
  h="${t%%## /*}"
  printf '%s' "$h" | sort
  printf '%s' "${t:${#h}}"
}
pass=0 fail=0
run() {  # <label> <ca arguments...> — under the current $PRE setup
  local label="$1"; shift
  local a b x=(xc)
  [[ -z "${ONLY:-}" || "$label" =~ $ONLY ]] || return 0
  [[ -z "$JQ" ]] || x=(xj "$JQ")
  restore; on "$PRE"
  a="$("${x[0]}" ca "${x[@]:1}" "$@"; on "$STATE")"
  restore; on "$PRE"
  b="$("${x[0]}" "$OTHER" "${x[@]:1}" "$@"; on "$STATE")"
  # allowed: the version, and mktemp names in messages
  local norm=(-e 's/this ca \([0-9.]+(-[0-9A-Za-z.]+)?\)/this ca (<VERSION>)/' -e 's/\.([a-z0-9]+)\.conf\.[A-Za-z0-9]{6}/.\1.conf.<TMP>/')
  # a live probe: the node's clock against the middle of a round trip timed in whole seconds,
  # and the free space of a disk that both runs write to
  norm+=(-e 's/"clock_skew_s": -?1(,?)$/"clock_skew_s": 0\1/' -e 's/clock within -[0-9]+s/clock within <SKEW>s/' -e 's/[0-9]+ MB free/<N> MB free/')
  # openssl before 3.2 prints "O = x, CN = y" (the lab's prints "O=x, CN=y", as recorded)
  [[ -z "${LOCAL:-}" ]] || norm+=(-e 's/(^|[ "])(C|O|OU|CN) = /\1\2=/g' -e 's/, (C|O|OU|CN) = /, \1=/g')
  if [[ "$label" == *metrics* ]]; then
    a="$(metrics_sorted <<< "$a")" b="$(metrics_sorted <<< "$b")"
  fi
  a="$(bash "$ROOT/tests/golden/normalize.sh" <<< "$a" | sed -E "${norm[@]}")"
  b="$(bash "$ROOT/tests/golden/normalize.sh" <<< "$b" | sed -E "${norm[@]}")"
  if [[ "$a" == "$b" ]]; then
    pass=$((pass + 1))
  else
    fail=$((fail + 1)); echo "=== DIFF [$label] ca $*"; diff <(echo "$a") <(echo "$b") | head -40
  fi
}

# ── read-only: filters, errors, quiet ─────────────────────────────────────────
reads() {
  run list list; run list-q list -q; run node-show-q node show node1 -q
  run certls-node cert ls --node node1; run certls-svc cert ls --service nginx --json; run certls-none cert ls --node node2 --service nope
  run status-node status --node node1; run status-route status --route web --json; run status-check status --check
  run status-nonode status --node nope; run status-noroute status --route nope
  run audit-tail audit --tail 2; run audit-verb audit --verb "node add" --json; run audit-since audit --since 2099-01-01
  run audit-failed audit --failed; run audit-user audit --user root; run audit-all audit --all --tail 0
  run route-nope route show nope; run cert-nope cert show nope; run node-nope node show nope --json
  run prof-nope profile show nope; run tpl-badkind template show bogus x; run tpl-nosvc template show services nope
  run tpl-snip template show snippets nginx/app; run tpl-snip-json template show snippets nginx/app --json
  run tpl-prof template show profiles default --json; run tpl-svc-json template show service haproxy --json
  run tpl-snip-nope template show snippets nginx/nope
  run pki-json pki status --json; run trust trust show; run ha ha status; run list-json list --json; run metrics metrics
  run node-show2 node show node2; run node-show2j node show node2 --json; run route-show route show web
  run prof-ls profile ls; run prof-ls-j profile ls --json; run tpl-ls template ls; run statusj status --json
  run svc-ls service ls; run svc-ls-json service ls --json; run svc-ls-node service ls --node node2; run svc-ls-nope service ls --node nope
  run snippet route snippet web; run snippet-json route snippet web --json; run snippet-role route snippet web --role app
  run snippet-node route snippet web --node node1; run snippet-badrole route snippet web --role x; run snippet-notin route snippet web --node nope
  run notify notify show; run notify-json notify show --json
}
echo "--- reads, as recorded"; reads
echo "--- reads with overrides, a failing and a disabled cert, an HA primary"
# shellcheck disable=SC2016
PRE='mkdir -p /etc/ca/templates/profiles /etc/ca/templates/services /etc/ca/templates/snippets/nginx
printf "description = my, custom\\\\profile\nlifetime = 2d\nrenew_before = 20h\nsan_patterns = *.Golden.test, 172.30.0.0/24\n" > /etc/ca/templates/profiles/custom.conf
printf "lifetime = 1d\nrenew_before = 2d\n" > /etc/ca/templates/profiles/broken.conf
printf "description = nginx (local)\nreload = systemctl reload nginx\n" > /etc/ca/templates/services/nginx.conf
printf "x {{cert}} {{app_target}}\n{{#pool}}\npool {{route}}\n{{/pool}}\n" > /etc/ca/templates/snippets/nginx/app.tmpl
chmod -R a+rX /etc/ca/templates
jq ".certs[\"api-tls\"].last_error = \"agent said no\" | .certs[\"api-tls\"].failures = 3 | .nodes.node2.reachable = false | .nodes.node2.last_error = \"port not reachable\" | .nodes.node1.clock_skew_s = -12" /root/snap/var/ca/state.json > /var/lib/ca/state.json
jq "(.certs[] | select(.id == \"api-tls\")).enabled = false | .routes[0].enabled = false | .nodes[0].services[0].reload = \"\"" /root/snap/var/ca/registry.json > /var/lib/ca/registry.json
chown ca:ca /var/lib/ca/state.json /var/lib/ca/registry.json
mkdir -p /var/lib/ca/ha && printf "{\"role\":\"primary\",\"since\":\"2026-12-01T00:00:00Z\",\"peer\":{\"host\":\"10.9.9.9\",\"port\":22,\"user\":\"root\"}}\n" > /var/lib/ca/ha/role.json
printf "{\"ok\":false,\"failed_at\":\"2026-12-02T00:00:00Z\",\"error\":\"no route\",\"failures\":2}\n" > /var/lib/ca/ha/sync.json; chown -R ca:ca /var/lib/ca/ha'
reads; run prof-custom profile show custom; run prof-broken profile show broken; run ha-json ha status --json
echo "--- standby and fenced"
PRE='mkdir -p /var/lib/ca/ha && printf "{\"role\":\"standby\",\"since\":\"2026-12-01T00:00:00Z\",\"primary_host\":\"10.1.1.1\"}\n" > /var/lib/ca/ha/role.json && printf "{\"received_at\":\"2026-12-10T00:00:00Z\"}\n" > /var/lib/ca/ha/heartbeat.json && chown -R ca:ca /var/lib/ca/ha'
run ha-sb ha status; run ha-sb-j ha status --json; run status-sb status; run sb-write cert disable api-tls
run sb-read cert ls; run sb-renew-due renew --due; run sb-svc service add haproxy --node node1
PRE='mkdir -p /var/lib/ca/ha && printf "{\"role\":\"fenced\",\"fenced_by\":\"10.2.2.2\"}\n" > /var/lib/ca/ha/role.json && chown -R ca:ca /var/lib/ca/ha'
run ha-f ha status; run status-f status; run f-write route rm web --yes
echo "--- empty registry, no state, no audit log"
PRE='printf "{\"schema\":2,\"nodes\":[],\"routes\":[],\"certs\":[]}\n" > /var/lib/ca/registry.json; rm -f /var/lib/ca/state.json /var/lib/ca/audit.jsonl; touch /var/lib/ca/audit.jsonl; chown ca:ca /var/lib/ca/audit.jsonl'
for c in list "node ls" "cert ls" "route ls" status "status --json" metrics "pki status" "service ls"; do
  # shellcheck disable=SC2086
  run "empty-$c" $c
done
echo "--- broken files"
PRE='printf "not json" > /var/lib/ca/registry.json'; run badreg node ls
PRE='printf "{\"schema\":3}" > /var/lib/ca/registry.json'; run schema3 list
PRE='printf "BOGUS_KEY=1\n" >> /etc/ca/ca.conf'; run unknownkey pki status; run unknownkey2 status
PRE='printf "CA_NAME=\$(id)\n" >> /etc/ca/ca.conf'; run badconf pki status; run badconf-certshow cert show api-tls; run badconf-ha ha status

echo "--- live: every node asked (the agent release a node is compared with, and doctor's"
echo "    Tools section, differ on purpose: docs/rust/contract.md)"
PRE=":"
JQ='del(.generated) | .drift |= map(select(.type != "agent_outdated")) | .summary.drift.total = (.drift | length)'
run live status --live --json; run live-node status --live --node node1 --json; run live-check status --live --check --json
JQ='.checks |= map(select(.section != "Tools" and (.id | endswith(".version") | not))) | del(.summary)'
run doctor doctor --json; run doctor-off doctor --offline --strict --json
PRE='jq ".nodes[1].ip = \"127.0.0.9\" | .nodes[1].ssh_port = 1" /root/snap/var/ca/registry.json > /var/lib/ca/registry.json; chown ca:ca /var/lib/ca/registry.json'
JQ='del(.generated) | .drift |= map(select(.type != "agent_outdated")) | .summary.drift.total = (.drift | length)'
run live-down status --live --json
JQ='.checks |= map(select(.section != "Tools" and (.id | endswith(".version") | not))) | del(.summary)'
run doctor-down doctor --json
JQ=""

echo "--- changes"
PRE=":"
run svc-add service add haproxy --node node1 --yes; run svc-add-json service add haproxy --node node1 --json
run svc-add-dry service add haproxy --node node1 --dry-run
run svc-add-reload service add myapp --node node1 --template generic --reload 'sudo -n systemctl restart myapp'
run svc-add-badreload service add myapp --node node1 --template generic --reload 'systemctl restart x; id'
run svc-add-noreload service add myapp --node node1 --template generic; run svc-add-notpl service add nope --node node1
run svc-add-dup service add nginx --node node1; run svc-add-nonode service add haproxy --node nope
run svc-set service set nginx --node node1 --reload 'systemctl restart nginx' --json; run svc-set-clear service set nginx --node node1 --clear-reload
run svc-set-none service set nginx --node node1; run svc-set-conflict service set nginx --node node1 --reload x --clear-reload
run svc-set-tpl service set nginx --node node1 --template haproxy --dry-run
run svc-rm-used service rm nginx --node node2 --yes; run svc-rm-noconfirm service rm nginx --node node2
run cert-add cert add grafana --node node1 --service nginx --type server --san grafana.golden.test --san 172.30.0.11
run cert-add-json cert add g2 --node node1 --service nginx --type both --cn g2.test --peer node2 --group g1 --json
run cert-add-dry cert add g3 --node node1 --service nginx --type client --dry-run
run cert-add-badtype cert add g4 --node node1 --service nginx --type foo; run cert-add-badid cert add root_ca --node node1 --service nginx --type server
run cert-add-dup cert add api-tls --node node2 --service nginx --type server; run cert-add-nosvc cert add g5 --node node1 --service haproxy --type server
run cert-add-ipcn cert add g6 --node node1 --service nginx --type server --san 10.1.1.1
run cert-rm cert rm api-tls --yes; run cert-rm-json cert rm api-tls --yes --json; run cert-rm-route cert rm app_web --yes
run cert-rm-dry cert rm api-tls --dry-run; run cert-disable cert disable api-tls; run cert-disable-route cert disable app_web --json
run cert-enable cert enable api-tls; run cert-enable-route cert enable app_web; run cert-disable-dry cert disable api-tls --dry-run
run cert-nope cert disable nope
run route-add route add api --domain api.golden.test --outreach node1 --app node2
run route-add-json route add api --domain api.golden.test --outreach node1 --app node2:172.30.0.99 --app-port 9443 --json
run route-add-pool route add pool --domain pool.golden.test --outreach node1 --outreach node2 --app node2 --app node1:172.30.0.11 --group gg
run route-add-svc route add hp --domain hp.golden.test --outreach node1 --app node2 --service haproxy
run route-add-svc-dry route add hp --domain hp.golden.test --outreach node1 --app node2 --service haproxy --dry-run
run route-add-q route add api --domain api.golden.test --outreach node1 --app node2 -q
run route-add-dupdomain route add x --domain web.golden.test --outreach node1 --app node2; run route-add-dup route add web --domain x.golden.test --outreach node1 --app node2
run route-add-twice route add x --domain x.golden.test --outreach node1 --outreach node1 --app node2
run route-add-nonode route add x --domain x.golden.test --outreach nope --app node2; run route-add-badip route add x --domain x.golden.test --outreach node1 --app node2:bad_ip
run route-rm route rm web --yes; run route-rm-json route rm web --yes --json; run route-rm-dry route rm web --dry-run; run route-rm-nope route rm nope --yes
run member-add route member add web --outreach node2; run member-add-app route member add web --app node1:172.30.0.11 --json
run member-add-dry route member add web --outreach node2 --dry-run; run member-add-dup route member add web --outreach node1
run member-rm-only route member rm web --outreach node1 --yes; run member-none route member add web; run member-both route member add web --outreach a --app b
run node-rm-used node rm node1 --yes; run node-rm-with node rm node1 --with-routes --yes; run node-rm-dry node rm node2 --with-routes --dry-run
run node-rm-purge-json node rm node2 --with-routes --purge --yes --json; run node-rm-nope node rm nope --yes
run prof-new profile new p14 --from default --lifetime 14d --renew-before 48h --description '14-day certs'
run prof-new-json profile new p14 --from default --lifetime 14d --renew-before 2d --json
run prof-new-dry profile new p14 --from default --san-patterns '*.golden.test' --san-patterns 172.30.0.0/24 --dry-run
run prof-new-bad profile new pbad --from default --lifetime 1h --renew-before 2h; run prof-new-exists profile new default --from long
run prof-set profile set default --lifetime 10d; run prof-set-none profile set default; run prof-set-json profile set long --eku server --json
run prof-rm-none profile rm default --yes; run prof-reset-none profile reset default --yes
run apply-list profile apply long; run apply-list-json profile apply long --json; run apply-all profile apply long --all
run apply-route profile apply long --route web --dry-run; run apply-cert profile apply long --cert api-tls --json
run apply-routecert profile apply long --cert app_web; run apply-two profile apply long --all --route web
run audit-usage cert add x --node node1; run audit-unknown-verb node frobnicate
echo "--- changes as the ca user, and with overrides in place"
PRE='mkdir -p /etc/ca/templates/profiles && printf "lifetime = 3d\nrenew_before = 1d\n" > /etc/ca/templates/profiles/default.conf && printf "lifetime = 3d\nrenew_before = 1d\n" > /etc/ca/templates/profiles/only-local.conf && chmod -R a+rX /etc/ca/templates'
run prof-rm profile rm default --yes; run prof-reset profile reset default --yes --json; run prof-rm-local profile rm only-local --yes
run prof-rm-dry profile rm default --dry-run; run prof-reset-local profile reset only-local --yes
run unknown-cmd frobnicate
echo "--- pki: switching the signing CA, taking the root key offline"
INT=/var/lib/ca/pki/certs/intermediate_ca.crt IKEY=/var/lib/ca/pki/secrets/intermediate_ca_key
PRE='rm -rf /root/exp; mkdir -p /root/exp /root/exp-dir'
run ui-again pki use-intermediate --yes; run ui-dry pki use-intermediate --dry-run; run ui-json pki use-intermediate --yes --json
run ui-revert pki use-intermediate --revert --yes; run ui-revert-dry pki use-intermediate --revert --dry-run
run ui-nocert pki use-intermediate --cert /nope.crt; run ui-nokey pki use-intermediate --key /nope.key
run ui-relcert pki use-intermediate --cert ../var/lib/ca/pki/certs/intermediate_ca.crt
run ui-root-as-int pki use-intermediate --cert /var/lib/ca/pki/certs/root_ca.crt --key "$IKEY" --yes
run ui-wrongkey pki use-intermediate --cert "$INT" --key /var/lib/ca/keys/root_ca_key.enc --yes
run re-noout pki root export; run re-rel pki root export --output exp/k.enc; run re-sp pki root export --output '/root/exp/a b'
run re-copy pki root export --output /root/exp/k.enc; run re-copy-json pki root export --output /root/exp/k.enc --json
run re-dry pki root export --output /root/exp/k.enc --remove --dry-run; run re-rm pki root export --output /root/exp/k.enc --remove --yes
run re-inside pki root export --output /var/lib/ca/k.enc; run re-inside-etc pki root export --output /etc/ca/x/../k.enc
run re-nodir pki root export --output /root/nope/k.enc; run re-verb pki root import; run re-help pki root --help
PRE='rm -rf /root/exp; mkdir -p /root/exp && touch /root/exp/k.enc'
run re-exists pki root export --output /root/exp/k.enc
PRE='rm -rf /root/exp; mkdir -p /root/exp && sed -i "/^CA_INTERMEDIATE_/d" /etc/ca/ca.conf'
run ui-switch pki use-intermediate --yes; run ui-revert-root pki use-intermediate --revert --yes
run re-rm-rootsigns pki root export --output /root/exp/k.enc --remove --yes; run pki-status-root pki status
PRE='rm -rf /root/exp; mkdir -p /root/exp && sed -i "/^CA_KEY_ENC=/d" /etc/ca/ca.conf'
# (--revert without CA_KEY_ENC: 1.2.2 stops on an unbound variable, exit 1; 2.0 says why, exit 3)
run re-nokey pki root export --output /root/exp/k.enc
PRE='rm -rf /root/exp; mkdir -p /root/exp && sed -i "s/^CA_PASS_FILE=.*/CA_PASS_FILE=\"\/nope\"/" /etc/ca/ca.conf'
run ui-nopass pki use-intermediate --yes
PRE='rm -rf /root/exp; mkdir -p /root/exp && cp /var/lib/ca/pki/certs/root_ca.crt /root/exp/other.crt && sed -i "s|^CA_CHAIN=.*|CA_CHAIN=\"/root/exp/none.crt\"|" /etc/ca/ca.conf'
run ui-nochain pki use-intermediate --yes
PRE=":"
echo "pass=$pass fail=$fail"
(( fail == 0 ))
