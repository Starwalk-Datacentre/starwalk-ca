#!/usr/bin/env bats
# lib/templates.sh — parsing, validation, overrides, rendering

load helpers

setup() {
  setup_ca_home
  load_libs
  CA_TEMPLATE_DIR="$BATS_TEST_TMPDIR/overrides"
  mkdir -p "$CA_TEMPLATE_DIR"/{services,profiles,snippets}
}

conf() { printf '%s\n' "$@" > "$BATS_TEST_TMPDIR/t.conf"; }

@test "every shipped service template and profile parses" {
  local n
  for n in $(tpl_names services); do tpl_service "$n" >/dev/null || { echo "bad service $n"; return 1; }; done
  for n in $(tpl_names profiles); do tpl_profile "$n" >/dev/null || { echo "bad profile $n"; return 1; }; done
  [ "$(tpl_service nginx | jq -c '[.validate, .reload, .format]')" = '["nginx -t -q","systemctl reload nginx","separate"]' ]
  [ "$(tpl_profile default | jq -c '[.lifetime_s, .renew_before_s]')" = '[604800,201600]' ]
}

@test "the parser rejects shell syntax, unknown keys and malformed lines" {
  conf 'reload = systemctl reload x; rm -rf /'
  run tpl_conf_json "$BATS_TEST_TMPDIR/t.conf" "$TPL_SERVICE_KEYS";  [ "$status" -eq 1 ]; [[ "$output" == *"unsafe"* ]]
  conf 'reload = $(id)'
  run tpl_conf_json "$BATS_TEST_TMPDIR/t.conf" "$TPL_SERVICE_KEYS";  [ "$status" -eq 1 ]
  conf 'reload = `id`'
  run tpl_conf_json "$BATS_TEST_TMPDIR/t.conf" "$TPL_SERVICE_KEYS";  [ "$status" -eq 1 ]
  conf 'reload = a > /etc/passwd'
  run tpl_conf_json "$BATS_TEST_TMPDIR/t.conf" "$TPL_SERVICE_KEYS";  [ "$status" -eq 1 ]
  conf 'execute = id'
  run tpl_conf_json "$BATS_TEST_TMPDIR/t.conf" "$TPL_SERVICE_KEYS";  [ "$status" -eq 1 ]; [[ "$output" == *"unknown key"* ]]
  conf 'just words'
  run tpl_conf_json "$BATS_TEST_TMPDIR/t.conf" "$TPL_SERVICE_KEYS";  [ "$status" -eq 1 ]; [[ "$output" == *":1:"* ]]
  conf '# comment' '' 'reload = systemctl reload x   ' 'validate ='
  run tpl_conf_json "$BATS_TEST_TMPDIR/t.conf" "$TPL_SERVICE_KEYS"
  [ "$status" -eq 0 ]; [ "$output" = '{"reload":"systemctl reload x","validate":""}' ]
}

@test "profiles: durations, ordering and key types are checked" {
  run dur_seconds 7d;  [ "$output" = 604800 ]
  run dur_seconds 90m; [ "$output" = 5400 ]
  run dur_seconds 1w;  [ "$status" -eq 1 ]
  printf 'lifetime = 24h\nrenew_before = 2d\n' > "$CA_TEMPLATE_DIR/profiles/bad.conf"
  run tpl_profile bad; [ "$status" -eq 1 ]; [[ "$output" == *"shorter"* ]]
  printf 'key_type = dsa-1024\n' > "$CA_TEMPLATE_DIR/profiles/bad.conf"
  run tpl_profile bad; [ "$status" -eq 1 ]; [[ "$output" == *"key_type"* ]]
}

@test "tpl_profile_write renders a valid override and tpl_profile reads it back" {
  local v='{"description":"14-day certs","lifetime":"14d","renew_before":"48h","key_type":"ec-p384","eku":"server","san_patterns":"app.test, 10.0.0.0/8"}'
  tpl_profile_write mine "$v"
  [ -f "$CA_TEMPLATE_DIR/profiles/mine.conf" ]
  [ "$(tpl_profile mine | jq -c '[.name, .lifetime, .renew_before, .key_type, .eku, .lifetime_s, .renew_before_s]')" \
      = '["mine","14d","48h","ec-p384","server",1209600,172800]' ]
  [ "$(tpl_profile mine | jq -c '.san_patterns')" = '["app.test","10.0.0.0/8"]' ]
  # no san_patterns line, no description line: both stay empty
  tpl_profile_write bare '{"lifetime":"7d","renew_before":"56h","key_type":"ec-p256","eku":"auto"}'
  [ "$(tpl_profile bare | jq -c '[.description, .san_patterns]')" = '[null,[]]' ]
}

@test "tpl_profile_write refuses a broken profile and leaves the old one in place" {
  tpl_profile_write mine '{"lifetime":"7d","renew_before":"56h","key_type":"ec-p256","eku":"auto"}'
  before="$(cat "$CA_TEMPLATE_DIR/profiles/mine.conf")"
  run tpl_profile_write mine '{"lifetime":"7d","renew_before":"10d","key_type":"ec-p256","eku":"auto"}'
  [ "$status" -eq 1 ]; [[ "$output" == *"shorter"* ]]
  [ "$(cat "$CA_TEMPLATE_DIR/profiles/mine.conf")" = "$before" ]
  run tpl_profile_write mine '{"lifetime":"24h","renew_before":"8h","key_type":"dsa-1024","eku":"auto"}'
  [ "$status" -eq 1 ]; [[ "$output" == *"key_type"* ]]
  run tpl_profile_write mine '{"lifetime":"24h","renew_before":"8h","key_type":"ec-p256","eku":"auto","san_patterns":"not a name!"}'
  [ "$status" -eq 1 ]; [[ "$output" == *"san_patterns"* ]]
  [ "$(cat "$CA_TEMPLATE_DIR/profiles/mine.conf")" = "$before" ]
  # no half-written temp files are left behind
  [ "$(find "$CA_TEMPLATE_DIR/profiles" -name '.mine.conf.*' | wc -l)" = 0 ]
}

@test "tpl_shipped and tpl_override tell the two sources apart" {
  [ "$(tpl_shipped profiles default)" = "$CA_CODE_DIR/templates/profiles/default.conf" ]
  [ -z "$(tpl_override profiles default)" ]
  tpl_profile_write default '{"lifetime":"14d","renew_before":"48h","key_type":"ec-p256","eku":"auto"}'
  [ "$(tpl_override profiles default)" = "$CA_TEMPLATE_DIR/profiles/default.conf" ]
  [ "$(tpl_shipped profiles default)" = "$CA_CODE_DIR/templates/profiles/default.conf" ]
  [ -z "$(tpl_shipped profiles nope)" ]
}

@test "a local override wins over the shipped template" {
  printf 'reload = systemctl restart nginx\nvalidate = nginx -t\n' > "$CA_TEMPLATE_DIR/services/nginx.conf"
  [ "$(tpl_path services nginx)" = "$CA_TEMPLATE_DIR/services/nginx.conf" ]
  [ "$(tpl_service nginx | jq -r .reload)" = "systemctl restart nginx" ]
  run tpl_path services ../../etc/passwd; [ "$status" -eq 1 ]
}

@test "rendering fills placeholders and refuses unsafe or missing values" {
  printf 'listen {{port}};\nserver_name {{name}};\n' > "$BATS_TEST_TMPDIR/s.tmpl"
  run tpl_render "$BATS_TEST_TMPDIR/s.tmpl" '{"port":"8443","name":"app.test"}'
  [ "$status" -eq 0 ]; [ "$output" = $'listen 8443;\nserver_name app.test;' ]
  run tpl_render "$BATS_TEST_TMPDIR/s.tmpl" '{"port":"8443"}'
  [ "$status" -eq 1 ]; [[ "$output" == *"name"* ]]
  run tpl_render "$BATS_TEST_TMPDIR/s.tmpl" '{"port":"8443; include /etc/shadow","name":"x"}'
  [ "$status" -eq 1 ]; [[ "$output" == *"unsafe"* ]]
}

@test "service_json merges the registry entry over its template" {
  seed_nodes app-01
  jq '.nodes[0].services += [{name: "authentik", template: "generic", reload: "docker restart authentik"}]' \
    "$CA_HOME/config/nodes.json" > "$BATS_TEST_TMPDIR/r" && mv "$BATS_TEST_TMPDIR/r" "$CA_HOME/config/nodes.json"
  [ "$(service_json app-01 authentik | jq -c '[.name, .template, .reload, .validate]')" = '["authentik","generic","docker restart authentik",""]' ]
  run service_json app-01 nope; [ "$status" -eq 1 ]
}
