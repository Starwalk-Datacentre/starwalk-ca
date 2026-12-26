#!/usr/bin/env bats
# ca export: the key a host signs exports with. It belongs to that host alone.

load helpers

setup() { setup_ca_home; seed_nodes app-01; K="$CA_HOME/export/key.pem"; }

@test "export key makes a key once and shows it as ssh-keygen does" {
  run --separate-stderr "$CA" export key
  [ "$status" -eq 0 ]; [ "$(stat -c %a "$K")" = 600 ]; [ "$(stat -c %a "$CA_HOME/export")" = 700 ]
  first="$output"; [[ "$first" == "ssh-ed25519 "*"SHA256:"* ]]
  run --separate-stderr "$CA" export key
  [ "$output" = "$first" ]
  head -1 <<< "$first" > "$BATS_TEST_TMPDIR/k.pub"
  [ "$(ssh-keygen -lf "$BATS_TEST_TMPDIR/k.pub" | cut -d' ' -f2)" = "$(tail -1 <<< "$first")" ]
  [ "$("$CA" export key --json | jq -c '[.key, .fingerprint, .made]')" = "$(jq -nc --arg k "$(head -1 <<< "$first")" --arg f "$(tail -1 <<< "$first")" '[$k, $f, false]')" ]
  # the log holds the making of the key, not each look at it
  [ "$("$CA" audit --json | jq '[.[] | select(.verb == "export key")] | length')" = 1 ]
}

@test "export key: a file that is not a key is refused and kept" {
  "$CA" export key -q; echo junk > "$K"
  run "$CA" export key
  [ "$status" -eq 3 ]; [[ "$output" == *"is not an Ed25519 key"* ]]; [ "$(cat "$K")" = junk ]
}

@test "export key: a standby has none and makes none" {
  mkdir -p "$CA_HOME/ha"; echo '{"role": "standby"}' > "$CA_HOME/ha/role.json"
  run "$CA" export key
  [ "$status" -ne 0 ]; [ ! -e "$CA_HOME/export" ]
}
