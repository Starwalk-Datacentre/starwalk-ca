#!/usr/bin/env bats
# lib/registry.sh — atomic, locked, injection-safe writes; dry-run

load helpers

setup() { setup_ca_home; load_libs; }

@test "write applies the filter and keeps a backup" {
  registry_write '.nodes += [{name: $n}]' --arg n a
  [ "$(registry -r '.nodes[0].name')" = a ]
  [ -f "$REGISTRY.bak" ]
}

@test "values are data, never code" {
  registry_write '.nodes += [{name: $n}]' --arg n '"; .nodes = [] | "'
  [ "$(registry -r '.nodes[0].name')" = '"; .nodes = [] | "' ]
}

@test "a failing filter leaves the registry untouched" {
  before="$(cat "$REGISTRY")"
  run registry_write '.nodes | error("boom")'
  [ "$status" -ne 0 ] && [ "$(cat "$REGISTRY")" = "$before" ]
  [ -z "$(find "$CA_HOME/config" -name '.registry.json.*')" ]
}

@test "a filter producing a non-object is rejected" {
  run registry_write '.nodes'
  [ "$status" -ne 0 ] && [ "$(registry -r 'type')" = object ]
}

@test "dry-run shows a diff and writes nothing" {
  CA_DRY_RUN=true
  before="$(cat "$REGISTRY")"
  run registry_write '.nodes += [{name: "x"}]'
  [ "$status" -eq 0 ] && [ "$(cat "$REGISTRY")" = "$before" ]
  [[ "$output" == *'+    "name": "x"'* ]] || [[ "$output" == *'"name": "x"'* ]]
}

@test "40 concurrent writers: no lost updates, valid JSON" {
  for i in $(seq 1 40); do
    ( registry_write '.nodes += [{name: $n}]' --arg n "n$i" ) &
  done
  wait
  [ "$(registry '.nodes | length')" -eq 40 ]
}

@test "corrupt registry is detected (exit 3)" {
  echo '{"nodes": [' > "$REGISTRY"
  run registry_require
  [ "$status" -eq 3 ] && [[ "$output" == *"not valid JSON"* ]]
}
