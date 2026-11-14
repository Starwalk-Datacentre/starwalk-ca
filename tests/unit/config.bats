#!/usr/bin/env bats
# core_load_config — ca.conf is parsed, never sourced

load helpers

setup() { setup_ca_home; load_libs; }

@test "quoted and bare values load" {
  printf 'CA_NAME="Starwalk Test CA"\nCA_CERT=/root/ca.crt\n# comment\n\nREMOTE_CERT_DIR="/etc/certs"\n' > "$CA_CONF"
  core_load_config
  [ "$CA_NAME" = "Starwalk Test CA" ] && [ "$CA_CERT" = /root/ca.crt ] && [ "$REMOTE_CERT_DIR" = /etc/certs ]
}

@test "CA_CHAIN falls back to CA_CERT (pre-0.1.1 configs)" {
  printf 'CA_CERT="/root/ca.crt"\n' > "$CA_CONF"
  core_load_config
  [ "$CA_CHAIN" = /root/ca.crt ]
}

@test "command substitution in a value is refused, not run" {
  printf 'CA_NAME="$(touch %s/pwned)"\n' "$BATS_TEST_TMPDIR" > "$CA_CONF"
  run core_load_config
  [ "$status" -eq 3 ] && [ ! -e "$BATS_TEST_TMPDIR/pwned" ]
}

@test "backticks and shell statements are refused" {
  printf 'CA_NAME=`id`\n' > "$CA_CONF"
  run core_load_config; [ "$status" -eq 3 ]
  printf 'touch /tmp/x\n' > "$CA_CONF"
  run core_load_config; [ "$status" -eq 3 ]
}

@test "unknown keys are ignored with a warning (cannot override PATH)" {
  printf 'PATH="/evil"\nCA_CERT="/c"\n' > "$CA_CONF"
  run core_load_config
  [ "$status" -eq 0 ] && [[ "$output" == *"unknown key 'PATH'"* ]]
  core_load_config 2>/dev/null
  [ "$PATH" != /evil ]
}

@test "missing config is a precondition failure (exit 3)" {
  run core_load_config
  [ "$status" -eq 3 ]
}
