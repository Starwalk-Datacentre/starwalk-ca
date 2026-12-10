#!/usr/bin/env bats
# lib/cli.sh — flag parsing, types, positionals, globals, help

load helpers

setup() { setup_ca_home; load_libs; }

define_cmd() {
  cli_begin "test cmd" "A test command" "json dry-run yes"
  cli_arg NAME
  cli_opt --name  name!  NAME  "Name"
  cli_opt --port  port   PORT  "Port" 22
  cli_opt --san   list   SANS  "SANs"
  cli_opt --force bool   FORCE "Force"
  cli_opt --note  str    NOTE  "Free text"
}

@test "flags, defaults and --flag=value" {
  define_cmd; cli_parse --name web-01 --port=2222 --note "a b"
  [ "$NAME" = web-01 ]; [ "$PORT" = 2222 ]; [ "$NOTE" = "a b" ]; [ "$FORCE" = false ]
}

@test "default value is kept when the flag is absent" {
  define_cmd; cli_parse --name x
  [ "$PORT" = 22 ]
}

@test "positional argument fills the flag's variable" {
  define_cmd; cli_parse web-02 --force
  [ "$NAME" = web-02 ]; [ "$FORCE" = true ]
}

@test "repeatable list flag collects every value" {
  define_cmd; cli_parse --name x --san a.test --san 10.0.0.1 --san=b.test
  [ "${#SANS[@]}" -eq 3 ]; [ "${SANS[2]}" = b.test ]
}

@test "global flags are recognised anywhere" {
  define_cmd; cli_parse --dry-run --name x -y --quiet
  [ "$CA_DRY_RUN" = true ]; [ "$CA_YES" = true ]; [ "$CA_QUIET" = true ]
}

@test "missing required flag exits 64" {
  run bash -c "source '$REPO_ROOT/lib/core.sh'; source '$REPO_ROOT/lib/cli.sh'; $(declare -f define_cmd); define_cmd; cli_parse --port 22"
  [ "$status" -eq 64 ]; [[ "$output" == *"--name is required"* ]]
}

@test "unknown flag exits 64" {
  run bash -c "source '$REPO_ROOT/lib/core.sh'; source '$REPO_ROOT/lib/cli.sh'; $(declare -f define_cmd); define_cmd; cli_parse --name x --nope"
  [ "$status" -eq 64 ]; [[ "$output" == *"Unknown flag: --nope"* ]]
}

@test "type validation: port, name, and injected names" {
  for args in "--name x --port 0" "--name x --port 70000" "--name 'a;b'" "--name '\$(id)'" "--name -x"; do
    run bash -c "source '$REPO_ROOT/lib/core.sh'; source '$REPO_ROOT/lib/cli.sh'; $(declare -f define_cmd); define_cmd; cli_parse $args"
    [ "$status" -eq 64 ] || { echo "accepted: $args"; return 1; }
  done
}

@test "flag missing its value exits 64" {
  run bash -c "source '$REPO_ROOT/lib/core.sh'; source '$REPO_ROOT/lib/cli.sh'; $(declare -f define_cmd); define_cmd; cli_parse --name"
  [ "$status" -eq 64 ]; [[ "$output" == *"needs a value"* ]]
}

@test "bool flag rejects a value" {
  run bash -c "source '$REPO_ROOT/lib/core.sh'; source '$REPO_ROOT/lib/cli.sh'; $(declare -f define_cmd); define_cmd; cli_parse --name x --force=yes"
  [ "$status" -eq 64 ]
}

@test "extra positional exits 64" {
  run bash -c "source '$REPO_ROOT/lib/core.sh'; source '$REPO_ROOT/lib/cli.sh'; $(declare -f define_cmd); define_cmd; cli_parse a b"
  [ "$status" -eq 64 ]; [[ "$output" == *"Unexpected argument: b"* ]]
}

@test "--help lists flags and exits 0" {
  run bash -c "source '$REPO_ROOT/lib/core.sh'; source '$REPO_ROOT/lib/cli.sh'; $(declare -f define_cmd); define_cmd; cli_parse --help"
  [ "$status" -eq 0 ]; [[ "$output" == *"--port <port>"* ]]; [[ "$output" == *"(required)"* ]]; [[ "$output" == *"--dry-run"* ]]
}

@test "--json moves human output to stderr, JSON to stdout" {
  run --separate-stderr bash -c "source '$REPO_ROOT/lib/core.sh'; source '$REPO_ROOT/lib/cli.sh'; cli_begin t t; cli_parse --json; say progress; json_out '{ok: true}'"
  [ "$status" -eq 0 ]; [ "$(jq -c . <<< "$output")" = '{"ok":true}' ]; [[ "$stderr" == *progress* ]]
}

@test "--dry-run is refused by a command that cannot honour it" {
  run "$REPO_ROOT/ca" restore --input /nonexistent --dry-run
  [ "$status" -eq 64 ]; [[ "$output" == *"has no --dry-run"* ]]
  run "$REPO_ROOT/ca" init --name x --dry-run
  [ "$status" -eq 64 ]; [[ "$output" == *"has no --dry-run"* ]]
}
