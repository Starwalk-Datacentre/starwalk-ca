#!/usr/bin/env bats
# tests/rust/sealed-as-root.bats — root on an FHS install whose CA passphrase is
# sealed with systemd-creds (what install.sh sets up): the commands that sign drop
# to the ca user and must still sign, and so must the 'ca renew' each re-issue
# starts (cert revoke, profile apply --renew).
#
# 1.2.x re-executes itself under setpriv and passes the decrypted passphrase on a
# descriptor; 2.0 drops privileges in-process, so root decrypts it first and keeps
# it in memory (crates/ca-cli/src/gate.rs), and hands each child its own pipe.
#
# Needs root, a 'ca' system user and systemd-creds, and opens the directories up
# to the test (and the binary) for the ca user, so it runs only when asked:
#   sudo env CA_ROOT_TESTS=1 CA_BIN=<test build of ca> bats tests/rust/sealed-as-root.bats
# (CI job 'bats' runs it on its throwaway VM.)

load ../unit/helpers

setup() {
  [[ "${CA_ROOT_TESTS:-}" == 1 ]] || skip "set CA_ROOT_TESTS=1 (and run as root) to run these"
  [[ "$(id -u)" == 0 ]] || { echo "run as root" >&2; return 1; }
  id ca >/dev/null || { echo "needs a 'ca' system user" >&2; return 1; }
  command -v systemd-creds >/dev/null || { echo "needs systemd-creds" >&2; return 1; }
  # run through sudo, but the fake nodes' ca-agent-priv only uses its test root
  # when no SUDO_USER says it was started by sudo on a real node
  unset SUDO_USER SUDO_UID SUDO_GID SUDO_COMMAND

  # a CA with two issued certs, made in the single-directory layout as the suites make it
  setup_ca_home
  seed_nodes outreach-01 app-01
  make_pki
  setup_fake_nodes 10.0.0.1 10.0.0.2
  agent_nodes
  "$CA" profile new app-standard --from default --lifetime 7d --renew-before 2h --yes -q
  "$CA" cert add c1 --node app-01 --service nginx --type server --san c1.test -q
  "$CA" cert add c2 --node app-01 --service nginx --type server --san c2.test -q
  "$CA" renew --all -q

  # …then moved to the FHS layout, its passphrase sealed and no longer in a file
  T="$BATS_TEST_TMPDIR/fhs"; E="$T/etc/ca"; V="$T/var/lib/ca"; R="$T/run/ca"
  mkdir -p "$E/credstore" "$V" "$R"
  grep -v '^CA_PASS_FILE=' "$CA_HOME/config/ca.conf" | sed "s#$CA_HOME/issued#$V/issued#" > "$E/ca.conf"
  echo 'CA_PASS_STORE="systemd-creds"' >> "$E/ca.conf"
  cp -a "$CA_HOME/issued" "$V/issued"
  cp -a "$CA_HOME/config/templates" "$E/templates"
  cp "$CA_HOME/config/nodes.json" "$V/registry.json"
  cp "$CA_HOME/config/state.json" "$V/state.json"
  [[ ! -f "$CA_HOME/config/known_hosts" ]] || cp "$CA_HOME/config/known_hosts" "$V/known_hosts"
  systemd-creds encrypt --name=ca-pass - "$E/credstore/ca-pass.cred" < "$PKI/pass" 2>/dev/null
  chown -R ca: "$V" "$R" "$PKI" "$FAKE"
  chmod -R a+rX "$E"; chmod 600 "$E/credstore/ca-pass.cred"
  local d
  for d in "$BATS_TEST_TMPDIR" "$REPO_ROOT" "$(dirname "$CA")"; do
    while [[ "$d" != / ]]; do chmod o+x "$d"; d="$(dirname "$d")"; done
  done
  FHS=(env -u CA_HOME CA_ETC_DIR="$E" CA_STATE_DIR="$V" CA_RUN_DIR="$R" CA_CREDSTORE="$E/credstore/ca-pass.cred")
}

@test "root: ca renew signs with the sealed passphrase, as the ca user" {
  run --separate-stderr "${FHS[@]}" "$CA" renew --cert c1 --json
  [ "$status" -eq 0 ]
  [ "$(jq -r '.renewed' <<< "$output")" = 1 ]
  [ "$(stat -c %U "$V/state.json")" = ca ]
}

@test "root: profile apply --renew hands the passphrase to every 'ca renew' it starts" {
  run --separate-stderr "${FHS[@]}" "$CA" profile apply app-standard --cert c1 --cert c2 --renew --json
  [ "$status" -eq 0 ]
  [ "$(jq -c '[.renewed, .failed]' <<< "$output")" = '[2,0]' ]
  [ "$(jq -r '[.certs.c1.profile, .certs.c2.profile] | join(" ")' "$V/state.json")" = "app-standard app-standard" ]
}

@test "root: cert revoke re-issues with the sealed passphrase" {
  old="$(jq -r '.certs.c1.serial' "$V/state.json")"
  run --separate-stderr "${FHS[@]}" "$CA" cert revoke c1 --yes --json
  [ "$status" -eq 0 ]
  [ "$(jq -r '.replaced' <<< "$output")" = true ]
  [ "$(jq -r '.certs.c1.serial' "$V/state.json")" != "$old" ]
}

teardown() {
  [[ -z "${DROPIN:-}" ]] || rm -rf "$DROPIN"
}

@test "root: ca restore makes the revocation list again, and it belongs to the ca user" {
  # on a host with systemd a restore writes a drop-in for ca-renew.service: leave a real one alone
  [[ ! -e /etc/systemd/system/ca-renew.service.d ]] || skip "this host has a ca-renew drop-in, which a restore rewrites"
  DROPIN=/etc/systemd/system/ca-renew.service.d
  # a backup opens the CA key, so the key has to be one of the CA's own files
  mkdir -p "$V/keys"; cp "$PKI/int.key" "$V/keys/int.key"; chown -R ca: "$V/keys"
  sed -i "s#^CA_INTERMEDIATE_KEY=.*#CA_INTERMEDIATE_KEY=\"$V/keys/int.key\"#" "$E/ca.conf"
  printf 'backup passphrase 123\n' > "$T/bpass"
  run "${FHS[@]}" "$CA" backup --output "$T/ca.cabackup" --passphrase-file "$T/bpass"
  [ "$status" -eq 0 ]
  run "${FHS[@]}" "$CA" cert revoke c1 --yes
  [ "$status" -eq 0 ]
  run "${FHS[@]}" "$CA" restore --input "$T/ca.cabackup" --passphrase-file "$T/bpass" --force --yes --no-timer
  [ "$status" -eq 0 ]
  [[ "$output" == *"made (the CA was restored): 1 revoked"* ]]
  [[ "$output" == *"c1 on app-01: serial"* && "$output" != *"c2 on app-01"* ]]
  [ "$(stat -c %U "$V/crl" "$V/crl/ca.crl" "$V/state.json" | sort -u)" = ca ]
  # and the ca user can make the next one
  run "${FHS[@]}" "$CA" crl build
  [ "$status" -eq 0 ]
}

@test "root: use-intermediate refuses files the ca user cannot read, and the commands it prints put it right" {
  local cmd why key="$V/pki/secrets/company.key"
  signing_key() { "${FHS[@]}" "$CA" doctor --offline --json | jq -r '.checks[] | select(.id == "signing_key") | "\(.status) \(.message)"'; }
  mkdir -p "$V/pki/certs" "$V/pki/secrets"; chown -R ca: "$V/pki"
  mkdir -m 700 "$T/private"; cp "$PKI/int.key" "$T/private/company.key"; cp "$PKI/int.crt" "$T/private/company.crt"
  cp "$E/ca.conf" "$T/before"
  run "${FHS[@]}" "$CA" pki use-intermediate --yes --cert "$T/private/company.crt" --key "$T/private/company.key"; echo "$output"
  [ "$status" -eq 3 ]; [[ "$output" == *"cannot read $T/private/company.crt and $T/private/company.key"* ]]; cmp "$E/ca.conf" "$T/before"
  # the commands as they are printed
  why="$output"; [ "$(grep -c 'sudo install ' <<< "$why")" = 2 ]
  while read -r cmd; do $cmd; done < <(grep -o 'install -o .*' <<< "$why")
  cmd="$(grep -o 'pki use-intermediate .*' <<< "$why")"; [[ "$cmd" == *" --key $key" ]]
  run "${FHS[@]}" "$CA" $cmd --yes; echo "$output"; [ "$status" -eq 0 ]
  [[ "$(signing_key)" == "ok "* ]]
  run "${FHS[@]}" "$CA" renew --cert c1 -q; [ "$status" -eq 0 ]
  # a file in the CA's own folder only needs its owner
  chown root: "$key"
  [[ "$(signing_key)" == "fail cannot read the signing key $key: permission denied" ]]
  run "${FHS[@]}" "$CA" $cmd --yes; echo "$output"; [ "$status" -eq 3 ]
  [[ "$output" == *"sudo chown ca:ca $key"* && "$output" != *"install "* ]]
  chown ca:ca "$key"; run "${FHS[@]}" "$CA" $cmd --yes; [ "$status" -eq 0 ]
}
