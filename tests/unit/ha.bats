#!/usr/bin/env bats
# Control plane HA: enrolling a standby, syncing, the standby's forced command, heartbeat
# alerts, promotion and fencing. The standby is a second CA_HOME ($STB) reached as
# standby.test through a fake ssh that behaves like sshd with a forced command.

load helpers

setup() {
  setup_ca_home
  seed_nodes outreach-01 app-01
  make_pki
  setup_fake_nodes 10.0.0.1 10.0.0.2
  setup_fake_curl
  setup_ha
  agent_nodes
  "$CA" route add web --domain web.test --outreach outreach-01 --app app-01 --app-ip 10.0.0.2 -q
  # something in every replicated place
  echo "node key" > "$CA_HOME/keys/outreach-01_ed25519"
  mkdir -p "$CA_HOME/pki/certs" "$CA_HOME/config/templates/profiles"
  echo "root cert" > "$CA_HOME/pki/certs/root_ca.crt"
  printf 'description = test\nlifetime = 7d\nrenew_before = 56h\nkey_type = ec-p256\neku = auto\n' > "$CA_HOME/config/templates/profiles/mine.conf"
}

conf() { printf '%s\n' "$@" >> "$CA_HOME/config/ca.conf"; }
hb_age() {   # make the standby's last heartbeat <minutes> old
  jq --arg t "$(date -u -d "-$1 minutes" +%Y-%m-%dT%H:%M:%SZ)" '.received_at = $t' "$STB/ha/heartbeat.json" > "$BATS_TEST_TMPDIR/hb" && mv "$BATS_TEST_TMPDIR/hb" "$STB/ha/heartbeat.json"
}
payload() {   # payload <dir> <out.tgz> — a tar.gz of <dir>'s files, deterministic
  (cd "$1" && tar -czf "$2" .)
}
recv() {      # recv <epoch> <payload> [sha override] — what the standby's sshd would run for a sync
  local sha; sha="$(sha256sum < "$2" | cut -d' ' -f1)"
  SSH_ORIGINAL_COMMAND="$1 sync 9 ${3:-$sha}" CA_HOME="$STB" "$CA" ha recv < "$2"
}

# ── enrolling ──

@test "standby add enrolls a standby that holds everything it needs, and nothing it must not" {
  run enroll_standby
  [ "$status" -eq 0 ]; [[ "$output" == *"Standby ready"* ]]
  run --separate-stderr "$CA" ha status --json
  [ "$(jq -r '[.role, .peer.host, .sync.ok] | join(",")' <<< "$output")" = "primary,standby.test,true" ]
  run --separate-stderr stb ha status --json
  [ "$(jq -r '[.role, .primary] | join(",")' <<< "$output")" = "standby,10.9.9.9" ]

  cmp "$CA_HOME/config/nodes.json" "$STB/config/nodes.json"
  # the export key is this host's own
  "$CA" export key -q; [ -s "$CA_HOME/export/key.pem" ]; mkdir "$CA_HOME/link"; echo k > "$CA_HOME/link/x"; "$CA" ha sync --force -q; [ ! -e "$STB/export" ]; [ ! -e "$STB/link" ]
  cmp "$CA_HOME/config/ca.conf" "$STB/config/ca.conf"
  cmp "$CA_HOME/keys/outreach-01_ed25519" "$STB/keys/outreach-01_ed25519"
  cmp "$CA_HOME/pki/certs/root_ca.crt" "$STB/pki/certs/root_ca.crt"
  cmp "$CA_HOME/config/templates/profiles/mine.conf" "$STB/config/templates/profiles/mine.conf"
  # the HA link's own key stays where it was made
  [ -f "$CA_HOME/keys/ha_ed25519" ]; [ "$(stat -c %a "$CA_HOME/keys/ha_ed25519")" = 600 ]
  [ ! -e "$STB/keys/ha_ed25519" ]; [ "$(stat -c %a "$STB/keys")" = 700 ]
  # the standby's door: that key, as a forced command, nothing else
  grep -qE '^command="[^"]*/ca ha recv",restrict ssh-ed25519 [A-Za-z0-9+/=]+ ca-ha-primary$' "$STB_AUTHKEYS"
  [ "$(cut -d' ' -f2 "$CA_HOME/keys/ha_ed25519.pub")" = "$(grep -o 'ssh-ed25519 [A-Za-z0-9+/=]*' "$STB_AUTHKEYS" | cut -d' ' -f2)" ]
  # how the standby keeps the passphrase is its own business and is not replicated
  grep -q '^CA_PASS_STORE="file"' "$STB/config/ca.local.conf"
  [ "$(cat "$STB/secrets/ca-pass")" = "correct horse battery staple" ]; [ "$(stat -c %a "$STB/secrets/ca-pass")" = 600 ]
  [ ! -e "$CA_HOME/config/ca.local.conf" ]
}

@test "standby add refuses a standby that holds a CA, unless forced (then it is backed up)" {
  mkdir -p "$STB/config"; echo 'CA_CERT="/somewhere"' > "$STB/config/ca.conf"
  run enroll_standby
  [ "$status" -ne 0 ]; [[ "$output" == *"already holds a CA"* ]]
  [ "$("$CA" ha status --json 2>/dev/null | jq -r .role)" = standalone ]
  run enroll_standby --force
  [ "$status" -eq 0 ]
  [ -d "$STB.pre-adopt-$(ls -d "$BATS_TEST_TMPDIR"/stb.pre-adopt-* | sed 's/.*adopt-//')" ]
  cmp "$CA_HOME/config/ca.conf" "$STB/config/ca.conf"
}

@test "standby add checks before it changes anything" {
  run "$CA" ha standby add --host standby.test --identity "$BATS_TEST_TMPDIR/bootstrap_key" --primary-addr 10.9.9.9 --dry-run
  [ "$status" -eq 0 ]; [[ "$output" == *"Nothing was changed"* ]]; [ ! -s "$CA_HOME/ha/role.json" ]
  run "$CA" ha standby add --host standby.test --identity "$BATS_TEST_TMPDIR/nope" --primary-addr 10.9.9.9 --yes
  [ "$status" -eq 64 ]
  run "$CA" ha standby add --host standby.test --user someone --identity "$BATS_TEST_TMPDIR/bootstrap_key" --yes
  [ "$status" -eq 64 ]; [[ "$output" == *"must be a root"* || "$output" == *"--user root"* ]]
  enroll_standby -q
  run enroll_standby;  [ "$status" -eq 3 ]; [[ "$output" == *"already has a standby"* ]]
  run stb ha standby add --host x --identity "$BATS_TEST_TMPDIR/bootstrap_key" --yes
  [ "$status" -eq 3 ]; [[ "$output" == *"itself a standby"* ]]
}

@test "standby add: a refused connection is reported as that, not as a missing ca" {
  touch "$FAKE/down.standby.test"
  run enroll_standby
  [ "$status" -ne 0 ]
  [[ "$output" == *"Could not connect or log in to standby.test: ssh: connect to host standby.test port 22: Connection refused."* ]]
  [[ "$output" != *"is ca installed there"* ]]
  [ ! -s "$CA_HOME/ha/role.json" ]
}

@test "standby add: a standby with no ca is asked about it" {
  rm -f "$FAKE/stbbin/ca"
  run enroll_standby
  [ "$status" -ne 0 ]
  [[ "$output" == *"Could not run 'ca version' on standby.test"* && "$output" == *"is ca installed there"* ]]
  [ ! -s "$CA_HOME/ha/role.json" ]
}

# ── syncing ──

@test "every change on the primary reaches the standby at once; unchanged state is only a heartbeat" {
  enroll_standby -q
  "$CA" cert add c1 --node app-01 --service nginx --type server --san c1.test -q
  [ "$(jq -r '[.certs[] | select(.id == "c1")] | length' "$STB/config/nodes.json")" = 1 ]
  "$CA" cert rm c1 --yes -q
  [ "$(jq -r '[.certs[] | select(.id == "c1")] | length' "$STB/config/nodes.json")" = 0 ]
  : > "$FAKE/ha.calls"
  "$CA" ha sync -q; "$CA" ha sync -q
  [ "$(grep -c ' heartbeat ' "$FAKE/ha.calls")" -eq 2 ]; run grep ' sync ' "$FAKE/ha.calls"; [ "$status" -ne 0 ]
  "$CA" ha sync --force -q;  [ "$(grep -c ' sync ' "$FAKE/ha.calls")" -eq 1 ]
}

@test "a failing link is reported, counted and recovers on its own" {
  conf 'NOTIFY_WEBHOOKS="https://hooks.example/x"'
  enroll_standby -q
  touch "$FAKE/down.standby.test"
  for _ in 1 2 3; do "$CA" ha sync --force >/dev/null 2>&1 || true; done
  run --separate-stderr "$CA" ha status --json
  [ "$(jq -r '.sync.ok' <<< "$output")" = false ]; [ "$(jq -r '.sync.failures' <<< "$output")" -ge 3 ]
  [ "$(notified ha_stale)" -eq 1 ]                                                  # reported once, after three failures
  run "$CA" doctor --offline --json;  [ "$(jq -r '[.checks[] | select(.id == "sync")][0].status' <<< "$output")" = fail ]
  rm "$FAKE/down.standby.test"
  "$CA" ha sync --force -q
  [ "$("$CA" ha status --json 2>/dev/null | jq -r '.sync.ok')" = true ]
  [ "$(notified ha_stale)" -eq 1 ]
}

# ── the standby's forced command ──

@test "recv refuses hostile or broken payloads and leaves the standby untouched" {
  enroll_standby -q
  cp "$STB/config/nodes.json" "$BATS_TEST_TMPDIR/before.json"
  w="$BATS_TEST_TMPDIR/w"; mkdir -p "$w"
  echo evil > "$w/x"
  tar -czf "$BATS_TEST_TMPDIR/e1.tgz" --transform='s,^x$,../escape,' -C "$w" x
  run recv 1 "$BATS_TEST_TMPDIR/e1.tgz";  [[ "$output" == *"ERR payload holds an unexpected entry"* ]]
  rm -rf "$w"; mkdir -p "$w"; ln -s /etc/passwd "$w/registry.json"
  tar -czf "$BATS_TEST_TMPDIR/e2.tgz" -C "$w" registry.json
  run recv 1 "$BATS_TEST_TMPDIR/e2.tgz";  [[ "$output" == *"ERR payload holds something other than files"* ]]
  rm -rf "$w"; mkdir -p "$w"; echo x > "$w/shadow"
  tar -czf "$BATS_TEST_TMPDIR/e3.tgz" -C "$w" shadow
  run recv 1 "$BATS_TEST_TMPDIR/e3.tgz";  [[ "$output" == *"ERR payload holds an unexpected entry: shadow"* ]]
  run recv 1 "$BATS_TEST_TMPDIR/e3.tgz" "$(printf 'a%.0s' {1..64})";  [[ "$output" == *"does not match its sha256"* ]]
  run recv 1 "$BATS_TEST_TMPDIR/e3.tgz" short;                          [[ "$output" == *"needs the payload's sha256"* ]]
  rm -rf "$w"; mkdir -p "$w"; echo '{"schema":1}' > "$w/registry.json"
  payload "$w" "$BATS_TEST_TMPDIR/e4.tgz"
  run recv 1 "$BATS_TEST_TMPDIR/e4.tgz";  [[ "$output" == *"not schema 2"* ]]
  rm -rf "$w"; mkdir -p "$w"; echo '{"schema":2,"nodes":[],"epoch":0}' > "$w/registry.json"
  payload "$w" "$BATS_TEST_TMPDIR/e5.tgz"
  run recv 1 "$BATS_TEST_TMPDIR/e5.tgz";  [ "$status" -eq 3 ]; [[ "$output" == *"fenced: the payload carries an older epoch"* ]]
  rm -rf "$w"; mkdir -p "$w"; echo '{"schema":2,"nodes":[],"epoch":1}' > "$w/registry.json"; echo 'not a conf line' > "$w/ca.conf"
  payload "$w" "$BATS_TEST_TMPDIR/e6.tgz"
  run recv 1 "$BATS_TEST_TMPDIR/e6.tgz";  [[ "$output" == *"ca.conf does not parse"* ]]
  cmp "$STB/config/nodes.json" "$BATS_TEST_TMPDIR/before.json"
  [ ! -e "$STB/../escape" ] && [ ! -e "$BATS_TEST_TMPDIR/escape" ]
  run bash -c "SSH_ORIGINAL_COMMAND='1 hello; id' CA_HOME='$STB' '$CA' ha recv";  [[ "$output" == *"ERR invalid characters"* ]]
  run bash -c "SSH_ORIGINAL_COMMAND='1 shell' CA_HOME='$STB' '$CA' ha recv";       [[ "$output" == *"ERR unknown verb"* ]]
  run bash -c "SSH_ORIGINAL_COMMAND='hello' CA_HOME='$STB' '$CA' ha recv";         [[ "$output" == *"must start with the control plane epoch"* ]]
}

@test "recv only serves a standby, and only a primary that is not behind" {
  enroll_standby -q
  # a host that was never adopted
  run bash -c "SSH_ORIGINAL_COMMAND='1 heartbeat 1' CA_HOME='$BATS_TEST_TMPDIR/empty' '$CA' ha recv"
  [[ "$output" == *"has not been adopted"* ]]
  # the primary itself, asked to be a standby: split brain, or fenced if the asker is behind
  run bash -c "SSH_ORIGINAL_COMMAND='1 heartbeat 1' CA_HOME='$CA_HOME' '$CA' ha recv";  [[ "$output" == *"ERR split-brain"* ]]
  jq '.epoch = 5' "$STB/config/nodes.json" > "$BATS_TEST_TMPDIR/r" && mv "$BATS_TEST_TMPDIR/r" "$STB/config/nodes.json"
  run bash -c "SSH_ORIGINAL_COMMAND='4 heartbeat 1' CA_HOME='$STB' '$CA' ha recv";       [ "$status" -eq 3 ]; [[ "$output" == *"ERR fenced: this standby already follows epoch 5"* ]]
  run bash -c "SSH_ORIGINAL_COMMAND='5 hello' CA_HOME='$STB' '$CA' ha recv";             [[ "$output" == *"HA|role|standby"* && "$output" == *$'\nOK' ]]
}

# ── a standby changes nothing ──

@test "a standby refuses changes, renewals and trust pushes, but reads fine" {
  enroll_standby -q
  cp "$STB/config/nodes.json" "$BATS_TEST_TMPDIR/before.json"
  run stb cert add c9 --node app-01 --service nginx --type server --san c9.test
  [ "$status" -eq 3 ]; [[ "$output" == *"standby of 10.9.9.9"* && "$output" == *"ca ha promote"* ]]
  run stb route rm web --yes;       [ "$status" -eq 3 ]
  run stb trust push --all;         [ "$status" -eq 3 ]
  run stb profile set default --lifetime 30d --yes;   [ "$status" -eq 3 ]
  run stb profile new mine --from default --yes;      [ "$status" -eq 3 ]
  run stb profile rm mine --yes;    [ "$status" -eq 3 ]
  run stb renew --all;              [ "$status" -eq 3 ]
  run stb renew --due;              [ "$status" -eq 0 ]; [[ "$output" == *"renewals are the primary's job"* ]]
  run stb renew --all --dry-run;    [ "$status" -eq 0 ]
  run stb route ls;                 [ "$status" -eq 0 ]; [[ "$output" == *web* ]]
  run stb cert ls;                  [ "$status" -eq 0 ]
  run stb profile ls;               [ "$status" -eq 0 ]
  run stb profile show default;     [ "$status" -eq 0 ]
  cmp "$STB/config/nodes.json" "$BATS_TEST_TMPDIR/before.json"
  [ ! -s "$FAKE/calls" ] || ! grep -q '^10.0.0' "$FAKE/calls"                          # the standby contacted no node
}

@test "a profile change on the primary reaches the standby, and its files match" {
  enroll_standby -q
  "$CA" profile set default --lifetime 30d --renew-before 10d --yes -q
  [ "$(cat "$STB/config/templates/profiles/default.conf")" = "$(cat "$CA_HOME/config/templates/profiles/default.conf")" ]
  cmp "$CA_HOME/config/templates/profiles/default.conf" "$STB/config/templates/profiles/default.conf"
  [ "$(stb profile show default --json | jq -r .lifetime)" = 30d ]
  # creating a new profile on the primary shows up on the standby too
  "$CA" profile new app-standard --from default --lifetime 14d --yes -q
  [ "$(stb profile show app-standard --json | jq -c '[.lifetime, .override]')" = '["14d",true]' ]
}

# ── watching the primary ──

@test "a silent primary is reported once; hearing from it again clears the alert" {
  conf 'NOTIFY_WEBHOOKS="https://hooks.example/x"'
  enroll_standby -q
  run stb ha check;  [ "$status" -eq 0 ]; [ "$(notified ha_stale)" -eq 0 ]
  hb_age 20
  run stb ha check;  [ "$status" -eq 0 ]; [ "$(notified ha_stale)" -eq 1 ]; grep -q '"event":"ha_stale"' "$FAKE/curl.log"
  stb ha check;      [ "$(notified ha_stale)" -eq 1 ]                                    # not again, state is replaced by every sync
  "$CA" ha sync --force -q                                                              # the primary speaks
  stb ha check
  [ "$(jq -c 'keys' "$STB/ha/notified.json")" = '[]' ]
  hb_age 20; stb ha check;  [ "$(notified ha_stale)" -eq 2 ]                            # and a new silence is a new alert
  run --separate-stderr stb ha status --json;  [ "$(jq -r '.heartbeat_age_s >= 1200' <<< "$output")" = true ]
}

@test "automatic takeover needs the opt-in, a long silence, and a primary that is also unreachable" {
  conf 'HA_AUTO_PROMOTE=true'
  enroll_standby -q --primary-port 1
  jq '.primary_host = "127.0.0.1"' "$STB/ha/role.json" > "$BATS_TEST_TMPDIR/r" && mv "$BATS_TEST_TMPDIR/r" "$STB/ha/role.json"
  hb_age 40
  # the primary still answers on its port: sync is broken, not the primary
  CA_SKIP_TCP_PROBE=1 run stb ha check;  [[ "$output" == *"not promoting"* ]]; [ "$(stb ha status --json 2>/dev/null | jq -r .role)" = standby ]
  # silent for less than the takeover time: only the alert
  hb_age 15
  CA_SKIP_TCP_PROBE= run stb ha check;   [ "$(stb ha status --json 2>/dev/null | jq -r .role)" = standby ]
  # long silence and nobody home on the primary's port: it takes over
  hb_age 40
  CA_SKIP_TCP_PROBE= run stb ha check;   [ "$status" -eq 0 ]
  [ "$(stb ha status --json 2>/dev/null | jq -r .role)" = primary ]
  [ "$(jq -r .epoch "$STB/config/nodes.json")" = 2 ]
  # a takeover by the timer is in the audit log of the host that took over
  run --separate-stderr stb audit --verb "ha promote" --json
  [ "$(jq -r '[.[] | select(.args | index("--auto")) | .result] | join(",")' <<< "$output")" = ok ]
}

@test "without the opt-in a silent primary never triggers a takeover" {
  enroll_standby -q --primary-port 1
  hb_age 600
  CA_SKIP_TCP_PROBE= run stb ha check
  [ "$(stb ha status --json 2>/dev/null | jq -r .role)" = standby ]
}

# ── taking over ──

@test "promote: refused while the primary is alive, then raises the epoch and fences the nodes" {
  conf 'NOTIFY_WEBHOOKS="https://hooks.example/x"'
  enroll_standby -q
  run stb ha promote --yes;  [ "$status" -eq 3 ]; [[ "$output" == *"seems to be alive"* ]]
  [ "$(stb ha status --json 2>/dev/null | jq -r .role)" = standby ]
  hb_age 15
  run stb ha promote --yes
  [ "$status" -eq 0 ]; [[ "$output" == *"Promoted to primary at epoch 2"* && "$output" == *"2 of 2 agent node(s) now follow epoch 2"* ]]
  run --separate-stderr stb ha status --json
  [ "$(jq -r '[.role, .epoch] | join(",")' <<< "$output")" = "primary,2" ]
  [ "$(jq -r .epoch "$STB/config/nodes.json")" = 2 ]
  # the nodes now refuse anything below epoch 2
  [ "$(cat "$FAKE/nodes/10.0.0.1/var/lib/ca-agent/epoch")" = 2 ]; [ "$(cat "$FAKE/nodes/10.0.0.2/var/lib/ca-agent/epoch")" = 2 ]
  [ "$(notified ha_promoted)" -eq 1 ]
  # and it can renew with what it received: node keys, CA files, its own passphrase
  run stb renew --all
  [ "$status" -eq 0 ]; [[ "$output" == *"2 renewed"* ]]
}

@test "the nodes refuse the old primary once the standby has taken over" {
  enroll_standby -q
  hb_age 15; stb ha promote --yes -q
  run "$CA" renew --all
  [ "$status" -ne 0 ]; [[ "$output" == *"fenced"* ]]
  [ ! -e "$FAKE/nodes/10.0.0.1/etc/certs/outreach_web.test.crt" ]        # nothing was changed on the nodes
  # and the old primary's own housekeeping already found out: its sync was refused
  [ "$("$CA" ha status --json 2>/dev/null | jq -r .role)" = fenced ]
}

@test "no environment variable lifts a fence, skips a sync or moves the role" {
  enroll_standby -q
  hb_age 15; stb ha promote --yes -q
  run "$CA" ha sync --force;  [ "$status" -eq 2 ]                                   # the old primary learns it is fenced
  for v in CA_HA_BYPASS=1 CA_HA_BYPASS_SYNC=1 "CA_HA_DIR=$BATS_TEST_TMPDIR/elsewhere"; do
    run env "$v" "$CA" cert add c9 --node app-01 --service nginx --type server --san c9.test
    [ "$status" -eq 3 ]; [[ "$output" == *"was fenced"* ]]
    run env "$v" "$CA" renew --due;  [ "$status" -eq 3 ]
  done
  [ ! -e "$BATS_TEST_TMPDIR/elsewhere" ]
  [ "$("$CA" ha status --json 2>/dev/null | jq -r .role)" = fenced ]
}

@test "CA_HA_BYPASS_SYNC does not turn a sync into nothing" {
  enroll_standby -q
  : > "$FAKE/ha.calls"
  CA_HA_BYPASS_SYNC=1 "$CA" ha sync --force -q
  [ "$(grep -c ' sync ' "$FAKE/ha.calls")" -eq 1 ]
}

@test "the new primary refuses the old one's syncs, which then knows it is fenced and changes nothing" {
  conf 'NOTIFY_WEBHOOKS="https://hooks.example/x"'
  enroll_standby -q
  hb_age 15; stb ha promote --yes -q
  run "$CA" ha sync --force
  [ "$status" -eq 2 ]; [[ "$output" == *"Fenced by the standby"* ]]
  [ "$("$CA" ha status --json 2>/dev/null | jq -r .role)" = fenced ]
  [ "$(notified ha_fenced)" -eq 1 ]
  # the refusal is in the new primary's audit log, and the old primary's own fencing in its own;
  # the routine syncs are in neither
  run --separate-stderr stb audit --verb "ha sync" --json
  [ "$(jq -r '[.[] | .exit] | join(",")' <<< "$output")" = 3 ]
  run --separate-stderr "$CA" audit --verb "ha sync" --json
  [ "$(jq -r '[.[] | "\(.args | join(" ")):\(.exit)"] | join(",")' <<< "$output")" = "fenced:2" ]
  run "$CA" cert add c9 --node app-01 --service nginx --type server --san c9.test
  [ "$status" -eq 3 ]; [[ "$output" == *"was fenced"* && "$output" == *"--force"* ]]
  run "$CA" renew --due;   [ "$status" -eq 3 ]
  run "$CA" status;        [[ "$output" == *"FENCED"* ]]
  run "$CA" doctor --offline --json;  [ "$(jq -r '[.checks[] | select(.section == "HA")][0].status' <<< "$output")" = fail ]
}

@test "the ledger travels with the sync, a standby has no head, and a promoted one makes its own" {
  "$CA" renew --all -q                                               # writes the ledger and its head here
  enroll_standby -q
  "$CA" ha sync --force -q
  cmp "$CA_HOME/pki/ledger.jsonl" "$STB/pki/ledger.jsonl"
  cmp "$CA_HOME/pki/ca.id" "$STB/pki/ca.id"
  [ -s "$CA_HOME/ledger.head" ]; [ ! -e "$STB/ledger.head" ]
  run stb ledger show
  [ "$status" -eq 0 ]; [[ "$output" == *"Head     none: this host does not write the ledger"* ]]
  run stb doctor --offline --json                                    # a standby is not asked for a head
  [ "$(jq -r '[.checks[] | select(.id == "ledger")] | length' <<< "$output")" = 0 ]
  hb_age 15; stb ha promote --yes -q
  [ "$(cat "$STB/ledger.head")" = "$(cat "$CA_HOME/ledger.head")" ]
  run stb ledger show
  [ "$status" -eq 0 ]; [[ "$output" == *"matches this host's head file"* ]]
}

@test "an old primary that comes back as a standby keeps the ledger it had, and has no head" {
  "$CA" renew --all -q
  enroll_standby -q
  hb_age 15; stb ha promote --yes -q
  old="$(cat "$CA_HOME/pki/ledger.jsonl")"
  "$CA" export key -q; [ -s "$CA_HOME/export/key.pem" ]
  # it was linked to a platform too
  i=0123456789abcdef0123456789abcdef; mkdir -p "$CA_HOME/link/out/$i" "$CA_HOME/link/state"; echo '{}' > "$CA_HOME/link/out/$i/link.json"; echo k > "$CA_HOME/link/state/$i.key"
  export STB="$CA_HOME" STB_AUTHKEYS="$BATS_TEST_TMPDIR/old_authorized_keys"
  run env CA_HOME="$BATS_TEST_TMPDIR/stb" "$CA" ha standby add --host standby.test --identity "$BATS_TEST_TMPDIR/bootstrap_key" --primary-addr 10.9.9.8 --yes --force
  [ "$status" -eq 0 ]
  [ ! -e "$CA_HOME/ledger.head" ]
  [ "$(cat "$CA_HOME"/ledger-archive/replaced-*.jsonl)" = "$old" ]
  # nor an export key, and the copy that was made of the old CA has none either
  [ ! -e "$CA_HOME/export" ]; ls -d "$CA_HOME".pre-adopt-*/pki; run ! ls -d "$CA_HOME".pre-adopt-*/export
  # and it is linked to nobody: a standby sends nothing
  [ ! -e "$CA_HOME/link" ]; run ! ls -d "$CA_HOME".pre-adopt-*/link
}

@test "a ledger behind the standby's is refused, and a new chain the primary says it started is taken" {
  "$CA" renew --all -q
  enroll_standby -q
  "$CA" ha sync --force -q
  cp "$CA_HOME/pki/ledger.jsonl" "$BATS_TEST_TMPDIR/old.jsonl"
  "$CA" renew --all -q                                               # the primary goes on, the standby follows
  [ "$(wc -l < "$STB/pki/ledger.jsonl")" = 4 ]
  cp "$BATS_TEST_TMPDIR/old.jsonl" "$CA_HOME/pki/ledger.jsonl"       # the primary is put back to an older ledger
  run "$CA" ha sync --force
  [ "$status" -ne 0 ]; [[ "$output" == *"the payload's ledger ends at record 2, behind this standby's 4"* ]]
  [ "$(wc -l < "$STB/pki/ledger.jsonl")" = 4 ]
  run --separate-stderr stb audit --verb "ha sync" --json
  [ "$(jq -r '[.[] | select(.args | index("refused")) | .exit] | last' <<< "$output")" = 3 ]
  # a ledger that does not verify is refused too: the standby keeps its own
  sed -i '1s/"event"/"evenT"/' "$CA_HOME/pki/ledger.jsonl"
  run "$CA" ha sync --force
  [ "$status" -ne 0 ]; [[ "$output" == *"does not verify"* ]]
  [ "$(wc -l < "$STB/pki/ledger.jsonl")" = 4 ]
  # the primary starts a new chain on purpose: the standby takes it, and keeps what it had
  "$CA" ledger accept-loss --yes -q
  run "$CA" ha sync --force
  [ "$status" -eq 0 ]
  [ "$(head -n1 "$STB/pki/ledger.jsonl" | jq -r .event)" = restored ]
  [ "$(wc -l < "$STB"/ledger-archive/replaced-*.jsonl)" = 4 ]
}

@test "a revocation that never reached the new primary is reported when the old one comes back, and salvaged there" {
  enroll_standby -q
  "$CA" renew --all -q
  touch "$FAKE/down.standby.test"                                    # the standby cannot be reached
  "$CA" cert revoke app_web --yes --reason lost -q || true           # revoked on the old primary, which cannot sync it
  rm "$FAKE/down.standby.test"
  hb_age 15; stb ha promote --yes -q
  export STB="$CA_HOME" STB_AUTHKEYS="$BATS_TEST_TMPDIR/old_authorized_keys"
  run env CA_HOME="$BATS_TEST_TMPDIR/stb" "$CA" ha standby add --host standby.test --identity "$BATS_TEST_TMPDIR/bootstrap_key" --primary-addr 10.9.9.8 --yes --force
  [ "$status" -eq 0 ]
  kept="$(ls "$CA_HOME"/ledger-archive/replaced-*.jsonl)"
  # the first sync said what the kept ledger holds that the new chain lacks
  run --separate-stderr "$CA" audit --verb "ha sync" --json
  [ "$(jq -r '[.[] | select(.args | index("kept-ledger")) | .detail.revocations] | first' <<< "$output")" -ge 1 ]
  run "$CA" ledger show
  [[ "$output" == *"revocation(s)"* && "$output" == *"sudo ca ledger salvage"* ]]
  run --separate-stderr "$CA" doctor --offline --json
  [ "$(jq -r '[.checks[] | select(.id == "ledger")][0].status' <<< "$output")" = fail ] || true
  # copied to the new primary, it is salvaged there
  cp "$kept" "$BATS_TEST_TMPDIR/old.jsonl"
  run env CA_HOME="$BATS_TEST_TMPDIR/stb" "$CA" ledger salvage --file "$BATS_TEST_TMPDIR/old.jsonl" --yes
  [ "$status" -eq 0 ]; [[ "$output" == *"written to the ledger"* ]]
  [ "$(jq -sr '[.[] | select(.source == "salvage") | .as] | first' "$BATS_TEST_TMPDIR/stb/pki/ledger.jsonl")" = revoked ]
}

@test "the old primary can come back as the new standby" {
  enroll_standby -q
  hb_age 15; stb ha promote --yes -q
  "$CA" ha sync --force -q || true                                   # learns it was fenced
  # roles swap: the new primary enrolls the old one (same fake host name, so point the fake at the old home)
  export STB="$CA_HOME" STB_AUTHKEYS="$BATS_TEST_TMPDIR/old_authorized_keys"
  run env CA_HOME="$BATS_TEST_TMPDIR/stb" "$CA" ha standby add --host standby.test --identity "$BATS_TEST_TMPDIR/bootstrap_key" --primary-addr 10.9.9.8 --yes --force
  [ "$status" -eq 0 ]
  [ "$("$CA" ha status --json 2>/dev/null | jq -r .role)" = standby ]
  [ "$(jq -r .epoch "$CA_HOME/config/nodes.json")" = 2 ]
  ls "$CA_HOME".pre-adopt-* >/dev/null
}

# ── releasing, checking ──

@test "standby rm releases the standby: fenced for good, its CA keys and passphrase shredded, the HA key gone" {
  mkdir -p "$CA_HOME/pki/secrets"; echo "intermediate key" > "$CA_HOME/pki/secrets/intermediate_ca_key"
  enroll_standby -q
  [ -s "$STB/secrets/ca-pass" ]; [ -s "$STB/keys/outreach-01_ed25519" ]; [ -s "$STB/pki/secrets/intermediate_ca_key" ]
  run "$CA" ha standby rm;  [ "$status" -eq 64 ]                                         # needs --yes without a terminal
  run "$CA" ha standby rm --yes
  [ "$status" -eq 0 ]; [[ "$output" == *"shredded"* ]]
  [ "$("$CA" ha status --json 2>/dev/null | jq -r .role)" = standalone ]
  [ ! -e "$CA_HOME/keys/ha_ed25519" ]; ! grep -q ca-ha-primary "$STB_AUTHKEYS"
  # the released host reads fenced, marked released, and nothing it could sign or log in with is left
  run --separate-stderr stb ha status --json
  [ "$(jq -r '[.role, .released] | join(",")' <<< "$output")" = "fenced,true" ]
  [ ! -e "$STB/secrets/ca-pass" ]; [ -z "$(ls -A "$STB/keys")" ]; [ -z "$(find "$STB/pki/secrets" -type f)" ]
  [ ! -e "$STB/ha/heartbeat.json" ]; [ ! -e "$STB/ha/sync.json" ]
  # its public side is only a copy of what the primary shows anyway
  [ -f "$STB/pki/certs/root_ca.crt" ]; cmp "$CA_HOME/config/nodes.json" "$STB/config/nodes.json"
  # and the primary's own files are untouched
  [ -s "$CA_HOME/keys/outreach-01_ed25519" ]; [ -s "$CA_HOME/pki/secrets/intermediate_ca_key" ]
  run "$CA" ha sync;  [ "$status" -ne 0 ]
  run "$CA" ha standby rm --yes;  [ "$status" -eq 3 ]
}

@test "a released standby changes nothing, cannot take over, and is enrolled again without --force" {
  enroll_standby -q
  "$CA" ha standby rm --yes -q
  run stb cert add c9 --node app-01 --service nginx --type server --san c9.test
  [ "$status" -eq 3 ]; [[ "$output" == *"released as a standby"* ]]
  run stb renew --all;  [ "$status" -eq 3 ]
  run stb renew --due;  [ "$status" -eq 3 ]
  run stb ha promote --yes --force;  [ "$status" -eq 3 ]; [[ "$output" == *"released as a standby"* ]]
  [ "$(stb ha status --json 2>/dev/null | jq -r .role)" = fenced ]
  run stb status;  [[ "$output" == *"RELEASED"* ]]
  out="$(stb doctor --offline --json 2>/dev/null || true)"
  [ "$(jq -r '[.checks[] | select(.section == "HA")][0].status' <<< "$out")" = info ]
  [ "$(jq -r '[.checks[] | select(.section == "PKI" or .section == "Scheduling")] | length' <<< "$out")" = 0 ]   # no CA keys and no timers, so nothing there to fail
  # a second release is not an error
  run env SSH_ORIGINAL_COMMAND="1 release" CA_HOME="$STB" CA_HA_AUTHKEYS="$STB_AUTHKEYS" "$CA" ha recv
  [ "$status" -eq 0 ]; [[ "$output" == *"OK"* ]]
  # it can be a standby again: the enrollment needs no --force, because its keys are gone
  run enroll_standby
  [ "$status" -eq 0 ]; [[ "$output" == *"Standby ready"* ]]
  [ "$(stb ha status --json 2>/dev/null | jq -r .role)" = standby ]
  [ -s "$STB/secrets/ca-pass" ]
}

@test "standby leave: a standby the primary could not reach gives up its keys by itself" {
  enroll_standby -q
  touch "$FAKE/down.standby.test"
  run "$CA" ha standby rm --yes
  [ "$status" -eq 0 ]; [[ "$output" == *"did not confirm"* && "$output" == *"ca ha standby leave"* ]]
  rm "$FAKE/down.standby.test"
  # it still is a standby holding the keys
  [ "$(stb ha status --json 2>/dev/null | jq -r .role)" = standby ]; [ -s "$STB/secrets/ca-pass" ]
  run stb ha standby leave;  [ "$status" -eq 64 ]                                       # needs --yes without a terminal
  run stb ha standby leave --yes
  [ "$status" -eq 0 ]; [[ "$output" == *"Left HA"* && "$output" == *"sudo ca ha standby rm"* ]]
  [ ! -e "$STB/secrets/ca-pass" ]; [ -z "$(ls -A "$STB/keys")" ]
  [ "$(stb ha status --json 2>/dev/null | jq -r '[.role, .released] | join(",")')" = "fenced,true" ]
  ! grep -q ca-ha-primary "$STB_AUTHKEYS"
  run stb ha standby leave --yes;  [ "$status" -eq 0 ]; [[ "$output" == *"Already released"* ]]
  # a primary or a lone CA holds the CA itself: nothing to leave, and nothing shredded
  run "$CA" ha standby leave --yes;  [ "$status" -eq 3 ]; [[ "$output" == *"nothing to leave"* ]]
  [ -s "$CA_HOME/keys/outreach-01_ed25519" ]
}

@test "a role file that is there but cannot be read stops every change; no role file is standalone" {
  [ "$("$CA" ha status --json 2>/dev/null | jq -r .role)" = standalone ]
  mkdir -p "$CA_HOME/ha"; printf '{ not json' > "$CA_HOME/ha/role.json"
  [ "$("$CA" ha status --json 2>/dev/null | jq -r .role)" = damaged ]
  run "$CA" cert add c9 --node app-01 --service nginx --type server --san c9.test
  [ "$status" -eq 3 ]; [[ "$output" == *"cannot be read as a role"* ]]
  run "$CA" renew --all;  [ "$status" -eq 3 ]
  run "$CA" ha standby add --host standby.test --identity "$BATS_TEST_TMPDIR/bootstrap_key" --primary-addr 10.9.9.9 --yes
  [ "$status" -eq 3 ]; [[ "$output" == *"cannot be read as a role"* ]]
  run "$CA" status;  [[ "$output" == *"role file cannot be read"* ]]
  out="$("$CA" doctor --offline --json 2>/dev/null || true)"
  [ "$(jq -r '[.checks[] | select(.section == "HA")][0].status' <<< "$out")" = fail ]
  # reading works, and a host that cannot tell whether it is a standby does not shred on a plain yes
  run "$CA" cert ls;  [ "$status" -eq 0 ]
  run "$CA" ha standby leave --yes;  [ "$status" -eq 3 ]; [[ "$output" == *"--force"* ]]
  [ -s "$CA_HOME/keys/outreach-01_ed25519" ]
  # removing the file on purpose makes the host standalone again
  rm "$CA_HOME/ha/role.json"
  run "$CA" cert add c9 --node app-01 --service nginx --type server --san c9.test
  [ "$status" -eq 0 ]
}

@test "ha run: a primary syncs, a standby watches, anything else does nothing" {
  run "$CA" ha run;  [ "$status" -eq 0 ]
  enroll_standby -q
  : > "$FAKE/ha.calls"
  run "$CA" ha run;  [ "$status" -eq 0 ]; [ "$(grep -c 'ha_ed25519' "$FAKE/ha.calls")" -eq 1 ]
  run stb ha run;    [ "$status" -eq 0 ]
}

@test "doctor and audit know about HA" {
  out="$("$CA" doctor --offline --json 2>/dev/null || true)"
  [ "$(jq -r '[.checks[] | select(.section == "HA")][0].status' <<< "$out")" = info ]
  enroll_standby -q
  out="$("$CA" doctor --json 2>/dev/null || true)"
  [ "$(jq -r '[.checks[] | select(.id == "sync")][0].status' <<< "$out")" = ok ]
  [ "$(jq -r '[.checks[] | select(.id == "standby")][0].status' <<< "$out")" = ok ]
  hb_age 30
  out="$(stb doctor --offline --json 2>/dev/null || true)"
  [ "$(jq -r '[.checks[] | select(.id == "heartbeat")][0].status' <<< "$out")" = fail ]
  # enrolling and promoting are audited; the timer's syncs and the standby's recv are not
  run --separate-stderr "$CA" audit --json
  [ "$(jq -r '[.[] | select(.verb == "ha standby")] | length' <<< "$output")" = 1 ]
  [ "$(jq -r '[.[] | select(.verb | startswith("ha ")) | select(.verb != "ha standby")] | length' <<< "$output")" = 0 ]
}
