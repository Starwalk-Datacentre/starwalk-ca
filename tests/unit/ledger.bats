#!/usr/bin/env bats
# The signature ledger: every signature and revocation recorded before use, a hash chain, a head,
# and the way out when it stops signing. Against the real agent behind a fake ssh (see helpers.bash).

load helpers

setup() {
  setup_ca_home
  seed_nodes outreach-01 app-01
  make_pki
  setup_fake_nodes 10.0.0.1 10.0.0.2
  agent_nodes
  "$CA" route add web --domain web.test --outreach outreach-01 --app app-01 --app-ip 10.0.0.2 -q
  L="$CA_HOME/pki/ledger.jsonl"; HEAD="$CA_HOME/ledger.head"
}

# the lines of the ledger as one JSON array
rows() { jq -s -c "$@" "$L"; }
# SHA-256 of line <n> of <file>, without its newline
line_hash() { sed -n "${2}p" "$1" | tr -d '\n' | sha256sum | cut -d' ' -f1; }
int_fp() { openssl x509 -in "$PKI/int.crt" -noout -fingerprint -sha256 | cut -d= -f2; }
later() { echo $(( $(date +%s) + $1 * 86400 )); }

@test "every certificate is recorded before it is used, in a hash chain with a head" {
  run "$CA" renew --all --parallel 1
  [ "$status" -eq 0 ]; [[ "$output" == *"2 renewed, 0 failed"* ]]
  [ "$(rows '[.[].event] | unique')" = '["issued"]' ]
  [ "$(rows 'length')" = 2 ]
  # the CA id is on the first line only; it is the one in ca.id
  [ "$(rows '[.[0].ca, .[1].ca] | map(. != null)')" = '[true,false]' ]
  [ "$(rows '.[0].ca')" = "\"$(cat "$CA_HOME/pki/ca.id")\"" ]
  # seq 1, 2; prev is the hash of the line before, zeros on the first
  [ "$(rows '[.[].seq]')" = '[1,2]' ]
  [ "$(rows '.[0].prev')" = "\"$(printf '0%.0s' {1..64})\"" ]
  [ "$(rows '.[1].prev')" = "\"$(line_hash "$L" 1)\"" ]
  # what each says matches what state.json and the certificate say
  [ "$(rows '[.[].issuer] | unique')" = "[\"$(int_fp)\"]" ]
  for id in app_web outreach_web.test; do
    [ "$(rows --arg id "$id" '[.[] | select(.id == $id)][0].serial')" = "$(state --arg id "$id" '.certs[$id].serial')" ]
    [ "$(rows --arg id "$id" '[.[] | select(.id == $id)][0].sha256')" = "$(state --arg id "$id" '.certs[$id].sha256')" ]
  done
  [ "$(rows '[.[] | select(.id == "app_web")][0] | [.node, .profile, .cn, (.sans | length > 0)]')" = '["app-01","default","app_web",true]' ]
  # the head is the last line's number and hash
  [ "$(jq -c '[.seq, .sha256]' "$HEAD")" = "[2,\"$(line_hash "$L" 2)\"]" ]
  [ "$(stat -c %a "$L")" = 640 ]
}

@test "a second renewal adds a line and the chain goes on" {
  "$CA" renew --all -q
  "$CA" renew --all -q
  [ "$(rows 'length')" = 4 ]
  [ "$(rows '[.[].seq]')" = '[1,2,3,4]' ]
  [ "$(rows '.[3].prev')" = "\"$(line_hash "$L" 3)\"" ]
  # four different serials: one per signature
  [ "$(rows '[.[].serial] | unique | length')" = 4 ]
}

@test "ca ledger show says what it holds; --json is one document; it is not audited" {
  run "$CA" ledger show
  [ "$status" -eq 0 ]; [[ "$output" == *"none yet"* ]]
  "$CA" renew --all -q
  run "$CA" ledger show
  [ "$status" -eq 0 ]
  [[ "$output" == *"Records  2 (issued 2)"* && "$output" == *"matches this host's head file"* && "$output" == *"Status   ok"* ]]
  run --separate-stderr "$CA" ledger show --json
  [ "$(jq -c '[.ok, .records, .counts.issued, .head.seq, .last.seq, .problem]' <<< "$output")" = '[true,2,2,2,2,null]' ]
  run --separate-stderr "$CA" audit --json
  [ "$(jq -r '[.[] | select(.verb == "ledger show")] | length' <<< "$output")" = 0 ]
}

@test "nothing is issued when the ledger cannot record it" {
  "$CA" renew --all -q
  before="$(state '[.certs[].serial]')"; files="$(find "$FAKE/nodes" -name '*.crt' | sort | xargs cat | sha256sum)"
  chmod 444 "$L"
  run "$CA" renew --all
  [ "$status" -ne 0 ]; [[ "$output" == *"the ledger could not record it, so nothing was written"* ]]
  [ "$(state -r '[.certs[].failed_step] | unique | join(",")')" = record ]
  [ "$(state '[.certs[].serial]')" = "$before" ]
  [ "$(find "$FAKE/nodes" -name '*.crt' | sort | xargs cat | sha256sum)" = "$files" ]
  chmod 640 "$L"
  run "$CA" renew --all -q
  [ "$status" -eq 0 ]
}

@test "a ledger that does not verify stops signing; accept-loss keeps it and starts again" {
  "$CA" renew --all -q
  ca_id="$(cat "$CA_HOME/pki/ca.id")"
  sed -i '1s/"event"/"evenT"/' "$L"                                # any change to a line, and the chain no longer holds
  cp "$L" "$BATS_TEST_TMPDIR/damaged"
  run "$CA" renew --all
  [ "$status" -ne 0 ]; [[ "$output" == *"the ledger does not verify"* && "$output" == *"ca ledger accept-loss"* ]]
  run "$CA" ledger show
  [ "$status" -eq 1 ]; [[ "$output" == *"STOPPED"* ]]
  run --separate-stderr "$CA" doctor --offline --json
  [ "$(jq -r '[.checks[] | select(.id == "ledger")][0].status' <<< "$output")" = fail ]
  # a command that revokes is stopped too
  run "$CA" cert revoke app_web --yes
  [ "$status" -ne 0 ]; [[ "$output" == *"Nothing was revoked"* ]]

  run "$CA" ledger accept-loss
  [ "$status" -ne 0 ]; [[ "$output" == *"--yes"* ]]
  run "$CA" ledger accept-loss --yes
  [ "$status" -eq 0 ]; [[ "$output" == *"A new ledger was started"* ]]
  # the old file is kept as it was, not replaced
  kept="$(ls "$CA_HOME"/ledger-archive/lost-*.jsonl)"
  cmp "$kept" "$BATS_TEST_TMPDIR/damaged"
  # the new chain begins with 'restored', has the same CA id, and seeds what state.json knows
  [ "$(rows '.[0] | [.event, .seq, .ca, .reason, .kept_as != null, .previous_head.seq]')" = "[\"restored\",1,\"$ca_id\",\"accept-loss\",true,2]" ]
  [ "$(rows '[.[1:][] | [.event, .source]] | unique')" = '[["seeded","state"]]' ]
  [ "$(rows '[.[1:][] | .id] | sort')" = '["app_web","outreach_web.test"]' ]
  run "$CA" ledger show; [ "$status" -eq 0 ]
  run --separate-stderr "$CA" audit --verb "ledger accept-loss" --json
  [ "$(jq -r '.[-1].result' <<< "$output")" = ok ]
  # and the CA signs again
  run "$CA" renew --all
  [ "$status" -eq 0 ]; [[ "$output" == *"2 renewed, 0 failed"* ]]
  # a ledger that is fine is not something to accept a loss of
  run "$CA" ledger accept-loss --yes
  [ "$status" -eq 3 ]; [[ "$output" == *"not damaged"* ]]
}

@test "a ledger put back from an older copy, or gone, stops signing" {
  "$CA" renew --all -q
  cp "$L" "$BATS_TEST_TMPDIR/old"
  "$CA" renew --all -q
  cp "$BATS_TEST_TMPDIR/old" "$L"                                # the ledger is two lines shorter than the head says
  run "$CA" renew --all
  [ "$status" -ne 0 ]; [[ "$output" == *"shortened or replaced"* ]]
  rm "$L"                                                          # missing, while the head says it existed
  run "$CA" renew --all
  [ "$status" -ne 0 ]; [[ "$output" == *"the ledger is missing"* ]]
  run "$CA" ledger show --json
  [ "$(jq -r .ok <<< "$output")" = false ]
}

@test "another chain of the same length does not pass for the one the head was written for" {
  "$CA" renew --all -q
  head="$(cat "$HEAD")"
  rm "$L" "$HEAD"; "$CA" renew --all -q                          # a new chain, as a failover could leave
  printf '%s\n' "$head" > "$HEAD"
  run "$CA" renew --all
  [ "$status" -ne 0 ]; [[ "$output" == *"rewritten, or forked"* ]]
}

@test "a half written last line was never used: it is cut off with a note" {
  "$CA" renew --all -q
  printf '{"v":1,"seq":3,"prev":"' >> "$L"
  run "$CA" doctor --offline --json
  [ "$(jq -r '[.checks[] | select(.id == "ledger")][0].status' <<< "$output")" = warn ]
  run "$CA" renew --all
  [ "$status" -eq 0 ]; [[ "$output" == *"half written line"* ]]
  [ "$(rows 'length')" = 4 ]
  [ "$(rows '[.[].seq]')" = '[1,2,3,4]' ]
  run "$CA" ledger show; [ "$status" -eq 0 ]
}

@test "revoking by id revokes every certificate of it that has not expired, and says so" {
  "$CA" renew --all -q
  a="$(state -r '.certs.app_web.serial')"
  "$CA" renew --all -q
  b="$(state -r '.certs.app_web.serial')"
  [ "$a" != "$b" ]
  run "$CA" cert revoke app_web --yes --reason "key copied"
  [ "$status" -eq 0 ]
  # both serials are revoked, with the reason and the command, before the new one was issued
  [ "$(rows --arg a "$a" --arg b "$b" '[.[] | select(.event == "revoked") | .serial] | sort == ([$a, $b] | sort)')" = true ]
  [ "$(rows '[.[] | select(.event == "revoked")] | map([.id, .reason, .by, .issuer == "'"$(int_fp)"'"]) | unique')" = '[["app_web","key copied","cert revoke",true]]' ]
  c="$(state -r '.certs.app_web.serial')"
  [ "$c" != "$b" ]
  [ "$(rows --arg c "$c" '[.[] | select(.serial == $c)] | map(.event)')" = '["issued"]' ]
  run --separate-stderr "$CA" cert revoke app_web --yes --json
  [ "$(jq -r .serials_revoked <<< "$output")" = 1 ]               # only the one issued since
}

@test "revoke --serial writes one revocation, and refuses a serial the ledger does not know" {
  "$CA" renew --all -q
  a="$(state -r '.certs.app_web.serial')"
  "$CA" renew --all -q
  run "$CA" cert revoke app_web --yes --serial "$a"
  [ "$status" -eq 0 ]
  [ "$(rows '[.[] | select(.event == "revoked") | .serial]')" = "[\"$a\"]" ]
  run "$CA" cert revoke app_web --yes --serial DEADBEEF
  [ "$status" -ne 0 ]; [[ "$output" == *"does not know serial DEADBEEF"* ]]
  run "$CA" cert revoke app_web --yes --serial "$(state -r '.certs["outreach_web.test"].serial')"
  [ "$status" -ne 0 ]; [[ "$output" == *"belongs to cert"* ]]
}

@test "removing a cert, a route or a node revokes what was issued for it" {
  "$CA" cert add c1 --node app-01 --service nginx --type server --san c1.test -q
  "$CA" renew --cert c1 -q
  s1="$(state -r '.certs.c1.serial')"
  "$CA" renew --all -q
  run "$CA" cert rm c1 --yes
  [ "$status" -eq 0 ]
  [ "$(rows '[.[] | select(.event == "revoked" and .id == "c1") | .by]')" = '["cert rm","cert rm"]' ]       # both unexpired serials
  [ "$(rows --arg s "$s1" '[.[] | select(.event == "revoked" and .id == "c1" and .serial == $s)] | length')" = 1 ]
  run "$CA" route rm web --yes
  [ "$status" -eq 0 ]
  [ "$(rows '[.[] | select(.event == "revoked" and .by == "route rm") | .id] | unique')" = '["app_web","outreach_web.test"]' ]
  # a node's certs
  "$CA" cert add c2 --node app-01 --service nginx --type server --san c2.test -q
  "$CA" renew --cert c2 -q
  run "$CA" node rm app-01 --with-routes --yes
  [ "$status" -eq 0 ]
  [ "$(rows '[.[] | select(.event == "revoked" and .by == "node rm") | .id] | unique')" = '["c2"]' ]
}

@test "a ledger that starts after certificates exist seeds them, and finds the issuer on the stored certificate" {
  "$CA" renew --all -q
  rm "$L" "$HEAD"                                                # as if this host had never had one
  jq '.revoked = [{"id":"old","serial":"0B0B","not_after":null,"at":"2026-01-01T00:00:00Z","reason":"lost","replaced_by":null,"removed":true}]' \
    "$CA_HOME/config/state.json" > "$BATS_TEST_TMPDIR/s" && mv "$BATS_TEST_TMPDIR/s" "$CA_HOME/config/state.json"
  "$CA" renew --all -q
  [ "$(rows '[.[:3][] | [.event, .source]] | unique')" = '[["seeded","state"]]' ]
  [ "$(rows '[.[] | select(.event == "seeded" and .as == "issued") | .issuer] | unique')" = "[\"$(int_fp)\"]" ]
  # the revocation from state.json: no issuer, its own date and reason
  [ "$(rows '[.[] | select(.event == "seeded" and .as == "revoked")][0] | [.serial, .reason, .revoked_at, (.issuer // "none")]')" = '["0B0B","lost","2026-01-01T00:00:00Z","none"]' ]
  # then the two new signatures
  [ "$(rows '[.[3:][] | .event] | unique')" = '["issued"]' ]
  # running again writes nothing it already has
  n="$(rows length)"; "$CA" cert ls >/dev/null; "$CA" renew --due -q
  [ "$(rows length)" = "$n" ]
}

@test "a signature made without the ledger is found later and recorded as a reconcile" {
  "$CA" renew --all -q
  # state.json says a certificate exists that the ledger never saw (an older release signed it)
  jq '.certs["late"] = {"serial":"0A0A","not_before":"2026-01-01T00:00:00Z","not_after":"2099-01-01T00:00:00Z","sha256":"AA:BB","node":"app-01","service":"nginx","profile":"default"}' \
    "$CA_HOME/config/state.json" > "$BATS_TEST_TMPDIR/s" && mv "$BATS_TEST_TMPDIR/s" "$CA_HOME/config/state.json"
  "$CA" renew --all -q
  [ "$(rows '[.[] | select(.serial == "0A0A")] | map([.event, .source, .as])')" = '[["seeded","reconcile","issued"]]' ]
}

@test "doctor reports the ledger: none yet, then fine" {
  run --separate-stderr "$CA" doctor --offline --json
  [ "$(jq -r '[.checks[] | select(.id == "ledger")][0] | [.status, (.message | test("no ledger yet"))] | join(",")' <<< "$output")" = "info,true" ]
  "$CA" renew --all -q
  run --separate-stderr "$CA" doctor --offline --json
  [ "$(jq -r '[.checks[] | select(.id == "ledger")][0].status' <<< "$output")" = ok ]
}

@test "compaction moves what has expired to the archive and carries what has not, and the chain and the head hold" {
  "$CA" renew --all -q; "$CA" renew --all -q                           # 7 day certificates: 4 lines
  "$CA" profile apply long --route web --yes -q                        # 30 days from here on
  "$CA" renew --all -q                                                 # 2 more: 6 lines
  [ "$(rows length)" = 6 ]
  export CA_TEST_NOW="$(later 10)"                                     # the 7 day ones have expired, the 30 day ones have not
  run "$CA" ledger compact
  [ "$status" -eq 0 ]; [[ "$output" == *"Nothing to compact"* ]]       # 4 of 6 lines, but fewer than the 500 that make it worth it
  run "$CA" ledger compact --force
  [ "$status" -eq 0 ]; [[ "$output" == *"6 line(s) moved"* && "$output" == *"2 carried over"* && "$output" == *"3 line(s) in the active file"* ]]
  seg="$(ls "$CA_HOME"/ledger-archive/segment-*.jsonl)"
  [ "$(wc -l < "$seg")" = 6 ]; [ "$(head -n1 "$seg" | jq -c '[.seq, .event]')" = '[1,"issued"]' ]
  # the active file: a checkpoint that names the last archived line, then the two carried
  [ "$(rows '[.[].event]')" = '["checkpoint","carried","carried"]' ]
  [ "$(rows '[.[].seq]')" = '[7,8,9]' ]
  [ "$(rows '.[0].archived.sha256')" = "\"$(line_hash "$seg" 6)\"" ]
  [ "$(rows '.[0].prev')" = "\"$(line_hash "$seg" 6)\"" ]
  [ "$(rows '.[0].ca')" = "\"$(cat "$CA_HOME/pki/ca.id")\"" ]
  [ "$(rows '.[1].prev')" = "\"$(line_hash "$L" 1)\"" ]
  # each carried line says what it was and where it came from: the line in the archive with that hash
  [ "$(rows '[.[1:][].was] | unique')" = '["issued"]' ]
  for i in 1 2; do
    n="$(rows ".[$i].of.seq")"
    [ "$(rows ".[$i].of.sha256")" = "\"$(line_hash "$seg" "$n")\"" ]
  done
  [ "$(jq -c '[.seq, .sha256]' "$HEAD")" = "[9,\"$(line_hash "$L" 3)\"]" ]
  run "$CA" ledger show
  [ "$status" -eq 0 ]; [[ "$output" == *"checkpoint 1"* && "$output" == *"carried 2"* && "$output" == *"Status   ok"* ]]
  run --separate-stderr "$CA" audit --verb "ledger compact" --json
  [ "$(jq -r '[.[] | .result] | last' <<< "$output")" = ok ]
  # signing goes on from the last carried line, and a carried certificate can still be revoked by id
  unset CA_TEST_NOW
  "$CA" renew --all -q
  [ "$(rows '[.[3:][].seq]')" = '[10,11]' ]
  [ "$(rows '.[3].prev')" = "\"$(line_hash "$L" 3)\"" ]
  run "$CA" cert revoke app_web --yes -q
  [ "$status" -eq 0 ]
  [ "$(rows '[.[] | select(.event == "revoked") | .id] | unique')" = '["app_web"]' ]
}

@test "ca renew compacts by itself when enough has expired, and says so in the audit log" {
  "$CA" renew --all -q; "$CA" renew --all -q
  export CA_TEST_NOW="$(later 10)" CA_TEST_COMPACT_MIN=2
  run "$CA" renew --due
  [ "$status" -eq 0 ]; [[ "$output" == *"Ledger compacted"* ]]
  [ "$(rows '[.[].event]')" = '["checkpoint"]' ]                       # everything had expired: nothing carried
  run --separate-stderr "$CA" audit --verb "ledger compact" --json
  [ "$(jq -c '[.[-1].result, .[-1].detail.carried, .[-1].detail.moved]' <<< "$output")" = '["ok",0,4]' ]
  unset CA_TEST_NOW
  run "$CA" renew --all
  [ "$status" -eq 0 ]
  [ "$(rows '.[0].event')" = '"checkpoint"' ]; [ "$(rows '[.[-2:][].event]')" = '["issued","issued"]' ]
  run "$CA" ledger show; [ "$status" -eq 0 ]
}

@test "a compaction after accept-loss leaves the segment that already has its name" {
  "$CA" renew --all -q
  CA_TEST_NOW="$(later 10)" "$CA" ledger compact --force -q
  seg="$(ls "$CA_HOME"/ledger-archive/segment-*.jsonl)"
  sed -i '1s/"event"/"evenT"/' "$L"; "$CA" ledger accept-loss --yes -q
  # line numbers start again: give the older segment the name the next compaction comes to
  n="$(rows length)"
  stem="$CA_HOME/ledger-archive/segment-0000000001-$(printf '%010d' "$n")"
  mv "$seg" "$stem.jsonl"; before="$(sha256sum < "$stem.jsonl")"
  CA_TEST_NOW="$(later 10)" run "$CA" ledger compact --force
  [ "$status" -eq 0 ]; [[ "$output" == *"$(basename "$stem")-2.jsonl"* ]]
  [ "$(sha256sum < "$stem.jsonl")" = "$before" ]
  [ "$(rows '.[0].segment')" = "\"$(basename "$stem")-2.jsonl\"" ]
  [ "$(wc -l < "$stem-2.jsonl")" = "$n" ]
}

@test "salvage writes what another ledger holds and this one lacks, revocations first" {
  "$CA" renew --all -q; "$CA" renew --all -q
  "$CA" cert revoke app_web --yes -q                                   # revokes both serials it had, signs a new one
  cp "$L" "$BATS_TEST_TMPDIR/other.jsonl"
  sed -i '1s/"event"/"evenT"/' "$L"; "$CA" ledger accept-loss --yes -q  # this host starts again, from what state.json knows
  run "$CA" ledger salvage --file "$BATS_TEST_TMPDIR/other.jsonl" --dry-run
  [ "$status" -eq 0 ]; [[ "$output" == *"1 revocation(s)"* && "$output" == *"nothing changed"* ]]
  run "$CA" ledger salvage --file "$BATS_TEST_TMPDIR/other.jsonl" --yes
  [ "$status" -eq 0 ]; [[ "$output" == *"1 revocation(s)"* && "$output" == *"written to the ledger"* ]]
  [ "$(rows '[.[] | select(.source == "salvage")] | length')" -ge 2 ]
  [ "$(rows '[.[] | select(.source == "salvage") | .as] | first')" = '"revoked"' ]
  [ "$(rows '[.[] | select(.source == "salvage") | .unverified] | all(. == null)')" = true ]
  run "$CA" ledger salvage --file "$BATS_TEST_TMPDIR/other.jsonl" --yes # again: nothing new
  [[ "$output" == *"0 revocation(s) and 0 certificate(s)"* ]]
}

# the intermediate key moves into the data directory, as ca init keeps it, so that a backup can open it
backupable() {
  cp "$PKI/int.key" "$CA_HOME/keys/int.key"
  sed -i "s#^CA_INTERMEDIATE_KEY=.*#CA_INTERMEDIATE_KEY=\"$CA_HOME/keys/int.key\"#" "$CA_HOME/config/ca.conf"
  BPASS="$BATS_TEST_TMPDIR/bpass"; printf 'backup passphrase 123\n' > "$BPASS"; ARCHIVE="$BATS_TEST_TMPDIR/out.cabackup"
}

@test "a restore keeps this host's ledger when it goes further than the backup's" {
  backupable
  "$CA" renew --all -q
  "$CA" backup --output "$ARCHIVE" --passphrase-file "$BPASS"
  "$CA" renew --all -q                                                 # two lines the backup lacks
  run "$CA" restore --input "$ARCHIVE" --passphrase-file "$BPASS" --force --yes
  [ "$status" -eq 0 ]; [[ "$output" == *"this host's own was kept"* ]]
  [ "$(rows length)" = 4 ]
  [ "$(jq -c '.seq' "$HEAD")" = 4 ]
  run "$CA" ledger show; [ "$status" -eq 0 ]
  run "$CA" renew --all -q; [ "$status" -eq 0 ]
}

@test "a restore on a host that had no ledger says so in the ledger" {
  backupable
  "$CA" renew --all -q
  "$CA" backup --output "$ARCHIVE" --passphrase-file "$BPASS"
  rm -rf "$CA_HOME"
  run "$CA" restore --input "$ARCHIVE" --passphrase-file "$BPASS" --yes
  [ "$status" -eq 0 ]; [[ "$output" == *"the backup's is in place"* ]]
  [ "$(rows '.[-1] | [.event, .reason, .previous_head, .kept_as, .restored_head.seq]')" = '["restored","restore",null,null,2]' ]
  run "$CA" ledger show; [ "$status" -eq 0 ]
}

@test "a restore of a backup this host's ledger does not go on from keeps the backup's, names both heads and salvages the host's lines" {
  backupable
  "$CA" renew --all -q                                                 # the backup's ledger: 2 lines
  "$CA" backup --output "$ARCHIVE" --passphrase-file "$BPASS"
  sed -i '1s/"event"/"evenT"/' "$L"; "$CA" ledger accept-loss --yes -q # this host's chain is another one from here on
  "$CA" renew --all -q
  host_head="$(jq -c '.seq' "$HEAD")"
  run "$CA" restore --input "$ARCHIVE" --passphrase-file "$BPASS" --force --yes
  [ "$status" -eq 0 ]; [[ "$output" == *"the backup's is in place"* && "$output" == *"kept as seeded records"* ]]
  [ "$(rows '[.[] | select(.event == "restored")] | length')" = 1 ]
  [ "$(rows '[.[] | select(.event == "restored")][0] | [.reason, .previous_head.seq, (.kept_as | type), .restored_head.seq]')" = "[\"restore\",$host_head,\"string\",2]" ]
  [ "$(rows '[.[] | select(.source == "salvage")] | length')" -ge 2 ]
  run "$CA" ledger show; [ "$status" -eq 0 ]
}
