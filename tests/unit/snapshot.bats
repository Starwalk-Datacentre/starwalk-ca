#!/usr/bin/env bats
# ca export snapshot and ca export verify: the state of a CA as signed files, one count per reader.

load helpers

setup() {
  setup_ca_home
  seed_nodes outreach-01 app-01
  make_pki
  setup_fake_nodes 10.0.0.1 10.0.0.2
  agent_nodes
  "$CA" route add web --domain web.test --outreach outreach-01 --app app-01 --app-ip 10.0.0.2 -q
  O="$BATS_TEST_TMPDIR/out"; mkdir "$O"
  BOOK="$CA_HOME/export/readers.json"; L="$CA_HOME/pki/ledger.jsonl"
}

snap() { "$CA" export snapshot "$1" --out "$O" "${@:2}"; }
dir_of() { echo "$O/$(jq -r --arg n "$1" '.readers[] | select(.name == $n) | .id' "$BOOK")"; }
count_of() { jq -r --arg n "$1" '.readers[] | select(.name == $n) | .seq' "$BOOK"; }
print() { "$CA" export key --json | jq -r .fingerprint; }
check() { "$CA" export verify "$1" --key "$(print)" "${@:2}"; }
file_hash() { sha256sum "$1" | cut -d' ' -f1; }

@test "snapshot: a file with its signature, which ssh-keygen and ca export verify accept" {
  "$CA" renew --all --parallel 1 -q
  run snap auditor --all
  [ "$status" -eq 0 ]; [[ "$output" == *"Snapshot 1 for auditor"* ]]; [[ "$output" == *"New reader"* ]]
  D="$(dir_of auditor)"; F="$D/1.json"
  [ "$(ls -A "$D" | sort | xargs)" = "1.json 1.json.sig" ]
  [ "$(stat -c '%a' "$D" "$F" "$F.sig" "$BOOK" | xargs)" = "750 640 640 600" ]
  # one line of JSON and one newline
  [ "$(wc -l < "$F")" -eq 1 ]
  [ "$(jq -c 'keys_unsorted' "$F")" = '["type","format","ca","ca_name","key","reader","host","role","version","epoch","seq","prev","made_at","next_due","part","parts","heads","body"]' ]
  [ "$(jq -c '[.type, .format, .role, .seq, .part, .parts, .next_due, .reader.name, .reader.shows]' "$F")" = '["starwalk-ca-snapshot",1,"standalone",1,1,1,null,"auditor","all"]' ]
  [ "$(jq -r .prev "$F")" = "$(printf '0%.0s' {1..64})" ]
  [ "$(jq -r .ca "$F")" = "$(cat "$CA_HOME/pki/ca.id")" ]; [ "$(jq -r .key "$F")" = "$(print)" ]
  [ "$(jq -c '.body | keys' "$F")" = '["certs","doctor","ledger","lists","nodes","pki","routes","trust"]' ]
  # the ledger's lines byte for byte, and its head
  [ "$(jq -r '.body.ledger[]' "$F")" = "$(cat "$L")" ]
  [ "$(jq -c .heads.ledger "$F")" = "$(jq -c '{seq, sha256, chain: 1}' "$CA_HOME/ledger.head")" ]
  "$CA" export key > "$BATS_TEST_TMPDIR/key"; echo "ca $(head -1 "$BATS_TEST_TMPDIR/key")" > "$BATS_TEST_TMPDIR/signers"
  ssh-keygen -Y verify -f "$BATS_TEST_TMPDIR/signers" -I ca -n starwalk-ca-snapshot -s "$F.sig" < "$F"
  # the key as a line, as a fingerprint and as a file
  for k in "$(head -1 "$BATS_TEST_TMPDIR/key")" "$(print)" "$BATS_TEST_TMPDIR/key"; do
    run "$CA" export verify "$F" --key "$k"
    [ "$status" -eq 0 ]; [[ "$output" == *"1 file signed by this key"* ]]
  done
}

@test "snapshot: each file has what is new in the ledger and names the file before it" {
  "$CA" renew --all --parallel 1 -q; snap auditor --all -q; snap auditor -q
  D="$(dir_of auditor)"
  [ "$(jq -c '[.seq, .body.ledger]' "$D/2.json")" = '[2,[]]' ]
  [ "$(jq -r .prev "$D/2.json")" = "$(file_hash "$D/1.json")" ]
  "$CA" cert revoke app_web -y -q; snap auditor -q
  [ "$(jq -r '.body.ledger[]' "$D/3.json" | jq -s -c 'map(.seq)')" = "$(tail -n +3 "$L" | jq -s -c 'map(.seq)')" ]
  [ "$(jq -r '.body.ledger[0]' "$D/3.json" | jq -r .event)" = revoked ]
  # lines that moved to the archive meanwhile are not sent twice, and none is left out
  CA_TEST_NOW=$(( $(date +%s) + 10 * 86400 )) "$CA" ledger compact --force -q
  [ "$(ls "$CA_HOME"/ledger-archive/segment-*.jsonl | wc -l)" = 1 ]
  snap auditor -q
  run check "$D" --json
  [ "$status" -eq 0 ]
  [ "$(jq -c '[.ok, .files, .problems, .notes, .last.seq]' <<< "$output")" = '[true,4,[],[],4]' ]
  [ "$(jq .ledger_lines <<< "$output")" = "$(jq .seq "$CA_HOME/ledger.head")" ]
}

@test "snapshot: without --all a reader is shown the CA alone, and that stays so" {
  "$CA" renew --all --parallel 1 -q; snap horizon -q
  F="$(dir_of horizon)/1.json"
  [ "$(jq -c '[.reader.shows, (.body | keys)]' "$F")" = '["own",["doctor","lists","pki","trust"]]' ]
  [ "$(jq -c '.body.pki | has("certs_by_signer")' "$F")" = false ]
  [ "$(jq .heads.ledger.seq "$F")" = 2 ]
  run ! grep -E 'outreach-01|app-01|app_web|web\.test|10\.0\.0\.' "$F"
  run snap horizon --all
  [ "$status" -eq 3 ]; [[ "$output" == *"--restart"* ]]; [ "$(count_of horizon)" = 1 ]
  # started over it is another reader, with a count of its own
  old="$(dir_of horizon)"; snap horizon --all --restart -q; new="$(dir_of horizon)"
  [ "$old" != "$new" ]; [ -f "$old/1.json" ]
  [ "$(jq -c '[.seq, .reader.shows, (.body.ledger | length)]' "$new/1.json")" = '[1,"all",2]' ]
  check "$new" -q
}

@test "snapshot: nothing secret is in it, whatever the reader is shown" {
  "$CA" renew --all --parallel 1 -q
  jq '.nodes |= map(. + {cert_user: "S3CRETuser", key: "/S3CRETkeypath", note: "S3CRETnote",
        services: [{name: "nginx", template: "nginx", reload: "S3CRETreload", validate: "S3CRETvalidate"}]})
      | .routes |= map(. + {secret: "S3CRETroute"}) | .certs |= map(. + {secret: "S3CRETcert"})' "$CA_HOME/config/nodes.json" > "$BATS_TEST_TMPDIR/n"
  cp "$BATS_TEST_TMPDIR/n" "$CA_HOME/config/nodes.json"
  jq '.certs |= map_values(. + {last_error: "S3CRETerror", failures: 1, failed_step: "deploy"}) | .nodes |= map_values(. + {last_error: "S3CRETnode"})' \
    "$CA_HOME/config/state.json" > "$BATS_TEST_TMPDIR/s"; cp "$BATS_TEST_TMPDIR/s" "$CA_HOME/config/state.json"
  printf 'NOTIFY_WEBHOOK=https://hooks.test/S3CREThook\nNOTIFY_EMAIL=S3CRETmail@test\n' >> "$CA_HOME/config/ca.conf"
  mkdir -p "$CA_HOME/secrets"; echo S3CRETpass > "$CA_HOME/secrets/ca-pass"
  echo "10.0.0.9 ssh-ed25519 S3CRETpin" >> "$CA_HOME/config/known_hosts"
  snap auditor --all -q; snap horizon -q
  for r in auditor horizon; do
    F="$(dir_of $r)/1.json"; [ -s "$F" ]
    run ! grep -io 's3cret[a-z]*' "$F"
    run ! grep -E 'PRIVATE KEY' "$F"
  done
  # the step is there in place of the error
  [ "$(jq -c '.body.certs | map(.failed_step) | unique' "$(dir_of auditor)/1.json")" = '["deploy"]' ]
}

@test "verify: a changed byte, another key, a missing file and a wrong number are each named" {
  "$CA" renew --all --parallel 1 -q; for _ in 1 2 3 4; do snap auditor --all -q; done
  D="$(dir_of auditor)"; G="$BATS_TEST_TMPDIR/copy"
  again() { rm -rf "$G"; cp -r "$D" "$G"; }
  again; sed -i 's/app-01/app-02/' "$G/2.json"
  run check "$G"; [ "$status" -eq 1 ]; [[ "$output" == *"2.json: the signature does not fit the file: it was changed"* ]]
  again; rm "$G/3.json"
  run check "$G"; [ "$status" -eq 1 ]; [[ "$output" == *"3.json is missing"* ]]
  again; cp "$G/2.json" "$G/3.json"; cp "$G/2.json.sig" "$G/3.json.sig"
  run check "$G"; [ "$status" -eq 1 ]; [[ "$output" == *"3.json: it says it is number 2"* ]]
  again; rm "$G/2.json.sig"
  run check "$G"; [ "$status" -eq 1 ]; [[ "$output" == *"2.json: its signature cannot be read"* ]]
  # the first files were tidied away: that is said, and is no fault
  again; rm "$G"/1.json* "$G"/2.json*
  run check "$G"; [ "$status" -eq 0 ]; [[ "$output" == *"1.json to 2.json are not here"* ]]
  # another key, given whole and as a fingerprint
  ssh-keygen -q -t ed25519 -N '' -f "$BATS_TEST_TMPDIR/other"
  for k in "$BATS_TEST_TMPDIR/other.pub" "$(ssh-keygen -lf "$BATS_TEST_TMPDIR/other.pub" | cut -d' ' -f2)"; do
    run "$CA" export verify "$D" --key "$k"; [ "$status" -eq 1 ]; [[ "$output" == *"1.json: it is not signed by the key you gave"* ]]
  done
  run "$CA" export verify "$D" --key nonsense; [ "$status" -eq 64 ]
  run "$CA" export verify "$BATS_TEST_TMPDIR/none" --key "$(print)"; [ "$status" -eq 3 ]
}

@test "verify: two states of one CA that both went on are told apart" {
  "$CA" renew --all --parallel 1 -q; snap auditor --all -q; D="$(dir_of auditor)"
  cp -r "$CA_HOME/export" "$BATS_TEST_TMPDIR/before"
  snap auditor -q; mv "$D/2.json" "$D/2.json.sig" "$BATS_TEST_TMPDIR/"
  # the host is put back to an older state and signs number 2 once more, then 3
  rm -r "$CA_HOME/export"; cp -r "$BATS_TEST_TMPDIR/before" "$CA_HOME/export"; sleep 1
  snap auditor -q; snap auditor -q; check "$D" -q
  mv "$BATS_TEST_TMPDIR/2.json" "$BATS_TEST_TMPDIR/2.json.sig" "$D/"
  run check "$D"
  [ "$status" -eq 1 ]; [[ "$output" == *"3.json: it does not follow 2.json"* ]]
}

@test "verify needs no CA on the machine, and a standby can run it" {
  "$CA" renew --all --parallel 1 -q; snap auditor --all -q; D="$(dir_of auditor)"; K="$(print)"
  CA_HOME="$BATS_TEST_TMPDIR/nowhere" run "$CA" export verify "$D" --key "$K"
  [ "$status" -eq 0 ]; [ ! -e "$BATS_TEST_TMPDIR/nowhere" ]
  mkdir -p "$CA_HOME/ha"; echo '{"role": "standby"}' > "$CA_HOME/ha/role.json"
  "$CA" export verify "$D" --key "$K" -q
  run snap auditor
  [ "$status" -ne 0 ]; [ "$(ls "$D"/*.json | wc -l)" = 1 ]
}

@test "snapshot: a run that was stopped after the count is finished by the next one" {
  "$CA" renew --all --parallel 1 -q; snap auditor --all -q; snap auditor -q; D="$(dir_of auditor)"
  stop() { # as if the run ended before file 2 got its name
    jq --arg d "$D" '.readers[0].pending = {dir: $d, first: 2, last: 2}' "$BOOK" > "$BATS_TEST_TMPDIR/b"; cp "$BATS_TEST_TMPDIR/b" "$BOOK"
  }
  stop; mv "$D/2.json" "$D/.2.json.part"; mv "$D/2.json.sig" "$D/.2.json.sig.part"
  snap auditor -q
  [ "$(ls -A "$D" | sort | xargs)" = "1.json 1.json.sig 2.json 2.json.sig 3.json 3.json.sig" ]; check "$D" -q
  # and one stopped before the count leaves nothing behind
  echo half > "$D/.4.json.part"; snap auditor -q
  [ ! -e "$D/.4.json.part" ]; check "$D" -q
  # the files are gone from the folder: said once, and the count goes on
  stop; rm "$D"/2.json*
  run snap auditor; [ "$status" -eq 0 ]; [[ "$output" == *"Snapshot 2 for auditor is not in"* ]]; [ "$(count_of auditor)" = 5 ]
  run snap auditor; [ "$status" -eq 0 ]; [[ "$output" != *"is not in"* ]]
  # the folder is gone: it is not made again behind the reader's back
  stop; mv "$D" "$D.away"
  run snap auditor; [ "$status" -eq 3 ]; [[ "$output" == *"Bring that folder back"* ]]; [ "$(count_of auditor)" = 6 ]
  mv "$D.away" "$D"; snap auditor -q; [ -f "$D/7.json" ]
}

@test "snapshot: a file that is there is never written over" {
  "$CA" renew --all --parallel 1 -q; snap auditor --all -q; D="$(dir_of auditor)"
  echo mine > "$D/2.json"
  run snap auditor
  [ "$status" -eq 1 ]; [[ "$output" == *"is not written over"* ]]
  [ "$(cat "$D/2.json")" = mine ]; [ "$(count_of auditor)" = 1 ]; [ "$(ls -A "$D" | sort | xargs)" = "1.json 1.json.sig 2.json" ]
}

@test "snapshot: no folder to write to, a damaged count, and a renewal goes on" {
  run "$CA" export snapshot auditor --out "$BATS_TEST_TMPDIR/none"
  [ "$status" -eq 3 ]; [[ "$output" == *"install -d"* ]]; [ ! -e "$BOOK" ]
  chmod 500 "$O"; run snap auditor; [ "$status" -eq 1 ]; [[ "$output" == *"Cannot write in"* ]]; [ ! -e "$BOOK" ]
  chmod 700 "$O"; snap auditor -q; echo junk > "$BOOK"
  run snap auditor; [ "$status" -eq 3 ]; [[ "$output" == *"it is damaged"* ]]; [ "$(cat "$BOOK")" = junk ]
  "$CA" renew --all --parallel 1 -q
}

@test "snapshot: with a new export key every reader starts over" {
  snap auditor --all -q; old="$(dir_of auditor)"; k="$(print)"
  rm "$CA_HOME/export/key.pem"
  run snap auditor --all; [ "$status" -eq 0 ]; [[ "$output" == *"New reader"* ]]
  [ "$(print)" != "$k" ]; [ "$(dir_of auditor)" != "$old" ]; [ "$(count_of auditor)" = 1 ]
}

@test "snapshot: a ledger that is not to be trusted is said, and the lines go on where it starts again" {
  # none yet
  snap early --all -q; F="$(dir_of early)/1.json"
  [ "$(jq -c '[.heads, .body.ledger, (.body.doctor[] | select(.id == "ledger") | .status)]' "$F")" = '[{},[],"info"]' ]
  check "$F" -q; check "$(dirname "$F")" -q
  "$CA" renew --all --parallel 1 -q; snap auditor --all -q; D="$(dir_of auditor)"
  echo garbage > "$L"
  run snap auditor
  [ "$status" -eq 0 ]; [[ "$output" == *"not to be trusted"* ]]
  [ "$(jq -c '[.heads, (.body | has("ledger")), (.body.doctor[] | select(.id == "ledger") | .status)]' "$D/2.json")" = '[{"ledger":null},false,"fail"]' ]
  run check "$D"; [ "$status" -eq 0 ]; [[ "$output" == *"not to be trusted"* ]]
  sleep 1; "$CA" ledger accept-loss -y -q; snap auditor -q
  [ "$(jq -r '.body.ledger[0]' "$D/3.json" | jq -c '[.seq, .event]')" = '[1,"restored"]' ]
  run check "$D"; [ "$status" -eq 0 ]; [[ "$output" == *"the ledger was started again"* ]]
}

@test "snapshot: a reader without the lines is told when another ledger began, and only then" {
  chain() { jq -c .heads.ledger.chain "$(dir_of "$1")/$2.json"; }
  snap horizon -q; [ "$(chain horizon 1)" = null ]   # no ledger yet
  "$CA" renew --all --parallel 1 -q; snap horizon -q; snap auditor --all -q
  # lines that were archived are still in it
  "$CA" cert revoke app_web -y -q
  CA_TEST_NOW=$(( $(date +%s) + 10 * 86400 )) "$CA" ledger compact --force -q; snap horizon -q
  [ "$(chain horizon 2) $(chain horizon 3)" = "1 1" ]
  echo garbage > "$L"; snap horizon -q
  [ "$(jq -c .heads "$(dir_of horizon)/4.json")" = '{"ledger":null}' ]
  sleep 1; "$CA" ledger accept-loss -y -q; snap horizon -q; snap auditor -q
  # the new ledger is shorter, and that is no reason to think it was rewritten
  [ "$(chain horizon 5) $(chain auditor 2)" = "2 2" ]
  "$CA" cert revoke outreach_web.test -y -q; snap horizon -q; [ "$(chain horizon 6)" = 2 ]
  run check "$(dir_of horizon)"; [ "$status" -eq 0 ]; [[ "$output" == *"with 5.json another ledger begins"* ]]
  run check "$(dir_of auditor)"; [ "$status" -eq 0 ]; [[ "$output" == *"the ledger was started again"* ]]
}

@test "verify: a ledger that was swapped for another one is not passed over" {
  "$CA" renew --all --parallel 1 -q; snap horizon -q; snap auditor --all -q
  # somebody writes a ledger anew, with a head that fits it, and no line that says so
  rm "$L" "$CA_HOME/ledger.head"; "$CA" renew --cert app_web -q; "$CA" renew --cert outreach_web.test -q
  snap horizon -q; snap auditor -q
  [ "$(jq -c .heads.ledger.chain "$(dir_of horizon)/2.json")" = 2 ]
  run check "$(dir_of horizon)"; [[ "$output" == *"with 2.json another ledger begins"* ]]
  run check "$(dir_of auditor)"; [ "$status" -ne 0 ]; [[ "$output" == *"no line of it says so"* ]]
}

@test "snapshot: each certificate and list names the CA certificate that signed it" {
  "$CA" renew --all --parallel 1 -q; "$CA" cert revoke app_web -y -q; "$CA" crl build -q; snap auditor --all -q
  F="$(dir_of auditor)/1.json"; I="$(jq -r .body.pki.intermediate.fingerprint "$F")"
  [ "$(jq -c '.body.certs | map(.issuer_sha256) | unique' "$F")" = "[\"$I\"]" ]
  [ "$(jq -c '.body.lists | map(.issuer_sha256)' "$F")" = "[\"$I\"]" ]
  # another intermediate with the same name: only what is signed after that names it
  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -aes256 -pass "file:$PKI/pass" -out "$PKI/int2.key" 2>/dev/null
  openssl req -new -key "$PKI/int2.key" -passin "file:$PKI/pass" -subj "/CN=Test Intermediate" |
    openssl x509 -req -CA "$PKI/root.crt" -CAkey "$PKI/root.key" -set_serial 3 -days 1825 -extfile "$PKI/int.ext" -out "$PKI/int2.crt" 2>/dev/null
  sed -i 's#/int\.\(crt\|key\)"#/int2.\1"#' "$CA_HOME/config/ca.conf"
  "$CA" renew --cert outreach_web.test -q; "$CA" crl build -q; snap auditor -q
  F="$(dir_of auditor)/2.json"; N="$(jq -r .body.pki.intermediate.fingerprint "$F")"; [ "$N" != "$I" ]
  [ "$(jq -c '.body.certs | map({(.id): .issuer_sha256}) | add' "$F")" = "$(jq -nc --arg n "$N" --arg i "$I" '{"outreach_web.test": $n, "app_web": $i}')" ]
  [ "$(jq -c '.body.lists | map([.issuer, .issuer_sha256])' "$F")" = "[[\"CN=Test Intermediate\",\"$N\"]]" ]
}

@test "snapshot: an archived file that does not fit is left out, and named on the CA host" {
  "$CA" renew --all --parallel 1 -q
  mkdir -p "$CA_HOME/ledger-archive"; echo junk > "$CA_HOME/ledger-archive/segment-0000000001-0000000009.jsonl"
  run snap auditor --all
  [ "$status" -eq 0 ]; [[ "$output" == *"segment-0000000001-0000000009.jsonl is left out"* ]]
  check "$(dir_of auditor)" -q
}
