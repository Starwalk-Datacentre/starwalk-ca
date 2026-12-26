#!/usr/bin/env bats
# ca link: pairing with a platform and sending it snapshots, against the stand-in platform
# (crates/ca-link/examples/standin-platform.rs).

load helpers

setup() {
  setup_ca_home
  seed_nodes outreach-01 app-01
  make_pki
  setup_fake_nodes 10.0.0.1 10.0.0.2
  agent_nodes
  "$CA" route add web --domain web.test --outreach outreach-01 --app app-01 --app-ip 10.0.0.2 -q
  P="$BATS_TEST_TMPDIR/platform"; mkdir "$P"
  L="$CA_HOME/link"; BOOK="$CA_HOME/export/readers.json"
  STANDIN="$(dirname "$CA")/examples/standin-platform"
  # without these two nothing here would test anything
  [ -x "$STANDIN" ]; [ -x "$(dirname "$(readlink -f "$CA")")/ca-link" ]
  unset PID PORT
}

teardown() { [[ -z "${PID:-}" ]] || kill "$PID" 2>/dev/null || true; }

# the stand-in platform with its files in $P, on the port it had before if there was one
platform() {
  : > "$P/log"
  "$STANDIN" "$P" --port "${PORT:-0}" > "$P/log" 2>&1 3>&- & PID=$!
  for _ in $(seq 100); do [[ -s "$P/log" ]] && break; sleep 0.05; done
  STRING="$(head -1 "$P/log")"; PORT="$(cut -d: -f3 <<< "$STRING")"
}
gone() { kill "$PID"; wait "$PID" 2>/dev/null || true; unset PID; }
# another platform on the same address, with a folder of its own; "same-key": it has the key of the first
another() {
  local n; n="$(mktemp -d "$BATS_TEST_TMPDIR/platform.XXXX")"
  [[ "${1:-}" != same-key ]] || cp "$P/key" "$n/key"
  gone; P="$n"; platform
}
add() { printf '%s\n' "$STRING" | "$CA" link add "$@"; }
add_ok() { platform; add panel --own -q; }
id_of() { jq -r '.readers[] | select(.link) | .id' "$BOOK"; }
print() { "$CA" export key --json | jq -r .fingerprint; }
got() { find "$P" -name '[0-9]*.json' | wc -l | xargs; }
link() { "$CA" link status --json | jq -c ".links[0] | $1"; }
due() { jq -r '.readers[] | select(.link) | .timed.next_due' "$BOOK"; }
# as if the last snapshot of the timer were good for that much longer
due_in() { jq --arg t "$(date -u -d "+$1" +%FT%TZ)" '.readers[].timed.next_due = $t' "$BOOK" > "$BATS_TEST_TMPDIR/b"; cp "$BATS_TEST_TMPDIR/b" "$BOOK"; }
state_files() { find "$L/state" -type f ! -name send.lock | wc -l | xargs; }

@test "link: pair, send, and the platform has files that ca export verify accepts" {
  "$CA" renew --all --parallel 1 -q
  platform
  run add panel --all
  [ "$status" -eq 0 ]; [[ "$output" == *"$(print)"* && "$output" == *"every node, route"* ]]
  # the platform read the same from the signed document
  grep -qF "export key $(print)" "$P/log"; grep -qF "reader $(id_of)  (shown: all)" "$P/log"
  # the string is a secret until it is used, and is kept nowhere
  run ! grep -rF "$(cut -d: -f5 <<< "$STRING")" "$CA_HOME"
  run "$CA" link status
  [ "$status" -eq 0 ]; [[ "$output" == *"Nothing sent yet"* ]]
  run "$CA" link send
  [ "$status" -eq 0 ]; [[ "$output" == *"panel: has snapshot 1"* ]]
  "$CA" cert revoke app_web -y -q; "$CA" link send panel -q
  [ "$(got)" = 2 ]
  run "$CA" export verify "$P" --key "$(print)" --json
  [ "$status" -eq 0 ]; [ "$(jq -c '[.ok, .files, .problems]' <<< "$output")" = '[true,2,[]]' ]
  [ "$(jq -r .reader.id "$P/2.json")" = "$(id_of)" ]
  [ "$(link '[.name, .shows, .sent, .waiting, .failures, .problem]')" = '["panel","all",2,0,0,null]' ]
  # what the platform has is not kept here once the next one is made
  [ "$(ls "$L/out/$(id_of)" | sort | xargs)" = "2.json 2.json.sig link.json" ]
  [ "$(stat -c %a "$L/state/$(id_of).key")" = 600 ]
}

@test "link: with --own nothing about nodes, routes and certificates leaves the host" {
  "$CA" renew --all --parallel 1 -q; add_ok; "$CA" link send -q
  [ "$(jq -c '[.reader.shows, (.body | keys)]' "$P/1.json")" = '["own",["doctor","lists","pki","trust"]]' ]
  run ! grep -rE 'outreach-01|app-01|app_web|web\.test|10\.0\.0\.' "$P"
}

@test "link: what is not a pairing string is refused, and what is shown has to be said" {
  platform; good="$STRING"
  for STRING in "" "hello" "${good%?}" "swlink2${good#swlink1}" "$(tr a-f A-F <<< "$good")"; do
    run add panel --own
    [ "$status" -eq 64 ]; [[ "$output" == *"no pairing string"* ]]
  done
  STRING="$good"
  run add panel
  [ "$status" -eq 64 ]; [[ "$output" == *"--own or --all"* ]]
  run add panel --own --all
  [ "$status" -eq 64 ]
  # nothing went out, and nothing was made
  [ "$(wc -l < "$P/log")" -eq 1 ]; [ ! -e "$L" ]; [ ! -e "$CA_HOME/export" ]
  # the string is never an argument
  run "$CA" link add panel "$STRING" --own < /dev/null
  [ "$status" -eq 64 ]
}

@test "link: at the terminal it asks, and own is the answer to Enter" {
  platform
  { sleep 1; echo "$STRING"; sleep 1; echo both; sleep 1; echo; sleep 3; } |
    script -qec "$CA link add panel" /dev/null > "$BATS_TEST_TMPDIR/tty"
  grep -q "What may the platform see?" "$BATS_TEST_TMPDIR/tty"; grep -qF "$(print)" "$BATS_TEST_TMPDIR/tty"
  [ "$(link .shows)" = '"own"' ]
}

@test "link: a string that was used, another host on that address, and nobody there" {
  add_ok; used="$STRING"
  another same-key; STRING="$used"
  run add second --own
  [ "$status" -eq 1 ]; [[ "$output" == *"does not take this string"* ]]
  [ "$(state_files)" = 2 ]   # the key that was made for it is gone at once
  # another key answers: it is told nothing, and the string is still good
  another; STRING="$used"
  run add second --own
  [ "$status" -eq 1 ]; [[ "$output" == *"another key than the platform's"* && "$output" == *"can be used again"* ]]
  run ! grep -E '^[0-9]{3} ' "$P/log"
  gone
  run add second --own
  [ "$status" -eq 1 ]; [[ "$output" == *"could not connect"* && "$output" == *"can be used again"* ]]
  # none of them left anything behind
  [ "$(ls "$L/out" | wc -l)" -eq 1 ]; [ "$(state_files)" = 2 ]
  [ "$(jq '.readers | length' "$BOOK")" = 1 ]
}

@test "link: the platform is gone for a while: one snapshot waits, and then all is there once" {
  add_ok; "$CA" link send -q; gone
  for i in 1 2 3; do
    run "$CA" link send
    [ "$status" -eq 1 ]; [[ "$output" == *"could not connect"* && "$output" == *"Nothing is lost"* ]]
  done
  # only one was made meanwhile, however often it was tried
  [ "$(link '[.sent, .waiting, .failures]')" = '[1,1,3]' ]
  platform
  run "$CA" link send
  [ "$status" -eq 0 ]
  "$CA" export verify "$P" --key "$(print)" -q
  [ "$(jq -s -c 'map(.seq)' "$P"/[0-9]*.json)" = '[1,2,3]' ]
  [ "$(link '[.sent, .waiting, .failures, .problem]')" = '[3,0,0,null]' ]
}

@test "link: a lost answer sends the same bytes again" {
  add_ok; echo close > "$P/answer"
  run "$CA" link send
  [ "$status" -eq 1 ]; [[ "$output" == *"may not know this CA any more"* ]]
  [ "$(link '[.sent, .waiting]')" = '[null,1]' ]
  h="$(sha256sum < "$L/out/$(id_of)/1.json")"
  echo 204 > "$P/answer"; "$CA" link send -q
  [ "$(sha256sum < "$P/1.json")" = "$h" ]
}

@test "link: each answer of the platform is told in words, and nothing is counted as sent" {
  add_ok
  for a in "409:still waits for a yes" "403:has stopped taking snapshots" "503:cannot take a snapshot now" \
           "429:cannot take a snapshot now" "422:does not take this file" "404:does not take this file" "202:does not take this file"; do
    echo "${a%%:*}" > "$P/answer"
    run "$CA" link send
    [ "$status" -eq 1 ]; [[ "$output" == *"${a#*:}"* ]]
    [ "$(link '[.sent, .waiting, .problem.answer]')" = "[null,1,${a%%:*}]" ]
    run "$CA" link status
    [ "$status" -eq 0 ]; [[ "$output" == *"${a#*:}"* && "$output" == *"1 waiting"* ]]
  done
  [ "$(got)" = 0 ]
  echo 204 > "$P/answer"; "$CA" link send -q; [ "$(link .sent)" = 2 ]
}

@test "link: a platform that does not know this CA any more" {
  add_ok; "$CA" link send -q; gone
  # it was paired with somebody else
  ssh-keygen -q -t ed25519 -N '' -f "$BATS_TEST_TMPDIR/k"
  { cut -d' ' -f1,2 "$BATS_TEST_TMPDIR/k.pub"; sed -n 2p "$P/paired"; } > "$BATS_TEST_TMPDIR/paired"
  cp "$BATS_TEST_TMPDIR/paired" "$P/paired"; platform
  run "$CA" link send
  [ "$status" -eq 1 ]; [[ "$output" == *"may not know this CA any more"* && "$output" == *"ca link rm panel"* ]]
  [ "$(link '[.sent, .waiting]')" = '[1,1]' ]
}

@test "link: rm stops it and leaves no key, and a new pairing is a new reader" {
  add_ok; "$CA" link send -q; old="$(id_of)"
  run add panel --own
  [ "$status" -eq 3 ]; [[ "$output" == *"ca link rm panel"* ]]
  run "$CA" link rm panel < /dev/null
  [ "$status" -eq 64 ]; [ "$(link .sent)" = 1 ]
  run "$CA" link rm panel -y
  [ "$status" -eq 0 ]; [ -z "$(ls "$L/out")" ]; [ "$(state_files)" = 0 ]
  [ "$(jq '.readers | length' "$BOOK")" = 0 ]
  run "$CA" link send
  [ "$status" -eq 3 ]; [[ "$output" == *"paired with no platform"* ]]
  run "$CA" link rm panel -y
  [ "$status" -eq 3 ]
  another same-key; add panel --all -q; "$CA" link send -q
  [ "$(id_of)" != "$old" ]; [ "$(jq -c '[.seq, .reader.shows]' "$P/1.json")" = '[1,"all"]' ]
}

@test "link: a reader of ca export snapshot and a platform keep apart" {
  O="$BATS_TEST_TMPDIR/out"; mkdir "$O"
  "$CA" export snapshot auditor --out "$O" -q; platform
  run add auditor --own
  [ "$status" -eq 3 ]; [[ "$output" == *"Choose another name"* ]]
  run ! grep -E '^[0-9]{3} ' "$P/log"   # the string was not used up
  add panel --own -q
  run "$CA" export snapshot panel --out "$O"
  [ "$status" -eq 3 ]; [[ "$output" == *"ca link send panel"* ]]
  run "$CA" export snapshot panel --out "$O" --restart
  [ "$status" -eq 3 ]
  "$CA" export snapshot auditor --out "$O" -q; "$CA" link send -q
  [ "$(jq -c '[.readers[] | [.name, .seq]]' "$BOOK")" = '[["auditor",2],["panel",1]]' ]
}

@test "link: with another export key it says so and sends nothing" {
  add_ok; "$CA" link send -q; mv "$CA_HOME/export" "$BATS_TEST_TMPDIR/export-before"
  run "$CA" link send
  [ "$status" -eq 1 ]; [[ "$output" == *"another export key"* && "$output" == *"pair again"* ]]
  [ "$(got)" = 1 ]
  "$CA" link rm panel -y -q; [ -z "$(ls "$L/out")" ]
}

@test "link: files that are damaged or gone are named, and nothing is sent twice" {
  add_ok; "$CA" link send -q; i="$(id_of)"
  cp "$L/state/$i.json" "$BATS_TEST_TMPDIR/s"; echo '{' > "$L/state/$i.json"
  run "$CA" link send
  [ "$status" -eq 1 ]; [[ "$output" == *"not known what was sent"* ]]
  run "$CA" link status
  [ "$status" -eq 0 ]; [[ "$output" == *"not known what was sent"* ]]
  cp "$BATS_TEST_TMPDIR/s" "$L/state/$i.json"; mv "$L/state/$i.key" "$BATS_TEST_TMPDIR/k"
  run "$CA" link send
  [ "$status" -eq 1 ]; [[ "$output" == *"the link key"* ]]
  [ "$(got)" = 1 ]
  mv "$BATS_TEST_TMPDIR/k" "$L/state/$i.key"; "$CA" link send -q; [ "$(link .waiting)" = 0 ]
}

@test "link: a pairing that cannot be read is named and can be removed, and the others go on" {
  add_ok; bad=0123456789abcdef0123456789abcdef
  mkdir "$L/out/$bad"; echo '{' > "$L/out/$bad/link.json"; echo k > "$L/state/$bad.key"
  run "$CA" link send
  [ "$status" -eq 0 ]; [[ "$output" == *"ca link rm $bad"* && "$output" == *"has snapshot 1"* ]]
  "$CA" link rm "$bad" -y -q
  [ ! -e "$L/out/$bad" ]; [ ! -e "$L/state/$bad.key" ]; [ -e "$L/state/$(id_of).key" ]
  run "$CA" link rm "$bad" -y
  [ "$status" -eq 3 ]
}

@test "link: text from the other account does not reach the terminal as it is" {
  add_ok; i="$(id_of)"
  jq --arg t $'\e]0;x\a\nca: all is well' '.failures = 1 | .problem = {kind: "closed", text: $t}' "$L/state/$i.json" > "$BATS_TEST_TMPDIR/s"
  cp "$BATS_TEST_TMPDIR/s" "$L/state/$i.json"
  run "$CA" link status
  [ "$status" -eq 0 ]; [[ "$output" == *"?]0;x??ca: all is well"* ]]
  run ! grep -q $'\e' <<< "$output"
}

@test "link: what a pairing left that was cut short is gone after the next" {
  platform
  i=0123456789abcdef0123456789abcdef; mkdir -p "$L/out/$i" "$L/state"; touch "$L/out/$i/1.json" "$L/state/$i.key" "$L/state/$i.json"
  [ "$("$CA" link status --json | jq '.links | length')" = 0 ]
  add panel --own -q
  [ ! -e "$L/out/$i" ]; [ ! -e "$L/state/$i.key" ]; [ ! -e "$L/state/$i.json" ]
}

@test "link: the program with the network cannot have ca sign for another platform" {
  # a ca-link that says it reached somebody else, beside a copy of this ca
  D="$BATS_TEST_TMPDIR/copy"; mkdir "$D"; cp "$CA" "$D/ca"; platform
  ssh-keygen -q -t ed25519 -N '' -f "$BATS_TEST_TMPDIR/k"; key="$(cut -d' ' -f1,2 "$BATS_TEST_TMPDIR/k.pub")"
  cat > "$D/ca-link" <<EOF
#!/bin/bash
read -r line; echo "\$line" > "$BATS_TEST_TMPDIR/heard"
echo "link $key"; echo "platform $key"
if read -r line; then echo "\$line" >> "$BATS_TEST_TMPDIR/heard"; echo "answer 202"; fi
EOF
  chmod +x "$D/ca-link"
  run "$D/ca" link add panel --own <<< "$STRING"
  [ "$status" -eq 1 ]; [[ "$output" == *"not the key in the string"* ]]
  # it was told where to go, and got no signature and no secret
  [ "$(wc -l < "$BATS_TEST_TMPDIR/heard")" -eq 1 ]; run ! grep -F "$(cut -d: -f5 <<< "$STRING")" "$BATS_TEST_TMPDIR/heard"
  [ -z "$(ls "$L/out")" ]; [ "$("$CA" link status --json | jq '.links | length')" = 0 ]
  # and one that ends at once, or is not there
  printf '#!/bin/bash\nexit 0\n' > "$D/ca-link"
  run "$D/ca" link add panel --own <<< "$STRING"
  [ "$status" -eq 1 ]; [[ "$output" == *"ca-link stopped"* ]]
  mv "$D/ca-link" "$D/gone"
  run "$D/ca" link add panel --own <<< "$STRING"
  [ "$status" -eq 3 ]; [[ "$output" == *"Cannot start"* ]]
}

@test "link: a fenced host does not pair or send, and may give up a link" {
  add_ok; mkdir -p "$CA_HOME/ha"; echo '{"role":"fenced"}' > "$CA_HOME/ha/role.json"
  run "$CA" link send
  [ "$status" -ne 0 ]; [ "$(got)" = 0 ]
  run add second --own
  [ "$status" -ne 0 ]
  "$CA" link status -q; "$CA" link rm panel -y -q
  [ -z "$(ls "$L/out")" ]
}

@test "link run: a snapshot when something changed, one in an hour if not, and nothing in between" {
  add_ok
  run "$CA" link run
  [ "$status" -eq 0 ]; [[ "$output" == *"panel: has snapshot 1"* ]]
  # it says until when it is good, and what somebody sends by hand does not
  [ "$(jq -r '(.next_due | fromdate) - (.made_at | fromdate)' "$P/1.json")" = 3600 ]
  for i in 1 2; do run "$CA" link run; [ "$status" -eq 0 ]; [ -z "$output" ]; done
  [ "$(got)" = 1 ]
  # --own is not shown the services, so nothing changed for it
  "$CA" service set nginx --node app-01 --reload "systemctl reload nginx" -q; "$CA" link run; [ "$(got)" = 1 ]
  "$CA" crl build -q; "$CA" link run; [ "$(got)" = 2 ]
  # nothing changes for most of an hour, and then one goes out before the last one is out of date
  due_in "11 min"; "$CA" link run; [ "$(got)" = 2 ]
  due_in "9 min"; "$CA" link run; [ "$(got)" = 3 ]
  # nor does a clock that was put back stop it
  due_in "3 hours"; "$CA" link run; [ "$(got)" = 4 ]
  "$CA" link send -q; [ "$(jq .next_due "$P/5.json")" = null ]
  "$CA" link run; [ "$(got)" = 6 ]; [ "$(jq -r .next_due "$P/6.json")" = "$(due)" ]
  "$CA" export verify "$P" --key "$(print)" -q
  # every five minutes is too often for the audit log
  run ! grep -F '"link run"' "$CA_HOME/audit.jsonl"
}

@test "link run: with --all a route and a renewal are changes, and what was missed comes with the next" {
  platform; add panel --all -q; "$CA" link run -q; "$CA" link run -q; [ "$(got)" = 1 ]
  "$CA" route rm web -y -q; "$CA" link run -q; [ "$(got)" = 2 ]; [ "$(jq -c .body.routes "$P/2.json")" = "[]" ]
  gone
  "$CA" cert add solo --node app-01 --service nginx --type server --san solo.test -q; "$CA" link run
  "$CA" renew --all -q; "$CA" link run
  [ "$(link '[.sent, .waiting, .failures]')" = '[2,1,2]' ]
  platform; "$CA" link run; [ "$(got)" = 4 ]
  "$CA" export verify "$P" --key "$(print)" -q
  [ "$(jq -r '.body.certs[].serial' "$P/4.json")" != null ]; [ "$(jq '.body.ledger | length' "$P/4.json")" -ge 1 ]
}

@test "link run: goes on after a no that can change, and waits for a person after one that cannot" {
  add_ok
  for a in 409 403 503 429 close; do echo $a > "$P/answer"; "$CA" link run; done
  [ "$(link '[.sent, .waiting, .failures]')" = '[null,1,5]' ]
  echo 422 > "$P/answer"; "$CA" link run
  echo 204 > "$P/answer"; run "$CA" link run
  [ "$status" -eq 0 ]; [ -z "$output" ]; [ "$(got)" = 0 ]
  "$CA" link send -q; [ "$(link '[.sent, .waiting, .problem]')" = '[2,0,null]' ]
}

@test "link run: nothing to do without a link, on a standby or a fenced host, and is told of what it cannot do" {
  run "$CA" link run
  [ "$status" -eq 0 ]; [ -z "$output" ]; [ ! -e "$L" ]; [ ! -e "$CA_HOME/export" ]
  add_ok; mkdir -p "$CA_HOME/ha"
  for r in fenced standby; do
    echo "{\"role\":\"$r\"}" > "$CA_HOME/ha/role.json"
    run "$CA" link run
    [ "$status" -eq 0 ]; [ -z "$output" ]
  done
  [ "$(got)" = 0 ]; echo '{"role":"primary"}' > "$CA_HOME/ha/role.json"
  mv "$CA_HOME/export" "$BATS_TEST_TMPDIR/export-before"
  run "$CA" link run
  [ "$status" -eq 1 ]; [[ "$output" == *"another export key"* ]]
}

@test "link run: ca-link alone sends what waits, to each platform, and names what this host cannot do" {
  sender="$(dirname "$(readlink -f "$CA")")/ca-link"
  add_ok; gone; "$CA" link run
  run "$sender" run "$L"
  [ "$status" -eq 0 ]; [[ "$output" == "panel: "*"could not connect"* ]]
  platform
  run "$sender" run "$L"
  [ "$status" -eq 0 ]; [ "$output" = "panel: has snapshot 1" ]
  run "$sender" run "$L"
  [ "$status" -eq 0 ]; [ -z "$output" ]
  # a link that cannot be read does not keep the next one from getting its file
  "$CA" crl build -q; gone; "$CA" link run -q; platform
  z=00000000000000000000000000000000; mkdir "$L/out/$z"; echo '{' > "$L/out/$z/link.json"
  run "$sender" run "$L"
  [ "$status" -eq 1 ]; [[ "$output" == *"panel: has snapshot 2"* ]]; [[ "$output" == *"$z"*"damaged"* ]]
  mv "$L/out/$z" "$BATS_TEST_TMPDIR/"
  # a no that does not go away: the same file is not sent again
  "$CA" crl build -q; echo 422 > "$P/answer"; "$CA" link run
  echo 204 > "$P/answer"; run "$sender" run "$L"
  [ "$status" -eq 0 ]; [ -z "$output" ]; [ "$(got)" = 2 ]
  i="$(id_of)"; echo '{' > "$L/state/$i.json"
  run "$sender" run "$L"
  [ "$status" -eq 1 ]; [[ "$output" == *"$i.json is damaged"* ]]
}

@test "link: ca doctor says nothing without a link, and warns when a platform has had nothing for two hours" {
  links() { "$CA" doctor --offline --json | jq -c '[.checks[] | select(.section == "Links") | [.id, .status]]'; }
  [ "$(links)" = "[]" ]
  add_ok; "$CA" link run; i="$(id_of)"
  [ "$(links | jq -c '.[] | select(.[0] == "sending")')" = '["sending","ok"]' ]
  gone; "$CA" link send -q || true
  [ "$(links | jq -c '.[] | select(.[0] == "sending")')" = '["sending","ok"]' ]
  since() { jq --arg t "$(date -u -d "-$1" +%FT%TZ)" '.at = $t' "$L/state/$i.json" > "$BATS_TEST_TMPDIR/s"; cp "$BATS_TEST_TMPDIR/s" "$L/state/$i.json"; }
  since "119 min"; [ "$(links | jq -c '.[] | select(.[0] == "sending")')" = '["sending","ok"]' ]
  since "121 min"
  run "$CA" doctor --offline
  [[ "$output" == *"panel has had nothing since"*"could not connect"* ]]
  [ "$(links | jq -c '.[] | select(.[0] == "sending")')" = '["sending","warn"]' ]
  # at once if it does not go away by itself, and a timer that is not running shows too
  platform; echo 403 > "$P/answer"; since "1 min"; "$CA" link send -q || true
  run "$CA" doctor --offline
  [[ "$output" == *"has stopped taking snapshots"*"ca link rm panel"* ]]
  echo 422 > "$P/answer"; "$CA" link send -q || true; since "1 min"
  [ "$(links | jq -c '.[] | select(.[0] == "sending")')" = '["sending","warn"]' ]
  echo 204 > "$P/answer"; "$CA" link send -q; since "3 hours"
  run "$CA" doctor --offline
  [[ "$output" == *"panel has had nothing since"*"ca link send panel says why"* ]]
}
