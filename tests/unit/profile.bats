#!/usr/bin/env bats
# ca profile — the cert profile command family: presets for lifetime / renewal window,
# local overrides, convergence of existing certs. No nodes are contacted.

load helpers

setup() {
  setup_ca_home
  seed_nodes outreach-01 app-01
  make_pki
}

@test "profile ls shows shipped profiles with their values, and marks local overrides *" {
  run "$CA" profile ls
  [ "$status" -eq 0 ]
  [[ "$output" == *default* && "$output" == *7d* && "$output" == *56h* ]]
  [[ "$output" == *long* && "$output" == *30d* && "$output" == *10d* ]]
  ! grep -qE '(^|[[:space:]])[a-z][a-z0-9._-]* \*' <<< "$output"    # nothing is an override yet
  run "$CA" profile ls --json
  [ "$status" -eq 0 ]
  [ "$(jq -c 'map([.name, .override])' <<< "$output")" = '[["default",false],["long",false],["mtls-short",false]]' ]
}

@test "profile show prints a parsed profile; unknown profile is a precondition failure" {
  run "$CA" profile show default
  [ "$status" -eq 0 ]; [[ "$output" == *7d* && "$output" == *56h* ]]
  run "$CA" profile show nope
  [ "$status" -eq 3 ]; [[ "$output" == *"No cert profile"* ]]
}

@test "profile new creates a local override based on another profile" {
  run "$CA" profile new app-standard --from default --lifetime 14d --renew-before 48h --description '14-day certs' --yes
  [ "$status" -eq 0 ]; [[ "$output" == *"app-standard"* ]]
  [ -f "$CA_HOME/config/templates/profiles/app-standard.conf" ]
  [ "$("$CA" profile show app-standard --json | jq -c '[.lifetime, .renew_before, .description, .override]')" = '["14d","48h","14-day certs",true]' ]
  run "$CA" profile new dup --from default --yes
  [ "$status" -eq 0 ]
  run "$CA" profile new dup --from default --yes
  [ "$status" -eq 64 ]; [[ "$output" == *"already exists"* ]]
  run "$CA" profile new x --from nope --yes
  [ "$status" -eq 64 ]; [[ "$output" == *"No profile"* ]]
}

@test "profile set edits an override in place; creating one for a shipped profile first" {
  # setting a shipped profile creates the override seeded from its values
  run "$CA" profile set default --lifetime 21d --renew-before 5d --yes
  [ "$status" -eq 0 ]
  [ "$("$CA" profile show default --json | jq -c '[.lifetime, .renew_before, .override]')" = '["21d","5d",true]' ]
  # a partial set keeps the rest
  run "$CA" profile set default --key-type ec-p384 --yes
  [ "$status" -eq 0 ]
  [ "$("$CA" profile show default --json | jq -c '[.lifetime, .renew_before, .key_type]')" = '["21d","5d","ec-p384"]' ]
  run "$CA" profile set default --yes
  [ "$status" -eq 64 ]; [[ "$output" == *"Nothing to change"* ]]
  run "$CA" profile set nope --lifetime 14d --yes
  [ "$status" -eq 64 ]; [[ "$output" == *"No cert profile"* ]]
}

@test "profile set refuses an unusable profile and leaves the old one in place" {
  run "$CA" profile set default --lifetime 7d --renew-before 10d --yes
  [ "$status" -eq 1 ]; [[ "$output" == *"shorter"* ]]
  [ "$("$CA" profile show default --json | jq -r .lifetime)" = 7d ]       # unchanged
  run "$CA" profile set default --lifetime 30m --renew-before 10m --yes
  [ "$status" -eq 1 ]; [[ "$output" == *"at least 1h"* ]]
  run "$CA" profile set default --key-type dsa-1024 --yes
  [ "$status" -eq 1 ]; [[ "$output" == *"key_type"* ]]
  run "$CA" profile set default --san-patterns 'not a name!' --yes
  [ "$status" -eq 1 ]; [[ "$output" == *"san_patterns"* ]]
  [ ! -e "$CA_HOME/config/templates/profiles/default.conf" ]              # nothing was written
}

@test "profile set --san-patterns and --clear-san-patterns" {
  run "$CA" profile set default --san-patterns '*.test, app_web, 10.0.0.0/24' --yes
  [ "$status" -eq 0 ]
  [ "$("$CA" profile show default --json | jq -c '.san_patterns')" = '["*.test","app_web","10.0.0.0/24"]' ]
  run "$CA" profile set default --clear-san-patterns --yes
  [ "$status" -eq 0 ]
  [ "$("$CA" profile show default --json | jq -c '.san_patterns')" = '[]' ]
  # an invalid pattern fails validation
  run "$CA" profile set default --san-patterns '10.0.0.0/33' --yes
  [ "$status" -eq 1 ]; [[ "$output" == *"san_patterns"* ]]
}

@test "profile rm removes a local override; reset goes back to the shipped profile" {
  "$CA" profile set default --lifetime 21d --yes -q
  run "$CA" profile reset default --yes
  [ "$status" -eq 0 ]; [[ "$output" == *"restored to the shipped one"* ]]
  [ ! -e "$CA_HOME/config/templates/profiles/default.conf" ]
  [ "$("$CA" profile show default --json | jq -r .lifetime)" = 7d ]
  # reset on a profile without a shipped version is refused
  "$CA" profile new mine --from default --yes -q
  run "$CA" profile reset mine --yes
  [ "$status" -eq 3 ]; [[ "$output" == *"no shipped version"* ]]
  # rm removes the only copy, after confirmation
  run "$CA" profile rm mine --yes
  [ "$status" -eq 0 ]; [[ "$output" == *"removed"* ]]
  [ ! -e "$CA_HOME/config/templates/profiles/mine.conf" ]
  run "$CA" profile rm mine --yes
  [ "$status" -eq 3 ]; [[ "$output" == *"No local override"* ]]
}

@test "profile rm is refused while a profile that only exists as an override is still used" {
  "$CA" profile new mine --from default --yes -q
  "$CA" cert add c1 --node app-01 --service nginx --type server --san c1.test --profile mine -q
  run "$CA" profile rm mine --yes
  [ "$status" -eq 1 ]; [[ "$output" == *"is used by"* ]]
  [ -f "$CA_HOME/config/templates/profiles/mine.conf" ]
  # once the cert is gone, it can be removed
  "$CA" cert rm c1 --yes -q
  run "$CA" profile rm mine --yes
  [ "$status" -eq 0 ]
}

@test "profile apply with no selector lists what would change, changes nothing" {
  "$CA" profile new app-standard --from default --lifetime 14d --yes -q
  "$CA" cert add c1 --node app-01 --service nginx --type server --san c1.test -q    # on default
  run "$CA" profile apply app-standard
  [ "$status" -eq 0 ]
  [[ "$output" == *c1* && "$output" == *"→ app-standard"* && "$output" == *"Would re-point"* ]]
  # nothing changed
  [ "$("$CA" cert ls --json | jq -r '.[] | select(.id=="c1") | .profile')" = default ]
}

@test "profile apply --cert re-points a cert; --route a route's certs; --all everything" {
  "$CA" profile new app-standard --from default --lifetime 14d --yes -q
  "$CA" cert add c1 --node app-01 --service nginx --type server --san c1.test -q
  run "$CA" profile apply app-standard --cert c1
  [ "$status" -eq 0 ]
  [ "$("$CA" cert ls --json | jq -r '.[] | select(.id=="c1") | .profile')" = app-standard ]
  # a route's certs follow the route
  "$CA" route add web --domain web.test --outreach outreach-01 --app app-01 --app-ip 10.0.0.2 -q
  run "$CA" profile apply app-standard --route web
  [ "$status" -eq 0 ]
  [ "$("$CA" cert ls --json | jq -r '.[] | select(.route=="web") | .profile' | sort -u)" = app-standard ]
  run "$CA" profile apply app-standard --route web    # already on it: nothing to change
  [ "$status" -eq 0 ]; [[ "$output" == *"Nothing to change"* ]]
  # --all re-points every remaining cert/route
  "$CA" cert add c2 --node app-01 --service nginx --type server --san c2.test --profile app-standard -q
  run "$CA" profile apply default --all
  [ "$status" -eq 0 ]
  [ "$("$CA" cert ls --json | jq -r '.[].profile' | sort -u)" = default ]
}

@test "profile apply refuses a --cert that is a route cert, and an unknown --cert" {
  "$CA" route add web --domain web.test --outreach outreach-01 --app app-01 --app-ip 10.0.0.2 -q
  run "$CA" profile apply long --cert outreach_web.test
  [ "$status" -eq 64 ]; [[ "$output" == *"belongs to route"* ]]
  run "$CA" profile apply long --cert nope
  [ "$status" -eq 3 ]; [[ "$output" == *"not found"* ]]
}

@test "profile apply refuses to re-point certs the target profile may not sign" {
  "$CA" profile new strict --from default --san-patterns '*.internal' --yes -q
  "$CA" cert add c1 --node app-01 --service nginx --type server --san c1.test -q
  run "$CA" profile apply strict --cert c1
  [ "$status" -eq 64 ]; [[ "$output" == *"not allowed by profile 'strict'"* ]]
  [ "$("$CA" cert ls --json | jq -r '.[] | select(.id=="c1") | .profile')" = default ]
}

@test "profile apply --renew re-issues the re-pointed certs under the new profile" {
  setup_fake_nodes 10.0.0.1 10.0.0.2
  agent_nodes
  "$CA" profile new app-standard --from default --lifetime 7d --renew-before 2h --yes -q
  "$CA" cert add c1 --node app-01 --service nginx --type server --san c1.test -q
  # seed the cert as issued (a first renewal signs it) so apply --renew re-issues it
  "$CA" renew --cert c1 -q
  [ "$(jq -r ".certs.c1.profile" "$CA_HOME/config/state.json")" = default ]
  run "$CA" profile apply app-standard --cert c1 --renew
  [ "$status" -eq 0 ]
  [ "$("$CA" cert ls --json | jq -r '.[] | select(.id=="c1") | .profile')" = app-standard ]
  [ "$(jq -r ".certs.c1.profile" "$CA_HOME/config/state.json")" = app-standard ]
}

@test "profile apply --renew re-issues every cert when the passphrase is handed down once (as root does)" {
  setup_fake_nodes 10.0.0.1 10.0.0.2
  agent_nodes
  "$CA" profile new app-standard --from default --lifetime 7d --renew-before 2h --yes -q
  "$CA" cert add c1 --node app-01 --service nginx --type server --san c1.test -q
  "$CA" cert add c2 --node app-01 --service nginx --type server --san c2.test -q
  "$CA" renew --cert c1 -q
  "$CA" renew --cert c2 -q
  # from here the passphrase only arrives on one descriptor, read once, like the systemd-creds hand-down
  sed -i '/^CA_PASS_FILE=/d' "$CA_HOME/config/ca.conf"
  export CA_PASS_FD=9
  run --separate-stderr "$CA" profile apply app-standard --cert c1 --cert c2 --renew --json 9<"$PKI/pass"
  [ "$status" -eq 0 ]
  [ "$(jq -c '[.renewed, .failed]' <<< "$output")" = '[2,0]' ]
  [ "$(state -r '[.certs.c1.profile, .certs.c2.profile] | join(" ")')" = "app-standard app-standard" ]
}

@test "profile apply reports a failed re-issue, and refuses a route that does not exist" {
  setup_fake_nodes 10.0.0.1 10.0.0.2
  agent_nodes
  "$CA" cert add c1 --node app-01 --service nginx --type server --san c1.test -q
  "$CA" cert add c2 --node app-01 --service nginx --type server --san c2.test -q
  "$CA" profile new app-standard --from default --lifetime 7d --renew-before 2h --yes -q
  rm "$FAKE/nodes/10.0.0.2/valid"                       # app-01's nginx now rejects new certs
  run --separate-stderr "$CA" profile apply app-standard --cert c1 --cert c2 --renew --json
  [ "$status" -eq 1 ]
  [ "$(jq -c '[.ok, .renewed, .failed]' <<< "$output")" = '[false,0,2]' ]
  run "$CA" profile apply app-standard --route no-such-route
  [ "$status" -eq 3 ]; [[ "$output" == *"Route 'no-such-route' not found"* ]]
}

@test "profile changes are audited; ls and show are not" {
  "$CA" profile set default --lifetime 21d --yes -q
  "$CA" profile ls -q
  "$CA" profile show default -q
  run --separate-stderr "$CA" audit --json
  [ "$(jq -r '[.[] | select(.verb == "profile set")] | length' <<< "$output")" = 1 ]
  [ "$(jq -r '[.[] | select(.verb | startswith("profile ")) | select(.verb != "profile set")] | length' <<< "$output")" = 0 ]
}
