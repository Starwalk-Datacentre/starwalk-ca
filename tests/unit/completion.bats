#!/usr/bin/env bats
# Shell completion: the generated files match the CLI, and bash, zsh and fish complete what they should.

load helpers

setup() {
  setup_ca_home
  seed_nodes outreach-01 app-01
  mkdir -p "$BATS_TEST_TMPDIR/bin"; ln -s "$CA" "$BATS_TEST_TMPDIR/bin/ca"
  export PATH="$BATS_TEST_TMPDIR/bin:$PATH"
  "$CA" completion bash > "$BATS_TEST_TMPDIR/ca.bash"
  # shellcheck source=/dev/null
  source "$BATS_TEST_TMPDIR/ca.bash"
}

# tab <word>... — what pressing tab after these words offers (the last word may be partial; "" = none typed yet)
tab() {
  COMP_WORDS=(ca "$@"); COMP_CWORD=$(( ${#COMP_WORDS[@]} - 1 )); COMPREPLY=()
  _ca
  printf '%s\n' "${COMPREPLY[@]}"
}
lacks() { local w; for w in "$@"; do if grep -qx -- "$w" <<< "$out"; then echo "unexpected: $w" >&2; return 1; fi; done; }
offers() { local w; for w in "$@"; do grep -qx -- "$w" <<< "$out" || { echo "missing: $w (got: $(tr '\n' ' ' <<< "$out"))" >&2; return 1; }; done; }

@test "ca completion prints the scripts, and refuses other shells" {
  run "$CA" completion bash;  [ "$status" -eq 0 ]; [[ "$output" == "# bash completion for ca"* ]]
  run "$CA" completion zsh;   [ "$status" -eq 0 ]; [[ "$output" == "#compdef ca"* ]]
  run "$CA" completion fish;  [ "$status" -eq 0 ]; [[ "$output" == "# fish completion for ca"* ]]
  run "$CA" completion tcsh;  [ "$status" -eq 64 ]; [[ "$output" == *"bash, zsh and fish"* ]]
  run "$CA" completion;       [ "$status" -eq 64 ]
}

@test "bash scripts parse, zsh script parses, fish script parses" {
  bash -n "$BATS_TEST_TMPDIR/ca.bash"
  if command -v zsh >/dev/null; then
    "$CA" completion zsh > "$BATS_TEST_TMPDIR/_ca"
    zsh -n "$BATS_TEST_TMPDIR/_ca"
  fi
  command -v fish >/dev/null || command -v zsh >/dev/null || skip "neither zsh nor fish is installed"
  if command -v fish >/dev/null; then
    "$CA" completion fish > "$BATS_TEST_TMPDIR/ca.fish"
    fish -n "$BATS_TEST_TMPDIR/ca.fish"
  fi
}

@test "commands, verbs and flags" {
  out="$(tab "")";                       offers node route cert renew status tui completion doctor
  out="$(tab n)";                        offers node notify
  out="$(tab node "")";                  offers add rm ls show pin upgrade
  out="$(tab node s)";                   offers show
  out="$(tab route member "")";          offers add rm
  out="$(tab ha standby "")";            offers add rm
  out="$(tab pki root "")";              offers export
  out="$(tab completion "")";            offers bash zsh
  out="$(tab renew --)";                 offers --due --cert --route --node --parallel --json --dry-run
  out="$(tab node add --)";              offers --ip --port --user --pass-file --host-key-fp --yes
  out="$(tab route member add --)";      offers --outreach --app
  out="$(tab tui --)";                   offers --once --refresh
  out="$(tab ha standby add --)";        offers --host --identity --primary-addr
}

@test "names come from the registry: nodes, routes, certs" {
  "$CA" route add web --domain web.test --outreach outreach-01 --app app-01 --app-ip 10.0.0.2 -q
  out="$(tab node show "")";             offers outreach-01 app-01
  out="$(tab node rm out)";              offers outreach-01
  out="$(tab renew --node "")";          offers outreach-01 app-01
  out="$(tab status --route "")";        offers web
  out="$(tab route snippet "")";         offers web
  out="$(tab route member add "")";      offers web
  out="$(tab cert show "")";             offers app_web
  out="$(tab renew --cert "")";          offers app_web
  out="$(tab cert enable app)";          offers app_web
}

@test "profile names come from ca profile ls: show, set, rm, reset, apply, and --profile" {
  "$CA" profile new app-standard --from default --yes -q
  out="$(tab profile show "")";          offers app-standard default
  out="$(tab profile set "")";           offers app-standard default
  out="$(tab profile rm app)";           offers app-standard
  out="$(tab profile reset "")";         offers default
  out="$(tab profile apply "")";         offers app-standard default
  out="$(tab cert add --profile "")";    offers app-standard default long mtls-short
}

@test "a file flag falls back to filenames, not names" {
  out="$(tab backup --output "")"
  [ -z "$out" ]            # no word list: bash's default (filename) completion takes over
}

@test "zsh: commands, verbs, nested verbs and flags in a real interactive zsh" {
  command -v zsh >/dev/null || skip "zsh is not installed"
  mkdir -p "$BATS_TEST_TMPDIR/zfn"; "$CA" completion zsh > "$BATS_TEST_TMPDIR/zfn/_ca"
  z() { zsh "$REPO_ROOT/tests/unit/zsh-tab.zsh" "$BATS_TEST_TMPDIR/zfn" "$1" "$2"; }
  z "ca " "uninstall"
  z "ca node " "upgrade"
  z "ca route member " "rm"
  z "ca ha standby add --h" "--host-key-fp"
  z "ca renew --n" "--node"
  "$CA" cert add web --node app-01 --service nginx --type server --san web.test -q
  z "ca cert show " "web"                # names, from the registry
  z "ca node show " "app-01"
  # the list commands' output format (the flags may not be in an older build)
  if "$CA" cert ls --help | grep -q -- '--output'; then
    z "ca cert ls --o" "--output"
    z "ca cert ls --no-h" "--no-headers"
    z "ca cert ls -o " "wide"
  fi
}

# fc <line> — what fish offers after typing <line> + Tab: the candidates, one per line
fc() { fish -c "ca completion fish | source; complete -C '$1'" 2>/dev/null | cut -f1; }

@test "fish: commands, verbs, nested verbs and flags in a real fish" {
  command -v fish >/dev/null || skip "fish is not installed"
  out="$(fc 'ca ')";                        offers node cert route renew uninstall completion
  out="$(fc 'ca node ')";                   offers ls show add rm pin set bundle upgrade
  out="$(fc 'ca route member ')";           offers add rm
  out="$(fc 'ca ha standby ')";             offers add rm
  out="$(fc 'ca ha standby add --h')";      offers --host-key-fp --help
  out="$(fc 'ca renew --n')";               offers --node --no-color
  out="$(fc 'ca node add --')";             offers --ip --port --user --pass-file --host-key-fp --yes --json
  out="$(fc 'ca completion ')";             offers bash zsh fish
  out="$(fc 'ca template show ')";          offers services profiles snippets
  # nothing is offered where nothing applies, and a hidden command stays hidden
  out="$(fc 'ca ha ')";                     lacks adopt
  out="$(fc 'ca node ')";                   lacks frobnicate
}

@test "fish: names come from the registry, for the flag and for the word" {
  command -v fish >/dev/null || skip "fish is not installed"
  "$CA" cert add web --node app-01 --service nginx --type server --san web.test -q
  out="$(fc 'ca node show ')";              offers outreach-01 app-01
  out="$(fc 'ca node rm ')";                offers outreach-01 app-01
  out="$(fc 'ca renew --node ')";           offers outreach-01 app-01
  out="$(fc 'ca cert show ')";              offers web
  out="$(fc 'ca renew --cert ')";           offers web
  out="$(fc 'ca profile show ')";           offers default long
  out="$(fc 'ca cert ls --service ')";      [ -z "$out" ]       # a service name is not one of ours to list
  # a name does not follow a command that takes none
  out="$(fc 'ca node ls ')";                lacks outreach-01
}

@test "fish: -o offers its formats, and ca backup's --output stays a file" {
  command -v fish >/dev/null || skip "fish is not installed"
  "$CA" cert ls --help | grep -q -- '--output' || skip "the list output flags are not in this build"
  out="$(fc 'ca cert ls -o ')";             offers wide name
  out="$(fc 'ca node ls --output ')";       offers wide name
  out="$(fc 'ca cert ls --')";              offers --output --no-headers --node
  out="$(fc 'ca backup --output ')";        lacks wide
}
