#!/usr/bin/env bats
# packaging/install-tools.sh — step and gum, fetched only when missing and only if the checksum matches.

setup() {
  REPO_ROOT="$(cd "$BATS_TEST_DIRNAME/../.." && pwd)"
  T="$REPO_ROOT/packaging/install-tools.sh"
  BIN="$BATS_TEST_TMPDIR/bin"; DEST="$BATS_TEST_TMPDIR/dest"; mkdir -p "$BIN" "$DEST"
  # a curl that "downloads" something that is not the pinned archive
  printf '#!/bin/bash\nout=""; while (( $# )); do [[ "$1" == -o ]] && { out="$2"; shift; }; shift; done\necho tampered > "$out"\n' > "$BIN/curl"
  chmod +x "$BIN/curl"
  # a PATH with the stubs and the basics the script uses, but no step or gum (the host may have them)
  for c in bash env mktemp rm tar install sha256sum uname head cat echo; do
    p="$(command -v "$c")" && ln -sf "$p" "$BIN/$c"
  done
  CLEAN="$BIN"
  export CA_TOOLS_BIN_DIR="$DEST"
}

@test "a download that does not match the pinned SHA-256 installs nothing" {
  run env PATH="$CLEAN" bash "$T" gum
  [ "$status" -eq 1 ]
  [[ "$output" == *"does not match the pinned SHA-256"* ]]
  [ ! -e "$DEST/gum" ]
  run env PATH="$CLEAN" bash "$T" step
  [ "$status" -eq 1 ]; [ ! -e "$DEST/step" ]
}

@test "a tool that is already on PATH is left alone and nothing is downloaded" {
  printf '#!/bin/bash\necho "gum version 9.9.9"\n' > "$BIN/gum"; printf '#!/bin/bash\necho "Smallstep CLI/9"\n' > "$BIN/step"
  printf '#!/bin/bash\necho CURL-WAS-CALLED >&2; exit 1\n' > "$BIN/curl"
  chmod +x "$BIN/gum" "$BIN/step" "$BIN/curl"
  run env PATH="$CLEAN" bash "$T"
  [ "$status" -eq 0 ]
  [[ "$output" == *"step CLI present"* && "$output" == *"gum present"* && "$output" != *CURL-WAS-CALLED* ]]
}

@test "CA_SKIP_TOOLS installs nothing; an unknown tool and an unpinned architecture are refused" {
  run env PATH="$CLEAN" CA_SKIP_TOOLS=1 bash "$T"
  [ "$status" -eq 0 ]; [[ "$output" == *"installing nothing"* ]]
  run env PATH="$CLEAN" bash "$T" kubectl
  [ "$status" -eq 1 ]
  rm -f "$BIN/uname"        # it is a symlink to the real one: write a new file, never through the link
  printf '#!/bin/bash\necho riscv64\n' > "$BIN/uname"; chmod +x "$BIN/uname"
  run env PATH="$CLEAN" bash "$T" gum
  [ "$status" -eq 1 ]; [[ "$output" == *"no gum build pinned for riscv64"* ]]
}

@test "the pins cover amd64 and arm64 for both tools, and install.sh and the package use this script" {
  for a in amd64 arm64; do grep -qE "^ *\[$a\]=\"[0-9a-f]{64}\"" "$T"; done
  grep -qE '^ *\[x86_64\]="[0-9a-f]{64}"' "$T"
  grep -q 'packaging/install-tools.sh' "$REPO_ROOT/install.sh"
  grep -q 'install-tools.sh' "$REPO_ROOT/packaging/scripts/postinstall.sh"
  grep -q 'packaging/install-tools.sh' "$REPO_ROOT/packaging/nfpm.yaml"
}
