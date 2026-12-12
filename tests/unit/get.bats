#!/usr/bin/env bats
# packaging/get.sh — with and without a token (a private repository), against a fake curl.

setup() {
  REPO_ROOT="$(cd "$BATS_TEST_DIRNAME/../.." && pwd)"
  G="$REPO_ROOT/packaging/get.sh"
  R="$BATS_TEST_TMPDIR/rel"; mkdir -p "$R/starwalk-ca-1.9.9" "$BATS_TEST_TMPDIR/bin"
  printf '#!/bin/bash\necho INSTALLER-RAN\n' > "$R/starwalk-ca-1.9.9/install.sh"
  tar -czf "$R/starwalk-ca-1.9.9.tar.gz" -C "$R" starwalk-ca-1.9.9
  (cd "$R" && sha256sum starwalk-ca-1.9.9.tar.gz > SHA256SUMS)
  # the API: release JSON with asset ids; assets only when asked as octet-stream with the token
  cat > "$R/release.json" <<'J'
{"tag_name":"v1.9.9","assets":[{"name":"starwalk-ca-1.9.9.tar.gz","id":11},{"name":"SHA256SUMS","id":12}]}
J
  cat > "$BATS_TEST_TMPDIR/bin/curl" <<CURL
#!/bin/bash
echo "\$*" >> "$BATS_TEST_TMPDIR/curl.log"
out=""; url=""; auth=""; acc=""
while (( \$# )); do case "\$1" in -o) out="\$2"; shift ;; -H) case "\$2" in Authorization*) auth=1 ;; Accept:*octet*) acc=1 ;; esac; shift ;; -*) ;; *) url="\$1" ;; esac; shift; done
put() { if [[ -n "\$out" ]]; then cp "\$1" "\$out"; else cat "\$1"; fi; }
case "\$url" in
  */releases/latest|*/releases/tags/v1.9.9) [[ -n "\$auth" || -z "\${NEED_TOKEN:-}" ]] || exit 22; put "$R/release.json" ;;
  */releases/assets/11) [[ -n "\$auth" && -n "\$acc" ]] || exit 22; put "$R/starwalk-ca-1.9.9.tar.gz" ;;
  */releases/assets/12) [[ -n "\$auth" && -n "\$acc" ]] || exit 22; put "$R/SHA256SUMS" ;;
  */download/v1.9.9/starwalk-ca-1.9.9.tar.gz) [[ -z "\${NEED_TOKEN:-}" ]] || exit 22; put "$R/starwalk-ca-1.9.9.tar.gz" ;;
  */download/v1.9.9/SHA256SUMS) [[ -z "\${NEED_TOKEN:-}" ]] || exit 22; put "$R/SHA256SUMS" ;;
  *) exit 22 ;;
esac
CURL
  chmod +x "$BATS_TEST_TMPDIR/bin/curl"
  export PATH="$BATS_TEST_TMPDIR/bin:$PATH" CA_GET_NOROOT=1
  unset GITHUB_TOKEN GH_TOKEN   # never from the environment this bats run itself has
}

@test "public repository: plain downloads, checksum verified, installer runs" {
  run bash "$G" 1.9.9
  [ "$status" -eq 0 ]; [[ "$output" == *"Checksum verified"* && "$output" == *INSTALLER-RAN* ]]
  ! grep -q 'releases/assets' "$BATS_TEST_TMPDIR/curl.log"
}

@test "private repository: with a token the assets come through the API; the latest release is found too" {
  command -v jq >/dev/null
  export NEED_TOKEN=1
  run bash "$G" 1.9.9
  [ "$status" -ne 0 ]                                  # no token: refused
  GITHUB_TOKEN=secret-token run bash "$G"              # latest
  [ "$status" -eq 0 ]; [[ "$output" == *"v1.9.9"* && "$output" == *INSTALLER-RAN* ]]
  [[ "$output" != *secret-token* ]]
  GH_TOKEN=secret-token run bash "$G" v1.9.9
  [ "$status" -eq 0 ]
}

@test "a tampered tarball is refused before anything runs" {
  echo "0000000000000000000000000000000000000000000000000000000000000000  starwalk-ca-1.9.9.tar.gz" > "$R/SHA256SUMS"
  run bash "$G" 1.9.9
  [ "$status" -ne 0 ]; [[ "$output" == *"Checksum mismatch"* && "$output" != *INSTALLER-RAN* ]]
}

@test "releases from before the rename keep their file name, and their signature may name the old repository" {
  mkdir -p "$R/ca-control-plane-1.1.2"
  printf '#!/bin/bash\necho OLD-INSTALLER-RAN\n' > "$R/ca-control-plane-1.1.2/install.sh"
  tar -czf "$R/ca-control-plane-1.1.2.tar.gz" -C "$R" ca-control-plane-1.1.2
  (cd "$R" && sha256sum ca-control-plane-1.1.2.tar.gz > SHA256SUMS.old)
  cat > "$BATS_TEST_TMPDIR/bin/curl" <<CURL
#!/bin/bash
out=""; url=""
while (( \$# )); do case "\$1" in -o) out="\$2"; shift ;; -H) shift ;; -*) ;; *) url="\$1" ;; esac; shift; done
case "\$url" in
  */starwalk-ca/releases/download/v1.1.2/ca-control-plane-1.1.2.tar.gz) cp "$R/ca-control-plane-1.1.2.tar.gz" "\$out" ;;
  */starwalk-ca/releases/download/v1.1.2/SHA256SUMS) cp "$R/SHA256SUMS.old" "\$out" ;;
  */download/v1.1.2/SHA256SUMS.sigstore.json|*/download/v1.9.9/SHA256SUMS.sigstore.json) echo '{}' > "\$out" ;;
  */download/v1.9.9/starwalk-ca-1.9.9.tar.gz) cp "$R/starwalk-ca-1.9.9.tar.gz" "\$out" ;;
  */download/v1.9.9/SHA256SUMS) cp "$R/SHA256SUMS" "\$out" ;;
  *) exit 22 ;;
esac
CURL
  printf '#!/bin/bash\necho "$*" >> "%s/cosign.log"\n' "$BATS_TEST_TMPDIR" > "$BATS_TEST_TMPDIR/bin/cosign"
  chmod +x "$BATS_TEST_TMPDIR/bin/cosign"
  run bash "$G" 1.1.2
  [ "$status" -eq 0 ]; [[ "$output" == *OLD-INSTALLER-RAN* ]]
  grep -qF '(Starwalk-Datacentre/starwalk-ca|Starwalk-Datacentre/CA-Control-Plane)/' "$BATS_TEST_TMPDIR/cosign.log"
  : > "$BATS_TEST_TMPDIR/cosign.log"
  run bash "$G" 1.9.9                                  # from 1.2.0 on: only the new name is accepted
  [ "$status" -eq 0 ]
  grep -qF 'https://github.com/Starwalk-Datacentre/starwalk-ca/' "$BATS_TEST_TMPDIR/cosign.log"
  ! grep -q 'CA-Control-Plane' "$BATS_TEST_TMPDIR/cosign.log"
}

@test "2.0.0 and later: one tarball per architecture, the same rule ca upgrade uses" {
  arch="$(uname -m)"
  mkdir -p "$R/starwalk-ca-2.0.0"
  printf '#!/bin/bash\necho RUST-INSTALLER-RAN\n' > "$R/starwalk-ca-2.0.0/install.sh"
  tar -czf "$R/starwalk-ca-2.0.0-$arch.tar.gz" -C "$R" starwalk-ca-2.0.0
  (cd "$R" && sha256sum "starwalk-ca-2.0.0-$arch.tar.gz" > SHA256SUMS.rust)
  cat > "$BATS_TEST_TMPDIR/bin/curl" <<CURL
#!/bin/bash
out=""; url=""
while (( \$# )); do case "\$1" in -o) out="\$2"; shift ;; -H) shift ;; -*) ;; *) url="\$1" ;; esac; shift; done
case "\$url" in
  */download/v2.0.0/starwalk-ca-2.0.0-$arch.tar.gz) cp "$R/starwalk-ca-2.0.0-$arch.tar.gz" "\$out" ;;
  */download/v2.0.0/SHA256SUMS) cp "$R/SHA256SUMS.rust" "\$out" ;;
  *) exit 22 ;;
esac
CURL
  run bash "$G" 2.0.0
  [ "$status" -eq 0 ]; [[ "$output" == *RUST-INSTALLER-RAN* ]]
}

@test "2.0.0 and later, no release for this architecture: refused before any download" {
  run env -u PATH PATH="$BATS_TEST_TMPDIR/bin:$PATH" bash -c '
    uname() { echo riscv64; }
    export -f uname
    exec bash "'"$G"'" 2.0.0
  '
  [ "$status" -ne 0 ]; [[ "$output" == *"No Starwalk CA 2.0 release for architecture 'riscv64'"* ]]
}

@test "CA_REQUIRE_SIGNATURE=1 without cosign: refused before anything runs; with cosign the signature is checked" {
  # the plain, unsigned path still works without the setting (see the first test)
  if command -v cosign >/dev/null; then skip "cosign is installed on this machine"; fi
  CA_REQUIRE_SIGNATURE=1 run bash "$G" 1.9.9
  [ "$status" -ne 0 ]; [[ "$output" == *"CA_REQUIRE_SIGNATURE=1 but cosign is not installed"* && "$output" != *INSTALLER-RAN* ]]
  # with a (fake, accepting) cosign the same setting installs, after checking the signature
  cat > "$BATS_TEST_TMPDIR/bin/curl" <<CURL
#!/bin/bash
out=""; url=""
while (( \$# )); do case "\$1" in -o) out="\$2"; shift ;; -H) shift ;; -*) ;; *) url="\$1" ;; esac; shift; done
case "\$url" in
  */download/v1.9.9/SHA256SUMS.sigstore.json) echo '{}' > "\$out" ;;
  */download/v1.9.9/starwalk-ca-1.9.9.tar.gz) cp "$R/starwalk-ca-1.9.9.tar.gz" "\$out" ;;
  */download/v1.9.9/SHA256SUMS) cp "$R/SHA256SUMS" "\$out" ;;
  *) exit 22 ;;
esac
CURL
  printf '#!/bin/bash\necho "$*" >> "%s/cosign.log"\n' "$BATS_TEST_TMPDIR" > "$BATS_TEST_TMPDIR/bin/cosign"
  chmod +x "$BATS_TEST_TMPDIR/bin/cosign"
  CA_REQUIRE_SIGNATURE=1 run bash "$G" 1.9.9
  [ "$status" -eq 0 ]; [[ "$output" == *"Signature verified"* && "$output" == *INSTALLER-RAN* ]]
  grep -q 'verify-blob' "$BATS_TEST_TMPDIR/cosign.log"
}
