#!/usr/bin/env bats
# packaging/get.sh — with and without a token (a private repository), against a fake curl.
# Releases are shaped the way release-build.yml publishes them: starwalk-ca-<v>-<arch>.tar.gz.

setup() {
  REPO_ROOT="$(cd "$BATS_TEST_DIRNAME/../.." && pwd)"
  G="$REPO_ROOT/packaging/get.sh"
  A="$(uname -m)"
  case "$A" in x86_64|aarch64) ;; *) skip "no release for $A" ;; esac
  T="starwalk-ca-2.9.9-$A.tar.gz"
  R="$BATS_TEST_TMPDIR/rel"; mkdir -p "$R/starwalk-ca-2.9.9" "$BATS_TEST_TMPDIR/bin"
  printf '#!/bin/bash\necho INSTALLER-RAN\n' > "$R/starwalk-ca-2.9.9/install.sh"
  tar -czf "$R/$T" -C "$R" starwalk-ca-2.9.9
  (cd "$R" && sha256sum "$T" > SHA256SUMS)
  # the API: release JSON with asset ids; assets only when asked as octet-stream with the token
  cat > "$R/release.json" <<'J'
{"tag_name":"v2.9.9","assets":[{"name":"TARBALL","id":11},{"name":"SHA256SUMS","id":12}]}
J
  sed -i.bak "s/TARBALL/$T/" "$R/release.json" && rm -f "$R/release.json.bak"
  cat > "$BATS_TEST_TMPDIR/bin/curl" <<CURL
#!/bin/bash
echo "\$*" >> "$BATS_TEST_TMPDIR/curl.log"
out=""; url=""; auth=""; acc=""
while (( \$# )); do case "\$1" in -o) out="\$2"; shift ;; -H) case "\$2" in Authorization*) auth=1 ;; Accept:*octet*) acc=1 ;; esac; shift ;; -*) ;; *) url="\$1" ;; esac; shift; done
put() { if [[ -n "\$out" ]]; then cp "\$1" "\$out"; else cat "\$1"; fi; }
case "\$url" in
  */releases/latest|*/releases/tags/v2.9.9) [[ -n "\$auth" || -z "\${NEED_TOKEN:-}" ]] || exit 22; put "$R/release.json" ;;
  */releases/assets/11) [[ -n "\$auth" && -n "\$acc" ]] || exit 22; put "$R/$T" ;;
  */releases/assets/12) [[ -n "\$auth" && -n "\$acc" ]] || exit 22; put "$R/SHA256SUMS" ;;
  */download/v2.9.9/$T) [[ -z "\${NEED_TOKEN:-}" ]] || exit 22; put "$R/$T" ;;
  */download/v2.9.9/SHA256SUMS) [[ -z "\${NEED_TOKEN:-}" ]] || exit 22; put "$R/SHA256SUMS" ;;
  *) exit 22 ;;
esac
CURL
  chmod +x "$BATS_TEST_TMPDIR/bin/curl"
  export PATH="$BATS_TEST_TMPDIR/bin:$PATH" CA_GET_NOROOT=1
  unset GITHUB_TOKEN GH_TOKEN   # never from the environment this bats run itself has
}

@test "public repository: plain downloads, checksum verified, installer runs" {
  run bash "$G" 2.9.9
  [ "$status" -eq 0 ]; [[ "$output" == *"Verifying the download  checksum only"* && "$output" == *INSTALLER-RAN* ]]
  ! grep -q 'releases/assets' "$BATS_TEST_TMPDIR/curl.log"
}

@test "every curl call has a connect timeout and retries, so a GitHub address that does not answer cannot hold it for minutes" {
  run bash "$G"                                         # no version: the API call, then both downloads
  [ "$status" -eq 0 ]; [[ "$output" == *INSTALLER-RAN* ]]
  [ "$(wc -l < "$BATS_TEST_TMPDIR/curl.log")" -ge 3 ]
  [ -z "$(grep -v -e '--connect-timeout 10' "$BATS_TEST_TMPDIR/curl.log")" ]
  [ -z "$(grep -v -e '--retry 3' "$BATS_TEST_TMPDIR/curl.log")" ]
  [ -z "$(grep -v -e '--speed-time 60' "$BATS_TEST_TMPDIR/curl.log")" ]
}

@test "GitHub unreachable: get.sh says so and where to look, instead of stopping without a word" {
  cat > "$BATS_TEST_TMPDIR/bin/curl" <<'CURL'
#!/bin/bash
echo "curl: (28) Connection timed out after 10001 milliseconds" >&2
exit 28
CURL
  run bash "$G"                                         # the latest release cannot be found
  [ "$status" -ne 0 ]; [[ "$output" == *"Could not reach api.github.com to find the latest release"* && "$output" == *"#if-a-download-hangs"* ]]
  run bash "$G" 2.9.9                                   # the download times out
  [ "$status" -ne 0 ]; [[ "$output" == *"Could not download $T"* && "$output" == *"#if-a-download-hangs"* && "$output" != *INSTALLER-RAN* ]]
}

@test "node/get.sh gives its downloads the same limits" {
  if command -v cosign >/dev/null; then skip "cosign is installed on this machine"; fi
  cat > "$BATS_TEST_TMPDIR/bin/curl" <<CURL
#!/bin/bash
echo "\$*" >> "$BATS_TEST_TMPDIR/curl.log"
out=""
while (( \$# )); do case "\$1" in -o) out="\$2"; shift ;; esac; shift; done
printf '#!/bin/bash\necho NODE-INSTALLER-RAN\n' > "\$out"
CURL
  run bash "$REPO_ROOT/node/get.sh"
  [ "$status" -eq 0 ]; [[ "$output" == *NODE-INSTALLER-RAN* ]]
  [ -s "$BATS_TEST_TMPDIR/curl.log" ]
  [ -z "$(grep -v -e '--connect-timeout 10' "$BATS_TEST_TMPDIR/curl.log")" ]
  [ -z "$(grep -v -e '--retry 3' "$BATS_TEST_TMPDIR/curl.log")" ]
}

@test "private repository: with a token the assets come through the API; the latest release is found too" {
  command -v jq >/dev/null
  export NEED_TOKEN=1
  run bash "$G" 2.9.9
  [ "$status" -ne 0 ]                                  # no token: refused
  GITHUB_TOKEN=secret-token run bash "$G"              # latest
  [ "$status" -eq 0 ]; [[ "$output" == *"v2.9.9"* && "$output" == *INSTALLER-RAN* ]]
  [[ "$output" != *secret-token* ]]
  GH_TOKEN=secret-token run bash "$G" v2.9.9
  [ "$status" -eq 0 ]
}

@test "a tampered tarball is refused before anything runs" {
  echo "0000000000000000000000000000000000000000000000000000000000000000  $T" > "$R/SHA256SUMS"
  run bash "$G" 2.9.9
  [ "$status" -ne 0 ]; [[ "$output" == *"Checksum mismatch"* && "$output" != *INSTALLER-RAN* ]]
}

@test "releases before 2.0.0 are refused before any download" {
  run bash "$G" 1.2.2
  [ "$status" -ne 0 ]; [[ "$output" == *"1.2.2 is older than 2.0.0: get.sh installs 2.0.0 and later"* ]]
  [ ! -e "$BATS_TEST_TMPDIR/curl.log" ]
}

@test "the signature is checked against this repository's release workflow" {
  cat > "$BATS_TEST_TMPDIR/bin/curl" <<CURL
#!/bin/bash
out=""; url=""
while (( \$# )); do case "\$1" in -o) out="\$2"; shift ;; -H) shift ;; -*) ;; *) url="\$1" ;; esac; shift; done
case "\$url" in
  */download/v2.9.9/SHA256SUMS.sigstore.json) echo '{}' > "\$out" ;;
  */download/v2.9.9/$T) cp "$R/$T" "\$out" ;;
  */download/v2.9.9/SHA256SUMS) cp "$R/SHA256SUMS" "\$out" ;;
  *) exit 22 ;;
esac
CURL
  printf '#!/bin/bash\necho "$*" >> "%s/cosign.log"\n' "$BATS_TEST_TMPDIR" > "$BATS_TEST_TMPDIR/bin/cosign"
  chmod +x "$BATS_TEST_TMPDIR/bin/cosign"
  run bash "$G" 2.9.9
  [ "$status" -eq 0 ]; [[ "$output" == *"Verifying the download  checksum and sigstore signature"* && "$output" == *INSTALLER-RAN* ]]
  grep -qF '^https://github.com/Starwalk-Datacentre/starwalk-ca/\.github/workflows/release\.yml@refs/tags/v' "$BATS_TEST_TMPDIR/cosign.log"
}

@test "no release for this architecture: refused before any download" {
  run env -u PATH PATH="$BATS_TEST_TMPDIR/bin:$PATH" bash -c '
    uname() { echo riscv64; }
    export -f uname
    exec bash "'"$G"'" 2.9.9
  '
  [ "$status" -ne 0 ]; [[ "$output" == *"No StarWalk CA release for architecture 'riscv64'"* ]]
  [ ! -e "$BATS_TEST_TMPDIR/curl.log" ]
}

@test "CA_REQUIRE_SIGNATURE=1 without cosign: refused before anything runs; with cosign the signature is checked" {
  # the plain, unsigned path still works without the setting (see the first test)
  if command -v cosign >/dev/null; then skip "cosign is installed on this machine"; fi
  CA_REQUIRE_SIGNATURE=1 run bash "$G" 2.9.9
  [ "$status" -ne 0 ]; [[ "$output" == *"CA_REQUIRE_SIGNATURE=1 but cosign is not installed"* && "$output" != *INSTALLER-RAN* ]]
  # with a (fake, accepting) cosign the same setting installs, after checking the signature
  cat > "$BATS_TEST_TMPDIR/bin/curl" <<CURL
#!/bin/bash
out=""; url=""
while (( \$# )); do case "\$1" in -o) out="\$2"; shift ;; -H) shift ;; -*) ;; *) url="\$1" ;; esac; shift; done
case "\$url" in
  */download/v2.9.9/SHA256SUMS.sigstore.json) echo '{}' > "\$out" ;;
  */download/v2.9.9/$T) cp "$R/$T" "\$out" ;;
  */download/v2.9.9/SHA256SUMS) cp "$R/SHA256SUMS" "\$out" ;;
  *) exit 22 ;;
esac
CURL
  printf '#!/bin/bash\necho "$*" >> "%s/cosign.log"\n' "$BATS_TEST_TMPDIR" > "$BATS_TEST_TMPDIR/bin/cosign"
  chmod +x "$BATS_TEST_TMPDIR/bin/cosign"
  CA_REQUIRE_SIGNATURE=1 run bash "$G" 2.9.9
  [ "$status" -eq 0 ]; [[ "$output" == *"Verifying the download  checksum and sigstore signature"* && "$output" == *INSTALLER-RAN* ]]
  grep -q 'verify-blob' "$BATS_TEST_TMPDIR/cosign.log"
}
