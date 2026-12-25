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
  # the API: release JSON with asset ids; assets only when asked as octet-stream with the token.
  # github.com: releases/latest ends at the newest release's page (REDIRECT: somewhere else, or
  # "fail"). API_LIMIT: the API refuses callers without a token, as it does after 60 calls an hour.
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
  https://github.com/*/releases/latest)
    [[ -z "\${NEED_TOKEN:-}" && "\${REDIRECT:-}" != fail ]] || exit 22
    printf '%s' "\${REDIRECT:-https://github.com/Starwalk-Datacentre/starwalk-ca/releases/tag/v2.9.9}" ;;
  */releases/latest|*/releases/tags/v2.9.9) [[ -n "\$auth" || -z "\${NEED_TOKEN:-}\${API_LIMIT:-}" ]] || exit 22; put "$R/release.json" ;;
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

# fake_cosign <version> [false|true]: a cosign that calls itself that, says yes to every signature and
# records what it was asked. The second argument is what its help gives for --new-bundle-format; without
# it the help only mentions the option, as 2.3 and 3.1 do.
fake_cosign() {
  cat > "$BATS_TEST_TMPDIR/bin/cosign" <<COSIGN
#!/bin/bash
case "\$*" in
  version) printf 'cosign: A tool\n\nGitVersion:    %s\nGitCommit:     0\n' '$1' ;;
  "verify-blob --help")
    [[ -z '${2:-}' ]] || printf '    --new-bundle-format=%s:\n\toutput bundle in new format\n' '${2:-}'
    printf "    --trusted-root='':\n\tRequires --new-bundle-format to be set.\n" ;;
  *) echo "\$*" >> "$BATS_TEST_TMPDIR/cosign.log" ;;
esac
COSIGN
  chmod +x "$BATS_TEST_TMPDIR/bin/cosign"
}

# signed_release: the release of the setup with a signature file, and a node installer with one
signed_release() {
  cat > "$BATS_TEST_TMPDIR/bin/curl" <<CURL
#!/bin/bash
out=""; url=""
while (( \$# )); do case "\$1" in -o) out="\$2"; shift ;; -H|--connect-timeout|--retry|--retry-delay|--speed-limit|--speed-time) shift ;; -*) ;; *) url="\$1" ;; esac; shift; done
case "\$url" in
  */download/v2.9.9/*.sigstore.json) echo '{}' > "\$out" ;;
  */download/v2.9.9/$T) cp "$R/$T" "\$out" ;;
  */download/v2.9.9/SHA256SUMS) cp "$R/SHA256SUMS" "\$out" ;;
  */download/v2.9.9/node-install.sh) printf '#!/bin/bash\necho INSTALLER-RAN\n' > "\$out" ;;
  *) exit 22 ;;
esac
CURL
}

@test "public repository: plain downloads, checksum verified, installer runs" {
  run bash "$G" 2.9.9
  [ "$status" -eq 0 ]; [[ "$output" == *"Verifying the download  checksum only"* && "$output" == *INSTALLER-RAN* ]]
  ! grep -q 'releases/assets' "$BATS_TEST_TMPDIR/curl.log"
}

@test "every curl call has a connect timeout and retries, so a GitHub address that does not answer cannot hold it for minutes" {
  run bash "$G"                                         # no version: the release page, then both downloads
  [ "$status" -eq 0 ]; [[ "$output" == *INSTALLER-RAN* ]]
  [ "$(wc -l < "$BATS_TEST_TMPDIR/curl.log")" -ge 3 ]
  [ -z "$(grep -v -e '--connect-timeout 10' "$BATS_TEST_TMPDIR/curl.log")" ]
  [ -z "$(grep -v -e '--retry 3' "$BATS_TEST_TMPDIR/curl.log")" ]
  [ -z "$(grep -v -e '--speed-time 60' "$BATS_TEST_TMPDIR/curl.log")" ]
}

@test "the latest release is read from the release page, so a used up API limit does not stop the install" {
  API_LIMIT=1 run bash "$G"
  [ "$status" -eq 0 ]; [[ "$output" == *"Finding the release  v2.9.9 for $A"* && "$output" == *INSTALLER-RAN* ]]
  [ -z "$(grep 'api\.github\.com' "$BATS_TEST_TMPDIR/curl.log")" ]
}

@test "when the release page does not give the latest release, the API is asked" {
  REDIRECT=fail run bash "$G"                           # github.com does not answer
  [ "$status" -eq 0 ]; [[ "$output" == *"v2.9.9 for $A"* && "$output" == *INSTALLER-RAN* ]]
  grep -q 'api\.github\.com/.*/releases/latest' "$BATS_TEST_TMPDIR/curl.log"
  rm "$BATS_TEST_TMPDIR/curl.log"
  REDIRECT=https://github.com/o/r/releases run bash "$G"   # ends at the list of releases, not at one
  [ "$status" -eq 0 ]; [[ "$output" == *INSTALLER-RAN* ]]
  grep -q 'api\.github\.com/.*/releases/latest' "$BATS_TEST_TMPDIR/curl.log"
}

@test "neither the release page nor the API gives it: get.sh says how to name the version, and downloads nothing" {
  REDIRECT=fail API_LIMIT=1 run bash "$G"
  [ "$status" -ne 0 ]; [[ "$output" == *"Name it yourself (sudo bash get.sh X.Y.Z)"* && "$output" != *INSTALLER-RAN* ]]
  [ -z "$(grep '/download/' "$BATS_TEST_TMPDIR/curl.log")" ]
}

@test "a release page whose tag is not a version is refused before any download" {
  REDIRECT=https://github.com/o/r/releases/tag/nightly run bash "$G"
  [ "$status" -ne 0 ]; [[ "$output" == *"Not a version: nightly"* && "$output" != *INSTALLER-RAN* ]]
  [ -z "$(grep '/download/' "$BATS_TEST_TMPDIR/curl.log")" ]
}

@test "GitHub unreachable: get.sh says so and where to look, instead of stopping without a word" {
  cat > "$BATS_TEST_TMPDIR/bin/curl" <<'CURL'
#!/bin/bash
echo "curl: (28) Connection timed out after 10001 milliseconds" >&2
exit 28
CURL
  run bash "$G"                                         # the latest release cannot be found
  [ "$status" -ne 0 ]; [[ "$output" == *"Could not find the latest release on GitHub"* && "$output" == *"#if-a-download-hangs"* ]]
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
  [ -z "$(grep 'https://github\.com/.*/releases/latest' "$BATS_TEST_TMPDIR/curl.log")" ]   # with a token, only the API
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
  fake_cosign v3.1.6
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
  fake_cosign v3.1.6
  CA_REQUIRE_SIGNATURE=1 run bash "$G" 2.9.9
  [ "$status" -eq 0 ]; [[ "$output" == *"Verifying the download  checksum and sigstore signature"* && "$output" == *INSTALLER-RAN* ]]
  grep -q 'verify-blob' "$BATS_TEST_TMPDIR/cosign.log"
}

@test "a cosign that a swapped signature file can fool is refused, by get.sh and by node/get.sh" {
  signed_release
  local g v
  for g in "$G" "$REPO_ROOT/node/get.sh"; do
    # with the option switched off in its help too: 3.0.0 to 3.1.2 fall back to the old format anyway
    for v in v2.3.0: v1.13.6: v3.0.0:true v3.0.6:true v3.1.0: v3.1.2: v3.1.2:false 3.1.2-1: devel: devel:true; do
      rm -f "$BATS_TEST_TMPDIR/cosign.log"
      fake_cosign "${v%%:*}" "${v#*:}"
      CA_GET_NOROOT=1 run bash "$g" 2.9.9
      echo "$g $v: $output"
      [ "$status" -ne 0 ]; [[ "$output" == *"can be fooled by a swapped signature file"* && "$output" != *INSTALLER-RAN* ]]
      [[ "$output" == *"Install 3.1.3 or later"* ]]
      # a package that calls itself devel may have the fix: it is not told that it can be fooled
      case "$v" in
        devel*) [[ "$output" == *"gives no version number, and some versions can be fooled"* ]] ;;
        *) v="${v%%:*}"; [[ "$output" == *"The cosign on this host (${v#v}) can be fooled"* ]] ;;
      esac
      [ ! -e "$BATS_TEST_TMPDIR/cosign.log" ]                        # it was not asked
    done
    printf '#!/bin/bash\nexit 1\n' > "$BATS_TEST_TMPDIR/bin/cosign"   # one that does not even start
    CA_GET_NOROOT=1 run bash "$g" 2.9.9
    [ "$status" -ne 0 ]; [[ "$output" == *"gives no version number, and some versions can be fooled"* && "$output" != *INSTALLER-RAN* ]]
  done
}

@test "cosign 2.4 to 2.6.4 reads only the newer signature format; a fixed one is asked as before" {
  signed_release
  local g v
  for g in "$G" "$REPO_ROOT/node/get.sh"; do
    for v in v2.4.0 2.5.3 v2.6.4 devel; do                            # devel: Debian's 2.5.0, Ubuntu's 2.6.2
      rm -f "$BATS_TEST_TMPDIR/cosign.log"
      fake_cosign "$v" false
      CA_GET_NOROOT=1 run bash "$g" 2.9.9
      echo "$g $v: $output"
      [ "$status" -eq 0 ]; [[ "$output" == *INSTALLER-RAN* ]]
      grep -q '^verify-blob --new-bundle-format --bundle ' "$BATS_TEST_TMPDIR/cosign.log"
    done
    for v in v2.6.5 2.6.6 v2.6.10 v3.1.3 3.1.6-1 v3.1.10 v3.2.0 v4.0.0 v10.1.0; do
      rm -f "$BATS_TEST_TMPDIR/cosign.log"
      fake_cosign "$v"
      CA_GET_NOROOT=1 run bash "$g" 2.9.9
      echo "$g $v: $output"
      [ "$status" -eq 0 ]; [[ "$output" == *INSTALLER-RAN* ]]
      grep -q '^verify-blob --bundle ' "$BATS_TEST_TMPDIR/cosign.log"
    done
  done
}
