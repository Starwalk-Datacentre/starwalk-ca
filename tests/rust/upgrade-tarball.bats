#!/usr/bin/env bats
# tests/rust/upgrade-tarball.bats — `ca update` / `ca upgrade` on a tarball install
# (/opt/starwalk-ca/releases/<version>), against releases shaped the way release-build.yml
# publishes them: starwalk-ca-<v>-<arch>.tar.gz holding starwalk-ca-<v>/ with the compiled ca,
# install.sh and lib/core.sh (its CA_VERSION line names the release), listed in SHA256SUMS.
# tests/unit/update.bats serves 1.2.x's single tarball, so it cannot speak for 2.x here (see
# tests/rust/bats-with-rust.sh). Fake GitHub (curl); each release's install.sh is a stand-in
# that copies the release and flips current/previous the way the real one does
# (tests/rust/install-release.sh runs the real one, upgrade and rollback included).
#
#   CA_BIN=<ca built with --features test-backend> bats tests/rust/upgrade-tarball.bats

load ../unit/helpers

setup() {
  [[ -n "${CA_BIN:-}" && -x "${CA_BIN:-}" ]] || { echo "set CA_BIN to a test build of the Rust ca" >&2; return 1; }
  setup_ca_home
  ARCH="$(uname -m)"
  case "$ARCH" in
    x86_64) OTHER=aarch64 OTHER_MACHINE='\xb7\x00' ;;
    aarch64) OTHER=x86_64 OTHER_MACHINE='\x3e\x00' ;;
    *) skip "no release for $ARCH" ;;
  esac
  CUR="$("$CA_BIN" version | sed 's/^ca v//')"
  B="$BATS_TEST_TMPDIR/bin" R="$BATS_TEST_TMPDIR/rel" L="$BATS_TEST_TMPDIR/log"
  P="$BATS_TEST_TMPDIR/opt/starwalk-ca"
  mkdir -p "$B" "$R" "$L"
  export CA_PREFIX="$P" CA_SNAPSHOT_DIR="$BATS_TEST_TMPDIR/snapshots" LATEST=9.9.9 L

  # the installed release: a real copy of the ca under test (it must see itself as this
  # release, so a file, not a link), and the stand-in installer `--rollback` runs
  mkdir -p "$P/releases/$CUR/lib"
  cp "$CA_BIN" "$P/releases/$CUR/ca"
  stand_in_installer "$P/releases/$CUR" "$CUR"
  ln -s "releases/$CUR" "$P/current"
  release 9.9.9

  cat > "$B/curl" <<CURL
#!/bin/bash
echo "\$*" >> "$L/curl"
out="" url="" w=""
while (( \$# )); do case "\$1" in -o) out="\$2"; shift ;; -w) w="\$2"; shift ;; --max-time|-H) shift ;; -*) ;; *) url="\$1" ;; esac; shift; done
case "\$url" in
  https://github.com/*/releases/latest)
    [[ -n "\$w" ]] && echo "https://github.com/Starwalk-Datacentre/starwalk-ca/releases/tag/v\$LATEST"; exit 0 ;;
  https://api.github.com/*/releases/latest) echo "{\"tag_name\": \"v\$LATEST\"}" ;;
  */releases/download/*)
    rest="\${url#*/releases/download/}"; f="$R/\${rest%%/*}/\${rest#*/}"
    [[ -f "\$f" ]] || exit 22
    if [[ -n "\$out" ]]; then cp "\$f" "\$out"; else cat "\$f"; fi ;;
  *) exit 22 ;;
esac
CURL
  chmod +x "$B/curl"
  # cosign: the real one needs the network and a real signature. This one records what it was
  # asked and says yes, unless $L/cosign-fails exists. COSIGN_IS is its version, COSIGN_OPTION what
  # its help gives for --new-bundle-format
  cat > "$B/cosign" <<COSIGN
#!/bin/bash
case "\$*" in
  version) echo "GitVersion:    \${COSIGN_IS:-v3.1.6}"; exit 0 ;;
  "verify-blob --help") echo "    --new-bundle-format=\${COSIGN_OPTION:-}:"; exit 0 ;;
esac
echo "\$*" >> "$L/cosign"
[[ ! -e "$L/cosign-fails" ]]
COSIGN
  chmod +x "$B/cosign"
  export PATH="$B:$PATH"
}

# stand_in_installer <release dir> <version> — what install.sh does to /opt/starwalk-ca:
# copy the release in (unless it is already there), keep the old `current` as `previous`,
# point `current` at it
stand_in_installer() {
  printf 'CA_VERSION="%s"\n' "$2" > "$1/lib/core.sh"
  cat > "$1/install.sh" <<'INSTALL'
#!/bin/bash
set -euo pipefail
src="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
v="$(sed -n 's/^CA_VERSION="\(.*\)"$/\1/p' "$src/lib/core.sh")"
mkdir -p "$CA_PREFIX/releases"
if [[ "$src" != "$CA_PREFIX/releases/$v" ]]; then rm -rf "$CA_PREFIX/releases/$v"; cp -R "$src" "$CA_PREFIX/releases/$v"; fi
prev="$(readlink "$CA_PREFIX/current" 2>/dev/null || true)"
if [[ -n "$prev" && "$prev" != "releases/$v" ]]; then ln -sfn "$prev" "$CA_PREFIX/previous"; fi
ln -sfn "releases/$v" "$CA_PREFIX/current"
echo "$v $*" >> "$L/installed"
INSTALL
  chmod 755 "$1/install.sh"
}

# release <version> [arch] [ca binary] — starwalk-ca-<v>-<arch>.tar.gz and SHA256SUMS under
# $R/v<version>, as release-build.yml names and lays them out
release() {
  local v="$1" a="${2:-$ARCH}" bin="${3:-$CA_BIN}" d="$R/v$1"
  rm -rf "$d"; mkdir -p "$d/starwalk-ca-$v/lib"
  cp "$bin" "$d/starwalk-ca-$v/ca"
  stand_in_installer "$d/starwalk-ca-$v" "$v"
  tar -czf "$d/starwalk-ca-$v-$a.tar.gz" -C "$d" "starwalk-ca-$v"
  rm -rf "${d:?}/starwalk-ca-$v"
  (cd "$d" && sha256sum ./*.tar.gz | sed 's#  \./#  #' > SHA256SUMS)
  echo '{}' > "$d/SHA256SUMS.sigstore.json"          # what cosign is asked to check
}

# a ca binary that says it is for the other architecture (ELF e_machine, bytes 18 and 19)
other_arch_ca() {
  cp "$CA_BIN" "$BATS_TEST_TMPDIR/ca-other"
  printf "$OTHER_MACHINE" | dd of="$BATS_TEST_TMPDIR/ca-other" bs=1 seek=18 conv=notrunc status=none
  echo "$BATS_TEST_TMPDIR/ca-other"
}

@test "update fetches this machine's tarball, verifies it and installs it; current and previous move" {
  run "$P/current/ca" update --check --json
  [ "$status" -eq 0 ]; [ "$(jq -r .install <<< "$output")" = tarball ]
  run "$P/current/ca" update --yes
  [ "$status" -eq 0 ]
  [[ "$output" == *"Newest release: 9.9.9"* && "$output" == *"Checksum verified"* ]]
  [[ "$output" == *"Upgraded $CUR → 9.9.9 (rollback: sudo ca upgrade --rollback)"* ]]
  grep -q "/releases/download/v9.9.9/starwalk-ca-9.9.9-$ARCH.tar.gz" "$L/curl"
  # a connection that does not open is dropped and tried again, not waited on for minutes
  [ -z "$(grep -v -e '--connect-timeout 10' "$L/curl")" ]
  [ -z "$(grep 'releases/download' "$L/curl" | grep -v -e '--retry 3')" ]
  [ "$(cat "$L/installed")" = "9.9.9 --no-deps" ]
  [ "$(readlink "$P/current")" = releases/9.9.9 ] && [ "$(readlink "$P/previous")" = "releases/$CUR" ]
  ls "$CA_SNAPSHOT_DIR"/pre-upgrade-"$CUR"-to-9.9.9-*.tar
  # the newest release is installed now: nothing to do
  run "$P/current/ca" upgrade 9.9.9 --yes
  [ "$status" -eq 0 ]; [[ "$output" == *"Already on 9.9.9"* ]]
  [ "$(wc -l < "$L/installed")" -eq 1 ]
}

@test "--rollback runs the previous release's own installer and swaps current and previous back" {
  run "$P/current/ca" upgrade 9.9.9 --yes
  [ "$status" -eq 0 ]
  run "$P/current/ca" upgrade --list
  [ "$status" -eq 0 ]; [[ "$output" == *"9.9.9 (current)"* && "$output" == *"$CUR (previous)"* ]]
  run "$P/current/ca" upgrade --rollback --yes
  [ "$status" -eq 0 ]; [[ "$output" == *"Rolled back to $CUR"* ]]
  [ "$(readlink "$P/current")" = "releases/$CUR" ] && [ "$(readlink "$P/previous")" = releases/9.9.9 ]
  [ "$(tail -1 "$L/installed")" = "$CUR --no-deps" ]
}

@test "upgrade --dry-run downloads and verifies, and installs nothing" {
  run "$P/current/ca" upgrade 9.9.9 --dry-run --yes
  [ "$status" -eq 0 ]; [[ "$output" == *"Upgrade: $CUR → 9.9.9"* && "$output" == *"[dry-run] verified, nothing installed"* ]]
  [ ! -e "$L/installed" ] && [ ! -d "$CA_SNAPSHOT_DIR" ]
  [ "$(readlink "$P/current")" = "releases/$CUR" ]
}

@test "a tampered tarball is refused before anything is installed" {
  sed -i 's/^[0-9a-f]\{4\}/0000/' "$R/v9.9.9/SHA256SUMS"
  run "$P/current/ca" upgrade 9.9.9 --yes
  [ "$status" -ne 0 ]; [[ "$output" == *"Checksum mismatch"* ]]
  [ ! -e "$L/installed" ]; [ "$(readlink "$P/current")" = "releases/$CUR" ]
}

@test "a release with no tarball for this machine is refused, never installed" {
  release 9.9.9 "$OTHER"
  run "$P/current/ca" upgrade 9.9.9 --yes
  [ "$status" -ne 0 ]; [[ "$output" == *"Download failed"*"starwalk-ca-9.9.9-$ARCH.tar.gz"* ]]
  [ ! -e "$L/installed" ]
}

@test "a tarball whose ca is built for another architecture is refused, never installed" {
  # downloaded under this machine's name, but holding the other architecture's binary
  release 9.9.9 "$ARCH" "$(other_arch_ca)"
  run "$P/current/ca" upgrade 9.9.9 --yes
  [ "$status" -eq 1 ]; [[ "$output" == *"does not run on this machine ($ARCH)"* ]]
  # the same from a local file
  run "$P/current/ca" upgrade --file "$R/v9.9.9/starwalk-ca-9.9.9-$ARCH.tar.gz" --checksums "$R/v9.9.9/SHA256SUMS" --yes
  [ "$status" -eq 1 ]; [[ "$output" == *"does not run on this machine ($ARCH)"* ]]
  [ ! -e "$L/installed" ]; [ "$(readlink "$P/current")" = "releases/$CUR" ]
}

@test "releases before 2.0.0 are refused: by version before any download, and by --file" {
  run "$P/current/ca" upgrade 1.2.2 --yes
  [ "$status" -eq 3 ]; [[ "$output" == *"1.2.2 is older than 2.0.0: ca upgrade installs 2.0.0 and later"* ]]
  ! grep -q releases/download "$L/curl" 2>/dev/null
  # a 1.x tarball given as a file: its lib/core.sh names it
  release 1.2.2
  run "$P/current/ca" upgrade --file "$R/v1.2.2/starwalk-ca-1.2.2-$ARCH.tar.gz" --checksums "$R/v1.2.2/SHA256SUMS" --yes
  [ "$status" -eq 3 ]; [[ "$output" == *"1.2.2 is older than 2.0.0"* ]]
  [ ! -e "$L/installed" ]; [ "$(readlink "$P/current")" = "releases/$CUR" ]
}

@test "the release's signature is checked with cosign, against the release workflow; a signature that does not verify refuses it" {
  run "$P/current/ca" upgrade 9.9.9 --yes
  [ "$status" -eq 0 ]; [[ "$output" == *"Release signature verified"* ]]
  grep -q 'verify-blob' "$L/cosign"
  grep -qF 'release\.yml@refs/tags/v' "$L/cosign"
  grep -q 'token.actions.githubusercontent.com' "$L/cosign"
  rm -f "$L/installed"; touch "$L/cosign-fails"
  run "$P/current/ca" upgrade 9.9.9 --yes --force
  [ "$status" -ne 0 ]; [[ "$output" == *"signature does not verify"* ]]
  [ ! -e "$L/installed" ]
}

@test "a cosign that a swapped signature file can fool is refused, with --allow-unsigned too; 2.4 to 2.6.4 reads only the newer format" {
  local v
  for v in v2.3.0: v3.0.6:true v3.1.2: v3.1.2:false devel:true; do
    COSIGN_IS="${v%%:*}" COSIGN_OPTION="${v#*:}" run "$P/current/ca" upgrade 9.9.9 --yes
    echo "$v: $output"
    [ "$status" -eq 3 ]; [[ "$output" == *"can be fooled by a swapped signature file"* && "$output" == *"3.1.3 or later"* ]]
    [[ "$v" != devel* || "$output" == *"gives no version number, and some versions can be fooled"* ]]
  done
  COSIGN_IS=v3.1.2 run "$P/current/ca" upgrade 9.9.9 --yes --allow-unsigned
  [ "$status" -eq 3 ]
  [ ! -e "$L/cosign" ]; [ ! -e "$L/installed" ]; [ ! -d "$CA_SNAPSHOT_DIR" ]
  COSIGN_IS=devel COSIGN_OPTION=false run "$P/current/ca" upgrade 9.9.9 --yes      # Debian's 2.5.0
  [ "$status" -eq 0 ]; [[ "$output" == *"Release signature verified"* ]]
  grep -q '^verify-blob --new-bundle-format --bundle ' "$L/cosign"
  rm -f "$L/cosign"
  COSIGN_IS=v2.6.5 COSIGN_OPTION=false run "$P/current/ca" upgrade 9.9.9 --yes --force
  [ "$status" -eq 0 ]
  grep -q '^verify-blob --bundle ' "$L/cosign"
}

@test "without cosign a release is refused before anything is installed; --allow-unsigned installs it on the checksum alone, with a warning" {
  rm -f "$B/cosign"
  if command -v cosign >/dev/null; then skip "cosign is installed on this machine"; fi
  run "$P/current/ca" upgrade 9.9.9 --yes
  [ "$status" -eq 3 ]; [[ "$output" == *"cannot be verified"* && "$output" == *"--allow-unsigned"* ]]
  [ ! -e "$L/installed" ] && [ ! -d "$CA_SNAPSHOT_DIR" ]
  run "$P/current/ca" upgrade 9.9.9 --yes --allow-unsigned
  [ "$status" -eq 0 ]; [[ "$output" == *"--allow-unsigned was given"* ]]
  [ "$(cat "$L/installed")" = "9.9.9 --no-deps" ]
  # the newest release (ca update) takes the same path
  rm -f "$L/installed"
  run "$P/current/ca" update --yes --force
  [ "$status" -eq 3 ]; [[ "$output" == *"cannot be verified"* ]]
  [ ! -e "$L/installed" ]
}
