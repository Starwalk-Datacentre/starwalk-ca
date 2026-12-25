#!/usr/bin/env bats
# tests/rust/upgrade-package.bats — `ca update` / `ca upgrade` on a package install, against
# releases named the way release-build.yml publishes them: one package per architecture
# (starwalk-ca_<v>_amd64.deb, starwalk-ca-<v>-1.x86_64.rpm, and the arm64 pair).
# tests/unit/update.bats is the 1.2.x suite and only serves 1.2.x's _all/noarch names, so its
# package tests cannot speak for 2.x (see tests/rust/bats-with-rust.sh). Fake GitHub (curl),
# dpkg, apt-get, rpm and dnf: nothing is downloaded or installed for real.
#
#   CA_BIN=<ca built with --features test-backend> bats tests/rust/upgrade-package.bats

load ../unit/helpers

setup() {
  [[ -n "${CA_BIN:-}" && -x "${CA_BIN:-}" ]] || { echo "set CA_BIN to a test build of the Rust ca" >&2; return 1; }
  setup_ca_home
  case "$(uname -m)" in
    x86_64) DEB_ARCH=amd64 RPM_ARCH=x86_64 OTHER_DEB=arm64 OTHER_RPM=aarch64 ;;
    aarch64) DEB_ARCH=arm64 RPM_ARCH=aarch64 OTHER_DEB=amd64 OTHER_RPM=x86_64 ;;
    *) skip "no 2.0 package for $(uname -m)" ;;
  esac
  B="$BATS_TEST_TMPDIR/bin" R="$BATS_TEST_TMPDIR/rel" L="$BATS_TEST_TMPDIR/log"
  mkdir -p "$B" "$R" "$L"
  export CA_SNAPSHOT_DIR="$BATS_TEST_TMPDIR/snapshots" LATEST=9.9.9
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
  # a "package" file holds its name and version on two lines
  cat > "$B/dpkg-query" <<'Q'
#!/bin/bash
[[ "${INSTALLED:-}" == deb ]] && printf installed || exit 1
Q
  cat > "$B/dpkg-deb" <<'Q'
#!/bin/bash
[[ "$3" == Package ]] && sed -n 1p "$2" || sed -n 2p "$2"
Q
  printf '#!/bin/bash\necho "$*" >> "%s/apt"\n' "$L" > "$B/apt-get"
  cat > "$B/rpm" <<'Q'
#!/bin/bash
if [[ "$1" == -q && "$2" == starwalk-ca ]]; then [[ "${INSTALLED:-}" == rpm ]]; exit; fi
[[ "$3" == '%{NAME}' ]] && sed -n 1p "$4" || sed -n 2p "$4"
Q
  printf '#!/bin/bash\necho "$*" >> "%s/dnf"\n' "$L" > "$B/dnf"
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
  chmod +x "$B"/*
  export PATH="$B:$PATH" INSTALLED=deb CA_PACKAGE_DIR="$REPO_ROOT"
}

# release <version> [deb arch] [rpm arch] — its packages and SHA256SUMS under $R/v<version>,
# for this machine's architecture unless named
release() {
  local v="$1" d="$R/v$1" da="${2:-$DEB_ARCH}" rpa="${3:-$RPM_ARCH}"
  rm -rf "$d"; mkdir -p "$d"
  printf 'starwalk-ca\n%s\n' "$v" > "$d/starwalk-ca_${v}_${da}.deb"
  printf 'starwalk-ca\n%s\n' "$v" > "$d/starwalk-ca-$v-1.$rpa.rpm"
  (cd "$d" && sha256sum ./*.deb ./*.rpm | sed 's#  \./#  #' > SHA256SUMS)
  echo '{}' > "$d/SHA256SUMS.sigstore.json"          # what cosign is asked to check
}

@test "a .deb install upgrades to the package built for this machine" {
  run "$CA" update --yes
  [ "$status" -eq 0 ]
  [[ "$output" == *"Checksum verified"* && "$output" == *"→ 9.9.9 (deb package)"* ]]
  grep -q -- "install -y -q --allow-downgrades .*/starwalk-ca_9.9.9_${DEB_ARCH}.deb$" "$L/apt"
}

@test "an .rpm install upgrades to the package built for this machine" {
  INSTALLED=rpm run "$CA" update --yes
  [ "$status" -eq 0 ]; [[ "$output" == *"→ 9.9.9 (rpm package)"* ]]
  grep -q -- "^install -y -q .*/starwalk-ca-9.9.9-1.${RPM_ARCH}.rpm$" "$L/dnf"
}

@test "update --dry-run verifies the package and installs nothing" {
  run "$CA" update --dry-run --yes
  [ "$status" -eq 0 ]; [[ "$output" == *"[dry-run] verified, nothing installed"* ]]
  [ ! -e "$L/apt" ]; [ ! -d "$CA_SNAPSHOT_DIR" ]
}

@test "a tampered or mislabelled package is refused before apt-get runs" {
  echo tampered >> "$R/v9.9.9/starwalk-ca_9.9.9_${DEB_ARCH}.deb"
  run "$CA" update --yes
  [ "$status" -ne 0 ]; [[ "$output" == *"Checksum mismatch"* ]]
  printf 'something-else\n9.9.9\n' > "$R/v9.9.9/starwalk-ca_9.9.9_${DEB_ARCH}.deb"
  (cd "$R/v9.9.9" && sha256sum ./*.deb ./*.rpm | sed 's#  \./#  #' > SHA256SUMS)
  run "$CA" update --yes
  [ "$status" -ne 0 ]; [[ "$output" == *"is not the starwalk-ca package"* ]]
  [ ! -e "$L/apt" ]
}

@test "a release with only another architecture's package is refused, never installed" {
  release 9.9.9 "$OTHER_DEB" "$OTHER_RPM"
  run "$CA" update --yes
  [ "$status" -ne 0 ]; [[ "$output" == *"has no deb package"* ]]
  INSTALLED=rpm run "$CA" update --yes
  [ "$status" -ne 0 ]; [[ "$output" == *"has no rpm package"* ]]
  [ ! -e "$L/apt" ]; [ ! -e "$L/dnf" ]
}

@test "a release before 2.0.0 is refused before any download, on either kind of package" {
  release 1.2.2 all noarch
  run "$CA" upgrade 1.2.2 --yes
  [ "$status" -eq 3 ]; [[ "$output" == *"1.2.2 is older than 2.0.0: ca upgrade installs 2.0.0 and later"* ]]
  INSTALLED=rpm run "$CA" upgrade 1.2.2 --yes
  [ "$status" -eq 3 ]; [[ "$output" == *"1.2.2 is older than 2.0.0"* ]]
  ! grep -q releases/download "$L/curl" 2>/dev/null
  [ ! -e "$L/apt" ]; [ ! -e "$L/dnf" ]
}

@test "a package release is refused without cosign, and installs with --allow-unsigned" {
  rm -f "$B/cosign"
  if command -v cosign >/dev/null; then skip "cosign is installed on this machine"; fi
  run "$CA" update --yes
  [ "$status" -eq 3 ]; [[ "$output" == *"cannot be verified"* ]]
  [ ! -e "$L/apt" ]
  run "$CA" update --yes --allow-unsigned
  [ "$status" -eq 0 ]; [[ "$output" == *"--allow-unsigned was given"* ]]
  [ -e "$L/apt" ]
}
