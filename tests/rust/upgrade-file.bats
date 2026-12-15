#!/usr/bin/env bats
# tests/rust/upgrade-file.bats — `ca upgrade --file`: a local tarball instead of a download, for a
# tarball install. (tests/unit/update.bats only exercises --file on a package install, where it is
# refused; the lab suite runs the whole upgrade and rollback on a real control plane.)
#
#   CA_BIN=<ca built with --features test-backend> bats tests/rust/upgrade-file.bats

load ../unit/helpers

setup() {
  [[ -n "${CA_BIN:-}" && -x "${CA_BIN:-}" ]] || { echo "set CA_BIN to a test build of the Rust ca" >&2; return 1; }
  setup_ca_home
  CUR="$("$CA_BIN" version | sed 's/^ca v//')"
  P="$BATS_TEST_TMPDIR/opt/starwalk-ca"
  mkdir -p "$P/releases/$CUR"
  cp "$CA_BIN" "$P/releases/$CUR/ca"
  ln -s "releases/$CUR" "$P/current"
  export CA_PREFIX="$P" CA_OLD_PREFIX="$BATS_TEST_TMPDIR/opt/ca-control-plane"
  export CA_SNAPSHOT_DIR="$BATS_TEST_TMPDIR/snapshots"

  # a release tarball to install from, with its own SHA256SUMS, sitting outside $P
  REL="$BATS_TEST_TMPDIR/rel"
  mkdir -p "$REL/starwalk-ca-9.9.9/lib"
  printf 'CA_VERSION="9.9.9"\n' > "$REL/starwalk-ca-9.9.9/lib/core.sh"
  printf '#!/bin/bash\ntouch "%s/installed-9.9.9"\n' "$BATS_TEST_TMPDIR" > "$REL/starwalk-ca-9.9.9/install.sh"
  # a 2.x release carries its compiled ca, which the Rust port checks runs on this machine
  # before installing anything (the Bash ca does not look at it)
  cp "$CA_BIN" "$REL/starwalk-ca-9.9.9/ca"
  tar -czf "$REL/starwalk-ca-9.9.9.tar.gz" -C "$REL" starwalk-ca-9.9.9
  # not alongside the tarball: both bash and the Rust port auto-pick up a sibling
  # SHA256SUMS, which would mask the "no --sha256/--checksums given" refusal test below
  mkdir -p "$REL/sums"
  (cd "$REL" && sha256sum starwalk-ca-9.9.9.tar.gz) > "$REL/sums/SHA256SUMS"
}

norm() {
  sed -E "s#$BATS_TEST_TMPDIR#<TMP>#g; s/[0-9]{8}T[0-9]{6}Z/<TS>/g"
}

@test "upgrade --file without --sha256 or --checksums is refused (no SHA256SUMS beside it)" {
  run env CA_CODE_DIR="$P/releases/$CUR" "$CA_BIN" upgrade --file "$REL/starwalk-ca-9.9.9.tar.gz" --yes
  [ "$status" -eq 64 ]; [[ "$output" == *"Give --sha256 or --checksums"* ]]
}

@test "upgrade --file --sha256 <wrong>: refused with a checksum mismatch, nothing installed" {
  run env CA_CODE_DIR="$P/releases/$CUR" "$CA_BIN" upgrade --file "$REL/starwalk-ca-9.9.9.tar.gz" --sha256 0000000000000000000000000000000000000000000000000000000000000 --yes
  [ "$status" -ne 0 ]; [[ "$output" == *"Checksum mismatch"* ]]
  [ ! -e "$BATS_TEST_TMPDIR/installed-9.9.9" ]
}

@test "upgrade --file --checksums <SHA256SUMS>: verified and installed from the local tarball" {
  run env CA_CODE_DIR="$P/releases/$CUR" "$CA_BIN" upgrade --file "$REL/starwalk-ca-9.9.9.tar.gz" --checksums "$REL/sums/SHA256SUMS" --yes
  [ "$status" -eq 0 ]; [[ "$output" == *"Upgraded $CUR → 9.9.9"* ]]
  [ -e "$BATS_TEST_TMPDIR/installed-9.9.9" ]
}
