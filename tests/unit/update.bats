#!/usr/bin/env bats
# ca update (the newest release) and ca upgrade <version> for package installs, against a fake
# GitHub (curl) and fake dpkg / apt-get / rpm / dnf. Nothing is downloaded or installed for real.

load helpers

setup() {
  setup_ca_home
  CUR="$(sed -n 's/^CA_VERSION="\(.*\)"$/\1/p' "$REPO_ROOT/lib/core.sh")"
  B="$BATS_TEST_TMPDIR/bin" R="$BATS_TEST_TMPDIR/rel" L="$BATS_TEST_TMPDIR/log"
  mkdir -p "$B" "$R" "$L"
  export CA_SNAPSHOT_DIR="$BATS_TEST_TMPDIR/snapshots" LATEST=9.9.9
  release 9.9.9
  release "$CUR"

  # GitHub: releases/latest redirects to the newest tag (HEAD with -w), downloads come from $R/v<version>
  cat > "$B/curl" <<CURL
#!/bin/bash
echo "\$*" >> "$L/curl"
[[ -z "\${OFFLINE:-}" ]] || exit 6
out="" url="" w=""
while (( \$# )); do case "\$1" in -o) out="\$2"; shift ;; -w) w="\$2"; shift ;; --max-time|-H) shift ;; -*) ;; *) url="\$1" ;; esac; shift; done
case "\$url" in
  https://github.com/*/releases/latest)
    [[ -z "\${NO_REDIRECT:-}" ]] || { [[ -n "\$w" ]] && echo "https://github.com/x/y/releases"; exit 0; }
    [[ -n "\$w" ]] && echo "https://github.com/Starwalk-Datacentre/starwalk-ca/releases/tag/v\$LATEST"; exit 0 ;;
  https://api.github.com/*/releases/latest) echo "{\"tag_name\": \"v\$LATEST\"}" ;;
  */releases/download/*)
    rest="\${url#*/releases/download/}"; f="$R/\${rest%%/*}/\${rest#*/}"
    [[ -f "\$f" ]] || exit 22
    if [[ -n "\$out" ]]; then cp "\$f" "\$out"; else cat "\$f"; fi ;;
  *) exit 22 ;;
esac
CURL
  # the package tools: a "package" file holds its name and version on two lines
  cat > "$B/dpkg-query" <<'Q'
#!/bin/bash
[[ "${INSTALLED:-}" == deb ]] && printf installed || exit 1
Q
  cat > "$B/dpkg-deb" <<'Q'
#!/bin/bash
[[ "$3" == Package ]] && sed -n 1p "$2" || sed -n 2p "$2"
Q
  cat > "$B/apt-get" <<Q
#!/bin/bash
echo "\$*" >> "$L/apt"
Q
  cat > "$B/rpm" <<'Q'
#!/bin/bash
if [[ "$1" == -q && "$2" == starwalk-ca ]]; then [[ "${INSTALLED:-}" == rpm ]]; exit; fi
# rpm -qp --qf '%{NAME}'|'%{VERSION}' <file>
[[ "$3" == '%{NAME}' ]] && sed -n 1p "$4" || sed -n 2p "$4"
Q
  cat > "$B/dnf" <<Q
#!/bin/bash
echo "\$*" >> "$L/dnf"
Q
  chmod +x "$B"/*
  export PATH="$B:$PATH"
}

# release <version> — its tarball, .deb, .rpm and SHA256SUMS under $R/v<version>
release() {
  local v="$1" d="$R/v$1"
  mkdir -p "$d/starwalk-ca-$v/lib"
  printf 'CA_VERSION="%s"\n' "$v" > "$d/starwalk-ca-$v/lib/core.sh"
  printf '#!/bin/bash\ntouch "%s/installed-%s"\n' "$L" "$v" > "$d/starwalk-ca-$v/install.sh"
  tar -czf "$d/starwalk-ca-$v.tar.gz" -C "$d" "starwalk-ca-$v"
  printf 'starwalk-ca\n%s\n' "$v" > "$d/starwalk-ca_${v}_all.deb"
  printf 'starwalk-ca\n%s\n' "$v" > "$d/starwalk-ca-$v-1.noarch.rpm"
  (cd "$d" && sha256sum starwalk-ca-"$v".tar.gz starwalk-ca_"$v"_all.deb starwalk-ca-"$v"-1.noarch.rpm > SHA256SUMS)
}

# as a package install: this checkout is the package's code directory
as_package() { export INSTALLED="$1" CA_PACKAGE_DIR="$REPO_ROOT"; }

@test "update --check reports a newer release and changes nothing" {
  run "$CA" update --check
  [ "$status" -eq 0 ]; [[ "$output" == *"Update available: $CUR → 9.9.9"* && "$output" == *"releases/tag/v9.9.9"* ]]
  run --separate-stderr "$CA" update --check --json
  [ "$status" -eq 0 ]
  [ "$(jq -c '[.current, .latest, .update_available, .install]' <<< "$output")" = "[\"$CUR\",\"9.9.9\",true,\"source\"]" ]
  ! grep -q releases/download "$L/curl"                  # nothing but the probe
}

@test "update --check: up to date, ahead of the newest release, and the API when there is no redirect" {
  LATEST="$CUR" run "$CA" update --check
  [ "$status" -eq 0 ]; [[ "$output" == *"Up to date ($CUR)"* ]]
  LATEST=0.0.1 run "$CA" update --check
  [ "$status" -eq 0 ]; [[ "$output" == *"Ahead of the newest release"* ]]
  NO_REDIRECT=1 run "$CA" update --check --json
  [ "$status" -eq 0 ]; [ "$(jq -r .latest <<< "$output")" = 9.9.9 ]
  grep -q api.github.com "$L/curl"
}

@test "update without network fails cleanly and names the way out" {
  OFFLINE=1 run "$CA" update --check
  [ "$status" -eq 1 ]; [[ "$output" == *"Could not find the newest release"* && "$output" == *"ca upgrade <version>"* ]]
}

@test "update from a source checkout is refused; only --check works there" {
  run "$CA" update --yes
  [ "$status" -eq 3 ]; [[ "$output" == *"not an installed release"* ]]
}

@test "update of a .deb install: the release's package, verified, installed with apt-get" {
  as_package deb
  run "$CA" update --yes
  [ "$status" -eq 0 ]
  [[ "$output" == *"Checksum verified"* && "$output" == *"Upgraded $CUR → 9.9.9 (deb package)"* ]]
  grep -q -- "install -y -q --allow-downgrades .*/starwalk-ca_9.9.9_all.deb$" "$L/apt"
  ls "$CA_SNAPSHOT_DIR"/pre-upgrade-"$CUR"-to-9.9.9-*.tar
  # already current: nothing to do
  LATEST="$CUR" run "$CA" update --yes
  [ "$status" -eq 0 ]; [[ "$output" == *"Up to date"* ]]
  [ "$(wc -l < "$L/apt")" -eq 1 ]
}

@test "update --dry-run verifies the package and installs nothing" {
  as_package deb
  run "$CA" update --dry-run --yes
  [ "$status" -eq 0 ]; [[ "$output" == *"[dry-run] verified, nothing installed"* ]]
  [ ! -e "$L/apt" ]; [ ! -d "$CA_SNAPSHOT_DIR" ]
}

@test "a tampered or mislabelled package is refused before apt-get runs" {
  as_package deb
  echo tampered >> "$R/v9.9.9/starwalk-ca_9.9.9_all.deb"
  run "$CA" update --yes
  [ "$status" -ne 0 ]; [[ "$output" == *"Checksum mismatch"* ]]
  release 9.9.9
  printf 'something-else\n9.9.9\n' > "$R/v9.9.9/starwalk-ca_9.9.9_all.deb"
  (cd "$R/v9.9.9" && sha256sum starwalk-ca-9.9.9.tar.gz starwalk-ca_9.9.9_all.deb > SHA256SUMS)
  run "$CA" update --yes
  [ "$status" -ne 0 ]; [[ "$output" == *"is not the starwalk-ca package"* ]]
  [ ! -e "$L/apt" ]
}

@test "update of an .rpm install uses dnf; --force reinstalls the current release" {
  as_package rpm
  run "$CA" update --yes
  [ "$status" -eq 0 ]; [[ "$output" == *"Upgraded $CUR → 9.9.9 (rpm package)"* ]]
  grep -q -- "^install -y -q .*/starwalk-ca-9.9.9-1.noarch.rpm$" "$L/dnf"
  run "$CA" upgrade "$CUR" --force --yes
  [ "$status" -eq 0 ]; [[ "$output" == *"Reinstalled $CUR → $CUR"* ]]
  grep -q -- "^reinstall -y -q .*/starwalk-ca-$CUR-1.noarch.rpm$" "$L/dnf"
}

@test "package installs: no rollback, no --file, and no going back to a release from before the rename" {
  as_package deb
  run "$CA" upgrade --rollback --yes
  [ "$status" -eq 3 ]; [[ "$output" == *"sudo ca upgrade <version>"* ]]
  run "$CA" upgrade --file ./x.tar.gz --yes
  [ "$status" -eq 64 ]; [[ "$output" == *"apt install ./<file>.deb"* ]]
  run "$CA" upgrade 1.1.2 --yes
  [ "$status" -eq 3 ]; [[ "$output" == *"packaged as ca-control-plane"* && "$output" == *"ca-renew.timer"* ]]
  run "$CA" upgrade --list
  [ "$status" -eq 0 ]; [[ "$output" == *"$CUR (installed deb package)"* ]]
  [ ! -e "$L/apt" ]
}

@test "update of a tarball install goes through ca upgrade to the newest release" {
  P="$BATS_TEST_TMPDIR/opt/starwalk-ca"
  mkdir -p "$P/releases/$CUR"
  # a real copy of whichever ca is under test, at the path "update" is told it lives at
  # (CA_CODE_DIR resolution — readlink -f for Bash, canonicalize for Rust — needs a real
  # file there, not a symlink, for either binary to see itself as this release)
  if [[ -n "${CA_BIN:-}" ]]; then
    cp "$CA_BIN" "$P/releases/$CUR/ca"
  else
    cp -a "$REPO_ROOT"/{ca,lib,commands,templates,completions,node,packaging} "$P/releases/$CUR/"
  fi
  ln -s "releases/$CUR" "$P/current"
  export CA_PREFIX="$P" CA_OLD_PREFIX="$BATS_TEST_TMPDIR/opt/ca-control-plane"
  run "$P/current/ca" update --check --json
  [ "$(jq -r .install <<< "$output")" = tarball ]
  run "$P/current/ca" update --yes
  [ "$status" -eq 0 ]
  [[ "$output" == *"Newest release: 9.9.9"* && "$output" == *"Upgraded $CUR → 9.9.9"* ]]
  [ -e "$L/installed-9.9.9" ]
}

@test "upgrade without a version offers the newest release and installs it only after a yes" {
  as_package deb
  run "$CA" upgrade </dev/null
  [ "$status" -eq 64 ]; [[ "$output" == *"Newest release: 9.9.9"* && "$output" == *"re-run with --yes"* ]]
  [ ! -e "$L/apt" ]
  run "$CA" upgrade --yes
  [ "$status" -eq 0 ]; [[ "$output" == *"Upgraded $CUR → 9.9.9 (deb package)"* ]]
}

@test "update --check is not an audited change; update is root-only on an FHS install" {
  run "$CA" update --check
  run "$CA" audit --json
  [ "$(jq '[.[] | select(.verb == "update")] | length' <<< "$output")" = 0 ]
  grep -q ' update ' <<< "$(sed -n 's/^CA_ROOT_COMMANDS="\(.*\)"$/ \1 /p' "$REPO_ROOT/lib/core.sh")"
}
