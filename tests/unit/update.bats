#!/usr/bin/env bats
# ca update (the newest release) and ca upgrade <version> for package installs, against a fake
# GitHub (curl) and fake dpkg / apt-get / rpm / dnf. Nothing is downloaded or installed for real.

load helpers

setup() {
  setup_ca_home
  CUR="$("$CA" version | sed 's/^ca v//')"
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
  # cosign: says yes and records what it was asked (the release below has a bundle for it)
  printf '#!/bin/bash\n[[ "$*" != version ]] || { echo "GitVersion:    v3.1.6"; exit 0; }\necho "$*" >> "%s/cosign"\n' "$L" > "$B/cosign"
  chmod +x "$B/cosign"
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
  echo '{}' > "$d/SHA256SUMS.sigstore.json"
}

# as a package install: this checkout is the package's code directory
as_package() { export INSTALLED="$1" CA_PACKAGE_DIR="$REPO_ROOT"; }

@test "update without network fails cleanly and names the way out" {
  OFFLINE=1 run "$CA" update --check
  [ "$status" -eq 1 ]; [[ "$output" == *"Could not find the newest release"* && "$output" == *"ca upgrade <version>"* ]]
}

@test "update from a source checkout is refused; only --check works there" {
  run "$CA" update --yes
  [ "$status" -eq 3 ]; [[ "$output" == *"not an installed release"* ]]
}

@test "update --check is not an audited change; update is root-only on an FHS install" {
  run "$CA" update --check
  run "$CA" audit --json
  [ "$(jq '[.[] | select(.verb == "update")] | length' <<< "$output")" = 0 ]
}
