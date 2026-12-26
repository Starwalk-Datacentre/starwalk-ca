# Verifying releases

Every Starwalk CA release is built by GitHub Actions from a tagged commit in this repository,
on GitHub hosted runners, and signed there with [Sigstore](https://www.sigstore.dev) (keyless:
no long lived signing key exists that could leak). This page shows how to check a release
yourself, from a quick checksum to the full provenance.

`packaging/get.sh` and `ca upgrade` already do the first check below before anything runs.

## What each release ships

From 2.0.1 on, a release has these files (`<v>` is the version, `<arch>` is `x86_64` or `aarch64`).
The node installer is there from 2.0.2 on:

| File | What it is |
|---|---|
| `starwalk-ca-<v>-<arch>.tar.gz` | The release tarball: the static `ca` binary and the installer |
| `starwalk-ca-<v>-<arch>.tar.gz.sigstore.json` | Sigstore signature bundle for that tarball |
| `starwalk-ca_<v>_<amd64\|arm64>.deb`, `starwalk-ca-<v>-1.<x86_64\|aarch64>.rpm` | The packages, built from that tarball |
| `<package>.sigstore.json` | Sigstore signature bundle for each package |
| `starwalk-ca-<v>-<arch>.spdx.json` | SBOM (SPDX 2.3) of every binary in that tarball |
| `starwalk-ca-<v>-<arch>.cdx.json` | The same SBOM in CycloneDX format |
| `starwalk-ca-<v>.intoto.jsonl` | SLSA v1 build provenance for all tarballs, packages and SBOMs (a Sigstore bundle) |
| `node-install.sh` | The node installer, which `getca.starwalk.tech/node` downloads and runs on a server |
| `node-install.sh.sigstore.json` | Sigstore signature bundle for the node installer |
| `SHA256SUMS` | SHA-256 of every file above except the `.sigstore.json` bundles |
| `SHA256SUMS.sigstore.json` | Sigstore signature bundle for `SHA256SUMS` |

The provenance and the SBOMs are also stored as
[GitHub artifact attestations](https://github.com/Starwalk-Datacentre/starwalk-ca/attestations),
so `gh attestation verify` finds them from the tarball alone.

Releases 2.0.0 and earlier have only `SHA256SUMS` and `SHA256SUMS.sigstore.json` (plus the
tarballs), so only the first check applies to them. 2.0.1 has no `node-install.sh` either: that file
starts with 2.0.2.

## Tools

- [cosign](https://docs.sigstore.dev/cosign/system_config/installation/) 3.1.3 or later, or 2.6.5
  or later in version 2, for signatures. See [why the version matters](#the-cosign-version)
- A recent [GitHub CLI](https://cli.github.com), for provenance and SBOM attestations
  (`gh attestation verify` asks GitHub for the attestation, so sign in to any GitHub account
  with `gh auth login`, or pass the bundle from the release with `--bundle`)

### The cosign version

Before 2.6.5, and from 3.0.0 to 3.1.2, `cosign verify-blob` and `cosign verify-blob-attestation` can be
fooled: someone who can replace a file and the signature file next to it can sign with a key of their
own, and cosign still reports the identity you asked for as verified
([GHSA-fx35-mq7g-6g98](https://github.com/sigstore/cosign/security/advisories/GHSA-fx35-mq7g-6g98)).
`cosign version` shows which one you have. Some packages give their version as `devel`: the one of
Debian 13 is 2.5.0, and Ubuntu 26.04 has 2.6.2.

`get.sh`, `node/get.sh` and `ca upgrade` look at the version themselves. They use a fixed one as it is,
tell 2.4 to 2.6.4 to read only the newer signature format (`--new-bundle-format`), which cannot be used
that way, and stop with any other. The first of them, 2.4.0, cannot read our signatures at all, so it
stops there. The `ca upgrade` of 2.3.1 and earlier does not look: update cosign
before you upgrade from one of those releases.

Every release from 2.0.1 on is signed in the newer format. 2.0.0 is not, so its signature needs a fixed
cosign.

## Download

```sh
v=2.5.0
arch="$(uname -m)"
base="https://github.com/Starwalk-Datacentre/starwalk-ca/releases/download/v$v"
for f in "starwalk-ca-$v-$arch.tar.gz" "starwalk-ca-$v-$arch.tar.gz.sigstore.json" \
         "starwalk-ca-$v-$arch.spdx.json" "starwalk-ca-$v.intoto.jsonl" \
         SHA256SUMS SHA256SUMS.sigstore.json; do
  curl -fsSLO --connect-timeout 10 --retry 3 "$base/$f"
done
```

## 1. Checksums and their signature

This is what `get.sh` and `ca upgrade` check. It proves the files are the ones this
repository's release workflow produced for that tag.

```sh
sha256sum -c --ignore-missing SHA256SUMS
cosign verify-blob --bundle SHA256SUMS.sigstore.json \
  --certificate-identity "https://github.com/Starwalk-Datacentre/starwalk-ca/.github/workflows/release.yml@refs/tags/v$v" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  SHA256SUMS
```

Both must succeed: `OK` for the tarball and `Verified OK` for the signature. Releases up to
1.1.2 were signed while the repository was called `CA-Control-Plane`: use that name in the
identity to check one of them.

## 2. The tarball's own signature

The same check without going through `SHA256SUMS`, useful when you mirror only the tarball:

```sh
cosign verify-blob --bundle "starwalk-ca-$v-$arch.tar.gz.sigstore.json" \
  --certificate-identity "https://github.com/Starwalk-Datacentre/starwalk-ca/.github/workflows/release.yml@refs/tags/v$v" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  "starwalk-ca-$v-$arch.tar.gz"
```

## 2b. The node installer
`node/get.sh` runs `node-install.sh` on a server, and checks it the same way first:

```sh
v=2.5.0
base="https://github.com/Starwalk-Datacentre/starwalk-ca/releases/download/v$v"
curl -fsSL --connect-timeout 10 --retry 3 -O "$base/node-install.sh" -O "$base/node-install.sh.sigstore.json"
cosign verify-blob --bundle node-install.sh.sigstore.json \
  --certificate-identity "https://github.com/Starwalk-Datacentre/starwalk-ca/.github/workflows/release.yml@refs/tags/v$v" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  node-install.sh
bash node-install.sh      # as root, on the server
```

## 3. Build provenance (SLSA)

The provenance records which workflow built the tarball, from which commit and tag, on which
kind of runner. It is signed by `release-build.yml`, a separate workflow whose build steps
never have access to the signing identity.

```sh
gh attestation verify "starwalk-ca-$v-$arch.tar.gz" \
  --repo Starwalk-Datacentre/starwalk-ca \
  --signer-workflow Starwalk-Datacentre/starwalk-ca/.github/workflows/release-build.yml \
  --source-ref "refs/tags/v$v" \
  --deny-self-hosted-runners
```

To check against the bundle shipped with the release instead of asking GitHub, add
`--bundle "starwalk-ca-$v.intoto.jsonl"`. On a machine with no internet access, also save a
trusted root beforehand with `gh attestation trusted-root > trusted_root.jsonl` and add
`--custom-trusted-root trusted_root.jsonl`.

To see the exact commit the release was built from:

```sh
gh attestation verify "starwalk-ca-$v-$arch.tar.gz" \
  --repo Starwalk-Datacentre/starwalk-ca \
  --signer-workflow Starwalk-Datacentre/starwalk-ca/.github/workflows/release-build.yml \
  --format json \
  --jq '.[].verificationResult.statement.predicate.buildDefinition.resolvedDependencies[0].digest.gitCommit'
```

Without the GitHub CLI, cosign checks the same bundle:

```sh
cosign verify-blob-attestation --bundle "starwalk-ca-$v.intoto.jsonl" \
  --type slsaprovenance1 \
  --certificate-identity "https://github.com/Starwalk-Datacentre/starwalk-ca/.github/workflows/release-build.yml@refs/tags/v$v" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  "starwalk-ca-$v-$arch.tar.gz"
```

## 4. SBOM

The SBOM lists every Rust crate, with its version, compiled into `ca` and into the node agents
that `ca` carries for both architectures. It is read from the binaries themselves: they are
built with [cargo-auditable](https://github.com/rust-secure-code/cargo-auditable), which records
the crate list inside each binary.

The SBOM files are covered by `SHA256SUMS` and by the provenance. To check that an SBOM
belongs to a tarball and read it from GitHub's attestation:

```sh
gh attestation verify "starwalk-ca-$v-$arch.tar.gz" \
  --repo Starwalk-Datacentre/starwalk-ca \
  --signer-workflow Starwalk-Datacentre/starwalk-ca/.github/workflows/release-build.yml \
  --predicate-type https://spdx.dev/Document/v2.3 \
  --format json --jq '.[].verificationResult.statement.predicate' > sbom.spdx.json
```

Feed it to your scanner (for example `grype sbom:sbom.spdx.json` or Dependency-Track). On an
installed system, `cargo audit bin /usr/local/bin/ca` checks the binary against the RustSec
advisory database directly.

## Refusing unsigned installs

To make `get.sh` stop when it cannot check the signature, for example in a hardened image
build, install cosign and run it with `CA_REQUIRE_SIGNATURE=1`:

```sh
sudo CA_REQUIRE_SIGNATURE=1 bash get.sh
```

## Container images

The images at `ghcr.io/starwalk-datacentre/starwalk-ca` are built from the release tarballs
above, after the image workflow has checked `SHA256SUMS` and its signature the same way
`get.sh` does. Each image is signed by its own workflow, so its identity differs from the
tarballs':

```sh
cosign verify ghcr.io/starwalk-datacentre/starwalk-ca:2.5.0 \
  --certificate-identity-regexp '^https://github\.com/Starwalk-Datacentre/starwalk-ca/\.github/workflows/image\.yml@refs/(tags/v.*|heads/main)$' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

The image also carries an SBOM and build provenance, which you can read with
`docker buildx imagetools inspect ghcr.io/starwalk-datacentre/starwalk-ca:2.5.0 --format '{{ json .SBOM }}'`
(or `.Provenance`).

## Packages

A `.deb` or `.rpm` is checked the same way as a tarball: put the package's file name in place of
the tarball's in the checksum, `cosign verify-blob` and `gh attestation verify` commands above.
Packages have no SBOM of their own. The `ca` inside is the tarball's, so use the tarball's SBOM.

## What this does and does not prove

- **It does prove** that a file was built by this repository's release workflow on GitHub
  hosted runners, from the commit and tag named in its provenance, and has not changed since.
  The provenance meets [SLSA v1.0 Build Level 3](https://slsa.dev/spec/v1.0/levels#build-l3)
  as GitHub defines it for artifact attestations made from a reusable workflow.
- **It does not prove** that the source code is free of bugs. Starwalk CA has not had an
  external security audit yet. How we handle reports is in [SECURITY.md](../SECURITY.md).
