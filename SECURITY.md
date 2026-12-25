# Security policy

## Reporting a vulnerability

Please report security problems **privately**, never in a public issue, discussion or
pull request. Either route reaches the maintainers:

- **GitHub:** "Report a vulnerability" under this repository's *Security* tab (private
  vulnerability reporting).
- **Email:** [security@starwalk.tech](mailto:security@starwalk.tech).

Include what you can: the version (`ca version`), the affected command or file, how to
reproduce it, and the impact you expect.

What you can expect from us:

| Step | Within |
|---|---|
| First reply to your report | 48 hours |
| Fix released for a critical issue | 7 days |

Every fix for a reported vulnerability ships with a GitHub security advisory that
describes the issue, the affected versions and the fixed version. We agree on a
disclosure date with you and credit you in the advisory and the release notes, unless
you would rather not be named.

## Supported versions

| Version | Supported |
|---|---|
| 2.4.x | yes, the newest release: every fix lands here, [docs/rust/contract.md](docs/rust/contract.md) |
| 2.3.x and older | no: upgrade (`sudo ca upgrade`, see [docs/migration.md](docs/migration.md)) |

## Scope

In scope: this repository's code, including the CLI, the node agent and its root helper,
the installers, the systemd units and packaging, and the release workflow. Particularly
interesting:

- running code on a node beyond the agent's verbs, or on the control plane, through
  registry data, templates, config files or agent replies;
- getting a private key off a node or the CA key off the control plane;
- bypassing host key pinning, epoch fencing or the HA payload checks;
- secrets ending up on a command line, in a log, or in the audit log.

Out of scope: attacks that already require root on the control plane or on a node (see
[docs/security.md](docs/security.md) for the threat model), and vulnerabilities in
AWS-LC, OpenSSH on your nodes, or the Rust crates we depend on themselves (report those
upstream). We still want to hear about how StarWalk CA uses them.

## Verifying releases

[docs/verifying-releases.md](docs/verifying-releases.md) covers every check: signatures, SLSA
build provenance and SBOMs. The short version, which works for every release, is below.

Every release has `SHA256SUMS` and `SHA256SUMS.sigstore.json`. To check by hand:

```sh
sha256sum -c --ignore-missing SHA256SUMS
cosign verify-blob --bundle SHA256SUMS.sigstore.json \
  --certificate-identity-regexp '^https://github.com/Starwalk-Datacentre/starwalk-ca/\.github/workflows/release\.yml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com SHA256SUMS
```

Use cosign 3.1.3 or later, or 2.6.5 or later in version 2: older ones
[can be fooled](docs/verifying-releases.md#the-cosign-version) by a swapped signature file.

`packaging/get.sh` and `ca upgrade` do both before running anything.

Releases up to 1.1.2 were signed while the repository was called `CA-Control-Plane`: use that name
in the identity above to check one of them.

2.0.0 and later (the Rust rewrite) ship one tarball per architecture —
`starwalk-ca-<version>-x86_64.tar.gz` / `-aarch64.tar.gz` — since `ca` there is a compiled
static binary, not interpreted Bash; `SHA256SUMS` lists both, signed the same way as any
other release.
