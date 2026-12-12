# Contributing

Thanks for helping. You don't need to write code: bug reports, questions about unclear
documentation and reports of what broke on your distribution are all useful.

| I want to… | Do this |
|---|---|
| Ask something, or discuss an idea | [Discussions](https://github.com/Starwalk-Datacentre/starwalk-ca/discussions) |
| Report a bug or request a feature | [Open an issue](https://github.com/Starwalk-Datacentre/starwalk-ca/issues/new/choose) |
| Report a security problem | Privately: see [SECURITY.md](SECURITY.md) |
| Fix a typo or improve the docs | Open a pull request |
| Change behaviour | Open an issue first, so we can agree on the approach |

Everyone taking part follows the [code of conduct](CODE_OF_CONDUCT.md).

## Your first pull request

1. Fork the repository and create a branch.
2. Make the change, with a test.
3. Run `shellcheck` and `bats tests/unit` (see [Tests](#tests)).
4. Open a pull request and fill in the template.

The design rules below are firm; reading them first saves a round of review.

## Design rules

- **bash + ssh only.** No daemon on nodes, no new port or protocol, no runtime beyond
  bash ≥ 4.4, jq, openssl, openssh and util-linux on the control plane (plus `step`).
- **Desired vs observed.** `registry.json` says what should exist; `state.json` says what
  happened. Change them only through `registry_write` / `state_write`.
- **The cert is the unit of work.** New features that act on routes or nodes should
  expand into certs and reuse the renewal engine.
- **Every command is scriptable**: `cli_begin`/`cli_opt`/`cli_parse` (`lib/cli.sh`),
  `--json` for anything that reports, `--dry-run` and `--yes` for anything that changes,
  and the documented exit codes. The TUI only calls the CLI.
- **Never execute data.** Config and templates are parsed, not sourced. Validate names
  before they reach a path or a remote command (`valid_name`, `valid_host`, …), and keep
  secrets off argv.
- **Nodes decide what runs on nodes.** The agent takes no command from the request.

See [docs/architecture.md](docs/architecture.md) for how the pieces fit.

## Running from a checkout

```sh
export CA_HOME=$PWD/.dev        # config and data in one directory, no privilege drop
mkdir -p "$CA_HOME/config"
echo '{"schema":2,"nodes":[],"routes":[],"certs":[]}' > "$CA_HOME/config/nodes.json"
./ca help
```

macOS ships bash 3.2; run the tests on Linux (a VM or a container).

## Tests

```sh
shellcheck -x -S warning ca install.sh node/install.sh node/agent/* lib/*.sh lib/remote/*.sh \
  commands/*.sh packaging/*.sh packaging/scripts/*.sh
bats tests/unit              # fast; fake ssh/step/curl/gum, the real agent run locally
bats tests/integration       # docker lab: 2 control planes, Debian/Rocky/Arch nodes, real sshd and nginx (~15 min)
```

Unit tests need `bats`, `jq`, `openssl`, `openssh-client`, util-linux and `zsh` (for the
zsh completion test). The integration lab needs Docker with compose.

Every change needs a test: a unit test for logic, and a lab test when the behaviour only
shows with real ssh, sshd or nginx. `tests/unit/helpers.bash` has the fakes: nodes
(`setup_fake_nodes`), a PKI (`make_pki`), webhooks (`setup_fake_curl`), an HA standby
(`setup_ha`) and a scripted gum (`setup_fake_gum`).

## The node agent's version

`node/AGENT_VERSION` is the agent's own version, independent of `CA_VERSION`. Nodes report
it with a hash of the bundle's contents appended, so any change to the agent, its root
helper, `activate.sh` or a shipped service template already shows as an update. Bump the
number when the agent's behaviour or protocol changes, so people can tell versions apart.

## Packages

`tests/package/check.sh` installs the `.deb`/`.rpm` in a clean container, creates a CA with
`ca init --answers`, uses it, and removes the package (CI runs it on Debian and Rocky 9):

```sh
VERSION=1.2.0 nfpm package -f packaging/nfpm.yaml -p deb -t dist/
docker run --rm -v "$PWD/dist:/pkg:ro" -v "$PWD:/src:ro" debian:trixie-slim bash /src/tests/package/check.sh 1.2.0
```

## Shell completion

`completions/ca.bash` and `completions/_ca` are generated from the CLI's own `--help`.
After adding or changing a command or flag:

```sh
bash packaging/gen-completions.sh
```

A unit test fails while they are out of date.

## Pull requests

- One topic per PR; describe what changes for an operator.
- Add a line to the top section of `CHANGELOG.md` for anything user-visible.
- CI (shellcheck, unit, integration, package build) must be green.
- Commit messages: a short summary line, then the why.

## Releases

1. Set the workspace `version` in `Cargo.toml` (and `Cargo.lock`), move the changelog
   section under the new version, and point the `image:` tag in `docker-compose.yml`
   at the new version.
2. Merge to `main`, then push a tag `v<version>` that matches it. Sign the tag
   (`git tag -s v<version>`), so the tag itself shows as verified on GitHub.
3. `.github/workflows/release.yml` builds `ca` for x86_64 and aarch64, packs the
   tarballs, writes `SHA256SUMS`, signs it with sigstore (keyless, tied to that
   workflow and tag) and publishes the GitHub release.

   For 2.0.0 and later (the Rust build), `release.yml` calls `.github/workflows/release-build.yml`,
   which builds the tarballs and their SBOMs and signs SLSA provenance for them in a job that runs
   no project code. `release.yml` then signs `SHA256SUMS` and each tarball, runs every check in
   `docs/verifying-releases.md` against the result, and only then publishes. Keep `SHA256SUMS`
   signed in `release.yml`: `get.sh`, `ca upgrade` and `image.yml` check that workflow's identity.
4. It then runs `.github/workflows/image.yml`, which builds the container image from
   those tarballs (after verifying them), and pushes it, signed, with an SBOM and
   provenance, to `ghcr.io/starwalk-datacentre/starwalk-ca` (and to Docker Hub too, if
   the optional Docker Hub settings in `image.yml` are ever added). To rebuild the
   image for a release that is already out, run the `image` workflow by hand on
   `main` with that tag.

By contributing you agree that your contributions are licensed under the
[Apache License 2.0](LICENSE).
