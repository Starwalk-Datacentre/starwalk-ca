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

Everyone taking part follows the [code of conduct](CODE_OF_CONDUCT.md). How decisions are made
is in [GOVERNANCE.md](GOVERNANCE.md).

## Your first pull request

1. Fork the repository and create a branch.
2. Make the change, with a test.
3. Run the [checks](#checks-to-run-before-a-pull-request).
4. Open a pull request and fill in the template.

The design rules below are firm; reading them first saves a round of review.

## How the repository is laid out

The product is the Rust workspace in `crates/`. The little shell that is left is what must run
before or beside the binary: the installers and the scripts the control plane sends to nodes.

| Path | What it is |
|---|---|
| `crates/ca-cli` | The `ca` command: argument parsing, every command, the renewal engine, the terminal UI |
| `crates/ca-core` | Paths, configuration, the registry and state files, templates, output and exit codes |
| `crates/ca-pki` | Keys, certificate signing and the CA itself (AWS-LC) |
| `crates/ca-ssh` | The built-in SSH client (`russh`): pinned host keys, exec only, bounded replies |
| `crates/ca-proto` | The node protocol, shared by the control plane and the agent |
| `crates/ca-link` | `ca-link`, the program that sends signed snapshots to a platform as an account of its own, and what it shares with `ca`. Its two stand-ins are test tools |
| `crates/ca-agent` | The node agent and its root helper, `ca-agent` and `ca-agent-priv` |
| `templates/` | Service templates, cert profiles and config snippets, compiled into `ca` |
| `fuzz/` | Fuzz targets for everything that parses what a node sends |
| `crates/ca-cli/scripts/` | The shell `ca` sends to nodes over ssh (enrolment, activation, status), compiled into the binary |
| `install.sh`, `node/` | The installers: the control plane's, and the node's enrolment window and one-liner |
| `tests/` | `unit` (bats on the fake nodes), `integration` (the docker lab), `rust` (suites that need a real host), `vm` (a real machine with SELinux), `fixtures` (a CA made by 1.2.2), `package` |
| `packaging/` | Systemd units, the release tarball and package builds, the container image |
| `docs/` | User documentation; `docs/rust/contract.md` is the compatibility contract |

[docs/architecture.md](docs/architecture.md) explains how the pieces fit.

## Design rules

- **2.x stays compatible.** The command line, `--json`, exit codes, files, key formats, node
  protocol and HA protocol may gain something, but nothing in them is removed or renamed within 2.x:
  [the compatibility contract](docs/rust/contract.md). A change that touches it changes the contract
  in the same pull request.
- **Nothing runs on nodes between renewals.** No daemon, no new port or protocol. The agent runs
  only when the control plane calls it over SSH.
- **Nodes decide what runs on nodes.** The agent takes no command from the request.
- **Desired vs observed.** `registry.json` says what should exist; `state.json` says what
  happened. Both are written atomically, under their lock.
- **The cert is the unit of work.** New features that act on routes or nodes should
  expand into certs and reuse the renewal engine.
- **Every command is scriptable:** `--json` for anything that reports, `--dry-run` and `--yes`
  for anything that changes, and the documented exit codes. The TUI only calls the CLI.
- **Never execute data.** Config and templates are parsed, never evaluated. Validate names
  before they reach a path or a remote command, and keep secrets off argv.

The Rust code also follows the contract's [security rules](docs/rust/contract.md#security-rules):
no `unsafe` at all (the compiler refuses it), secrets zeroized and never logged, no shell,
everything from a node treated as hostile and fuzzed, few and deliberate dependencies, and no
`unwrap`, `expect` or `panic` outside tests (enforced by `[workspace.lints]` in `Cargo.toml`).

## Building from source

You need the Rust toolchain from [rustup](https://rustup.rs) (`rust-toolchain.toml` pins the
version and rustup fetches it), plus a C compiler, `cmake`, `perl` and the musl tools (on Debian and
Ubuntu: `sudo apt install build-essential cmake perl musl-tools`).

For day to day work a plain build is enough:

```sh
cargo build --locked
./target/debug/ca help
```

A release `ca` carries the node agent inside it, so the agent is built first. On an x86_64 machine:

```sh
target=x86_64-unknown-linux-musl
rustup target add "$target"
cargo build --locked --profile release-agent --target "$target" -p ca-agent
mkdir -p target/embed/x86_64
cp "target/$target/release-agent/ca-agent" "target/$target/release-agent/ca-agent-priv" target/embed/x86_64/
CA_AGENT_EMBED="$PWD/target/embed" cargo build --locked --release --target "$target"
./target/$target/release/ca version
```

On an aarch64 machine, use `aarch64-unknown-linux-musl` and `target/embed/aarch64` above.

Without `CA_AGENT_EMBED` the build still works, but that `ca` cannot enroll or upgrade nodes.
`install.sh` installs a release tarball (`packaging/release-tarball.sh` makes one from your binary).
Releases are built by [`release-build.yml`](.github/workflows/release-build.yml).

## Running from a checkout

`CA_HOME` puts the config and data in one directory and skips the privilege drop:

```sh
export CA_HOME=$PWD/.dev
mkdir -p "$CA_HOME/config"
echo '{"schema":2,"nodes":[],"routes":[],"certs":[]}' > "$CA_HOME/config/nodes.json"
./target/debug/ca status
```

The tests need Linux. On macOS, use a VM or a container.

## Checks to run before a pull request

These run in CI on every pull request ([`rust.yml`](.github/workflows/rust.yml)). The first block
is quick and catches most problems:

```sh
cargo fmt --all --check
cargo clippy --locked --workspace --all-targets --all-features -- -D warnings
cargo test --locked --workspace --all-features
```

When you change dependencies, also run the supply chain checks (`cargo install --locked cargo-deny
cargo-audit` once):

```sh
cargo deny --locked check       # advisories, licences (deny.toml), bans, sources
cargo audit --deny warnings
```

### The unit suites and the lab

They need Linux, and some need root or Docker; CI runs all of them, so run the ones your change
touches:

```sh
# the unit suites against a test build of the ca, the agent, and ca-link with its stand-in platform
cargo build --locked -p ca-cli --features test-backend && cargo build --locked -p ca-agent
cargo build --locked -p ca-link --features standin --bins --examples
CA_BIN="$PWD/target/debug/ca" bash tests/rust/bats-with-rust.sh

# the Docker lab on a release build: control planes and Debian, Rocky and Arch nodes with real sshd
# and nginx, mTLS traffic, failover, HA, upgrade and rollback (about 15 minutes)
bash packaging/release-tarball.sh <version> x86_64 <path to ca> dist
cargo build --locked --release --target "$target" -p ca-link --features standin --example standin-platform
CA_LAB_STANDIN="$PWD/target/$target/release/examples/standin-platform" \
  CA_LAB_TARBALL=dist/starwalk-ca-<version>-x86_64.tar.gz bats tests/integration

# the PKI with the keys of a real 1.2.2 CA (tests/fixtures/ca-1.2.2), checked with openssl
cargo build --locked -p ca-pki --example pkitool
PKITOOL="$PWD/target/debug/examples/pkitool" bash tests/rust/pki-fixtures.sh
```

A container never has SELinux. If your change touches how a node is enrolled, also run this one. It starts
a Rocky Linux machine with [Lima](https://lima-vm.io), on Linux or macOS, and needs a release tarball for
your architecture:

```sh
bash tests/vm/selinux.sh dist/starwalk-ca-<version>-<arch>.tar.gz
```

2.x keeps reading what a 1.2.2 user has, and what it writes stays readable for 1.2.x, so going back
stays possible ([how that is checked](docs/rust/contract.md#how-it-is-checked)).

### Fuzzing

Every parser of what a node sends has a fuzz target in `fuzz/`. With a nightly toolchain and
`cargo +nightly install cargo-fuzz --locked`:

```sh
bash tests/rust/fuzz.sh 60        # seconds per target
```

A new parser of node input needs a fuzz target.

### The shell that ships

```sh
shellcheck -x -S warning install.sh node/install.sh node/get.sh crates/ca-cli/scripts/install-agent.sh \
  crates/ca-cli/scripts/remote/*.sh packaging/*.sh packaging/scripts/*.sh
```

Unit tests need `bats`, `jq`, `openssl`, `openssh-client`, util-linux and `zsh` (for the
zsh completion test); the integration lab needs Docker with compose.

### What needs a test

Every change needs a test: a Rust unit test for logic, a bats suite for behaviour of the command
line, and a lab test when it only shows with real ssh, sshd or nginx. `tests/unit/helpers.bash` has
the fakes: nodes running the real agent (`setup_fake_nodes`), a PKI (`make_pki`), webhooks
(`setup_fake_curl`) and an HA standby (`setup_ha`).

## Shell completion

`ca completion bash|zsh|fish` writes the scripts from the command table (`crates/ca-cli/src/spec_data.rs`),
so a new command or flag is completed as soon as it is in the table. The release tarball carries the
three generated files under `completions/`.

## Output

What a person reads in a terminal (colours, symbols, tables, times, status words) is drawn by
`crates/ca-core/src/render.rs` and described in [`docs/output.md`](docs/output.md). Do not format
output by hand in a command. A change to how something looks shows up as a change to a file in
`crates/ca-core/tests/snapshots/`; accept it on purpose with
`UPDATE_SNAPSHOTS=1 cargo test -p ca-core --test render_snapshots`.

## Packages

`packaging/build-packages.sh` builds the `.deb` and `.rpm` for one architecture from a release
tarball, with `nfpm`:

```sh
bash packaging/build-packages.sh starwalk-ca-<version>-x86_64.tar.gz dist/
```

`tests/package/check.sh` installs a package in a clean container, creates a CA with
`ca init --answers`, uses it, and removes the package. CI runs it on Debian and Rocky 9.

## Pull requests

- One topic per PR; describe what changes for an operator.
- Add a line to the top section of `CHANGELOG.md` for anything user-visible.
- CI must be green: `rust` (format, lints, tests, supply chain, shellcheck, the unit suites, the
  Docker lab, the release tarball and the packages). Three more run only when they can matter:
  `fuzz` (every night, and when the code the fuzz targets use changes), `docker` (when
  `packaging/docker` or a compose file changes) and `selinux` (every week, when the enrollment
  window changes, and before a release).
- Commit messages: a short summary line, then the why.
- Signed commits are welcome, and required for maintainers.

## Releases

Maintainers cut releases ([GOVERNANCE.md](GOVERNANCE.md#releases)).

1. Set the workspace `version` in `Cargo.toml` (and `Cargo.lock`), move the changelog
   section under the new version, and point the `image:` tag in `docker-compose.yml`
   at the new version. Then search the documents for the old version number: `README.md`,
   `SECURITY.md` and several pages in `docs/` name the current release.
2. Merge to `main`, then push a tag `v<version>` that matches it. Sign the tag
   (`git tag -s v<version>`), so the tag itself shows as verified on GitHub.
3. `.github/workflows/release.yml` checks the tag against `Cargo.toml` and calls
   `.github/workflows/release-build.yml`, which builds the tarballs for x86_64 and aarch64
   (`packaging/release-tarball.sh`), the `.deb` and `.rpm` from each (`packaging/build-packages.sh`)
   and their SBOMs, and signs SLSA provenance for all of them in a job that runs no project code.
   `release.yml` then signs `SHA256SUMS`, each tarball and each package with sigstore
   (keyless, tied to that workflow and tag), runs every check in
   [docs/verifying-releases.md](docs/verifying-releases.md) against the result, and only then
   publishes the GitHub release. Keep `SHA256SUMS` signed in `release.yml`: `get.sh`,
   `ca upgrade` and `image.yml` check that workflow's identity.
4. It then runs `.github/workflows/image.yml`, which builds the container image from
   those tarballs (after verifying them), and pushes it, signed, with an SBOM and
   provenance, to `ghcr.io/starwalk-datacentre/starwalk-ca`. To build the image for a
   release that is already out, run the `image` workflow by hand on `main` with that tag.

Every 2.x install upgrades by downloading these files, so their names and the tarball's layout
(`starwalk-ca-<v>/` with `ca`, `install.sh` and `lib/core.sh`, whose one `CA_VERSION` line names the
release) must not change while 2.x installs exist. The comment at the top of `crates/ca-cli/src/cmd/upgrade.rs` lists them.

## Licence

By contributing you agree that your contributions are licensed under the
[Apache License 2.0](LICENSE), the same licence as the project.
