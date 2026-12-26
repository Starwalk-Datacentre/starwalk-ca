# StarWalk CA 2.0 (Rust): the compatibility contract

StarWalk CA 2.0 is a rewrite of the Bash implementation in Rust: the same tool, as static
binaries with no runtime dependencies. This document is what "the same" means. A change to
anything below is a bug in the rewrite, unless this document is changed first.

## Decisions

| | |
|---|---|
| SSH | Built in (`russh`). No OpenSSH client, no `sshpass`, no `ssh_config` |
| Crypto | AWS-LC (`aws-lc-rs`), statically linked; a FIPS 140-3 build is possible later |
| Upgrades | Drop-in: 2.0 installs over 1.2.x in place (`get.sh`, or 1.2.x's `ca upgrade --file`); rollback to 1.2.x works; old and new agents work together. 2.x's `ca upgrade` installs 2.0.0 and later only |
| Output | `--json` is what 1.2.2 printed, with additive keys only. 2.0 printed what 1.2.2 printed; the human output was redesigned in 2.1 (`docs/output.md`) |

## What is frozen

1. **The command line.** Every command path declared with `cli_begin` in `commands/*.sh`
   (64 of them), every flag declared with `cli_opt` (174), the global flags (`--json`,
   `--dry-run`, `--yes/-y`, `--quiet/-q`, `--no-color`, `--help/-h`), help text, and the
   exit codes:

   | Code | Meaning |
   |---|---|
   | 0 | ok |
   | 1 | failed (renew: some targets failed) |
   | 2 | renew: every target failed |
   | 3 | precondition failed (config, CA key, lock, unknown target) |
   | 64 | usage error |

   The command table is generated from those declarations
   (`crates/ca-cli/src/spec_data.rs`, now the source of truth). `ca ha recv`, the standby's
   forced command, has no declaration and is added by hand in phase 5.

2. **Output.** `--json` output is what 1.2.2 printed after normalization (same keys, same
   order, same values). A command may gain keys, only at the end of an object (`ca status`
   gained `ca_name`), never lose or rename one. Human-readable output was identical to 1.2.2's
   in 2.0, including alignment; 2.1 redesigned it (`docs/output.md`), and it is not part of the
   contract: tools read `--json`.
3. **Files**, read and written in the same formats, with the same owners and modes
   (`docs/architecture.md`, "Layout and privileges"):
   - `/etc/ca/ca.conf` and `ca.local.conf`: `KEY="value"` lines, parsed and never sourced,
     with the same accepted keys and value rules (`docs/configuration.md`).
   - `registry.json` (schema 2) and `state.json`: same fields and the same atomic,
     locked writes. Lock files stay compatible, so a Bash `ca` and a Rust `ca` on one host
     never write at the same time.
   - Templates (`templates/services`, `profiles`, `snippets`) and overrides under
     `/etc/ca/templates/`, including the snippet syntax (`{{name}}`, `{{#list}}…{{/list}}`).
     The shipped templates are compiled into `ca`; commands show them under the release
     directory (`<release>/templates/...`), where the release tarball keeps a copy to read.
     Edit a template by overriding it in `/etc/ca/templates/`, as with 1.2.x.
   - `known_hosts` (OpenSSH format), node keys (OpenSSH ed25519), `audit.jsonl`,
     `issued/`, the metrics file.
4. **Key formats.** Read everything 1.2.x wrote:
   - `keys/root_ca_key.enc`: `openssl enc -aes-256-cbc -pbkdf2 -iter 600000`
     (`Salted__` header, PBKDF2-HMAC-SHA256) around step's encrypted PEM.
   - `pki/secrets/intermediate_ca_key`: legacy encrypted PEM (`Proc-Type: 4,ENCRYPTED`,
     `DEK-Info: AES-256-CBC`, MD5-based key derivation), written by `step ca init`.
   - Backups: the same `openssl enc` format around a tar.gz.
5. **Rollback safety.** 2.0 never writes a file 1.2.x cannot read.
   - New CA keys are PKCS#8 `ENCRYPTED PRIVATE KEY` (PBES2, PBKDF2-HMAC-SHA256 with
     600,000 iterations, AES-256-CBC). `openssl pkey`, and so 1.2.x, reads them.
   - New backups use an authenticated format (AES-256-GCM, key from PBKDF2-HMAC-SHA256).
     `ca backup --format legacy` still writes the 1.2 format; `ca restore` reads both.
6. **Certificates.** Same shape as 1.2.x issues, for every profile, key type and EKU:
   - Leaf: subject `CN=<cn>`, SANs, key usage `digitalSignature` (critical; plus
     `keyEncipherment` for RSA), EKU from the cert's type, `CA:FALSE`, the profile's
     lifetime.
   - Root: `CA:TRUE, pathlen:1`, key usage `keyCertSign, cRLSign` (critical), 10 years.
   - Intermediate: `CA:TRUE, pathlen:0`, otherwise the same.
7. **The node protocol** (`docs/agent-protocol.md`): requests `<epoch> <verb> [args]`,
   `|`-separated replies, `OK`/`ERR`, exit codes, epoch fencing, the file layout on nodes,
   the single sudo rule. A 2.0 control plane drives a 1.2.x agent, and a 1.2.x control
   plane drives a 2.0 agent. A node with a root pin (`/etc/ca-agent/root.pin`) takes a trust bundle only
   under it. `hello` reports what an agent can do in `AGENT|caps|`; a control
   plane uses anything newer than that line only when the node lists it, and new keys in a
   reply are additive, so a reader ignores keys it does not know.
8. **The HA protocol** (`docs/ha.md`): `ca ha recv` verbs, the tar.gz payload with its
   fixed names and sha256, and the checks before anything is replaced. A 2.0 primary and
   a 1.2.x standby work together, and the reverse.

## The `ca doctor --json` document

A monitoring probe, an appliance health check or a dashboard can rely on this for all of 2.x.

```json
{"ok": true,
 "summary": {"ok": 17, "warn": 2, "fail": 0, "info": 2},
 "checks": [
   {"section": "Config", "status": "ok", "id": "conf", "message": "/etc/ca/ca.conf (fhs layout)", "hint": null},
   {"section": "PKI", "status": "warn", "id": "root_key", "message": "the root key is still on this host", "hint": "sudo ca pki root export --output <offline media> --remove"}
 ]}
```

`checks` is abridged here: it has one entry for every check that ran.

- **Output.** `ca doctor --json` prints this one document on stdout and nothing else there. Anything
  else (a warning about the config, say) goes to stderr.
- **Keys and their order**: `ok`, `summary`, `checks` at the top; `ok`, `warn`, `fail`, `info` in `summary`;
  `section`, `status`, `id`, `message`, `hint` in each check. New keys may be added at the end; none is
  removed or renamed.
- **`ok`** is true when no check failed. A warning does not change it.
- **`status`** is one of `ok`, `warn`, `fail`, `info`. **`hint`** is the fix as text or `null`; a `warn` and a `fail`
  always carry one.
- **`section` and `id`** name a check, and an existing pair keeps its meaning: it is not renamed, reused for
  something else or dropped within 2.x. The table below is the complete set. Checks are added over time (a
  new pair is added to the table in the release that adds it), so a reader ignores ids it does not know.
  A node's checks are `<node>.<name>`, with the node's name in front. `nodes` is the one check that appears
  when the nodes were not contacted (`--offline`).
- **`message` and `hint` are text for people.** Their wording changes; match on `status`, `section` and `id`,
  never on them. The human report (`docs/output.md`) is not part of this contract.
- **Exit code**: `0` when nothing failed, `1` when a check failed, and with `--strict` also when one warned.
  A healthy host still has warnings (the root key is on the host, no notification destination, no standby),
  so a probe usually wants `ok` or `summary.fail`, not `--strict`. Any other exit code means `ca doctor` did
  not run and there is no document: `3` when `ca` cannot start (the `ca` system user is missing, say), `64`
  for a usage error. A probe treats those as "could not check", never as "healthy".

| Section | Checks |
|---|---|
| `Tools` | `binary` |
| `Config` | `conf`, `conf_mode`, `data_dir`, `layout` |
| `PKI` | `root_cert`, `intermediate_cert`, `trust`, `signing`, `signing_key`, `root_key`, `passphrase`, `crl`, `root_crl`, `ledger` |
| `Registry` | `registry`, `schema`, `refs` |
| `State` | `state`, `last_run`, `tick` |
| `Certs` | `certs`, `expired`, `expiring`, `failing`, `never` |
| `Nodes` | `nodes`, `<node>.reach`, `<node>.clock`, `<node>.agent`, `<node>.crl`, `<node>.hostkey`, `<node>.epoch`, `<node>.version`, `<node>.templates`, `<node>.optins`, `<node>.rootpin`, `<node>.sshfiles` |
| `Scheduling` | `timer`, `service`, `credential`, `cron` |
| `HA` | `role`, `standby`, `sync`, `heartbeat`, `failover`, `data` |
| `Links` | `timer`, `sending` |
| `Host` | `time`, `disk`, `writable` |
| `Notifications` | `none`, `webhooks`, `metrics` |

Every check is added from one list in `crates/ca-cli/src/cmd/doctor.rs`, so none can be emitted that is not on it.
A unit test (`the_contract_lists_exactly_the_checks_doctor_can_emit`) reads this table and compares it with that list:
a new check has to be added here, and renaming or dropping a documented one, which 2.x does not allow, shows up as a
change to this table in the pull request.

## Security rules

These apply to all Rust code. A PR that breaks one is not merged.

- **No unsafe code**, except one small reviewed module for privileges (drop to the `ca`
  user, `no_new_privs`, not dumpable, core size 0), built on `rustix`.
- **Secrets** are zeroized on drop. They never go in argv, the environment or a log, and
  never reach disk unencrypted. The signing key is decrypted in memory, per run.
- **No shell.** Commands from service templates are split on whitespace and executed
  directly, as `ca-agent-priv` does today.
- **Everything from a node is hostile.**
  - Replies are limited to 5 minutes and 1 MiB, lines to 4096 bytes, and control
    characters are removed.
  - Every parser of node input is fuzzed.
- **Signing.** Only the public key is taken from a CSR, after its own signature is
  checked.
  - Subject, SANs, EKU and basic constraints come from the registry.
  - The key type must match the profile's.
  - RSA keys under 2048 bits and unknown curves are refused.
  - A certificate never outlives the CA that signs it: its end date is cut to the CA's own, with
    a warning, and a CA that has expired (or is not valid yet) issues nothing.
  - Every new certificate is checked against the CA before it is written or sent: it carries the
    key that was asked for, the CA's key signed it, it lies inside the CA's dates, and it
    validates against the trust bundle. A certificate that fails is not written.
  - Every signature is written to the ledger (`docs/ledger.md`) before the certificate is written
    or sent, and flushed. If the record cannot be written, or the ledger does not verify against
    its head, nothing is signed.
  - A certificate that already ends when its CA does is not renewed again: a new one would end the
    same day. Rotate the CA (`ca doctor` warns well before).
- **SSH.**
  - Exec channels only; there is no code to request forwarding, an agent or a pty.
  - Host keys are pinned; an unknown or changed key is refused.
  - Modern algorithms only, with strict key exchange (the Terrapin fix).
  - Password authentication only for the enrollment window.
- **Dependencies** are few and deliberate.
  - `Cargo.lock` is committed and every build uses `--locked`.
  - `cargo deny` (`deny.toml`) and `cargo audit` gate every PR.
  - OpenSSL bindings are banned.
- **Lints:** `clippy -D warnings`; no `unwrap`, `expect` or `panic` outside tests
  (`Cargo.toml`, `[workspace.lints]`). Release builds abort on panic.
- **Releases** are verified on every `ca upgrade`, natively and always: the sigstore
  signature over `SHA256SUMS`, against the release workflow's identity. The signature is checked
  by the `cosign` binary, not natively (checksums are computed natively). Without `cosign` the
  upgrade is refused unless `--allow-unsigned` is given, because the checksum list comes from the
  same place as the release and says nothing about who built it. A `cosign` that a swapped signature
  file can fool (GHSA-fx35-mq7g-6g98) is refused with `--allow-unsigned` too.

## Lightness targets

Checked in CI by `tests/rust/budgets.sh`:

| | Budget |
|---|---|
| `ca` (including the agent binaries it carries for nodes) | ≤ 15 MB, static |
| `ca-agent`, `ca-agent-priv` | ≤ 3 MB each, static (built with the `release-agent` profile: aws-lc's size-optimized build) |
| `ca version` start-up | ≤ 10 ms |
| Renewing 50 nodes | less memory and time than 1.2.2 |

## What the binaries need

- **Control plane:** nothing from outside the binary. It uses `systemd-creds` and
  `systemctl` where systemd exists, and `sendmail` only if `NOTIFY_MAIL` is set.
- **Nodes:** `sshd` and `sudo` (one fixed rule), plus each service's own tools (nginx and
  so on). The agent makes keys and CSRs and checks chains itself: no openssl. Installing
  or updating it runs a bundle with `bash`, as in 1.2.x.

## How it is checked

- `tests/golden/capture.sh` builds a scenario in the docker lab with the Bash `ca`, then
  records stdout, stderr and the exit code of every read-only command, every `--help` and
  the usage errors. `normalize.sh` replaces times, keys and serials with placeholders.
  `tests/golden/expected/` holds the 1.2.2 recordings.
- `CA_BIN=<rust ca> bash tests/golden/capture.sh --check` replays the captures through
  another binary and fails on any difference.
- `tests/golden/rust-covered` lists the recordings the Rust `ca` must already match; CI
  (`rust.yml`, job `golden`) enforces it, and the list grows each phase.
- The recordings show the usual case. `tests/golden/compare.sh` (CI, job `golden`) runs
  edge cases side by side with the Bash `ca` from one snapshot of the CA's files:
  filters, errors, empty and broken files, template overrides, failing and disabled
  certs, every HA role, and every ported command that changes something, with and
  without `--dry-run` and `--json`. Output, exit code, the files afterwards (registry and
  its `.bak`, state, `known_hosts`, templates, keys) and the audit entry must match. The
  only differences allowed are the version number, the clock and `mktemp` names.
- The control plane under the 1.2.x suites (CI, job `bats`): `tests/rust/bats-with-rust.sh`
  runs every `tests/unit` suite against a test build of the Rust `ca` (feature
  `test-backend`: it calls the suites' fake ssh and fake curl as lib/ssh.sh and
  lib/notify.sh call the real ones, and hands commands not ported yet to the Bash `ca`).
  Every test must pass except the listed, explained differences; a listed one that starts
  passing fails too. It runs again with the Rust agent on the fake nodes. Release builds
  have no test backend.
- `tests/rust/diff-vs-gnu.py` (CI, job `test`) holds the `--dry-run` registry diff to GNU
  `diff -u` (see "Deliberate differences").
- The node agent (CI, job `agent`):
  - `tests/rust/agent-vs-bash.sh` runs every request shape against the Bash agent and the
    Rust one under relocated roots (136 requests: parsing, fencing, each key type, trust,
    stage with and without intermediates, every activate and rollback outcome, config,
    the root helper's verbs, and its refusal of untrusted templates on the real paths).
    Replies, exit codes, stderr and the files left behind must match. It also holds every
    key file the agent writes (ec-p256, ec-p384, ed25519, RSA 2048/3072/4096) to the bytes
    openssl writes back for the same key and the ASN.1 shape of `openssl genpkey`'s, so
    nginx, haproxy and postgres load them as they load 1.2.x's.
  - `tests/rust/agent-system.sh` installs each agent for real (a `cert` user, the sudo
    rule, root-owned templates) and drives it the way sshd runs the forced command.
  - The 1.2.x control plane's own suites (`tests/unit/agent.bats`, `renew`, `operations`,
    `hostile`, `ha`, `nodeset`, `pools`, `observe`, `pki`, `profile`: 129 tests) run
    with the Rust agent on their fake nodes (`CA_AGENT_RUST=<dir>`): an old control plane
    driving a new agent, as during an upgrade.
  - `tests/rust/bootstrap-vs-bash.sh` opens the enrollment window with `node/install.sh`
    and with `ca-agent bootstrap` on the same host: a password login on port 2222 must
    give root through sudo, a second run must close the first window, and `cleanup.sh`
    must close the second. What each prints and leaves behind must match once the random
    user name, password and address are taken out. With `CA_BOOTSTRAP_EXPIRY=1` it also
    waits out a one-minute window.
  - `tests/rust/enroll-vs-bash.sh` enrolls the runner itself with the Bash `ca` and with
    the Rust one, each through a fresh window from `node/install.sh`: a plain run,
    `--json`, `--quiet` with `--host-key-fp`, dry runs, a wrong password and a wrong
    fingerprint. Output, exit code and the registry entry must match. Then, with the Rust
    `ca` and the 2.0 agent it installed: a cert issued, activated and checked with
    openssl, `node pin`, `node upgrade` (the same release, self-update off, a real
    self-update to a new release) and `node set` to a new address, renewing there.
- The built-in SSH client (CI, job `agent`): `tests/rust/ssh-vs-openssh.sh` runs the same
  29 cases through OpenSSH, exactly as lib/ssh.sh runs it (its options, `_ssh_guard`,
  `sshpass`, `scp -O`), and through `crates/ca-ssh`, against a throwaway sshd: first
  contact under `accept-new`, pinned and changed host keys, refused and unresolvable
  hosts, ed25519, ECDSA and RSA user keys, passwords, exit codes, signals, stderr,
  control characters, long lines, stdin, the output cap, the command timeout, scp uploads
  and their refusals, and the key scan. Stdout, exit code, the last line of stderr (what
  an operator is shown) and the known_hosts afterwards must match.
- Fuzzing (`fuzz/`, `tests/rust/fuzz.sh`; nightly and cargo-fuzz): every parser of what
  a node is sent: the request line (`agent_request`), the certificate and chain of
  `stage` against a trust bundle (`agent_stage`), the bundle of `trust`
  (`agent_trust`) and the revocation list of `crl` (`agent_crl`), each seeded with
  real requests and openssl-made chains and lists of every key type.
- SSH signatures (`crates/ca-pki/src/sshsig.rs`): 182 files with the verdict each must get
  (`tests/fixtures/sshsig`), most of them shared with StarWalk Horizon, which reads them
  with its own code; `ssh-keygen` both ways; and the fuzz target `pki_sshsig`. No command
  uses them yet.
- Later phases add:
  - the integration lab against both implementations;
  - mixed-version runs (the Rust control plane with Bash agents, mixed HA pairs);
  - upgrade and rollback runs between 1.2.2 and 2.0;
  - fuzz targets for the control plane's parsers of untrusted input (CSRs, node
    replies, registry and backup files).

## Deliberate differences

Where 2.0 does not print exactly what 1.2.2 prints, on purpose:

- **`--dry-run` diffs.** 1.2.2 shows a registry change as GNU `diff -u` of `jq -S`
  output. 2.0 has its own diff (GNU diff is GPL-3; this project is Apache-2.0), written
  from the published algorithm and checked against GNU diff in CI. A change in one place,
  which is what almost every command makes, prints identically (1,000 of 1,000 in the
  test). When one command changes several places at once, about 1 in 100 previews pairs
  equal lines differently; both previews are minimal and describe the same change.
- **`--pass-file` in the audit log.** 1.2.2 re-executes itself to drop privileges and
  records the descriptor it passed (`/dev/fd/10`); 2.0 drops privileges in-process and
  records the path that was given.
- **The sealed passphrase stays in memory.** When root runs `renew`, `doctor`,
  `cert revoke` or `profile apply` with a systemd-creds passphrase, 1.2.2 decrypts it
  and hands it to the re-executed, unprivileged copy on a descriptor. 2.0 decrypts it
  before dropping privileges and keeps it in memory; when a command re-issues certs in a
  child `ca renew` (`cert revoke`, `profile apply --renew`), the child gets it on a pipe
  (`CA_PASS_FD`), never in argv, the environment or a file.
- **`ca backup --format v2|legacy`** (new flag, `crates/ca-cli/spec/additions.sh`;
  recording `tests/golden/expected-2.0/005-help-backup.txt`). 2.0 writes backups in an
  authenticated envelope by default (`SWCABAK2`: PBKDF2-SHA256 600k, AES-256-GCM over the
  whole file, header included), so a changed byte is refused before anything is
  unpacked. The archive inside is 1.2.x's tar.gz, unchanged. `--format legacy` writes
  1.2.x's `openssl enc` envelope, which 1.2.x restores (for a rollback). `ca restore`
  reads both; 1.2.x refuses a v2 backup with its usual "Cannot decrypt" message.
- **Help text no longer says `ca tui` needs gum** (`spec_reword` in
  `crates/ca-cli/spec/additions.sh`; recordings `tests/golden/expected-2.0/001-help.txt`,
  `003-no-args.txt`, `065-help-tui.txt`). 2.0 draws the TUI itself, so the overview drops
  "(needs gum)" and `ca tui --help` drops it from the description and from `--once`.
- **`ca restore` is stricter and safer.** It unpacks in memory and writes nothing until
  every check has passed (1.2.x unpacked into a temporary directory, passphrase
  included). It refuses archives with anything but regular files and directories
  (symlinks, hard links, devices), absolute paths or `..`, and files `SHA256SUMS` does not
  list (each reported as `./<path>: not listed in SHA256SUMS`); 1.2.x extracted these.
  Mismatched checksums are reported as `sha256sum -c` reports them.
- **Backups of a CA whose root key is offline restore.** After `ca pki root export
  --remove` there is no `CA_KEY_ENC`; 1.x stopped with `Backup has no CA key at`. 2.0
  checks the intermediate key instead, so it restores those backups, including ones 1.x
  made.
- **`ca backup` leaves out what it can't archive faithfully.** A symlink or special file in
  the data directory is reported (`Not backed up …`) instead of being archived as a link.
- **`ca init` makes the PKI itself.** "Creating PKI with step..." is now "Creating the
  PKI..."; the intermediate key is PKCS#8 PBES2 rather than step's MD5-derived PEM (1.2.x
  opens both); step-ca's server files (`pki/config`, `pki/db`, `pki/templates`), which
  StarWalk CA never used, are not written. With `--keep-plaintext-root` the kept key is
  likewise PKCS#8 PBES2.
- **`ca pki use-intermediate --revert` without `CA_KEY_ENC`** exits 3 with "The root key is
  not on this host …"; 1.2.2 stopped on an unbound variable (exit 1).
- **A name that does not exist exits 3, in every command.** 1.2.x exited 1 for a missing node,
  route or service (`node show`, `route show`, `service`, `cert add`, `status --node`) and 64 for
  a missing profile or service template; `cert show` already exited 3, as `docs/cli.md` says an
  unknown target does. Scripts that test for exit 1 or 64 there need to test for 3.
- **The node agent** answers every request as 1.2.x's does (`tests/rust/agent-vs-bash.sh`),
  except:
  - It checks a payload in memory before writing it. 1.2.x copied stdin into
    `/var/lib/ca-agent/staging/` first and left the copy there when the check failed
    (`<id>.crt`, `config-<name>`).
  - `trust` refuses a bundle with a `CERTIFICATE` block that is not a certificate (`ERR the
    bundle holds something that is not a certificate`). 1.2.x checked only the first
    one, staged the rest, and every later `stage` on that node then failed.
  - A health command that is not installed fails with `<command>: command not found`,
    without the path of `activate.sh` (which 2.0 does not ship). The root helper's
    `exec` failure has no line number (`ca-agent-priv: exec: <command>: not found`).
  - `own` changes ownership itself, never following a symlink, and resolves `owner` and
    `group` from `/etc/passwd` and `/etc/group`. An account only a directory service
    (LDAP, SSSD) knows is reported as an invalid user, as `chown` reports a missing one.
  - Keys are the same PKCS#8 PEM; a P-384 CSR is signed with SHA-384 (openssl used
    SHA-256). `hello` still reports `openssl` when it is installed, and nothing when not.
- **`ca-agent bootstrap`** (1.2.x: `node/install.sh`) opens the same window, with the same
  files, accounts, sudo rule and output, except:
  - It must be run as root (`sudo ca-agent bootstrap`); 1.2.x ran as any user and
    prefixed every step with `sudo`.
  - It needs neither openssl, sed nor awk: names, passwords, host key fingerprints and the
    address are made natively.
  - Port 2222 is checked before anything changes, unless an earlier window holds it (that
    one is closed first, as 1.2.x did). 1.2.x checked only when opening the window, after
    the accounts were made.
  - The sudo rule is checked by `visudo -cf` before it is put in `/etc/sudoers.d`; 1.2.x
    wrote it there first and removed it if the check failed.
- **`ca renew`** does what 1.2.x does, step by step and line by line, except:
  - The node's CSR is parsed strictly and its signature checked, and its key type must be
    the profile's, before only its public key is signed (step signed any valid CSR).
    Refusals read `failed to sign <id>: …`, 1.2.x's step failures `step failed to sign <id>: …`.
  - Nothing is written for the signing key: it is decrypted into memory for the run and
    zeroed after it (1.2.x wrote a 0600 plaintext copy to `CA_RUN_DIR` and shredded it).
  - A legacy (non-agent) node's key is PKCS#8 (`PRIVATE KEY`), like the agent's; step
    wrote SEC1/PKCS#1 for EC and RSA. Every service reads both.
  - SIGINT/SIGTERM end the run without an audit entry (1.2.x trapped them and recorded
    exit 130); the key never was on disk, and the renew lock goes with the process.
  - Webhooks are sent by the binary (HTTP/1.1, TLS on AWS-LC, the system trust store,
    `https_proxy`/`no_proxy` as curl reads them); 1.2.x ran curl. Mail still goes to
    `mail`, `mailx` or `sendmail -t`.
  - Handing the new state to an HA standby right after the run comes with phase 5; until
    then the HA timer carries it.
- **The agent bundle** (`ca node add`, `ca node upgrade`, `ca node bundle`) is the same
  self-installing script around `node/agent/install-agent.sh`, but it carries the native
  agent, built for every architecture `ca` supports (`bin/x86_64/`, `bin/aarch64/`,
  embedded in `ca` at build time, `CA_AGENT_EMBED`); the installer picks the node's by
  `uname -m` and no longer needs openssl for it. The release a node is checked against
  is `<ca version>+<hash>` (1.2.x: `node/AGENT_VERSION`'s), the hash still covering every
  file the bundle carries, overridden templates included.
- **`ca node upgrade` of a 1.x agent** that allows self-update is refused with what to do:
  a 1.x agent reads at most 256 KiB of a request and a 2.0 bundle is larger, so the step
  to 2.0 is made by hand once (`ca node bundle`, `sudo bash agent.sh` on the node, then
  `ca node upgrade <node>` records it), as for nodes that do not allow self-update. The
  2.0 agent takes a bundle of up to 64 MiB through `self-update`; every other request
  stays at 256 KiB.
- **`ca node add`** logs in to the bootstrap window once, for detection, installation and
  closing; 1.2.x logged in three times. What it prints, its exit codes and the registry
  entry are 1.2.x's (`tests/rust/enroll-vs-bash.sh`).
- **`ca doctor`'s Tools section** is one check (`binary`: "ca <version>: one static binary
  — no jq, ssh, openssl or step needed") in place of 1.2.x's checks for bash, jq, ssh,
  openssl, flock, column, step, setpriv and gum, none of which 2.0 uses. Every other
  section prints what 1.2.x prints. Like `status --live`, it compares a node's agent with
  the 2.0 agent release (see "The agent bundle"), and an HA standby with the 2.0 release
  (a standby still on 1.2.x gets "the standby runs 1.2.x, this host 2.0.0": upgrade both).
- **Releasing a standby fences the host and shreds its CA keys.** `ca ha standby rm` (and
  `ca ha standby leave` on the standby itself) used to clear the role and leave the host
  reading `standalone` with the CA key, the sealed passphrase, the node keys and the
  renew timer, so it could go on signing. The released host now reads `fenced` with
  `released: true`, its `ca-renew.timer` and `ca-ha.timer` are disabled, and the keys
  directory, `pki/secrets`, `secrets` and the systemd credential are shredded (places named
  by this host's own layout, never a path from the replicated `ca.conf`). It can be
  enrolled again without `--force`; `ca ha promote` is refused on it. A `role.json` that is
  there but cannot be read as a role reads `damaged` and refuses every change; no file is
  still `standalone`.
- **`ca ha standby add` without `--primary-addr`** asks the kernel which address a
  connection leaving this host would use (a UDP socket's local address after `connect`,
  which sends nothing) in place of `hostname -I | awk '{print $1}'`; same answer on an
  ordinary host, and `--primary-addr` always overrides it.
- **`ca migrate --layout`'s step-PKI path rewrite** walks the copied `pki/config` tree and
  replaces every literal occurrence of the old step directory with the new one itself
  (1.2.x: `grep -rlF "$step_src" | xargs sed -i`), native, with the same effect.
- **`ca upgrade` installs 2.0.0 and later only.** A version before 2.0.0 is refused before
  anything is downloaded (exit 3), and so is a `--file` tarball whose `lib/core.sh` names one.
  A tarball whose `ca` is not an ELF binary for this machine's architecture is refused before
  anything is installed (exit 1), so `/usr/bin/ca` can never end up unable to start. 1.2.x's
  paths for CA-Control-Plane releases (1.1.x and earlier) and for 1.2.x's single tarball and
  `_all`/`noarch` packages are gone, as is the `CA_OLD_PREFIX`/`CA_OLD_SNAPSHOT_DIR` handling.
  `--rollback` still runs whatever release `previous` points at, 1.2.x included.
- **`ca uninstall`'s refusal and `ca upgrade`'s install kind** report the path this binary
  actually runs from (`code_dir`, canonicalized); 1.2.x always reports its own. Running
  the Bash and the Rust `ca` from different places (as the test suites do) can print a
  different path in the same message; the wording around it is identical.
- **`ca upgrade`/`ca update` still shell out to `curl`, `apt-get`/`dpkg-deb`/`dpkg-query`,
  `rpm`/`dnf`/`yum`, `cosign` and a downloaded `install.sh`** — fixed binaries, fixed
  argv, no shell interpolation of anything hostile — rather than using the native HTTPS
  client (`ca renew`'s webhooks) or `crates/ca-core::archive`'s own tar/gzip for the
  *download*: GitHub's release and checksum files are fetched exactly as 1.2.x fetches
  them, which is also what `tests/unit/update.bats`'s fake-`curl`-on-`PATH` fixture
  expects. The downloaded tarball is still unpacked natively (no `tar -xzf` call;
  `archive::gunzip`/`untar`), and every checksum is computed natively
  (`ca_pki::keys::sha256_hex`, no `sha256sum` call).
- **A tarball install's "current version"** is the name of the release directory
  `$CA_PREFIX/current` points at (as 1.2.x reads it); a package install's is this
  binary's own compiled-in version. Running a 2.0.0-dev build against a fixture whose
  `current -> releases/1.2.2` (a tarball install) reports "1.2.2 → 9.9.9"; the same
  build pretending to be an installed package (no such directory to read) reports its
  own version as current. 1.2.x and 2.0 agree whenever the binary on disk is in fact the
  version its own directory or package record says it is, which is always true outside
  a mixed-binary test fixture.
- **`ca tui` draws itself** (`ratatui`/`crossterm`) instead of shelling out to `gum`
  (1.2.x's `lib/tui.sh`): the dashboard, every menu, confirm and pager are rendered
  in-process, in the alternate screen, not scripted answers fed to an external program.
  The menus themselves are real: arrow keys move a highlighted selection (no gum-style
  type-to-filter), `y`/`n` or arrows pick a yes/no confirm (default "Yes", matching
  `gum confirm`), and a pager scrolls with the arrows, page up/down, `g`/`G` or home/end.
  Every write command it runs is still the same `ca ...` invocation, with the same
  confirm-then-`--yes` pattern as 1.2.x call site by call site, and the screen steps
  aside (leaves the alternate screen, cooked terminal) for as long as it runs, so a
  command's own prompts — `ca node add`'s host key fingerprint question — still reach
  the user directly. `doctor.rs`'s claim that 2.0 needs none of 1.2.x's external tools,
  gum included, now holds without exception.
- **`ca metrics`'s node-keyed series are sorted by node name.** `status --live` probes
  nodes concurrently (eight at a time here; 1.2.x's own background subshells), so which
  node's result lands in `state.json` first is a race in both implementations; a metric's
  label set carries no order by the Prometheus text format's own definition, so nothing
  reads this as meaningful. 1.2.x's own order is whatever that race happens to produce, run
  to run; 2.0's is always the same for the same nodes.

## Phases

| Phase | Scope | Status |
|---|---|---|
| 0 | Workspace, CI, budgets, this contract, golden recordings | done |
| 1 | Config, registry, state, templates; read-only commands | done. 1a: the CLI (every `--help`, the overview, usage errors, the privilege gate, `version`, `completion`). 1b: `list`, `node`/`cert`/`route` `ls` and `show`, `template`, `profile ls`/`show`, `status`, `metrics` (and `--write`), `audit`, `pki status`, `trust show`, `ha status`. Left for later phases: `status --live` (4), `ha status --live` (5). Upgrading a schema-1 registry came with phase 4 |
| 2 | PKI: key formats, signing, `init`, `pki`, `backup`/`restore`, registry-changing commands | 2a done: the write path (registry and state writes under the same locks as 1.2.x, atomic, with `.bak`; the audit log; the standby guard; `--dry-run` diffs) and the commands that change only the registry and templates: `service add/set/rm`, `cert add/rm/enable/disable`, `route add/rm`, `route member add/rm`, `profile new/set/rm/reset/apply`, `node rm`; plus `service ls`, `notify show`, `route snippet`. Not yet: `--install`, `--renew` and `cert revoke` (they need the agent and renewal engine, phase 4); handing a change to the HA standby right away (phase 5; the HA timer still carries it). 2b done: key formats and signing (`crates/ca-pki`): reads 1.2.x's root key (`openssl enc` around step's PEM) and intermediate key (legacy encrypted PEM), writes PKCS#8 PBES2 (PBKDF2-SHA256 600k, AES-256-CBC) that 1.2.x's `openssl pkey` opens, generates ec-p256/p384, ed25519 and RSA keys, verifies CSRs (signature first; key type must match the profile; RSA < 2048, P-521, RSA-PSS refused), and issues leaf and CA certs whose TBSCertificate is byte-identical to step's for every key type, EKU and CN shape (`tests/rust/pki-vs-step.sh`, 116 checks, in the CI golden job). 2c done: `init`, `pki use-intermediate`, `pki root export`, `backup`, `restore` (see "Deliberate differences"). Checked side by side with 1.2.2 and across versions by `tests/rust/init-vs-bash.sh` (32), `tests/rust/backup-vs-bash.sh` (58) and 32 `pki` cases in `tests/golden/compare.sh`. Left for phase 4: upgrading a schema-1 registry |
| 3 | Node agent (`ca-agent`, `ca-agent-priv`, `ca-agent bootstrap`) | 3a done: `ca-agent` and `ca-agent-priv` (`crates/ca-agent`): every verb of docs/agent-protocol.md, `activate.sh` folded into the agent, keys and CSRs made natively, chains checked like `openssl verify -untrusted`, template commands run without a shell. Static, 1.8 MB and 0.5 MB. Checked request by request against the Bash agent, installed for real, and under the 1.2.x control plane's tests (see "How it is checked"). 3b done: `ca-agent bootstrap`, the enrollment window of `node/install.sh` (`tests/rust/bootstrap-vs-bash.sh`); key files checked against openssl's for every key type; fuzz targets for the request line, `stage` and `trust` (`tests/rust/fuzz.sh`). Left for the lab: the 1.2.2 control plane enrolling and renewing through the Rust agent on the Debian and Arch VMs. The bundle a 2.0 control plane sends came with phase 4 |
| 4 | Built-in SSH, the renewal engine, enrollment, `status --live`, `doctor` | 4a done: the SSH client (`crates/ca-ssh`, russh with AWS-LC): exec channels only, never forwarding, an agent, a pty or a server-opened channel; host keys checked against the managed known_hosts (`yes` and `accept-new`, pinned types asked for first, first pins written as OpenSSH writes them); keys and passwords; `_ssh_guard`'s limits and cleaning; scp uploads with the classic protocol; key scans. Algorithms: mlkem768x25519, curve25519 and NIST ECDH; chacha20-poly1305 and AES-GCM; ed25519, ECDSA and RSA-SHA2 (no SHA-1, CBC or DH groups). Matches OpenSSH case by case (`tests/rust/ssh-vs-openssh.sh`). 4b done: `ca renew` (lib/renew.sh: selection, due, jobs and rolling groups, `--parallel`, the lock, the signer, hello and trust, stage and activate, halted groups, retries, results, state, the report, exit codes), notifications (webhooks with a built-in HTTPS client, mail; report once, repeat, recover), metrics after a run, the renew audit entry, and the schema 1 → 2 registry upgrade on first use (byte-identical to 1.2.x's). Checked by the 1.2.x suites themselves: a test build (feature `test-backend`) drives their fake nodes and hands what it lacks to the Bash ca; the other tests pass but for a short list of differences, each with its reason (`tests/rust/bats-with-rust.sh`, CI job `bats`), with the Bash agent and with the Rust agent on the nodes. 4c done: the agent bundle (the native agent for x86_64 and aarch64 inside `ca`), `node add` (enrollment through the bootstrap window: host key pinning, the password login, the agent installed, the hello over the new key, the window closed), `node pin`, `node set`, `node upgrade`, `node bundle`; enrollment checked side by side with the Bash `ca` on a real window and sshd, then a renewal and every node verb against the 2.0 agent it installed (`tests/rust/enroll-vs-bash.sh`, CI job `agent`). 4d done: `status --live` (every node asked, eight at a time: agent hello and inventory, or the legacy status script; a reply that does not parse makes the node "unreadable", as in 1.2.x; the drift list; what each node answered kept in state.json) and `doctor` (every section, the node and standby checks over the built-in SSH client; see "Deliberate differences"). Checked by the 1.2.x suites, side by side with the Bash `ca` on their fake nodes, and on the golden lab's real nodes (`tests/golden/compare.sh`: healthy, `--check`, a node down). 4e done: `trust push` (the renew lock, hello and trust, then each service re-activated, with retries), `cert revoke` (the revocation record, re-issue through a child `ca renew`, or `--remove` from the node and the registry), `notify test`, `profile apply --renew`, `route snippet --install` (ca's include files written through the agent's `config` verb, where the node allows it); each checked side by side with the Bash `ca` (stdout, stderr, exit code, state, registry and node files). Phase 4 is done: every 1.2.x command runs in 2.0 without the Bash `ca`, except `ha` (phase 5), `upgrade`, `update`, `migrate`, `uninstall` (phase 6) and `tui` (phase 7). |
| 5 | HA | done: `ha standby add` (pins the standby's host key, checks it runs the same release, makes the HA key if there is none yet, hands the sealed CA passphrase over through `ca ha adopt`, first sync, enables `ca-ha.timer`), `ha standby rm`, `ha sync`, `ha check`/`ha run` (the timer's job), `ha promote` (raises the epoch, fences every agent node at once), `ha status --live`, and `ha recv`/`ha adopt`, the standby's side (docs/ha.md). The payload is a deterministic tar.gz built with the same `archive` module as `ca backup` (so a 2.0 primary's payload and a 1.2.x one are both just tar.gz; see "Deliberate differences"); every entry is checked against the fixed set of names before anything on disk is touched, and a command on a standby or fenced control plane is refused with the same message in every phase. A primary hands a change to its standby right away (`ha_push_after_change`), from every command that writes the registry or state and from `ca renew`'s own housekeeping. Checked by the 1.2.x `ha.bats` suite (CI job `bats`), with the fake standby running the same `ca` as the one under test — enrolling, syncing (an unchanged state is only a heartbeat, a failing link is reported and recovers), the nine hostile-payload cases `ha recv` refuses, the standby guard, profile replication, stale-primary alerts, automatic and manual takeover with fencing, a fenced primary learning it, re-adopting it as the new standby, `ha standby rm`, and `doctor`/`audit`: 20 of 20, with the Bash agent and with the Rust agent on the nodes. Left for the lab: a 2.0 primary and a 1.2.x standby (and the reverse) on the Debian and Arch VMs. |
| 6 | `upgrade`/`update`/rollback, `migrate`, `uninstall`, packages | done: `ca migrate --registry` (the existing schema 1 → 2 upgrade path, reused) and `ca migrate --layout` (the v0.1/v0.2 legacy tree moved to FHS: node keys, `known_hosts`, the registry rewritten with `state/keys/` paths, step-PKI or a bare root cert copied and its config paths rewritten, the CA key re-verified against its passphrase before anything is switched over, `ca-renew.timer` enabled, the old tree kept beside it, renamed); `ca uninstall` (the refusal off an install.sh release, the removal plan, `--dry-run`, the typed "PURGE" prompt, stopping and removing the systemd units, sysusers/tmpfiles conf, the prefix trees and, with `--purge`, config/data/the system user); `ca upgrade`/`ca update` for tarball installs (download or `--file`, SHA256SUMS plus an optional cosign signature, extraction, a pre-upgrade snapshot, the installer, pruning old releases, `--rollback`, `--list`) and for `.deb`/`.rpm` package installs (checksum-verified `apt-get`/`dnf`/`yum` install, downgrade or reinstall). Checked by the existing `migrate.bats` and `update.bats` suites (a handful of known `$CUR`-vs-this-binary's-own-version differences, see "Deliberate differences") and three dedicated side-by-side suites with no shared coverage: `tests/rust/migrate-layout-vs-bash.bats`, `uninstall-vs-bash.bats` (the dry-run and refusal paths only — the real removal touches fixed system paths no test fixture can safely own) and `upgrade-file-vs-bash.bats`. Phase 6 is done. |
| 7 | `ca tui` without gum | done: a native terminal UI (`ratatui`/`crossterm`, MIT-licensed, no OpenSSL, no shell) — no external program at all, not even a gum wrapper: the dashboard, every menu, text field, yes/no confirm and pager are drawn in-process. `--once` is unchanged (plain text, no terminal needed). Every change is still an ordinary `ca ...` command run in the foreground (the screen steps aside for it, so `ca node add`'s own host-key prompt still reaches the user), with the same confirm-then-`--yes` pattern as 1.2.x, call site by call site (see "Deliberate differences"). Checked by `tests/rust/tui.bats` (`CA_TUI_KEYS`, a scripted key sequence that replaces the real terminal — see `crates/ca-cli/src/cmd/tui/term.rs`'s module doc), behind the same fixtures (fake nodes, fake ssh) as 1.2.x's own `tui.bats`, whose gum-protocol tests no longer apply to a UI with no gum (`tests/rust/bats-with-rust.sh`'s `KNOWN` list says why, test by test). |
| 8 | Full parity, fuzzing, security review, beta, v2.0.0 | **Parity**: every one of the 65 command paths `cli_begin` declares in `commands/*.sh` dispatches to a native Rust implementation (`crates/ca-cli/src/cmd/mod.rs`) — nothing falls back to the Bash `ca` in a release build. Flag parity is structural: `spec_data.rs` is generated from the same `cli_opt` declarations (`crates/ca-cli/spec/extract.sh --check`, gated in CI). Left outside this container's reach: the 1.2.2 control plane enrolling through the Rust agent, and a 2.0/1.2.x HA pair, on the real lab VMs (phases 3 and 5's own "left for the lab" notes) — CI, the golden lab job and every side-by-side suite cover everything that does not need real hardware. **Security review**: three focused passes (secret handling; every hostile-input parser — a node's replies, an HA peer's payload, a downloaded release; process spawning and SSH host-key pinning). One accepted, documented limitation (the keyboard-interactive SSH auth fallback in `crates/ca-ssh/src/client.rs` hands a password to russh's own `Vec<String>`-by-value API, which we cannot zero after the call takes ownership). One real gap found and closed: `archive_tar` and `pki_csr`, two new fuzz targets for hand-written parsers of hostile input that had none (the tar.gz reader shared by backup/restore, the HA payload and `ca upgrade`'s downloaded tarball; a node's CSR during `ca renew`) — 5 fuzz targets in all, each run clean for 180s with millions of executions. No findings on process spawning (every `Command::new` is a fixed program name, every dynamic value its own argv element, never `sh -c`) or host-key pinning (an existing pin can never be silently overwritten). **Beta**: `v2.0.0-beta.1` — a release pipeline now exists (`.github/workflows/release.yml`'s `rust-agents`/`rust-tarball`/`release-rust` jobs, gated on whichever of `lib/core.sh`'s or `Cargo.toml`'s version the pushed tag matches) that builds a static `ca` per architecture, with both agents embedded, and ships it the same way `ca upgrade`/`install.sh` already expect: the same tarball layout a Bash release ships (unchanged `install.sh`, so no change needed there), `ca` swapped for the compiled binary, `lib/core.sh`'s version line (what `install.sh` and `release_version()` both read) bumped to label the release — one tarball per architecture now, since a compiled binary is not interpreted like Bash (`starwalk-ca-<version>-<arch>.tar.gz`; `upgrade.rs`'s `is_rust_release`/`arch`, versions before 2.0.0 keep the one-tarball naming for rollback). Verified end to end on this container: assembled the tarball, ran the unmodified `install.sh` against it, upgraded a real 1.2.2 install to `2.0.0-beta.1`, then rolled back to 1.2.2 with `ca upgrade --rollback`, both cleanly. `v2.0.0` (dropping "beta") follows once the lab items above are done. A Docker image (`packaging/docker/Dockerfile`, `docker-compose.yml`) ships alongside the native install for anyone who wants a container instead: one non-root user, `CA_HOME=/data` (the "single" layout, so none of `gate.rs`'s root/`ca`-user split applies), built and run for real in CI (job `docker`, since neither Docker build nor run works in the container this was written in). |
