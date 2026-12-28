# The compatibility contract

What stays the same for all of 2.x, so that your scripts, your files and your nodes keep working after
an upgrade. Something may be added; nothing listed here is removed, renamed or given another meaning
before 3.0. A change that touches it changes this document in the same pull request.

2.0 took these promises over from 1.2.2, the last release written in Bash, and kept to them while the
program was written again in Rust. Where 2.x differs from 1.2.2 on purpose is
[at the end](#deliberate-differences).

## Decisions

| | |
|---|---|
| SSH | Built in (`russh`). No OpenSSH client, no `sshpass`, no `ssh_config` |
| Crypto | AWS-LC (`aws-lc-rs`), statically linked. OpenSSL bindings are banned |
| Upgrades | In place, over 1.2.x too, and back again with `ca upgrade --rollback` (tarball installs). `ca upgrade` installs 2.0.0 and later only |
| Output | `--json` is for programs and gains keys only. What a person reads may change in any release ([output](../output.md)) |

## What is frozen

1. **The command line.** Every command and flag in `ca help --json`, the global flags (`--json`,
   `--dry-run`, `--yes/-y`, `--quiet/-q`, `--no-color`, `--help/-h`), and the exit codes:

   | Code | Meaning |
   |---|---|
   | 0 | ok |
   | 1 | failed (renew: some targets failed) |
   | 2 | renew: every target failed |
   | 3 | precondition failed (config, CA key, lock, unknown target) |
   | 64 | usage error |

   The table of commands is `crates/ca-cli/src/spec_data.rs`: `--help`, `ca help --json` and the shell
   completion all come from it. Commands that are marked internal there, and `ca ha recv`, which a
   primary runs on its standby, are not for people and not part of this.

2. **Output.** The keys of every `--json` document, their order and what they mean. A command may gain
   keys, only at the end of an object. What a person reads is not part of the contract: tools read
   `--json`.
3. **Files**, with their formats, owners and modes ([layout](../architecture.md#layout-and-privileges)):
   - `/etc/ca/ca.conf` and `ca.local.conf`: `KEY="value"` lines, parsed and never sourced, with the
     keys and value rules in [configuration](../configuration.md).
   - `registry.json` (schema 2) and `state.json`: their fields, and that they are written atomically
     under a lock.
   - Templates for services, profiles and snippets, and your overrides under `/etc/ca/templates/`,
     with the snippet syntax (`{{name}}`, `{{#list}}…{{/list}}`). The shipped templates are compiled
     into `ca`; the copy in the release directory is there to read.
   - `known_hosts` (OpenSSH format), node keys (OpenSSH ed25519), `audit.jsonl`, `issued/`, the
     metrics file.
   - The [ledger](../ledger.md) and the [exports](../exports.md) have formats of their own, with their
     own rules in those documents.
4. **Key formats.** `ca` reads every key 1.2.x wrote:
   - `keys/root_ca_key.enc`: `openssl enc -aes-256-cbc -pbkdf2 -iter 600000` (`Salted__` header,
     PBKDF2-HMAC-SHA256) around an encrypted PEM.
   - `pki/secrets/intermediate_ca_key`: legacy encrypted PEM (`Proc-Type: 4,ENCRYPTED`, `DEK-Info:
     AES-256-CBC`), as `step` wrote it.
   - Backups in the `openssl enc` format around a tar.gz.
5. **The way back to 1.2.x.** 2.x writes the files both have in a form 1.2.x reads, except a backup:
   - New CA keys are PKCS#8 `ENCRYPTED PRIVATE KEY` (PBES2, PBKDF2-HMAC-SHA256 with 600,000
     iterations, AES-256-CBC), which `openssl pkey` opens too.
   - New backups are in an authenticated format (AES-256-GCM, key from PBKDF2-HMAC-SHA256) that 1.2.x
     cannot read. `ca backup --format legacy` writes the old one; `ca restore` reads both.
   - What is worth knowing before you go back, also to an earlier 2.x, is in
     [migrating between releases](../migration.md).
6. **Certificates**, for every profile, key type and EKU:
   - Leaf: subject `CN=<cn>`, SANs, key usage `digitalSignature` (critical; plus `keyEncipherment` for
     RSA), EKU from the cert's type, `CA:FALSE`, the profile's lifetime.
   - Root: `CA:TRUE, pathlen:1`, key usage `keyCertSign, cRLSign` (critical), 10 years.
   - Intermediate: `CA:TRUE, pathlen:0`, otherwise the same.
7. **The node protocol** ([agent protocol](../agent-protocol.md)): requests `<epoch> <verb> [args]`,
   `|`-separated replies, `OK`/`ERR`, exit codes, epoch fencing, the files on a node, and the single
   sudo rule. An older agent goes on being renewed after the control plane is upgraded, a 1.2.x one
   included. `hello` reports what an agent can do in `AGENT|caps|`; a control plane uses anything newer
   than that line only when the node lists it. New keys in a reply are additive, so a reader ignores
   keys it does not know.
8. **The HA protocol** ([high availability](../ha.md)): the verbs of `ca ha recv`, the tar.gz payload
   with its fixed names and sha256, and the checks before anything is replaced. It stays compatible so
   that a pair goes on talking while one host is upgraded and the other is not yet. It is not for
   running two releases side by side: `ca ha standby add` wants the same release on both.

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

- **No unsafe code.** `unsafe_code = "forbid"` in `Cargo.toml`, so the compiler refuses it. What needs
  the kernel (becoming the `ca` user, `no_new_privs`, not dumpable, no core files) goes through
  `rustix`.
- **Secrets** are zeroized on drop. `ca` never puts them in argv, in the environment of a program it
  starts, or in a log. The signing key is decrypted in memory, per run, and never written unencrypted.
- **No shell.** Commands from service templates are split on whitespace and executed directly.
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
  - Every signature is written to the [ledger](../ledger.md) before the certificate is written
    or sent, and flushed. If the record cannot be written, or the ledger does not verify against
    its head, nothing is signed.
  - A certificate that already ends when its CA does is not renewed again: a new one would end the
    same day. Rotate the CA (`ca doctor` warns well before).
- **SSH.**
  - Exec channels only; there is no code to request forwarding, an agent or a pty.
  - Host keys are pinned, and only after a person has confirmed the fingerprint; an unknown or changed
    key is refused.
  - Modern algorithms only, with strict key exchange (the Terrapin fix).
  - Password authentication only for the enrollment window and the first login on a standby.
- **Dependencies** are few and deliberate.
  - `Cargo.lock` is committed and every build uses `--locked`.
  - `cargo deny` (`deny.toml`) and `cargo audit` gate every PR.
  - OpenSSL bindings are banned.
- **Lints:** `clippy -D warnings`; no `unwrap`, `expect` or `panic` outside tests
  (`Cargo.toml`, `[workspace.lints]`). Release builds abort on panic.
- **Releases** are verified on every `ca upgrade`: the checksums, which `ca` computes itself, and the
  sigstore signature over `SHA256SUMS` against the release workflow's identity, which the `cosign`
  program checks. Without `cosign` the upgrade is refused unless `--allow-unsigned` is given, because
  the checksum list comes from the same place as the release and says nothing about who built it. A
  `cosign` that a swapped signature file can fool (GHSA-fx35-mq7g-6g98) is refused with
  `--allow-unsigned` too.

## Lightness targets

Checked in CI by `tests/rust/budgets.sh`:

| | Budget |
|---|---|
| `ca` (including the agent binaries it carries for nodes) | ≤ 15 MB, static |
| `ca-link` | ≤ 4 MB, static |
| `ca-agent`, `ca-agent-priv` | ≤ 3 MB each, static (built with the `release-agent` profile: aws-lc's size-optimized build) |
| `ca version` start-up | ≤ 10 ms |

## What the binaries need

- **Control plane:** nothing from outside the binary to sign, renew and send webhooks. It uses
  `systemd-creds` and `systemctl` where systemd exists. `ca upgrade` runs `curl`, `cosign` and, for a
  package, the system's package manager. `NOTIFY_MAIL` needs `mail`, `mailx` or `sendmail`.
- **Nodes:** `sshd` and `sudo` (one fixed rule), plus each service's own tools (nginx and
  so on). The agent makes keys and CSRs and checks chains itself: no openssl. Installing
  or updating it runs a bundle with `bash`.

## How it is checked

All of this runs in CI ([how to run it](../../CONTRIBUTING.md#checks-to-run-before-a-pull-request)):

| What | Where |
|---|---|
| Logic, parsers and formats | Unit tests in every crate (`cargo test`). Two of them compare a document with the program: the table of `ca doctor` checks above, and the exit codes in [cli.md](../cli.md#exit-codes) |
| Every command, with its output, exit codes, files and audit entries | `tests/unit`, run by `tests/rust/bats-with-rust.sh` against a test build of `ca`. The nodes in it are fake, the agent on them is the real one |
| What needs root or a real terminal: the drop to the `ca` user, `ca link` with its two accounts, `ca upgrade` and `--rollback`, `ca uninstall`, `ca tui` | `tests/rust/*.bats` |
| The whole thing on Debian, Rocky and Arch nodes with real sshd and nginx: enrolling, mTLS traffic, failed reloads, revocation, backup and restore, upgrade and rollback, a standby that takes over | `tests/integration`, the Docker lab |
| A server with SELinux, and a power cut while it is being enrolled | `tests/vm/selinux.sh`, on a virtual machine with Rocky Linux, every week |
| What a 1.2.2 user has | `tests/fixtures/ca-1.2.2`, a CA and a backup made by the real 1.2.2. `tests/rust/pki-fixtures.sh` opens its keys and signs with them, and the lab restores the backup and renews. The lab also opens a `--format legacy` backup with plain `openssl` |
| The `--dry-run` diff | `tests/rust/diff-vs-gnu.py` compares it with GNU `diff -u` |
| Hostile input: requests to the agent, certificate chains, revocation lists, CSRs, archives, signatures | Seven fuzz targets in `fuzz/`, every night and when that code changes (`tests/rust/fuzz.sh`) |
| SSH signatures, which [exports](../exports.md) carry | `tests/fixtures/sshsig`: 182 files with the verdict each must get, and `ssh-keygen` in both directions |
| Size, start-up, static linking | `tests/rust/budgets.sh` |
| Installing on bare Debian and Rocky, from the tarball and from the packages | `tests/rust/install-release.sh`, `tests/package/check.sh` |

While 2.0 was written, each command, the agent, the SSH client and enrolling were also run side by side
with the Bash version and had to give the same result. Those scripts left the repository together with
the Bash version.

## Deliberate differences

Where 2.x does not do what 1.2.2 did, on purpose. Coming from 1.2.x, start with
[the migration guide](../migration.md#from-12-to-20-the-rust-rewrite).

**What a script may notice**

- **What a person reads was redesigned** in 2.1. Match on `--json`, not on the text.
- **A name that does not exist exits 3, in every command.** 1.2.x exited 1 for a missing node,
  route or service (`node show`, `route show`, `service`, `cert add`, `status --node`) and 64 for
  a missing profile or service template. Scripts that test for exit 1 or 64 there need to test for 3.
- **`ca pki use-intermediate --revert` without the root key** exits 3 and says so; 1.2.2 stopped with
  exit 1.
- **`ca doctor` has one check in its Tools section** (`binary`) in place of those for bash, jq, ssh,
  openssl, flock, column, step, setpriv and gum, none of which 2.x uses.
- **`ca metrics` sorts the series of nodes by name.** In 1.2.x their order was whichever node answered
  first.
- **`--dry-run` diffs** come from `ca`'s own code (GNU diff is GPL-3; this project is Apache-2.0). A
  change in one place prints as GNU `diff -u` prints it. When a command changes several places at once,
  about 1 in 100 previews pairs equal lines differently; both describe the same change.
- **`--pass-file` in the audit log** is the path that was given; 1.2.2 recorded a descriptor
  (`/dev/fd/10`).
- **A renewal stopped by SIGINT or SIGTERM** leaves no audit entry; 1.2.x recorded exit 130.

**Keys, backups and restoring**

- **`ca init` makes the CA itself.** The intermediate key is PKCS#8 (PBES2) and not `step`'s PEM with
  its MD5-based key derivation, and step-ca's server files (`pki/config`, `pki/db`, `pki/templates`) are
  not written.
- **The signing key and the sealed passphrase stay in memory.** 1.2.x wrote the decrypted key to a 0600
  file for the run and shredded it. When a command starts a second `ca` (`cert revoke`, `profile apply
  --renew`), that one gets the passphrase on a pipe.
- **Backups are authenticated** (`SWCABAK2`: PBKDF2-SHA256 with 600,000 iterations, AES-256-GCM over the
  whole file, header included), so a changed byte is refused before anything is unpacked. 1.2.x says
  "Cannot decrypt" to one. `--format legacy` writes the old format.
- **`ca restore` is stricter.** It unpacks in memory and writes nothing until every check has passed. It
  refuses anything but regular files and directories, absolute paths and `..`, and files that
  `SHA256SUMS` does not list.
- **A backup of a CA whose root key is offline can be restored.** 1.x stopped with `Backup has no CA key
  at`; 2.x checks the intermediate key instead, also in backups 1.x made.
- **`ca backup` names what it leaves out.** A symlink or special file in the data directory is reported
  and not archived.

**Nodes**

- **No host key is trusted on first contact** (since 2.2). `ca node add`, `node pin`, `node set` and
  `ha standby add` pin one after its fingerprint was confirmed, and a node without a pin is not
  contacted.
- **The node's CSR is parsed strictly.** Its signature is checked and its key type must be the profile's
  before its public key is signed; `step` signed any valid CSR.
- **The agent checks what it is sent before it writes it.** `trust` refuses a bundle that holds
  something that is not a certificate; 1.2.x looked at the first one only.
- **The agent runs a health command without a shell**, so one that is not installed fails with
  `<command>: command not found`.
- **`own` never follows a symlink**, and knows the accounts in `/etc/passwd` and `/etc/group` only. One
  that only a directory service (LDAP, SSSD) knows is an invalid user.
- **A CSR for a P-384 key is signed with SHA-384**; `openssl` used SHA-256.
- **The agent bundle** (`ca node bundle`, `ca node upgrade`) carries the agent for x86_64 and aarch64,
  and the node takes its own. Its version is `<ca version>+<hash>`; the hash covers every file in the
  bundle, your overridden templates included.
- **`ca node upgrade` of a 1.x agent** is refused with what to do instead: a 1.x agent reads at most
  256 KiB of a request, and the bundle is larger. That step is made by hand, once (`ca node bundle`,
  `sudo bash agent.sh` on the node). A 2.x agent takes up to 64 MiB.
- **The node installer and `ca-agent bootstrap`** open the same enrollment window. `ca node add` logs in
  to it once; 1.2.x logged in three times.

**High availability**

- **Releasing a standby fences it and shreds its CA keys** (since 2.2). `ca ha standby rm`, or `ca ha
  standby leave` on the standby itself, used to leave a host that could go on signing. Now it reads
  `fenced` with `released: true`, its timers are off, and the keys and the sealed passphrase are gone.
  It can be enrolled again without `--force`.
- **A `role.json` that cannot be read** is `damaged` and refuses every change; it used to count as
  standalone.
- **The environment cannot switch a guard off** (since 2.3): `CA_HA_BYPASS`, `CA_HA_BYPASS_SYNC`,
  `CA_HA_DIR` and `CA_AUDIT_FILE` are gone.
- **`ca ha standby add` without `--primary-addr`** takes the address a connection leaving this host
  would have, not the first one `hostname -I` lists.

**The program itself**

- **Webhooks are sent by `ca`** (HTTP/1.1, TLS on AWS-LC, the system's trust store, `https_proxy` and
  `no_proxy` as curl reads them). Mail still goes to `mail`, `mailx` or `sendmail -t`.
- **`ca upgrade` installs 2.0.0 and later only**, and nothing it cannot verify unless you add
  `--allow-unsigned`. A tarball whose `ca` is not built for this machine is refused before anything is
  installed. `--rollback` still goes back to whatever release was there before, 1.2.x included.
- **`ca tui` draws itself** and needs no `gum`. Every change it makes is still an ordinary `ca` command,
  run in the foreground, so that command's own questions reach you.
