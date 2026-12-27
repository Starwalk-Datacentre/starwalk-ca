# Changelog

## 2.5.1: servers with SELinux can be enrolled, and renewal comes back after a new install

Fixes only. Commands, flags, exit codes and `--json` are as they were, and the nodes need no upgrade. If you run a
standby, upgrade it too.

**Did a server lose power while you were enrolling it?** Look there for an account whose name starts with `bootstrap-`:
`getent passwd | grep '^bootstrap-'`. If there is one, remove it with
[these two commands](docs/security.md#control-plane--node), or run the new node installer, which removes it first.

**Enrolling a server**
- Servers with SELinux switched on can be enrolled. Until now the node installer stopped with "The bootstrap sshd did
  not start on port 2222". Tested on Rocky 9, Rocky 10 and Fedora 45. The SELinux policy of the server is not changed
  ([what is different there](docs/security.md#control-plane--node)).
- After a power cut while the enrollment window was open, its temporary account stayed on the server. Where the
  server's own SSH takes passwords, somebody with the password of that account could still log in and become root, for
  up to two days. Now it can do neither after a restart.
- If the temporary sshd does not start, the installer shows the reason.

**The packages**
- On Debian and Ubuntu, installing the package again after `apt remove` turns renewal back on. Until now
  `ca-renew.timer` stayed off, so nothing was renewed, and only `ca doctor` said so. **If it is off on your host
  already, an upgrade leaves it off:** `sudo systemctl enable --now ca-renew.timer` turns it on.
- A CA that is linked to a platform, went back to 2.4 and is upgraded again goes on sending by itself. After an upgrade
  with the 2.5.0 packages, `ca-link.timer` had to be started by hand.

## 2.5.0: signed snapshots of the CA, for an auditor or a platform

Somebody without an account on the CA host can now see the state of your CA: in a signed file that you hand over, or
on a platform, such as a dashboard, that the CA sends it to. Both are off until you ask for them. Flags and exit codes
are as they were, and `--json` only gains keys.

**Upgrading.** Upgrade the control plane and its standby together. The nodes need nothing: they work on with the agent
they have. The installer makes a second account, `ca-link`, which does nothing until you link a platform.

**Before you go back to 2.4**, and if you used `ca export` or `ca link`, see
[what to do first](docs/migration.md#from-24-to-25).

**A signed snapshot** ([what is in it, and how to check it](docs/exports.md))
- `ca export snapshot <reader> --out <dir>` writes it: the CA certificates, the revocation lists, the results of
  `ca doctor --offline`, and the number and hash of the last line of the ledger. With `--all` also every node, route and
  certificate, and the lines of the ledger. Keys, the passphrase and commands are never in it.
- `ca export verify` checks such files on any machine, without a CA. `ssh-keygen` can check the signature too.
- `ca export key` prints the public key to hand to the reader.

**Sending it to a platform** ([how to link one](docs/link.md))
- `ca link add <name>` pairs the CA with a platform that speaks [this protocol](docs/link.md#the-protocol). Snapshots
  then go out by themselves, within five minutes of a change and at least once an hour. `ca link status` shows how that
  goes, and `ca link rm` ends it.
- The CA connects to the platform, never the other way round. The platform answers with a number and cannot ask the CA
  for anything.
- The network has a program and an account of its own, `ca-link`. It can read nothing of the CA.
- `ca doctor` warns when a platform has had nothing for two hours.

**Fixes**
- After a takeover and back, the first host makes a new revocation list. It went on sending its older one, which the
  nodes refused, and `ca renew` warned that they accept revoked certificates.
- `ca doctor` and the metrics no longer report on a revocation list that a standby kept from when it was the primary.

## 2.4.0: a route can refuse a revoked certificate

Until now a certificate you replaced with `ca cert revoke` was accepted until it expired. An mTLS route on nginx or
HAProxy can now refuse it at once. It is off until you ask for it. Flags and exit codes are as they were, and
`--json` only gains keys.

**Upgrading.** Upgrade the control plane and its standby together. The nodes work on with the agent they have. Only a
node that should get the revocation list needs the 2.4 agent: [how to update it](docs/migration.md#from-23-to-24).

**Before you go back to 2.3**, turn the check off on every route and put the new config on both ends. An older `ca`
sends no list to the nodes, and a service refuses everyone once its list has ended. An older standby that takes over
does not send it either.

**Refusing a revoked certificate** ([how to turn it on](docs/mtls.md#refusing-a-revoked-certificate))
- `ca route set <name> --check-revocation`, or the same flag on `ca route add`. Both ends of the route then check the
  CA's revocation list. `--no-check-revocation` turns it off.
- `ca cert revoke` brings the new list to every node with such a route at once, and names the nodes it could not
  reach. The timer tries those again.
- The services then depend on a list that is current. It lasts 14 days with the default profile and is replaced at
  half that time. `ca doctor` warns three days before one ends on a node.
- With an intermediate, the root has a list of its own, valid for a year, because nginx and HAProxy want one for every
  CA in the chain. If the root key is offline, `ca crl build --root-key <file>` makes the next one, and `ca doctor`
  says when it is due.

**The list on the nodes**
- Every node with a 2.4 agent gets the list as `/etc/certs/ca.crl`, with each renewal and with `ca trust push`. No
  service reads it unless its config names it.
- The agent checks what it is sent, and keeps the list it has if the new one is not signed by a CA it trusts, is not
  valid now, or is older. The checks `<node>.crl` and `root_crl` of `ca doctor` say how each stands.

**Also new**
- `ca status --json` says at which step a renewal failed: `failed_step`, one word such as `connect` or `reload`
  ([the list](docs/architecture.md)).
- `ca cert revoke --json` has `nodes_without_list`, and there is a metric for the end of the root's list,
  `ca_crl_root_next_update_timestamp_seconds`.

**Fixes**
- `ca trust push` reloads every service on a node, not only the first. On a node with two services it used to fail
  with "this agent predates trust push".

## 2.3.2: a cosign that can be fooled is refused, and restore brings the revocation list up to date

Fixes only. Commands, flags, exit codes and `--json` are as they were, and the nodes need no upgrade. If you run a
standby, upgrade it too.

**Before you upgrade from 2.3.1 or earlier:** update `cosign` to 3.1.3 or later, or to 2.6.5 or later in version 2.
The `ca upgrade` you have now does not look at its version, so an older `cosign` could accept a release that someone
else signed ([why](docs/verifying-releases.md#the-cosign-version)).

**Fixes**
- `get.sh`, `node/get.sh` and `ca upgrade` look at the `cosign` on the host before they rely on it. Before 2.6.5, and
  from 3.0.0 to 3.1.2, a swapped signature file can fool it
  ([GHSA-fx35-mq7g-6g98](https://github.com/sigstore/cosign/security/advisories/GHSA-fx35-mq7g-6g98)). 2.4 to 2.6.4 are
  now told to read only the newer signature format, which cannot be used that way, and any other affected version is
  refused, by `ca upgrade` with `--allow-unsigned` too.
- `ca restore` makes the revocation list again from the ledger. Until now a certificate revoked after the backup was
  missing from the list until the next renewal run. It also names each certificate that the restored registry shows as
  current although it is revoked.
- `get.sh` finds the latest release without the GitHub API, so it no longer stops behind an address that has used up
  the API's hourly limit.

## 2.3.1: downloads that do not hang, and a ledger archive that keeps every file

Fixes only. Commands, flags, exit codes and `--json` are as they were, and the nodes need no upgrade. If you run a
standby, upgrade it too.

**Fixes**
- A later ledger compaction no longer deletes an archive file that an earlier chain left. Line numbers start again
  after `ca ledger accept-loss`, so a compaction could come to a name that was taken. The older file now stays and the
  new one gets `-2` at the end of its name. A ledger put aside in the same second as another no longer overwrites it
  either.
- `get.sh`, `node/get.sh` and `ca upgrade` give each download a connect timeout and retries, so a GitHub address that
  does not answer no longer stalls an install for a minute or more. `get.sh` also says what failed when it cannot
  reach GitHub, instead of exiting without a word.
- The download commands in the README and docs have a connect timeout and retries too, and the command in the release
  verification guide that fetches the node installer now saves both files.
- `ca cert revoke` no longer says there is no revocation list. It says the CA keeps one and that nothing sends it to
  your services yet.
- `ca ha standby add` says it could not connect or log in when ssh fails, instead of asking whether `ca` is installed
  on the other host. When the connection was closed before login, it adds that sshd may be refusing the address after
  earlier failed attempts.

## 2.3.0: a ledger of every signature, and a revocation list built from it

Flags and exit codes are as they were, and `--json` only gains keys: `ca cert revoke --json` has
`serials_revoked`, `ca doctor --json` has the checks `ledger` and `crl` under PKI, and `ca ledger show --json` and
the metrics `ca_crl_number`, `ca_crl_next_update_timestamp_seconds` and `ca_crl_entries` are new. Nothing is removed
or renamed except four environment variables nobody documented (below). Upgrade the control plane and its standby
together: an older standby cannot refuse a bad ledger, and if it takes over it signs without writing one.

**The ledger**
- Every signature and every revocation is written to an append only, hash chained ledger
  (`/var/lib/ca/pki/ledger.jsonl`) before the certificate is written or sent to a node. If the record cannot be
  written, nothing is issued. A command that opens the ledger checks it against a head file kept next to it: a
  ledger that does not verify, is shorter than its head, is missing, or was replaced by another chain stops signing
  and revoking, and `ca doctor` fails with the reason. `ca ledger show` says what it holds, and
  `sudo ca ledger accept-loss` is the way out (it keeps the damaged file). The format and the rules are in
  `docs/ledger.md`.
- `ca cert revoke` revokes every certificate of an id that has not expired, not only the current one
  (`--serial` for one), and `ca cert rm`, `ca node rm` and `ca route rm` revoke what they remove. They are
  refused while the ledger has stopped.
- The ledger travels with the HA sync. A standby keeps no head, a promoted standby makes one, and a host that is
  enrolled as a standby keeps the ledger it finds there. A standby refuses a ledger that is behind its own, does
  not verify, or is another chain with no restart marked. `ca ledger salvage` writes, on the primary, what a ledger
  kept from an earlier role holds and the primary's chain lacks.
- `ca renew` moves what has expired to `ledger-archive/` when that is worth it, so a sync stays small
  (`ca ledger compact` does it on request), and nothing is signed once the active file reaches 64 MiB. A restore
  keeps the host's ledger if it goes further than the backup's, and otherwise the backup's, with a record that
  names both heads. A backup leaves the head out.

**The revocation list**
- `ca crl show` and `ca crl build` make a certificate revocation list from the ledger's revocations, signed by
  the CA that signs now, at `/var/lib/ca/crl/ca.crl`. `ca renew` and `ca cert revoke` keep it current, and
  `ca doctor` and the metrics watch it. A ledger that cannot be trusted gives no list, never an empty one.
  Nothing sends the list to the nodes or makes a service check it yet, so a replaced certificate stays valid
  until it expires, as before.

**Fixes**
- `ca audit` skips a damaged line and says how many, instead of stopping at it and hiding the rest. A renew that
  stopped before it started no longer records the counts of the run before it. A takeover by the timer, a
  standby that fenced itself, and a refused sync are recorded.
- A certificate's end date is cut to its CA's, with a warning, and a CA that has expired or is not valid yet
  issues nothing. Every new certificate is checked against the CA before it is written, and a certificate that
  already ends with its CA is not issued again on every timer tick.
- `CA_HA_BYPASS`, `CA_HA_BYPASS_SYNC`, `CA_HA_DIR` and `CA_AUDIT_FILE` are gone: the environment can no longer
  switch the HA guard off or move the role file and the audit log. `CA_PRIV_DROPPED` counts only for the `ca`
  account.
- The metrics example no longer points at a node exporter directory on the CA host, which would put an exporter
  on it. `ca route check` only reads, and no longer writes to the audit log.

## 2.2.0: the node pins the root, and a released standby cannot sign

Flags and exit codes are as they were, and `--json` only gains keys: `ca ha status --json` has `released` and
`released_at`, and its `role` can be `damaged`; `ca doctor --json` has new node checks (`<node>.rootpin`,
`<node>.sshfiles`, `<node>.optins`) and reports a node with no pinned host key as a failure (`<node>.hostkey`)
where it was a warning; `ca trust show --pin` is new. Nothing is removed or renamed. Upgrade the control plane
and its standby first, then the nodes: `ca node upgrade --all`.

**Security**
- A released standby kept the CA keys and read as a standalone control plane. Releasing a standby
  (`ca ha standby rm`) now fences it, stops its renew and HA timers, and shreds its CA keys, node keys and
  sealed passphrase. `ca ha standby leave` does the same on the standby itself, for when the primary could
  not reach it, and a released host can be enrolled again without `--force`. A `role.json` that is there
  but cannot be read now stops every change instead of reading as standalone. Upgrade the standby to this
  release too: an older standby keeps the old behaviour.
- No command trusts a host key on first contact any more. A key is pinned by `ca node add`, `node pin`,
  `node set` and `ha standby add`, after its fingerprint has been shown and confirmed. `ca node pin --reset`
  keeps the old pin until the new fingerprint is confirmed. A node with no pin is not contacted and not
  renewed: run `ca doctor` before upgrading, and `ca node pin --all` for any that are missing, after
  checking their fingerprints.
- `ca upgrade` and `ca update` refuse a release when `cosign` is not installed to verify it, instead of
  installing it on its checksum alone. `--allow-unsigned` installs on the checksum, with a warning.
- The node agent pins the root. Its key hash is written to `/etc/ca-agent/root.pin` when the node is enrolled
  (`ca node add` passes it) or, on a node that exists, at its first upgrade from the root it already trusts,
  and `trust` then takes only a bundle whose every certificate chains to it. A control plane that is taken
  can no longer swap a node's trust anchors. To reset it, edit the file as root. `ca trust show --pin` prints
  the lines.
- On the nodes the installer made the account on, the cert user's home, `~/.ssh`, `authorized_keys` and the
  shell skeleton files belong to root, so code running as that user cannot add an ssh key. A lockout guard
  puts everything back if sshd can no longer read the file. A node that holds other files in the home is left
  alone, and `ca doctor` says so.

**Routes**
- `ca route check` checks the names an mTLS route relies on, and `ca route show` prints the name of the app
  certificate. The nginx app snippet compares the client certificate's name exactly instead of by pattern.
  `docs/mtls.md` says which names have to match.

**Fixes and docs**
- `node/install.sh` no longer stops in silence on a host with no default route: it prints a placeholder for
  the address, and the sign-in details.
- `hello` reports `config` and `caps`, and `ca doctor` lists the opt-ins of each node.
- The README starts with why and a plain guide, and the security docs say what an attacker gets from each
  part. Dependency updates.

## 2.1.0: a terminal you can read

Everything you read in a terminal was redesigned. `--json`, the exit codes and the flags are what they
were (`ca status --json` gains one key, `ca_name`), so scripts keep working. Scripts that match the
human text (`[✓]`, "warning(s)") need a look.

**Output**
- One renderer draws tables and messages, with the rules in `docs/output.md`: the marks are `✔ ▲ ✖ ●`
  (`+ ! x *` where the locale is not UTF-8), a status is always a word and colour never carries it alone,
  a table fits the terminal and drops its least important columns first, and a pipe gets everything.
- `ca cert ls`, `node ls`, `route ls` and the other listings share it, with `-o wide`, `-o name` and
  `--no-headers`. `ca status` opens with the health in one line, then the tables and what needs
  attention. `ca list` is the inventory. `ca node show`, `cert show` and `route show` print aligned blocks.
- `ca doctor` opens with a verdict (`✖ 2 failed · 8 warnings · 24 passed`), then lists what failed, the
  warnings and the notes, each with the command that fixes it. Passing checks are counted, and listed with
  `--all`. A finding that repeats on many nodes is one line with the names. `--json` is unchanged and is
  now part of the 2.x contract (`docs/rust/contract.md`).
- Fish completion, and `-o` completes in zsh and fish.
- Errors say what to do. A missing node, cert or route suggests the closest name that exists; a value
  given without its option says which option; a required option says what it is; a node that does not
  answer is reported once, with how many tries it took and the command to run when it is back.
  `ca audit --since` rejects a date it cannot read instead of printing nothing.

**The terminal UI** (`ca tui`) is one screen now: a header with the CA's name, role, clock and counts,
eight tabs (Overview, Certs, Nodes, Routes, Renew, HA, Doctor, Audit), tables in the CLI's words and
colours with a detail pane, `/` to filter, `r` to renew, `enter` for actions, and a layout that follows the
window from 70 to 140 columns and when it is resized.

**Installing**
- The installers print numbered steps, with a spinner on a terminal and plain lines in a pipe or CI. The
  output of system tools is shown only when one fails. They end with what was installed and the one next
  command.
- `ca init` on a terminal asks for the CA's name, DNS name, admin e-mail and where to keep the passphrase,
  shows a spinner while it makes the keys, and ends with three numbered next steps. Flags and `--answers`
  work as before.
- New service templates for Apache: `apache2` (Debian, Ubuntu) and `httpd` (RHEL, Rocky, Alma, Fedora).

**Fixes**
- `ca doctor` no longer reports "no passphrase credential" after `ca init` run by a root shell with umask
  077: the systemd drop-in is made readable by everyone, whatever the umask (found on a real Arch install).
- `ca uninstall --purge` no longer leaves `/var/lib/ca/audit.jsonl` behind.
- HA: a CA tree received by a standby belongs to the `ca` user.
- A name that does not exist exits 3 in every command.

**For tools**
- `ca help --json` prints every command, flag, type and example as one JSON document, generated from the
  same table as `--help`. It needs no installed CA.

**Housekeeping**
- The 1.2.x Bash implementation is gone from the repository, and the shell completions are written in Rust
  from the command table.

## 2.0.4 — the 2.0 `ca init` gives the node one-liner too

- The 2.0 binary's `ca init` now prints the same next step as the Bash `ca init`: run
  `curl -fsSL https://getca.starwalk.tech/node | sudo bash` on each node, then `ca node add` here.
  2.0.2's binary still said `node/install.sh`, which the side-by-side test caught.
- `docker-compose.yml` names the 2.0.4 image.
- There is no 2.0.3 release. Its tag was created on a commit that never reached main, the release
  workflow refused it, and tags are protected, so 2.0.4 carries the same change.

## 2.0.2 — a short install address, and the node install is one command

- The installer has a short address: `curl -fsSL https://getca.starwalk.tech -o get.sh`. It redirects to
  `packaging/get.sh`, which still checks the download against the signed `SHA256SUMS`. The README and
  the install and migration guides use it.
- **Preparing a server no longer means copying a file to it.** Each release now carries
  `node-install.sh`, the node installer, as a signed asset, and the new `node/get.sh` downloads it,
  checks its signature and runs it:
  `curl -fsSL https://getca.starwalk.tech/node | sudo bash`. The README quick start uses it, and
  `docs/verifying-releases.md` shows the check by hand. `scp node/install.sh` is still there for a
  server with no internet.

## 2.0.1 — packages, a 2.x-only installer and upgrade, container images

- Each release ships `NOTICE` and `THIRD_PARTY_LICENSES.md`, the licence texts of every crate compiled
  into `ca` and the agents (`packaging/licenses/generate.sh`), in the tarball, the packages
  (`/usr/share/licenses/starwalk-ca/`) and the container image.
- `SECURITY.md` names AWS-LC, not OpenSSL, as an upstream dependency. The README says that no third
  party has audited the code yet, and that `ca` sends no telemetry.
- Upgrading is for 2.x releases only, and complete. Each release now ships the `.deb` and `.rpm`
  for both architectures, which `ca upgrade` on a package install downloads (the release workflow
  did not build them before), and its tarballs come from `packaging/release-tarball.sh`, the
  script CI installs, upgrades and rolls back. `ca upgrade` refuses a version before 2.0.0 before
  downloading anything, and a tarball whose `ca` is built for another architecture before
  installing anything. `get.sh` installs 2.0.0 and later. The 1.x paths are gone: the
  CA-Control-Plane rename handling in `ca upgrade` and `install.sh`, 1.2.x's single tarball and
  `_all`/`noarch` packages, and the Bash release job. Moving from 1.2.2 to 2.x stays as
  `docs/migration.md` describes (#33).
- Docs: a shorter README with real terminal screenshots and badges in StarWalk's monochrome style.
  Installing, upgrading and running the binary moved to `docs/install.md`, and Docker to
  `docs/docker.md`. `CONTRIBUTING.md` now covers the Rust workspace (building, checks, the
  compatibility suites, fuzzing). New `GOVERNANCE.md` and `MAINTAINERS.md`. The code of conduct
  follows Contributor Covenant 3.0 and takes reports by email.
- The installer no longer sets up the tools 1.2.x needed (jq, openssl, sshpass, `step`, `gum`)
  when it installs a 2.0 release. It adds `curl` if it is missing and nothing else, and copies only
  the files 2.0 uses into the release directory. If 1.2.x left `step` or `gum` in
  `/usr/local/bin`, it says so and leaves them alone (#34).
- `ca help` and `ca tui --help` no longer say the dashboard needs gum.
- `.deb` and `.rpm` packages for 2.0, one per architecture (`amd64`/`x86_64` and `arm64`/`aarch64`),
  built from the release tarball (`packaging/build-packages.sh`, `packaging/nfpm-2.0.yaml`). They
  depend only on systemd, curl and ca-certificates, and install none of the 1.2.x code or tools. On a
  package install, `ca upgrade` now picks the package for this machine's architecture (#35).
- New: official container images for every release, for `linux/amd64` and `linux/arm64`, at
  `ghcr.io/starwalk-datacentre/starwalk-ca`. They are built from the signed release tarballs, so
  the `ca` inside is the released binary, and each one is signed
  with cosign and carries an SBOM and build provenance (`.github/workflows/image.yml`).
- `docker-compose.yml` now pulls the published image (pinned to `2.0.0`) instead of building from
  source, so trying StarWalk CA in Docker needs no clone. `docker-compose.build.yml` builds from a
  checkout.
- The image is now based on Alpine (under 40 MB) and includes `curl`, which webhook notifications
  need and the old image lacked. With no arguments it runs the renewal loop, with arguments the
  `ca` command given, and it has a health check that shows whether the loop is running.
- **Every release is signed and attested.** From the next release on, each tarball has its own
  Sigstore signature, SLSA v1 build provenance (`starwalk-ca-<v>.intoto.jsonl`, also stored as a
  GitHub artifact attestation) and an SBOM in SPDX and CycloneDX formats. The provenance is signed by
  a separate build workflow whose build steps never hold the signing identity (SLSA Build Level 3 as
  GitHub defines it). The release workflow runs every check from `docs/verifying-releases.md` before
  it publishes. `SHA256SUMS` and its signature are unchanged, so `get.sh` and `ca upgrade` work as
  before.
- Release binaries are built with cargo-auditable, so `cargo audit bin /usr/local/bin/ca` checks an
  installed `ca` against the RustSec advisory database.
- `get.sh`: set `CA_REQUIRE_SIGNATURE=1` to refuse to install when cosign is not available to check
  the signature.
- Docs: `docs/verifying-releases.md` explains how to check signatures, provenance and SBOMs.

## 2.0.0 — the Rust rewrite is the stable release

2.0.0 is 2.0.0-beta.1 promoted to stable, after running it on our own infrastructure. Everything in
the beta notes below applies.

- **Faster in day to day use.** Commands that shelled out to jq, openssl, ssh and step in 1.2.x now
  run inside one binary. On our own servers the speed-up is clear in everyday work, not only in
  benchmarks.
- `sudo bash get.sh` with no version now installs 2.0.0, since it is the latest stable release.
- Fix: `docker compose run --rm ca <command>` runs the command instead of failing on the entrypoint
  (`docker-compose.yml`).
- Docs: the README covers 2.0 (quick start, Docker, running the binary, versions, FAQ), and
  `docs/migration.md` has the 1.2 to 2.0 steps.
- Known gaps, tracked for 2.0.1: `ca upgrade` run from 1.2.2 cannot fetch a 2.0 release (use
  `get.sh` or `ca upgrade --file`); the installer still sets up `step` and `gum`, which the 2.0 binary
  does not use; there are no `.deb` or `.rpm` packages for 2.0 yet.

## 2.0.0-beta.1 — the Rust rewrite (beta)

- **`ca` is now a single static binary (Rust), not Bash + jq/ssh/openssl/step.** Same command
  line, files, node protocol, `--json` and exit codes (`docs/rust/contract.md`); `ca upgrade`
  takes a 1.2.x install to 2.0 in place, and `ca upgrade --rollback` goes back to 1.2.x. The node
  agent is native too, carried inside `ca` for both x86_64 and aarch64, so a node needs no
  openssl either.
- `ca tui` is drawn natively (`ratatui`/`crossterm`); it no longer shells out to `gum`.
- New: a Docker image (`packaging/docker/Dockerfile`, `docker-compose.yml`) for running `ca`
  as a container — one data volume (`CA_HOME=/data`), no privilege separation to set up.
- Backups get a new authenticated envelope by default (`--format legacy` still writes and reads
  what 1.2.x does). The HA payload is the same tar.gz format as a backup.
- This is a beta: the control plane enrolling and renewing through the Rust agent, and a mixed
  2.0/1.2.x HA pair, on real nodes outside CI are still being verified. Report anything that
  prints, fails or behaves differently from 1.2.2 — that is a bug in the rewrite by definition
  (`docs/rust/contract.md`).

## 1.2.2 — security: hardening against a compromised node

- **Hardening: a compromised node has less to work with.** Every ssh connection now refuses agent,
  X11, port and tunnel forwarding and local commands, even if `ssh_config` on the control plane
  turns them on (with agent forwarding on, a node could have used your ssh keys). A node's reply is
  limited to 5 minutes and 1 MiB, so one that hangs or floods can no longer stall renewals or fill
  memory, and terminal escape sequences are removed from it. A node that sends an unreadable reply
  is now reported by `ca status --live` instead of silently missing from it.
- Fix: a node that answered ssh but whose agent failed was shown as `✓ reachable`, and
  `ca status --live --check` exited 0. It now shows as failing and `--check` exits 1.

## 1.2.1 — security: backups could have an empty passphrase, and --dry-run was ignored

- **Security: `ca backup` could write an archive with an empty passphrase.** This happened when it
  ran without a terminal and without `--passphrase-file` (cron, scripts), when the passphrase was
  shorter than 12 characters, or when the confirmation did not match: it printed an error and wrote
  the backup anyway. Such a backup holds the CA keys and the CA passphrase. It now writes nothing.
  Check old backups, and delete and remake any that open with an empty passphrase:
  `openssl enc -d -aes-256-cbc -pbkdf2 -iter 600000 -pass pass: -in FILE | tar -tz >/dev/null && echo UNPROTECTED`
- **`--dry-run` is no longer ignored.** `uninstall`, `restore`, `init`, `ha promote` and others
  accepted it and then did the real thing. `uninstall` now supports it; commands without a dry run
  refuse it.
- `ca cert` and `ca service` now stop at the first error when a cert is not found or a reload
  command is invalid.
- `ca upgrade` with no version now installs the newest release, after showing it and asking.
- README: the nginx step works on Arch.

## 1.2.0 — CA-Control-Plane is now StarWalk CA; renewal presets change in-app

- **A new `ca profile` command family makes lifetime and renewal window changeable as
  presets, through the CLI, instead of hand-copying template files.** `ca profile
  ls|show` lists the profiles (local overrides marked `*`), `new`/`set` create or change
  one (writing the same override file the renewal engine reads, validated by the engine's
  own checks, atomically and under a lock, so a running renewal never sees a half-written
  profile), and `rm`/`reset` drop a local override back to the shipped profile. Existing
  certs keep their current validity until their next renewal; `ca profile apply <name>
  --cert <id>|--route <r>|--all [--renew]` re-points certs/routes at a profile and
  re-issues them under it. Changes are audited and replicated to a standby like any other
  change; a standby cannot edit profiles.

- **New name.** The product is StarWalk CA, the repository `Starwalk-Datacentre/starwalk-ca`, the
  package `starwalk-ca`, the release tarball `starwalk-ca-<v>.tar.gz`. The `ca` command, `/etc/ca`,
  `/var/lib/ca`, the systemd units and the node agent are unchanged. Entries below keep the names
  that were true when they shipped.
- **Tarball installs move** from `/opt/ca-control-plane` to `/opt/starwalk-ca` (and snapshots to
  `/var/backups/starwalk-ca`) during `ca upgrade`, with links left at the old paths. Rolling back to
  1.1.x moves them back.
- **`starwalk-ca` packages replace `ca-control-plane`** and re-enable the renewal timer on a host
  that has a CA, because removing the old package disables it.
- Releases also carry `ca-control-plane-<v>.tar.gz` so that 1.1.x installs can still
  `ca upgrade <version>`. With `cosign` installed they need `ca upgrade --file` instead: see
  [docs/migration.md](docs/migration.md#from-11-to-12-the-rename-to-starwalk-ca).
- **`ca update`** installs the newest GitHub release in one step (`--check` only reports, and
  `--json` says whether an update is available). It verifies the release against `SHA256SUMS`
  (and its signature with `cosign` installed) and snapshots the CA first.
- **`ca upgrade` now upgrades .deb and .rpm installs too**, until there is an apt/dnf repository:
  it downloads the release's package, checks its checksum, name and version, and installs it with
  apt-get or dnf. `sudo ca upgrade <older version>` goes back. `--rollback` and `--file` stay
  tarball-only.
- **Documentation:** a shorter README with a ten-minute quick start, new
  [commands](docs/cli.md) and [troubleshooting](docs/troubleshooting.md) pages, and the project's
  code of conduct, support page, and issue and pull request templates.
- `ca upgrade` and `get.sh` still fetch and verify releases from before the rename.

## 1.1.2 — renewals keep their passphrase; enrollment cleans up on noexec /run

- **The renewal timer could not sign anything on a host where the CA passphrase credential
  drop-in was missing** (found in the lab after a manual upgrade): `ca-renew.service` then ran
  without the sealed passphrase and every scheduled renewal failed. `install.sh` and the
  .deb/.rpm postinstall now (re)create `ca-renew.service.d/10-credential.conf` through
  `packaging/repair-credential.sh` (idempotent, honours `CA_CREDSTORE`), and `ca doctor`
  fails with the exact command when the service has no credential.
- **The enrollment window's cleanup did not run on hosts that mount `/run` noexec** (hardened
  Debian/Ubuntu): systemd could not execute `/run/ca-bootstrap/cleanup.sh`, so the window
  closed but the locked account and its directory stayed behind. The cleanup is now always run
  through `bash`, and `close-bootstrap.sh` starts it as a unit of its own so stopping the
  window's sshd cannot kill it half way. Verified on Debian 13 both ways: closed by hand and
  expired by itself.

## 1.1.1 — enrolling can no longer lock you out

- **The enrollment window no longer edits the node's sshd_config.** `node/install.sh` used to
  append `Port 22`, `Port 2222` and a `Match User` block to the node's own sshd_config and
  rely on a transient systemd timer to remove them. A reboot lost the timer and left the block,
  the bootstrap login and its `NOPASSWD: ALL` rule behind; the hard-coded `Port 22` ignored
  the node's own port, and on systemd socket-activated sshd (Debian 13, Ubuntu 22.10+) the
  `Port` lines did not even open the window. It is now a second, temporary sshd (`/run/ca-bootstrap`,
  the node's own host keys, one user, password only, `MaxAuthTries 3`) that cannot affect the
  node's own sshd. `ca node add` confirms the port is closed afterwards, the bootstrap account
  expires by itself, and running the installer again removes a block an older version left.
- `ca node add` checks the new key through the node's regular ssh port (`--ssh-port`), the
  way every later call reaches it, and then confirms the bootstrap port is closed.
- `node/install.sh` only refreshes the package cache when it has something to install (on
  Arch a bare `pacman -Sy` is a partial upgrade); `CA_BOOTSTRAP_TTL` shortens the window (testing).
- `packaging/get.sh` works against a private repository: with `GITHUB_TOKEN` (or `GH_TOKEN`)
  set it fetches the release assets through the API and runs the same checksum and signature
  checks. Tested against the real private v1.1.0 release.

## 1.1.0 — the rest of the plan

- **`ca cert revoke <id>`** replaces a cert at once with a new key made on the node and
  records the old serial (`ca cert show` lists it). There is still no CRL: the old cert stays
  valid until it expires, and the command says so. `--remove` also deletes a standalone cert
  from the node and the registry.
- **`san_patterns` in cert profiles**: which names a profile may sign (`*.internal`,
  `10.0.0.0/8`, exact names). Checked when a cert or route is added and again at signing time,
  whatever the registry says.
- **`ca route snippet <route> --install`** keeps ca's part of the nginx config on the nodes:
  the TLS settings and the app pool, as include files in the service's `include_dir`
  (`/etc/nginx/ca`), validated, reloaded and rolled back on failure. You include them once;
  re-running after a pool change updates them. Nodes must opt in with `allow_config = yes`
  in `/etc/ca-agent/agent.conf` (new agent verb `config`). HAProxy keeps paste mode.
- **The node agent has its own version** (`node/AGENT_VERSION`) plus a hash of what it
  carries, so `status`/`doctor` report "agent outdated" only when what a node would receive
  changed — no longer on every control-plane release. Control-plane service template
  overrides now travel with the agent.
- **`ca node bundle > agent.sh`**: the agent as one self-installing script, for nodes that do
  not allow self-update (`sudo bash agent.sh` there).
- **`ca init --answers <file>`** for unattended setup (`key = value`, named like the flags).
- **The audit log rotates** at `CA_AUDIT_MAX_BYTES` (5 MiB), keeping `CA_AUDIT_KEEP` (5) old
  files; `ca audit --all` reads them too.
- Fixed: on jq 1.6 (RHEL/Rocky 9, Ubuntu 22.04) every command that expands routes failed
  (`$as` is a keyword there), and the audit log recorded command arguments wrongly. CI now
  runs the unit tests on jq 1.6 too.
- Fixed: packages did not ship `completions/` next to the code, so `ca completion` failed.
- Tests: Rocky 9 and Arch nodes in the docker lab; the `.deb` and `.rpm` are installed, used
  (`ca init --answers`) and removed in clean Debian and Rocky containers in CI.
- **`step` and `gum` come with the install.** `install.sh` and the `.deb`/`.rpm` postinstall run
  `packaging/install-tools.sh`, which installs the step CLI (signing) and gum (`ca tui`) into
  `/usr/local/bin` when they are not already on `PATH`: pinned versions, SHA-256 verified,
  nothing installed on a mismatch, a missing network never fails the package. `curl` is now a
  package dependency. `CA_SKIP_TOOLS=1` skips it. Before, gum was a manual step on every
  distribution and the packages did not install step at all.
- **`ca node set <name> --ip <ip> [--ssh-port <port>]`**: a node moved (a new DHCP lease,
  renumbering, a new ssh port). Its pinned host key moves with it only if the new address
  presents that same key; a different key is a different (or rebuilt) machine and needs
  `--host-key-fp`. Route app addresses that were the old address follow, and the certs that
  name the old address are listed for `ca renew --cert` (their SANs change). Before this, a
  renumbered node meant editing `registry.json` by hand.

## 1.0.0 — ready for others to run

- **Documentation**: a real README (what it is, install, quick start, day-to-day) and
  `docs/`: architecture, agent protocol, templates, configuration, high availability,
  security model, migration. `SECURITY.md` (private reporting, supported versions,
  release verification) and `CONTRIBUTING.md`. Licensed under **Apache-2.0** (`LICENSE`).
- **Shell completion** for bash and zsh: commands, verbs, every flag with its
  description, and node, route and cert names from the registry. Installed by
  `install.sh` and the packages (symlinks into the current release, so upgrades update
  them); `ca completion bash|zsh` prints them. Generated from the CLI's own `--help` by
  `packaging/gen-completions.sh`; a test fails when they drift.
- **Removed** the pre-0.2 verbs deprecated since 0.3: `add-node`, `remove`,
  `add-service`, `add-cert`, `add-route`, `add-domain` and `ca domain`. Each now exits 64
  and names its replacement; see `docs/migration.md`.
- **Release verification is stricter**: `get.sh` and `ca upgrade` accept a signature
  only from this repository's release workflow running on a `v*` tag (before: any
  workflow in the repository).
- Releases and packages include the docs, licence and completions. `ca uninstall`
  removes the completion links, and so does rolling back to a release without them.
- Fixed: re-installing after `ca uninstall` picked the CA back up but left
  `ca-renew.timer` (and `ca-ha.timer`) disabled, so nothing renewed. Uninstall now notes
  which timers ran and the installer turns exactly those back on.

## 0.9.0 — terminal UI

- **`ca tui`**: a gum-based dashboard and menus over everything the CLI does — nodes,
  services, certs, routes, renew, high availability, doctor, audit log, live status.
  Run it as root (`sudo ca tui`) or as the `ca` user; it needs [gum](https://github.com/charmbracelet/gum)
  (`apt install gum` on Debian 13, `pacman -S gum` on Arch, `brew install gum`).
  - It is a **client of the CLI and nothing else**: it never reads registry, state or keys.
    Lists, pick-lists and the dashboard come from `ca … --json` parsed with jq; every change is
    an ordinary `ca …` command run in the foreground (so `ca node add` still shows the host key
    fingerprint and asks you), confirmed first, and audited like any other. Detail views
    (`node show`, `route snippet`, …) show the CLI's own text in a pager.
  - The dashboard shows cert status sorted by what needs attention first, node health and
    the problems behind them, and refreshes every 30 seconds (`--refresh N`, 0 = off).
  - Renewing previews the plan (`--dry-run`) and asks before it issues anything; its output
    streams live. Promoting a standby needs you to type `promote`.
  - Node enrollment passwords go through a 0600 pass file, never argv, and the file is removed.
  - gum's menus have no escape key: **ctrl-c goes back** (and quits from the main menu).
  - `ca tui --once` prints the dashboard as plain text — no gum, no terminal — for `watch`,
    scripts and monitoring.
  - Without gum, `ca tui` prints install hints and exits 3; the CLI is unaffected.
- `ca doctor` notes whether gum is installed (informational). Packages list gum as a suggestion.
- Fixed while checking this live: the TUI's auto-refresh uses coreutils `timeout`, because gum 0.14's
  own `--timeout` never fires.

## 0.8.0 — high availability, route pools

- **Standby control plane.** `sudo ca ha standby add --host <standby>` enrolls one
  (install the same release there first; do not run `ca init`). The primary pushes
  everything the standby needs to take over — registry, state, pinned host keys, ca.conf,
  node keys, PKI, template overrides — over ssh with bash and tar (no rsync, no daemon):
  every 2 minutes (`ca-ha.timer`), and right after any change (a primary hands each
  changing command's result to its standby before returning). Unchanged state is
  just a heartbeat.
  - The standby's door is a **forced command** (`command="… ca ha recv",restrict` on
    the HA key in root's authorized_keys): only protocol verbs run there. Payloads
    are accepted only as regular files and directories under a fixed set of names
    (no `..`, no links), must match their sha256, and must be a usable CA (registry
    schema 2, parsable ca.conf, epoch not behind) before anything is replaced.
  - The CA passphrase is handed over once at enrollment and **sealed on the standby
    itself** (systemd-creds, or a 0600 file). How a host keeps it lives in
    `ca.local.conf`, a new host-local override read after `ca.conf` that is never
    replicated; neither is the HA key (`keys/ha_*`), the audit log or the HA files.
  - A standby (and a fenced primary) **changes nothing**: renewals, registry changes,
    trust pushes and state writes are refused (`renew --due` from its timer is a clean
    no-op). Reads, `status`, `doctor` work.
- **Failover.** The standby alerts (`ha_stale`) when the primary has been silent
  for `HA_STALE_MINUTES` (default 10). `ca ha promote` takes over: it raises the
  registry epoch, takes the primary role, and contacts every agent node at once so
  they refuse the old primary from then on. It refuses while the primary seems
  alive unless `--force`. Automatic takeover is **opt-in** (`HA_AUTO_PROMOTE=true`)
  and happens only after `HA_PROMOTE_AFTER_MINUTES` (default 30) of silence *and*
  only if the primary's ssh port is also unreachable from the standby (a broken sync
  link with a live primary must not split the brain).
- **Fencing.** An old primary that comes back is refused by every node (epoch), and
  its first sync to the new primary is refused too: it marks itself `fenced`, notifies
  (`ha_fenced`), and changes nothing until re-adopted as the new standby:
  `ca ha standby add --host <it> --force` from the new primary (its old data is backed
  up first).
- `ca ha status [--live]`, `ca ha standby rm`, `ca ha sync|check|run`. `ca doctor`
  checks the HA link (sync age, standby answers, heartbeat); `ca status` shows the role.
  HA alert bookkeeping lives in `ha/notified.json` so it survives syncs.
- **Route pools (N outreach × M app).** `ca route add --outreach a --outreach b
  --app c --app d:10.0.0.7`, and `ca route member add|rm <route> --outreach|--app <node>`
  to change a pool later. Every member gets its own cert; the first member of each
  pool keeps the plain cert id (existing routes and certs are untouched), the rest
  are `<id>-<node>`, and member ids stay stable when others leave. All app certs
  share the route's app name, so one `proxy_ssl_name` verifies any member. A pool of
  several members is an implicit rolling group (`<route>/outreach`, `<route>/app`):
  renewed one node at a time, halted at the first failure. `ca route snippet` renders
  per member (`--node`); nginx outreach snippets get an `upstream` block for a pool, and
  the HAProxy outreach backend lists every app node (now with `check`, so a dead member
  is taken out). New snippet-template blocks: `{{#app}}…{{/app}}`,
  `{{#outreach}}…{{/outreach}}`, `{{#pool}}…{{/pool}}`; `{{app_cert_file}}` is the member's
  own cert file. `ca node rm --with-routes` takes a node out of its pools and removes a
  route only if that empties one.

## 0.7.0 — observability

- **`ca status` is instant; `--live` asks the nodes.** Without `--live` it shows
  what the control plane knows: every cert with its status (`ok`, `due`,
  `expiring` = less than half its renewal window left, `expired`, `never`), last
  renewal and last error, plus what the last contact with each node showed. No
  network. With `--live` it also asks every node (agent `hello` + `inventory`, up
  to 8 at a time) and reports **drift**: `node_unreachable`, `missing`,
  `expired_on_node`, `serial_mismatch`, `service_down`, `clock_skew` (warning over
  60 s, critical over 300 s), `fenced` (the node follows a newer control plane and
  refuses this one), `unmanaged_cert`, `agent_outdated`. `--check` exits 1 when
  anything needs attention. `--json` gains `summary`, `problems` and `drift`.
  (The old always-live behaviour is now `ca status --live`.)
- **`ca doctor`**: tools and versions, config and permissions, PKI (CA expiry,
  signing CA, root key still online, passphrase storage, does the signing key
  decrypt and match), registry references, state and the timer's last tick, every
  node (host key pinned, agent answers, version, clock skew, service templates),
  the timer and last service result, time sync, disk, notifications. Each warning
  or failure says what to do. Exit 1 on failures (`--strict`: warnings too),
  `--offline` skips the nodes, `--json` for monitoring.
- **Prometheus metrics**: `ca metrics` prints them; with `CA_METRICS_FILE` in
  `ca.conf` every renew run (the 15-minute timer included) rewrites that file
  atomically for node_exporter's textfile collector: cert expiry and status,
  consecutive failures, last tick / run / clean run, node reachability and clock
  skew, CA expiry.
- **Notifications** (`NOTIFY_WEBHOOKS`, `NOTIFY_MAIL`, `NOTIFY_EVENTS`,
  `NOTIFY_REPEAT_HOURS` in `ca.conf`): `renew_failed`, `renew_recovered`,
  `expiring_soon`, `node_unreachable`, `node_recovered` (and `ha_stale` /
  `ha_promoted` for Phase 6). A plain webhook URL gets JSON that Slack, Discord and
  Mattermost read; a `text+` prefix posts plain text with Title/Priority headers
  (ntfy). Webhook URLs reach curl through a file descriptor, never argv. A
  problem is reported once, repeated every 6 hours while it lasts (only once a
  message was actually delivered) and its recovery is announced. `ca notify
  show|test`. A dead webhook is a warning, never a failed renewal.
  Mail goes through `mail`/`mailx`/`sendmail`; a local MTA usually cannot run
  inside the hardened systemd unit, so prefer a webhook.
- **Audit log** (`/var/lib/ca/audit.jsonl`, `ca audit [--tail N --since T --verb v
  --user u --failed --json]`): every command that can change something, with the
  user (sudo user, login or `systemd`), its arguments (secrets given on the
  command line are redacted), exit code and, for renew, the outcome. Reads,
  `--dry-run` and timer ticks that found nothing to do are not logged. For
  tamper resistance against a local admin, `chattr +a` the file.
- `state.json` additionally records node contact (`nodes`), the last tick, the
  last clean run and the notification bookkeeping; existing state files keep working.
- Fixed while building this: `CA_SKIP_TCP_PROBE=1` skips the quick port check
  (tests, or networks where only ssh gets through).

## 0.6.0 — renewal engine

- **Due-based renewal.** `ca renew --due` renews only certs inside their profile's
  `renew_before` window (or never issued) and exits without touching the CA key
  when nothing is due. `ca-renew.timer` now runs it **every 15 minutes** (was one
  daily `--all`), so a 7-day cert survives about 56 hours of control plane
  downtime. A tick that finds the previous run still busy exits 0. `--all` and
  the other selectors still renew regardless of due date; `--due` also combines
  with them (`ca renew --due --node app-01`).
  `ca init --renew-at` is ignored (with a warning); installing 0.6 removes the
  daily schedule drop-in older `ca init` runs wrote.
- **Parallel nodes.** `--parallel N` (default 4) renews N nodes at once, each in
  its own process with its own ssh connection and its own log, printed as the node
  finishes. A node that is unreachable fails its certs after one reachability
  check (not one timeout per cert) and nothing else.
- **Rolling groups.** `--group <g>` on `ca cert add` / `ca route add`: members on
  different nodes renew one node at a time, and the first failure halts the rest.
  Halted certs keep their (still valid) old certs, are reported as `[~] halted`
  (`halted: true` in `--json`), are not counted as their own failures, and stay due
  for the next run. Nodes that are the same host and login (several registry
  nodes behind one agent) are always renewed one after another.
- **Retries.** ssh failures (exit 255) are retried with backoff (`CA_RETRIES`,
  default 2; `CA_RETRY_DELAY`, default 2s, tripled each time) for hello, the trust
  push and csr+sign+stage of a cert. `activate` is never retried.
- **Intermediate signing.** `ca init` now signs with the intermediate CA that
  `step ca init` creates; nodes receive leaf + intermediate as one chain and the
  root as the trust bundle. Existing CAs switch with `sudo ca pki use-intermediate`
  (certs already issued stay valid until their next renewal; `--revert` goes back).
  `sudo ca pki root export --output <file> --remove` takes the root key offline once
  the intermediate is in use. `ca pki status` shows the signing CA, expiries and how
  many certs each CA issued. (On a real nginx, its default `ssl_verify_depth 1` already
  accepts leaf + one intermediate; the route snippets set 2 for headroom.)
- **Trust bundle push.** `ca trust push --node <n>|--all` sends the trust bundle to
  agent nodes and reloads their services (the agent's `activate` now accepts zero
  cert ids for this). It needs the 0.6 agent: `ca node upgrade`, or re-run the node
  installer on nodes with `allow_self_update = no`. `ca trust show` lists the bundle.
- **Report.** `ca renew --json` adds `halted` and a per-`group` rollup; the dry-run
  shows the jobs (`jobs`, due reason per cert). Exit codes unchanged: 0 all ok,
  1 some failed or halted, 2 nothing succeeded, 3 precondition.
- Fixed: nodes sharing a host (outreach and app on one box) shared one ssh
  ControlMaster socket, so closing one node's connection could cut the other's
  session mid-activation. Each node name now has its own connection.
- Failure reasons come from `err` (also appended to `$CA_ERRLOG` when set), and the
  ssh error text is included when an agent call fails.

## 0.5.0 — node agent: keys stay on the nodes

- **Node agent** (`node/agent/ca-agent`) is the forced command of the CA key on
  every node (`command="…/ca-agent",restrict`): no shell, no scp, no port
  forwarding. Verbs: hello, csr, stage, trust, activate, rollback, remove,
  inventory, self-update. Requests are plain words; payloads go on stdin.
- **Private keys are generated on the node.** The control plane only signs the
  CSR (subject and SANs from the registry, never from the CSR) and sends the
  cert back; the agent checks it matches the staged key and chains to the
  trust bundle before staging it. Leftover CP-side keys are shredded.
- **One sudo rule.** The cert user may only sudo `ca-agent-priv`, which runs
  validate/reload/chown from root-owned service templates on the node; the
  control plane picks the service, never the command. Node-local overrides in
  `/etc/ca-agent/services/<service>.conf`.
- **Epoch fencing.** Every request carries the control plane epoch; agents
  refuse lower epochs (groundwork for HA promotion).
- `ca node add` installs the agent through the bootstrap window; the node
  installer no longer grants the cert user any sudo.
- `ca node upgrade <node>|--all` converts legacy nodes in place: installs the
  agent, forces every CA key to it, deletes `cert-ssh-mgmt` and `cert-nginx`.
  Agent updates are pushed only where `allow_self_update = yes`.
- `ca status` / `ca node ls|show` show each node's agent version.
- Legacy nodes keep working (keys made on the CP) until upgraded.

## 0.4.0 — registry v2, templates, safe activation

Upgrading is automatic: the first `ca` command after installing 0.4.0
upgrades the registry to schema 2 and keeps a `registry.json.v1-<time>.bak`.
`sudo ca migrate --registry --dry-run` shows the change beforehand.

- **Certs are the unit of work.** Routes expand into their two certs; standalone
  certs (`ca cert add`) are now issued, not just recorded. `ca cert ls|show|enable|disable`.
- **Observed state** lives in `state.json` (serial, validity, last success, last
  error, consecutive failures per cert); the registry holds desired state only.
- **Service templates** (`templates/services`: nginx, haproxy, caddy, envoy,
  postgres, generic) define validate / reload / health / file format.
  `ca service add <svc> --node <n> [--template t] [--reload cmd]`, `ca service set`.
- **Cert profiles** (`templates/profiles`: default 7d, mtls-short 24h, long 30d)
  set lifetime, renewal window, key type and EKU. Route certs default to 7 days
  (was 25 hours).
- **Correct EKUs.** Client certs carry only clientAuth, server certs only
  serverAuth. Before 0.4 every cert carried both (the step flag used never applied).
- **Safe activation.** Certs are staged as `.tmp`, then installed → validated →
  reloaded → health-checked per service; any failure restores the previous
  certs. One reload per service per run. The last good set stays as `*.prev`.
- **Snippets.** `ca route snippet <route>` renders the outreach and app config
  from `templates/snippets/<service>/`.
- Local template overrides in `/etc/ca/templates/<kind>/`; `ca template ls|show`.
- `ca renew` selects by `--cert`, `--route`, `--node [--service]`, `--domain`,
  `--all`; its JSON report lists every cert plus a per-route rollup.
- `ca domain` is deprecated (a domain is a server cert).
- New node installs allow `nginx -t` in sudoers so validation runs; existing
  nodes skip validation until `ca node upgrade` (0.5).

## 0.3.0 — production install

FHS layout, `ca` system user, `ca init`, hardened systemd timer, systemd-creds,
backup/restore, upgrade/rollback, .deb/.rpm packages, signed releases.

## 0.2.0 — foundations

Shared libraries, noun-verb CLI with `--json`/`--dry-run`/`--yes`, pinned host
keys, per-route failure isolation, bats unit and docker integration tests.
