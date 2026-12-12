# Security model

A certificate authority is worth attacking: whoever controls it can impersonate any
service that trusts it. This page says what `ca` protects, against whom, and how. To
report a vulnerability, see [SECURITY.md](../SECURITY.md).

## What is valuable

| Asset | Where | If stolen |
|---|---|---|
| Root CA key | `/var/lib/ca/keys/root_ca_key.enc` (passphrase-encrypted), or offline | Every trust relationship, until the root is replaced everywhere |
| Intermediate key + passphrase | `/var/lib/ca/pki/`, passphrase sealed with `systemd-creds` | Certs that nodes accept, until the intermediate expires or the bundle changes |
| Per-node ssh keys | `/var/lib/ca/keys/<node>_ed25519` | The right to call the agent on that node: issue and install certs, reload the services registered there |
| Service private keys | Only on each node, `/etc/certs/<id>.key` | That one service's identity until its cert expires (7 days by default) |

## Trust boundaries and controls

### The control plane host

- **Least privilege.** `ca` runs as the unprivileged `ca` user. Root only opens what
  needs root (a passphrase file, the sealed credential) and passes it down as a file
  descriptor, then drops privileges with `setpriv` and no capabilities. Only commands that
  change root-owned things stay root.
- **Hardened timers.** `ca-renew` and `ca-ha` run as `ca` with `ProtectSystem=strict`,
  `NoNewPrivileges`, an empty capability set, a system-call filter, and write access only
  to `/var/lib/ca` and `/run/ca`.
- **Passphrase at rest.** Sealed with `systemd-creds` (bound to this host's credential
  key, so a copied file is useless elsewhere) where available; otherwise a root-only file.
  An HA standby seals its own copy.
- **Root key offline.** `ca pki use-intermediate` signs with an intermediate;
  `ca pki root export --output … --remove` then moves the root key to offline media.
  `ca doctor` warns while the root key is still on the host.
- **No code from data.** `ca.conf`, templates and agent config are parsed line by line
  with fixed keys and restricted values; nothing is sourced or `eval`ed. Names and
  addresses from the registry are validated before they reach a file name or a remote
  command, and snippet values cannot contain characters that would end a directive.
- **Secrets stay off command lines.** Passwords and passphrases go through files,
  descriptors or the environment (`SSHPASS`), never argv (`ps` shows argv to every user).
  Webhook URLs, which often contain tokens, reach curl through a descriptor and are masked
  in logs. The audit log redacts secret-bearing flags.
- **Audit.** Every changing command is appended to `/var/lib/ca/audit.jsonl` (mode 600):
  who (the sudo user, the login, or systemd), the arguments, and the result.
- **Verified software.** Releases ship `SHA256SUMS` signed keylessly with sigstore
  (cosign). `get.sh` and `ca upgrade` verify the checksum, and the signature when cosign is
  installed, before running anything (`CA_REQUIRE_SIGNATURE=1` makes `get.sh` insist on it).
  Each tarball also has its own signature, SLSA build provenance and an SBOM; see
  [verifying releases](verifying-releases.md). The installer (and the package postinstall) download `step` and `gum` pinned to a SHA-256 (`packaging/install-tools.sh`); a mismatch installs nothing.

### Control plane → node

- **ssh only, host keys pinned.** Each node's host key is pinned at enrollment (shown
  for you to confirm, or given with `--host-key-fp`) before any secret is sent. A changed
  key is refused until an operator re-pins it.
- **No shell.** The control plane's key on a node is a forced command
  (`command="ca-agent",restrict`): no pty, no forwarding, and only the agent's verbs.
- **The node decides what runs.** The agent runs as the unprivileged cert user. Its one
  sudo rule is a root helper with fixed verbs, and the validate/reload commands come from
  root-owned templates *on the node*. A compromised control plane can issue certs and
  reload registered services; it cannot run arbitrary commands on nodes.
- **Keys never travel.** The node generates each private key and sends a CSR. The agent
  accepts a certificate only if it matches the staged key and chains to the node's trust
  bundle.
- **Opt-in powers.** Two things widen what the control plane can do on a node, and both are
  off unless the node's root-owned `agent.conf` says otherwise: `allow_self_update` (push a new
  agent, i.e. run code as root there) and `allow_config` (write files into a service's
  `include_dir` and reload it).
- **Fail closed.** A cert or config that does not validate, or a service that is not
  healthy after the reload, is rolled back automatically.
- **Fencing.** Nodes refuse a control plane whose epoch is lower than one they have seen,
  so a stale or restored-from-backup primary cannot overwrite what a newer one issued.
- **Enrollment window.** The bootstrap login (a random user and password) is served by a
  second, temporary sshd on an extra port, with its own config in `/run`: the node's own
  sshd is never reconfigured, so enrolling cannot lock anyone out of the node. The window
  exists for at most 15 minutes and is closed by the control plane as soon as enrollment
  succeeds. A reboot ends it too (the sshd is gone), and the account expires by itself.

### If a node is compromised

Assume an attacker has root on a node and controls everything it sends back. The control plane
treats every reply as hostile input:

- **The connection lends the node nothing.** No ssh agent, X11, port or tunnel forwarding, no
  local commands, and no login method but the one key made for that node — set on every
  connection, so an `ssh_config` on the control plane cannot switch any of it back on.
- **Nothing from a node is executed.** Replies are read as text, never `eval`ed, sourced or used
  in shell arithmetic. `ca` only ever copies files *to* a node, never from it.
- **The node does not choose what is signed.** Only the public key is taken from its CSR; the
  name, SANs, key usage and lifetime come from the registry and the profile on the control plane.
- **Bounded.** A reply must finish within 5 minutes, only its first 1 MiB is read, and long
  lines are cut
  (`CA_SSH_COMMAND_TIMEOUT`, `CA_SSH_MAX_OUTPUT`). A node that hangs or floods fails on its own,
  counts as unreachable, and the other nodes are still renewed.
- **No terminal tricks.** Control characters are removed from replies before they are printed,
  logged or sent in a notification, so a node cannot rewrite what you see.

What the attacker does get is that node: its private keys, and the certificates issued to it,
until they expire.

### Primary → standby

- The same pattern: a pinned host key, and a forced command (`ca ha recv`, `restrict`)
  that only speaks the HA protocol.
- Payloads are checked before use: a fixed whitelist of names, no links or `..`, a
  matching sha256, and a CA that validates. The HA link's own key, the audit log and
  host-local settings are never copied.

## Short-lived certificates instead of revocation

There is no CRL or OCSP. The defaults keep certs short (7 days, `mtls-short` 24 hours)
so a stolen service key stops working soon, and `ca cert revoke <id>` replaces one at once
with a new key and records the old serial. The old certificate itself stays valid until it
expires. To cut a node off: `ca node rm`, then rotate the certs that peered with it. If an
intermediate is compromised, create a new one, push the new bundle with
`ca trust push --all`, and `ca renew --all`.

## What is out of scope

- An attacker with **root on the control plane** can use the CA: it holds the means to
  sign. Protect that host like the CA it is. Keep it minimal, keep the root key offline,
  and watch the audit log and `ca doctor`.
- An attacker with **root on a node** owns that node's keys and services.
- Availability against a determined network attacker: renewal needs ssh to reach the
  nodes. The renewal window (56h by default) is the buffer.

## Hardening checklist

- [ ] `sudo ca backup`, kept offline **before** the next step: in 1.x a backup made after the root key is removed [cannot be restored](troubleshooting.md#backups)
- [ ] `sudo ca pki use-intermediate`, then `sudo ca pki root export --output <offline> --remove`
- [ ] `CA_PASS_STORE=systemd-creds` (`ca doctor` shows which store is used)
- [ ] `san_patterns` in your profiles, so the CA cannot be made to sign names outside your domains
- [ ] All nodes on the agent: `ca node upgrade --all`; host keys pinned: `ca node pin --all`
- [ ] Notifications configured and tested: `ca notify test`
- [ ] `ca backup` to offline storage after changes; test `ca restore --verify-only`
- [ ] A standby control plane for anything you cannot afford to have stop renewing
- [ ] `ca doctor` clean
