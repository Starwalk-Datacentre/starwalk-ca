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

- **Least privilege.** `ca` runs as the unprivileged `ca` user. Started by root, it first
  opens what needs root (a passphrase file, the sealed credential), then becomes `ca` in the
  same process, with no capability left and no way to get one back (`no_new_privs`). Only
  commands that change root-owned things stay root.
- **Hardened timers.** `ca-renew` and `ca-ha` run as `ca` with `ProtectSystem=strict`,
  `NoNewPrivileges`, an empty capability set, a system-call filter, and write access only
  to `/var/lib/ca` and `/run/ca`.
- **The network apart from the CA.** With a [link to a platform](link.md), signed snapshots leave the
  host through `ca-link`, a program and an account of its own that can read no file of the CA. The
  platform can answer with a number and ask for nothing. Without a link none of this runs.
- **Passphrase at rest.** Sealed with `systemd-creds` (bound to this host's credential
  key, so a copied file is useless elsewhere) where available; otherwise a plain file that only
  the `ca` user and root can read. `ca doctor` warns about the plain file.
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
  `ca` sends webhooks itself, so their URLs, which often contain tokens, are on no command line
  either, and they are masked in logs. The audit log redacts secret-bearing flags.
- **Audit.** Every changing command is appended to `/var/lib/ca/audit.jsonl` (mode 600):
  who (the sudo user, the login, or systemd), the arguments, and the result.
- **Ledger.** Every signature and every revocation is recorded in an append only, hash chained
  [ledger](ledger.md) before the certificate is used. If it cannot be written, or does not verify
  against its head, nothing is signed.
- **Verified software.** Releases ship `SHA256SUMS` signed keylessly with sigstore
  (cosign). `ca upgrade` verifies the signature and the checksum before running anything,
  and refuses a release it cannot verify (no `cosign` on the host) unless you add
  `--allow-unsigned`. `get.sh` verifies the checksum, and the signature when cosign is
  installed (`CA_REQUIRE_SIGNATURE=1` makes it insist on it). Both stop at a `cosign` that
  [can be fooled](verifying-releases.md#the-cosign-version) by a swapped signature file.
  Each tarball also has its own signature, SLSA build provenance and an SBOM; see
  [verifying releases](verifying-releases.md). `ca` is one static binary, so the installer fetches
  nothing else, except `curl` from your distribution if it is missing.

### Control plane → node

- **ssh only, host keys pinned.** Each node's host key is pinned at enrollment (shown
  for you to confirm, or given with `--host-key-fp`) before any secret is sent. A changed
  key is refused until an operator re-pins it, and a host with no pin is not contacted at
  all: no renewal, check or install ever pins a key on first contact. Only `ca node add`,
  `node pin`, `node set` and `ha standby add` do, after you have seen the fingerprint, and
  `node pin --reset` keeps the old pin until the new fingerprint is confirmed.
- **No shell.** The control plane's key on a node is a forced command
  (`command="ca-agent",restrict`): no pty, no forwarding, and only the agent's verbs.
- **The node decides what runs.** The agent runs as the unprivileged cert user. Its one
  sudo rule is a root helper with fixed verbs, and the validate/reload commands come from
  root-owned templates *on the node*. A compromised control plane can issue certs and
  reload registered services; it cannot run arbitrary commands on nodes.
- **The way in is root's.** The cert user's home, `~/.ssh` and `authorized_keys` belong to root,
  so code running as the cert user (a bug in the agent, say) cannot add a key with no forced
  command and keep a shell on the node. The installer checks that sshd can still read them and
  puts the old owners back if it cannot.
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
  succeeds. A restart ends it too, also after a power cut: the account's login shell and its
  sudo rule are in `/run`, so what is left of it can neither log in nor become root, and it
  expires by itself. The next run of the node installer removes it. To do that by hand:
  `sudo rm -f /etc/sudoers.d/bootstrap-window`, then `sudo userdel -r bootstrap-xxxxxxxx`. Until
  then `sudo` may print a warning about that file on Ubuntu 26.04.
  Where SELinux is on (RHEL, Rocky, Alma, Fedora), this second sshd runs with the rights of an
  administrator's own shell (`unconfined_t`), because the policy allows the regular sshd neither the
  extra port nor settings in `/run`. The policy itself is not changed, and the node's own sshd stays
  confined.

### If a node is compromised

Assume an attacker has root on a node and controls everything it sends back. The control plane
treats every reply as hostile input:

- **The connection lends the node nothing.** The SSH client is built into `ca` and has no code for
  forwarding an ssh agent, X11, a port or a tunnel, or for running a local command. It logs in with
  the one key made for that node, and reads no `ssh_config` that could change any of this.
- **Nothing from a node is executed.** Replies are parsed as text and never reach a shell. `ca` only
  ever copies files *to* a node, never from it.
- **The node does not choose what is signed.** Only the public key is taken from its CSR; the
  name, SANs, key usage and lifetime come from the registry and the profile on the control plane.
- **Bounded.** A reply must finish within 5 minutes (`CA_SSH_COMMAND_TIMEOUT`), only its first 1 MiB
  is read (`CA_SSH_MAX_OUTPUT`), and long lines are cut. A node that hangs or floods fails on its
  own, counts as unreachable, and the other nodes are still renewed.
- **No terminal tricks.** Control characters are removed from replies before they are printed,
  logged or sent in a notification, so a node cannot rewrite what you see.

What the attacker does get is that node: its private keys, and the certificates issued to it,
until they expire.

The attacker does not get a way back. A node holds only the control plane's public key, so
there is no credential on it that logs in to the control plane or to another node, and the agent
makes no outgoing connections of its own. Private keys are mode 0600 and owned by the `cert`
user (the PostgreSQL template is the exception: the key belongs to `postgres`, which refuses to
start otherwise), so taking over a web service running as another user does not expose them.

With mutual TLS there is one more thing to know. A taken-over proxy still holds its client
certificate, and the app behind it keeps accepting that certificate until it expires. The short
lifetimes below are what bound it.

### If the control plane is compromised

Assume an attacker has root on the control plane. They hold the CA, and they hold the key that
the agent on each node accepts. With `allow_config` and `allow_self_update` off, which is the
default and which nothing in `ca` turns on, that key can do only what the agent's verbs allow:

- ask a node for a signing request, and install a certificate that matches its key;
- replace the node's trust bundle with another one under the same root, and remove a certificate's
  files;
- test and reload the services registered on that node, using commands that come from
  root-owned files on the node.

It cannot open a shell, run a command of its own choosing, write a file outside the certificate
folder, or read a private key. The nodes remain under their owners' control.

What it can do is abuse the trust the CA stands for. Anyone who holds the signing keys can issue
a certificate for any name that your CA is trusted for, so a client that trusts the CA can be
pointed at an impostor. They can also delete certificate files, which takes services down until
you restore them. They cannot change which root a node trusts: each node pins the root it was
enrolled with (`/etc/ca-agent/root.pin`), and its agent takes a trust bundle only if every
certificate in it chains to that root. A node whose agent predates the pin, or that has not been
upgraded, still takes any bundle; `ca doctor` lists those nodes. Switch on `allow_config` or `allow_self_update` on a
node and the picture changes for that node: the first lets the control plane write config files
into a service's include folder, the second lets it run a new agent as root.

The remedy is the one in "Short-lived certificates instead of revocation" below: rebuild the
control plane, create a new intermediate, push the new trust bundle, and renew everything. A new
intermediate under the same root needs nothing on the nodes. If the root key itself was on that
host, you need a new root, and each node needs its pin replaced by hand, as the
[agent protocol](agent-protocol.md#the-root-pin) describes.

### What an attacker gets

| If this happens | What they get |
|---|---|
| Someone listens in on the network | Scrambled traffic between services that use certificates |
| A service on a node is taken over | Usually not its private key (only `cert` and root can read it). PostgreSQL owns its own key |
| A node is taken over, root included | That node's keys and certificates until they expire. No way back to the control plane or to other nodes |
| A certificate or key leaks | It stops working when it expires: 7 days by default, 24 hours for `mtls-short` |
| The control plane is taken over, root included | Certificates and service reloads. No shell, no commands of their own, no files outside the certificate folder. They can still issue certificates. They cannot change which root a node trusts once it pins one |

### Primary → standby

- The same pattern: a pinned host key, and a forced command (`ca ha recv`, `restrict`)
  that only speaks the HA protocol.
- Payloads are checked before use: a fixed whitelist of names, no links or `..`, a
  matching sha256, and a CA that validates. The HA link's own key, the audit log and
  host-local settings are never copied.

## Short-lived certificates instead of revocation

The defaults keep certs short (7 days, `mtls-short` 24 hours) so a stolen service key stops working
soon, and `ca cert revoke <id>` replaces one at once with a new key and records the old serial. The
old certificate itself stays valid until it expires, except where a service checks the CA's
[revocation list](ledger.md#the-revocation-list): the two ends of an mTLS route on nginx or HAProxy can
([`--check-revocation`](mtls.md#refusing-a-revoked-certificate)). It is off unless you ask for it,
because a service that checks refuses every client when its list has ended. There is no OCSP. To cut
a node off: `ca node rm`, then rotate the certs that peered with it. If an intermediate is
compromised, create a new one, push the new bundle with `ca trust push --all`, and `ca renew --all`.

## What is out of scope

- An attacker with **root on the control plane** can use the CA: it holds the means to
  sign. They still cannot take over your nodes (see "If the control plane is compromised"),
  but protect that host like the CA it is. Keep it minimal, keep the root key offline,
  and watch the audit log and `ca doctor`.
- An attacker with **root on a node** owns that node's keys and services.
- Availability against a determined network attacker: renewal needs ssh to reach the
  nodes. The renewal window (56h by default) is the buffer.

## Hardening checklist

- [ ] `sudo ca backup --output <file>`, kept offline, **before** the next step: later backups do not have the root key in them
- [ ] `sudo ca pki use-intermediate`, then `sudo ca pki root export --output <offline> --remove`
- [ ] `CA_PASS_STORE=systemd-creds` (`ca doctor` shows which store is used)
- [ ] `san_patterns` in your profiles, so the CA cannot be made to sign names outside your domains
- [ ] All nodes on the agent: `ca node upgrade --all`; host keys pinned: `ca node pin --all`
- [ ] Notifications configured and tested: `ca notify test`
- [ ] `ca backup` to offline storage after changes; test `ca restore --verify-only`
- [ ] A standby control plane for anything you cannot afford to have stop renewing
- [ ] `ca doctor` clean
