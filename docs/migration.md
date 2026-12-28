# Migrating between releases

Within 2.x, `sudo ca upgrade` goes from any release to the newest one in a single step. The sections
for 2.4 and 2.5 say what else is worth knowing. Coming from 2.3.1 or earlier, update `cosign` first
([why](verifying-releases.md#the-cosign-version)).

From an older release, find yours below and work upwards. A tarball install of 1.1 or older goes to
1.2.2 first, because the 2.x installer does not move its folders.

## From 2.4 to 2.5

Upgrade the control plane, and its standby at the same time. Nothing has to happen on the nodes: the agent
does the same as in 2.4, and the one they have can stay.

The installer makes a second account, `ca-link`. It does nothing until you [link the CA to a platform](link.md).

**Going back to 2.4.** If you used neither `ca export` nor `ca link`, there is nothing to do first. Otherwise
know that 2.4 sends nothing to a platform, and that its backups have the key in them that signs snapshots.

- For good: end each link with `sudo ca link rm <name>` (`sudo ca link status` has the names). Then remove the
  folder `/var/lib/ca/export/`, and nothing else in `/var/lib/ca/`. Should you use snapshots again later, every
  reader gets a new key and a new id.
- For a short time: leave both as they are, and they go on after the next upgrade. If that upgrade is the `.deb` or
  `.rpm` of 2.5.0, run `sudo ca doctor` after it: when `ca-link.timer` is not running, it has the command to start
  it. Later packages start it themselves. The backups that 2.4 makes until then hold the key. Whoever gets it can
  sign a false snapshot of this CA. It signs no certificate.

## From 2.3 to 2.4

Upgrade the control plane, and its standby at the same time. Nothing has to happen on the nodes: with the
2.3 agent they are renewed as before.

Only a node that should get the [revocation list](mtls.md#refusing-a-revoked-certificate) needs the 2.4 agent. A
node does not accept a new agent from the control plane unless its owner allows it (`allow_self_update = yes`), so
update it by hand:

```sh
sudo ca node bundle > agent.sh       # on the control plane
sudo bash agent.sh                   # on the node, after copying agent.sh there
sudo ca node upgrade <node>          # on the control plane, records the new version
```

Where the node allows it, the last command alone is enough. `sudo ca doctor` names the nodes that still have an
older agent.

**Going back to 2.3.** First [stop checking](mtls.md#refusing-a-revoked-certificate) on every route that checks
revocation, and put the new config on both ends. The 2.4 agents can stay.

## From 1.2 to 2.0 (the Rust rewrite)

2.x replaces the Bash `ca` with one static binary. Your CA does not change: configuration and data
stay in `/etc/ca` and `/var/lib/ca`, the units are still `ca-renew.*` and `ca-ha.*`, and the commands
and `--json` keys you use are still there. What a script may notice is in
[what is different from 1.2.2](rust/contract.md#deliberate-differences).

**Control plane.** Install 2.x over the existing install. Either run the installer:

```sh
curl -fsSL --connect-timeout 10 --retry 3 https://getca.starwalk.tech -o get.sh
sudo bash get.sh                  # the latest stable release, 2.5.1
```

or download the tarball for your architecture with `SHA256SUMS` from the
[release page](https://github.com/Starwalk-Datacentre/starwalk-ca/releases/tag/v2.5.1) and run:

```sh
sudo ca upgrade --file ./starwalk-ca-2.5.1-$(uname -m).tar.gz --checksums ./SHA256SUMS
```

`sudo ca upgrade` run by 1.2.2 (with or without a version) cannot fetch a 2.x release: it looks
for `starwalk-ca-<version>.tar.gz`, and 2.x releases name each tarball by architecture. Use one of
the two ways above. Then run `sudo ca doctor`. `sudo ca upgrade --rollback` goes back to 1.2.2.
The `ca upgrade` and `get.sh` of 2.x install 2.0.0 and later only.

**Backups.** 2.x writes a new, authenticated backup format by default. 1.2.x cannot read it, so if
you may roll back, also keep a backup made with `sudo ca backup --output <file> --format legacy`.

**Nodes.** Nodes keep working with their 1.x agent, and nothing needs to happen on them at once. The
2.x agent does not need openssl on the node, pins the root it trusts and takes the revocation list. A
1.x agent cannot update itself to 2.x, so move each node by hand:

```sh
sudo ca node bundle > agent.sh       # on the control plane
sudo bash agent.sh                   # on the node, after copying agent.sh there
sudo ca node upgrade <node>          # on the control plane, records the new version
```

`sudo ca node show <node>` then shows the new agent version.

**High availability.** Upgrade both control planes, one right after the other. Do not leave a standby
on 1.2.x: it cannot refuse a damaged [ledger](ledger.md), and if it takes over it signs without
writing one.

## From 1.1 to 1.2 (the rename to StarWalk CA)

The project is now **StarWalk CA** (repository `Starwalk-Datacentre/starwalk-ca`). Nothing about
your CA changes: the command is `ca`, configuration and data stay in `/etc/ca` and `/var/lib/ca`,
the units are still `ca-renew.*` and `ca-ha.*`, and node agents do not need an update.

| | up to 1.1.x | from 1.2.0 |
|---|---|---|
| Tarball install | `/opt/ca-control-plane` | `/opt/starwalk-ca` |
| Pre-upgrade snapshots | `/var/backups/ca-control-plane` | `/var/backups/starwalk-ca` |
| Package | `ca-control-plane` | `starwalk-ca` |
| Package files | `/usr/lib/ca-control-plane` | `/usr/lib/starwalk-ca` |
| Release tarball | `ca-control-plane-<v>.tar.gz` | `starwalk-ca-<v>.tar.gz` |

**Tarball installs:** upgrade as usual.

```sh
sudo ca upgrade 1.2.2
sudo ca doctor
```

The installer moves the two directories and leaves links at the old paths, so your own cron lines
and scripts keep working. `sudo ca upgrade --rollback` to 1.1.x moves them back. Go back with
`ca upgrade`, not by running an old `install.sh` by hand: only `ca upgrade` restores the old layout.

If `cosign` is installed on the host, `ca upgrade 1.2.2` **run from 1.1.x** refuses the release:
1.1.x expects the signature to name the repository's old name. Download `starwalk-ca-1.2.2.tar.gz`,
`SHA256SUMS` and `SHA256SUMS.sigstore.json` from the release, verify the signature as in
[SECURITY.md](../SECURITY.md#verifying-releases), then:

```sh
sudo ca upgrade --file ./starwalk-ca-1.2.2.tar.gz --checksums ./SHA256SUMS
```

**Package installs:** install the new package; it replaces the old one.

```sh
sudo apt install ./starwalk-ca_1.2.2_all.deb        # Debian, Ubuntu
sudo dnf install ./starwalk-ca-1.2.2-1.noarch.rpm   # RHEL, Rocky, Alma, Fedora
```

Removing the old package disables the renewal timer, so the new one enables it again on a host that
has a CA (and `ca-ha.timer` on an HA primary or standby). Check with `sudo ca doctor`.

**A saved `get.sh` or a git checkout:** download `get.sh` again; for a clone,
`git remote set-url origin https://github.com/Starwalk-Datacentre/starwalk-ca.git`.

## From 1.0 to 1.1

Upgrade in place (`sudo ca upgrade 1.1.2`, or the 1.1.2 package). Then:

- `ca status --live` shows `agent_outdated` once, because the agent now has its own version:
  `sudo ca node upgrade --all`, or for nodes that refuse self-update
  `sudo ca node bundle > agent.sh`, `sudo bash agent.sh` on each, then
  `sudo ca node upgrade --all` to record them.
- To use `ca route snippet --install`, set `allow_config = yes` in `/etc/ca-agent/agent.conf`
  (add the line on nodes set up before 1.1; edit it on newer ones) on the nodes concerned, and an `include` line per file once (see docs/templates.md).
- Consider `san_patterns` in your profiles (docs/templates.md).

## The root pin

An agent that has the root pin (`ca doctor` lists nodes that do not) pins the root it already trusts
when it is installed, and from then on takes a trust bundle only under that root. Upgrade the agents
with `sudo ca node upgrade --all`, or by hand with `ca node bundle` where self-update is off. Nothing
else changes, unless you rebuild the CA with a new root: then each node needs its pin replaced
([agent protocol](agent-protocol.md#the-root-pin)).

## The cert user's ssh files

The same agent upgrade makes the cert user's home, `~/.ssh` and `authorized_keys` owned by root
(modes 0755, 0755, 0644), so code running as that user cannot add a key of its own. The installer
checks that sshd can still read them and puts the old owners back if not. An account that holds
other files is left alone, and `ca doctor` notes the nodes where the files are still the cert
user's. See "Enrollment" in the [agent protocol](agent-protocol.md#enrollment).

## From a 0.3–0.9 install

Upgrade in place to 1.1.2, then go on with the sections above:

```sh
sudo ca upgrade 1.1.2          # tarball installs (verified, snapshot first; --rollback to go back)
sudo apt install ./ca-control-plane_1.1.2_all.deb   # package installs
```

The registry is upgraded to schema 2 automatically on first use if it is still at
schema 1. Then check:

```sh
sudo ca doctor
sudo ca status --live          # 'agent_outdated' notes: sudo ca node upgrade --all
```

### Commands removed in 1.0

These were deprecated in 0.3 and printed a warning since. They now exit with code 64
and name the replacement:

| Removed | Use |
|---|---|
| `ca add-node …` | `ca node add …` |
| `ca remove <node>` | `ca node rm <node>` |
| `ca add-service …` | `ca service add …` |
| `ca add-cert …` | `ca cert add …` |
| `ca add-route …` | `ca route add …` |
| `ca add-domain <d> …`, `ca domain add <d> …` | `ca cert add <d> --type server --san <d> …` |
| `ca domain rm <d>` | `ca cert rm <d>` |

Update scripts and cron lines that still use them. Flags kept their names.

## From a 0.1 / 0.2 install (`/opt/ca`)

Those versions kept code, config, secrets and state together in `/opt/ca`, ran
everything as root from cron, and gave the cert user broad sudo rights on the nodes.

1. **Install the current release** with [`get.sh`](install.md#the-installer). The old CA keeps
   working: its cron job now runs the new release against `/opt/ca`.

2. **Move to the new layout** (a dry run shows every step first):

   ```sh
   sudo ca migrate --layout --dry-run
   sudo ca migrate --layout
   ```

   This copies config, keys and state into `/etc/ca` + `/var/lib/ca` owned by the `ca`
   user, seals the passphrase with `systemd-creds` when available, replaces the cron
   job with `ca-renew.timer`, and renames the old tree to `/opt/ca.migrated-<time>`.
   **Nothing is deleted**: `/root/.step` is copied, not moved, and the rollback commands are
   printed. Every step is reversible until you delete that directory.

3. **Upgrade the registry** (also happens on first use; this shows the diff):

   ```sh
   sudo ca migrate --registry --dry-run
   sudo ca migrate --registry
   ```

   Existing cert names and `/etc/certs` paths are kept, so nothing changes on the nodes.
   A backup of the old file is kept next to it.

4. **Move the nodes to the agent**, which retires the broad sudo rules:

   ```sh
   sudo ca node upgrade --all --dry-run
   sudo ca node upgrade --all
   ```

5. **Pin host keys** of nodes enrolled before 0.2 (they were trusted on first use):

   ```sh
   sudo ca node pin --all          # shows each fingerprint; compare with the node
   ```

6. **Sign with an intermediate** and take the root key offline (recommended):

   ```sh
   sudo ca pki use-intermediate
   sudo ca renew --all             # re-issue everything under the intermediate
   sudo ca pki root export --output /media/offline/root_ca_key.enc --remove
   ```

7. `sudo ca doctor` should now show no failures.

When everything has run cleanly for a while, delete `/opt/ca.migrated-<time>`.
