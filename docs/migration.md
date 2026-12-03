# Migrating between releases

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
sudo ca upgrade 1.2.0
sudo ca doctor
```

The installer moves the two directories and leaves links at the old paths, so your own cron lines
and scripts keep working. `sudo ca upgrade --rollback` to 1.1.x moves them back. Go back with
`ca upgrade`, not by running an old `install.sh` by hand: only `ca upgrade` restores the old layout.

If `cosign` is installed on the host, `ca upgrade 1.2.0` **run from 1.1.x** refuses the release:
1.1.x expects the signature to name the repository's old name. Download `starwalk-ca-1.2.0.tar.gz`,
`SHA256SUMS` and `SHA256SUMS.sigstore.json` from the release, verify the signature as in
[SECURITY.md](../SECURITY.md#verifying-releases), then:

```sh
sudo ca upgrade --file ./starwalk-ca-1.2.0.tar.gz --checksums ./SHA256SUMS
```

**Package installs:** install the new package; it replaces the old one.

```sh
sudo apt install ./starwalk-ca_1.2.0_all.deb        # Debian, Ubuntu
sudo dnf install ./starwalk-ca-1.2.0-1.noarch.rpm   # RHEL, Rocky, Alma, Fedora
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

## From a 0.3–0.9 install

Upgrade in place; nothing else is needed:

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

1. **Install 1.0** (`get.sh`, a package, or `install.sh` from a checkout). The old CA keeps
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
