# High availability

One **primary** control plane renews certificates. An optional **standby** holds a
complete, current copy and can take over. Without a standby nothing breaks immediately
either: certs keep working until they expire, and the default profile leaves 56 hours
between "due" and "expired".

## How it works

```
primary ──ssh (HA key, pinned host key)──▶ standby: command="ca ha recv",restrict
         every 2 min (ca-ha.timer), and right after every change
```

- **Transport**: ssh, with the client built into `ca`. No rsync and no daemon. On the standby
  the primary's key is a **forced command** in root's `authorized_keys`, so only the HA
  protocol runs there: `hello`, `status`, `heartbeat`, `sync`, `release`.
- **What is copied**: `registry.json`, `state.json`, the pinned `known_hosts`, `ca.conf`,
  the node keys (`keys/`), the PKI with the [ledger](ledger.md) (`pki/`) and template overrides.
- **What never is**: `ca.local.conf`, the sealed passphrase, the audit log, the HA link's
  own key (`keys/ha_*`) and the `ha/` directory (roles, heartbeats). Each host keeps those
  for itself.
- **Checks before anything is replaced**: the payload is accepted only as regular files
  and directories under that fixed set of names (no links, no `..`), must match its
  sha256, and must be a usable CA (registry schema 2, `ca.conf` that parses, an epoch not
  behind the standby's) before it replaces anything.
- An unchanged state is just a heartbeat.

**Roles** (`/var/lib/ca/ha/role.json`, absent = standalone):

| Role | Renews | Changes the registry | |
|---|---|---|---|
| standalone | yes | yes | No HA configured |
| primary | yes | yes | Pushes to its standby |
| standby | no | no | Receives; `ca renew --due` from its timer is a quiet no-op; every changing command is refused with a hint |
| fenced | no | no | Was a primary until a newer one took over |
| fenced, released | no | no | Was a standby until the primary released it: its CA keys and passphrase are shredded |
| damaged | no | no | `role.json` is there but cannot be read as a role. Nothing changes until it is repaired. No file at all is standalone |

Reads (`status`, `doctor`, `ls`, `show`, `tui`) work everywhere.

## Setting up a standby

On the standby host: install the **same release** (`get.sh`, a package, or `install.sh`).
Do **not** run `ca init` there.

On the primary:

```sh
sudo ca ha standby add --host standby.example.com
#   --user root            account for the one-time bootstrap login (needs root rights)
#   --pass-file FILE       its password (or SSHPASS, or a prompt), or:
#   --identity KEY         a private key for that login instead
#   --host-key-fp SHA256:… expected host key, skips the prompt
#   --primary-addr ADDR    how the standby reaches this host (default: the one it leaves from)
```

This pins the standby's host key, creates the HA key, installs the forced command on the
standby, pushes everything, and has the standby **seal the CA passphrase for itself**
(`systemd-creds` bound to that host, or a 0600 file). It enables `ca-ha.timer` on both
sides. `ca ha status` and `ca doctor` show the result.

## Watching it

```sh
ca ha status            # role, epoch, last sync (primary) or last heartbeat (standby)
ca ha status --live     # the primary also asks the standby now
```

On the standby, `ca ha check` (from the timer) raises **`ha_stale`** when the primary has
been silent for `HA_STALE_MINUTES` (default 10), through the normal notifications. Set
`NOTIFY_WEBHOOKS` on the primary: `ca.conf` is replicated, so the standby alerts to the
same place.

## Failing over

When the primary is really gone, on the standby:

```sh
sudo ca ha promote
```

It refuses while the primary still seems alive (it answered recently); `--force` overrides
that, and should be used only when you know the old primary cannot reach the nodes.

Promotion:

1. raises the registry **epoch** by one and takes the primary role;
2. contacts every agent node at once, so each records the new epoch;
3. sends `ha_promoted`.

From then on every node refuses any request carrying an older epoch. The old primary can
come back with stale data and a running timer, and still cannot change a single cert: its
renewals fail as `fenced`, it records that it was fenced (`ha_fenced`), and it refuses
changes from then on.

The new primary renews with what it received: node keys, the CA, and the passphrase
sealed at enrollment.

If the old primary was [linked to a platform](link.md), link this one too: `sudo ca link add`. A link
belongs to one host, and the platform asks you before it takes the new one.

### Automatic takeover (opt-in)

With `HA_AUTO_PROMOTE=true`, the standby promotes itself, but only when **both** hold:

- the primary has been silent for `HA_PROMOTE_AFTER_MINUTES` (default 30), and
- the primary's ssh port is unreachable from the standby too.

A broken sync with a primary that is still up never causes a takeover. Manual promotion is
the default because a network partition can look like a dead primary.

## After a failover: re-adopting the old primary

Repair or rebuild the old host, install the same release, then on the **new** primary:

```sh
sudo ca ha standby add --host old-primary.example.com --force
```

`--force` lets it overwrite the CA that host still holds (it is backed up first). The old
primary becomes the standby; promote it again later if you want the roles back.

## Releasing a standby

```sh
sudo ca ha standby rm     # on the primary
```

The standby is fenced, its renew and HA timers are disabled, and its CA keys, node keys and
sealed passphrase are shredded, so a released host cannot sign anything. What stays is a
copy of what the primary shows anyway (the registry and the public certificates). It can be
enrolled as a standby again with `ca ha standby add`, without `--force`.

If the standby was down when you released it, it still holds the keys and still takes itself
for a standby. On that host:

```sh
sudo ca ha standby leave  # the same, done locally
```

Do not remove `role.json` by hand to release a standby: a host without that file is a
standalone CA, and a standby copy still has the keys.

## Runbook

| Symptom | Do |
|---|---|
| `ha_stale` alert | Check the primary. If it is up, look at `ca ha status --live` and `journalctl -u ca-ha` on both sides: usually ssh or the network between them |
| Primary is gone for good | On the standby: `sudo ca ha promote`, then `ca status --live` to see every node answer at the new epoch |
| Old primary came back after a promotion | Nothing to do for safety: it is fenced. Re-adopt it as the standby when ready |
| The standby was down when you released it | On it: `sudo ca ha standby leave` |
| `doctor` says `role.json` cannot be read | A standby copy: `sudo ca ha standby leave --force`. A primary or a lone CA: restore the file from a backup, or remove it on purpose |
| `doctor` warns that the standby's sync failed | `ca ha sync --force` on the primary and read its error |
