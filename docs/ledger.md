# The ledger

The ledger is a record of every certificate this CA signs and every certificate it revokes.
It is one file, written by the control plane before a certificate is used, and each line carries
the hash of the line before it, so a line that was changed, removed or put in another order shows
up. Revocation lists and an auditor's inventory are built from it.

It is not a log of commands (that is the [audit log](security.md)): it says which *signatures*
exist, and the audit log says who ran which command.

## Where it lives

| File | What |
|---|---|
| `/var/lib/ca/pki/ledger.jsonl` | The ledger. One JSON object per line, mode 640, owned by `ca`. Under `pki/`, so the [HA sync](ha.md) carries it to a standby. |
| `/var/lib/ca/ledger.head` | The number and hash of the last line this host wrote. Only the host that writes keeps one, and it is not synced. |
| `/var/lib/ca/pki/ca.id` | The id of this CA, 32 hex characters, made once. It is copied onto the first line of every ledger file. |
| `/var/lib/ca/ledger-archive/` | What was moved out of the active file (`segment-*`), a damaged ledger (`lost-*`), and the ledger a host had when it became a standby (`replaced-*`). No file in it is replaced by a later one. Local to the host, never synced. |

## What is written

Every record has the same envelope:

| Key | Meaning |
|---|---|
| `v` | The format number of the record: `1`. |
| `seq` | 1, 2, 3, with no gaps. |
| `prev` | SHA-256 of the previous line's bytes (without the newline), lowercase hex. Sixty-four zeros on the first line. |
| `ts` | When it was written, UTC. |
| `epoch` | The [HA epoch](ha.md) at that moment. |
| `run` | A random id for the command that wrote it. |
| `event` | `issued`, `revoked`, `seeded`, `restored`, `checkpoint` or `carried`. |
| `ca` | The CA id, on the first line of the file only. |

| Event | Keys after the envelope |
|---|---|
| `issued` | `id, serial, node, service, profile, cn, sans, issuer, not_before, not_after, sha256`. `issuer` is the fingerprint of the CA certificate that signed. |
| `revoked` | `serial, issuer, not_after, id, reason, revoked_at, by`. `by` is the command: `cert revoke`, `cert rm`, `node rm` or `route rm`. |
| `seeded` | The keys of an `issued` or a `revoked` record, plus `as` (which of the two) and `source`: `state` for what `state.json` held when the ledger began, `reconcile` for anything found later that was signed or revoked without passing through the ledger (by an older release, say). These were not seen at signing. |
| `restored` | `reason` (`accept-loss` or `restore`), `previous_head`, `kept_as`, and with a restore `restored_head`. The first line of a new chain after a loss, and the record a restore makes. |
| `checkpoint` | `archived` (the number and hash of the last line that moved out), `segment`. The first line of an active file that continues an archived one: its `seq` carries on and its `prev` is the hash of the last archived line. |
| `carried` | Every key of the original record, plus `was` (the original event) and `of` (its `seq`, `ts` and the hash of its line). A reader dates the signature by `of.ts` and `not_before`, not by the `ts` of the carried line, and counts it once, as the line it carries. |

Certificate fingerprints are written as `ca cert show` prints them. A reader ignores keys it does
not know; keys are only ever added.

## Rules

- **Written before use.** A signature is recorded and flushed before the certificate is written to
  disk or sent to a node. If the record cannot be written, nothing is signed. A last line with no
  newline was never acted on and is cut off, with a note.
- **One writer at a time**, under a lock, so `ca renew` and `ca cert revoke` running together stay
  in one chain.
- **Revoking by id** writes a record for every certificate of that id that has not expired, not
  only the current one (`ca cert revoke <id> --serial <hex>` for one). `ca cert rm`,
  `ca node rm` and `ca route rm` revoke what they remove.
- **It stops when it cannot be trusted.** When a command opens the ledger it checks the chain and
  the head: the file must reach the head's number, and the line there must be the one the head was
  written for. A ledger that does not verify, is shorter than its head, was replaced by another
  chain of the same length, or is missing while the head says it existed stops signing and
  revoking, and `ca doctor` fails with the reason. A ledger that is *longer* than its head is fine:
  the head catches up.

The head catches a ledger that was rolled back, truncated, replaced by a restored backup or forked
by a failover. It does not stop an account that can write both files from rewriting both: the
`ca` account can. Keep the audit log and backups where that account cannot reach them.

## Commands

```bash
ca ledger show              # records, counts, the last record, whether the head matches
ca ledger show --json
sudo ca ledger accept-loss  # the way out of a stopped ledger
sudo ca ledger compact      # move what has expired to the archive (renew does it when worth it)
sudo ca ledger salvage      # write what a kept ledger holds and this one lacks
```

`ca ledger show` exits 1 when the ledger has stopped signing.

`accept-loss` does not replace anything in place. It moves the damaged file to
`ledger-archive/lost-<time>.jsonl`, starts a new chain whose first line is a `restored` record
(naming the head the old one had), and writes what `state.json` knows as `seeded` records.
Certificates signed, and revocations made, after the last good record are not in the new chain:
the old file is kept so they can be recovered by hand.

## Compaction

Every sync resends all of `pki/` whenever it changes, so a ledger that only grows would make every
sync bigger. `ca renew` therefore compacts the ledger when it is worth it (at least 500 lines would
be dropped, and at least half the file), and `sudo ca ledger compact [--force]` does it on request.

Compaction first carries over every record of each certificate that has not expired (its issue
and its revocation, if any) and then moves the whole older part of the file, untouched, to
`ledger-archive/segment-<first>-<last>.jsonl`. The active file is then a `checkpoint` naming the
last archived line, the carried records, and whatever is written next, and it is bounded by the
number of live certificates. A revocation with no end date for its certificate is kept until the
latest end of the CA certificates the host holds. Compaction has its own audit entry
(`ledger compact`), never changes what a revocation list would hold, and takes the lock, so it
never runs between a record and the use of its certificate.

Numbering starts again after `accept-loss`, so a later compaction can come to a name an older
segment already has. The older one stays, and the new one is `segment-<first>-<last>-2.jsonl`
(then `-3`).

If the active file reaches 64 MiB, the most one sync can carry, nothing is signed until
`ca ledger compact` makes it smaller.

## On a standby

A standby holds a replica of the ledger, and takes a new one with each sync, except:

- **A ledger that is behind its own, on the same chain,** is refused (`ledger: the payload's ledger
  ends at record 2, behind this standby's 4`). A primary that was put back to an old backup would
  otherwise shorten its standby's ledger at the next sync; the standby keeps what it has, the
  primary sees a failed sync, and `ca doctor` and the alerts say so.
- **A ledger that does not verify,** and **another chain** that does not mark itself as a new start
  (its first line is not `restored`), are refused for the same reason.
- A new start (the primary ran `ca ledger accept-loss`) is taken, and the standby keeps the ledger
  it had in `ledger-archive/replaced-<time>.jsonl`.
- A payload with no ledger at all (a primary older than this standby) does not take the standby's
  away.

When a host is enrolled as a standby (`ca ha adopt`) it keeps the ledger it finds in the archive
too. The first sync after that says, once, how many revocations and certificates that file holds
which the primary's chain lacks (also in the audit log, as `ha sync kept-ledger`), and `ca ledger
show` and `ca doctor` say the same. Those are certificates that may still be in use. Copy the file to
the primary and run `sudo ca ledger salvage --file <path>` there: it writes what the chain lacks as
`seeded` records (`source: salvage`), the revocations first, and refreshes the revocation list. A
file whose own chain does not verify is read line by line and its records are marked `unverified`.

## Restoring a backup

A backup takes the ledger (not its head). `ca restore` weighs it against the ledger the host had,
which `--force` moves aside with the rest of the data directory:

- If the host's ledger verifies, holds the backup's last line (the same history) and goes further,
  it is kept: everything signed after the backup stays known, and so can be revoked by id.
- Otherwise the backup's ledger goes on, and a `restored` record (`reason: restore`) names the
  host's earlier head, the file it was kept as, and the backup's head. Whatever the host's ledger
  held that the backup's does not is written as `seeded` records (`source: salvage`).
- On a host that had no ledger, the record says so: `previous_head` is `null`.

The revocation list and the registry in a backup are only as new as the backup. So once the ledger
is settled, `ca restore` makes the list again from the ledger and names each certificate that the
restored registry shows as current although the ledger has it as revoked. Give each a new
certificate (`ca renew --cert <id>`), or remove it again if you removed it after the backup.

## The revocation list

`ca crl show` and `ca crl build` work with the certificate revocation list the CA makes at
`/var/lib/ca/crl/ca.crl`. It is built from the ledger's revocations and from nothing else:

- It is signed by the CA that signs certificates now (the intermediate while one is in use, else the
  root), and lists the revoked certificates that CA signed. A revocation whose certificate another CA
  signed is left out; one whose issuer the ledger does not know (it came from `state.json`) is on every
  list.
- An entry goes when its certificate has expired by itself. A revocation with no end date for the
  certificate stays until the latest end of the CA certificates this host holds.
- **A ledger that cannot be trusted gives no list.** If it does not verify, is shorter than its head
  or is missing while its head says it existed, no list is made or replaced, and `ca crl build` says
  why. An empty list would tell every service that nothing is revoked. Losing `state.json` does not
  change the list.
- The list number is the larger of the previous number plus one and the time, so a list made after
  both the file and the record of its number were lost still outranks the ones before it.
- A list is valid for the longest certificate lifetime among the profiles in use plus a week (14 days
  with only the default profile). It is made again when a revocation is added or removed, when it is
  past half its life, when it is damaged, when another CA signs, when the CA is restored, and when the
  one on this host is not the newest, which is so after a takeover and back.

`ca crl show` and `ca route check` only read, and are not in the audit log; `ca crl build` is.

### The list on the nodes

The nodes get the list as `/etc/certs/ca.crl`, next to the trust bundle: with their next renewal, or
at once with `ca trust push`. The renewal that `ca cert revoke` runs brings it to the node whose
certificate was replaced. A node checks what it is sent and keeps the list it has when the new one is
not signed by a CA under its trust bundle, is not valid now, or is older
([the agent protocol](agent-protocol.md#the-revocation-list)). `ca doctor` says which nodes have an
older list, and which have an agent that does not take one yet.

The nodes of routes that [check revocation](mtls.md#refusing-a-revoked-certificate) do not wait: they
get each new list at once, and the services that read it are reloaded. Their file can hold several
lists, one for each CA:

- the one of the CA that signs now
- with an intermediate, the root's own (`/var/lib/ca/pki/crl/root.crl`), valid for a year, since its
  key may be offline. It is made only where a route checks revocation, and when the root key leaves
  the control plane
- the last one of an intermediate that stopped signing, until the certificates it issued have expired

## On a first start, and after an upgrade

A control plane that has no ledger and no head starts one with its first signature, and writes a
`seeded` record (`source: state`) for every certificate and revocation `state.json` already holds.
The issuer of such a certificate is read from the certificate stored beside it, when that is the
one `state.json` describes; it is left out otherwise, never guessed. Certificates an older release
issued and replaced before the ledger began are not known to it and cannot be revoked one by one;
they expire within one profile lifetime.

## High availability

The primary writes and the standby holds a replica (it arrives with the sync). A standby keeps no
head. When a standby is promoted it makes its head from the ledger it received. A host that is
enrolled as a standby (`ca ha adopt`) keeps any ledger it finds in `ledger-archive/replaced-<time>.jsonl`
and says how many records it holds and how many are revocations: lines an old primary wrote that
never reached the new one are certificates that may still be in use.
