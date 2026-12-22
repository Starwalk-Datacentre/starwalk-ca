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
| `/var/lib/ca/ledger-archive/` | A ledger that was put aside (see below). Local to the host, never synced. |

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
| `event` | `issued`, `revoked`, `seeded` or `restored`. |
| `ca` | The CA id, on the first line of the file only. |

| Event | Keys after the envelope |
|---|---|
| `issued` | `id, serial, node, service, profile, cn, sans, issuer, not_before, not_after, sha256`. `issuer` is the fingerprint of the CA certificate that signed. |
| `revoked` | `serial, issuer, not_after, id, reason, revoked_at, by`. `by` is the command: `cert revoke`, `cert rm`, `node rm` or `route rm`. |
| `seeded` | The keys of an `issued` or a `revoked` record, plus `as` (which of the two) and `source`: `state` for what `state.json` held when the ledger began, `reconcile` for anything found later that was signed or revoked without passing through the ledger (by an older release, say). These were not seen at signing. |
| `restored` | `reason` (`accept-loss`), `previous_head`, `kept_as`. The first line of a new chain after a loss. |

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
```

`ca ledger show` exits 1 when the ledger has stopped signing.

`accept-loss` does not replace anything in place. It moves the damaged file to
`ledger-archive/lost-<time>.jsonl`, starts a new chain whose first line is a `restored` record
(naming the head the old one had), and writes what `state.json` knows as `seeded` records.
Certificates signed, and revocations made, after the last good record are not in the new chain:
the old file is kept so they can be recovered by hand.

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
  past half its life, when it is damaged, and when another CA signs.

`ca crl show` and `ca route check` only read, and are not in the audit log; `ca crl build` is.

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
