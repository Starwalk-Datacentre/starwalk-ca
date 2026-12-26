# Exports

`ca export snapshot` writes the state of the CA as a signed file, for somebody who should see it and
has no account on the CA host: an auditor, a monitoring system, a dashboard. The file is made on the
CA host and goes where you carry it. `ca` opens no connection for it and nothing can ask for one.

```bash
sudo install -d -o ca -g ca -m 750 /srv/ca-exports
sudo ca export snapshot auditor --out /srv/ca-exports --all
sudo ca export key
```

The name (`auditor`) is yours to choose. The first snapshot for a name makes a new reader with a
random id, and the files go to `/srv/ca-exports/<reader id>/`:

| File | What it is |
|---|---|
| `1.json` | The snapshot, one line of JSON |
| `1.json.sig` | Its signature, in the format of `ssh-keygen -Y sign` |

The next snapshot for the same name is `2.json`. A file is never written over. Give the reader the
folder, its id, and what `sudo ca export key` prints. Hand the key over another way than the files:
whoever can change both can sign what they like.

## What is in it

| | Without `--all` | With `--all` |
|---|---|---|
| The CA certificates, when they end, whether the root key is on this host | yes | yes |
| The trust bundle | yes | yes |
| Revocation lists: number, dates | yes | and how many entries |
| The results of `ca doctor --offline`: which check, which result | yes | yes |
| The number and hash of the ledger's last line | yes | yes |
| Certificates: names, serial, dates, node, result of the last renewal | no | yes |
| Nodes: name, address, host key fingerprint, last contact | no | yes |
| Routes | no | yes |
| The lines of the [ledger](ledger.md) that are new since the last snapshot | no | yes |

Without `--all` a reader can still tell roughly how many certificates the CA has signed, from the
number of the ledger's last line. It is there because a copy of it outside the CA is what shows a
ledger that was rewritten.

What a reader is shown is fixed. To change it, start the reader over with `--restart`: it gets a new
id and begins at number 1.

Never in a snapshot: keys, the passphrase, where notifications go, the commands of a service, the
paths of key files, SSH user names, and what a node answered. A failed renewal is given as one word,
the step that failed.

## Checking it

`ca export verify` works on any machine. It needs no CA and no root.

```bash
ca export verify ./0f3c5d... --key SHA256:xYiltgTZ...
```

For a folder it checks every signature, that the files follow each other, that none is missing
between them, and that the ledger's lines are one chain. It names each file that is wrong and ends
with status 1. A folder that does not start at `1.json` is accepted, and that is said.

The signature can be checked without `ca`:

```bash
echo "ca ssh-ed25519 AAAA..." > signers
ssh-keygen -Y verify -f signers -I ca -n starwalk-ca-snapshot -s 2.json.sig < 2.json
```

What it cannot tell you:

- That a newer snapshot exists. Look at `made_at`.
- That the CA host was honest when it signed. The signature says which host made the file, and that
  it was not changed since.

## When the count starts over

The key and the counts are in `/var/lib/ca/export/`. They belong to one host: they are not in a
backup and not on a standby. After a restore, or when a standby is promoted, the CA signs with
another key and every reader starts over with a new id. The same happens to an old primary that was
a standby in between. Hand the new key and ids over as you did the first time.

Releases up to 2.4.0 do not know the folder. If you go back to one, remove `/var/lib/ca/export/`
first, or its backups will have the key in them.

If a file is lost before the reader has it, its ledger lines are not sent again. `--restart` sends
everything from the first line.

## The ledger in it

The first snapshot with `--all` has every line this host holds, the archive included. That can be
many files: a file is at most 1 MiB, and what does not fit goes on in the next number (`part` and
`parts` say so).

`ca export snapshot` warns when it leaves out a file of `ledger-archive/`. After a failover and back,
two hosts can have written lines with the same numbers, and only one of them leads to the ledger of
today. The other stays on the host, and whoever reads the export does not see it.

If the ledger cannot be trusted (`ca doctor` says why), the snapshot is made without it and says so.

## Format

One JSON object. Keys may be added; a reader ignores what it does not know.

| Key | Meaning |
|---|---|
| `type`, `format` | `starwalk-ca-snapshot`, 1 |
| `ca`, `ca_name` | The CA's random id, and its name |
| `key` | Fingerprint of the key that signed |
| `reader` | `id`, `name`, and `shows`: `own`, or `all` with `--all` |
| `host`, `role`, `version`, `epoch` | The host that made it, `primary` or `standalone`, its release, and the HA epoch |
| `seq` | The number of the file for this key and reader, from 1 |
| `prev` | SHA-256 of the file before it, its newline included. 64 zeros for the first |
| `made_at`, `next_due` | When it was made. `next_due` is null: no timer makes these files |
| `part`, `parts` | Its place in a snapshot of more than one file |
| `heads` | `ledger`: `seq` and `sha256` of the last line. Null if the ledger is not to be trusted, left out if there is none yet |
| `body` | `pki`, `trust`, `lists`, `doctor`, and with `--all` also `certs`, `nodes`, `routes`, `ledger` |

A key of `body` that is left out was not shown. An empty list means there is none. In a snapshot of
several parts, `certs`, `nodes`, `routes` and `ledger` go on from part to part, and the others are in
the first.
