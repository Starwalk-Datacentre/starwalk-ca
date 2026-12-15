# A CA made by Starwalk CA 1.2.2

A throwaway test CA written by the real 1.2.2 release (the Bash `ca` and `step`), kept so 2.x is
tested against what a 1.2.2 user really has: `step`'s encrypted keys, `openssl enc` around the root
key, and a 1.2.2 backup. `make.sh` shows how it was made.

| File | What |
|---|---|
| `state.tar.gz` | `/var/lib/ca`: `registry.json`, `keys/`, `pki/` (a root, an intermediate, their keys) |
| `ca.conf` | `/etc/ca/ca.conf` |
| `backup.cabackup` | `ca backup` of that CA |

The passphrases are public and protect nothing: CA key `fixture-ca-passphrase`, backup
`fixture-backup-passphrase`. Nothing here is a real secret. Do not use this CA for anything.
