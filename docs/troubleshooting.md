# Troubleshooting

Start here. It checks the whole setup and says how to fix what it finds:

```sh
sudo ca doctor
```

## Installing

| You see | Do this |
|---|---|
| `cosign is not installed, so this release cannot be verified` | Install [cosign](https://docs.sigstore.dev/cosign/system_config/installation/) and run `ca upgrade` again. `--allow-unsigned` installs on the checksum alone, which says nothing about who built the release |
| `The cosign on this host … can be fooled by a swapped signature file` | Install [cosign](https://docs.sigstore.dev/cosign/system_config/installation/) 3.1.3 or later, or 2.6.5 or later, and run it again. [Why](verifying-releases.md#the-cosign-version) |
| `Clock is not NTP-synchronised` | Turn on chrony or systemd-timesyncd. Short-lived certificates need the right time |
| `Run ca as root` | Put `sudo` in front |

## Enrolling a server

| You see | Do this |
|---|---|
| `Could not read a host key from …:2222` | The control plane cannot reach port 2222. Check the firewall, and that the 15 minutes have not run out: run the node installer again to open the window |
| `Bootstrap login failed` | Wrong user or password, or the window closed. Run the node installer again and use the new ones |
| `Port 2222 is already in use on this host` | Something on the server already uses it. Free it, then run the node installer again |
| `The agent did not answer over the new key` | If SSH is not on port 22, add `--ssh-port <port>`. Check that the server's sshd allows key logins, and the `cert` user if you use `AllowUsers` |
| The host key shown does not match | **Stop: do not accept it.** Something else may be answering. On the server, compare with `ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub` |
| `HOST KEY CHANGED` | Only if you rebuilt the server: `sudo ca node pin <name> --reset` |

Running the node installer again is safe. It closes the earlier window first.

## Renewing

See what would happen first with `sudo ca renew --cert <id> --dry-run`.

| You see | Do this |
|---|---|
| The service's check or reload failed | The old files are back in place. Fix the service on the server (for nginx, `sudo nginx -t`), then renew again |
| `No certs match` | `sudo ca cert ls` lists the ids |
| `Node 'x' not found — did you mean 'y'?` (also Cert, Route) | A typo: the name it suggests is the closest one that exists. `ca node ls`, `ca cert ls` and `ca route ls` list them all |
| `<node> did not answer: …` | The node is down, or the network or its firewall is in the way. Its certs are skipped this run and the others still renew. When it is back: `sudo ca renew --node <node>` |
| `… is disabled` | `sudo ca cert enable <id>` |
| `Another 'ca renew' is already running` | The timer is busy. Try again in a minute |
| A platform has had nothing for hours | `ca link status`, then `journalctl -u ca-link -u ca-export`. See [linking a platform](link.md#sending) |
| Nothing renews by itself | `systemctl status ca-renew.timer`, and `journalctl -u ca-renew` for the reason |
| `the bundle does not hold the root this node pins` or `…does not chain to the pinned root` | The node pins a different root than this CA's, so it refused the bundle and kept the trust it had. If you rebuilt the CA with a new root on purpose: on the control plane `ca trust show --pin`, put those lines in `/etc/ca-agent/root.pin` on the node, then `sudo ca trust push --node <node>`. If you did not, find out why before anything is pushed. `ca doctor` names the nodes ([the root pin](agent-protocol.md#the-root-pin)) |
| `CA passphrase unavailable` | `sudo ca doctor` gives the exact command to restore it |
| `The key … has no passphrase`, or `ca doctor` says that of the signing key | The CA signs only with a key encrypted with its own passphrase. `ca pki use-intermediate` prints the commands for it; `openssl` asks for a passphrase, and that has to be the one of this CA. When the switch has worked, remove the plain file: `sudo shred -u <file>` |
| `The ca user cannot read …` | Renewals run as the `ca` user, so it must be able to read the intermediate certificate and its key. `ca pki use-intermediate` prints the commands that put them where it can, in a folder that backups and the standby include |
| `--reload` is ignored, with a warning | The server decides what runs. Put a template in `/etc/ca-agent/services/<service>.conf` **on the server**: see [Templates](templates.md#where-the-commands-come-from-on-agent-nodes) |

## Connections fail

| You see | Do this |
|---|---|
| `unable to get local issuer certificate` | The client does not trust your CA. Give it `/var/lib/ca/pki/certs/root_ca.crt` |
| The name does not match | Connect using a name in the certificate. `sudo ca cert show <id>` lists them; `--san` sets them |
| `400 No required SSL certificate was sent` (nginx) | The app wants a client certificate. Check the proxy has its half of `sudo ca route snippet <route>` |
| `403` from the app on an mTLS route | The client's certificate is not the one the route expects. Compare with `sudo ca route show <route>` |
| `upstream SSL certificate does not match "…"` (nginx, `502`) | The proxy checks a name that is not in the app's certificate. Set `proxy_ssl_name` to the `app cert name` of `sudo ca route show <route>`: [which names have to match](mtls.md#which-names-have-to-match) |
| `400 The SSL certificate error`, and `client SSL certificate verify error: (23:certificate revoked)` in the app's log | The client uses a certificate that was revoked. `sudo ca renew --cert <id>` gives it a new one |
| The same with `(12:CRL has expired)` or `(3:unable to get certificate CRL)`, for every client | The node's revocation list has ended, or the list of one CA is missing. `sudo ca doctor` says which, then `sudo ca trust push --node <node>`: [refusing a revoked certificate](mtls.md#refusing-a-revoked-certificate) |
| You changed an mTLS route and are not sure the certificates fit | `sudo ca route check [<route>]` reads the issued certificates and says what is missing |

## The ledger has stopped signing

`ca doctor` fails with `the ledger stopped signing: ...` and `ca renew` says `the ledger does not verify`
(or that it is shorter than its head, or missing). The [ledger](ledger.md) is the record of every
signature, and nothing is signed or revoked while it cannot be trusted. Look first:

```bash
ca ledger show
```

If you know why (a backup was restored over a newer ledger, a disk was replaced) and accept that the
records written after the last good line are gone from the chain, start a new one. The damaged file is
kept in `/var/lib/ca/ledger-archive/`, not replaced:

```bash
sudo ca ledger accept-loss
```

## A standby refuses a sync: the ledger is behind

`ca ha sync` fails with `ledger: the payload's ledger ends at record N, behind this standby's M`
(or `does not verify`, or `is not a continuation`). The standby holds a longer ledger than the
primary sends: the primary was put back to an older backup, or its ledger was damaged. The standby
keeps what it has, so nothing is lost. On the primary, `ca ledger show` says what it holds. If the
standby's ledger is the right one, restore the primary from a backup the standby's ledger goes on
from, or promote the standby. If the primary's is, `sudo ca ledger accept-loss` on the primary
starts a new chain that the standby takes (it keeps its own in `ledger-archive/`).

## Backups

Check every backup you mean to keep: `sudo ca restore --input <file> --verify-only` decrypts it and
changes nothing.

**`Backup has no CA key at`** comes from 1.x only. It could not restore a backup made after
`ca pki root export --remove`. 2.x restores those, also the ones 1.x made. A backup made after that
command has no root key in it, so keep the exported key file and its passphrase as well.

## Still stuck?

See [Getting help](../SUPPORT.md).
