# Commands and file locations

`ca help` lists every command. Add `--help` to any of them for its flags:
`ca node add --help`. Run `ca` as root (`sudo ca …`); it drops to the unprivileged `ca` user for
everything that does not need root.

## Commands

| Command | What it does |
|---|---|
| `ca status` / `ca status --live` | What was issued, and (live) what the nodes actually hold, with drift. `--check` exits 1 if anything needs attention |
| `ca list` | Nodes, routes and certs in one overview, without asking the nodes |
| `ca doctor` | Tools, config, PKI, registry, nodes, timer, HA, notifications: one checklist |
| `ca renew --due` | What the 15-minute timer runs; also `--all`, `--route`, `--node`, `--service`, `--cert`, `--domain`, `--dry-run`. `--parallel` sets how many nodes at the same time (4) |
| `ca tui` | A terminal UI: a header and eight tabs (Overview, Certs, Nodes, Routes, Renew, HA, Doctor, Audit), tables with a detail pane. `ca tui --once` prints the dashboard as plain text |
| `ca node add\|rm\|ls\|show\|set\|pin\|upgrade` | Enroll and manage servers |
| `ca service add\|set\|rm\|ls` | Services that use certificates, from a [template](templates.md) |
| `ca cert add\|rm\|ls\|show\|enable\|disable` | Certificates for a service. Certs and routes that share a `--group` are renewed one node at a time, and the first failure stops the rest |
| `ca profile ls\|show\|new\|set\|rm\|reset\|apply` | Lifetime, renewal window, key type and allowed names of the certificates: [profiles](templates.md#cert-profiles) |
| `ca template ls\|show` | The [templates](templates.md) for services, profiles and config snippets, shipped and your own |
| `ca export snapshot <reader> --out <dir>` | Write the state of this CA as a signed file for one reader: [exports](exports.md). `--all` shows the reader every certificate, node and route and the ledger; `--restart` starts the reader over with a new id |
| `ca export verify <file or folder> --key <key>` | Check such files: the signature, and in a folder that none is missing or changed. Works on any machine, without a CA |
| `ca export key` | The public key this host signs exports with, to hand to whoever reads them. Made the first time; not in a backup and not on a standby, so a CA that was restored or promoted has a new one |
| `ca link add <name>` | Pair this CA with a [platform that shows it](link.md): asks for the string the platform made, and prints the fingerprint to compare there. `--own` shows it the CA alone, `--all` every node, route and certificate too |
| `ca link send [<name>]` | Send the paired platforms the state of this CA now. `ca-link.timer` does it by itself after a change and at least once an hour |
| `ca link status` / `ca link rm <name>` | What each platform has and what is in the way; stop sending and delete the keys of the link |
| `ca link run` | What the timer starts, for cron on a host without systemd: sends what is due, and does nothing otherwise |
| `ca crl show` / `ca crl build` | The certificate revocation list the CA makes from the [ledger](ledger.md)'s revocations: its number, dates and revoked serials, and making it now. `ca renew` keeps it current and sends it to the nodes it renews on. With an intermediate and the root key offline, `ca crl build --root-key <file>` makes the root's own list once a year |
| `ca cert revoke <id>` | Replace a cert now with a new key (the old serial is recorded); `--remove` deletes a standalone one |
| `ca route add\|rm\|ls\|show` | mTLS routes; `--app-port` is the port the app listens on. `ca route member add\|rm` changes their pools |
| `ca route set <r> --check-revocation` | Both ends of the route refuse a certificate the CA has [revoked](mtls.md#refusing-a-revoked-certificate); `--no-check-revocation` turns it off. Also a flag of `ca route add` |
| `ca route check [<r>]` | Do the issued certificates carry the names the route's config relies on (the app name for `proxy_ssl_name`, the client name)? Exit 1 if not |
| `ca route snippet <r>` | Config to paste on both ends; `--install` keeps ca's part (TLS, the app pool) on the nodes as include files |
| `ca pki status` / `ca trust show` | The signing CA, and the bundle nodes verify against. `ca trust show --pin` prints the [root pin](agent-protocol.md#the-root-pin) for a node |
| `ca pki use-intermediate` | Sign with an intermediate from now on, so the root key can go offline; `--revert` goes back to the root |
| `ca pki root export --output <file>` | Copy the root key to offline media, still encrypted; `--remove` then deletes it from this host |
| `ca trust push --all` | Send the trust bundle and the revocation list to the nodes now, and reload their services; `--node` for one |
| `ca metrics` | Prometheus text on demand, or written after every run to `CA_METRICS_FILE` for a job of yours that pushes it out |
| `ca notify show` / `ca notify test` | Webhook and mail destinations, and a test message |
| `ca audit` | Who changed what, when, and whether it worked. `--since`, `--verb`, `--failed` and `--tail` narrow it down |
| `ca ledger show` / `accept-loss` / `compact` / `salvage` | The [ledger](ledger.md) of every signature and revocation: what it holds, the way out of one that stopped signing, moving what has expired to the archive, and writing what a kept ledger holds and this one lacks |
| `ca backup --output <file>` / `ca restore --input <file>` | Encrypted, portable backup of the whole CA. `ca restore --verify-only` checks one and changes nothing |
| `ca upgrade` | Show the newest release, ask, then install it (tarball or .deb/.rpm), verified, with a snapshot first. `ca update` does the same |
| `ca upgrade <version>` / `--rollback` | Install that release instead; `--rollback` undoes a tarball upgrade |
| `ca update --check` | Only say whether a newer release exists |
| `ca node bundle > agent.sh` | The node agent as one script, for nodes that refuse self-update |
| `ca ha standby add` | Add a standby control plane ([High availability](ha.md)) |
| `ca ha standby rm` / `leave` | Release the standby: fenced, its CA keys shredded. `leave` does it on the standby itself |
| `ca ha status` / `ca ha promote` | Role, epoch and last sync (`--live` asks the standby too); on the standby, take over from a primary that is gone |
| `ca ha sync` / `check` / `run` | What `ca-ha.timer` does every 2 minutes, by hand |
| `ca migrate --layout` / `--registry` | Move a 0.1 or 0.2 install out of `/opt/ca`: [migrating](migration.md#from-a-01--02-install-optca) |
| `ca completion bash\|zsh\|fish` | Print the [completion script](#shell-completion) for that shell |
| `ca uninstall` | Remove the software; `--purge` also deletes the CA for good |

## The command list as JSON

`ca help --json` prints every command as one JSON document, for tools that need to know what `ca` can
do (documentation, completion, a website). It is generated from the same table as `ca <command> --help`
and the shell completion, so it always matches the binary:

```json
{"schema": 1, "version": "2.5.1", "global_flags": [...], "exit_codes": {...},
 "commands": [{"path": "node add", "noun": "node", "verb": "add", "description": "...",
               "args": ["name"], "globals": ["json", "dry-run", "yes"], "examples": ["..."],
               "flags": [{"flag": "--port", "type": "port", "required": true, "default": null, "help": "..."}]}]}
```

It needs no installed CA and no root. Commands marked internal are left out, and keys may be added at the
end of an object but are never removed or renamed within 2.x.

## The terminal UI

`sudo ca tui` is one screen: a header with the CA's name, role, clock and the counts of certs and
nodes by status; tabs on `1` to `8`, `Tab` and the arrows; a hint line with the keys.

- **Overview** says what needs attention first.
- **Certs** and **Nodes** are tables in the words and colours of the CLI, worst first, with a
  detail pane for the selected row. `/` filters, `r` renews the selected cert (or the selected
  node's certs), `enter` opens its actions, `R` reads the status again.
- **Routes** lists the routes with their outreach and app pools; the detail pane shows each of its
  certs. `a` adds a route, `r` renews it, `enter` opens its actions (show, config to paste, pools,
  remove).
- **Renew** says how many certs are due now, then lists every enabled cert by time left, with the
  reason it is due. `d` renews what is due (what the 15-minute timer does), `A` everything, `enter`
  the selected cert. Each asks first, after showing what it would renew.
- **HA** shows the role, the epoch and the standby or primary. On a primary `s` syncs now and `l`
  asks the standby; on a standby `p` promotes (it asks you to type `promote`).
- **Doctor** runs the checks when you open it and shows the same report as `ca doctor`: the verdict,
  what failed, the warnings. `a` lists the passing checks too, the arrows scroll, `R` runs it again.
- **Audit** is the log, newest first, with the entry's detail beside it. `/` filters.
- `m` opens the classic main menu, with every screen and action; `?` lists the keys; `q` quits.

The layout follows the terminal: at 120 columns or more the detail pane sits beside the table; from
80 to 119 the table has the full width and `enter` opens the detail on top of it; under 80 the table
shows the name, status and expiry only. It changes with the window. `ca tui` runs `ca ... --json` and
ordinary `ca` commands, and never reads files itself.

## First setup

`sudo ca init` on a terminal with no options asks four questions, each with its default in
brackets (Enter keeps it): the CA's name, the control plane's DNS name, the admin e-mail, and
where the passphrase is kept (`systemd-creds` where available, else `file`). It then asks for the
passphrase, shows what it will create and asks to go on. When it is done it prints the root
certificate's fingerprint and three numbered next steps: a backup, the node installer, enrolling
the first node. If you give any option (`--name`,
`--dns`, `--provisioner`, `--passphrase-file`, `--passphrase-store`) or `--answers`, only a missing
name is asked.

## Unattended setup

```sh
sudo ca init --answers /root/ca-init.conf --yes
```

```ini
# /root/ca-init.conf
name = "Example CA"
dns = ca.example.internal
passphrase-file = /root/ca.pass
```

For `ca node add`, use `--pass-file` for the bootstrap password and `--host-key-fp SHA256:…` for the
host key, read from the node beforehand. `--yes` without a fingerprint trusts whatever key answers.

## Exit codes

Stable, for scripts:

| Code | Meaning |
|---|---|
| `0` | OK |
| `1` | Failed (`renew`: some certificates failed) |
| `2` | `renew`: all certificates failed |
| `3` | Precondition failed: config, key, lock, standby, or a name that does not exist (node, route, cert, service, profile, template) |
| `64` | Usage error |

## Where things live

| Path on the control plane | What |
|---|---|
| `/etc/ca/ca.conf` | [Configuration](configuration.md) |
| `/etc/ca/ca.local.conf` | Host-local overrides, never copied to an HA peer |
| `/etc/ca/templates/` | Your [template](templates.md) overrides |
| `/var/lib/ca/registry.json` | Desired state: nodes, services, certs, routes |
| `/var/lib/ca/state.json` | Observed state: serials, expiry, last success and error per cert, node health |
| `/var/lib/ca/pki/`, `/var/lib/ca/keys/` | The CA and the per-node ssh keys (mode 700, owned by `ca`) |
| `/var/lib/ca/pki/certs/root_ca.crt` | The root certificate: public, give it to anything that must trust your CA |
| `/var/lib/ca/audit.jsonl` | The audit log |
| `/var/lib/ca/pki/ledger.jsonl` | The [ledger](ledger.md): every signature and revocation |
| `/var/lib/ca/export/` | The key this host signs [exports](exports.md) with, and how far each reader has come. Not in a backup, not on a standby |
| `/var/lib/ca-link/` | Only with a [link](link.md): what is to be sent, and the key of the link. Not in a backup, not on a standby |
| `/opt/starwalk-ca/` | The software (`get.sh` and `install.sh`), one directory per release |
| `/usr/lib/starwalk-ca/` | The software (packages) |

| Path on a node | What |
|---|---|
| `/etc/certs/` | `<id>.crt` and `<id>.key`, or `<id>.pem` for services that want one file; `root_ca.crt`; the revocation list `ca.crl` |
| `/etc/ca-agent/` | The [agent's settings](configuration.md#node-side-etcca-agentagentconf) |

Releases up to 1.1.2 use `ca-control-plane` instead of `starwalk-ca` in the last two software paths.

## Shell completion

Completion for bash, zsh and fish is installed with the software. Bash needs `bash-completion` loaded,
which Debian's root shell does not do by default: uncomment the block in `/etc/bash.bashrc`, or add
`source <(ca completion bash)` to `~/.bashrc`. Zsh needs `compinit`. Fish finds it by itself
(`/usr/share/fish/vendor_completions.d/ca.fish`). To try a script without installing it:
`ca completion fish | source` in fish, `source <(ca completion zsh)` in zsh.
