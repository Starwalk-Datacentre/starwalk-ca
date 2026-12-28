# Architecture

How the pieces fit: the registry and state, the push-only renewal engine, the node agent and HA, all
inside one Rust binary. `ca` signs with its own code, with no `step`, `openssl` or `jq` involved.
The crates are listed in [CONTRIBUTING.md](../CONTRIBUTING.md#how-the-repository-is-laid-out).

## Components

| Piece | Where | What it is |
|---|---|---|
| `ca` | control plane | The CLI. `ca <noun> <verb>`, one shared flag parser, `--json/--dry-run/--yes` everywhere they make sense. It holds the registry, state, ssh, templates, the renewal engine, notifications, metrics, audit, HA and the TUI |
| `ca-renew.timer` | control plane | Every 15 minutes: `ca renew --due`, as the `ca` user, in a hardened unit |
| `ca-ha.timer` | control plane | Every 2 minutes, only when HA is set up: the primary syncs, the standby checks |
| `ca-link.timer` | control plane | Every 5 minutes, only with a [link to a platform](link.md): a snapshot is made if one is due, and sent |
| `ca-agent` | each node | The only program the control plane can run there (an ssh forced command). See [agent-protocol.md](agent-protocol.md) |
| `ca-agent-priv` | each node | The agent's root half: validate/reload a service, change key ownership. The only sudo rule |
| `ca-link` | control plane | Sends snapshots to a [linked platform](link.md), as an account of its own that can read nothing of the CA |

Nothing runs permanently on a node. The control plane holds everything: what should
exist, what was issued, every node's ssh key and pinned host key.

## Data model: desired vs observed

**`registry.json`** (schema 2) is what you want:

```
nodes[]    name, ip, ssh_port, cert_user, key, agent, services[{name, template, reload?}]
certs[]    id, node, service, type (server|client|both), cn, sans, profile, group?, enabled
routes[]   name, domain, outreach_members[{node, cert}], app_members[{node, cert, ip}],
           app_port, app_cert_name, service, profile, group?, enabled
epoch      raised by every HA promotion (see ha.md)
```

**`state.json`** is what happened, per cert (`serial`, `not_after`, `signed_by`,
`last_success`, `last_attempt`, `last_error`, `failed_step`, `failures`), per node (`reachable`,
`last_seen`, `last_error`, `clock_skew_s`), and for the run (`last_tick`, `last_ok`,
notification bookkeeping). Commands that change the registry never touch state, and
renewals never touch the registry.

`failed_step` says where the last renewal of a cert stopped. It is always one of these words, never
text from a node, so it can go where `last_error` should not. Cleared once a renewal works.

| `failed_step` | What failed |
|---|---|
| `settings` | The registry, the profile or the service template, before anything was asked of the node |
| `connect` | Reaching the node: SSH, a changed host key, or a node that refuses this control plane |
| `trust` | Sending the CA certificates |
| `request` | The node's key or its certificate request |
| `sign` | Signing, or the check of the new certificate |
| `record` | Writing it into the [ledger](ledger.md) |
| `send` | Putting the certificate on the node |
| `install`, `validate`, `reload`, `health` | That step of putting it in use |
| `activate` | Putting it in use, at a step the node did not name |
| `stopped` | The renewal ended before this cert had a result |

**The cert is the unit of work.** A route is a declaration that *expands into* certs:
one client cert per outreach member (`outreach_<domain>`, further members get
`-<node>`), one server cert per app member (`app_<name>`, likewise). `renew`, `status`,
`metrics` and the TUI only ever deal with certs; they find a route's certs by their
`route` field. The cert id is also the file name on the node: `<cert_dir>/<id>.crt` and
`<id>.key` (or `<id>.pem` for combined-format services).

## Renewing

```
select ──▶ classify ──▶ plan ──▶ jobs (parallel) ──▶ per node, per service:
                                                         csr  (key made on the node)
                                                         sign (on the control plane)
                                                         stage (cert pushed, checked)
                                                         activate (install → validate → reload → health)
                                                            └─ any failure: previous files back, reload
                                         ──▶ record (state.json) ──▶ notify, metrics, audit
```

- **Select**: `--due` (every enabled cert inside its profile's `renew_before` window or
  never issued), `--all`, `--cert`, `--route`, `--node [--service]`, `--domain`.
- **Classify**: `ok`, `due`, `expiring` (less than half the window left), `expired`,
  `never`, `disabled`. `ca status` shows the same classes.
- **Plan**: certs are grouped per node and service (one reload per service, not per cert).
  Nodes become *jobs*. Nodes that share a `group` label form one job and run one at a time,
  in registry order; **the first failure halts the rest of the group**, so a bad
  rollout stops at one node. Nodes that are the same machine and login (equal
  ip:port:user) are serialized too, since they share one agent and one service.
- **Jobs** run up to `--parallel` (default 4) at a time. A failed SSH connection is retried
  with backoff; a failed *activate* is never retried, it rolled back.
- **Record**: each cert's result lands in state.json on its own. One failing cert does not
  fail its neighbours. Exit code `1` if some failed, `2` if all did.
- After the run: alerts for new failures and recoveries, the metrics file, an audit entry
  with counts, and (on an HA primary) a sync to the standby.

Signing is one function, `issue` in `crates/ca-cli/src/renew/issue.rs`. An order and a public key go
in, and a certificate comes out only when the [ledger](ledger.md) has a line for it. It knows no node
and no SSH, and no other code in `ca` may sign a certificate for a server: clippy refuses it.

Signing uses the intermediate CA when one is configured (`ca pki use-intermediate`),
so the root key can live offline (`ca pki root export --remove`). Nodes trust the bundle
pushed by `ca trust push` (the root by default). The revocation list goes to the nodes the same
way: with each renewal, and with `ca trust push`.

## Layout and privileges

| Path | Owner | |
|---|---|---|
| `/opt/starwalk-ca/releases/<v>/`, `current`, `previous` | root | the code; `ca upgrade --rollback` flips `current` back |
| `/etc/ca/` (`ca.conf`, `ca.local.conf`, `templates/`, `credstore/`) | root:ca, 750 | configuration; root edits, `ca` reads |
| `/var/lib/ca/` (`registry.json`, `state.json`, `known_hosts`, `keys/`, `pki/`, `crl/`, `issued/`, `audit.jsonl`, `ledger.head`, `ledger-archive/`, `export/`, `ha/`) | ca, 700 | data |
| `/var/lib/ca-link/` (`out/`, `state/`) | `out/` ca, `state/` ca-link | only with a [link to a platform](link.md): what is to be sent, and how far it has come |
| `/run/ca/` | ca | locks |

Root runs `ca`, and `ca` becomes the unprivileged `ca` user at once, in the same process: no
capability is left, and `no_new_privs` keeps it from getting one back. What only root may read, such
as a `--pass-file` or the passphrase sealed with `systemd-creds`, is opened just before. The
passphrase stays in memory. A second `ca` that a command starts (`cert revoke`, say) gets it on a
pipe, never in an argument or a file. A few commands stay root because they change root-owned
things: `init`, `upgrade`, `update`, `migrate`, `backup`, `restore`, `uninstall`,
`pki use-intermediate`, `pki root`, `profile new|set|rm|reset`, `ha standby`, `ha adopt`,
`ha recv`. `ca tui` does not drop; every command it starts goes through the same gate.

`link add`, `link send` and `link rm` start as root too, because only root can start a program as
another account: `ca-link`, which has the network and nothing of the CA. They do that first and are
`ca` for the rest. The timer needs no root: `ca-export.service` makes a snapshot as `ca` without a network,
and `ca-link.service` sends it as `ca-link`. See [linking the CA to a platform](link.md#two-accounts).

The systemd units run as `ca` with `ProtectSystem=strict`, `NoNewPrivileges`, a private
`/tmp`, and write access only to `/var/lib/ca` and `/run/ca`.

## Concurrency and consistency

- `registry.json` and `state.json` are read, changed and written under a lock (`flock`), to a
  temporary file that is then renamed. A half-written file is never visible.
- One `ca renew` at a time (`/run/ca/renew.lock`). A timer tick that finds a run still
  going exits 0 quietly.
- Each job has an SSH connection of its own to each of its nodes, from the client built into
  `ca` (`crates/ca-ssh`). Parallel jobs never share one.

## Development layout

A `ca` built from a checkout runs with `CA_HOME=<dir>` (the "single" layout: config and data in
one directory, no privilege drop); that is what the unit tests and the container image use. Without `CA_HOME`, `ca`
uses `/etc/ca` + `/var/lib/ca` when they exist, then a v0.1/0.2 tree in `/opt/ca`, then
the FHS layout for a fresh install.
