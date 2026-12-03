# Starwalk CA

A private certificate authority for your own network, run with **bash and ssh only**.

> Called **CA-Control-Plane** up to 1.1.x. The command is still `ca`, and your CA in `/etc/ca` and
> `/var/lib/ca` stays where it is: see [upgrading across the rename](docs/migration.md#from-11-to-12-the-rename-to-starwalk-ca).

`ca` issues short-lived certificates, puts them on your servers over ssh, reloads the
services that use them, and keeps renewing them. Its main job is **mTLS between a
reverse proxy and the apps behind it**: one command declares a route, and the control
plane keeps a matched client cert on the proxy and server cert on the app, plus the
config snippets both ends need.

There is no daemon on the nodes and no new port or protocol. The control plane reaches
each node through an ssh key whose only possible command is a small agent, and private
keys are generated on the node and never leave it.

```
                       ┌──────────────── control plane (ca) ────────────────┐
                       │  registry.json   desired: nodes, services, certs,  │
                       │                  routes                            │
                       │  state.json      observed: serials, expiry, errors │
                       │  signing CA      intermediate (root key offline-able)
                       │  ca-renew.timer  every 15 min: renew what is due   │
                       └───────┬───────────────────────────┬────────────────┘
          ssh, forced command  │                           │  ssh, forced command
                               ▼                           ▼
                ┌── outreach node ──┐            ┌──── app node ─────┐
 clients ──────▶│ nginx / haproxy   │── mTLS ───▶│ nginx / your app  │
                │ ca-agent          │            │ ca-agent          │
                └───────────────────┘            └───────────────────┘
```

## What you get

- **Certificates as the unit of work**: each cert renews, fails and is reported on its own;
  a broken node never holds the others back.
- **Keys made on the node.** The agent creates a CSR there; only the signed certificate
  travels. New files are validated by the service (`nginx -t`), reloaded, health-checked,
  and **rolled back** automatically if any step fails.
- **Due-based renewal** from a systemd timer: a cert renews when it enters its profile's
  renewal window (default: 7-day certs, renewed with 56h left). Parallel across nodes,
  one node at a time inside a rolling group, retried on transient ssh errors.
- **mTLS routes with pools**: `ca route add web --outreach edge-1 --outreach edge-2 --app app-1 --app app-2`
  issues every cert the pair of pools needs; `ca route snippet web` prints the nginx or
  haproxy config for each member.
- **Templates for everything** a service needs (validate, reload, health, file format and
  modes), cert profiles (lifetime, window, key type, EKU) and config snippets. Overridable
  per host, parsed and never executed.
- **Observability**: `ca status --live` compares what each node holds with what was
  issued (drift), `ca doctor` checks the whole setup, Prometheus textfile metrics,
  webhook/mail alerts with dedup and recovery notices, and an audit log of every change.
- **High availability**: an optional standby control plane receives everything over
  ssh, alerts when the primary goes quiet, and takes over with `ca ha promote`. Epoch
  fencing at every node means an old primary that comes back cannot change anything.
- **A terminal UI** (`ca tui`, built on [gum](https://github.com/charmbracelet/gum)) over
  the same commands, and `--json`, `--dry-run`, `--yes` and stable exit codes on the CLI
  for scripts.
- **Secure by default**: pinned ssh host keys, an unprivileged `ca` system user, hardened
  systemd units, the CA passphrase sealed with `systemd-creds`, config files that are
  parsed rather than sourced. See [docs/security.md](docs/security.md).

## Requirements

| | |
|---|---|
| Control plane | Linux with systemd; bash ≥ 4.4, jq ≥ 1.6, openssl, openssh client, util-linux (`flock`, `setpriv`, `column`), [step CLI](https://smallstep.com/docs/step-cli) and [gum](https://github.com/charmbracelet/gum) for `ca tui` (both installed for you by `install.sh` and by the packages: pinned versions, SHA-256 checked, into `/usr/local/bin`) |
| Nodes | Linux with bash, openssl, sshd and sudo. The node installer handles Debian/Ubuntu, RHEL/Alma/Rocky/CentOS, Fedora, Amazon Linux, Alpine and Arch; CI tests Debian nodes, and Arch nodes have been run live |
| Optional | `cosign` to verify release signatures; `curl` for webhooks; `mail`/`sendmail` for mail alerts |

## Install

**From a release** (verified against `SHA256SUMS`, and its sigstore signature when cosign
is installed, before anything runs):

```sh
curl -fsSLO https://raw.githubusercontent.com/Starwalk-Datacentre/starwalk-ca/main/packaging/get.sh
less get.sh                 # read it first
sudo bash get.sh            # latest release, or: sudo bash get.sh 1.2.0
```

A private fork or mirror: `sudo GITHUB_TOKEN=… bash get.sh` (a token that can read the repository's
contents) fetches the release assets through the API, with the same checks.

**Packages**: every release has `.deb` and `.rpm` files (`apt install ./starwalk-ca_1.2.0_all.deb`).

**From a checkout**: `sudo bash install.sh`.

Installing only installs software, and everything the control plane needs, `step` and `gum` included
(`CA_SKIP_TOOLS=1` skips those two on an air-gapped host; put them on `PATH` yourself, or run
`sudo bash /opt/starwalk-ca/current/packaging/install-tools.sh` later) (code under `/opt/starwalk-ca`, `/usr/bin/ca`, the
`ca` user, systemd units, shell completion). It never creates or touches a CA, and it is
safe to re-run. Then create the CA once:

```sh
sudo ca init --name "Example Datacentre"
# or unattended: sudo ca init --answers /root/ca-init.conf --yes   (name = …, dns = …, passphrase-file = …)
```

## Quick start

```sh
# 1. On each node: prepare it and open a 15-minute bootstrap window
sudo bash node/install.sh          # prints: port 2222, user bootstrap-xxxxxxxx, a password

# 2. On the control plane: enroll it (shows the host key fingerprint and asks you to confirm it)
sudo ca node add edge-1 --ip 10.0.0.10 --port 2222 --user bootstrap-1a2b3c4d
sudo ca node add app-1  --ip 10.0.0.20 --port 2222 --user bootstrap-5e6f7a8b

# 3. Declare an mTLS route: edge-1 proxies to app-1 on :8443
sudo ca route add web --domain web.example.com --outreach edge-1 --app app-1

# 4. Issue, push and activate its certs (the timer keeps them renewed from now on)
sudo ca renew --route web

# 5. Paste the config each end needs
sudo ca route snippet web

# 6. Look at it
sudo ca status --live
sudo ca tui
```

A standalone certificate for any service works the same way:

```sh
sudo ca service add postgres --node db-1
sudo ca cert add db-1-tls --node db-1 --service postgres --type server --san db-1.internal
sudo ca renew --cert db-1-tls
```

## Day to day

| | |
|---|---|
| `ca status` / `ca status --live` | What was issued, and (live) what the nodes actually hold, with drift |
| `ca doctor` | Tools, config, PKI, registry, nodes, timer, HA, notifications: one checklist |
| `ca renew --due` | What the 15-minute timer runs; `--all`, `--route`, `--node`, `--cert`, `--dry-run` |
| `ca tui` | Dashboard and menus; `ca tui --once` prints the dashboard as plain text |
| `ca metrics` | Prometheus text (or `CA_METRICS_FILE` for the node-exporter textfile collector) |
| `ca notify test` | Send a test alert to the configured webhooks/mail |
| `ca audit` | Who changed what, when, and whether it worked |
| `ca cert revoke <id>` | Replace a cert now with a new key (the old serial is recorded); `--remove` deletes a standalone one |
| `ca route snippet <r> --install` | Keep ca's part of the nginx config (TLS, the app pool) on the nodes as include files |
| `ca node bundle > agent.sh` | The node agent as one script, for nodes that refuse self-update |
| `ca backup` / `ca restore` | Encrypted, portable backup of the whole CA |
| `ca upgrade 1.2.0` / `--rollback` | Verified upgrade of a tarball install, with a snapshot first |
| `ca ha standby add` | Add a standby control plane ([docs/ha.md](docs/ha.md)) |

Run `ca help`, `ca <noun> --help` or `ca <noun> <verb> --help` for every flag. Shell
completion for bash and zsh is installed with the software. It needs bash-completion to
be loaded by your shell, which Debian's root shell does not do by default (uncomment the
block in `/etc/bash.bashrc`, or add `source <(ca completion bash)` to `~/.bashrc`); zsh
needs `compinit`.

**Exit codes** (stable): `0` ok · `1` failed (renew: some failed) · `2` renew: all failed ·
`3` precondition failed (config, key, lock, unknown target, standby) · `64` usage error.

## Where things live

| Path | What |
|---|---|
| `/etc/ca/ca.conf` | Configuration ([docs/configuration.md](docs/configuration.md)) |
| `/etc/ca/ca.local.conf` | Host-local overrides, never copied to an HA peer |
| `/etc/ca/templates/` | Your template overrides ([docs/templates.md](docs/templates.md)) |
| `/var/lib/ca/registry.json` | Desired state: nodes, services, certs, routes |
| `/var/lib/ca/state.json` | Observed state: serials, expiry, last success and error per cert, node health |
| `/var/lib/ca/pki/`, `/var/lib/ca/keys/` | The CA and the per-node ssh keys (mode 700, owned by `ca`) |
| `/var/lib/ca/audit.jsonl` | The audit log |
| `/opt/starwalk-ca/` | The software, one directory per release |

## Documentation

- [Architecture](docs/architecture.md): data model, the renewal engine, layout and privileges
- [Agent protocol](docs/agent-protocol.md): what the control plane may ask a node, and how
- [Templates](docs/templates.md): service templates, cert profiles, config snippets
- [Configuration](docs/configuration.md): every `ca.conf` key
- [High availability](docs/ha.md): standby, failover, fencing, runbook
- [Security](docs/security.md): threat model and the controls behind it
- [Migration](docs/migration.md): from 0.1/0.2 installs and from deprecated commands
- [Changelog](CHANGELOG.md) · [Contributing](CONTRIBUTING.md) · [Security policy](SECURITY.md)

## License

Apache License 2.0, see [LICENSE](LICENSE).
