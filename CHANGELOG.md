# Changelog

## 0.5.0 — node agent: keys stay on the nodes

- **Node agent** (`node/agent/ca-agent`) is the forced command of the CA key on
  every node (`command="…/ca-agent",restrict`): no shell, no scp, no port
  forwarding. Verbs: hello, csr, stage, trust, activate, rollback, remove,
  inventory, self-update. Requests are plain words; payloads go on stdin.
- **Private keys are generated on the node.** The control plane only signs the
  CSR (subject and SANs from the registry, never from the CSR) and sends the
  cert back; the agent checks it matches the staged key and chains to the
  trust bundle before staging it. Leftover CP-side keys are shredded.
- **One sudo rule.** The cert user may only sudo `ca-agent-priv`, which runs
  validate/reload/chown from root-owned service templates on the node; the
  control plane picks the service, never the command. Node-local overrides in
  `/etc/ca-agent/services/<service>.conf`.
- **Epoch fencing.** Every request carries the control plane epoch; agents
  refuse lower epochs (groundwork for HA promotion).
- `ca node add` installs the agent through the bootstrap window; the node
  installer no longer grants the cert user any sudo.
- `ca node upgrade <node>|--all` converts legacy nodes in place: installs the
  agent, forces every CA key to it, deletes `cert-ssh-mgmt` and `cert-nginx`.
  Agent updates are pushed only where `allow_self_update = yes`.
- `ca status` / `ca node ls|show` show each node's agent version.
- Legacy nodes keep working (keys made on the CP) until upgraded.

## 0.4.0 — registry v2, templates, safe activation

Upgrading is automatic: the first `ca` command after installing 0.4.0
upgrades the registry to schema 2 and keeps a `registry.json.v1-<time>.bak`.
`sudo ca migrate --registry --dry-run` shows the change beforehand.

- **Certs are the unit of work.** Routes expand into their two certs; standalone
  certs (`ca cert add`) are now issued, not just recorded. `ca cert ls|show|enable|disable`.
- **Observed state** lives in `state.json` (serial, validity, last success, last
  error, consecutive failures per cert); the registry holds desired state only.
- **Service templates** (`templates/services`: nginx, haproxy, caddy, envoy,
  postgres, generic) define validate / reload / health / file format.
  `ca service add <svc> --node <n> [--template t] [--reload cmd]`, `ca service set`.
- **Cert profiles** (`templates/profiles`: default 7d, mtls-short 24h, long 30d)
  set lifetime, renewal window, key type and EKU. Route certs default to 7 days
  (was 25 hours).
- **Correct EKUs.** Client certs carry only clientAuth, server certs only
  serverAuth. Before 0.4 every cert carried both (the step flag used never applied).
- **Safe activation.** Certs are staged as `.tmp`, then installed → validated →
  reloaded → health-checked per service; any failure restores the previous
  certs. One reload per service per run. The last good set stays as `*.prev`.
- **Snippets.** `ca route snippet <route>` renders the outreach and app config
  from `templates/snippets/<service>/`.
- Local template overrides in `/etc/ca/templates/<kind>/`; `ca template ls|show`.
- `ca renew` selects by `--cert`, `--route`, `--node [--service]`, `--domain`,
  `--all`; its JSON report lists every cert plus a per-route rollup.
- `ca domain` is deprecated (a domain is a server cert).
- New node installs allow `nginx -t` in sudoers so validation runs; existing
  nodes skip validation until `ca node upgrade` (0.5).

## 0.3.0 — production install

FHS layout, `ca` system user, `ca init`, hardened systemd timer, systemd-creds,
backup/restore, upgrade/rollback, .deb/.rpm packages, signed releases.

## 0.2.0 — foundations

Shared libraries, noun-verb CLI with `--json`/`--dry-run`/`--yes`, pinned host
keys, per-route failure isolation, bats unit and docker integration tests.
