# Changelog

## 0.6.0 — renewal engine

- **Due-based renewal.** `ca renew --due` renews only certs inside their profile's
  `renew_before` window (or never issued) and exits without touching the CA key
  when nothing is due. `ca-renew.timer` now runs it **every 15 minutes** (was one
  daily `--all`), so a 7-day cert survives about 56 hours of control plane
  downtime. A tick that finds the previous run still busy exits 0. `--all` and
  the other selectors still renew regardless of due date; `--due` also combines
  with them (`ca renew --due --node app-01`).
  `ca init --renew-at` is ignored (with a warning); installing 0.6 removes the
  daily schedule drop-in older `ca init` runs wrote.
- **Parallel nodes.** `--parallel N` (default 4) renews N nodes at once, each in
  its own process with its own ssh connection and its own log, printed as the node
  finishes. A node that is unreachable fails its certs after one reachability
  check (not one timeout per cert) and nothing else.
- **Rolling groups.** `--group <g>` on `ca cert add` / `ca route add`: members on
  different nodes renew one node at a time, and the first failure halts the rest.
  Halted certs keep their (still valid) old certs, are reported as `[~] halted`
  (`halted: true` in `--json`), are not counted as their own failures, and stay due
  for the next run. Nodes that are the same host and login (several registry
  nodes behind one agent) are always renewed one after another.
- **Retries.** ssh failures (exit 255) are retried with backoff (`CA_RETRIES`,
  default 2; `CA_RETRY_DELAY`, default 2s, tripled each time) for hello, the trust
  push and csr+sign+stage of a cert. `activate` is never retried.
- **Intermediate signing.** `ca init` now signs with the intermediate CA that
  `step ca init` creates; nodes receive leaf + intermediate as one chain and the
  root as the trust bundle. Existing CAs switch with `sudo ca pki use-intermediate`
  (certs already issued stay valid until their next renewal; `--revert` goes back).
  `sudo ca pki root export --output <file> --remove` takes the root key offline once
  the intermediate is in use. `ca pki status` shows the signing CA, expiries and how
  many certs each CA issued. (On a real nginx, its default `ssl_verify_depth 1` already
  accepts leaf + one intermediate; the route snippets set 2 for headroom.)
- **Trust bundle push.** `ca trust push --node <n>|--all` sends the trust bundle to
  agent nodes and reloads their services (the agent's `activate` now accepts zero
  cert ids for this). It needs the 0.6 agent: `ca node upgrade`, or re-run the node
  installer on nodes with `allow_self_update = no`. `ca trust show` lists the bundle.
- **Report.** `ca renew --json` adds `halted` and a per-`group` rollup; the dry-run
  shows the jobs (`jobs`, due reason per cert). Exit codes unchanged: 0 all ok,
  1 some failed or halted, 2 nothing succeeded, 3 precondition.
- Fixed: nodes sharing a host (outreach and app on one box) shared one ssh
  ControlMaster socket, so closing one node's connection could cut the other's
  session mid-activation. Each node name now has its own connection.
- Failure reasons come from `err` (also appended to `$CA_ERRLOG` when set), and the
  ssh error text is included when an agent call fails.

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
