# Changelog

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
