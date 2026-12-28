# Configuration

## `/etc/ca/ca.conf`

Written by `ca init`; edit it as root. It is **parsed, not sourced**: only
`KEY="value"` or `KEY=value` lines with the keys below are accepted (an unknown key is a
warning, anything else an error), and values may not contain quotes, `$`, backticks or
backslashes.

### The CA

| Key | Set by | |
|---|---|---|
| `CA_NAME`, `CA_DNS`, `CA_PORT`, `CA_PROVISIONER` | `ca init` | Identity of the CA |
| `CA_CERT` | `ca init` | The root certificate |
| `CA_CHAIN` | `ca init` | The trust bundle pushed to nodes as `root_ca.crt` (default: `CA_CERT`) |
| `CA_KEY_ENC` | `ca init` | The root key, passphrase-encrypted. Removed by `ca pki root export --remove` |
| `CA_INTERMEDIATE_CERT`, `CA_INTERMEDIATE_KEY` | `ca pki use-intermediate` | When set, certs are signed by the intermediate |
| `CA_PASS_STORE` | `ca init` | Where the passphrase lives: `systemd-creds` (sealed to this host, the default when available) or `file` |
| `CA_PASS_FILE` | `ca init` | The passphrase file when `CA_PASS_STORE=file` (mode 600) |
| `LOCAL_CERT_DIR` | | Copies of issued certs on the control plane (default `/var/lib/ca/issued`) |
| `REMOTE_CERT_DIR` | | Cert directory on legacy nodes (default `/etc/certs`; agent nodes use their `agent.conf`) |

### Notifications

| Key | Default | |
|---|---|---|
| `NOTIFY_WEBHOOKS` | | Space-separated URLs. A plain URL gets a JSON body that Slack, Discord and Mattermost read; a `text+` prefix (`text+https://ntfy.sh/topic`) posts plain text with Title/Priority headers |
| `NOTIFY_MAIL` | | An address; needs `mail`, `mailx` or `sendmail` (a local MTA usually cannot run inside the hardened unit) |
| `NOTIFY_EVENTS` | all | Which events to send: `renew_failed renew_recovered expiring_soon node_unreachable node_recovered ha_stale ha_promoted ha_fenced test` |
| `NOTIFY_REPEAT_HOURS` | `6` | How often a problem that persists is repeated |

A problem is reported when it starts, repeated while it lasts, and followed by a recovery
notice. A dead webhook is a warning; it never fails a renewal. `ca` sends webhooks itself and
checks the server's certificate against the system's trust store. The URLs, which often hold
a token, are never on a command line and are masked in logs. Try it with `ca notify test`.

### Metrics

| Key | |
|---|---|
| `CA_METRICS_FILE` | Write Prometheus text here after every run, e.g. `/var/lib/ca/metrics.prom` (the directory must be writable by `ca`). Let something of yours that only connects out pick the file up and push it to your monitoring (a Pushgateway, for example). Do not run an exporter on the CA host: it would listen |

`ca metrics` prints the same text on demand. Series include
`ca_cert_expiry_timestamp_seconds`, `ca_cert_last_success_timestamp_seconds`,
`ca_cert_renew_failures` and `ca_cert_status` (labels `cert`, `node`, `service`),
`ca_node_reachable`, `ca_node_last_seen_timestamp_seconds` and
`ca_node_clock_skew_seconds` (label `node`), `ca_ca_expiry_timestamp_seconds{role}` for
the root and intermediate, `ca_renew_last_run_timestamp_seconds`,
`ca_renew_last_success_timestamp_seconds`, `ca_renew_last_tick_timestamp_seconds`,
`ca_renew_last_run_certs`, and `ca_info{version,signing}`. For the
[revocation list](ledger.md#the-revocation-list) there are `ca_crl_number`, `ca_crl_entries`,
`ca_crl_next_update_timestamp_seconds` and, with an intermediate,
`ca_crl_root_next_update_timestamp_seconds`. Alert on
`time() - ca_renew_last_tick_timestamp_seconds > 3600` to catch a timer that stopped.

### High availability

| Key | Default | |
|---|---|---|
| `HA_STALE_MINUTES` | `10` | A standby alerts (`ha_stale`) after the primary has been silent this long |
| `HA_AUTO_PROMOTE` | `false` | Let the standby take over by itself |
| `HA_PROMOTE_AFTER_MINUTES` | `30` | …only after this much silence, and only if the primary's ssh port is unreachable too |

See [ha.md](ha.md).

## `/etc/ca/ca.local.conf`

Same keys and format, read after `ca.conf`, and **never copied to an HA peer**. It holds
what belongs to this host only: chiefly how this host stores the passphrase
(`CA_PASS_STORE`, `CA_PASS_FILE`), which a standby sets for itself at enrollment.

## Cert profiles: lifetime and renewal window

Cert lifetimes and renewal windows are presets (`templates/profiles/<name>.conf`), shipped
with the software and overridable under `/etc/ca/templates/profiles/`. Change them with
`ca profile` — it edits the override files through the engine's own validation, atomically
and under a lock, so a running renewal never sees a half-written profile, and the change
replicates to a standby like any other:

```sh
sudo ca profile set default --lifetime 14d --renew-before 48h
sudo ca profile apply default --all --renew     # re-issue existing certs under the new profile
```

See [templates.md](templates.md) for the profile keys and the full `ca profile` reference.

## Environment

Mostly for containers, tests and unusual setups. Every key of `ca.conf` also works as a variable of
the same name; where both are set, the file wins.

| Variable | |
|---|---|
| `CA_HOME` | Run from one directory instead of `/etc/ca` + `/var/lib/ca` (no privilege drop) |
| `CA_ETC_DIR`, `CA_STATE_DIR`, `CA_USER` | Relocate the FHS layout, or use another system user |
| `CA_SSH_TIMEOUT` | Seconds to connect and log in to a node (default 10) |
| `CA_SSH_COMMAND_TIMEOUT`, `CA_SSH_MAX_OUTPUT` | How long one request to a node may take (default 300 seconds) and how much of its reply is read (default 1 MiB, in bytes) |
| `CA_RETRIES`, `CA_RETRY_DELAY` | Retries of a failed ssh connection during renew (default 2, starting at 2s, ×3 each time) |
| `https_proxy`, `http_proxy`, `no_proxy` | The proxy for webhooks |
| `NO_COLOR`, `CLICOLOR_FORCE` | No colors (as `--no-color`), or colors in a pipe too |
| `SSHPASS` | The bootstrap password for `ca node add`, instead of a prompt or `--pass-file` |
| `CA_AUDIT_MAX_BYTES`, `CA_AUDIT_KEEP` | Rotate the audit log at this size (default 5 MiB) and keep this many old files (default 5) |

## Node side: `/etc/ca-agent/agent.conf`

```ini
cert_dir = /etc/certs
allow_self_update = no
allow_config = no
```

With `allow_self_update = yes`, `ca node upgrade` can update the agent over its own
channel; otherwise run the output of `ca node bundle` on the node. With
`allow_config = yes`, `ca route snippet --install` may write its include files into a
service's `include_dir` and reload the service. Service templates local to a
node go in `/etc/ca-agent/services/<service>.conf` (see [templates.md](templates.md)).
