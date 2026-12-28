# Templates

Three kinds, all plain files shipped in `templates/` and overridable:

| Kind | Shipped | What it decides |
|---|---|---|
| **Service templates** | `templates/services/<name>.conf` | How a service is validated, reloaded and health-checked, and how its cert files look |
| **Cert profiles** | `templates/profiles/<name>.conf` | Lifetime, renewal window, key type, extended key usage |
| **Config snippets** | `templates/snippets/<service>/<role>.tmpl` | The config `ca route snippet` prints for each end of a route |

```sh
ca template ls                       # everything, with local overrides marked *
ca template show services nginx      # one file
```

To change one, copy it to the same path under `/etc/ca/templates/` and edit the copy:

```sh
sudo install -D -m 640 -o root -g ca /opt/starwalk-ca/current/templates/profiles/default.conf \
     /etc/ca/templates/profiles/default.conf
```

A local file wins over the shipped one with the same name, so upgrades never overwrite
your changes.

## The format, and why it is strict

`.conf` files are **parsed, never sourced or executed**: one `key = value` per line,
`#` comments, keys from a fixed list, and values limited to letters, digits, space and
`. _ : / = , @ + -`. Anything else is rejected with the file and line number. A template
can therefore never become shell syntax on the control plane or on a node.

## Service templates

```ini
# templates/services/nginx.conf
description  = nginx web server / reverse proxy
validate     = nginx -t -q
reload       = systemctl reload nginx
health       = systemctl is-active --quiet nginx
format       = separate
key_mode     = 0600
cert_mode    = 0644
default_port = 8443
```

| Key | |
|---|---|
| `validate` | Checks the new config and certs before the reload. Empty: skipped |
| `reload` | Makes the service read the new files. **Required** for a service to be usable |
| `health` | Must succeed after the reload, or the previous files are restored and the service reloaded again |
| `format` | `separate` (`<id>.crt` + `<id>.key`) or `combined` (`<id>.pem`, cert then key) |
| `key_mode`, `cert_mode` | File modes, octal |
| `owner`, `group` | Optional: who owns the key (for services that drop privileges, e.g. `postgres`) |
| `default_port` | The app port a route uses when this service terminates mTLS |
| `include_dir` | Where `ca route snippet --install` puts the files it manages (nginx: `/etc/nginx/ca`) |
| `description` | Shown by `ca template ls` |

Shipped: `nginx`, `haproxy`, `caddy`, `envoy`, `postgres`, `apache2`, `httpd`, `generic`.

Apache has two templates because its package and service have two names: `apache2` on Debian
and Ubuntu, `httpd` on RHEL, Rocky, Alma and Fedora. A service uses the template of its own name
(`ca service add apache2 --node web-01`, or `httpd`); the two differ only in the commands. Point
`SSLCertificateFile` and `SSLCertificateKeyFile` at `/etc/certs/<id>.crt` and `<id>.key`.

### Where the commands come from, on agent nodes

The node agent never accepts a command from the control plane. On a node it runs the
template **on that node**: `/etc/ca-agent/services/<service>.conf` if present, otherwise
the copy of the shipped `<template>.conf` installed with the agent. Both must be owned by
root and not writable by others.

So, for a node running the agent:

- To change what runs there (a different reload, a `generic` service), put a file in the
  node's `/etc/ca-agent/services/<service>.conf`.
- A service template override in the control plane's `/etc/ca/templates/services/` and a
  per-service `--reload` override (`ca service set … --reload`) are **not used** on agent
  nodes; `ca renew` warns when one is set. They only apply to nodes enrolled before the
  agent existed (see `ca node upgrade`).

Cert profiles and snippets are only used on the control plane, so their overrides in
`/etc/ca/templates/` always apply.

## Cert profiles

```ini
# templates/profiles/default.conf
description  = 7-day certs, renew at 56h left
lifetime     = 7d
renew_before = 56h
key_type     = ec-p256
eku          = auto
```

| Key | |
|---|---|
| `lifetime` | Validity of each issued cert: a number with `s`, `m`, `h` or `d`. Never longer than the signing CA has left: a cert is cut short, with a warning, rather than outlive its CA |
| `renew_before` | `ca renew --due` renews once less than this is left. The gap between this and the timer interval (15 min) is how long the control plane may be down before anything expires: 56h for `default` |
| `key_type` | `ec-p256`, `ec-p384`, `rsa-2048`, `rsa-3072`, `rsa-4096`, `ed25519` (the key is made on the node) |
| `eku` | `server`, `client`, `both`, or `auto` (from the cert's `--type`) |
| `san_patterns` | Optional: the only names this profile may sign, comma separated. `*.example.com` (any name below it, not the domain itself), an exact name, an IPv4 address or block (`10.0.0.0/8`), an IPv6 address. Checked when a cert or route is added **and again when signing**. Empty: anything |

Shipped: `default` (7d / 56h), `mtls-short` (24h / 8h) and `long` (30d / 10d).
Choose one per cert (`ca cert add … --profile mtls-short`) or per route (`ca route add … --profile …`).

### Editing profiles with `ca profile`

The supported way to change a profile (what `lifetime`, `renew_before` etc. say) is the
`ca profile` command family. It writes the same local override files described above —
through the engine's own validation, atomically, and under a lock, so a running
`ca renew --due` can never see a half-written or invalid profile:

```sh
ca profile ls                          # all of them; SOURCE says shipped or local
ca profile show default                # one profile, as the engine reads it
ca profile set default --lifetime 14d --renew-before 48h
ca profile new app-standard --from default --lifetime 30d --renew-before 10d
ca profile rm app-standard             # drop the override (back to the shipped one)
ca profile reset default               # discard the local override
ca profile apply long --all --dry-run  # what would change
ca profile apply long --all --renew    # re-point everything and re-issue now
```

- Every key has a flag: `--lifetime`, `--renew-before`, `--key-type`, `--eku`, `--description` and
  `--san-patterns` (give it once per name; `--clear-san-patterns` removes them all).
- `set` on a profile that only ships creates the override first, so it can never shadow
  the shipped one accidentally. The profile is validated exactly as the renewal engine
  validates it, and a bad change is refused with the old file left in place.
- Changing a profile's `lifetime` only applies to certs **issued after** the change.
  Existing certs keep their validity until their next renewal, when they are re-issued
  with the new profile. `ca profile apply <name> --cert <id> --renew` (or `--route`,
  `--all`) re-points and re-issues them now.
- `renew_before` applies to existing certs immediately: `ca renew --due` compares each
  cert's remaining life against the *current* profile's window. Lengthening it makes an
  existing cert renew sooner (safer); shortening it lets it ride toward its original
  expiry.
- A profile that exists only as a local override cannot be removed while certs or routes
  still reference it — those would become unusable (`ca doctor` reports such a profile).
- Overrides are replicated to a standby, so a change on the primary is live on the
  standby's next sync, and the standby cannot edit profiles itself.

## Config snippets

`ca route snippet <route>` renders `templates/snippets/<service>/outreach.tmpl` for every
outreach member and `app.tmpl` for every app member. `nginx` and `haproxy` are shipped.

Placeholders are `{{name}}`:

| | |
|---|---|
| `{{route}}`, `{{domain}}` | The route |
| `{{outreach_node}}`, `{{app_node}}` | In the member's own role: that node. In the other role: all of that pool's nodes, comma separated |
| `{{outreach_cert}}` | The outreach member's cert id (its file name on the node) |
| `{{app_cert_file}}`, `{{app_ip}}` | The app member's cert id and address |
| `{{app_cert}}` | The name every app cert is issued for: what the proxy verifies (`proxy_ssl_name`) |
| `{{app_target}}`, `{{app_port}}` | Where the outreach proxies to: `<ip>:<port>` for one app member, the upstream name for a pool |
| `{{cert_dir}}`, `{{ca_file}}`, `{{crl_file}}` | The cert directory on the node, and the file names of the trust bundle and of the revocation list |

Blocks, each on a line of its own:

| | |
|---|---|
| `{{#app}} … {{/app}}` | Once per app member; inside: `{{node}}`, `{{ip}}`, `{{cert}}` |
| `{{#outreach}} … {{/outreach}}` | Once per outreach member; inside: `{{node}}`, `{{cert}}` |
| `{{#pool}} … {{/pool}}` | Only when the route has more than one app member (e.g. an `upstream` block) |
| `{{#check_revocation}} … {{/check_revocation}}` | Only when the route [checks revocation](mtls.md#refusing-a-revoked-certificate) |
| `{{^check_revocation}} … {{/check_revocation}}` | Only when it does not |

Every placeholder must have a value, and values may not contain whitespace, quotes,
`;`, `{` or `}`, so registry data cannot inject configuration into what you paste.

To support another proxy, add `/etc/ca/templates/snippets/<service>/outreach.tmpl` and
`app.tmpl`; routes whose `--service` is that name will use them. `--check-revocation` needs both to
have a `{{#check_revocation}}` part. An override you copied before that part existed has none:
`ca route snippet` warns that its config does not check.

### Installing ca's part on the nodes (`--install`)

Pasted snippets go stale when a pool changes. With `ca route snippet <route> --install`, ca
writes only **its** part as include files on each member, and you include them once:

| File (nginx) | Context | Holds |
|---|---|---|
| `/etc/nginx/ca/<route>.http.conf` | `http { include /etc/nginx/ca/*.http.conf; }` | the `upstream` for an app pool (a comment when there is one app) |
| `/etc/nginx/ca/<route>.proxy.conf` | inside the outreach `location` that proxies | `proxy_pass` and every `proxy_ssl_*` setting |
| `/etc/nginx/ca/<route>.server.conf` | inside the app's `server { listen <port> ssl; … }` | `ssl_certificate*`, client verification and the CN check |

Each file is validated, the service reloaded and health-checked; any failure puts the
previous file back. Unchanged files are left alone, so re-running is cheap: do it after
`ca route member add|rm`. The node decides where the files go (`include_dir` in its service
template) and must allow it: change `allow_config` to `yes` in `/etc/ca-agent/agent.conf` (the agent reads the first line for a key, so edit that line rather than appending another).

The files come from `snippets/<service>/<role>.<part>.inc.tmpl` (the part becomes
`<route>.<part>.conf`); a service without them (HAProxy) stays paste-only.
