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
sudo install -D -m 640 -o root -g ca /opt/ca-control-plane/current/templates/profiles/default.conf \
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
| `description` | Shown by `ca template ls` |

Shipped: `nginx`, `haproxy`, `caddy`, `envoy`, `postgres`, `generic`.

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
| `lifetime` | Validity of each issued cert: a number with `s`, `m`, `h` or `d` |
| `renew_before` | `ca renew --due` renews once less than this is left. The gap between this and the timer interval (15 min) is how long the control plane may be down before anything expires: 56h for `default` |
| `key_type` | `ec-p256`, `ec-p384`, `rsa-2048`, `rsa-3072`, `ed25519` (the key is made on the node) |
| `eku` | `server`, `client`, `both`, or `auto` (from the cert's `--type`) |

Shipped: `default` (7d / 56h), `mtls-short` (24h / 8h), `long` (see `ca template show profiles long`).
Choose one per cert (`ca cert add … --profile mtls-short`) or per route (`ca route add … --profile …`).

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
| `{{cert_dir}}`, `{{ca_file}}` | The cert directory on the node and the trust bundle's file name |

Blocks, each on a line of its own:

| | |
|---|---|
| `{{#app}} … {{/app}}` | Once per app member; inside: `{{node}}`, `{{ip}}`, `{{cert}}` |
| `{{#outreach}} … {{/outreach}}` | Once per outreach member; inside: `{{node}}`, `{{cert}}` |
| `{{#pool}} … {{/pool}}` | Only when the route has more than one app member (e.g. an `upstream` block) |

Every placeholder must have a value, and values may not contain whitespace, quotes,
`;`, `{` or `}`, so registry data cannot inject configuration into what you paste.

To support another proxy, add `/etc/ca/templates/snippets/<service>/outreach.tmpl` and
`app.tmpl`; routes whose `--service` is that name will use them.
