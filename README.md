<div align="center">

<img src=".github/assets/banner.png" alt="StarWalk Certificate Authority" width="820">

### Certificates on your internal Linux servers that renew themselves, over the SSH you already have.

[![CI](https://github.com/Starwalk-Datacentre/starwalk-ca/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/Starwalk-Datacentre/starwalk-ca/actions/workflows/ci.yml) [![Release](https://img.shields.io/github/v/release/Starwalk-Datacentre/starwalk-ca?label=release)](https://github.com/Starwalk-Datacentre/starwalk-ca/releases/latest) [![License](https://img.shields.io/github/license/Starwalk-Datacentre/starwalk-ca)](LICENSE)

[Quick start](#quick-start) · [Documentation](https://starwalk.tech/docs) · [Troubleshooting](docs/troubleshooting.md) · [Get help](SUPPORT.md) · [Contribute](CONTRIBUTING.md)

</div>

---

**StarWalk CA** is a private certificate authority for your own network. You run one command, `ca`,
on one machine. It issues short-lived TLS certificates, installs them on your servers over SSH,
reloads the services that use them, and keeps renewing them.

- **Nothing to run on your servers.** No daemon, no new protocol, and no port left open.
- **Private keys stay put.** Each key is created on the server that uses it and never leaves.
- **Failed renewals roll back.** If the service rejects the new files, or is unhealthy after the reload, the old ones come back.
- **mTLS in one command.** Both ends of a reverse proxy → app connection get matching certificates.

> [!NOTE]
> Formerly **CA-Control-Plane** (up to 1.1.x). Already running it? Your CA and the `ca` command stay
> where they are: see [upgrading across the rename](docs/migration.md#from-11-to-12-the-rename-to-starwalk-ca).

## Is it for you?

| A good fit | Look elsewhere |
|---|---|
| Linux servers you manage over SSH | Public websites: use Let's Encrypt |
| Internal TLS, or mTLS between a proxy and its apps | Kubernetes workloads: use cert-manager |
| A small team that wants little to maintain | You need ACME, CRL or OCSP: not supported |

## How it works

```mermaid
flowchart TB
  CP["<b>Control plane</b><br/>ca + your CA<br/>checks every 15 minutes"]
  P["<b>Proxy server</b><br/>nginx or HAProxy"]
  A["<b>App server</b><br/>nginx, PostgreSQL, …"]
  CP -- "SSH, one allowed command" --> P
  CP -- "SSH, one allowed command" --> A
  P -- "mTLS" --> A
```

For each certificate that is due, the server makes a new key and sends a signing request. The control
plane signs it. The server checks the result, installs it, tests the service's configuration, reloads
and health-checks it. If any step fails, the old files come back.

## Quick start

You will put a certificate on one nginx server. Allow about ten minutes.

**You need two Linux machines:**

| Machine | Needs |
|---|---|
| **Control plane** | systemd, and Debian, Ubuntu, RHEL, Rocky, Alma, Fedora or Arch |
| **Server** (here `10.0.0.20`) | nginx running, SSH on port 22, and sudo. Port 2222 must be reachable from the control plane for a few minutes |

Run every command **on the control plane** unless it says otherwise.

### 1. Install

`sshpass` comes from EPEL on the RHEL family. On Rocky or Alma, first run `sudo dnf install epel-release`;
on RHEL, [enable EPEL](https://docs.fedoraproject.org/en-US/epel/getting-started/).

```sh
curl -fsSLO https://raw.githubusercontent.com/Starwalk-Datacentre/starwalk-ca/main/packaging/get.sh
less get.sh            # read it first
sudo bash get.sh       # installs the latest release
```

The download is verified before anything runs. Prefer a `.deb` or `.rpm`? See [other ways to install](#other-ways-to-install).

### 2. Create your CA

```sh
sudo ca init --name "Example CA"
```

Choose a passphrase of at least 12 characters when asked, and store a copy somewhere safe and offline.

### 3. Prepare the server

Copy the node installer to the server and run it there:

```sh
scp "$(dirname "$(readlink -f "$(command -v ca)")")/node/install.sh" you@10.0.0.20:ca-node-install.sh
ssh -t you@10.0.0.20 sudo bash ca-node-install.sh
```

It prints a temporary **user**, a **password** and the server's **host key**. They are valid for
15 minutes. Your normal SSH setup is not changed.

### 4. Enroll it

Use the user name you were given. `ca` asks for the password, then shows host key fingerprints: check that
they match the ones the server printed before you answer `y`.

```sh
sudo ca node add web-1 --ip 10.0.0.20 --port 2222 --user bootstrap-xxxxxxxx
```

### 5. Issue a certificate

```sh
sudo ca service add nginx --node web-1
sudo ca cert add web-1-tls --node web-1 --service nginx --type server --san web-1.internal
sudo ca renew --cert web-1-tls
```

The files are now on the server: `/etc/certs/web-1-tls.crt` and `/etc/certs/web-1-tls.key`.

### 6. Use it

**On the server**, create `/etc/nginx/conf.d/web-1.conf`.

> On Arch, nginx does not read that folder by default. First run `sudo mkdir -p /etc/nginx/conf.d`, then
> add `include /etc/nginx/conf.d/*.conf;` inside the `http {` block of `/etc/nginx/nginx.conf`.

The file:

```nginx
server {
    listen 443 ssl;
    server_name web-1.internal;

    ssl_certificate     /etc/certs/web-1-tls.crt;
    ssl_certificate_key /etc/certs/web-1-tls.key;

    location / { return 200 "hello from web-1\n"; }
}
```

```sh
sudo nginx -t && sudo systemctl reload nginx
```

### 7. Check it

```sh
sudo curl --cacert /var/lib/ca/pki/certs/root_ca.crt \
  --resolve web-1.internal:443:10.0.0.20 https://web-1.internal/
sudo ca status --live
```

You should see `hello from web-1`. That's it: a timer now checks every 15 minutes and renews whatever
is due. Other machines that connect need to trust your CA, so give them
`/var/lib/ca/pki/certs/root_ca.crt`. It is public and safe to share.

Something failed? Run `sudo ca doctor`, then see [Troubleshooting](docs/troubleshooting.md).

### Before you rely on it

```sh
sudo ca backup --output /root/ca.cabackup                           # then copy it off this machine
sudo ca restore --input /root/ca.cabackup --verify-only             # check that it can be restored
sudo ca doctor                                                      # fix anything it reports
```

The backup contains your CA passphrase, so protect it like the passphrase itself. Keep it: in 1.x, one made after the root key is taken offline
[cannot be restored](docs/troubleshooting.md#backups).

Then work through the [hardening checklist](docs/security.md#hardening-checklist).

## mTLS between a proxy and an app

With mTLS the app accepts connections only from your proxy. Enroll both servers as above (here
`edge-1` and `app-1`, both with nginx), then declare the route:

```sh
sudo ca route add web --domain web.example.com --outreach edge-1 --app app-1
sudo ca renew --route web        # issue and install both certificates
sudo ca route snippet web        # print the nginx config for each end
```

Paste each snippet on its server and reload nginx. `--outreach` is the proxy side. Repeat
`--outreach` or `--app` for several servers, and add `--service haproxy` for HAProxy.

## Other ways to install

| Method | How |
|---|---|
| **Package** | Download the `.deb` or `.rpm` from the [latest release](https://github.com/Starwalk-Datacentre/starwalk-ca/releases/latest), then `sudo apt install ./<file>.deb` or `sudo dnf install ./<file>.rpm` |
| **A specific version** | `sudo bash get.sh <version>` |
| **From source** | Clone this repository, then `sudo bash install.sh` |
| **No internet on the control plane** | Set `CA_SKIP_TOOLS=1` when installing and put [`step`](https://smallstep.com/docs/step-cli) and [`gum`](https://github.com/charmbracelet/gum) on `PATH` yourself |
| **Docker** | `docker build -t starwalk-ca -f packaging/docker/Dockerfile .`, then `docker run --rm -it -v ca-data:/data starwalk-ca init`. `docker-compose.yml` at the repo root runs `ca renew`/`ca ha run` on a schedule, since a container has no systemd for their timers — see its own comments for every variable and command |

Installing never creates or changes a CA, and is safe to repeat. The installer sets up what it needs,
including `step` and `gum` (fixed versions, checksums verified).
To check a release by hand, see [verifying releases](SECURITY.md#verifying-releases).

**Upgrade:** `sudo ca upgrade` finds the newest release, shows it and asks before installing it,
whether you installed the tarball or the `.deb`/`.rpm` (`ca update --check` only looks).
`sudo ca upgrade <version>` installs a given one; `sudo ca upgrade --rollback` undoes a tarball upgrade.
**Uninstall:** `sudo ca uninstall`, or remove the package. Your CA is kept unless you add `--purge`.

## Everyday commands

| Command | What it does |
|---|---|
| `sudo ca status` | What is issued and when it expires. `--live` asks the servers too |
| `sudo ca doctor` | Checks everything and says how to fix what it finds |
| `sudo ca tui` | A dashboard and menus in your terminal |
| `sudo ca renew --due` | Renew what is due now (the timer does this for you) |
| `sudo ca cert revoke <id>` | Replace a certificate now. The old one stays valid until it expires |
| `sudo ca notify test` | Send a test alert to your webhook or mail |
| `sudo ca audit` | Who changed what, and when |
| `sudo ca backup` / `restore` | Encrypted backup of the whole CA |

`ca help` lists everything; add `--help` to any command for its flags. Reporting commands take
`--json`, and [exit codes](docs/cli.md#exit-codes) are stable for scripts.

## Features

| | |
|---|---|
| **Renewal** | Default certificates last 7 days and renew with 56 hours left. [Profiles](docs/templates.md#cert-profiles) for 24 hours and 30 days are included |
| **Presets** | Change a profile's lifetime and renewal window in-app: `ca profile set default --lifetime 14d`; `ca profile apply <p> --renew` re-issues existing certs |
| **Services** | nginx, HAProxy, Caddy, Envoy and PostgreSQL [templates](docs/templates.md), plus your own |
| **Monitoring** | Drift detection, webhook and mail alerts, Prometheus metrics, an audit log |
| **High availability** | An optional [standby control plane](docs/ha.md) that can take over |
| **Limits on signing** | Restrict which names the CA may sign with `san_patterns` |
| **Verified releases** | Checksums, signed with sigstore |

### Known limits

- **No CRL or OCSP.** A replaced certificate is valid until it expires, so lifetimes are short.
- **No ACME.** Certificates are pushed by the control plane, which must reach your servers over SSH.
- **Linux only.** CI tests Debian, Rocky and Arch nodes. The node installer also accepts Ubuntu, RHEL, Alma, CentOS, Fedora, Amazon Linux and Alpine.
- **Protect the control plane.** Root on that machine can use the CA. See the [security model](docs/security.md).

## Documentation

| Guide | Reference |
|---|---|
| [Quick start](#quick-start) | [Commands and file locations](docs/cli.md) |
| [Troubleshooting](docs/troubleshooting.md) | [Configuration](docs/configuration.md): every `ca.conf` key |
| [Security model](docs/security.md) | [Templates](docs/templates.md): services, profiles, snippets |
| [High availability](docs/ha.md) | [Architecture](docs/architecture.md) |
| [Upgrading and migrating](docs/migration.md) | [Agent protocol](docs/agent-protocol.md) |
| [Changelog](CHANGELOG.md) | |

## Contributing and support

- **Questions and ideas:** [Discussions](https://github.com/Starwalk-Datacentre/starwalk-ca/discussions)
- **Bugs and feature requests:** [Issues](https://github.com/Starwalk-Datacentre/starwalk-ca/issues/new/choose)
- **Security problems:** privately, see the [security policy](SECURITY.md)
- **Code and documentation:** start with [CONTRIBUTING.md](CONTRIBUTING.md). Everyone taking part follows the [code of conduct](CODE_OF_CONDUCT.md)

## License

[Apache License 2.0](LICENSE).
