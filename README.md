<div align="center">

<img src=".github/assets/banner.png" alt="StarWalk Certificate Authority" width="820">

### Certificates on your internal Linux servers that renew themselves, over the SSH you already have.

[![Release](https://img.shields.io/github/v/release/Starwalk-Datacentre/starwalk-ca?label=release&style=flat-square&labelColor=000000&color=ffffff)](https://github.com/Starwalk-Datacentre/starwalk-ca/releases/latest)
[![CI](https://img.shields.io/github/actions/workflow/status/Starwalk-Datacentre/starwalk-ca/ci.yml?branch=main&label=ci&style=flat-square&labelColor=000000&color=ffffff)](https://github.com/Starwalk-Datacentre/starwalk-ca/actions/workflows/ci.yml)
[![Rust](https://img.shields.io/github/actions/workflow/status/Starwalk-Datacentre/starwalk-ca/rust.yml?branch=main&label=rust&style=flat-square&labelColor=000000&color=ffffff)](https://github.com/Starwalk-Datacentre/starwalk-ca/actions/workflows/rust.yml)
[![OpenSSF Scorecard](https://img.shields.io/ossf-scorecard/github.com/Starwalk-Datacentre/starwalk-ca?label=openssf%20scorecard&style=flat-square&labelColor=000000&color=ffffff)](https://scorecard.dev/viewer/?uri=github.com/Starwalk-Datacentre/starwalk-ca)
[![License](https://img.shields.io/github/license/Starwalk-Datacentre/starwalk-ca?label=license&style=flat-square&labelColor=000000&color=ffffff)](LICENSE)

[Quick start](#quick-start) · [First certificate](#your-first-certificate) · [Documentation](#documentation) · [Troubleshooting](docs/troubleshooting.md) · [Get help](SUPPORT.md) · [Contribute](CONTRIBUTING.md)

<br>

<img src=".github/assets/logo-icon.png" width="28" height="28" alt="">

</div>

**StarWalk CA** is a private certificate authority for your own network. You run one command, `ca`,
on one machine. It issues short-lived TLS certificates, installs them on your servers over SSH,
reloads the services that use them, and keeps renewing them.

- **No daemon on your servers.** A small agent runs only when the control plane calls it over SSH. No new port stays open.
- **Private keys stay put.** Each key is created on the server that uses it and never leaves.
- **Failed renewals roll back.** If the service rejects the new files, or is unhealthy after the reload, the old ones come back.
- **mTLS in one command.** Both ends of a reverse proxy to app connection get matching certificates.

<p align="center">
  <img src=".github/assets/status.png" width="900" alt="ca status --live showing three certificates valid for 167 more hours on the servers web-1, edge-1 and app-1, all three servers reachable, and no drift">
</p>

> [!NOTE]
> **2.0 is a rewrite in Rust** and the [current stable release](https://github.com/Starwalk-Datacentre/starwalk-ca/releases/latest).
> It keeps the commands, files, node protocol, `--json` output and exit codes of 1.2.x.
> Coming from 1.2.x? See [migrating to 2.0](docs/migration.md#from-12-to-20-the-rust-rewrite).

## Is it for you?

| A good fit | Look elsewhere |
|---|---|
| Linux servers you manage over SSH | Public websites: use Let's Encrypt |
| Internal TLS, or mTLS between a proxy and its apps | Kubernetes workloads: use cert-manager |
| A small team that wants little to maintain | You need ACME, CRL or OCSP: not supported |

## Quick start

Install it on one Linux machine with systemd (x86_64 or aarch64; Debian, Ubuntu, RHEL, Rocky, Alma,
Fedora or Arch). This machine becomes your control plane.

```sh
curl -fsSL https://getca.starwalk.tech -o get.sh
less get.sh                       # read it first
sudo bash get.sh                  # installs the latest stable release
sudo ca init --name "My CA"       # create your CA and turn on the renewal timer
```

`init` asks for a passphrase of at least 12 characters. Keep a copy somewhere safe and offline.
`get.sh` checks the download against the release's `SHA256SUMS`, and its signature when `cosign`
is installed, before anything runs.
On Rocky or Alma, run `sudo dnf install epel-release` first.

Other ways to install, upgrading and uninstalling: [docs/install.md](docs/install.md).

**Just trying it?** [Run it in Docker](docs/docker.md) instead. Docker is for evaluation only,
because the container keeps the CA passphrase in a plain file next to the keys.

## Your first certificate

You will put a certificate on one nginx server, here `10.0.0.20`. Allow about ten minutes.

The server needs nginx running, sudo, and SSH. The control plane must reach it on port 22, and on
port 2222 for the few minutes that enrolling takes. Run each command on the control plane unless it
says otherwise.

### 1. Prepare the server

Run this **on the server** (`10.0.0.20`), not on the control plane:

```sh
curl -fsSL https://getca.starwalk.tech/node | sudo bash
```

It downloads `node-install.sh` from the latest release, checks its signature when `cosign` is
installed, then runs it. Add `-s -- 2.0.3` to pin a release. To read the script first:

```sh
curl -fsSLO https://github.com/Starwalk-Datacentre/starwalk-ca/releases/latest/download/node-install.sh
less node-install.sh
sudo bash node-install.sh
```

A server with no internet gets the same file from the control plane:

```sh
scp /opt/starwalk-ca/current/node/install.sh you@10.0.0.20:ca-node-install.sh
ssh -t you@10.0.0.20 sudo bash ca-node-install.sh
```

It prints a temporary **user**, a **password** and the server's **host key** fingerprints, valid for
15 minutes. Your normal SSH setup is not changed.

### 2. Enroll it

```sh
sudo ca node add web-1 --ip 10.0.0.20 --port 2222 --user bootstrap-xxxxxxxx
```

Use the user name the server printed. `ca` asks for the password, then shows the host key
fingerprints: answer `y` only if they match. This installs the agent on the server and closes port 2222.

### 3. Issue a certificate

```sh
sudo ca service add nginx --node web-1
sudo ca cert add web-1-tls --node web-1 --service nginx --type server --san web-1.internal
sudo ca renew --cert web-1-tls
```

The server now has `/etc/certs/web-1-tls.crt` and `/etc/certs/web-1-tls.key`.

### 4. Use it in nginx

**On the server**, create `/etc/nginx/conf.d/web-1.conf`:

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

On Arch, nginx does not read `conf.d` by default: create the folder and add
`include /etc/nginx/conf.d/*.conf;` inside the `http {` block of `/etc/nginx/nginx.conf` first.

### 5. Check it

```sh
sudo cat /var/lib/ca/pki/certs/root_ca.crt > root_ca.crt
curl --cacert root_ca.crt --resolve web-1.internal:443:10.0.0.20 https://web-1.internal/
sudo ca status --live
```

You should see `hello from web-1`. From now on the certificate renews by itself before it expires.
Any machine that connects to your servers needs to trust `root_ca.crt`. It is public and safe to share.

Something failed? Run `sudo ca doctor`, then see [Troubleshooting](docs/troubleshooting.md).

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
and health-checks it. If any step fails, the old files come back. Here a typo in nginx's
configuration makes the check fail, and the server keeps serving its previous certificate:

<p align="center">
  <img src=".github/assets/rollback.png" width="900" alt="ca renew on web-1: the certificate is issued and installed, nginx's configuration test fails, and the previous certificates are restored">
</p>

The SSH key the control plane holds can run only the agent on each server, and the agent decides
what it runs. The [security model](docs/security.md) covers what that protects against, and what it
does not.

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

## Everyday commands

| Command | What it does |
|---|---|
| `sudo ca status` | What is issued and when it expires. `--live` asks the servers too |
| `sudo ca doctor` | Checks everything and says how to fix what it finds |
| `sudo ca tui` | A dashboard and menus in your terminal (`--once` prints the dashboard) |
| `sudo ca renew --due` | Renew what is due now (the timer does this for you) |
| `sudo ca cert revoke <id>` | Replace a certificate now. The old one stays valid until it expires |
| `sudo ca profile set default --lifetime 14d` | Change how long new certificates last |
| `sudo ca notify test` | Send a test alert to your webhook or mail |
| `sudo ca metrics` | Prometheus metrics: expiries, renewals, node health |
| `sudo ca audit` | Who changed what, and when |
| `sudo ca backup` / `restore` | Encrypted backup of the whole CA |

`ca help` lists everything; add `--help` to any command for its flags. Reporting commands take
`--json`, and [exit codes](docs/cli.md#exit-codes) are stable for scripts.

## Features

| | |
|---|---|
| **One binary** | `ca` is a static Rust binary for x86_64 and aarch64, with the node agent for both inside it |
| **Renewal** | Default certificates last 7 days and renew with 56 hours left. [Profiles](docs/templates.md#cert-profiles) for 24 hours and 30 days are included |
| **Profiles you can change** | `ca profile set default --lifetime 14d`; `ca profile apply <p> --renew` re-issues existing certificates |
| **Services** | nginx, HAProxy, Caddy, Envoy and PostgreSQL [templates](docs/templates.md), plus your own |
| **Monitoring** | Drift detection, webhook and mail alerts, Prometheus metrics, an audit log |
| **High availability** | An optional [standby control plane](docs/ha.md) that can take over (one active, one standby) |
| **Limits on signing** | Restrict which names the CA may sign with `san_patterns` |
| **Verified releases** | Checksums signed with sigstore, and from 2.0.1 SLSA build provenance and an SBOM for every tarball. [How to verify](docs/verifying-releases.md) |

### Known limits

- **2.0 is new.** It runs on our own infrastructure and every release passes the full CI suite, but it has not yet been used widely. A mixed 2.0 and 1.2.x HA pair has only been tested in CI.
- **Not independently audited yet.** No third party has reviewed the code. Report anything you find privately, through the [security policy](SECURITY.md).
- **No CRL or OCSP.** A replaced certificate is valid until it expires, so lifetimes are short.
- **No ACME.** Certificates are pushed by the control plane, which must reach your servers over SSH.
- **No HSM or TPM.** The CA keys are files on the control plane, encrypted with your passphrase.
- **Linux only.** CI tests Debian, Rocky and Arch nodes. The node installer also accepts Ubuntu, RHEL, Alma, CentOS, Fedora, Amazon Linux and Alpine.
- **Protect the control plane.** Root on that machine can use the CA. See the [security model](docs/security.md).

## How it compares

| | Made for | How a certificate reaches a server |
|---|---|---|
| **StarWalk CA** | Linux servers you already reach over SSH | The control plane pushes it, then installs, reloads, checks and renews it |
| **step-ca** | An online CA that clients call, often over ACME | A client on each server asks for it and renews it |
| **cert-manager** | Kubernetes | A controller in the cluster issues it and stores it as a Secret |
| **mkcert** | Local development | You make it by hand on your own machine |

## FAQ

**Is it ready for production?** 2.0 is the stable release and runs on our own infrastructure. It is
new, so try it in a lab first, and when upgrading from 1.2.x keep a `--format legacy` backup so you can
roll back. Before you rely on it, read the [known limits](#known-limits), the
[security model](docs/security.md) and [before you rely on it](docs/install.md#before-you-rely-on-it).

**Does it send any data to you?** No. There is no telemetry. `ca` connects to your nodes over SSH,
to the webhooks and mail server you configure, and to GitHub only when you run `ca upgrade`.

**Why push over SSH instead of ACME?** Your servers need nothing listening and no client running
all the time, and you already manage SSH to them. The cost is that the control plane must be able to
reach every server, so it does not suit machines it cannot connect to.

**What happens if the control plane is down?** Certificates already installed keep working until
they expire. With the default profile they renew when 56 hours are left, so that is how long you have
to bring the control plane back before anything lapses. An optional [standby](docs/ha.md) can take over.

**What if a renewal breaks a service?** The server puts the old certificate and key back and reloads
again. `ca status` shows the failure, and so do [alerts](docs/configuration.md#notifications) if you set them up.

## Versions

| Version | Status | Install |
|---|---|---|
| [2.0.3](https://github.com/Starwalk-Datacentre/starwalk-ca/releases/tag/v2.0.3) | Stable. The Rust rewrite, one static binary | `sudo bash get.sh`, or the `.deb` / `.rpm` |
| [1.2.2](https://github.com/Starwalk-Datacentre/starwalk-ca/releases/tag/v1.2.2) | Previous. The Bash version, still supported | The tarball or `.deb` / `.rpm` from its release page |

2.0 should behave exactly like 1.2.2. Anything that differs is a bug: please
[report it](https://github.com/Starwalk-Datacentre/starwalk-ca/issues/new/choose). Which versions get
security fixes: [security policy](SECURITY.md#supported-versions). Upgrading:
[docs/migration.md](docs/migration.md).

## Documentation

| Guide | Reference |
|---|---|
| [Installing, upgrading and removing](docs/install.md) | [Commands and file locations](docs/cli.md) |
| [Running it in Docker](docs/docker.md) | [Configuration](docs/configuration.md): every `ca.conf` key |
| [Troubleshooting](docs/troubleshooting.md) | [Templates](docs/templates.md): services, profiles, snippets |
| [Security model](docs/security.md) | [Architecture](docs/architecture.md) |
| [High availability](docs/ha.md) | [Agent protocol](docs/agent-protocol.md) |
| [Migrating between releases](docs/migration.md) | [What 2.0 keeps and changes](docs/rust/contract.md) |
| [Verifying releases](docs/verifying-releases.md) | [Changelog](CHANGELOG.md) |

## Community and support

- **Questions and ideas:** [Discussions](https://github.com/Starwalk-Datacentre/starwalk-ca/discussions)
- **Bugs and feature requests:** [Issues](https://github.com/Starwalk-Datacentre/starwalk-ca/issues/new/choose)
- **Code and documentation:** start with [CONTRIBUTING.md](CONTRIBUTING.md)
- **How the project is run:** [governance](GOVERNANCE.md) and [maintainers](MAINTAINERS.md)

Everyone taking part follows the [code of conduct](CODE_OF_CONDUCT.md). Community support is best
effort; [SUPPORT.md](SUPPORT.md) says what to include when you ask.

## Security

Please report a vulnerability privately, never in a public issue: use **Report a vulnerability**
under the repository's Security tab, or write to [security@starwalk.tech](mailto:security@starwalk.tech).
The [security policy](SECURITY.md) has the response times, the supported versions and how to
verify a release.

## License

StarWalk CA is made by [StarWalk Datacentre](https://starwalk.tech) and released under the
[Apache License 2.0](LICENSE).
