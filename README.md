<div align="center">

<img src=".github/assets/banner.png" alt="StarWalk Certificate Authority" width="820">

### Certificates on your internal Linux servers that renew themselves, over the SSH you already have.

[![CI](https://img.shields.io/github/actions/workflow/status/Starwalk-Datacentre/starwalk-ca/ci.yml?branch=main&label=CI)](https://github.com/Starwalk-Datacentre/starwalk-ca/actions/workflows/ci.yml) [![Rust](https://img.shields.io/github/actions/workflow/status/Starwalk-Datacentre/starwalk-ca/rust.yml?branch=main&label=rust)](https://github.com/Starwalk-Datacentre/starwalk-ca/actions/workflows/rust.yml) [![Release](https://img.shields.io/github/v/release/Starwalk-Datacentre/starwalk-ca?include_prereleases&label=release&color=22c55e)](https://github.com/Starwalk-Datacentre/starwalk-ca/releases) [![License](https://img.shields.io/github/license/Starwalk-Datacentre/starwalk-ca?label=license&color=22c55e)](LICENSE)

[Quick start](#quick-start) · [Docker](#try-it-with-docker-compose) · [Documentation](https://starwalk.tech/docs) · [Troubleshooting](docs/troubleshooting.md) · [Get help](SUPPORT.md) · [Contribute](CONTRIBUTING.md)

<br>

<img src=".github/assets/logo-icon.png" width="28" height="28" alt="">

</div>

**StarWalk CA** is a private certificate authority for your own network. You run one command, `ca`,
on one machine. It issues short-lived TLS certificates, installs them on your servers over SSH,
reloads the services that use them, and keeps renewing them.

- **No daemon on your servers.** A small agent runs only when the control plane calls it over SSH. No new port stays open.
- **Private keys stay put.** Each key is created on the server that uses it and never leaves.
- **Failed renewals roll back.** If the service rejects the new files, or is unhealthy after the reload, the old ones come back.
- **mTLS in one command.** Both ends of a reverse proxy → app connection get matching certificates.

> [!NOTE]
> **2.0 is a rewrite in Rust** ([2.0.0](https://github.com/Starwalk-Datacentre/starwalk-ca/releases/tag/v2.0.0)), now the
> stable release. It keeps the commands, files, node protocol, `--json` output and exit codes of 1.2.x.
> Coming from 1.2.x? See [upgrading](#upgrading-from-12x).

## What it looks like

Four commands take you from nothing to a renewing certificate:

```sh
sudo ca init --name "Example CA"
sudo ca node add web-1 --ip 10.0.0.20 --port 2222 --user bootstrap-xxxxxxxx
sudo ca cert add web-1-tls --node web-1 --service nginx --type server --san web-1.internal
sudo ca status
```

This is `ca status` on a lab control plane with two servers. web-1 has its own TLS certificate, and an
[mTLS route](#mtls-between-a-proxy-and-an-app) joins edge-1 (the proxy) to web-1 (the app):

```text
  CERTS
    ID                        NODE/SERVICE  STATUS  LEFT  EXPIRES               RENEWED
    outreach_web.example.com  edge-1/nginx  ✓ ok    167h  2026-12-19T07:41:20Z  2026-12-12T07:41:21Z
    app_web                   web-1/nginx   ✓ ok    167h  2026-12-19T07:41:20Z  2026-12-12T07:41:21Z
    web-1-tls                 web-1/nginx   ✓ ok    167h  2026-12-19T07:36:37Z  2026-12-12T07:36:38Z

  NODES
    NAME    ADDRESS         AGENT                  STATE        NOTE
    web-1   10.0.0.20:22    2.0.0-beta.1+b823e6e1  ✓ reachable  seen 2026-12-12T07:41:20Z
    edge-1  10.0.0.22:22    2.0.0-beta.1+b823e6e1  ✓ reachable  seen 2026-12-12T07:41:20Z
```

A timer checks every 15 minutes and renews each certificate before it expires.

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

## Ways to run it

| | Use it for | Start here |
|---|---|---|
| **Install script** | Production, and the normal way to evaluate it | [Quick start](#quick-start) |
| **Docker Compose** | Trying it out on a laptop or in a lab | [Try it with Docker Compose](#try-it-with-docker-compose) |
| **The binary directly** | Looking at the CLI, or building it yourself | [Run the binary directly](#run-the-binary-directly) |

Run production natively, not in a container. The control plane holds your CA keys and the passphrase
that unlocks them. A native install keeps them under a dedicated `ca` user, seals the passphrase
with `systemd-creds` where the host supports it, and renews from a systemd timer.

## Quick start

You will put a certificate on one nginx server. Allow about ten minutes.

**You need two Linux machines:**

| Machine | Needs |
|---|---|
| **Control plane** | x86_64 or aarch64, systemd, and Debian, Ubuntu, RHEL, Rocky, Alma, Fedora or Arch |
| **Server** (here `10.0.0.20`) | nginx running, SSH on port 22, and sudo. Port 2222 must be reachable from the control plane for a few minutes |

Run every command **on the control plane** unless it says otherwise.

### 1. Install

```sh
curl -fsSLO https://raw.githubusercontent.com/Starwalk-Datacentre/starwalk-ca/main/packaging/get.sh
less get.sh                       # read it first
sudo bash get.sh                  # the latest stable release, 2.0.0
```

`get.sh` checks the download against the release's `SHA256SUMS` (and its sigstore signature, when
`cosign` is installed) before anything runs. The installer then sets up the `ca` user, the
directories and the systemd units. It never creates or changes a CA, and is safe to run again.

The 2.0.0 installer still installs the tools that 1.2.x needed (jq, openssl, sshpass, and the
`step` and `gum` command line tools from pinned, checksum checked downloads), and stops if `step`
cannot be installed. The 2.0 binary uses none of them. On Rocky or Alma, first run
`sudo dnf install epel-release`; on RHEL, [enable EPEL](https://docs.fedoraproject.org/en-US/epel/getting-started/).

### 2. Create your CA

```sh
sudo ca init --name "Example CA"
```

Choose a passphrase of at least 12 characters when asked, and store a copy somewhere safe and offline.
`ca init` also turns on the renewal timer. For an unattended setup, add `--passphrase-file <file> --yes`.

### 3. Prepare the server

Copy the node installer to the server and run it there:

```sh
scp "$(dirname "$(readlink -f "$(command -v ca)")")/node/install.sh" you@10.0.0.20:ca-node-install.sh
ssh -t you@10.0.0.20 sudo bash ca-node-install.sh
```

It prints a temporary **user**, a **password** and the server's **host key** fingerprints. They are
valid for 15 minutes. Your normal SSH setup is not changed.

### 4. Enroll it

Use the user name you were given. `ca` asks for the password (or reads it from `--pass-file`), then
shows host key fingerprints: check that they match the ones the server printed before you answer `y`.

```sh
sudo ca node add web-1 --ip 10.0.0.20 --port 2222 --user bootstrap-xxxxxxxx
```

This installs the 2.0 agent on the server and closes the temporary port.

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

The backup contains your CA passphrase, so protect it like the passphrase itself. 2.0 writes an
authenticated backup format by default; `--format legacy` writes one that 1.2.x can read, for a
rollback.

Then work through the [hardening checklist](docs/security.md#hardening-checklist).

## Try it with Docker Compose

Good for trying StarWalk CA without installing anything on a host. The official image runs the same
`ca` with all of its data in one volume, and a loop in the container does what the systemd timers do
on a native install.

```sh
curl -fsSLO https://raw.githubusercontent.com/Starwalk-Datacentre/starwalk-ca/main/docker-compose.yml
docker compose run --rm ca init --name "Example CA"     # once: makes the CA
docker compose up -d                                    # starts the renewal loop
docker compose ps                                       # healthy once the loop has run
```

Any `ca` command runs the same way, with `docker compose run --rm ca` in front of it. To enroll a
server, copy the node installer out of the image and run it on the server (as in
[step 3](#3-prepare-the-server)), then enroll from the container. The container must be able to reach
the server on ports 22 and 2222.

```sh
docker compose cp ca:/opt/starwalk-ca/current/node/install.sh ./ca-node-install.sh
scp ca-node-install.sh you@10.0.0.20:
ssh -t you@10.0.0.20 sudo bash ca-node-install.sh

docker compose run --rm ca node add web-1 --ip 10.0.0.20 --port 2222 --user bootstrap-xxxxxxxx
docker compose run --rm ca service add nginx --node web-1
docker compose run --rm ca cert add web-1-tls --node web-1 --service nginx --type server --san web-1.internal
docker compose run --rm ca renew --cert web-1-tls
docker compose run --rm ca status --live
```

Getting files out of the volume:

```sh
docker compose exec -T ca cat /data/pki/certs/root_ca.crt > root_ca.crt     # your CA, to trust
docker compose exec ca ca backup --output /data/ca.cabackup                 # asks for a passphrase
docker compose cp ca:/data/ca.cabackup ./ca.cabackup
```

`docker compose logs -f ca` shows the loop, and `CA_TICK_INTERVAL` (seconds, default 120) sets how
often it runs. `docker-compose.yml` lists the other settings.

> [!WARNING]
> **Docker is for trying it out.** The volume holds the CA keys, and the passphrase sits next to them
> in a plain `0600` file because a container has no `systemd-creds`. Anyone who can read the volume
> or run `docker` on that host can use your CA. Run production on a host with the
> [install script](#quick-start).

### The image

| | |
|---|---|
| **Image** | `ghcr.io/starwalk-datacentre/starwalk-ca`, also on Docker Hub as `starwalkdatacentre/starwalk-ca` |
| **Tags** | `2.0.0` (one release, used in `docker-compose.yml`), `2.0` (newest 2.0.x), `2` and `latest` |
| **Platforms** | `linux/amd64`, `linux/arm64` |
| **Contents** | The `ca` binary from the signed release tarball, on Alpine, running as uid 1000 |
| **Data** | `/data` (mount a volume there) |
| **Default command** | The renewal loop. With arguments it runs that `ca` command instead |

Without Compose:

```sh
docker run --rm -it -v ca-data:/data ghcr.io/starwalk-datacentre/starwalk-ca:2.0.0 init --name "Example CA"
docker run -d --name starwalk-ca -v ca-data:/data ghcr.io/starwalk-datacentre/starwalk-ca:2.0.0
docker exec starwalk-ca ca status
```

Every image is signed with [cosign](https://docs.sigstore.dev/) and comes with an SBOM and build
provenance. To check the signature before you run it:

```sh
cosign verify ghcr.io/starwalk-datacentre/starwalk-ca:2.0.0 \
  --certificate-identity-regexp '^https://github\.com/Starwalk-Datacentre/starwalk-ca/\.github/workflows/image\.yml@refs/(tags/v.*|heads/main)$' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

To build the image from a checkout instead:
`docker compose -f docker-compose.yml -f docker-compose.build.yml build`, or
`docker build -t starwalk-ca -f packaging/docker/Dockerfile .`.

## Run the binary directly

`ca` is one static binary. To look at it without installing, download a release tarball for your
architecture, check it and run it:

```sh
v=2.0.0
curl -fsSLO "https://github.com/Starwalk-Datacentre/starwalk-ca/releases/download/v$v/starwalk-ca-$v-$(uname -m).tar.gz"
curl -fsSLO "https://github.com/Starwalk-Datacentre/starwalk-ca/releases/download/v$v/SHA256SUMS"
sha256sum -c --ignore-missing SHA256SUMS
tar -xzf "starwalk-ca-$v-$(uname -m).tar.gz"
./starwalk-ca-$v/ca version
./starwalk-ca-$v/ca help
```

To install that same tarball, run `sudo bash ./starwalk-ca-$v/install.sh`. To check the signature
by hand too, see [verifying releases](SECURITY.md#verifying-releases).

### Build from source

You need the Rust toolchain from [rustup](https://rustup.rs) (`rust-toolchain.toml` pins the version
and rustup fetches it), plus a C compiler, `cmake`, `perl` and the musl tools (on Debian and Ubuntu:
`sudo apt install build-essential cmake perl musl-tools`). `ca` carries the node agent inside it, so
the agent is built first. On an x86_64 machine:

```sh
git clone https://github.com/Starwalk-Datacentre/starwalk-ca
cd starwalk-ca
target=x86_64-unknown-linux-musl
cargo build --locked --profile release-agent --target "$target" -p ca-agent
mkdir -p target/embed/x86_64
cp "target/$target/release-agent/ca-agent" "target/$target/release-agent/ca-agent-priv" target/embed/x86_64/
CA_AGENT_EMBED="$PWD/target/embed" cargo build --locked --release --target "$target"
./target/$target/release/ca version
```

On an aarch64 machine, run `rustup target add aarch64-unknown-linux-musl` first, and use
`aarch64-unknown-linux-musl` and `target/embed/aarch64` above.

Without `CA_AGENT_EMBED` the build still works, but that `ca` cannot enroll or upgrade nodes.
`sudo bash install.sh` in a git checkout installs the 1.2.2 Bash `ca` that is still in the
repository, not the binary you built. Releases are assembled by
[`release.yml`](.github/workflows/release.yml) (job `rust-tarball`).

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

## Versions

| Version | Status | Install |
|---|---|---|
| [2.0.0](https://github.com/Starwalk-Datacentre/starwalk-ca/releases/tag/v2.0.0) | Stable. The Rust rewrite, one static binary | `sudo bash get.sh` (tarballs only, no packages yet) |
| [1.2.2](https://github.com/Starwalk-Datacentre/starwalk-ca/releases/tag/v1.2.2) | Previous. The Bash version, still supported | `sudo bash get.sh 1.2.2`, or the `.deb` / `.rpm` |

2.0 should behave exactly like 1.2.2. Anything that differs is a bug: please
[report it](https://github.com/Starwalk-Datacentre/starwalk-ca/issues/new/choose). Both are supported, see the
[security policy](SECURITY.md#supported-versions). Still on CA-Control-Plane (1.1.x)? See
[upgrading across the rename](docs/migration.md#from-11-to-12-the-rename-to-starwalk-ca).

## Upgrading from 1.2.x

Your CA, its files and your nodes stay as they are. Install 2.0 over the existing install:

```sh
curl -fsSLO https://raw.githubusercontent.com/Starwalk-Datacentre/starwalk-ca/main/packaging/get.sh
sudo bash get.sh
sudo ca doctor
```

`sudo ca upgrade --rollback` goes back to 1.2.2. Run from 1.2.2, `sudo ca upgrade` (with or without
a version) does not work yet: it looks for a tarball name that 2.0 releases do not use. Use `get.sh` as above, or
`ca upgrade --file` with the downloaded tarball (see [docs/migration.md](docs/migration.md#from-12-to-20-the-rust-rewrite)).

Nodes keep working with their 1.x agent. To move one to the 2.0 agent, which no longer needs openssl
on the node: `sudo ca node bundle > agent.sh`, run `sudo bash agent.sh` on the node, then
`sudo ca node upgrade <node>` to record it. With an HA standby, upgrade both control planes.

## Other ways to install

| Method | How |
|---|---|
| **The previous 1.2.2** | `sudo bash get.sh 1.2.2`, or the `.deb` / `.rpm` from the [1.2.2 release](https://github.com/Starwalk-Datacentre/starwalk-ca/releases/tag/v1.2.2). 2.0.0 has no packages yet |
| **A specific version** | `sudo bash get.sh <version>` |
| **A tarball you downloaded** | `sudo bash <unpacked folder>/install.sh`, see [Run the binary directly](#run-the-binary-directly) |
| **No internet on the control plane** | Set `CA_SKIP_TOOLS=1` when installing and put [`step`](https://smallstep.com/docs/step-cli) and [`gum`](https://github.com/charmbracelet/gum) on `PATH` yourself (the 2.0.0 installer still checks for `step`) |
| **A private fork** | Set `GITHUB_TOKEN` (or `GH_TOKEN`) and `CA_RELEASE_REPO=<owner>/<repo>` before running `get.sh` |

**Upgrade:** `sudo ca upgrade` finds the newest stable release, shows it and asks before installing
it (`ca update --check` only looks). `sudo ca upgrade <version>` installs a given one; `sudo ca upgrade --rollback` undoes
a tarball upgrade.

**Uninstall:** `sudo ca uninstall` (`--dry-run` shows what goes). Your CA in `/etc/ca` and
`/var/lib/ca` is kept unless you add `--purge`, and installing again picks it back up.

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
| **Presets** | Change a profile's lifetime and renewal window in place: `ca profile set default --lifetime 14d`; `ca profile apply <p> --renew` re-issues existing certs |
| **Services** | nginx, HAProxy, Caddy, Envoy and PostgreSQL [templates](docs/templates.md), plus your own |
| **Monitoring** | Drift detection, webhook and mail alerts, Prometheus metrics, an audit log |
| **High availability** | An optional [standby control plane](docs/ha.md) that can take over (one active, one standby) |
| **Limits on signing** | Restrict which names the CA may sign with `san_patterns` |
| **Verified releases** | Checksums, signed with sigstore |

### Known limits

- **2.0 is new.** It runs on our own infrastructure and every release passes the full CI suite, but it has not yet been used widely. A mixed 2.0 and 1.2.x HA pair has only been tested in CI.
- **No CRL or OCSP.** A replaced certificate is valid until it expires, so lifetimes are short.
- **No ACME.** Certificates are pushed by the control plane, which must reach your servers over SSH.
- **No HSM or TPM.** The CA keys are files on the control plane, encrypted with your passphrase.
- **Linux only.** CI tests Debian, Rocky and Arch nodes. The node installer also accepts Ubuntu, RHEL, Alma, CentOS, Fedora, Amazon Linux and Alpine.
- **Protect the control plane.** Root on that machine can use the CA. See the [security model](docs/security.md).

## FAQ

**Is it ready for production?** 2.0.0 is the stable release and runs on our own infrastructure. It is
new, so try it in a lab first, and when upgrading from 1.2.x keep a `--format legacy` backup so you can
roll back. Before you rely on either,
read the [known limits](#known-limits) and the [security model](docs/security.md).

**Why push over SSH instead of ACME?** Your servers need nothing listening and no client running
all the time, and you already manage SSH to them. The cost is that the control plane must be able to
reach every server, so it does not suit machines it cannot connect to.

**How is it different from step-ca, cert-manager or mkcert?** step-ca is an online CA that clients
call, often over ACME. cert-manager manages certificates inside Kubernetes. mkcert makes certificates
for local development. StarWalk CA puts certificates on Linux servers you already reach over SSH, then
installs, reloads, checks and renews them for you.

**What happens if the control plane is down?** Certificates already installed keep working until
they expire. With the default profile they renew when 56 hours are left, so that is how long you have
to bring the control plane back before anything lapses. An optional [standby](docs/ha.md) can take over.

**What if a renewal breaks a service?** The node puts the old certificate and key back and reloads
again. `ca status` shows the failure, and so do [alerts](docs/configuration.md#notifications) if you set them up.

## Documentation

| Guide | Reference |
|---|---|
| [Quick start](#quick-start) | [Commands and file locations](docs/cli.md) |
| [Troubleshooting](docs/troubleshooting.md) | [Configuration](docs/configuration.md): every `ca.conf` key |
| [Security model](docs/security.md) | [Templates](docs/templates.md): services, profiles, snippets |
| [High availability](docs/ha.md) | [Architecture](docs/architecture.md) |
| [Upgrading and migrating](docs/migration.md) | [Agent protocol](docs/agent-protocol.md) |
| [What 2.0 keeps and changes](docs/rust/contract.md) | [Changelog](CHANGELOG.md) |

## Contributing and support

- **Questions and ideas:** [Discussions](https://github.com/Starwalk-Datacentre/starwalk-ca/discussions)
- **Bugs and feature requests:** [Issues](https://github.com/Starwalk-Datacentre/starwalk-ca/issues/new/choose)
- **Security problems:** privately, see the [security policy](SECURITY.md)
- **Code and documentation:** start with [CONTRIBUTING.md](CONTRIBUTING.md). Everyone taking part follows the [code of conduct](CODE_OF_CONDUCT.md)

## License

[Apache License 2.0](LICENSE).
