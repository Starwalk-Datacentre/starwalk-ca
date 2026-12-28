<div align="center">

<img src=".github/assets/banner.png" alt="StarWalk Certificate Authority" width="640">

### Proper HTTPS between your own servers, with certificates that renew themselves

[![Release](https://img.shields.io/github/v/release/Starwalk-Datacentre/starwalk-ca?label=release&style=flat-square&labelColor=000000&color=ffffff)](https://github.com/Starwalk-Datacentre/starwalk-ca/releases/latest)
[![CI](https://img.shields.io/github/actions/workflow/status/Starwalk-Datacentre/starwalk-ca/rust.yml?branch=main&label=ci&style=flat-square&labelColor=000000&color=ffffff)](https://github.com/Starwalk-Datacentre/starwalk-ca/actions/workflows/rust.yml)
[![OpenSSF Scorecard](https://img.shields.io/ossf-scorecard/github.com/Starwalk-Datacentre/starwalk-ca?label=openssf%20scorecard&style=flat-square&labelColor=000000&color=ffffff)](https://scorecard.dev/viewer/?uri=github.com/Starwalk-Datacentre/starwalk-ca)
[![License](https://img.shields.io/github/license/Starwalk-Datacentre/starwalk-ca?label=license&style=flat-square&labelColor=000000&color=ffffff)](LICENSE)

<br>

<img src=".github/assets/logo-icon.png" width="28" height="28" alt="">

</div>

**StarWalk CA** is a small, free certificate authority that you run yourself. It gives each of your
Linux servers (we call them node servers, or just nodes) a certificate over the SSH you already use,
installs it, and renews it before it expires. No new port stays open on your nodes either. It's a
single static binary, written in Rust.

| New to certificates? | Already know your way around? |
|---|---|
| [**Why you might want this**](docs/why.md)<br>A short, friendly explanation of what this is for | [**Quick start**](#quick-start) · [**How it stays locked down**](#how-it-stays-locked-down) · [**Known limits**](#known-limits) |

```mermaid
flowchart LR
  CA["<b>Your CA</b><br/>one machine running ca"]
  S["<b>Your node servers</b><br/>web-1, edge-1, app-1"]
  D["<b>Your laptop and phone</b><br/>trust your CA once"]
  CA -->|"pushes certificates over SSH<br/>and keeps them renewed"| S
  D -->|"connect with a padlock<br/>and no warnings"| S
```

## Why bother?

| Without it | With StarWalk CA |
|---|---|
| Traffic between your servers is plain HTTP, so anyone on the network can read it | It's encrypted, and each node can show who it really is |
| You click through browser warnings about self-signed certificates | Install your CA's certificate on a device once and the warnings go away |
| A certificate expires on a Saturday and something breaks | Certificates renew before they expire, and if a renewal goes wrong the old one is put back |
| A leaked key stays useful for a year | Certificates last 7 days by default, so a leaked key stops working soon |

You do still need to point each service at its certificate once. After that, `ca` looks after the files.

<details>
<summary><b>A few words you'll see</b></summary>

- **Certificate:** a small file that lets a server prove who it is, so connections to it can be encrypted.
- **Certificate authority (CA):** the thing that signs certificates. A device that trusts the CA trusts everything it signed.
- **Control plane:** the one machine that runs `ca` and looks after your CA.
- **Node server (or node):** a server that gets its certificates from the control plane.
- **mTLS:** both sides show a certificate, so a server only talks to the clients you chose.

</details>

## Quick start

You'll need one Linux machine with systemd (x86_64 or aarch64; Debian, Ubuntu, RHEL, Rocky, Alma,
Fedora or Arch). We call it the control plane, because it's the one that runs `ca` and looks after
your CA.

```sh
curl -fsSL --connect-timeout 10 --retry 3 https://getca.starwalk.tech -o get.sh
less get.sh                    # have a read first
sudo bash get.sh
sudo ca init --name "My CA"
```

`init` asks for a passphrase of at least 12 characters. Keep a copy somewhere safe and offline.
Before it runs anything, `get.sh` checks what it downloaded against the release's `SHA256SUMS`, and
against its signature if you have `cosign` installed.

Just want to look around? You can try it in [Docker](docs/docker.md). It's only for trying things
out, because the container keeps your CA passphrase in a plain file next to the keys.

### Your first certificate

Next you'll need a second machine to be your node server, with SSH, sudo and a service such as
nginx. Give it about ten minutes. The control plane has to reach the node server on port 22, and on
port 2222 for the few minutes that enrolling takes.

First, on the node server. This prints a temporary user, a password and the node's host key:

```sh
curl -fsSL --connect-timeout 10 --retry 3 https://getca.starwalk.tech/node | sudo bash
```

Then, on the control plane, enroll the node server and ask for a certificate. Compare the host key
fingerprints with what the node printed before you answer `y`:

```sh
sudo ca node add web-1 --ip 10.0.0.20 --port 2222 --user bootstrap-xxxxxxxx
sudo ca service add nginx --node web-1
sudo ca cert add web-1-tls --node web-1 --service nginx --type server --san web-1.internal
sudo ca renew --cert web-1-tls
```

The node now has `/etc/certs/web-1-tls.crt` and `/etc/certs/web-1-tls.key`. Point nginx at them and
you're done, because the certificate will renew on its own from here. The nginx config and a quick
check that it works are in [Your first certificate](docs/getting-started.md). If something goes
wrong, `sudo ca doctor` is a good first stop.

With the default 7 day certificate, this is what happens over time:

```
day 0                                         day 7
├──────────────────────────────┬───────────────┤
 the certificate is in use      │ 56 hours left
                                renews here, on its own
```

If the control plane ever goes down, you have until the end of that bar to get it back. You can
also set up a [standby](docs/ha.md) that takes over.

## How it works

```mermaid
flowchart TB
  CP["<b>Control plane</b><br/>ca + your CA<br/>checks every 15 minutes"]
  P["<b>Proxy node server</b><br/>nginx or HAProxy"]
  A["<b>App node server</b><br/>nginx, PostgreSQL, …"]
  CP -- "SSH, one allowed command" --> P
  CP -- "SSH, one allowed command" --> A
  P -- "mTLS" --> A
```

The control plane calls your node servers, and never the other way round. When a certificate is
due, the node makes a new key and sends a signing request. The control plane signs it, and the node
checks the result, installs it, tests the service's configuration, reloads it and checks it's
healthy. If any of that fails, the old files go back. In this example there's a typo in nginx's
configuration, so the check fails and the node carries on with its old certificate:

<p align="center">
  <img src=".github/assets/rollback.png" width="900" alt="ca renew --cert web-1-tls on the node web-1: the certificate is issued and installed, the nginx configuration test fails, and the previous certificates are restored">
</p>

## How it stays locked down

The control plane has a way into each of your node servers, so we've kept that way small. This is
what it can and can't do:

```mermaid
flowchart TB
  subgraph can["Always allowed"]
    c["• Ask the node for a signing request<br/>• Install a signed certificate and key in /etc/certs<br/>• Replace the trust bundle with one under the same root, delete a certificate's files<br/>• Test and reload the services you registered"]
  end
  subgraph opt["Off until you switch it on, on that node"]
    o["• Write config files into a service's include folder (allow_config)<br/>• Push a new agent, which then runs as root (allow_self_update)"]
  end
  subgraph never["Not possible while those two stay off"]
    n["• Open a shell<br/>• Run a command of its own choosing<br/>• Receive a private key<br/>• Forward a port, an agent or a terminal"]
  end
  can ~~~ opt ~~~ never
```

- The control plane's SSH key on a node can only run one program, the agent. There's no terminal
  and no forwarding, and whatever the control plane sends is treated as data and never handed to a shell.
- The agent runs as an unprivileged user. Its only way to root is a small helper that does six
  fixed things.
- The commands that test and reload a service come from files on the node that only root can
  edit. The control plane chooses which service, but never which command.
- Private keys are created on the node and stay there. Only a signing request goes to the control
  plane, and the node only installs a certificate that matches its key and chains to your CA.
- If a certificate doesn't validate, or the service isn't healthy after a reload, the previous
  files come back.

### If something does go wrong

Here's what someone ends up with in a few bad situations, with the two switches above left off:

| If this happens | What they get |
|---|---|
| Someone listens in on your network | Scrambled traffic between services that use certificates |
| A service on a node is taken over | Usually not its private key. Only the `cert` user and root can read it (a service like PostgreSQL that owns its own key is the exception) |
| A node server is taken over, root included | That node's keys and certificates until they expire. Nothing on the node can log in to the control plane, because the node only holds the control plane's public key |
| A certificate or key leaks | It stops working within days (7 by default) |
| The control plane is taken over, root included | Certificates and service reloads, and nothing more. No shell, no commands of their own, no files outside the certificate folder. Your node servers stay yours |

Two things to keep in mind. Whoever holds the control plane holds your CA, so they can issue
certificates for anything that trusts it, or delete a node's certificate files and cause an outage.
They cannot change which root a node trusts, because each node pins the root it was enrolled with.
And with mutual TLS, a taken proxy's certificate still opens the app
behind it until that certificate expires.

One more thing worth knowing: while you're enrolling a node, a temporary account with sudo exists
for up to 15 minutes on a separate SSH port, protected by a random password and a host key you
confirm yourself. The [security model](docs/security.md) goes through all of it, and the
[agent protocol](docs/agent-protocol.md) lists everything the agent will accept.

## Day to day

<p align="center">
  <img src=".github/assets/status.png" width="900" alt="ca status --live: three certificates that expire in 6 days on the nodes app-1, edge-1 and web-1, all three nodes ok, and no drift">
</p>

The dashboard in your terminal shows the same, and lets you renew from a menu:

<p align="center">
  <img src=".github/assets/tui.png" width="900" alt="ca tui on the Certs tab: the three certificates, each ok and expiring in 6 days, with the keys for filter, renew, detail, help and quit at the bottom">
</p>

| Command | What it does |
|---|---|
| `sudo ca status --live` | Shows what's issued, when it expires, and whether each node answers |
| `sudo ca doctor` | Checks everything and tells you how to fix what it finds |
| `sudo ca tui` | A dashboard and menus in your terminal |
| `sudo ca notify test` | Sends a test alert to your webhook or mail |
| `sudo ca backup --output <file>` | Makes an encrypted backup of the whole CA |

`ca help` lists the rest. Commands that report something take `--json`, and the
[exit codes](docs/cli.md#exit-codes) are stable if you script against them. If you want mTLS
between a proxy and its apps, there's a [guide for that](docs/mtls.md).

## Is it for you?

| A good fit | Probably not |
|---|---|
| Linux servers you manage over SSH | Publicly trusted certificates for websites (HTTPS): use Let's Encrypt |
| A homelab or a small team that wants little to maintain | Kubernetes: cert-manager does this well |
| Internal TLS, or mTLS between a proxy and its apps | You need ACME or OCSP, which we don't support |

It has templates for nginx, HAProxy, Caddy, Envoy, Apache and PostgreSQL, and you can
[write your own](docs/templates.md) for anything else that reloads with a command.

### Known limits

- It's new. We run it on our own infrastructure and every release passes the full CI suite, but not many people have used it yet, so please try it in a lab first.
- Nobody outside the project has audited the code yet. If you find something, please tell us privately through the [security policy](SECURITY.md).
- A replaced certificate stays valid until it expires. An mTLS route on nginx or HAProxy can check the CA's revocation list and refuse it at once ([`--check-revocation`](docs/mtls.md#refusing-a-revoked-certificate)); other services don't, and there is no OCSP. That's why lifetimes are short.
- There's no ACME. The control plane pushes certificates, so it has to be able to reach your node servers over SSH.
- There's no HSM or TPM support. The CA keys are files on the control plane, encrypted with your passphrase.
- It's Linux only. CI tests Debian, Rocky and Arch nodes, and the node installer also accepts Ubuntu, RHEL, Alma, CentOS, Fedora, Amazon Linux and Alpine.

## How it compares

| | What it is | How a certificate reaches a node server |
|---|---|---|
| **StarWalk CA** | A CA that pushes over SSH | It pushes, installs, reloads, checks and renews |
| **Let's Encrypt with a DNS challenge** | A free, publicly trusted CA | Each node runs a client, and your hostnames end up in public logs |
| **step-ca** | An online CA that clients call | A client on each node asks and renews |
| **Vault PKI** | A secrets server with a CA built in | You build the delivery and renewal yourself |
| **cert-manager** | A Kubernetes controller | It issues into a Secret |
| **Your own scripts** | Cron, ansible, openssl | You write and maintain every step, rollback included |
| **mkcert** | A tool for local development | You make it by hand on your own machine |

## FAQ

**Do I need to understand certificates first?** Not really. [Why you might want this](docs/why.md)
is written for people who don't, and the quick start works either way.

**Will my browser and phone trust it?** Once you install your CA's public certificate
(`root_ca.crt`) on them, yes. It's public, so it's fine to share.
[Trusting your CA](docs/getting-started.md#6-trust-your-ca-on-your-devices) shows you how.

**Does it send any data to you?** No, there's no telemetry. `ca` only talks to your nodes and your
standby over SSH, to the webhooks and mail server you set up yourself, to a
[platform you link it to](docs/link.md), and to GitHub when you run `ca upgrade` or `ca update`.

**What if a renewal breaks a service?** The node puts the old certificate and key back and
reloads again. `ca status` shows what happened, and so do [alerts](docs/configuration.md#notifications)
if you've set them up.

**Why push over SSH instead of using ACME?** Your nodes don't need anything listening or a client
running all the time, and you probably manage them over SSH already. The trade-off is that the
control plane has to be able to reach every node.

**Is it ready for production?** It's the stable release and we run it ourselves, but it's young.
Please read the [known limits](#known-limits), the [security model](docs/security.md) and
[before you rely on it](docs/install.md#before-you-rely-on-it) first.

## Documentation

| Guides | Reference |
|---|---|
| [Why you might want this](docs/why.md) | [Commands and file locations](docs/cli.md) |
| [Your first certificate](docs/getting-started.md) | [Configuration](docs/configuration.md) |
| [mTLS between a proxy and an app](docs/mtls.md) | [Templates](docs/templates.md) |
| [Installing, upgrading and removing](docs/install.md) | [Architecture](docs/architecture.md) |
| [Running it in Docker](docs/docker.md) | [Agent protocol](docs/agent-protocol.md) |
| [Security model](docs/security.md) | [Changelog](CHANGELOG.md) |
| [Troubleshooting](docs/troubleshooting.md) | [Verifying releases](docs/verifying-releases.md) |
| [High availability](docs/ha.md) | [Migrating between releases](docs/migration.md) |
| [Exports for auditors and other systems](docs/exports.md), [linking a platform](docs/link.md) | [The ledger](docs/ledger.md) |

The current stable release is [2.5.1](https://github.com/Starwalk-Datacentre/starwalk-ca/releases/tag/v2.5.1).
The [security policy](SECURITY.md#supported-versions) says which versions get security fixes, and
[docs/migration.md](docs/migration.md) covers upgrading from an older one.

## Community and support

<!-- Once the booking link is ready, put this bullet back at the top of this list (and in docs/why.md):
- If something here confused you, I'd really like to hear about it. You can [book 20 minutes with me](https://cal.com/YOUR-HANDLE/20min) and tell me where it lost you. Please don't share keys, passwords or server details on the call.
-->
- Questions and ideas: [Discussions](https://github.com/Starwalk-Datacentre/starwalk-ca/discussions)
- Bugs and feature requests: [Issues](https://github.com/Starwalk-Datacentre/starwalk-ca/issues/new/choose)
- Want to help with code or docs? Start with [CONTRIBUTING.md](CONTRIBUTING.md)
- How the project is run: [governance](GOVERNANCE.md) and [maintainers](MAINTAINERS.md)

Everyone here follows our [code of conduct](CODE_OF_CONDUCT.md). Support from the community is best
effort, and [SUPPORT.md](SUPPORT.md) explains what to include when you ask for help.

## Security

If you've found a vulnerability, please report it privately instead of in a public issue. Use
**Report a vulnerability** under the repository's Security tab, or write to
[security@starwalk.tech](mailto:security@starwalk.tech). The [security policy](SECURITY.md) has
our response times, the supported versions and how to verify a release.

## License

StarWalk CA is made by [StarWalk Datacentre](https://starwalk.tech) and released under the
[Apache License 2.0](LICENSE).
