# Installing, upgrading and removing

`ca` runs on one Linux machine, the control plane. It needs systemd, x86_64 or aarch64, and
Debian, Ubuntu, RHEL, Rocky, Alma, Fedora or Arch. Your servers (nodes) need nothing installed
ahead of time: enrolling one copies the agent over SSH.

To try it without installing anything on the host, use [Docker](docker.md).

## The installer

```sh
curl -fsSL --connect-timeout 10 --retry 3 https://getca.starwalk.tech -o get.sh
less get.sh                       # read it first
sudo bash get.sh                  # installs the latest stable release
sudo ca init --name "My CA"       # create your CA and turn on the renewal timer
```

`get.sh` checks the download against the release's `SHA256SUMS`, and its sigstore signature when
`cosign` is installed, before anything runs. Set `CA_REQUIRE_SIGNATURE=1` to refuse to install when
`cosign` is not there to check it. It stops if your `cosign` is one that
[can be fooled](verifying-releases.md#the-cosign-version): 3.1.3 or later is fine, and so is 2.6.5 or
later. On Rocky or Alma, run `sudo dnf install epel-release` first.

The installer sets up the `ca` user, the `ca-link` user (it does nothing until you
[link the CA to a platform](link.md)), the directories and the systemd units. It never creates or
changes a CA, and is safe to run again. `ca` is one static binary, so the installer only adds `curl`
if it is missing (`ca upgrade` and mail notifications use it) and copies the files 2.0 uses.

For an unattended `ca init`, add `--passphrase-file <file> --yes`. See
[unattended setup](cli.md#unattended-setup).

## Prepare each server (a node)

A server needs nothing installed ahead of time, but each one needs its enrollment window first.
Run this **on the server**:

```sh
curl -fsSL --connect-timeout 10 --retry 3 https://getca.starwalk.tech/node | sudo bash
```

It downloads the `node-install.sh` asset of the latest release, checks its sigstore signature when
`cosign` is installed, and runs it. Add `-s -- 2.5.0` to use a given release. The script creates the
`cert` user and `/etc/certs`, then opens a temporary SSH window on port 2222 for 15 minutes. It does
not touch the server's own sshd or its ports. `ca node add` uses that window, and the window closes
when the server is enrolled.

A server with no internet gets the same file from the control plane:

```sh
scp /opt/starwalk-ca/current/node/install.sh you@10.0.0.20:ca-node-install.sh
ssh -t you@10.0.0.20 sudo bash ca-node-install.sh
```

The full walkthrough is in [Your first certificate](getting-started.md#1-prepare-the-node-server).

## Other ways to install

| Method | How |
|---|---|
| **A specific version** | `sudo bash get.sh <version>` |
| **A `.deb` or `.rpm`** | From 2.0.1, each release has both for `amd64`/`x86_64` and `arm64`/`aarch64`: `sudo apt install ./starwalk-ca_<version>_amd64.deb` or `sudo dnf install ./starwalk-ca-<version>-1.x86_64.rpm`. 2.0.0 has tarballs only |
| **A tarball you downloaded** | `sudo bash <unpacked folder>/install.sh`, see [run the binary directly](#run-the-binary-directly) |
| **No internet on the control plane** | Copy the release tarball over and run `sudo bash <unpacked folder>/install.sh --no-deps`. Nothing else is downloaded |
| **A private fork** | Set `GITHUB_TOKEN` (or `GH_TOKEN`) and `CA_RELEASE_REPO=<owner>/<repo>` before running `get.sh` |
| **From source** | See [building from source](../CONTRIBUTING.md#building-from-source) |

## Run the binary directly

`ca` is one static binary. To look at it without installing, download a release tarball for your
architecture, check it and run it:

```sh
v=2.5.0
curl -fsSLO --connect-timeout 10 --retry 3 "https://github.com/Starwalk-Datacentre/starwalk-ca/releases/download/v$v/starwalk-ca-$v-$(uname -m).tar.gz"
curl -fsSLO --connect-timeout 10 --retry 3 "https://github.com/Starwalk-Datacentre/starwalk-ca/releases/download/v$v/SHA256SUMS"
sha256sum -c --ignore-missing SHA256SUMS
tar -xzf "starwalk-ca-$v-$(uname -m).tar.gz"
./starwalk-ca-$v/ca version
./starwalk-ca-$v/ca help
```

To install that same tarball, run `sudo bash ./starwalk-ca-$v/install.sh`. To check the signature
by hand too, see [verifying releases](verifying-releases.md).

## If a download hangs

GitHub serves release files from several addresses, and on some networks one of them does not
answer. Many versions of `curl` wait a minute or more on it before they try the next one, so an
install or an upgrade looks stuck. `get.sh` and `ca upgrade` give each connection 10 seconds, try a
download up to four times, and drop one that stalls for a minute. If a download still fails, see
which of the addresses your machine cannot reach:

```sh
for ip in $(getent ahostsv4 release-assets.githubusercontent.com | awk '{print $1}' | sort -u); do
  timeout 5 bash -c "exec 3<>/dev/tcp/$ip/443" 2>/dev/null && echo "$ip answers" || echo "$ip does not answer"
done
```

If one does not answer, run the installer again: the address a download uses changes from one run
to the next. If none does, download the tarball on a machine that can reach GitHub and install it
from there: see [run the binary directly](#run-the-binary-directly) and the row for no internet in
[other ways to install](#other-ways-to-install).

## Upgrade

`sudo ca upgrade` finds the newest stable release, shows it and asks before installing it.
`ca update --check` only looks. `sudo ca upgrade <version>` installs a given one (2.0.0 or later),
and `sudo ca upgrade --rollback` undoes a tarball upgrade.

What it downloads depends on how StarWalk CA was installed:

| Installed with | `ca upgrade` installs | Going back |
|---|---|---|
| `get.sh` or a tarball | `starwalk-ca-<version>-<arch>.tar.gz`, through that release's own `install.sh` | `sudo ca upgrade --rollback` |
| a `.deb` | `starwalk-ca_<version>_<amd64\|arm64>.deb`, with `apt-get` | `sudo ca upgrade <older version>` |
| an `.rpm` | `starwalk-ca-<version>-1.<arch>.rpm`, with `dnf` or `yum` | `sudo ca upgrade <older version>` |

Either way the file is checked against the release's signed `SHA256SUMS` before anything runs, the
signature is checked with `cosign` (without it `ca upgrade` refuses the release unless you add
`--allow-unsigned`), and a tarball's `ca` must be built for this machine.
Your configuration and data are snapshotted to `/var/backups/starwalk-ca` first. There is no
package repository yet, so `apt upgrade` and `dnf upgrade` do not see new releases: use
`ca upgrade`.

Coming from 1.2.x, follow [migrating between releases](migration.md).

## Uninstall

`sudo ca uninstall` (`--dry-run` shows what goes). Your CA in `/etc/ca` and `/var/lib/ca` is kept
unless you add `--purge`, and installing again picks it back up.

## Before you rely on it

```sh
sudo ca backup --output /root/ca.cabackup                           # then copy it off this machine
sudo ca restore --input /root/ca.cabackup --verify-only             # check that it can be restored
sudo ca doctor                                                      # fix anything it reports
```

The backup contains your CA passphrase, so protect it like the passphrase itself. 2.0 writes an
authenticated backup format by default; `--format legacy` writes one that 1.2.x can read, for a
rollback.

Then work through the [hardening checklist](security.md#hardening-checklist).
