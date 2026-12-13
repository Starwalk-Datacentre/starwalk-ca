# Installing, upgrading and removing

`ca` runs on one Linux machine, the control plane. It needs systemd, x86_64 or aarch64, and
Debian, Ubuntu, RHEL, Rocky, Alma, Fedora or Arch. Your servers (nodes) need nothing installed
ahead of time: enrolling one copies the agent over SSH.

To try it without installing anything on the host, use [Docker](docker.md).

## The installer

```sh
curl -fsSLO https://raw.githubusercontent.com/Starwalk-Datacentre/starwalk-ca/main/packaging/get.sh
less get.sh                       # read it first
sudo bash get.sh                  # installs the latest stable release
sudo ca init --name "My CA"       # create your CA and turn on the renewal timer
```

`get.sh` checks the download against the release's `SHA256SUMS`, and its sigstore signature when
`cosign` is installed, before anything runs. Set `CA_REQUIRE_SIGNATURE=1` to refuse to install when
`cosign` is not there to check it. On Rocky or Alma, run `sudo dnf install epel-release` first.

The installer sets up the `ca` user, the directories and the systemd units. It never creates or
changes a CA, and is safe to run again. `ca` is one static binary, so the installer only adds `curl`
if it is missing (`ca upgrade` and mail notifications use it) and copies the files 2.0 uses.

For an unattended `ca init`, add `--passphrase-file <file> --yes`. See
[unattended setup](cli.md#unattended-setup).

## Other ways to install

| Method | How |
|---|---|
| **A specific version** | `sudo bash get.sh <version>` |
| **The previous 1.2.2** | `sudo bash get.sh 1.2.2`, or the `.deb` / `.rpm` from the [1.2.2 release](https://github.com/Starwalk-Datacentre/starwalk-ca/releases/tag/v1.2.2). 2.0.0 has no packages yet |
| **A tarball you downloaded** | `sudo bash <unpacked folder>/install.sh`, see [run the binary directly](#run-the-binary-directly) |
| **No internet on the control plane** | Copy the release tarball over and run `sudo bash <unpacked folder>/install.sh --no-deps`. Nothing else is downloaded |
| **A private fork** | Set `GITHUB_TOKEN` (or `GH_TOKEN`) and `CA_RELEASE_REPO=<owner>/<repo>` before running `get.sh` |
| **From source** | See [building from source](../CONTRIBUTING.md#building-from-source) |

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
by hand too, see [verifying releases](verifying-releases.md).

## Upgrade

`sudo ca upgrade` finds the newest stable release, shows it and asks before installing it.
`ca update --check` only looks. `sudo ca upgrade <version>` installs a given one, and
`sudo ca upgrade --rollback` undoes a tarball upgrade.

Coming from 1.2.x, or from CA-Control-Plane 1.1.x, follow [migrating between releases](migration.md).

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
