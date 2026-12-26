# Running StarWalk CA in Docker

The image runs the same `ca` with all of its data in one volume, `/data`. It is the quickest way to
try StarWalk CA. For production, [install it on a host](install.md).

> [!WARNING]
> **Docker is for trying it out.** The volume holds the CA keys, and the passphrase sits next to them
> in a plain `0600` file because a container has no `systemd-creds`. Anyone who can read the volume
> or run `docker` on that host can use your CA. On a host, the passphrase is sealed with
> `systemd-creds` where the host supports it, and the keys belong to a dedicated `ca` user.

## With Compose

```sh
curl -fsSLO --connect-timeout 10 --retry 3 https://raw.githubusercontent.com/Starwalk-Datacentre/starwalk-ca/main/docker-compose.yml
docker compose run --rm ca init --name "My CA"     # create your CA
docker compose up -d                               # start automatic renewal
docker compose run --rm ca pki status              # your new root and intermediate
```

To type plain `ca`, set an alias in the same folder:

```sh
alias ca='docker compose run --rm ca'
ca status
ca doctor
```

A loop in the container does what the systemd timers do on a native install.
`docker compose logs -f ca` shows it, and `CA_TICK_INTERVAL` (seconds, default 120) sets how often
it runs. `docker-compose.yml` lists the other settings. The container must reach your servers on
ports 22 and 2222.

## Getting files out of the volume

```sh
docker compose exec -T ca cat /data/pki/certs/root_ca.crt > root_ca.crt     # your CA, to trust
docker compose exec ca ca backup --output /data/ca.cabackup                 # asks for a passphrase
docker compose cp ca:/data/ca.cabackup ./ca.cabackup
docker compose cp ca:/opt/starwalk-ca/current/node/install.sh ca-node-install.sh   # for enrolling a server
```

## The image

| | |
|---|---|
| **Image** | `ghcr.io/starwalk-datacentre/starwalk-ca` |
| **Tags** | `2.5.0` (one release, used in `docker-compose.yml`), `2.5` (newest 2.5.x), `2` and `latest` |
| **Platforms** | `linux/amd64`, `linux/arm64` |
| **Contents** | The `ca` binary from the signed release tarball, on Alpine, running as uid 1000 |
| **Data** | `/data` (mount a volume there) |
| **Default command** | The loop: renewals, HA, and a [link to a platform](link.md) if there is one. With arguments it runs that `ca` command instead |

Without Compose:

```sh
docker run --rm -it -v ca-data:/data ghcr.io/starwalk-datacentre/starwalk-ca:2.5.0 init --name "Example CA"
docker run -d --name starwalk-ca -v ca-data:/data ghcr.io/starwalk-datacentre/starwalk-ca:2.5.0
docker exec starwalk-ca ca status
```

## Verifying the image

Every image is signed with [cosign](https://docs.sigstore.dev/) and comes with an SBOM and build
provenance. To check the signature before you run it:

```sh
cosign verify ghcr.io/starwalk-datacentre/starwalk-ca:2.5.0 \
  --certificate-identity-regexp '^https://github\.com/Starwalk-Datacentre/starwalk-ca/\.github/workflows/image\.yml@refs/(tags/v.*|heads/main)$' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

More in [verifying releases](verifying-releases.md#container-images).

## Building the image

From a checkout:

```sh
docker compose -f docker-compose.yml -f docker-compose.build.yml build
# or
docker build -t starwalk-ca -f packaging/docker/Dockerfile .
```
