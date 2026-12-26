# StarWalk CA, as a container: a static binary on a small Alpine base.
#
# Official images are published for every release (linux/amd64 and linux/arm64):
#
#   ghcr.io/starwalk-datacentre/starwalk-ca:<version>
#
# They are built by .github/workflows/image.yml from the same signed release
# tarballs that get.sh installs (CA_BINARY=release, below), so the `ca` inside
# an image is byte for byte the `ca` in that release. To build one yourself
# from a checkout instead (CA_BINARY=source, the default):
#
#   docker build -t starwalk-ca -f packaging/docker/Dockerfile .
#   docker run --rm -it -v ca-data:/data starwalk-ca init
#   docker run --rm -v ca-data:/data starwalk-ca status
#
# With no arguments the container runs the renewal loop (what ca-renew.timer and
# ca-ha.timer do on a systemd host); with arguments it runs that `ca` command.
# See docker-compose.yml at the repo root.
#
# Runs as a fixed non-root user (uid and gid 1000) throughout, with
# CA_HOME=/data (the "single" layout, paths.rs): one user, one data directory,
# no privilege separation. The container itself is the isolation boundary, so
# none of the root/ca-user split the native install uses (gate.rs) applies here.

# Where the files in /opt/starwalk-ca/current come from: "source" builds them
# from this checkout, "release" takes them from release tarballs passed in as
# the named build context "release-dist" (one directory per architecture,
# release-dist/amd64/ and release-dist/arm64/, laid out by image.yml).
ARG CA_BINARY=source

# ---- source: build the node agent (embedded in ca; this image's own
#      architecture only, a node of another architecture still works via
#      `ca node bundle`) ----
# Pinned by digest, so the build stage cannot change under us. The runtime image
# below is pinned the same way. Dependabot (.github/dependabot.yml, docker)
# updates both digests.
FROM debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0 AS agent-builder
RUN apt-get update -q && DEBIAN_FRONTEND=noninteractive apt-get install -y -q --no-install-recommends \
      ca-certificates curl build-essential musl-tools cmake perl pkg-config \
    && rm -rf /var/lib/apt/lists/*
ENV RUSTUP_HOME=/usr/local/rustup CARGO_HOME=/usr/local/cargo PATH=/usr/local/cargo/bin:$PATH
ARG RUSTUP_VERSION=1.29.3
# rustup-init is checked against its published sha256 before it runs (as
# packaging/build/Dockerfile does). No "set -o pipefail": /bin/sh here is
# dash, which has none, but the check that matters (sha256sum -c -) is the
# pipe's last command, so set -e already catches a mismatch without it.
RUN set -eu; \
    arch="$(dpkg --print-architecture)"; \
    case "$arch" in amd64) rust_arch=x86_64 ;; arm64) rust_arch=aarch64 ;; \
      *) echo "unsupported architecture: $arch" >&2; exit 1 ;; esac; \
    echo "$rust_arch" > /rust_arch; \
    base="https://static.rust-lang.org/rustup/archive/${RUSTUP_VERSION}/${rust_arch}-unknown-linux-gnu"; \
    curl -fsSLo /tmp/rustup-init "$base/rustup-init"; \
    curl -fsSLo /tmp/rustup-init.sha256 "$base/rustup-init.sha256"; \
    echo "$(cut -d' ' -f1 /tmp/rustup-init.sha256)  /tmp/rustup-init" | sha256sum -c -; \
    chmod +x /tmp/rustup-init; \
    /tmp/rustup-init -y --no-modify-path --profile minimal -t "${rust_arch}-unknown-linux-musl"; \
    rm /tmp/rustup-init /tmp/rustup-init.sha256
WORKDIR /src
COPY . .
RUN set -eu; \
    target="$(cat /rust_arch)-unknown-linux-musl"; \
    cargo build --locked --profile release-agent --target "$target" -p ca-agent; \
    mkdir -p "/embed/$(cat /rust_arch)"; \
    cp "target/$target/release-agent/ca-agent" "target/$target/release-agent/ca-agent-priv" "/embed/$(cat /rust_arch)/"

# ---- source: build ca with the agent above embedded, and lay out what the
#      runtime needs the same way a release tarball has it ----
FROM agent-builder AS source-builder
ENV CA_AGENT_EMBED=/embed
RUN set -eu; \
    target="$(cat /rust_arch)-unknown-linux-musl"; \
    cargo build --locked --release --target "$target"; \
    mkdir -p /out; \
    cp "target/$target/release/ca" "target/$target/release/ca-link" /out/; \
    mkdir -p /out/node; \
    cp -R templates LICENSE NOTICE THIRD_PARTY_LICENSES.md /out/; \
    cp node/install.sh /out/node/

FROM scratch AS source
COPY --from=source-builder /out/ /

# ---- release: the files of a published release tarball, for this platform ----
FROM scratch AS release
ARG TARGETARCH
COPY --from=release-dist ${TARGETARCH}/ /

FROM ${CA_BINARY} AS dist

# ---- runtime ----
FROM alpine:3.23@sha256:469c9ea410b9215eaee7976ba6c0639039b444be8e5d638f7abbada189971eb2

# ca-certificates for HTTPS, and curl, which ca uses to send webhook
# notifications (NOTIFY_*). Nothing else: ca itself is a static binary.
RUN apk add --no-cache ca-certificates curl \
 && addgroup -S -g 1000 ca \
 && adduser -S -D -H -u 1000 -G ca -h /data -s /sbin/nologin ca \
 && mkdir -p /data \
 && chown ca:ca /data

COPY --from=dist / /opt/starwalk-ca/current/
COPY --chmod=0755 packaging/docker/entrypoint.sh /usr/local/bin/starwalk-ca-entrypoint
COPY --chmod=0755 packaging/docker/healthcheck.sh /usr/local/bin/starwalk-ca-healthcheck
RUN ln -s /opt/starwalk-ca/current/ca /usr/local/bin/ca

# Static labels, so a local build carries them too. The release workflow adds
# version, revision and created.
LABEL org.opencontainers.image.title="StarWalk CA" \
      org.opencontainers.image.description="Private certificate authority for internal Linux servers. Issues short-lived TLS certificates and installs and renews them over SSH." \
      org.opencontainers.image.vendor="StarWalk Datacentre" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.url="https://github.com/Starwalk-Datacentre/starwalk-ca" \
      org.opencontainers.image.source="https://github.com/Starwalk-Datacentre/starwalk-ca" \
      org.opencontainers.image.documentation="https://github.com/Starwalk-Datacentre/starwalk-ca#try-it-with-docker-compose"

# CA_HOME: everything (config, keys, state, audit log) under one directory.
# Mount it as a volume and back it up as a whole. CA_CODE_DIR: where
# `templates/` and `node/install.sh` are found (2.0 embeds the agents). CA_TICK_INTERVAL: seconds between passes
# of the renewal loop.
ENV CA_HOME=/data \
    CA_CODE_DIR=/opt/starwalk-ca/current \
    CA_TICK_INTERVAL=120
VOLUME /data
USER ca
WORKDIR /data

# Healthy while the renewal loop runs and has finished a pass recently.
# One-off commands (`docker run ... status`) are never marked unhealthy.
HEALTHCHECK --interval=60s --timeout=10s --start-period=5m --retries=3 \
  CMD ["starwalk-ca-healthcheck"]

STOPSIGNAL SIGTERM
ENTRYPOINT ["starwalk-ca-entrypoint"]
