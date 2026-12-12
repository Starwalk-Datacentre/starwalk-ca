# StarWalk CA, as a container: a static binary and nothing else at run time.
#
#   docker build -t starwalk-ca -f packaging/docker/Dockerfile .
#   docker run --rm -it -v ca-data:/data starwalk-ca init
#   docker run --rm -v ca-data:/data starwalk-ca status
#
# See docker-compose.yml at the repo root for running `ca renew`/`ca ha run` on
# a schedule (there is no systemd inside a container to run their timers).
#
# Runs as a fixed non-root user throughout, with CA_HOME=/data (the "single"
# layout, paths.rs): one user, one data directory, no privilege separation —
# the container itself is the isolation boundary, so none of the root/ca-user
# split the native install uses (gate.rs) applies or is needed here.

# ---- build the node agent (embedded in ca; this image's own architecture only —
#      a node of another architecture still works via `ca node bundle`) ----
FROM debian:trixie-slim AS agent-builder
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

# ---- build ca, the agent above embedded ----
FROM agent-builder AS builder
ENV CA_AGENT_EMBED=/embed
RUN set -eu; \
    target="$(cat /rust_arch)-unknown-linux-musl"; \
    cargo build --locked --release --target "$target"; \
    cp "target/$target/release/ca" /ca

# ---- runtime: the binary, its templates, nothing else ----
FROM debian:trixie-slim
RUN apt-get update -q && DEBIAN_FRONTEND=noninteractive apt-get install -y -q --no-install-recommends \
      ca-certificates \
    && rm -rf /var/lib/apt/lists/*
ARG CA_UID=1000
ARG CA_GID=1000
RUN groupadd -g "$CA_GID" ca && useradd -l -u "$CA_UID" -g "$CA_GID" -M -s /usr/sbin/nologin ca
COPY --from=builder /ca /opt/starwalk-ca/current/ca
COPY templates /opt/starwalk-ca/current/templates
RUN ln -s /opt/starwalk-ca/current/ca /usr/local/bin/ca

# CA_HOME: everything (config, keys, state, audit log) under one directory —
# mount it as a volume, back it up as a whole. CA_CODE_DIR: where `templates/`
# is found; set explicitly rather than relying on resolving the /usr/local/bin
# symlink, though that would also work.
ENV CA_HOME=/data CA_CODE_DIR=/opt/starwalk-ca/current
RUN mkdir -p /data && chown ca:ca /data
VOLUME /data
USER ca
WORKDIR /data
ENTRYPOINT ["ca"]
CMD ["--help"]
