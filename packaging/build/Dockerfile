# The StarWalk CA build environment: the pinned Rust toolchain from
# rust-toolchain.toml, the static (musl) target and the C toolchain aws-lc needs.
#
#   docker build -t starwalk-ca-build packaging/build
#   docker run --rm -v "$PWD:/src" -w /src starwalk-ca-build \
#     cargo build --locked --release --target x86_64-unknown-linux-musl
#
# Nothing here is needed at run time: the binaries it produces are static.

# Pinned by digest, so the tools this image installs cannot change under us.
# Dependabot (.github/dependabot.yml, docker) updates the digest.
FROM debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0

ARG RUST_VERSION=1.100.1
ARG RUSTUP_VERSION=1.29.3

RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      ca-certificates curl build-essential musl-tools cmake perl pkg-config git \
 && rm -rf /var/lib/apt/lists/*

ENV RUSTUP_HOME=/usr/local/rustup CARGO_HOME=/usr/local/cargo PATH=/usr/local/cargo/bin:$PATH

# rustup-init is checked against its published sha256 before it runs
RUN set -eu; \
    base="https://static.rust-lang.org/rustup/archive/${RUSTUP_VERSION}/x86_64-unknown-linux-gnu"; \
    curl -fsSLo /tmp/rustup-init "$base/rustup-init"; \
    curl -fsSLo /tmp/rustup-init.sha256 "$base/rustup-init.sha256"; \
    echo "$(cut -d' ' -f1 /tmp/rustup-init.sha256)  /tmp/rustup-init" | sha256sum -c -; \
    chmod +x /tmp/rustup-init; \
    /tmp/rustup-init -y --no-modify-path --profile minimal --default-toolchain "$RUST_VERSION" \
      -c clippy -c rustfmt -t x86_64-unknown-linux-musl; \
    rm /tmp/rustup-init /tmp/rustup-init.sha256; \
    chmod -R a+rwX "$RUSTUP_HOME" "$CARGO_HOME"

ARG CARGO_DENY_VERSION=0.22.3
ARG CARGO_AUDIT_VERSION=0.23.0
RUN cargo install --locked "cargo-deny@${CARGO_DENY_VERSION}" "cargo-audit@${CARGO_AUDIT_VERSION}" \
 && rm -rf "$CARGO_HOME/registry" "$CARGO_HOME/git"
