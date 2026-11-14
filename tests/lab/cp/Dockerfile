# Control plane: a bare Debian. install.sh pulls in its own dependencies,
# which is part of what the integration tests check. cron provides /etc/cron.d.
FROM debian:trixie-slim
RUN apt-get update -q && DEBIAN_FRONTEND=noninteractive apt-get install -y -q --no-install-recommends \
      ca-certificates cron curl hostname procps \
    && rm -rf /var/lib/apt/lists/*
CMD ["sleep", "infinity"]
