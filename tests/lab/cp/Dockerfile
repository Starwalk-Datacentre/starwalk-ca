# Control plane: a bare Debian. The 2.0 release's install.sh adds what it needs itself (curl, and
# nothing else: tests/rust/install-release.sh checks that on bare Debian and Rocky). The two
# extras below are the tests' own tools, not the product's: an ssh client to attack the agent
# from the control plane's side (and ssh-keygen for the HA bootstrap key), and openssl to open
# backups the way 1.2.x does. cron provides /etc/cron.d.
FROM debian:trixie-slim
RUN apt-get update -q && DEBIAN_FRONTEND=noninteractive apt-get install -y -q --no-install-recommends \
      ca-certificates cron curl hostname procps openssh-client openssl \
    && rm -rf /var/lib/apt/lists/*
CMD ["sleep", "infinity"]
