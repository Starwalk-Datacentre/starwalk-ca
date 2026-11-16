# A second control plane, for the HA scenario: a bare Debian with sshd, because the
# standby receives from the primary over ssh (root, forced command). ca is installed
# by the tests with the real install.sh; nobody runs 'ca init' here.
FROM debian:trixie-slim
RUN apt-get update -q && DEBIAN_FRONTEND=noninteractive apt-get install -y -q --no-install-recommends \
      ca-certificates cron curl hostname procps openssh-server \
    && rm -rf /var/lib/apt/lists/* \
    && mkdir -p /run/sshd && ssh-keygen -A
CMD ["/usr/sbin/sshd", "-D", "-e"]
