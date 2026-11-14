# Node: sshd + nginx without systemd. The systemctl / systemd-run shims map
# the handful of unit operations the node installer and the CA use onto the
# daemons running in this container.
FROM debian:trixie-slim
RUN apt-get update -q && DEBIAN_FRONTEND=noninteractive apt-get install -y -q --no-install-recommends \
      openssh-server nginx sudo acl openssl procps iproute2 curl ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && rm -f /etc/nginx/sites-enabled/default
COPY systemctl   /usr/bin/systemctl
COPY systemd-run /usr/bin/systemd-run
COPY entrypoint.sh /entrypoint.sh
RUN chmod 755 /usr/bin/systemctl /usr/bin/systemd-run /entrypoint.sh
CMD ["/entrypoint.sh"]
