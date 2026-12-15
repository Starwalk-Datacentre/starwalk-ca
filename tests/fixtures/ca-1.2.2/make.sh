#!/bin/bash
# tests/fixtures/ca-1.2.2/make.sh — how the files in this folder were made (not run by CI).
#
# They were written by the real 1.2.2 release (git tag v1.2.2: the Bash ca and step) in a
# throwaway Debian container, so 2.x can be tested against what a 1.2.2 user actually has:
#   state.tar.gz     /var/lib/ca after `ca init` and a few registry entries (keys, certs, registry.json)
#   ca.conf          /etc/ca/ca.conf
#   backup.cabackup  `ca backup` of that CA (openssl enc, AES-256-CBC, PBKDF2-SHA256 600000)
# The CA is a throwaway: its passphrases are public (see README.md).
#
#   git archive v1.2.2 | tar -x -C /tmp/v122
#   docker compose -p fx -f /tmp/v122/tests/lab/docker-compose.yml up -d --build cp
#   docker compose -p fx -f /tmp/v122/tests/lab/docker-compose.yml exec -T cp bash -s < make.sh
#   (then docker cp the three files out of the container's /root/out/)
set -euo pipefail
cd /src && bash install.sh >/dev/null
umask 077
mkdir -p /root/out
printf 'fixture-ca-passphrase\n' > /root/ca.pass
printf 'fixture-backup-passphrase\n' > /root/backup.pass
ca init --name "Fixture CA" --dns ca.fixture.test --passphrase-file /root/ca.pass --yes
for n in node1 node2; do
  ssh-keygen -q -t ed25519 -N "" -C "ca-$n" -f "/var/lib/ca/keys/$n"_ed25519
done
chown -R ca:ca /var/lib/ca/keys
i=1
for n in node1 node2; do
  jq --arg n "$n" --arg ip "10.9.0.$i" --arg k "/var/lib/ca/keys/${n}_ed25519" \
    '.nodes += [{name: $n, ip: $ip, ssh_port: 22, cert_user: "cert", key: $k,
                 fingerprint: "SHA256:fixture", services: [{name: "nginx", template: "nginx"}]}]' \
    /var/lib/ca/registry.json > /root/r.json
  install -o ca -g ca -m 600 /root/r.json /var/lib/ca/registry.json
  i=$((i + 1))
done
ca cert add web --node node1 --service nginx --type server --san web.fixture.test -q
ca route add api --domain api.fixture.test --outreach node1 --app node2 --app-ip 10.9.0.2 -q
ca backup --output /root/out/backup.cabackup --passphrase-file /root/backup.pass
tar -C /var/lib/ca -czf /root/out/state.tar.gz registry.json state.json known_hosts keys pki secrets 2>/dev/null \
  || tar -C /var/lib/ca -czf /root/out/state.tar.gz registry.json keys pki
cp /etc/ca/ca.conf /root/out/ca.conf
ls -l /root/out
