#!/bin/bash
set -e
mkdir -p /run/sshd
ssh-keygen -A >/dev/null
/usr/sbin/sshd
nginx
exec sleep infinity
