#!/bin/sh
# HEALTHCHECK of the StarWalk CA image (packaging/docker/Dockerfile).
#
# A container running the renewal loop (starwalk-ca-entrypoint with no
# arguments) is healthy when the loop is alive and finished a pass within the
# last three intervals plus a minute. Before `ca init` there is no CA to renew,
# so it reports unhealthy with a hint. A container running a one-off command
# has no loop and is always healthy.
#
# Health covers the loop, not each certificate: a renewal that failed shows in
# the logs, `ca status`, `ca metrics` and notifications.
set -u

state=/tmp/starwalk-ca
[ -f "$state/loop.pid" ] || exit 0

pid="$(cat "$state/loop.pid")"
if ! kill -0 "$pid" 2>/dev/null; then
  echo "renewal loop is not running"
  exit 1
fi

if [ ! -f "$state/last-pass" ]; then
  echo "no CA yet: run 'ca init' (docker compose run --rm ca init)"
  exit 1
fi

interval="$(cat "$state/interval" 2>/dev/null || echo 120)"
last="$(cat "$state/last-pass")"
now="$(date +%s)"
age=$((now - last))
limit=$((interval * 3 + 60))
if [ "$age" -gt "$limit" ]; then
  echo "last renewal pass finished ${age}s ago (limit ${limit}s)"
  exit 1
fi
echo "renewal loop ok, last pass ${age}s ago"
