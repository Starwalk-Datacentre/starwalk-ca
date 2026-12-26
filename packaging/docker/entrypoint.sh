#!/bin/sh
# Entrypoint of the StarWalk CA image (packaging/docker/Dockerfile).
#
#   with arguments:     runs that ca command (`docker run IMAGE status`)
#   with no arguments:  runs the renewal loop, the container's long-lived job
#
# The loop does what ca-renew.timer, ca-ha.timer and ca-link.timer do on a
# systemd host (packaging/systemd/), as one loop, since a container has no
# systemd: `ca renew --due`, `ca ha run`, then `ca link run`, every
# CA_TICK_INTERVAL seconds (default 120, ca-ha.timer's own cadence; `ca renew
# --due` only acts on certificates inside their renewal window, and `ca link
# run` does nothing without a link, so a pass with nothing to do costs nothing).
#
# On SIGTERM (docker stop) a pass that is running is allowed to finish, so a
# renewal is never cut off halfway; the wait between passes ends at once.
# starwalk-ca-healthcheck reads the files this loop keeps in $state.
set -eu

if [ "$#" -gt 0 ]; then
  exec ca "$@"
fi

interval="${CA_TICK_INTERVAL:-120}"
case "$interval" in
  '' | *[!0-9]* | 0)
    echo "CA_TICK_INTERVAL must be a whole number of seconds, not '$interval'" >&2
    exit 64
    ;;
esac

state=/tmp/starwalk-ca
mkdir -p "$state"
echo "$$" > "$state/loop.pid"
echo "$interval" > "$state/interval"
rm -f "$state/last-pass"

stop=0
sleeper=
trap 'stop=1; if [ -n "$sleeper" ]; then kill "$sleeper" 2>/dev/null || true; fi' TERM INT

conf="${CA_CONF:-${CA_HOME:-/data}/config/ca.conf}"
echo "$(ca version 2>&1): renewal loop, every ${interval}s"

waiting=0
while [ "$stop" = 0 ]; do
  if [ -f "$conf" ]; then
    waiting=0
    ca renew --due || true
    ca ha run || true
    ca link run || true
    date +%s > "$state/last-pass"
  elif [ "$waiting" = 0 ]; then
    waiting=1
    echo "No CA in ${CA_HOME:-/data} yet. Create one with:"
    echo "  docker compose run --rm ca init --name \"Example CA\""
    echo "The loop starts renewing as soon as it exists."
  fi
  [ "$stop" = 0 ] || break
  sleep "$interval" &
  sleeper=$!
  wait "$sleeper" || true
  sleeper=
done

echo "renewal loop stopped"
