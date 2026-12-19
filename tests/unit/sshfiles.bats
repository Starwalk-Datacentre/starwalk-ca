#!/usr/bin/env bats
# The agent installer makes the cert user's home, ~/.ssh and authorized_keys root's, and puts the old
# owners and modes back if that could lock sshd out. These tests run its function with the system
# tools that need root replaced by shims: `getent` points at a temporary home, `chown` records what
# it was asked and can be made to fail, `sudo` runs the command as the test user, and `stat` says
# the files belong to a user (a test run by root would otherwise see them as root's already).

load helpers

setup() {
  T="$BATS_TEST_TMPDIR"; H="$T/home/cert"; mkdir -p "$H/.ssh" "$T/bin"
  echo 'ssh-ed25519 AAAA' > "$H/.ssh/authorized_keys"
  for f in .bashrc .profile .bash_logout; do echo '# skeleton' > "$H/$f"; done
  chmod 700 "$H" "$H/.ssh"; chmod 600 "$H/.ssh/authorized_keys"
  sed -n '/^harden_ssh_files() {/,/^}/p' "$REPO_ROOT/crates/ca-cli/scripts/install-agent.sh" > "$T/fn.sh"
  [ -s "$T/fn.sh" ]
  printf '#!/bin/bash\necho "cert:x:1000:1000::%s:/bin/bash"\n' "$H" > "$T/bin/getent"
  printf '#!/bin/bash\necho "$*" >> "%s/chown.log"\n[ -e "%s/chown.fail" ] && exit 1\nexit 0\n' "$T" "$T" > "$T/bin/chown"
  printf '#!/bin/bash\n[ -e "%s/sudo.fail" ] && exit 1\nwhile [[ "$1" == -u || "$1" == cert ]]; do shift; done\nexec "$@"\n' "$T" > "$T/bin/sudo"
  printf '#!/bin/bash\n%s "$@" | sed "s/^[0-9]* [0-9]* /1000 1000 /"\n' "$(command -v stat)" > "$T/bin/stat"
  chmod +x "$T"/bin/*
}

harden() { run env PATH="$T/bin:$PATH" bash -c "set -euo pipefail; CERT_USER=cert; source '$T/fn.sh'; harden_ssh_files"; }
modes() { stat -c %a "$H" "$H/.ssh" "$H/.ssh/authorized_keys" | paste -sd' '; }

@test "the home, ~/.ssh, authorized_keys and the skeleton files become root's, with modes sshd accepts" {
  harden
  [ "$status" -eq 0 ]; [[ "$output" == *"now belong to root" ]]
  [ "$(modes)" = "755 755 644" ]
  grep -q "^root:root $H $H/.ssh $H/.ssh/authorized_keys $H/.bashrc $H/.profile $H/.bash_logout\$" "$T/chown.log"
}

@test "an account that holds other files is left alone, and says why" {
  echo 'my notes' > "$H/notes.txt"
  harden
  [ "$status" -eq 0 ]; [[ "$output" == *"stay as they are"* && "$output" == *"notes.txt"* ]]
  [ "$(modes)" = "700 700 600" ]; [ ! -e "$T/chown.log" ]
  rm "$H/notes.txt"; echo k > "$H/.ssh/id_ed25519"
  harden
  [[ "$output" == *"stay as they are"* && "$output" == *"id_ed25519"* ]]; [ ! -e "$T/chown.log" ]
}

@test "a link where a file should be is not followed" {
  rm "$H/.ssh/authorized_keys"; ln -s /etc/passwd "$H/.ssh/authorized_keys"
  harden
  [ "$status" -eq 0 ]; [ -z "$output" ]; [ ! -e "$T/chown.log" ]
}

@test "files that are root's already are left alone, quietly" {
  printf '#!/bin/bash\n%s "$@" | sed "s/^[0-9]* /0 /"\n' "$(command -v stat)" > "$T/bin/stat"
  harden
  [ "$status" -eq 0 ]; [ -z "$output" ]; [ ! -e "$T/chown.log" ]; [ "$(modes)" = "700 700 600" ]
}

@test "if the owners cannot be changed, the old owners and modes stay and it says so" {
  touch "$T/chown.fail"
  harden
  [ "$status" -eq 0 ]; [[ "$output" == *"left as they were: the owners could not be changed" ]]
  [ "$(modes)" = "700 700 600" ]
  grep -q "^1000:1000 $H\$" "$T/chown.log"                         # and it asked for them back
}

@test "if the cert user could no longer reach its authorized_keys, everything is put back" {
  touch "$T/sudo.fail"
  harden
  [ "$status" -eq 0 ]; [[ "$output" == *"left as they were: cert could no longer reach its authorized_keys" ]]
  [ "$(modes)" = "700 700 600" ]
  grep -q "^root:root " "$T/chown.log"; grep -q "^1000:1000 $H/.ssh/authorized_keys\$" "$T/chown.log"
}
