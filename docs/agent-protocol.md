# Node agent protocol

The control plane never gets a shell on a node. It logs in as the node's cert user
(`cert` by default) with a per-node ed25519 key, and that key is pinned in
`~cert/.ssh/authorized_keys` to one program:

```
command="/usr/local/lib/ca-agent/ca-agent",restrict ssh-ed25519 AAAA… ca@<node>
```

`restrict` turns off port, agent and X11 forwarding and the pty; the forced command means
whatever the client asks for arrives in `$SSH_ORIGINAL_COMMAND` and is parsed by the agent,
never by a shell. The node's host key is pinned on the control plane at enrollment, in a
known_hosts file of its own; a changed key is refused until an operator re-pins it
(`ca node pin <name> --reset`) after checking why it changed, and the old pin stays until
the new fingerprint is confirmed. A node with no pin is not contacted: nothing but `ca node
add`, `pin`, `set` and `ha standby add` ever pins a key. A node that only moved to a
new address keeps its pin: `ca node set <name> --ip <new>` checks the new address presents
the pinned key.

The agent is a static binary that makes keys and CSRs itself, so a node needs no openssl. What
was in this protocol in 1.2 still works the same way, so a node with a 1.2.x agent goes on being
renewed ([the contract](rust/contract.md)).

## Files on a node

| Path | |
|---|---|
| `/usr/local/lib/ca-agent/` | `ca-agent`, `ca-agent-priv`, `activate.sh`, `VERSION`, shipped `templates/services/*.conf` (root-owned) |
| `/etc/ca-agent/agent.conf` | `cert_dir = /etc/certs`, `allow_self_update = no`, `allow_config = no` |
| `/etc/ca-agent/root.pin` | The root key or keys this node accepts a trust bundle under (root-owned; see "The root pin") |
| `/etc/ca-agent/services/<service>.conf` | Optional local service templates; they win over the shipped ones |
| `/var/lib/ca-agent/epoch` | The highest control plane epoch this node has seen |
| `/var/lib/ca-agent/staging/` | Keys between `csr` and `stage` (mode 700) |
| `/etc/certs/` | Live certs: `<id>.crt`, `<id>.key` (or `<id>.pem`), `root_ca.crt`, the revocation list `ca.crl`, `.prev` copies of the last set |
| `/etc/sudoers.d/ca-agent` | `cert ALL=(root) NOPASSWD: /usr/local/lib/ca-agent/ca-agent-priv`, nothing else |
| `~cert/`, `~cert/.ssh/`, `~cert/.ssh/authorized_keys` | The control plane's key, with `command="/usr/local/lib/ca-agent/ca-agent",restrict`. Owned by root (modes 0755, 0755, 0644), so code running as the cert user cannot add a key of its own. sshd reads them as the cert user, so they stay readable and enterable |

## Requests

```
<epoch> <verb> [args...]
```

The input (if any) is the request's stdin. Arguments are validated before use: ids and
names are `^[A-Za-z0-9][A-Za-z0-9._-]*$`, key types come from a fixed list, a CN is a
hostname-shaped string.

**Epoch fencing.** Every request starts with the control plane's epoch (registry
`epoch`, 1 until the first HA promotion). A request with a *lower* epoch than the highest
the node has seen is refused with `ERR fenced: …` and exit code 3. A higher one is recorded
first. So once a promoted standby has talked to a node, the old primary can no longer
change anything there, even if it comes back believing it is still in charge.

## Replies

Line-oriented, `|`-separated fields, then a terminator:

- success: data lines, then `OK` (`inventory` ends with `END`, `activate` with `RESULT|ok|-`)
- failure: `ERR <message>` and a non-zero exit: `1` failed, `3` precondition (fenced,
  missing template, self-update disabled), `64` malformed request

## Verbs

| Verb | stdin | Reply | What it does |
|---|---|---|---|
| `hello` | | `AGENT\|version\|…`, `AGENT\|epoch\|…`, `AGENT\|time\|<unix>`, `AGENT\|distro\|…`, `AGENT\|openssl\|…`, `AGENT\|cert_dir\|…`, `AGENT\|services\|a,b`, `AGENT\|self_update\|yes/no`, `AGENT\|config\|yes/no`, `AGENT\|root_pin\|sha256:…` (when the node has a pin), `AGENT\|crl_number\|<n>` and `AGENT\|crl_until\|<unix>` (when it has a revocation list; `crl_number\|invalid` when it cannot read it), `AGENT\|ssh_files\|root/user`, `AGENT\|caps\|a,b,c`, `OK` | Facts used for drift, clock skew, version and opt-in checks |
| `csr <id> <key-type> <cn>` | | the CSR (PEM), `OK` | Generates a new private key **in staging, on the node**, and prints a CSR for it. Key types: `ec-p256`, `ec-p384`, `rsa-2048`, `rsa-3072`, `rsa-4096`, `ed25519` |
| `stage <id>` | the signed cert (+ chain) | `STAGED\|<id>\|<serial>`, `OK` | Checks that the cert matches the staged key **and** chains to the node's trust bundle, then stages `<id>.crt.tmp` / `<id>.key.tmp` in the cert dir |
| `trust` | a CA bundle (1–16 certs, first must be a CA) | `OK` | Stages `root_ca.crt.tmp`. On a node with a root pin, only a bundle that chains to the pinned root (see "The root pin") |
| `crl` | 1–4 revocation lists and the certificates of the CAs that signed them (PEM, at most 256 KiB) | `CRL\|<n>\|<unix end>`, `OK` | Checks the list and stages `ca.crl.tmp` (see "The revocation list") |
| `activate <svc> <tpl> [<id>…]` | | `STEP\|<step>\|ok\|skip\|fail\|<detail>` lines, `RESULT\|ok\|-` or `RESULT\|fail\|<step>` | Installs the staged files (modes from the template), then validate → reload → health. Any failure restores the previous files and reloads again. With no ids, only a staged trust bundle and revocation list go live |
| `rollback <svc> <tpl> <id>…` | | as `activate` | Puts the `.prev` set back and reloads. The trust bundle and the revocation list stay as they are |
| `remove <id>` | | `OK` | Deletes a cert's files (live, `.prev`, staged) |
| `inventory [<svc>…]` | | `SVC\|<svc>\|<state>`, `CERT\|<id>\|<hours-left>\|<not-after>\|<serial>`, `TIME\|<unix>`, `END` | What is on disk and whether the services run, for `status --live` |
| `config <svc> <tpl> <name>` | a config file | `CONFIG\|<name>\|new/replaced/unchanged\|<path>`, `OK` | Only when `allow_config = yes`. Writes `<name>` into the service template's `include_dir` (chosen by the node), then validate → reload → health, restoring the previous file on any failure |
| `self-update` | an agent bundle | `OK` | Only when `allow_self_update = yes`; otherwise use `ca node bundle` and run it on the node. Takes up to 64 MiB. A 1.x agent takes 256 KiB, less than a bundle of today, so a 1.x node takes the step to 2.x by hand, once |

## Capabilities

`AGENT|caps|` in the `hello` reply lists, separated by commas, what this agent can do: every verb
it answers (`hello`, `csr`, `stage`, `trust`, `crl`, `activate`, `rollback`, `remove`, `inventory`,
`config`, `self-update`), and a name for each behaviour added later that a control plane may rely
on. So far that is `root-pin`, on a node that has a usable [root pin](#the-root-pin). A name is a
lowercase word, possibly with dashes, and is never reused for something else.

The rule for a control plane: use a verb or behaviour added after this line existed only when the
node lists it. An agent that sends no `caps` line is older than the line, so it has the verbs of
the table above that it already had, and nothing newer. That is how a new control plane keeps
working with nodes that have not been upgraded, and how a new agent can change behaviour without
surprising an old control plane.

`AGENT|config|yes` and `AGENT|self_update|yes` say whether the node's owner has switched that
verb on in `agent.conf` (`allow_config`, `allow_self_update`, both `no` by default). `ca doctor`
lists the nodes where either is on, so the posture of a fleet is one command. An agent older than
the `caps` line does not report `config`, so `ca node upgrade` it to see the whole picture.

## The revocation list

`crl` takes the list of revoked certificates the CA makes ([the ledger](ledger.md#the-revocation-list)),
in the standard X.509 format, for the services of the node to read from `/etc/certs/ca.crl`. A service
that reads a bad list refuses every client, so the agent keeps the list it has unless all of this holds:

- the list is signed by a CA certificate that is in the node's trust bundle, or came with the list and
  chains to it. On a node with a root pin, the bundle has to chain to the pinned root
- that certificate allows signing a list (`cRLSign`, when it has a `keyUsage`)
- the list is valid now: not dated in the future, and not past its end
- its number is not lower than the one of the list of the same CA that is here, staged or live, and the
  same number is the same list. An older list would let a revoked certificate in again

Several lists can come in one request, one for each CA, because a service may want one for every CA in a
chain. `crl_number` then has their numbers with commas between them, and `crl_until` the first end. Only
the lists are written: a certificate in that file would be trusted by the service that reads it.

The list goes live with the next `activate`, like the trust bundle, and a failed one puts the previous
list back.

## The root pin

`/etc/ca-agent/root.pin` names the root key or keys this node accepts a trust bundle under. It is
root-owned text, one pin per line: `sha256:` and 64 hex digits, the SHA-256 of the root's public
key, and `#` starts a comment. You can check a pin by hand:

```sh
openssl x509 -in /etc/certs/root_ca.crt -pubkey -noout | openssl pkey -pubin -outform DER | openssl dgst -sha256
```

Without a pin, the node takes any CA bundle, so a control plane that has been taken over could
send a root of its own, and the node's services would trust what that root signs for as long as
the node lives. With a pin, `trust` takes a bundle only if it holds a self-signed root with a
pinned key and every other certificate in it is signed by that root, directly or through other
certificates of the bundle. A bundle that adds a second, unrelated root is refused. A refused
bundle changes nothing: the node keeps the trust it has.

**Where the pin comes from.** The installer writes it, never the control plane's requests.
`ca node add` passes the CA's root, so a new node is pinned when it is enrolled, with nothing to
trust on first use. A node that has an agent but no pin pins the root already in `root_ca.crt`
the first time an agent with this feature is installed on it (`ca node upgrade`, or `sudo bash
agent.sh` from `ca node bundle`). That pins whatever the node trusted at that moment, so a node
that was handed a hostile root before cannot be detected this way. An upgrade never changes a pin
that is there. Enrolling the node again with `ca node add` replaces it, because a person has just
let that CA in.

**A pin the agent cannot use.** If the file is there but a line is not a pin, it holds no pin, is
not a plain file, is not owned by root, or can be written by anyone else, `trust` is refused until
it is fixed, and `hello` says `AGENT|root_pin|invalid`. Waving the bundle through would turn the
pin off.

**Intermediates, and a new root.** A new intermediate under the pinned root chains, so rotating
the intermediate needs nothing on the nodes. A new root arrives as a certificate for its key
signed by the pinned root (a cross certificate): a bundle with the old root, that certificate and
the new intermediate is accepted. A new self-signed root is not, until its pin is on the node.

**Replacing the pin.** After the CA was rebuilt on purpose with a new root, `ca doctor` warns that
the nodes pin a different root, and a trust push is refused. On the control plane,
`ca trust show --pin` prints the lines; on each node, as root, put them in
`/etc/ca-agent/root.pin`, then run `ca trust push`. There is deliberately no request that does
this: anything the control plane can ask for, a taken control plane can ask for.

## What runs as root

The agent itself runs as the unprivileged cert user. The only thing it can run as root is
`ca-agent-priv`, with fixed verbs:

```
validate <service> <template>        the template's 'validate' command
reload   <service> <template>        the template's 'reload' command
own      <service> <template> <id>…  chown the key to the template's owner/group
config-install <service> <template> <name> <staged-file>   into the template's include_dir
config-restore <service> <template> <name>                 undo the last config-install
self-update <bundle>
```

The **commands come from template files on the node**, `/etc/ca-agent/services/<service>.conf`
first, then the shipped `<template>.conf`. Templates that are not owned by root, or are
writable by group/others, are ignored. The control plane chooses *which* service; it can
never say *what* runs. A compromised control plane can therefore issue certificates and
reload the services you registered, and nothing else, on the nodes.

## Enrollment

1. `node/install.sh` on the node creates the cert user and `/etc/certs`, and opens a
   **bootstrap window**: a second, temporary sshd on port 2222 (its own config under
   `/run/ca-bootstrap`; the node's own sshd, its config and its ports are never touched) for
   one random user with a random password, closed automatically after 15 minutes. On a node that
   already has the agent, `sudo /usr/local/lib/ca-agent/ca-agent bootstrap` opens the same window.
2. `ca node add <name> --ip … --port 2222 --user bootstrap-… [--pass-file …]` connects,
   shows the host key fingerprint for you to confirm (or checks `--host-key-fp`) and pins
   it *before* sending the password (the window's sshd uses the node's own host keys, so one
   pin covers both). It then generates the node's ed25519 key on the control plane, installs
   the agent and the forced-command key, and closes the window.
3. From then on only the agent is reachable with that key.

**The cert user's ssh files.** The agent installer makes the cert user's home, `~/.ssh` and
`authorized_keys` owned by root (`hello` says `AGENT|ssh_files|root`), the first time it runs on
a node and at every upgrade. Without that, code running as the cert user (through a bug in the
agent, say) could add a key with no forced command and keep a shell on the node after the bug is
fixed. sshd reads the file as the cert user and refuses files others can write, so the installer
sets modes 0755, 0755 and 0644, then checks, as the cert user, that it can still enter the home
and read the file. If that check, or the change itself, fails, the old owners and modes are put
back and the installer says so: a lockout would need a visit to the console. Only an account the
installer made is touched: if the home holds anything beyond what `useradd` puts there, or
`~/.ssh` holds anything but `authorized_keys`, the files stay as they are and `ca doctor` notes it.
Running the node installer again on such a node is fine: it leaves the root-owned files alone.

**Versions.** The agent's version is the release it came with, followed by a hash of
everything in the bundle, e.g. `2.5.1+3fa2c1d9`. A node is "outdated" when that differs from what
this control plane carries: after an upgrade of `ca`, or when a service template override has not
reached the node. That is a note, not a fault: an older agent goes on working.
`ca node upgrade` pushes it where `allow_self_update = yes`; elsewhere,
`ca node bundle > agent.sh`, copy it over and run `sudo bash agent.sh` on the node (keys and
configuration stay), then `ca node upgrade <node>` records the new version.

`ca node upgrade` moves nodes enrolled before the agent existed (v0.1–0.4, broad sudo
rules) onto it and retires the old sudoers files.
