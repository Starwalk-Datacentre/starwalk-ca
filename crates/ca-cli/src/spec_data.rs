// The command table: every command's words, flags, help text and examples, and the overview.
// Edit it by hand when a command or flag changes; completions are written from it.

use crate::spec::{CommandSpec, Kind, OptSpec};

pub(crate) static COMMANDS: &[CommandSpec] = &[
    CommandSpec {
        path: "audit",
        desc: "Show the audit log: who ran which changing command, and the result.",
        globals: "json",
        args: &[],
        opts: &[
            OptSpec { flag: "--tail", kind: Kind::Int, required: false, var: "TAIL", help: "Last N entries", default: "30" },
            OptSpec { flag: "--since", kind: Kind::Str, required: false, var: "SINCE", help: "Only entries at or after this time (e.g. 2026-11-16 or 2026-11-16T08:00:00Z)", default: "" },
            OptSpec { flag: "--verb", kind: Kind::Str, required: false, var: "VERB", help: "Only this verb (e.g. 'renew', 'node add')", default: "" },
            OptSpec { flag: "--user", kind: Kind::Str, required: false, var: "USER_F", help: "Only this user", default: "" },
            OptSpec { flag: "--failed", kind: Kind::Bool, required: false, var: "FAILED", help: "Only commands that failed", default: "false" },
            OptSpec { flag: "--all", kind: Kind::Bool, required: false, var: "ALLF", help: "Include the rotated files (audit.jsonl.1 …)", default: "false" },
        ],
        examples: &[
            "ca audit --tail 10",
            "ca audit --verb 'node add' --since 2026-11-01 --json",
        ],
    },
    CommandSpec {
        path: "backup",
        desc: "Write an encrypted, portable backup of the whole CA (run as root).",
        globals: "json",
        args: &[],
        opts: &[
            OptSpec { flag: "--output", kind: Kind::Str, required: true, var: "OUTPUT", help: "Archive to write ('-' for stdout)", default: "" },
            OptSpec { flag: "--passphrase-file", kind: Kind::Str, required: false, var: "PASS_FILE", help: "File with the backup passphrase (otherwise prompted twice)", default: "" },
            OptSpec { flag: "--format", kind: Kind::Str, required: false, var: "FORMAT", help: "v2 (the default: authenticated, AES-256-GCM) or legacy (what 1.2.x reads, for a rollback)", default: "v2" },
        ],
        examples: &[
            "sudo ca backup --output /root/ca-{yyyymmdd}.cabackup",
            "sudo ca backup --output - --passphrase-file /root/backup.pass | ssh vault 'cat > ca.cabackup'",
        ],
    },
    CommandSpec {
        path: "cert add",
        desc: "Add a cert for a service; 'ca renew --cert <id>' issues and activates it.",
        globals: "json dry-run",
        args: &["ID", ],
        opts: &[
            OptSpec { flag: "--id", kind: Kind::Name, required: true, var: "ID", help: "Cert id; also the file name on the node (<id>.crt / <id>.key)", default: "" },
            OptSpec { flag: "--node", kind: Kind::Name, required: true, var: "NODE", help: "Node the cert is installed on", default: "" },
            OptSpec { flag: "--service", kind: Kind::Name, required: true, var: "SERVICE", help: "Service on that node that uses it", default: "" },
            OptSpec { flag: "--type", kind: Kind::Str, required: true, var: "TYPE", help: "server | client | both", default: "" },
            OptSpec { flag: "--san", kind: Kind::List, required: false, var: "SANS", help: "Subject alternative name — IP or hostname (repeatable; default: the CN)", default: "" },
            OptSpec { flag: "--cn", kind: Kind::Host, required: false, var: "CN", help: "Common name (default: first hostname SAN, else the id)", default: "" },
            OptSpec { flag: "--profile", kind: Kind::Name, required: false, var: "PROFILE", help: "Cert profile", default: "default" },
            OptSpec { flag: "--peer", kind: Kind::List, required: false, var: "PEERS", help: "Node that verifies this cert (informational, repeatable)", default: "" },
            OptSpec { flag: "--group", kind: Kind::Name, required: false, var: "GROUP", help: "Rolling group: members on different nodes renew one node at a time; the first failure halts the rest", default: "" },
        ],
        examples: &[
            "ca cert add grafana --node app-01 --service nginx --type server --san grafana.internal --san 192.168.1.50",
        ],
    },
    CommandSpec {
        path: "cert disable",
        desc: "Skip a cert in renewals without deleting it (for a route cert: the whole route).",
        globals: "json dry-run",
        args: &["ID", ],
        opts: &[
            OptSpec { flag: "--id", kind: Kind::Name, required: true, var: "ID", help: "Cert id", default: "" },
        ],
        examples: &[
        ],
    },
    CommandSpec {
        path: "cert enable",
        desc: "Include a cert in renewals again (for a route cert: the whole route).",
        globals: "json dry-run",
        args: &["ID", ],
        opts: &[
            OptSpec { flag: "--id", kind: Kind::Name, required: true, var: "ID", help: "Cert id", default: "" },
        ],
        examples: &[
        ],
    },
    CommandSpec {
        path: "cert ls",
        desc: "List all certs (standalone and route), with their last renewal.",
        globals: "json",
        args: &[],
        opts: &[
            OptSpec { flag: "--node", kind: Kind::Name, required: false, var: "NODE", help: "Only this node", default: "" },
            OptSpec { flag: "--service", kind: Kind::Name, required: false, var: "SERVICE", help: "Only this service", default: "" },
            OptSpec { flag: "--output", kind: Kind::Str, required: false, var: "OUTPUT_MODE", help: "-o: wide (every column, exact times) or name (one name per line)", default: "" },
            OptSpec { flag: "--no-headers", kind: Kind::Bool, required: false, var: "NO_HEADERS", help: "Print the rows only", default: "false" },
        ],
        examples: &[
        ],
    },
    CommandSpec {
        path: "crl build",
        desc: "Make the certificate revocation list now (ca renew keeps it current by itself).",
        globals: "json",
        args: &[],
        opts: &[
            OptSpec { flag: "--root-key", kind: Kind::Str, required: false, var: "ROOT_KEY", help: "Also make the root's own list, valid for a year, with the key file that ca pki root export wrote", default: "" },
        ],
        examples: &[
            "sudo ca crl build",
            "sudo ca crl build --root-key /mnt/usb/root_ca_key.enc",
        ],
    },
    CommandSpec {
        path: "crl show",
        desc: "Show the certificate revocation list: its number, dates and the revoked serials.",
        globals: "json",
        args: &[],
        opts: &[
        ],
        examples: &[
            "ca crl show",
        ],
    },
    CommandSpec {
        path: "cert revoke",
        desc: "Replace a cert now with a new key (and record the old serial), or --remove it entirely.",
        globals: "json dry-run yes",
        args: &["ID", ],
        opts: &[
            OptSpec { flag: "--id", kind: Kind::Name, required: true, var: "ID", help: "Cert id", default: "" },
            OptSpec { flag: "--reason", kind: Kind::Str, required: false, var: "REASON", help: "Why (kept in the record and the audit log)", default: "" },
            OptSpec { flag: "--serial", kind: Kind::Str, required: false, var: "SERIAL", help: "Revoke only this serial of the cert (default: every certificate of it that has not expired)", default: "" },
            OptSpec { flag: "--remove", kind: Kind::Bool, required: false, var: "REMOVE", help: "Also delete it from the node and the registry (standalone certs only)", default: "false" },
        ],
        examples: &[
            "ca cert revoke grafana --reason 'key copied to a laptop'",
            "ca cert revoke old-api --remove --yes",
        ],
    },
    CommandSpec {
        path: "export key",
        desc: "Show the public key this host signs exports with, to hand to whoever reads them. It is made the first time.",
        globals: "json",
        args: &[],
        opts: &[
        ],
        examples: &[
            "ca export key",
        ],
    },
    CommandSpec {
        path: "export snapshot",
        desc: "Write the state of this CA as a signed file for one reader, in a folder of its own.",
        globals: "json",
        args: &["READER", ],
        opts: &[
            OptSpec { flag: "--reader", kind: Kind::Name, required: true, var: "READER", help: "A name for who reads it. A new name makes a new reader, with an id and a count of its own", default: "" },
            OptSpec { flag: "--out", kind: Kind::Str, required: true, var: "OUT", help: "Where to write: the file goes to <out>/<reader id>/<number>.json, with its signature beside it", default: "" },
            OptSpec { flag: "--all", kind: Kind::Bool, required: false, var: "ALL", help: "Show this reader every node, route and certificate and the ledger, not only the CA. Fixed once the reader is made", default: "false" },
            OptSpec { flag: "--restart", kind: Kind::Bool, required: false, var: "RESTART", help: "Start this reader over: a new id, number 1, and with --all the ledger from its first line", default: "false" },
        ],
        examples: &[
            "sudo ca export snapshot auditor --out /srv/ca-exports --all",
        ],
    },
    CommandSpec {
        path: "export verify",
        desc: "Check the files of an export: who signed them, that none was changed, and in a folder that none is missing. Works on any machine.",
        globals: "json",
        args: &["FILE", ],
        opts: &[
            OptSpec { flag: "--file", kind: Kind::Str, required: true, var: "FILE", help: "A file, or the folder of a reader", default: "" },
            OptSpec { flag: "--key", kind: Kind::Str, required: true, var: "KEY", help: "What 'ca export key' prints on the CA: the ssh-ed25519 line or the SHA256 fingerprint, or a file that starts with one", default: "" },
        ],
        examples: &[
            "ca export verify /srv/ca-exports/0f3c... --key SHA256:...",
        ],
    },
    CommandSpec {
        path: "link add",
        desc: "Pair this CA with a platform that shows it. Asks for the pairing string the platform made, and shows the fingerprint to compare there.",
        globals: "json",
        args: &["NAME", ],
        opts: &[
            OptSpec { flag: "--name", kind: Kind::Name, required: true, var: "NAME", help: "What you call the platform on this host", default: "" },
            OptSpec { flag: "--own", kind: Kind::Bool, required: false, var: "OWN", help: "Show it the CA alone: its certificates, health and revocation lists", default: "false" },
            OptSpec { flag: "--all", kind: Kind::Bool, required: false, var: "ALL", help: "Show it every node, route and certificate too, with addresses, and the ledger", default: "false" },
        ],
        examples: &[
            "sudo ca link add dashboard",
        ],
    },
    CommandSpec {
        path: "link rm",
        desc: "Stop sending to a platform, and delete the keys of the link. The platform keeps what it has.",
        globals: "json yes",
        args: &["NAME", ],
        opts: &[
            OptSpec { flag: "--name", kind: Kind::Name, required: true, var: "NAME", help: "The platform, as ca link status shows it", default: "" },
        ],
        examples: &[
            "sudo ca link rm dashboard",
        ],
    },
    CommandSpec {
        path: "link run",
        desc: "The timer's job: makes a snapshot if something changed or the last one is an hour old, and sends it.",
        globals: "",
        args: &[],
        opts: &[
        ],
        examples: &[
        ],
    },
    CommandSpec {
        path: "link send",
        desc: "Send the state of this CA to the paired platforms now: first what still waits, then a new snapshot.",
        globals: "json",
        args: &["NAME", ],
        opts: &[
            OptSpec { flag: "--name", kind: Kind::Name, required: false, var: "NAME", help: "Only this platform", default: "" },
        ],
        examples: &[
            "sudo ca link send",
        ],
    },
    CommandSpec {
        path: "link status",
        desc: "Show the platforms this CA is paired with: what each has, when it was sent, and what is in the way.",
        globals: "json",
        args: &[],
        opts: &[
        ],
        examples: &[
            "ca link status",
            "ca link status --json",
        ],
    },
    CommandSpec {
        path: "ledger show",
        desc: "Show the record of every signature and revocation: its head, its counts, and whether it is fit to sign with.",
        globals: "json",
        args: &[],
        opts: &[
        ],
        examples: &[
            "ca ledger show",
            "ca ledger show --json",
        ],
    },
    CommandSpec {
        path: "ledger compact",
        desc: "Move what no longer matters out of the ledger's active file, so one sync stays small. Nothing is deleted: the lines go to the archive, untouched.",
        globals: "json dry-run",
        args: &[],
        opts: &[
            OptSpec { flag: "--force", kind: Kind::Bool, required: false, var: "FORCE", help: "Compact even when little has expired", default: "false" },
        ],
        examples: &[
            "ca ledger compact",
        ],
    },
    CommandSpec {
        path: "ledger salvage",
        desc: "Write the certificates and revocations a kept ledger holds and this one lacks, as seeded records (revocations first).",
        globals: "json dry-run yes",
        args: &[],
        opts: &[
            OptSpec { flag: "--file", kind: Kind::Str, required: false, var: "FILE", help: "The ledger to read (default: the newest kept from an earlier role, ledger-archive/replaced-*)", default: "" },
        ],
        examples: &[
            "sudo ca ledger salvage",
        ],
    },
    CommandSpec {
        path: "ledger accept-loss",
        desc: "The way out of a ledger that stopped signing (damaged, shortened, missing or forked): keep the old file, start a new chain.",
        globals: "json dry-run yes",
        args: &[],
        opts: &[
            OptSpec { flag: "--force", kind: Kind::Bool, required: false, var: "FORCE", help: "Also when the ledger is not damaged (it is kept, and a new chain starts)", default: "false" },
        ],
        examples: &[
            "sudo ca ledger accept-loss",
        ],
    },
    CommandSpec {
        path: "cert rm",
        desc: "Remove a standalone cert. Files already on the node stay until removed by hand.",
        globals: "json dry-run yes",
        args: &["ID", ],
        opts: &[
            OptSpec { flag: "--id", kind: Kind::Name, required: true, var: "ID", help: "Cert id", default: "" },
        ],
        examples: &[
        ],
    },
    CommandSpec {
        path: "cert show",
        desc: "Show a cert: definition, profile, last renewal and the issued certificate.",
        globals: "json",
        args: &["ID", ],
        opts: &[
            OptSpec { flag: "--id", kind: Kind::Name, required: true, var: "ID", help: "Cert id", default: "" },
        ],
        examples: &[
        ],
    },
    CommandSpec {
        path: "completion",
        desc: "Print the shell completion script for bash, zsh or fish.",
        globals: "",
        args: &["SHELL_NAME", ],
        opts: &[
        ],
        examples: &[
            "source <(ca completion bash)",
            "ca completion zsh > \"${fpath[1]}/_ca\"",
            "ca completion fish | source",
        ],
    },
    CommandSpec {
        path: "doctor",
        desc: "Check tools, config, PKI, registry, nodes, scheduling and notifications.",
        globals: "json",
        args: &[],
        opts: &[
            OptSpec { flag: "--offline", kind: Kind::Bool, required: false, var: "OFFLINE", help: "Do not contact the nodes", default: "false" },
            OptSpec { flag: "--strict", kind: Kind::Bool, required: false, var: "STRICT", help: "Exit 1 on warnings too", default: "false" },
            OptSpec { flag: "--all", kind: Kind::Bool, required: false, var: "ALL", help: "Also list the checks that passed", default: "false" },
        ],
        examples: &[
            "ca doctor",
            "ca doctor --all",
            "ca doctor --offline --json | jq '.checks[] | select(.status != \"ok\")'",
        ],
    },
    CommandSpec {
        path: "ha adopt",
        desc: "(internal) Become a standby: seal the passphrase, install the primary's forced-command key.",
        globals: "",
        args: &[],
        opts: &[
            OptSpec { flag: "--pubkey", kind: Kind::Str, required: false, var: "PUBKEY", help: "The primary's HA public key", default: "" },
            OptSpec { flag: "--primary-addr", kind: Kind::Host, required: false, var: "PADDR", help: "The primary's address", default: "" },
            OptSpec { flag: "--primary-port", kind: Kind::Port, required: false, var: "PPORT", help: "The primary's ssh port", default: "22" },
            OptSpec { flag: "--force", kind: Kind::Bool, required: false, var: "FORCE", help: "Overwrite an existing CA (backed up first)", default: "false" },
        ],
        examples: &[
        ],
    },
    CommandSpec {
        path: "ha check",
        desc: "Standby: alert if the primary has gone quiet; promote only with HA_AUTO_PROMOTE=true.",
        globals: "",
        args: &[],
        opts: &[
        ],
        examples: &[
        ],
    },
    CommandSpec {
        path: "ha promote",
        desc: "Take over as primary: raise the epoch, take the role, fence the old primary at the nodes.",
        globals: "json yes",
        args: &[],
        opts: &[
            OptSpec { flag: "--force", kind: Kind::Bool, required: false, var: "FORCE", help: "Promote even though the primary seems alive (two control planes at once!)", default: "false" },
        ],
        examples: &[
            "sudo ca ha promote",
        ],
    },
    CommandSpec {
        path: "ha run",
        desc: "The timer's job: a primary syncs, a standby checks, anything else does nothing.",
        globals: "",
        args: &[],
        opts: &[
        ],
        examples: &[
        ],
    },
    CommandSpec {
        path: "ha standby add",
        desc: "Enroll a standby control plane that receives everything and can take over.",
        globals: "json dry-run yes",
        args: &[],
        opts: &[
            OptSpec { flag: "--host", kind: Kind::Host, required: true, var: "HOST", help: "The standby (the same ca release must be installed there; no 'ca init')", default: "" },
            OptSpec { flag: "--port", kind: Kind::Port, required: false, var: "PORT", help: "SSH port of the standby", default: "22" },
            OptSpec { flag: "--user", kind: Kind::User, required: false, var: "BUSER", help: "Account for the one-time bootstrap login (needs root rights)", default: "root" },
            OptSpec { flag: "--pass-file", kind: Kind::Str, required: false, var: "PASS_FILE", help: "File with that account's password (or SSHPASS, or a prompt)", default: "" },
            OptSpec { flag: "--identity", kind: Kind::Str, required: false, var: "IDENTITY", help: "Private key for the bootstrap login instead of a password", default: "" },
            OptSpec { flag: "--host-key-fp", kind: Kind::Str, required: false, var: "HOST_FP", help: "Expected host key fingerprint (SHA256:...) — skips the prompt", default: "" },
            OptSpec { flag: "--primary-addr", kind: Kind::Host, required: false, var: "PRIMARY_ADDR", help: "Address of THIS host as the standby should reach it (default: first local address)", default: "" },
            OptSpec { flag: "--primary-port", kind: Kind::Port, required: false, var: "PRIMARY_PORT", help: "SSH port of this host", default: "22" },
            OptSpec { flag: "--force", kind: Kind::Bool, required: false, var: "FORCE", help: "The standby already holds a CA: back it up and overwrite it", default: "false" },
        ],
        examples: &[
            "sudo ca ha standby add --host ca2.example.com --identity /root/.ssh/id_ed25519",
        ],
    },
    CommandSpec {
        path: "ha standby rm",
        desc: "Release the standby: it is fenced, its timers stop and its CA keys and passphrase are shredded.",
        globals: "json yes",
        args: &[],
        opts: &[
        ],
        examples: &[
        ],
    },
    CommandSpec {
        path: "ha standby leave",
        desc: "On a standby, give up the CA keys and leave (for when the primary could not release it).",
        globals: "json yes",
        args: &[],
        opts: &[
            OptSpec { flag: "--force", kind: Kind::Bool, required: false, var: "FORCE", help: "Also when ha/role.json cannot be read (only if this host is a standby copy)", default: "false" },
        ],
        examples: &[
            "sudo ca ha standby leave",
        ],
    },
    CommandSpec {
        path: "ha status",
        desc: "Role, epoch, and how the primary and standby are doing.",
        globals: "json",
        args: &[],
        opts: &[
            OptSpec { flag: "--live", kind: Kind::Bool, required: false, var: "LIVE", help: "Ask the standby now (primary only)", default: "false" },
        ],
        examples: &[
        ],
    },
    CommandSpec {
        path: "ha sync",
        desc: "Push the state to the standby now (primary only).",
        globals: "",
        args: &[],
        opts: &[
            OptSpec { flag: "--force", kind: Kind::Bool, required: false, var: "FORCE", help: "Send the whole payload even if nothing changed", default: "false" },
        ],
        examples: &[
        ],
    },
    CommandSpec {
        path: "init",
        desc: "Create the certificate authority (once, as root). Asks for what is missing on a terminal; with --name (or --answers) and --passphrase-file it runs unattended.",
        globals: "json yes",
        args: &[],
        opts: &[
            OptSpec { flag: "--name", kind: Kind::Str, required: false, var: "NAME", help: "CA / datacenter name shown in every certificate (asked for on a terminal; required without one, here or in --answers)", default: "" },
            OptSpec { flag: "--answers", kind: Kind::Str, required: false, var: "ANSWERS", help: "File with the answers: 'key = value' lines named like the flags (flags win)", default: "" },
            OptSpec { flag: "--dns", kind: Kind::Host, required: false, var: "DNS", help: "CA hostname (default: ca.<host domain> or ca.internal)", default: "" },
            OptSpec { flag: "--provisioner", kind: Kind::Str, required: false, var: "PROVISIONER", help: "Admin contact e-mail (default: admin@<dns>)", default: "" },
            OptSpec { flag: "--passphrase-file", kind: Kind::Str, required: false, var: "PASS_FILE", help: "File with the CA key passphrase (otherwise prompted twice)", default: "" },
            OptSpec { flag: "--passphrase-store", kind: Kind::Str, required: false, var: "PASS_STORE", help: "auto | systemd-creds | file", default: "auto" },
            OptSpec { flag: "--renew-at", kind: Kind::Str, required: false, var: "RENEW_AT", help: "(deprecated, ignored) the timer runs every 15 minutes and renews what is due", default: "" },
            OptSpec { flag: "--keep-plaintext-root", kind: Kind::Bool, required: false, var: "KEEP_ROOT", help: "Keep step's plaintext root key (not recommended)", default: "false" },
            OptSpec { flag: "--no-timer", kind: Kind::Bool, required: false, var: "NO_TIMER", help: "Do not enable ca-renew.timer", default: "false" },
        ],
        examples: &[
            "sudo ca init --name 'Starwalk Datacentre'",
            "sudo ca init --name 'Lab CA' --dns ca.lab.internal --passphrase-file /root/ca.pass --yes",
            "sudo ca init --answers /root/ca-init.conf --yes",
        ],
    },
    CommandSpec {
        path: "list",
        desc: "Overview of enrolled nodes, mTLS routes and certs (no network).",
        globals: "json",
        args: &[],
        opts: &[
        ],
        examples: &[
        ],
    },
    CommandSpec {
        path: "metrics",
        desc: "Print Prometheus metrics (cert expiry, renewals, node health).",
        globals: "",
        args: &[],
        opts: &[
            OptSpec { flag: "--write", kind: Kind::Bool, required: false, var: "WRITE", help: "Write CA_METRICS_FILE (for a job of yours that pushes it out) instead of printing", default: "false" },
        ],
        examples: &[
            "ca metrics | grep expiry",
        ],
    },
    CommandSpec {
        path: "migrate",
        desc: "Move a v0.1/0.2 install into the FHS layout (--layout), or upgrade the registry schema (--registry).",
        globals: "json dry-run yes",
        args: &[],
        opts: &[
            OptSpec { flag: "--layout", kind: Kind::Bool, required: false, var: "LAYOUT", help: "Move /opt/ca into /etc/ca + /var/lib/ca and switch cron to ca-renew.timer", default: "false" },
            OptSpec { flag: "--registry", kind: Kind::Bool, required: false, var: "REG", help: "Upgrade the registry to schema 2 (backup kept)", default: "false" },
        ],
        examples: &[
            "sudo ca migrate --layout --dry-run",
            "sudo ca migrate --layout --yes",
            "sudo ca migrate --registry --dry-run",
        ],
    },
    CommandSpec {
        path: "node add",
        desc: "Enroll a node through the bootstrap window opened by the node installer.",
        globals: "json dry-run yes",
        args: &["NAME", ],
        opts: &[
            OptSpec { flag: "--name", kind: Kind::Name, required: true, var: "NAME", help: "Friendly name for the node (e.g. grafana-01)", default: "" },
            OptSpec { flag: "--ip", kind: Kind::Host, required: true, var: "IP", help: "IP address or hostname of the node", default: "" },
            OptSpec { flag: "--port", kind: Kind::Port, required: true, var: "PORT", help: "Bootstrap SSH port printed by the node installer", default: "" },
            OptSpec { flag: "--user", kind: Kind::User, required: true, var: "BUSER", help: "Bootstrap username printed by the node installer", default: "" },
            OptSpec { flag: "--pass-file", kind: Kind::Str, required: false, var: "PASS_FILE", help: "File containing the bootstrap password", default: "" },
            OptSpec { flag: "--ssh-port", kind: Kind::Port, required: false, var: "SSH_PORT", help: "Regular SSH port after bootstrap", default: "22" },
            OptSpec { flag: "--host-key-fp", kind: Kind::Str, required: false, var: "HOST_FP", help: "Expected host key fingerprint (SHA256:...) — skips the prompt", default: "" },
            OptSpec { flag: "--cert-user", kind: Kind::User, required: false, var: "CERT_USER", help: "Account the CA logs in as after enrollment", default: "cert" },
            OptSpec { flag: "--pass", kind: Kind::Str, required: false, var: "BPASS", help: "Bootstrap password (deprecated: visible in ps and shell history)", default: "" },
        ],
        examples: &[
            "ca node add web-01 --ip 10.0.0.5 --port 2222 --user bootstrap-1a2b3c4d --pass-file ./pw",
            "SSHPASS='...' ca node add web-01 --ip 10.0.0.5 --port 2222 --user bootstrap-1a2b3c4d --yes",
        ],
    },
    CommandSpec {
        path: "node bundle",
        desc: "Print the node agent as a self-installing script (for nodes that refuse self-update).",
        globals: "",
        args: &[],
        opts: &[
        ],
        examples: &[
            "ca node bundle > agent.sh && scp agent.sh web-01: && ssh web-01 sudo bash agent.sh",
        ],
    },
    CommandSpec {
        path: "node ls",
        desc: "List enrolled nodes.",
        globals: "json",
        args: &[],
        opts: &[
            OptSpec { flag: "--output", kind: Kind::Str, required: false, var: "OUTPUT_MODE", help: "-o: wide (every column, exact times) or name (one name per line)", default: "" },
            OptSpec { flag: "--no-headers", kind: Kind::Bool, required: false, var: "NO_HEADERS", help: "Print the rows only", default: "false" },
        ],
        examples: &[
        ],
    },
    CommandSpec {
        path: "node pin",
        desc: "Pin a node's SSH host key, or re-pin after a legitimate rebuild.",
        globals: "json yes",
        args: &["NAME", ],
        opts: &[
            OptSpec { flag: "--name", kind: Kind::Name, required: false, var: "NAME", help: "Node name", default: "" },
            OptSpec { flag: "--all", kind: Kind::Bool, required: false, var: "ALL", help: "Pin every node that is not pinned yet", default: "false" },
            OptSpec { flag: "--reset", kind: Kind::Bool, required: false, var: "RESET", help: "Forget the current pin first (after a verified rebuild)", default: "false" },
            OptSpec { flag: "--host-key-fp", kind: Kind::Str, required: false, var: "HOST_FP", help: "Expected fingerprint (SHA256:...) — skips the prompt", default: "" },
        ],
        examples: &[
            "ca node pin web-01 --reset --host-key-fp SHA256:AbC...",
            "ca node pin --all --yes      # trust-on-first-use for every unpinned node",
        ],
    },
    CommandSpec {
        path: "node rm",
        desc: "Remove a node from the registry. The node itself is not touched.",
        globals: "json dry-run yes",
        args: &["NAME", ],
        opts: &[
            OptSpec { flag: "--name", kind: Kind::Name, required: true, var: "NAME", help: "Node to remove", default: "" },
            OptSpec { flag: "--purge", kind: Kind::Bool, required: false, var: "PURGE", help: "Also shred the node's SSH keypair on this machine", default: "false" },
            OptSpec { flag: "--with-routes", kind: Kind::Bool, required: false, var: "WITH_ROUTES", help: "Also remove the routes and certs that use this node (otherwise refused)", default: "false" },
        ],
        examples: &[
            "ca node rm web-01 --purge --yes",
        ],
    },
    CommandSpec {
        path: "node set",
        desc: "Change a node's address or SSH port (after a renumbering or a new DHCP lease).",
        globals: "json dry-run yes",
        args: &["NAME", ],
        opts: &[
            OptSpec { flag: "--name", kind: Kind::Name, required: true, var: "NAME", help: "Node to change", default: "" },
            OptSpec { flag: "--ip", kind: Kind::Host, required: false, var: "IP", help: "Its new IP address or hostname", default: "" },
            OptSpec { flag: "--ssh-port", kind: Kind::Port, required: false, var: "SSH_PORT", help: "Its new SSH port", default: "" },
            OptSpec { flag: "--host-key-fp", kind: Kind::Str, required: false, var: "HOST_FP", help: "Accept this host key (SHA256:...) if the node presents a different one than pinned (verified rebuild)", default: "" },
        ],
        examples: &[
            "ca node set app-01 --ip 192.168.1.26",
            "ca node set web-01 --ssh-port 2222",
        ],
    },
    CommandSpec {
        path: "node show",
        desc: "Show a node: services, certs, routes and pinned host key.",
        globals: "json",
        args: &["NAME", ],
        opts: &[
            OptSpec { flag: "--name", kind: Kind::Name, required: true, var: "NAME", help: "Node name", default: "" },
        ],
        examples: &[
        ],
    },
    CommandSpec {
        path: "node upgrade",
        desc: "Install the node agent on legacy nodes (retiring their broad sudo rules), or update it.",
        globals: "json dry-run yes",
        args: &["NAME", ],
        opts: &[
            OptSpec { flag: "--name", kind: Kind::Name, required: false, var: "NAME", help: "Node to upgrade", default: "" },
            OptSpec { flag: "--all", kind: Kind::Bool, required: false, var: "ALL", help: "Every enrolled node", default: "false" },
        ],
        examples: &[
            "ca node upgrade app-01",
            "ca node upgrade --all --yes",
        ],
    },
    CommandSpec {
        path: "notify show",
        desc: "Show where notifications go.",
        globals: "json",
        args: &[],
        opts: &[
        ],
        examples: &[
        ],
    },
    CommandSpec {
        path: "notify test",
        desc: "Send a test message to every destination.",
        globals: "json",
        args: &[],
        opts: &[
            OptSpec { flag: "--event", kind: Kind::Str, required: false, var: "EVENT", help: "Event name to send (default: test)", default: "test" },
        ],
        examples: &[
        ],
    },
    CommandSpec {
        path: "pki root export",
        desc: "Copy the encrypted root key out of this host; --remove then deletes the local copy.",
        globals: "dry-run yes",
        args: &[],
        opts: &[
            OptSpec { flag: "--output", kind: Kind::Str, required: false, var: "OUTPUT", help: "Where to write the key (must not exist; put it on offline media)", default: "" },
            OptSpec { flag: "--remove", kind: Kind::Bool, required: false, var: "REMOVE", help: "Delete the root key from this host after a verified copy (needs the intermediate in use)", default: "false" },
        ],
        examples: &[
            "sudo ca pki root export --output /mnt/usb/root_ca_key.enc --remove",
        ],
    },
    CommandSpec {
        path: "pki status",
        desc: "Show which CA signs certs and what is still signed by the root.",
        globals: "json",
        args: &[],
        opts: &[
        ],
        examples: &[
        ],
    },
    CommandSpec {
        path: "pki use-intermediate",
        desc: "Sign certs with the intermediate CA from now on (or go back with --revert).",
        globals: "dry-run yes",
        args: &[],
        opts: &[
            OptSpec { flag: "--revert", kind: Kind::Bool, required: false, var: "REVERT", help: "Go back to signing with the root key", default: "false" },
            OptSpec { flag: "--cert", kind: Kind::Str, required: false, var: "CERT", help: "Intermediate certificate (default: step's, under the CA data dir)", default: "" },
            OptSpec { flag: "--key", kind: Kind::Str, required: false, var: "KEY", help: "Intermediate key (default: step's, under the CA data dir)", default: "" },
        ],
        examples: &[
            "sudo ca pki use-intermediate",
        ],
    },
    CommandSpec {
        path: "profile apply",
        desc: "Point certs or routes at a cert profile, and optionally re-issue them under it. Without a selector it only lists what would change.",
        globals: "json dry-run yes",
        args: &["NAME", ],
        opts: &[
            OptSpec { flag: "--profile", kind: Kind::Name, required: true, var: "NAME", help: "Profile to apply", default: "" },
            OptSpec { flag: "--cert", kind: Kind::List, required: false, var: "CERTS", help: "Standalone cert to re-point (repeatable)", default: "" },
            OptSpec { flag: "--route", kind: Kind::List, required: false, var: "ROUTES", help: "Route to re-point (both of its certs follow; repeatable)", default: "" },
            OptSpec { flag: "--all", kind: Kind::Bool, required: false, var: "ALL", help: "Re-point every cert and route", default: "false" },
            OptSpec { flag: "--renew", kind: Kind::Bool, required: false, var: "RENEW", help: "Also re-issue the re-pointed certs now (via ca renew)", default: "false" },
        ],
        examples: &[
            "ca profile apply long --all --dry-run",
            "ca profile apply long --all --renew",
            "ca profile apply mtls-short --cert api-gateway --renew",
        ],
    },
    CommandSpec {
        path: "profile ls",
        desc: "List cert profiles: lifetime, renewal window, key type, EKU. Local overrides are marked *.",
        globals: "json",
        args: &[],
        opts: &[
            OptSpec { flag: "--output", kind: Kind::Str, required: false, var: "OUTPUT_MODE", help: "-o: wide (every column, exact times) or name (one name per line)", default: "" },
            OptSpec { flag: "--no-headers", kind: Kind::Bool, required: false, var: "NO_HEADERS", help: "Print the rows only", default: "false" },
        ],
        examples: &[
        ],
    },
    CommandSpec {
        path: "profile new",
        desc: "Create a local cert profile, starting from another profile's values.",
        globals: "json dry-run yes",
        args: &["NAME", ],
        opts: &[
            OptSpec { flag: "--profile", kind: Kind::Name, required: true, var: "NAME", help: "Profile name (also the file name in the templates profiles dir)", default: "" },
            OptSpec { flag: "--from", kind: Kind::Name, required: true, var: "FROM", help: "Profile to copy the values from", default: "" },
            OptSpec { flag: "--lifetime", kind: Kind::Str, required: false, var: "LIFETIME", help: "Validity of each issued cert (e.g. 14d, 48h)", default: "" },
            OptSpec { flag: "--renew-before", kind: Kind::Str, required: false, var: "RENEW_BEFORE", help: "Renew once less than this is left (must be shorter than lifetime)", default: "" },
            OptSpec { flag: "--key-type", kind: Kind::Str, required: false, var: "KEY_TYPE", help: "ec-p256 | ec-p384 | rsa-2048 | rsa-3072 | rsa-4096 | ed25519", default: "" },
            OptSpec { flag: "--eku", kind: Kind::Str, required: false, var: "EKU", help: "server | client | both | auto", default: "" },
            OptSpec { flag: "--description", kind: Kind::Str, required: false, var: "DESCRIPTION", help: "One line describing the profile", default: "" },
            OptSpec { flag: "--san-patterns", kind: Kind::List, required: false, var: "SAN_PATTERNS", help: "Only these names may be signed (comma separated; repeatable)", default: "" },
            OptSpec { flag: "--clear-san-patterns", kind: Kind::Bool, required: false, var: "CLEAR_SAN", help: "Sign any name (drop the base's san_patterns)", default: "false" },
        ],
        examples: &[
            "ca profile new app-standard --from default --lifetime 14d --renew-before 48h --description '14-day certs'",
        ],
    },
    CommandSpec {
        path: "profile reset",
        desc: "Discard a local override and go back to the shipped profile's values.",
        globals: "json dry-run yes",
        args: &["NAME", ],
        opts: &[
            OptSpec { flag: "--profile", kind: Kind::Name, required: true, var: "NAME", help: "Profile name", default: "" },
        ],
        examples: &[
        ],
    },
    CommandSpec {
        path: "profile rm",
        desc: "Remove a local profile override; the shipped profile (if any) takes over again. Refused while certs or routes reference a profile that would then disappear.",
        globals: "json dry-run yes",
        args: &["NAME", ],
        opts: &[
            OptSpec { flag: "--profile", kind: Kind::Name, required: true, var: "NAME", help: "Profile name", default: "" },
        ],
        examples: &[
        ],
    },
    CommandSpec {
        path: "profile set",
        desc: "Change a cert profile's lifetime, renewal window, key type or EKU. Creates a local override when only the shipped profile exists.",
        globals: "json dry-run yes",
        args: &["NAME", ],
        opts: &[
            OptSpec { flag: "--profile", kind: Kind::Name, required: true, var: "NAME", help: "Profile name", default: "" },
            OptSpec { flag: "--lifetime", kind: Kind::Str, required: false, var: "LIFETIME", help: "Validity of each issued cert (e.g. 14d, 48h)", default: "" },
            OptSpec { flag: "--renew-before", kind: Kind::Str, required: false, var: "RENEW_BEFORE", help: "Renew once less than this is left (must be shorter than lifetime)", default: "" },
            OptSpec { flag: "--key-type", kind: Kind::Str, required: false, var: "KEY_TYPE", help: "ec-p256 | ec-p384 | rsa-2048 | rsa-3072 | rsa-4096 | ed25519", default: "" },
            OptSpec { flag: "--eku", kind: Kind::Str, required: false, var: "EKU", help: "server | client | both | auto", default: "" },
            OptSpec { flag: "--description", kind: Kind::Str, required: false, var: "DESCRIPTION", help: "One line describing the profile", default: "" },
            OptSpec { flag: "--san-patterns", kind: Kind::List, required: false, var: "SAN_PATTERNS", help: "Only these names may be signed (comma separated; repeatable)", default: "" },
            OptSpec { flag: "--clear-san-patterns", kind: Kind::Bool, required: false, var: "CLEAR_SAN", help: "Sign any name (drop the san_patterns)", default: "false" },
        ],
        examples: &[
            "ca profile set default --lifetime 14d --renew-before 48h",
        ],
    },
    CommandSpec {
        path: "profile show",
        desc: "Show one cert profile as the renewal engine reads it (parsed and validated).",
        globals: "json",
        args: &["NAME", ],
        opts: &[
            OptSpec { flag: "--profile", kind: Kind::Name, required: true, var: "NAME", help: "Profile name", default: "" },
        ],
        examples: &[
        ],
    },
    CommandSpec {
        path: "renew",
        desc: "Issue, push and activate certs, isolating failures per cert, service and node.",
        globals: "json dry-run",
        args: &[],
        opts: &[
            OptSpec { flag: "--due", kind: Kind::Bool, required: false, var: "DUE", help: "Only certs inside their renewal window or never issued (what the timer runs); combines with the selectors below", default: "false" },
            OptSpec { flag: "--cert", kind: Kind::Name, required: false, var: "CERT", help: "Renew one cert", default: "" },
            OptSpec { flag: "--route", kind: Kind::Name, required: false, var: "ROUTE", help: "Renew both certs of a route", default: "" },
            OptSpec { flag: "--node", kind: Kind::Name, required: false, var: "NODE", help: "Renew every cert on a node", default: "" },
            OptSpec { flag: "--service", kind: Kind::Name, required: false, var: "SERVICE", help: "Only certs of this service (with --node or --all)", default: "" },
            OptSpec { flag: "--domain", kind: Kind::Host, required: false, var: "DOMAIN", help: "Renew certs whose CN or SANs contain this name", default: "" },
            OptSpec { flag: "--all", kind: Kind::Bool, required: false, var: "ALL", help: "Renew every enabled cert, due or not", default: "false" },
            OptSpec { flag: "--parallel", kind: Kind::Int, required: false, var: "PARALLEL", help: "Nodes renewed at the same time (1-32)", default: "4" },
        ],
        examples: &[
            "ca renew --due                      # what the 15-minute timer runs",
            "ca renew --all --parallel 8",
            "ca renew --route web --dry-run",
            "ca renew --all --json | jq '.certs[] | select(.ok | not)'",
        ],
    },
    CommandSpec {
        path: "restore",
        desc: "Restore a CA from an encrypted 'ca backup' archive (run as root).",
        globals: "json yes",
        args: &[],
        opts: &[
            OptSpec { flag: "--input", kind: Kind::Str, required: true, var: "INPUT", help: "Archive to read ('-' for stdin)", default: "" },
            OptSpec { flag: "--passphrase-file", kind: Kind::Str, required: false, var: "PASS_FILE", help: "File with the backup passphrase (otherwise prompted)", default: "" },
            OptSpec { flag: "--verify-only", kind: Kind::Bool, required: false, var: "VERIFY_ONLY", help: "Decrypt and check the archive; change nothing", default: "false" },
            OptSpec { flag: "--force", kind: Kind::Bool, required: false, var: "FORCE", help: "Replace an existing CA (moved aside, not deleted)", default: "false" },
            OptSpec { flag: "--no-timer", kind: Kind::Bool, required: false, var: "NO_TIMER", help: "Do not enable ca-renew.timer", default: "false" },
        ],
        examples: &[
            "sudo ca restore --input /root/ca-20261115.cabackup --verify-only",
            "sudo ca restore --input /root/ca-20261115.cabackup",
        ],
    },
    CommandSpec {
        path: "route add",
        desc: "Register an mTLS route; 'ca renew --route <name>' issues its certs.",
        globals: "json dry-run",
        args: &["NAME", ],
        opts: &[
            OptSpec { flag: "--name", kind: Kind::Name, required: true, var: "NAME", help: "Short name for the route (e.g. entertainment)", default: "" },
            OptSpec { flag: "--domain", kind: Kind::Name, required: true, var: "DOMAIN", help: "Public domain or internal hostname", default: "" },
            OptSpec { flag: "--outreach", kind: Kind::List, required: true, var: "OUTREACH", help: "Outreach node (repeatable: a pool)", default: "" },
            OptSpec { flag: "--app", kind: Kind::List, required: true, var: "APP", help: "App node, optionally name:ip (repeatable: a pool)", default: "" },
            OptSpec { flag: "--app-ip", kind: Kind::Host, required: false, var: "APP_IP", help: "IP of the first app node when it differs from the node's own address", default: "" },
            OptSpec { flag: "--app-port", kind: Kind::Port, required: false, var: "APP_PORT", help: "Port the app listens on for mTLS", default: "8443" },
            OptSpec { flag: "--app-cert-name", kind: Kind::Name, required: false, var: "APP_CERT_NAME", help: "CN/SAN shared by the app certs; must match proxy_ssl_name (default: app_<name>)", default: "" },
            OptSpec { flag: "--service", kind: Kind::Name, required: false, var: "SERVICE", help: "Service on all nodes that terminates mTLS", default: "nginx" },
            OptSpec { flag: "--profile", kind: Kind::Name, required: false, var: "PROFILE", help: "Cert profile for all certs", default: "default" },
            OptSpec { flag: "--group", kind: Kind::Name, required: false, var: "GROUP", help: "Rolling group shared with other routes/certs: renewed one node at a time, halted at the first failure", default: "" },
            OptSpec { flag: "--check-revocation", kind: Kind::Bool, required: false, var: "CHECK_REVOCATION", help: "Both ends refuse a certificate the CA has revoked (its config names the revocation list)", default: "false" },
        ],
        examples: &[
            "ca route add entertainment --domain entertainment.example.com --outreach outreach-01 --app app-01 --app-ip 192.168.1.50",
            "ca route add web --domain web.example.com --outreach edge-1 --outreach edge-2 --app app-1 --app app-2:10.0.0.7",
        ],
    },
    CommandSpec {
        path: "route ls",
        desc: "List mTLS routes.",
        globals: "json",
        args: &[],
        opts: &[
            OptSpec { flag: "--output", kind: Kind::Str, required: false, var: "OUTPUT_MODE", help: "-o: wide (every column, exact times) or name (one name per line)", default: "" },
            OptSpec { flag: "--no-headers", kind: Kind::Bool, required: false, var: "NO_HEADERS", help: "Print the rows only", default: "false" },
        ],
        examples: &[
        ],
    },
    CommandSpec {
        path: "route member add",
        desc: "Add a node to a route's outreach or app pool.",
        globals: "json dry-run yes",
        args: &["NAME", ],
        opts: &[
            OptSpec { flag: "--name", kind: Kind::Name, required: true, var: "NAME", help: "Route name", default: "" },
            OptSpec { flag: "--outreach", kind: Kind::Str, required: false, var: "OUTREACH", help: "Outreach node", default: "" },
            OptSpec { flag: "--app", kind: Kind::Str, required: false, var: "APP", help: "App node, optionally name:ip", default: "" },
        ],
        examples: &[
        ],
    },
    CommandSpec {
        path: "route member rm",
        desc: "Take a node out of a route's pool (its certs stay on the node until removed by hand).",
        globals: "json dry-run yes",
        args: &["NAME", ],
        opts: &[
            OptSpec { flag: "--name", kind: Kind::Name, required: true, var: "NAME", help: "Route name", default: "" },
            OptSpec { flag: "--outreach", kind: Kind::Str, required: false, var: "OUTREACH", help: "Outreach node", default: "" },
            OptSpec { flag: "--app", kind: Kind::Str, required: false, var: "APP", help: "App node", default: "" },
        ],
        examples: &[
        ],
    },
    CommandSpec {
        path: "route rm",
        desc: "Remove a route from the registry. Certs already on the nodes stay until they expire.",
        globals: "json dry-run yes",
        args: &["NAME", ],
        opts: &[
            OptSpec { flag: "--name", kind: Kind::Name, required: true, var: "NAME", help: "Route name", default: "" },
        ],
        examples: &[
        ],
    },
    CommandSpec {
        path: "route set",
        desc: "Turn a route's revocation check on or off (then renew it and put the new config on both ends).",
        globals: "json dry-run",
        args: &["NAME", ],
        opts: &[
            OptSpec { flag: "--name", kind: Kind::Name, required: true, var: "NAME", help: "Route name", default: "" },
            OptSpec { flag: "--check-revocation", kind: Kind::Bool, required: false, var: "CHECK_REVOCATION", help: "Both ends refuse a certificate the CA has revoked", default: "false" },
            OptSpec { flag: "--no-check-revocation", kind: Kind::Bool, required: false, var: "NO_CHECK_REVOCATION", help: "Neither end checks", default: "false" },
        ],
        examples: &[
            "ca route set web --check-revocation",
        ],
    },
    CommandSpec {
        path: "route show",
        desc: "Show one route and the certs it issues.",
        globals: "json",
        args: &["NAME", ],
        opts: &[
            OptSpec { flag: "--name", kind: Kind::Name, required: true, var: "NAME", help: "Route name", default: "" },
        ],
        examples: &[
        ],
    },
    CommandSpec {
        path: "route check",
        desc: "Check that the issued certs of a route carry the names its config relies on (proxy_ssl_name, the client name), and are not expired.",
        globals: "json",
        args: &["NAME", ],
        opts: &[
            OptSpec { flag: "--name", kind: Kind::Name, required: false, var: "NAME", help: "Route name (default: every route)", default: "" },
        ],
        examples: &[
            "ca route check",
            "ca route check web",
        ],
    },
    CommandSpec {
        path: "route snippet",
        desc: "Render the config each node of a route needs, or --install ca's part of it on the nodes.",
        globals: "json dry-run",
        args: &["NAME", ],
        opts: &[
            OptSpec { flag: "--name", kind: Kind::Name, required: true, var: "NAME", help: "Route name", default: "" },
            OptSpec { flag: "--role", kind: Kind::Str, required: false, var: "ROLE", help: "outreach | app (default: both)", default: "" },
            OptSpec { flag: "--node", kind: Kind::Name, required: false, var: "NODE", help: "Only this member node", default: "" },
            OptSpec { flag: "--install", kind: Kind::Bool, required: false, var: "INSTALL", help: "Write ca's part (TLS settings, the app pool) as include files on the nodes and reload; the node must allow it (allow_config = yes)", default: "false" },
        ],
        examples: &[
            "ca route snippet web --role app > /tmp/app.conf",
            "ca route snippet web --node edge-2",
            "ca route snippet web --install --dry-run",
        ],
    },
    CommandSpec {
        path: "service add",
        desc: "Register a service on a node; renew validates, reloads and health-checks it via its template.",
        globals: "json dry-run",
        args: &["SERVICE", ],
        opts: &[
            OptSpec { flag: "--service", kind: Kind::Name, required: true, var: "SERVICE", help: "Service name (e.g. nginx, haproxy, authentik)", default: "" },
            OptSpec { flag: "--node", kind: Kind::Name, required: true, var: "NODE", help: "Node the service runs on", default: "" },
            OptSpec { flag: "--template", kind: Kind::Name, required: false, var: "TEMPLATE", help: "Service template (default: same as the service name)", default: "" },
            OptSpec { flag: "--reload", kind: Kind::Str, required: false, var: "RELOAD_CMD", help: "Reload command overriding the template's (required for 'generic')", default: "" },
        ],
        examples: &[
            "ca service add nginx --node web-01",
            "ca service add myapp --node web-01 --template generic --reload 'systemctl restart myapp'",
        ],
    },
    CommandSpec {
        path: "service ls",
        desc: "List services with their template and the commands renew will run.",
        globals: "json",
        args: &[],
        opts: &[
            OptSpec { flag: "--node", kind: Kind::Name, required: false, var: "NODE", help: "Only this node", default: "" },
            OptSpec { flag: "--output", kind: Kind::Str, required: false, var: "OUTPUT_MODE", help: "-o: wide (every column, exact times) or name (one name per line)", default: "" },
            OptSpec { flag: "--no-headers", kind: Kind::Bool, required: false, var: "NO_HEADERS", help: "Print the rows only", default: "false" },
        ],
        examples: &[
        ],
    },
    CommandSpec {
        path: "service rm",
        desc: "Remove a service from a node (refused while certs or routes use it).",
        globals: "json dry-run yes",
        args: &["SERVICE", ],
        opts: &[
            OptSpec { flag: "--service", kind: Kind::Name, required: true, var: "SERVICE", help: "Service name", default: "" },
            OptSpec { flag: "--node", kind: Kind::Name, required: true, var: "NODE", help: "Node the service runs on", default: "" },
        ],
        examples: &[
        ],
    },
    CommandSpec {
        path: "service set",
        desc: "Change a service's template or reload override.",
        globals: "json dry-run",
        args: &["SERVICE", ],
        opts: &[
            OptSpec { flag: "--service", kind: Kind::Name, required: true, var: "SERVICE", help: "Service name", default: "" },
            OptSpec { flag: "--node", kind: Kind::Name, required: true, var: "NODE", help: "Node the service runs on", default: "" },
            OptSpec { flag: "--template", kind: Kind::Name, required: false, var: "TEMPLATE", help: "New service template", default: "" },
            OptSpec { flag: "--reload", kind: Kind::Str, required: false, var: "RELOAD_CMD", help: "New reload override", default: "" },
            OptSpec { flag: "--clear-reload", kind: Kind::Bool, required: false, var: "CLEAR", help: "Drop the reload override (use the template's)", default: "false" },
        ],
        examples: &[
        ],
    },
    CommandSpec {
        path: "status",
        desc: "Certs, nodes and (with --live) drift between what was issued and what the nodes hold.",
        globals: "json",
        args: &[],
        opts: &[
            OptSpec { flag: "--live", kind: Kind::Bool, required: false, var: "LIVE", help: "Ask the nodes now and report drift (otherwise: stored state only, no network)", default: "false" },
            OptSpec { flag: "--check", kind: Kind::Bool, required: false, var: "CHECK", help: "Exit 1 if anything needs attention", default: "false" },
            OptSpec { flag: "--node", kind: Kind::Name, required: false, var: "NODE", help: "Only this node", default: "" },
            OptSpec { flag: "--route", kind: Kind::Name, required: false, var: "ROUTE", help: "Only this route (and its two nodes)", default: "" },
        ],
        examples: &[
            "ca status",
            "ca status --live --check || echo 'needs attention'",
            "ca status --live --json | jq '.drift[] | select(.severity == \"critical\")'",
        ],
    },
    CommandSpec {
        path: "template ls",
        desc: "List service templates, cert profiles and snippet sets.",
        globals: "json",
        args: &[],
        opts: &[
            OptSpec { flag: "--output", kind: Kind::Str, required: false, var: "OUTPUT_MODE", help: "-o: wide (every column, exact times) or name (one name per line)", default: "" },
            OptSpec { flag: "--no-headers", kind: Kind::Bool, required: false, var: "NO_HEADERS", help: "Print the rows only", default: "false" },
        ],
        examples: &[
        ],
    },
    CommandSpec {
        path: "template show",
        desc: "Show a template, parsed and validated.",
        globals: "json",
        args: &["KIND", "NAME", ],
        opts: &[
            OptSpec { flag: "--kind", kind: Kind::Str, required: true, var: "KIND", help: "services | profiles | snippets", default: "" },
            OptSpec { flag: "--name", kind: Kind::Str, required: true, var: "NAME", help: "Template name (snippets: <service>/<role>)", default: "" },
        ],
        examples: &[
        ],
    },
    CommandSpec {
        path: "trust push",
        desc: "Push the trust bundle to agent nodes and reload their services so they read it.",
        globals: "json dry-run",
        args: &[],
        opts: &[
            OptSpec { flag: "--node", kind: Kind::Name, required: false, var: "NODE", help: "One node", default: "" },
            OptSpec { flag: "--all", kind: Kind::Bool, required: false, var: "ALL", help: "Every agent node", default: "false" },
        ],
        examples: &[
            "ca trust push --all",
        ],
    },
    CommandSpec {
        path: "trust show",
        desc: "List the certificates in the trust bundle that nodes verify against, or with --pin the lines a node's root.pin holds for this CA.",
        globals: "json",
        args: &[],
        opts: &[
            OptSpec { flag: "--pin", kind: Kind::Bool, required: false, var: "PIN", help: "Print the root pin lines (sha256 of each root's key) for /etc/ca-agent/root.pin on a node", default: "false" },
        ],
        examples: &[
            "ca trust show --pin",
        ],
    },
    CommandSpec {
        path: "tui",
        desc: "Interactive terminal UI: dashboard, nodes, services, certs, routes, renew, HA, doctor, audit.",
        globals: "",
        args: &[],
        opts: &[
            OptSpec { flag: "--once", kind: Kind::Bool, required: false, var: "ONCE", help: "Print the dashboard once (no terminal needed) and exit", default: "false" },
            OptSpec { flag: "--refresh", kind: Kind::Int, required: false, var: "REFRESH", help: "Seconds between dashboard refreshes; 0 = only after you act", default: "30" },
        ],
        examples: &[
            "sudo ca tui",
            "ca tui --once                 # the dashboard as plain text",
            "watch -c -n 10 'ca tui --once'",
        ],
    },
    CommandSpec {
        path: "uninstall",
        desc: "Remove the software; keep the CA unless --purge (run as root).",
        globals: "json dry-run yes",
        args: &[],
        opts: &[
            OptSpec { flag: "--purge", kind: Kind::Bool, required: false, var: "PURGE", help: "Also delete /etc/ca, /var/lib/ca and the 'ca' user — the CA is gone for good", default: "false" },
        ],
        examples: &[
            "sudo ca uninstall",
            "sudo ca backup --output /root/final.cabackup && sudo ca uninstall --purge",
        ],
    },
    CommandSpec {
        path: "update",
        desc: "Install the newest release from GitHub, verified first: a tarball install or a .deb/.rpm package (run as root). --check only looks.",
        globals: "json dry-run yes",
        args: &[],
        opts: &[
            OptSpec { flag: "--check", kind: Kind::Bool, required: false, var: "CHECK", help: "Only say whether a newer release exists; change nothing", default: "false" },
            OptSpec { flag: "--force", kind: Kind::Bool, required: false, var: "FORCE", help: "Reinstall the newest release even if it is installed already", default: "false" },
            OptSpec { flag: "--allow-unsigned", kind: Kind::Bool, required: false, var: "ALLOW_UNSIGNED", help: "Install although cosign is not installed to verify the release (its checksum list proves nothing about who built it)", default: "false" },
        ],
        examples: &[
            "sudo ca update --check",
            "sudo ca update",
            "sudo ca update --yes     # unattended",
        ],
    },
    CommandSpec {
        path: "upgrade",
        desc: "Install the newest release, or the version you name, after verifying it and asking you; roll back a tarball install (run as root).",
        globals: "json dry-run yes",
        args: &["VERSION", ],
        opts: &[
            OptSpec { flag: "--version", kind: Kind::Str, required: false, var: "VERSION", help: "Release to install, e.g. 2.5.1 (default: the newest)", default: "" },
            OptSpec { flag: "--file", kind: Kind::Str, required: false, var: "FILE", help: "Local release tarball instead of downloading (tarball installs)", default: "" },
            OptSpec { flag: "--sha256", kind: Kind::Str, required: false, var: "SHA", help: "Expected SHA-256 of --file", default: "" },
            OptSpec { flag: "--checksums", kind: Kind::Str, required: false, var: "CHECKSUMS", help: "SHA256SUMS file listing --file", default: "" },
            OptSpec { flag: "--rollback", kind: Kind::Bool, required: false, var: "ROLLBACK", help: "Switch back to the previous release (tarball installs)", default: "false" },
            OptSpec { flag: "--list", kind: Kind::Bool, required: false, var: "LIST", help: "List installed releases", default: "false" },
            OptSpec { flag: "--force", kind: Kind::Bool, required: false, var: "FORCE", help: "Reinstall even if that version is already current", default: "false" },
            OptSpec { flag: "--allow-unsigned", kind: Kind::Bool, required: false, var: "ALLOW_UNSIGNED", help: "Install although cosign is not installed to verify the release (its checksum list proves nothing about who built it)", default: "false" },
        ],
        examples: &[
            "sudo ca upgrade                   # the newest release",
            "sudo ca upgrade 2.5.1",
            "sudo ca upgrade --file ./starwalk-ca-2.5.1-x86_64.tar.gz --checksums ./SHA256SUMS",
            "sudo ca upgrade --rollback",
        ],
    },
];

/// `ca <noun>` with no verb (and an unknown verb, on stderr).
pub(crate) static NOUN_USAGE: &[(&str, &str)] = &[
    ("cert", "\nUsage:\n  ca cert add <id> --node <node> --service <svc> --type <server|client|both> [--san <v>...] [--cn <name>] [--profile <p>] [--group <g>]\n  ca cert rm <id>\n  ca cert ls [--node <node>] [--service <svc>]\n  ca cert show <id>\n  ca cert enable <id> | ca cert disable <id>\n  ca cert revoke <id> [--serial <hex>] [--reason <text>] [--remove]\n\nProfiles: {tpl:profiles}   (details: ca template show profiles <p>)\n\n"),
    ("crl", "\nUsage:\n  ca crl show                            The revocation list: number, dates, revoked serials\n  ca crl build                           Make it now (ca renew keeps it current)\n\nRun 'ca crl <verb> --help' for flags.\n\n"),
    ("export", "\nUsage:\n  ca export snapshot <reader> --out <dir> [--all] [--restart]   Write the state of this CA as a signed file\n  ca export verify <file|folder> --key <key>                    Check such files, on any machine\n  ca export key                                                 The public key this host signs exports with\n\nRun 'ca export <verb> --help' for flags.\n\n"),
    ("ha", "\nUsage:\n  ca ha standby add --host <host> [--port 22] [--user root] [--pass-file <f> | --identity <key>]\n                    [--host-key-fp <fp>] [--primary-addr <addr>] [--force]\n  ca ha standby rm\n  ca ha standby leave [--force]     (on the standby: give up the CA keys)\n  ca ha status [--live]\n  ca ha sync [--force]\n  ca ha promote [--force]\n  ca ha check | run\n\nInstall the same ca release on the standby first (do not run 'ca init' there).\nRun 'ca ha <verb> --help' for flags.\n\n"),
    ("ledger", "\nUsage:\n  ca ledger show [--json]              What the ledger holds, and whether it is fit to sign with\n  ca ledger accept-loss                The way out of a stopped ledger (the old file is kept)\n  ca ledger compact [--force]          Move what no longer matters to the archive (renew does it when worth it)\n  ca ledger salvage [--file <f>]       Write what a kept ledger holds and this one lacks\n\nRun 'ca ledger <verb> --help' for flags.\n\n"),
    ("link", "\nUsage:\n  sudo ca link add <name> [--own | --all]   Pair with a platform; asks for its pairing string\n  sudo ca link send [<name>]               Send the state of this CA now\n  ca link status                           What each platform has, and what is in the way\n  sudo ca link rm <name>                   Stop sending, and delete the keys of the link\n\nRun 'ca link <verb> --help' for flags.\n\n"),
    ("node", "\nUsage:\n  ca node add <name> --ip <ip> --port <bootstrap-port> --user <bootstrap-user> [flags]\n  ca node rm <name> [--purge] [--with-routes]\n  ca node ls\n  ca node show <name>\n  ca node pin <name> [--reset] [--host-key-fp <SHA256:...>]\n  ca node pin --all\n  ca node set <name> [--ip <ip>] [--ssh-port <port>]   the node moved (new address or ssh port)\n  ca node upgrade <name> | --all\n  ca node bundle > agent.sh      the agent as one script, for nodes that refuse self-update\n\nRun 'ca node <verb> --help' for flags.\n\n"),
    ("notify", "\nUsage:\n  ca notify show                        Configured destinations (URLs masked) and events\n  ca notify test [--event <e>]          Send a test message to every destination\n\nEvents: renew_failed renew_recovered expiring_soon node_unreachable node_recovered ha_stale ha_promoted ha_fenced\n\n"),
    ("pki", "\nUsage:\n  ca pki status                          Signing CA, expiries, trust bundle, certs by issuer\n  ca pki use-intermediate [--revert]     Sign with the intermediate CA from now on (root)\n  ca pki root export --output <file> [--remove]\n                                         Take the root key offline (root)\n\nRun 'ca pki <verb> --help' for flags.\n\n"),
    ("profile", "\nUsage:\n  ca profile ls\n  ca profile show <name>\n  ca profile new <name> --from <base> [--lifetime <d>] [--renew-before <d>] [--key-type <t>] [--eku <e>] [--description <text>] [--san-patterns <p>...] [--clear-san-patterns]\n  ca profile set <name> [--lifetime <d>] [--renew-before <d>] [--key-type <t>] [--eku <e>] [--description <text>] [--san-patterns <p>...] [--clear-san-patterns]\n  ca profile rm <name>\n  ca profile reset <name>\n  ca profile apply <name> [--cert <id>... | --route <route>... | --all] [--renew]\n\nProfiles: {tpl:profiles}   (details: ca profile show <name>)\nOverrides live in {template_dir}/profiles and are replicated to a standby.\n\n"),
    ("route", "\nUsage:\n  ca route add <name> --domain <domain> --outreach <node>... --app <node[:ip]>... [--app-port <port>]\n                      [--app-cert-name <name>] [--service <svc>] [--profile <p>] [--group <g>]\n                      [--check-revocation]\n  ca route set <name> --check-revocation | --no-check-revocation\n  ca route member add <name> --outreach <node> | --app <node[:ip]>\n  ca route member rm <name> --outreach <node> | --app <node>\n  ca route rm <name>\n  ca route ls\n  ca route show <name>\n  ca route check [<name>]\n  ca route snippet <name> [--role outreach|app] [--node <node>]\n\nRun 'ca route <verb> --help' for flags.\n\n"),
    ("service", "\nUsage:\n  ca service add <service> --node <node> [--template <t>] [--reload <command>]\n  ca service set <service> --node <node> [--template <t>] [--reload <command> | --clear-reload]\n  ca service rm  <service> --node <node>\n  ca service ls  [--node <node>]\n\nTemplates: {tpl:services}   (details: ca template show services <t>)\nRun 'ca service <verb> --help' for flags.\n\n"),
    ("template", "\nUsage:\n  ca template ls\n  ca template show services <name>     how a service is validated / reloaded\n  ca template show profiles <name>     lifetime, renewal window, key type\n  ca template show snippets <svc>/<role>   e.g. nginx/app\n\nOverrides: {template_dir}/<kind>/<name> (same file name as the shipped one)\n\n"),
    ("trust", "\nUsage:\n  ca trust show [--pin]                   Certificates in the trust bundle (--pin: the root pin lines for nodes)\n  ca trust push [--node <n> | --all]     Push the bundle to agent nodes and reload their services\n\nRun 'ca trust <verb> --help' for flags.\n\n"),
];

/// `ca`, `ca help`: the overview. `{version}` is replaced at run time.
pub(crate) static OVERVIEW: &str = "\n  ca v{version} — Starwalk CA, a private certificate authority\n\n  Usage:\n    ca <noun> <verb> [args] [flags]\n\n  Nodes:\n    node add <name>        Enroll a node (opens on the node's bootstrap window)\n    node rm <name>         Remove a node from the registry\n    node ls                List nodes\n    node show <name>       Node details: services, certs, routes, host key\n    node pin <name>        Pin (or --reset) a node's SSH host key\n    node set <name>        The node moved: new --ip or --ssh-port (keeps its host key pin)\n    node upgrade <name>    Install/update the node agent (--all); retires legacy sudo rules\n\n  Services and certs on a node:\n    service add|set|rm|ls  Services that use certs, from a template (nginx, haproxy, ...)\n    cert add|rm|ls|show    Certs for a service (route certs are listed too)\n    cert enable|disable    Include or skip a cert in renewals\n\n  mTLS routes (outreach → app, issued as a cert pair):\n    route add|set|rm|ls|show\n    route snippet <name>   Config to paste on both nodes, from the service's snippet template\n    route check [<name>]   Do the issued certs carry the names that config relies on?\n\n  PKI and trust:\n    pki status             Signing CA, expiries, what the root still signed\n    pki use-intermediate   Sign with the intermediate CA (root); keeps the root key offline-able\n    pki root export        Take the root key offline (root)\n    trust show|push        The bundle nodes verify against; push it to nodes and reload\n    crl show|build         The revocation list the CA makes (ca renew keeps it current)\n    ledger show            The record of every signature and revocation (accept-loss: the way out)\n\n  Templates:\n    template ls            Service templates, cert profiles and snippets\n    template show <kind> <name>  (copy to /etc/ca/templates/<kind>/ to override)\n\n  Profiles:\n    profile ls|show        Cert profiles: lifetime, renewal window, key type\n    profile new|set        Create or change a profile (a local override)\n    profile rm|reset       Back to the shipped profile\n    profile apply <name>   Point certs/routes at a profile (--renew re-issues them)\n\n  High availability:\n    ha standby add|rm      Enroll (or release) a standby control plane (root)\n    ha status [--live]     Role, epoch, last sync / heartbeat\n    ha promote             On the standby: take over (raises the epoch; nodes then refuse the old primary)\n    ha sync|check|run      What the 2-minute timer does\n\n  Observability:\n    status [--live]        Certs and nodes from stored state; --live asks the nodes and shows drift\n    doctor                 Check tools, config, PKI, registry, nodes, scheduling, notifications\n    metrics                Prometheus text (cert expiry, renewals, node health)\n    notify show|test       Webhook/mail destinations and a test message\n    audit                  Who ran which changing command\n    export snapshot        The state of this CA as a signed file, for an auditor or another system\n    link add|send|status|rm  Send such files to a platform that shows this CA\n\n  Terminal UI:\n    tui                    Dashboard and menus over everything above; --once prints the dashboard\n    completion <shell>     Print the completion script for bash, zsh or fish\n\n  Operations:\n    renew                  Issue, push and activate certs  --due|--cert|--route|--node|--domain|--all\n                           (--due is what the 15-minute timer runs; --parallel N nodes at once)\n    list                   Overview of nodes, routes and certs\n\n  Lifecycle (root):\n    init                   Create the CA (once, after install.sh)\n    backup / restore       Encrypted, portable backup of the whole CA\n    upgrade [version]      Install the newest release, or the one you name (--rollback to undo)\n    update                 Same as upgrade; update --check only looks\n    migrate --layout       Move a v0.1/0.2 install from /opt/ca to /etc/ca + /var/lib/ca\n    migrate --registry     Upgrade the registry to schema 2 now (otherwise done on first use)\n    uninstall              Remove the software (--purge also deletes the CA)\n\n  Global flags: --json  --dry-run  --yes/-y  --quiet/-q  --no-color  --help/-h\n  Exit codes:   0 ok · 1 failed (renew: some failed) · 2 all failed\n                3 precondition failed · 64 usage error\n\n  Run 'ca <noun> --help' or 'ca <noun> <verb> --help' for details.\n\n";
