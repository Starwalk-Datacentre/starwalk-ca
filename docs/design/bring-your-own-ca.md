# Design: bring your own CA

Status: **proposed, in no release** · 2026-12-03 · written against v1.1.2 (`666e3ae`)

> [!NOTE]
> This is a proposal, not documentation. No release has `ca init --external-root`, `ca pki csr` or
> `ca pki import`. The text is from before the Rust version, so the files, the `step` program and the
> release numbers in it are those of 1.1.2. Since then, 2.0 restores a backup without a root key,
> the nginx snippet compares the client's name exactly (2.2), a certificate never outlives its CA
> (2.3), and there is a revocation list (2.3 and 2.4). For what `ca` does today, see
> [the commands](../cli.md).

## Summary

Let a team that already has an internal CA use `ca` **under its existing root**. `ca`
holds an *issuing intermediate* signed by that root. The root key never reaches the
control plane. Peers that already trust the root keep working while services move over
one at a time.

This is mostly the "intermediate signs, root key offline" state `ca` already supports.
The work is in getting into that state safely, and in what changes when other issuers
share the root.

## Where v1.1.2 stands

It can be done by hand today:

1. `ca init` (creates a root you will not use).
2. Append the company root to the trust bundle file.
3. Make a key and CSR with openssl, and have the company root sign it.
4. `sudo ca pki use-intermediate --cert <crt> --key <key>`.

Steps 2 and 4 were run in a scratch single-directory layout and work. The problems:

| Problem | How known |
|---|---|
| Not documented as a way to join an existing CA | searched `docs/`, `README.md` |
| The bundle is the same file as `CA_CERT` by default, so step 2 edits the "root" file | code (`init.sh`) |
| An **unencrypted** intermediate key is accepted | reproduced |
| `--cert`/`--key` may point outside `/var/lib/ca/pki`; such files are in neither backups nor standby sync | code (`backup.sh`, `ha_manifest`) |
| No check that the company's constraints allow client and server certs | experiments below |
| **A backup taken after `ca pki root export --remove` cannot be restored** | reproduced |

## Fix first: restore without a root key

`commands/restore.sh` requires `CA_KEY_ENC` inside the archive. `ca pki root export
--remove` unsets it. Reproduced: `ca backup` succeeds, then `ca restore --verify-only`
fails with `Backup has no CA key at`. The full restore passes through the same check.

This affects anyone who followed the hardening checklist in `docs/security.md`, which
asks for both the root key offline and a verified restore. It is independent of this
design, and every external-root install would hit it.

Fix: if the archived `ca.conf` has `CA_KEY_ENC`, check it as today. Otherwise require
`CA_INTERMEDIATE_CERT` and `CA_INTERMEDIATE_KEY`, and check that the key opens with the
archived passphrase and matches the certificate. Add a bats case: init layout, root
export `--remove`, backup, restore.

In the same patch, make `use-intermediate` refuse a key that opens without the CA
passphrase.

## Goals and non-goals

Goals:

- Join an existing root with no flag day and no hand-edited files.
- The company root key is never on the control plane.
- Backup, restore and standby work unchanged afterwards.
- A chain that cannot work is refused before any node is touched.

Not in this design: importing the company **root key**; managing the company CA; CRL or
OCSP; discovering or importing existing leaf certificates; ACME.

## User flow

Recommended: `ca` makes the key, the company signs the request.

```sh
sudo ca init --name "Example Issuing CA" \
     --external-root /root/corp-root.crt [--upstream /root/corp-intermediate.crt]
# writes an encrypted key and prints the path of issuing.csr

# on the machine that holds the company root, for example:
openssl x509 -req -in issuing.csr -CA corp-root.crt -CAkey corp-root.key -CAcreateserial \
     -days 1825 -extfile issuing.ext -out issuing.crt
#   issuing.ext: basicConstraints=critical,CA:TRUE,pathlen:0
#                keyUsage=critical,keyCertSign,cRLSign

sudo ca pki import --cert /root/issuing.crt
sudo ca pki status
```

`ca init --external-root` writes `issuing.ext` next to the CSR, and the docs should give
the easy-rsa equivalent (`import-req`, then `sign-req ca`), tested before it is published.

Until `pki import` succeeds the CA is **pending**: nodes can be enrolled, but `renew`
exits 3 with the CSR path.

For teams that already hold an intermediate and its key:
`ca pki import --cert x.crt --key x.key`. The key is copied and re-encrypted with the CA
passphrase; the original is not modified.

## Files and configuration

Everything lives under `/var/lib/ca/pki/external/`, so existing backup and HA paths
cover it.

| Key | Value |
|---|---|
| `CA_CERT` | the company root certificate |
| `CA_CHAIN` | trust bundle: the root only (a separate file) |
| `CA_INTERMEDIATE_CERT`, `CA_INTERMEDIATE_KEY` | the issuing CA |
| `CA_ISSUER_CHAIN` (new) | upstream intermediates between the issuing CA and the root, if any |
| `CA_KEY_ENC` | unset |

Each leaf file is `leaf + issuing + upstreams`, appended by `ca` itself instead of
relying on what `step --bundle` includes.

Compatibility: an older `ca` ignores `CA_ISSUER_CHAIN` with a warning. With upstream
intermediates its certificates then fail the node's chain check, so nothing is
activated. Upgrade a standby before importing.

## Checks at import

`pki import` keeps the current checks (is a CA, not expired, chains to the bundle, key
matches) and adds:

| Check | Action |
|---|---|
| Probe: sign a throwaway leaf and run `openssl verify -purpose sslclient` and `-purpose sslserver` through the full chain | refuse. Covers upstream `pathlen` and restrictive EKU |
| Name constraints: probe with every SAN in the registry | refuse, naming the SAN |
| `keyUsage` includes `keyCertSign` | refuse |
| Key encrypted with the CA passphrase | re-encrypt on import |
| Remaining life shorter than the longest profile lifetime plus its window | refuse |
| No `pathlen:0` on the issuing CA | warn |

At signing time, cap a leaf's lifetime at the issuing CA's expiry.

The node agent's current check (`openssl verify` without a purpose) is not enough on its
own: an intermediate limited to `serverAuth` passes it and then fails as a TLS client.

## Trust scope: the main security change

With its own root, "chains to the root" means "issued by `ca`". With a company root it
means "issued by anyone in the company PKI". An experiment confirmed that a client
certificate from a sibling intermediate verifies against the root. Trusting only the
issuing intermediate is not an option with default verification: a bundle without the
root is rejected.

The route snippets narrow this by subject name:

- nginx: `$ssl_client_s_dn != "CN={{domain}}"`, an exact comparison. (Earlier versions used a
  regular expression, unanchored and with unescaped dots, so `CN={{domain}}.au` also passed.)
- haproxy: `ssl_c_s_dn(CN) -m str {{domain}}`, an exact match on the name only.

Both are reasonable when `ca` is the only issuer. Under a shared root they are not.

Proposal, on by default with an external root:

- Require the **issuer** as well as the subject: `$ssl_client_i_dn` in nginx,
  `ssl_c_i_dn` in haproxy.
- Anchor and escape the nginx subject match (worth doing for every install).
- `ca route snippet --accept-issuer "<DN>"` allows the old issuer during a migration, and
  `ca doctor` warns while it is set.

Limits to document: an issuer check trusts the company root not to create a second CA
with the same name. Services without a route snippet (postgres and others) need their
own rule. The proxy checking the app still accepts any company certificate for that
name.

## Moving existing services

1. Enroll the nodes and declare certs or routes. `ca renew` installs new files under
   `/etc/certs`; services keep using their old files until their config changes.
2. Switch the **app** side to the new snippet, accepting the old issuer as well.
3. Switch the **proxy** side.
4. Drop the old issuer and regenerate the snippets.

Because the root does not change, old and new certificates verify against the same trust
anchor throughout. Configs with nginx's default verify depth allow one intermediate;
each upstream intermediate needs the depth raised, so snippets should compute it.

## Renewing the issuing certificate

`ca pki csr --renew` makes a new key and CSR while the current issuing CA keeps signing.
`ca pki import` switches over. Keep the same subject name so issuer checks do not change.
Nodes need no new trust bundle. `ca doctor` already warns at 180 days; for an external
root the fix text should name `ca pki csr --renew`.

## Changes by file

| File | Change |
|---|---|
| `commands/restore.sh` | restore without a root key |
| `commands/pki.sh` | `csr`, `import`, probe checks, refuse unencrypted keys |
| `commands/init.sh` | `--external-root`, `--upstream`, pending state, no `step ca init` |
| `lib/core.sh` | `CA_ISSUER_CHAIN` |
| `lib/renew.sh` | append upstream chain, cap lifetime, refuse while pending |
| `templates/snippets/`, `commands/route.sh` | issuer check, anchored subject, depth, `--accept-issuer` |
| `commands/doctor.sh` | pending state, external expiry advice, temporary issuer warning |
| `docs/` | new "existing CA" guide, trust scope in `security.md` |

## Delivery

| Release | Contents |
|---|---|
| 1.1.3 | restore fix, unencrypted-key refusal |
| 1.2.0 | `init --external-root`, `pki import`, checks, full chain, issuer check in snippets, guide |
| 1.3.0 | `pki csr --renew`, moving an existing `ca`-rooted install under a company root |

## Tests

- bats: each import refusal (pathlen, EKU, name constraint, short life, unencrypted key),
  upstream chain assembly, pending state, backup/restore and HA payload for an external root.
- lab with real `step`, nginx and haproxy: root made by openssl and by easy-rsa; zero and
  one upstream intermediate; a sibling-issuer client **rejected**; the migration steps with
  no failed request.

## What the experiments did and did not cover

Run on macOS with OpenSSL 3.5 and a newer Homebrew bash, outside the repository:

| Experiment | Result |
|---|---|
| External RSA root, EC intermediate with `pathlen:0`, agent's chain check, client and server purpose | accepted |
| One upstream intermediate: leaf+issuing only, trust = root | rejected |
| Same, trust = root + upstream, or full chain sent | accepted |
| Root with `pathlen:0` | rejected |
| Intermediate limited to `serverAuth` | agent check passes, client purpose fails |
| Name constraint, name inside / outside | accepted / rejected |
| Client from a sibling intermediate, trust = company root | accepted |
| Own leaf, trust = issuing intermediate only | rejected |

A side note from the backup runs: macOS `tar` also dropped `pki/secrets/` from the archive,
because the `--exclude=./secrets` pattern matches nested directories there. The product runs
on Linux, and the lab test restores and renews there, so this is not counted as a bug. The
1.1.3 test should still assert that the intermediate key is in the archive.

**Not tested:** signing with `step` under an externally signed intermediate (`step` was
not installed; the unit tests use an openssl-made intermediate with a fake `step`), any
real nginx or haproxy behaviour, easy-rsa, and a Linux control plane.

## Open questions

1. Issuer check on by default? Recommended: yes.
2. Support signing directly with an imported root key? Recommended: no.
3. Do the first users have upstream intermediates? If almost none do, `--upstream` can
   wait for 1.3.0.
