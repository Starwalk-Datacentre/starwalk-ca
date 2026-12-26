# Linking the CA to a platform

A platform is another host that shows the state of this CA, such as a dashboard for all your
infrastructure. `ca link` pairs the two and sends the platform signed [snapshots](exports.md).

The CA connects to the platform, never the other way round. The platform answers with a number and
nothing else, and it cannot ask the CA for anything. A CA that is paired with no platform makes no
connection and runs nothing new.

Snapshots go out by themselves: within five minutes of a change, and at least once an hour.

## Pairing

1. On the platform, have it make a pairing string. It begins with `swlink1:`, works once, and is
   valid for 15 minutes.
2. On the CA host:

   ```bash
   sudo ca link add dashboard
   ```

   `dashboard` is what you call the platform here. `ca` asks for the string, and what the platform may
   see:

   | Answer | The platform sees |
   |---|---|
   | `own` | The CA itself: its certificates, health and revocation lists. It can tell roughly how many certificates were signed |
   | `all` | Every node, route and certificate too, with addresses, and the lines of the [ledger](ledger.md) |

   [What is in a snapshot](exports.md#what-is-in-it) has the full list. `--own` or `--all` answers the
   question beforehand.
3. `ca` prints the fingerprint of the key it signs snapshots with, and the platform shows the one it was
   sent. Say yes on the platform only if they are the same. Then nobody has put another CA in the place
   of this one.
4. After the yes the platform gets the first snapshot within five minutes. `sudo ca link send` sends it
   at once.

The string holds the hash of the platform's key. `ca` compares it before it sends anything, so a string
that was used on the wrong address gives nothing away and still works afterwards. The string is asked for
and is never an argument, because arguments can be seen in `ps` and stay in the history of the shell. A
script can hand it in on standard input, together with `--own` or `--all`.

## Sending

`ca link add` turns on `ca-link.timer`, and the last `ca link rm` turns it off. Every five minutes it looks
whether anything in the snapshot is different from the last one. If so, or if the last one is nearly an
hour old, a new one is made and sent. Each says until when it is good (`next_due`), so that the platform can
tell when it hears nothing.

`sudo ca link send` does it now. It first sends what still waits and then makes and sends a new snapshot,
whether something changed or not.

Files go in the order of their numbers, one at a time. A file counts as sent only when the platform has said
that it has stored it. If the answer is lost, the same file goes out again with the same bytes, every five
minutes until there is an answer.

While something waits, no new snapshot is made. So a platform that is away for weeks costs no more room
than one snapshot, and the next one has everything that is new since.

Without systemd, let cron start it as root:

```
*/5 * * * * root /usr/bin/ca link run
```

The container's loop does this already.

`ca link status` shows what each platform has and what is in the way. `ca doctor` warns when a platform has
had nothing for two hours, and at once when only a person can help:

| It says | What to do |
|---|---|
| Could not connect | Nothing, if the platform comes back. Otherwise look at its address and the firewall: the CA needs to reach the host and port in the string |
| Another key than the platform's answers there | Another host has that address, or the platform was set up again. Pair again if it was |
| Still waits for a yes | Answer on the platform |
| Has stopped taking snapshots | The platform's page says why. Pair again when that is settled |
| Closed the connection without an answer | The platform may not know this CA any more. Look at its page |
| Does not take this file | The two releases may not fit together. Update the older one, then `sudo ca link send`. It is not tried again before that |

## Ending it

```bash
sudo ca link rm dashboard
```

This stops the sending and deletes the keys of the link. What the platform has stays there, so remove the
CA there too. To pair again, use `ca link rm` and then `ca link add` with a new string. The CA is then a
new reader for the platform, and its files begin at number 1.

A link belongs to one host. It is not in a backup and not on a standby. After a restore on another host,
or when a standby takes over, pair the new host. The platform sees the same CA with another key and asks
you.

Releases up to 2.4.0 have no `ca link`. If you go back to one, nothing is sent, and the link goes on after
the next upgrade, as long as `/var/lib/ca/export/` is still there. If you do not mean to come back, run
`sudo ca link rm` first ([what else to do](migration.md#from-24-to-25)). With `CA_HOME`, do that in any case:
backups made by such a release would have the key of the link in them.

## Two accounts

The program that has the network is not the one that has the CA:

| | `ca` | `ca-link` |
|---|---|---|
| Account | `ca` | `ca-link`, in no other group |
| Has | The state of the CA and the key that signs snapshots | The network, and the key of the link |
| Does not have | The key of the link | Any file of the CA, its keys, its passphrase, or the key that signs snapshots |
| Writes | `/var/lib/ca-link/out/`: what is to be sent | `/var/lib/ca-link/state/`: its key, and how far it has come |

They have no other way to each other than these two folders and, during `ca link add` and `ca link send`,
two pipes. The installer makes the account, and the folder appears with the first pairing.

The timer starts two services, one after the other. `ca-export.service` makes the snapshot as `ca`, in a
sandbox without any network. `ca-link.service` sends it as `ca-link`, in a sandbox where the folders of the
CA cannot be opened.

What somebody gets who takes over

- **the platform:** the snapshots it was sent. It cannot change one without the signature failing, and it
  cannot make the CA do anything.
- **`ca-link`:** the snapshots that wait, and the key of the link. They can hold snapshots back. They
  cannot sign one, so they cannot show the platform a false picture.
- **the network in between:** the time and the size of what is sent. They can block it.

In a container, or with `CA_HOME`, everything belongs to one account, and the folder is `link/` in the
data directory.

## The protocol

This is for whoever builds a platform. `crates/ca-link/examples/standin-platform.rs` is a small one that
the tests use.

**The connection** is TLS 1.3 with the ALPN `http/1.1` and no server name. Each side has one Ed25519 key
and sends it as a raw public key ([RFC 7250](https://www.rfc-editor.org/rfc/rfc7250)), 44 bytes of
SubjectPublicKeyInfo. There are no certificates. Each side compares the whole key of the other.

**The pairing string** is `swlink1:<host>:<port>:<key hash>:<secret>`. The host is a lowercase DNS name or
an IPv4 address. The hash is the SHA-256 of the platform's public key, as those 44 bytes, in 64 lowercase
hex characters. The secret is 32 lowercase hex characters.

**There are two calls,** in HTTP/1.1, each with a `Content-Length`. The body is a signature in the format
of `ssh-keygen -Y sign`, and directly after it what it signs.

| Call | What is signed | Namespace |
|---|---|---|
| `PUT /link/v1/pair` | The pair document, at most 2048 bytes | `starwalk-ca-pair` |
| `PUT /link/v1/snapshot` | A [snapshot](exports.md#format), at most 1 MiB | `starwalk-ca-snapshot` |

The pair document has these lines, in this order, each ending with a newline:

```
format = starwalk-ca-pair
version = 1
secret = <from the string>
ca = <the CA's id>
ca_name = <its name, printable ASCII, for people>
export_key = ssh-ed25519 <the key that signs this and the snapshots>
link_key = ssh-ed25519 <the CA's key for this connection>
platform_key = ssh-ed25519 <the platform's key, as the CA saw it>
reader = <the id that every snapshot for this platform has>
shows = own | all
```

**The answer** is a status number with `Content-Length: 0` (204 has no length) and no body. An answer with
a body is refused. After 400 or higher the platform closes the connection. It should first read what is
still on its way, or the CA may not see the number.

| Number | What the CA does |
|---|---|
| 202 | To a pairing: tells the person to compare the fingerprint |
| 204 | To a snapshot: it is stored. The next one can come |
| 403 | To a pairing: the string is wrong, used or too old. To a snapshot: the platform takes no more. It is tried again |
| 409 | To a snapshot: nobody has said yes yet. It is tried again |
| 429, 500 and higher | It is tried again |
| Any other | The file is not taken, and a person has to look |
| None, the connection closes | The same bytes are sent again |
