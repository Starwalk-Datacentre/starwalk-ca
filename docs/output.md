# Terminal output

How `ca` looks in a terminal, and the one module that draws it
(`crates/ca-core/src/render.rs`). Commands and the TUI do not format their own output: they
describe what they have (rows, statuses, times) and `render` decides colours, symbols, widths and
what to drop when a table does not fit. `--json` is separate and stays the stable contract: this
page is about what a person reads.

## Principles

- **Colour means something, and is never the only carrier.** A status is always a word, a mark is
  always a symbol, so output makes sense with colour off, in a log, or to someone who cannot tell
  red from green.
- **A pipe gets everything.** When stdout is not a terminal nothing is cut, hidden or coloured.
- **A terminal gets what fits.** The table is made to fit, dropping the least important columns
  first. The name and the status never disappear.
- **The same word means the same thing everywhere.**

## Colour

| Meaning | Colour | Used for |
|---|---|---|
| good | green | ok, done, reachable |
| attention | yellow | renew due, expiring, warnings |
| broken | red | failing, expired, unreachable, errors |
| secondary | dim | timestamps, `-`, disabled rows |
| structure | bold | table headers, section titles |

The brand is monochrome; the terminal uses colour for meaning only.

Colour is on when stdout is a terminal. It is off for `--no-color`, for `--json`, and when
`NO_COLOR` is set to a non-empty value (<https://no-color.org>). `CLICOLOR_FORCE=1` turns it on for a pipe
(`NO_COLOR` and `--no-color` still win). Colour goes round the text, not round the padding, so a
coloured table is the plain table plus escape codes.

## Symbols

| | UTF-8 | ASCII |
|---|---|---|
| success | `✔` | `+` |
| warning | `▲` | `!` |
| error | `✖` | `x` |
| progress | `●` | `*` |

UTF-8 is used when the first of `LC_ALL`, `LC_CTYPE` and `LANG` that is set names UTF-8; anything
else (including nothing set) gets ASCII. The same applies to `…` in a shortened name, which
becomes `~`.

All of them are in one table in `render.rs` (`Mark::symbol`), so changing a symbol is one line.

A step that takes a while (`ca init` making the keys and encrypting the root key) is an
`Out::step`: on a terminal one line with a spinner and the step's name, which becomes the `✔` line
when it is done; piped, in CI (`CI` set), with `TERM=dumb` or with `--json` it is the `●` line
followed by the `✔` line, as any other message.

The marks start a message line everywhere: `ca` (`Out::info`, `ok`, `warn`, `err`), the node
bootstrap (`ca-agent bootstrap`) and the shell installers (`install.sh`, `node/install.sh`,
`get.sh`, `node/get.sh`, `packaging/repair-credential.sh`). The shell scripts and the bootstrap
pick UTF-8 or ASCII by the same locale rule. A step that cannot go on is an error (`✖`), a
problem that does not stop the run is a warning (`▲`).

## Tables

- No divider bars, no leading indent, two spaces between columns, a bold header, and no trailing
  spaces.
- **Width** comes from the terminal (the window size, then `$COLUMNS`, then 80). When stdout is
  not a terminal there is no width and nothing is cut.
- **Every column has a priority.** When the table is wider than the terminal, the droppable
  columns go lowest priority first (for certs: `GROUP`, `PROFILE`, `TYPE`, then others). After
  that, the widest column marked as shortenable loses its middle to `…`
  (`db-replica-eu-…ternal.example`), down to eight characters. Columns marked `keep` (the name and
  `STATUS`) stay whatever the width; if they alone do not fit, the table is wider than the
  terminal rather than hiding them.
- **Times are relative**: `now`, `in 12m`, `in 8h`, `6d ago`. Hours up to 48, then days. Exact ISO
  times stay in `--json` and in `-o wide`.
- A missing value is a dim `-`.

### Status words

The same set everywhere, worst first (this is also the sort order of rows):

`expired` · `failing` · `unreachable` · `never issued` · `expiring` · `renew due` · `unchecked` ·
`ok` · `disabled`

| Word | Colour |
|---|---|
| expired, failing, unreachable, never issued | red |
| expiring, renew due | yellow |
| ok | green |
| unchecked, disabled | dim |

### Output modes of a list command

| | |
|---|---|
| (default) | the table, fitted to the terminal |
| `-o wide` | every column, including the exact times; nothing dropped or shortened |
| `-o name` | one id per line, for scripts and `xargs` |
| `--json` | unchanged: the stable contract |
| `--no-headers` | the rows only |

## Using it

```rust
use ca_core::render::{Cell, Column, Layout, Status, Style, Table, relative};

let style = Style::detect(out.color, out.json);
let mut t = Table::new(vec![
    Column::new("CERT", 10).keep().shrink(),
    Column::new("STATUS", 10).keep(),
    Column::new("EXPIRES", 8),
    Column::new("PROFILE", 2),
    Column::new("NOT AFTER", 1).wide(),
]);
t.row(vec![id.into(), Status::Expiring.cell(), relative(secs_left).into(), profile.into(), iso.into()]);
out.data(&t.render(&style, Layout::default()));
```

Sort rows by `Status` before adding them. Messages use `style.mark(Mark::Success)` and friends.

## The installers

`install.sh`, `packaging/get.sh`, `node/get.sh` and `node/install.sh` share one small block of
shell (between `# >>> installer output` and `# <<< installer output`; a test checks the four
copies match, because the two `get.sh` files are downloaded on their own and cannot source a file).

```
[1/7] ✔ Finding the release  v2.5.1 for x86_64
[2/7] ✔ Downloading v2.5.1  starwalk-ca-2.5.1-x86_64.tar.gz
[3/7] ✔ Verifying the download  checksum and sigstore signature
[4/7] ✔ Checking this host  Debian GNU/Linux 13 (trixie), systemd 257
[5/7] ✔ Checking tools  ca is one static binary; curl is there for ca upgrade
[6/7] ✔ Installing v2.5.1  /opt/starwalk-ca/releases/2.5.1
[7/7] ✔ Setting up the accounts, directories and timers  the 'ca' and 'ca-link' users, …

✔ StarWalk CA v2.5.1 is installed

Next
  sudo ca init
```

- **Numbered steps**, one line each, with what was found or done in dim text after the title.
  `get.sh` numbers its own steps and passes the count on (`CA_UI_STEP`, `CA_UI_TOTAL`), so the
  whole run is one list.
- **A spinner on a terminal**, plain lines when piped, in CI (`CI` set), with `TERM=dumb` or with
  `NO_COLOR` (no colour). The marks follow the locale, as everywhere.
- **A system tool's output is kept and shown only when it fails**, indented under the failed
  step (`quiet <command>`). `systemd-sysusers`, `apt-get` and the like no longer print into the
  run.
- **Warnings and notes sit under the step they belong to.**
- **The end is one panel**: what was installed and where, then the one next command
  (`sudo ca init`; for an existing CA `sudo ca doctor`).

## Tests

`Style` is a plain value, so any width, with or without colour or UTF-8, can be rendered in a
test. What a table looks like is kept as plain files in `crates/ca-core/tests/snapshots/`
(60, 80 and 120 columns, piped, with and without colour, ASCII, wide, no headers). A change to
the look shows up as a change to those files in the pull request. To accept one on purpose:

```sh
UPDATE_SNAPSHOTS=1 cargo test -p ca-core --test render_snapshots
```

then read the diff.

## `ca doctor`

The report starts with the verdict, and everything after it is something to read or do:

```
CA doctor · 2026-12-16 10:25 UTC

✖ 4 failed   ·   8 warnings   ·   24 passed   ·   2 notes

Failed
  Certs
    ✖ 1 cert(s) expired: db.internal
        → ca renew --due
  Nodes
    ✖ 3 nodes have no pinned host key, so they are not contacted: edge-01 edge-02 db-01
        → check its fingerprint, then: ca node pin <name>

Warnings
  Nodes
    ▲ 3 legacy nodes without an agent (broad sudo rules): web-01 web-02 web-03
        → ca node upgrade <name>

24 passing checks not shown: ca doctor --all lists them
```

- **Failed, then Warnings, then Notes.** A clean setup is one line: `✔ all 32 checks passed`.
- **The checks that passed are counted, not listed**, until `--all`. `--json` always has every check.
- **Every failure and warning says what is wrong and what to do next** (the line after `→`, or `->`
  without UTF-8).
- **A node's checks sit together** under `Nodes · <name>`, without repeating its name. The same
  finding on three or more nodes at once (did not answer, no pinned host key, a legacy node, an
  old agent) is one line with the names.
- Exit code: 1 when anything failed (`--strict`: also on warnings), as before.

## Where it is used

Listings, `ca status`, messages and `ca doctor` use the renderer. `ca tui` draws its own screen, with
the renderer's words, marks and colours.
