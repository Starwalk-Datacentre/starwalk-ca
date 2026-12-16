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

## Tests

`Style` is a plain value, so any width, with or without colour or UTF-8, can be rendered in a
test. What a table looks like is kept as plain files in `crates/ca-core/tests/snapshots/`
(60, 80 and 120 columns, piped, with and without colour, ASCII, wide, no headers). A change to
the look shows up as a change to those files in the pull request. To accept one on purpose:

```sh
UPDATE_SNAPSHOTS=1 cargo test -p ca-core --test render_snapshots
```

then read the diff.

## Where it is used

The renderer and these rules are in place; the commands move over to it in the 2.1 work (listings,
messages and `ca doctor`, the TUI). Until a command has moved, its output is still the 1.2.x
format.
