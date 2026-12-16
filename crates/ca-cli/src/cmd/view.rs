//! What the list commands share: the output mode (`-o wide`, `-o name`, `--no-headers`), the
//! style of this run, and the words for a cert's status and for time (docs/output.md).

use ca_core::json::{self, Value, get};
use ca_core::render::{Block, Cell, Column, Layout, Status, Style, Table, Tone, relative};
use ca_core::{Fail, exit};

use super::{die, flag};
use crate::Ctx;
use crate::spec::Parsed;

/// How a list is shown.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Mode {
    /// the table, fitted to the terminal
    Table,
    /// every column, exact times, nothing dropped (`-o wide`)
    Wide,
    /// one name per line (`-o name`)
    Name,
}

/// `-o` and `--no-headers` of a list command.
#[derive(Debug, Clone, Copy)]
pub(super) struct Listing {
    pub mode: Mode,
    pub headers: bool,
}

impl Listing {
    /// The plain table with its header (what `ca list` shows for each part).
    pub(super) fn table() -> Self {
        Self {
            mode: Mode::Table,
            headers: true,
        }
    }

    pub(super) fn from(p: &Parsed) -> Result<Self, Fail> {
        let mode = match p.get("OUTPUT_MODE") {
            "" => Mode::Table,
            "wide" => Mode::Wide,
            "name" => Mode::Name,
            other => {
                return Err(die(
                    exit::USAGE,
                    format!("--output: '{other}' is not an output format (wide or name)"),
                ));
            }
        };
        Ok(Self {
            mode,
            headers: !flag(p, "NO_HEADERS"),
        })
    }

    /// Print the table. `name` is the column `-o name` prints.
    pub(super) fn print(&self, ctx: &Ctx, t: &Table, name: usize) {
        if self.mode == Mode::Name {
            ctx.out.data(&t.names(name));
            return;
        }
        let layout = Layout {
            wide: self.mode == Mode::Wide,
            headers: self.headers,
        };
        ctx.out.data(&t.render(&style(ctx), layout));
    }

    /// A line under the table, for people (not for `-o name`).
    pub(super) fn note(&self, ctx: &Ctx, message: &str) {
        if self.mode != Mode::Name {
            ctx.out.say("");
            ctx.out.say(message);
        }
    }

    /// Say that there is nothing to list, unless the output is meant for a script.
    pub(super) fn empty(&self, ctx: &Ctx, message: &str) {
        if self.mode != Mode::Name {
            ctx.out.say(message);
        }
    }
}

/// The style of this run: the terminal, `NO_COLOR`, the locale.
pub(super) fn style(ctx: &Ctx) -> Style {
    Style::detect(ctx.out.color, ctx.out.json)
}

/// A moment in ISO time, as how far from now it is (`in 8h`, `6d ago`); a dim `-` when there is none.
pub(super) fn when(iso: Option<&Value>, now: i64) -> Cell {
    match iso
        .and_then(Value::as_str)
        .and_then(ca_core::time::parse_iso)
    {
        Some(t) => Cell::plain(relative(t - now)),
        None => Cell::none(),
    }
}

/// An ISO time as it is stored (what `-o wide` shows), a dim `-` when there is none.
pub(super) fn exact(iso: Option<&Value>) -> Cell {
    match iso.and_then(Value::as_str).filter(|s| !s.is_empty()) {
        Some(s) => Cell::plain(s),
        None => Cell::none(),
    }
}

/// The status word of a classified cert (`classify`): an expired cert is expired whatever else
/// is wrong with it, then one that fails to renew, then how close to expiry it is.
pub(super) fn cert_status(c: &Value) -> Status {
    let word = json::get_or(c, "status", "ok");
    let failing = json::truthy(get(c, "last_error"));
    // a cert the node does not hold (`ca status --live`) is as bad as one that fails to renew
    let missing = get(c, "missing") == Some(&Value::Bool(true));
    match word.as_str() {
        "disabled" => Status::Disabled,
        "never" => Status::NeverIssued,
        "expired" => Status::Expired,
        _ if failing || missing => Status::Failing,
        "expiring" => Status::Expiring,
        "due" => Status::RenewDue,
        _ => Status::Ok,
    }
}

/// The worst of some statuses (`Unchecked` for none).
pub(super) fn worst(statuses: impl IntoIterator<Item = Status>) -> Status {
    statuses.into_iter().min().unwrap_or(Status::Unchecked)
}

/// A count that is zero is dim.
pub(super) fn count(n: usize) -> Cell {
    if n == 0 {
        Cell::toned("0", Tone::Secondary)
    } else {
        Cell::plain(n.to_string())
    }
}

/// A moment as how far it is from now, with the exact time after it, dim; a dim `-` for none.
pub(super) fn moment(iso: Option<&Value>, now: i64) -> Vec<Cell> {
    match iso.and_then(Value::as_str).filter(|s| !s.is_empty()) {
        Some(exact) => vec![when(iso, now), Cell::toned(exact, Tone::Secondary)],
        None => vec![Cell::none()],
    }
}

/// A bold heading above a table or a block in a show view.
pub(super) fn heading(ctx: &Ctx, text: &str) -> String {
    format!("{}\n", style(ctx).paint(Tone::Structure, text))
}

/// Print a block.
pub(super) fn show(ctx: &Ctx, b: &Block) {
    ctx.out.data(&b.render(&style(ctx)));
}

/// Print a table fitted to the terminal, with its header.
pub(super) fn table(ctx: &Ctx, t: &Table) {
    ctx.out.data(&t.render(&style(ctx), Layout::default()));
}

/// The start of a table of the things a show view lists: `STATUS NAME ...`.
pub(super) fn columns(first: &'static str, rest: &[(&'static str, u8)]) -> Vec<Column> {
    let mut v = vec![
        Column::new("STATUS", 10).keep(),
        Column::new(first, 10).keep().shrink(),
    ];
    v.extend(rest.iter().map(|(h, p)| Column::new(h, *p)));
    v
}
