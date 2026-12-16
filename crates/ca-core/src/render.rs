//! How `ca` looks in a terminal: the one place that decides colours, symbols, widths, relative
//! times, status words and tables. Every command and the TUI draw through it, so a rule changed
//! here changes everywhere (docs/output.md is the style guide this implements).
//!
//! Everything here is a pure function of a [`Style`] and its inputs. [`Style::detect`] is the only
//! thing that looks at the terminal and the environment, so layouts can be tested at any width,
//! with or without colour, without one.

use crate::out::ColorMode;

// ── tone and colour ─────────────────────────────────────────────────────────

/// What a piece of text means. Colour is never the only carrier: a status is always a word and a
/// mark is always a symbol.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tone {
    /// ok, done, reachable (green)
    Good,
    /// renew due, expiring, warnings (yellow)
    Attention,
    /// failing, expired, unreachable, errors (red)
    Broken,
    /// timestamps, "-", disabled rows (dim)
    Secondary,
    /// table headers and section titles (bold)
    Structure,
}

impl Tone {
    fn code(self) -> &'static str {
        match self {
            Self::Good => "\x1b[32m",
            Self::Attention => "\x1b[33m",
            Self::Broken => "\x1b[31m",
            Self::Secondary => "\x1b[2m",
            Self::Structure => "\x1b[1m",
        }
    }
}

const RESET: &str = "\x1b[0m";

/// The marks at the start of a message line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mark {
    Success,
    Warning,
    Error,
    Progress,
}

impl Mark {
    /// The symbol, in UTF-8 or in plain ASCII.
    pub fn symbol(self, unicode: bool) -> &'static str {
        match (self, unicode) {
            (Self::Success, true) => "✔",
            (Self::Success, false) => "+",
            (Self::Warning, true) => "▲",
            (Self::Warning, false) => "!",
            (Self::Error, true) => "✖",
            (Self::Error, false) => "x",
            (Self::Progress, true) => "●",
            (Self::Progress, false) => "*",
        }
    }

    fn tone(self) -> Tone {
        match self {
            Self::Success => Tone::Good,
            Self::Warning => Tone::Attention,
            Self::Error => Tone::Broken,
            Self::Progress => Tone::Secondary,
        }
    }
}

// ── the style of one run ────────────────────────────────────────────────────

/// Colour, symbols and width for one run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Style {
    /// ANSI colour and bold/dim
    pub color: bool,
    /// UTF-8 symbols and `…`; otherwise ASCII
    pub unicode: bool,
    /// the width to fit; `None` when the output is not a terminal: nothing is cut or hidden
    pub width: Option<usize>,
}

impl Style {
    /// Plain text of any width: what a pipe or a snapshot sees.
    pub const PLAIN: Self = Self {
        color: false,
        unicode: true,
        width: None,
    };

    /// The style for stdout right now: the terminal, `NO_COLOR`, `CLICOLOR_FORCE`, the locale
    /// and `$COLUMNS`. `json` is for `--json`, where stdout carries the document and no colour.
    pub fn detect(color: ColorMode, json: bool) -> Self {
        use std::io::IsTerminal;
        let tty = std::io::stdout().is_terminal();
        let size = if tty {
            rustix::termios::tcgetwinsize(std::io::stdout())
                .ok()
                .map(|w| usize::from(w.ws_col))
                .filter(|&c| c > 0)
        } else {
            None
        };
        Self::resolve(&|k| std::env::var(k).ok(), color, tty, size, json)
    }

    /// [`Style::detect`] with the environment and the terminal handed in.
    ///
    /// - colour: off for `--no-color`, `--json` and a set, non-empty `NO_COLOR`; otherwise on
    ///   for a terminal, or for `CLICOLOR_FORCE` set to anything but empty or `0`
    /// - symbols: UTF-8 when `LC_ALL`, `LC_CTYPE` or `LANG` (the first one set) names UTF-8
    /// - width: none when not a terminal; else the terminal's own, then `$COLUMNS`, then 80
    pub fn resolve(
        env: &dyn Fn(&str) -> Option<String>,
        color: ColorMode,
        stdout_is_tty: bool,
        tty_columns: Option<usize>,
        json: bool,
    ) -> Self {
        let set = |k: &str| env(k).filter(|v| !v.is_empty());
        let forced = set("CLICOLOR_FORCE").is_some_and(|v| v != "0");
        let colored = match color {
            ColorMode::Never => false,
            ColorMode::Auto => !json && set("NO_COLOR").is_none() && (stdout_is_tty || forced),
        };
        let locale = set("LC_ALL")
            .or_else(|| set("LC_CTYPE"))
            .or_else(|| set("LANG"))
            .unwrap_or_default()
            .to_ascii_lowercase();
        let unicode = locale.contains("utf-8") || locale.contains("utf8");
        let width = stdout_is_tty.then(|| {
            tty_columns
                .or_else(|| set("COLUMNS").and_then(|c| c.trim().parse().ok()))
                .filter(|&c| c > 0)
                .unwrap_or(80)
        });
        Self {
            color: colored,
            unicode,
            width,
        }
    }

    /// `text` in the colour of `tone`, or as it is without colour.
    pub fn paint(&self, tone: Tone, text: &str) -> String {
        if self.color && !text.is_empty() {
            format!("{}{text}{RESET}", tone.code())
        } else {
            text.to_owned()
        }
    }

    /// The symbol of a mark, painted.
    pub fn mark(&self, mark: Mark) -> String {
        self.paint(mark.tone(), mark.symbol(self.unicode))
    }

    /// `…`, or `~` where the terminal cannot show it.
    fn ellipsis(&self) -> &'static str {
        if self.unicode { "…" } else { "~" }
    }
}

// ── words ───────────────────────────────────────────────────────────────────

/// A moment as a distance from now: `now`, `in 12m`, `in 8h`, `6d ago`. Hours up to 48, then days.
/// `secs` is positive for the future. Exact times stay in `--json` and `-o wide`.
pub fn relative(secs: i64) -> String {
    let a = secs.unsigned_abs();
    let span = if a < 60 {
        return "now".to_owned();
    } else if a < 3600 {
        format!("{}m", a / 60)
    } else if a < 48 * 3600 {
        format!("{}h", a / 3600)
    } else {
        format!("{}d", a / 86_400)
    };
    if secs < 0 {
        format!("{span} ago")
    } else {
        format!("in {span}")
    }
}

/// `text` cut to `max` characters with the middle replaced by `…`, keeping the start and the end
/// (names differ at both): `outreach-web-0…prod.example`. Shorter text is returned as it is.
pub fn shorten(text: &str, max: usize, style: &Style) -> String {
    let len = text.chars().count();
    if len <= max {
        return text.to_owned();
    }
    let dots = style.ellipsis();
    if max == 0 {
        return String::new();
    }
    if max <= 2 {
        return text
            .chars()
            .take(max.saturating_sub(1))
            .chain(dots.chars())
            .collect();
    }
    let keep = max - 1;
    let head = keep.div_ceil(2);
    let tail = keep - head;
    let start: String = text.chars().take(head).collect();
    let end: String = text.chars().skip(len - tail).collect();
    format!("{start}{dots}{end}")
}

/// The status of a cert, node or route: the same words everywhere, worst first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Status {
    Expired,
    Failing,
    Unreachable,
    NeverIssued,
    Expiring,
    RenewDue,
    Unchecked,
    Ok,
    Disabled,
}

impl Status {
    /// Every status, worst first (the order rows sort in).
    pub const ALL: [Self; 9] = [
        Self::Expired,
        Self::Failing,
        Self::Unreachable,
        Self::NeverIssued,
        Self::Expiring,
        Self::RenewDue,
        Self::Unchecked,
        Self::Ok,
        Self::Disabled,
    ];

    /// The word shown.
    pub fn word(self) -> &'static str {
        match self {
            Self::Expired => "expired",
            Self::Failing => "failing",
            Self::Unreachable => "unreachable",
            Self::NeverIssued => "never issued",
            Self::Expiring => "expiring",
            Self::RenewDue => "renew due",
            Self::Unchecked => "unchecked",
            Self::Ok => "ok",
            Self::Disabled => "disabled",
        }
    }

    /// The status a word names.
    pub fn from_word(word: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|s| s.word() == word)
    }

    /// Its colour.
    pub fn tone(self) -> Tone {
        match self {
            Self::Expired | Self::Failing | Self::Unreachable | Self::NeverIssued => Tone::Broken,
            Self::Expiring | Self::RenewDue => Tone::Attention,
            Self::Unchecked | Self::Disabled => Tone::Secondary,
            Self::Ok => Tone::Good,
        }
    }

    /// A table cell: the word, in its colour.
    pub fn cell(self) -> Cell {
        Cell::toned(self.word(), self.tone())
    }
}

// ── tables ──────────────────────────────────────────────────────────────────

/// One column of a [`Table`].
#[derive(Debug, Clone)]
pub struct Column {
    pub header: &'static str,
    /// when the table is too wide, the column with the lowest priority is dropped first
    pub priority: u8,
    /// never dropped (the name and the status)
    pub keep: bool,
    /// may be shortened in the middle to make the table fit
    pub shrink: bool,
    /// shown only with `-o wide`
    pub wide_only: bool,
}

impl Column {
    /// A column that can be dropped, with this priority (higher stays longer).
    pub fn new(header: &'static str, priority: u8) -> Self {
        Self {
            header,
            priority,
            keep: false,
            shrink: false,
            wide_only: false,
        }
    }

    /// A column that is never dropped.
    #[must_use]
    pub fn keep(mut self) -> Self {
        self.keep = true;
        self
    }

    /// A column whose text may be shortened in the middle.
    #[must_use]
    pub fn shrink(mut self) -> Self {
        self.shrink = true;
        self
    }

    /// A column shown only with `-o wide`.
    #[must_use]
    pub fn wide(mut self) -> Self {
        self.wide_only = true;
        self
    }
}

/// One cell: text, and what it means (for its colour).
#[derive(Debug, Clone, Default)]
pub struct Cell {
    pub text: String,
    pub tone: Option<Tone>,
}

impl Cell {
    pub fn plain(text: impl Into<String>) -> Self {
        Self {
            text: text.into(),
            tone: None,
        }
    }

    pub fn toned(text: impl Into<String>, tone: Tone) -> Self {
        Self {
            text: text.into(),
            tone: Some(tone),
        }
    }

    /// Something that is not there: a dim `-`.
    pub fn none() -> Self {
        Self::toned("-", Tone::Secondary)
    }
}

impl From<&str> for Cell {
    fn from(text: &str) -> Self {
        Self::plain(text)
    }
}

impl From<String> for Cell {
    fn from(text: String) -> Self {
        Self::plain(text)
    }
}

/// How a table is shown.
#[derive(Debug, Clone, Copy)]
pub struct Layout {
    /// `-o wide`: the wide-only columns too, and no dropping or shortening
    pub wide: bool,
    /// false for `--no-headers`
    pub headers: bool,
}

impl Default for Layout {
    fn default() -> Self {
        Self {
            wide: false,
            headers: true,
        }
    }
}

/// Rows under a header, laid out to fit the terminal.
#[derive(Debug, Clone)]
pub struct Table {
    columns: Vec<Column>,
    rows: Vec<Vec<Cell>>,
}

const GAP: usize = 2;
/// A shortened column is never narrower than this.
const MIN_SHRUNK: usize = 8;

impl Table {
    pub fn new(columns: Vec<Column>) -> Self {
        Self {
            columns,
            rows: Vec::new(),
        }
    }

    /// Add a row (a cell per column; missing cells are empty).
    pub fn row(&mut self, cells: Vec<Cell>) {
        self.rows.push(cells);
    }

    pub fn is_empty(&self) -> bool {
        self.rows.is_empty()
    }

    /// `-o name`: the cells of one column, one per line.
    pub fn names(&self, column: usize) -> String {
        self.rows
            .iter()
            .filter_map(|r| r.get(column))
            .map(|c| format!("{}\n", c.text))
            .collect()
    }

    /// The table as text for this style.
    ///
    /// - no divider, no indent, two spaces between columns, a bold header
    /// - too wide for `style.width`: the droppable columns go lowest priority first, then the
    ///   widest shrinkable column is shortened in the middle; the columns marked `keep` stay
    /// - no width (a pipe), or `layout.wide`: nothing is dropped or shortened
    /// - the last column is not padded, so no line ends in spaces
    pub fn render(&self, style: &Style, layout: Layout) -> String {
        let mut shown: Vec<usize> = (0..self.columns.len())
            .filter(|&i| layout.wide || self.columns.get(i).is_some_and(|c| !c.wide_only))
            .collect();
        let natural = |i: usize| -> usize {
            let head = self
                .columns
                .get(i)
                .filter(|_| layout.headers)
                .map_or(0, |c| c.header.chars().count());
            self.rows
                .iter()
                .filter_map(|r| r.get(i))
                .map(|c| c.text.chars().count())
                .fold(head, usize::max)
        };
        let mut widths: Vec<usize> = shown.iter().map(|&i| natural(i)).collect();
        let total = |w: &[usize]| w.iter().sum::<usize>() + GAP * w.len().saturating_sub(1);

        if let (Some(limit), false) = (style.width, layout.wide) {
            // 1. drop the least important columns that may go
            while total(&widths) > limit {
                let victim = shown
                    .iter()
                    .enumerate()
                    .filter(|&(_, &c)| self.columns.get(c).is_some_and(|c| !c.keep))
                    // lowest priority first; of equal ones, the rightmost
                    .min_by_key(|&(pos, &c)| {
                        (
                            self.columns.get(c).map_or(0, |c| c.priority),
                            usize::MAX - pos,
                        )
                    })
                    .map(|(pos, _)| pos);
                let Some(pos) = victim else { break };
                shown.remove(pos);
                widths.remove(pos);
            }
            // 2. shorten the widest column that may be shortened
            while total(&widths) > limit {
                let over = total(&widths) - limit;
                let target = shown
                    .iter()
                    .enumerate()
                    .filter(|&(pos, &c)| {
                        self.columns.get(c).is_some_and(|c| c.shrink)
                            && widths.get(pos).is_some_and(|&w| w > MIN_SHRUNK)
                    })
                    .max_by_key(|&(pos, _)| widths.get(pos).copied().unwrap_or(0))
                    .map(|(pos, _)| pos);
                let Some(pos) = target else { break };
                if let Some(w) = widths.get_mut(pos) {
                    *w = w.saturating_sub(over).max(MIN_SHRUNK);
                }
            }
        }

        let mut out = String::new();
        if layout.headers {
            let cells: Vec<Cell> = shown
                .iter()
                .map(|&i| {
                    Cell::toned(
                        self.columns.get(i).map_or("", |c| c.header),
                        Tone::Structure,
                    )
                })
                .collect();
            Self::line(&mut out, style, &cells, &widths, &shown, &self.columns);
        }
        for r in &self.rows {
            let cells: Vec<Cell> = shown
                .iter()
                .map(|&i| r.get(i).cloned().unwrap_or_default())
                .collect();
            Self::line(&mut out, style, &cells, &widths, &shown, &self.columns);
        }
        out
    }

    fn line(
        out: &mut String,
        style: &Style,
        cells: &[Cell],
        widths: &[usize],
        shown: &[usize],
        columns: &[Column],
    ) {
        let last = cells.len().saturating_sub(1);
        for (n, cell) in cells.iter().enumerate() {
            let width = widths.get(n).copied().unwrap_or(0);
            let shrink = shown
                .get(n)
                .and_then(|&i| columns.get(i))
                .is_some_and(|c| c.shrink);
            let text = if shrink {
                shorten(&cell.text, width, style)
            } else {
                cell.text.clone()
            };
            let len = text.chars().count();
            match cell.tone {
                Some(tone) => out.push_str(&style.paint(tone, &text)),
                None => out.push_str(&text),
            }
            if n < last {
                out.extend(std::iter::repeat_n(' ', width.saturating_sub(len) + GAP));
            }
        }
        // a last cell that is empty leaves its separator behind: no trailing spaces
        while out.ends_with(' ') {
            out.pop();
        }
        out.push('\n');
    }
}

// ── key and value blocks ────────────────────────────────────────────────────

/// What `ca node show`, `ca cert show` and `ca route show` print: a bold title, then lines of a
/// dim key and its value, the keys aligned, sections apart by a blank line. A value is made of
/// cells, so a status word keeps its colour next to plain text (`expiring  in 8h`).
#[derive(Debug, Clone, Default)]
pub struct Block {
    rows: Vec<BlockRow>,
}

#[derive(Debug, Clone)]
enum BlockRow {
    Title(String),
    Gap,
    Pair(String, Vec<Cell>),
}

impl Block {
    pub fn new() -> Self {
        Self::default()
    }

    /// The first line, in bold.
    #[must_use]
    pub fn title(mut self, text: impl Into<String>) -> Self {
        self.rows.push(BlockRow::Title(text.into()));
        self
    }

    /// A blank line: the next lines are another section.
    #[must_use]
    pub fn gap(mut self) -> Self {
        self.rows.push(BlockRow::Gap);
        self
    }

    /// A key and its value, in cells.
    #[must_use]
    pub fn pair(mut self, key: impl Into<String>, value: Vec<Cell>) -> Self {
        self.rows.push(BlockRow::Pair(key.into(), value));
        self
    }

    /// A key and a plain value.
    #[must_use]
    pub fn text(self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.pair(key, vec![Cell::plain(value)])
    }

    /// A key and a value that is not there: a dim `-`.
    #[must_use]
    pub fn none(self, key: impl Into<String>) -> Self {
        self.pair(key, vec![Cell::none()])
    }

    /// The block as text: keys padded to the widest, two spaces before the value, no trailing
    /// spaces. Values are never cut: a long one wraps with the terminal.
    pub fn render(&self, style: &Style) -> String {
        let width = self
            .rows
            .iter()
            .filter_map(|r| match r {
                BlockRow::Pair(k, _) => Some(k.chars().count()),
                _ => None,
            })
            .max()
            .unwrap_or(0);
        let mut out = String::new();
        for row in &self.rows {
            match row {
                BlockRow::Title(t) => out.push_str(&style.paint(Tone::Structure, t)),
                BlockRow::Gap => {}
                BlockRow::Pair(k, cells) => {
                    out.push_str(&style.paint(Tone::Secondary, k));
                    out.extend(std::iter::repeat_n(' ', width - k.chars().count() + GAP));
                    let parts: Vec<String> = cells
                        .iter()
                        .map(|c| match c.tone {
                            Some(t) => style.paint(t, &c.text),
                            None => c.text.clone(),
                        })
                        .collect();
                    out.push_str(&parts.join("  "));
                }
            }
            while out.ends_with(' ') {
                out.pop();
            }
            out.push('\n');
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn env<'a>(vars: &'a [(&'a str, &'a str)]) -> impl Fn(&str) -> Option<String> + 'a {
        move |k| {
            vars.iter()
                .find(|(n, _)| *n == k)
                .map(|(_, v)| (*v).to_owned())
        }
    }

    fn style(vars: &[(&str, &str)], color: ColorMode, tty: bool, cols: Option<usize>) -> Style {
        Style::resolve(&env(vars), color, tty, cols, false)
    }

    #[test]
    fn colour_follows_the_terminal_no_color_and_the_flag() {
        let auto = ColorMode::Auto;
        assert!(style(&[], auto, true, None).color);
        assert!(
            !style(&[], auto, false, None).color,
            "a pipe is not coloured"
        );
        assert!(!style(&[("NO_COLOR", "1")], auto, true, None).color);
        assert!(
            style(&[("NO_COLOR", "")], auto, true, None).color,
            "empty NO_COLOR is unset"
        );
        assert!(
            !style(&[], ColorMode::Never, true, None).color,
            "--no-color"
        );
        // CLICOLOR_FORCE colours a pipe, but NO_COLOR and --no-color still win
        assert!(style(&[("CLICOLOR_FORCE", "1")], auto, false, None).color);
        assert!(!style(&[("CLICOLOR_FORCE", "0")], auto, false, None).color);
        assert!(
            !style(
                &[("CLICOLOR_FORCE", "1"), ("NO_COLOR", "1")],
                auto,
                false,
                None
            )
            .color
        );
        assert!(!style(&[("CLICOLOR_FORCE", "1")], ColorMode::Never, false, None).color);
        // --json: stdout is the document
        let j = Style::resolve(&env(&[("CLICOLOR_FORCE", "1")]), auto, true, None, true);
        assert!(!j.color);
    }

    #[test]
    fn symbols_follow_the_locale() {
        let u = |vars: &[(&str, &str)]| style(vars, ColorMode::Auto, true, None).unicode;
        assert!(u(&[("LANG", "en_US.UTF-8")]));
        assert!(u(&[("LC_ALL", "C.utf8")]));
        assert!(!u(&[("LANG", "C")]));
        assert!(!u(&[]));
        // the first of LC_ALL, LC_CTYPE, LANG that is set decides
        assert!(!u(&[("LC_ALL", "C"), ("LANG", "en_US.UTF-8")]));
        assert!(u(&[("LC_CTYPE", "en_US.UTF-8"), ("LANG", "C")]));
        assert_eq!(Mark::Success.symbol(true), "✔");
        assert_eq!(Mark::Success.symbol(false), "+");
        assert_eq!(Mark::Warning.symbol(true), "▲");
        assert_eq!(Mark::Warning.symbol(false), "!");
        assert_eq!(Mark::Error.symbol(true), "✖");
        assert_eq!(Mark::Error.symbol(false), "x");
        for m in [Mark::Success, Mark::Warning, Mark::Error, Mark::Progress] {
            assert!(m.symbol(false).is_ascii(), "{m:?}");
        }
    }

    #[test]
    fn width_comes_from_the_terminal_then_columns_then_80_and_a_pipe_has_none() {
        let w = |vars: &[(&str, &str)], tty, cols| style(vars, ColorMode::Auto, tty, cols).width;
        assert_eq!(w(&[], true, Some(132)), Some(132));
        assert_eq!(w(&[("COLUMNS", "100")], true, Some(132)), Some(132));
        assert_eq!(w(&[("COLUMNS", "100")], true, None), Some(100));
        assert_eq!(w(&[], true, None), Some(80));
        assert_eq!(w(&[("COLUMNS", "wide")], true, None), Some(80));
        assert_eq!(w(&[("COLUMNS", "0")], true, None), Some(80));
        assert_eq!(
            w(&[("COLUMNS", "100")], false, None),
            None,
            "piped: nothing is cut"
        );
    }

    #[test]
    fn paint_is_the_text_when_there_is_no_colour() {
        let on = Style {
            color: true,
            ..Style::PLAIN
        };
        assert_eq!(on.paint(Tone::Good, "ok"), "\x1b[32mok\x1b[0m");
        assert_eq!(on.paint(Tone::Broken, "x"), "\x1b[31mx\x1b[0m");
        assert_eq!(on.paint(Tone::Good, ""), "", "nothing to colour");
        assert_eq!(Style::PLAIN.paint(Tone::Good, "ok"), "ok");
        assert_eq!(Style::PLAIN.mark(Mark::Error), "✖");
    }

    #[test]
    fn times_are_relative() {
        assert_eq!(relative(0), "now");
        assert_eq!(relative(59), "now");
        assert_eq!(relative(-30), "now");
        assert_eq!(relative(60), "in 1m");
        assert_eq!(relative(3599), "in 59m");
        assert_eq!(relative(3600), "in 1h");
        assert_eq!(relative(8 * 3600), "in 8h");
        assert_eq!(relative(-(47 * 3600)), "47h ago");
        assert_eq!(relative(48 * 3600), "in 2d");
        assert_eq!(relative(-6 * 86_400 - 5), "6d ago");
        assert_eq!(relative(i64::MIN), "106751991167300d ago");
    }

    #[test]
    fn long_names_are_cut_in_the_middle() {
        let s = Style::PLAIN;
        assert_eq!(shorten("short", 10, &s), "short");
        assert_eq!(shorten("0123456789", 10, &s), "0123456789");
        assert_eq!(
            shorten("outreach-web-01.prod.example", 14, &s),
            "outreac…xample"
        );
        assert_eq!(shorten("0123456789", 6, &s), "012…89");
        assert_eq!(shorten("0123456789", 2, &s), "0…");
        assert_eq!(shorten("0123456789", 0, &s), "");
        let ascii = Style {
            unicode: false,
            ..Style::PLAIN
        };
        assert_eq!(shorten("0123456789", 6, &ascii), "012~89");
        for n in 0..14 {
            assert!(
                shorten("outreach-web-01.prod.example", n, &s)
                    .chars()
                    .count()
                    <= n
            );
        }
    }

    #[test]
    fn the_status_words_are_the_same_set_and_sort_worst_first() {
        let words: Vec<&str> = Status::ALL.iter().map(|s| s.word()).collect();
        assert_eq!(
            words,
            [
                "expired",
                "failing",
                "unreachable",
                "never issued",
                "expiring",
                "renew due",
                "unchecked",
                "ok",
                "disabled"
            ]
        );
        let mut sorted = Status::ALL;
        sorted.reverse();
        sorted.sort();
        assert_eq!(sorted, Status::ALL);
        for s in Status::ALL {
            assert_eq!(Status::from_word(s.word()), Some(s));
        }
        assert_eq!(Status::from_word("fine"), None);
        assert_eq!(Status::Ok.tone(), Tone::Good);
        assert_eq!(Status::Expiring.tone(), Tone::Attention);
        assert_eq!(Status::Failing.tone(), Tone::Broken);
        assert_eq!(Status::Disabled.tone(), Tone::Secondary);
    }

    fn certs() -> Table {
        let mut t = Table::new(vec![
            Column::new("CERT", 9).keep().shrink(),
            Column::new("NODE", 6),
            Column::new("STATUS", 9).keep(),
            Column::new("EXPIRES", 7),
            Column::new("TYPE", 3),
            Column::new("PROFILE", 2),
            Column::new("GROUP", 1),
        ]);
        t.row(vec![
            "api-internal-2".into(),
            "app-01".into(),
            Status::Expiring.cell(),
            "in 8h".into(),
            "server".into(),
            "default".into(),
            Cell::none(),
        ]);
        t.row(vec![
            "web".into(),
            "outreach-01".into(),
            Status::Ok.cell(),
            "in 6d".into(),
            "client".into(),
            "mtls-short".into(),
            "web/outreach".into(),
        ]);
        t
    }

    #[test]
    fn a_table_that_fits_is_left_alone() {
        let text = certs().render(&Style::PLAIN, Layout::default());
        assert_eq!(
            text.lines().next(),
            Some("CERT            NODE         STATUS    EXPIRES  TYPE    PROFILE     GROUP")
        );
        assert!(
            text.lines().all(|l| !l.ends_with(' ')),
            "no trailing spaces:\n{text}"
        );
        let wide = Style {
            width: Some(200),
            ..Style::PLAIN
        };
        assert_eq!(certs().render(&wide, Layout::default()), text);
    }

    #[test]
    fn a_narrow_table_drops_the_least_important_columns_first() {
        let at = |w: usize| {
            let s = Style {
                width: Some(w),
                ..Style::PLAIN
            };
            let t = certs().render(&s, Layout::default());
            t.lines().next().unwrap_or("").to_owned()
        };
        // the whole table is 80 wide: GROUP goes first, then PROFILE, then TYPE
        assert_eq!(
            at(79),
            "CERT            NODE         STATUS    EXPIRES  TYPE    PROFILE"
        );
        assert_eq!(
            at(60),
            "CERT            NODE         STATUS    EXPIRES  TYPE"
        );
        assert_eq!(at(50), "CERT            NODE         STATUS    EXPIRES");
        // then the next least important: NODE (priority 6) before EXPIRES (7)
        assert_eq!(at(38), "CERT            STATUS    EXPIRES");
        // the name and the status stay, however narrow (the name is shortened to its floor)
        assert_eq!(at(10), "CERT      STATUS");
    }

    #[test]
    fn then_the_widest_shrinkable_column_is_shortened() {
        let mut t = Table::new(vec![
            Column::new("NAME", 9).keep().shrink(),
            Column::new("STATUS", 9).keep(),
        ]);
        t.row(vec![
            "outreach-web-01.prod.example".into(),
            Status::Ok.cell(),
        ]);
        let s = Style {
            width: Some(24),
            ..Style::PLAIN
        };
        let text = t.render(&s, Layout::default());
        assert!(text.lines().all(|l| l.chars().count() <= 24), "{text}");
        assert!(text.contains('…'), "{text}");
        assert!(text.contains("ok"), "{text}");
        // never below the floor: it overflows rather than hiding the name
        let tiny = Style {
            width: Some(5),
            ..Style::PLAIN
        };
        let text = t.render(&tiny, Layout::default());
        assert!(text.contains("STATUS") && text.lines().nth(1).is_some_and(|l| l.contains('…')));
    }

    #[test]
    fn a_pipe_and_wide_mode_cut_nothing() {
        let piped = certs().render(&Style::PLAIN, Layout::default());
        assert!(piped.contains("GROUP") && piped.contains("web/outreach"));
        let narrow = Style {
            width: Some(20),
            ..Style::PLAIN
        };
        let wide = certs().render(
            &narrow,
            Layout {
                wide: true,
                headers: true,
            },
        );
        assert_eq!(wide, piped);
    }

    #[test]
    fn wide_columns_appear_only_with_wide_and_headers_can_go() {
        let mut t = Table::new(vec![
            Column::new("ID", 9).keep(),
            Column::new("EXPIRES", 5),
            Column::new("NOT AFTER", 1).wide(),
        ]);
        t.row(vec![
            "a".into(),
            "in 8h".into(),
            "2026-12-15T18:00:00Z".into(),
        ]);
        let s = Style::PLAIN;
        assert_eq!(t.render(&s, Layout::default()), "ID  EXPIRES\na   in 8h\n");
        assert_eq!(
            t.render(
                &s,
                Layout {
                    wide: true,
                    headers: true
                }
            ),
            "ID  EXPIRES  NOT AFTER\na   in 8h    2026-12-15T18:00:00Z\n"
        );
        // without a header, the widths come from the rows alone
        assert_eq!(
            t.render(
                &s,
                Layout {
                    wide: false,
                    headers: false
                }
            ),
            "a  in 8h\n"
        );
        assert_eq!(t.names(0), "a\n");
    }

    #[test]
    fn a_block_aligns_its_keys_and_keeps_colour_to_the_words() {
        let b = Block::new()
            .title("api-internal-2")
            .pair(
                "status",
                vec![Status::Expiring.cell(), Cell::plain("in 8h")],
            )
            .text("node", "app-01")
            .gap()
            .text("last renewed", "6d ago")
            .none("last error");
        assert_eq!(
            b.render(&Style::PLAIN),
            "api-internal-2\nstatus        expiring  in 8h\nnode          app-01\n\nlast renewed  6d ago\nlast error    -\n"
        );
        let on = Style {
            color: true,
            ..Style::PLAIN
        };
        let text = b.render(&on);
        assert!(text.starts_with("\x1b[1mapi-internal-2\x1b[0m\n\x1b[2mstatus\x1b[0m        \x1b[33mexpiring\x1b[0m  in 8h\n"), "{text:?}");
        assert!(text.lines().all(|l| !l.ends_with(' ')));
        assert_eq!(Block::new().render(&Style::PLAIN), "");
    }

    #[test]
    fn colour_goes_round_the_text_and_not_the_padding() {
        let on = Style {
            color: true,
            ..Style::PLAIN
        };
        let text = certs().render(&on, Layout::default());
        let first = text.lines().next().unwrap_or("");
        assert!(first.starts_with("\x1b[1mCERT\x1b[0m  "), "{first:?}");
        let row = text.lines().nth(1).unwrap_or("");
        assert!(row.contains("\x1b[33mexpiring\x1b[0m"), "{row:?}");
        assert!(row.contains("\x1b[2m-\x1b[0m"), "the dim dash: {row:?}");
        // once the escapes are gone, it is the plain table
        let strip = |s: &str| {
            let mut out = String::new();
            let mut esc = false;
            for ch in s.chars() {
                match (esc, ch) {
                    (false, '\x1b') => esc = true,
                    (true, 'm') => esc = false,
                    (false, c) => out.push(c),
                    (true, _) => {}
                }
            }
            out
        };
        assert_eq!(
            strip(&text),
            certs().render(&Style::PLAIN, Layout::default())
        );
    }
}
