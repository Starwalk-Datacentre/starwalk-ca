//! The tabbed shell of `ca tui`: one screen with a header bar, tabs, a body and a hint line.
//!
//! - **Header**: the CA's name, its role, the clock, and the counts of certs and nodes by status.
//! - **Tabs** on the number keys, `Tab` and the arrows: Overview, Certs, Nodes, Routes, Renew, HA,
//!   Doctor and Audit.
//! - **Certs, Nodes, Routes, Renew and Audit** are tables in the words and colours of the CLI
//!   (`render::Status`), most with a detail pane for the selected row; **HA** and **Doctor** are
//!   pages. The last five tabs are in `panels.rs`.
//! - **Three widths** (docs/output.md): 120 columns or more shows table and detail side by side;
//!   80 to 119 the table alone, `enter` opening the detail on top; under 80 a compact table.
//!
//! Like the rest of the TUI it only runs `ca ... --json` and ordinary `ca` commands. The old
//! main menu is still there under `m`.

use std::time::Duration;

use ca_core::json::{Value, get};
use ca_core::render::{Mark, Status, Style as CaStyle, Tone, relative};
use ratatui::Frame;
use ratatui::crossterm::event::{KeyCode, KeyEvent};
use ratatui::layout::{Alignment, Constraint, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Clear, Paragraph, Row, Table, TableState};

use super::{Tui, get_str, get_str_opt};

mod panels;

const TABS: [&str; 8] = [
    "Overview", "Certs", "Nodes", "Routes", "Renew", "HA", "Doctor", "Audit",
];
const TABS_COMPACT: [&str; 8] = ["Ov", "Cert", "Node", "Rte", "Rnw", "HA", "Doc", "Log"];
const OVERVIEW: usize = 0;
const CERTS: usize = 1;
const NODES: usize = 2;
const ROUTES: usize = 3;
const RENEW: usize = 4;
const HA: usize = 5;
const DOCTOR: usize = 6;
const AUDIT: usize = 7;

/// The tabs that are a table of rows (a selection, a filter).
fn is_table(tab: usize) -> bool {
    matches!(tab, CERTS | NODES | ROUTES | RENEW | AUDIT)
}

/// How wide the terminal is, in the three layouts of docs/output.md.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Width {
    /// 120 columns or more: table and detail side by side
    Wide,
    /// 80 to 119: the table, the detail on top of it
    Medium,
    /// under 80: status symbol, name and expiry
    Compact,
}

fn width_of(cols: u16) -> Width {
    if cols >= 120 {
        Width::Wide
    } else if cols >= 80 {
        Width::Medium
    } else {
        Width::Compact
    }
}

/// What the shell shows and where the user is in it.
struct Shell {
    tab: usize,
    /// the selected row of each tab
    sel: [usize; 8],
    filter: String,
    /// the detail on top of the table (medium and compact widths)
    detail: bool,
    help: bool,
    status: Option<Value>,
    ha: Option<Value>,
    /// `ca ha status`, as the classic screen's lines
    ha_lines: Vec<String>,
    /// `ca renew --due --dry-run`: what the timer would renew
    due: Option<Value>,
    /// `ca doctor` (read when the tab is opened), and whether it lists the passing checks
    doctor: Option<Value>,
    doctor_all: bool,
    /// `ca audit --tail 200`
    audit: Option<Value>,
    /// the first line shown of a page (Doctor), and the furthest it can go (set when drawn)
    scroll: usize,
    scroll_max: std::cell::Cell<usize>,
    /// why the status could not be read
    err: String,
    style: CaStyle,
}

/// A cert or a node, as a row: its status word and the JSON it came from.
struct Row2<'a> {
    status: Status,
    v: &'a Value,
}

impl Shell {
    fn array(&self, key: &str) -> &[Value] {
        self.status
            .as_ref()
            .and_then(|s| get(s, key))
            .and_then(Value::as_array)
            .map_or(&[], Vec::as_slice)
    }

    fn matches(&self, v: &Value, keys: &[&str]) -> bool {
        if self.filter.is_empty() {
            return true;
        }
        let f = self.filter.to_lowercase();
        keys.iter()
            .any(|k| get_str(v, k).to_lowercase().contains(&f))
    }

    /// The certs, worst first (then soonest to expire), filtered.
    fn cert_rows(&self) -> Vec<Row2<'_>> {
        let mut rows: Vec<Row2<'_>> = self
            .array("certs")
            .iter()
            .filter(|c| self.matches(c, &["id", "node", "service", "route"]))
            .map(|c| Row2 {
                status: super::super::view::cert_status(c),
                v: c,
            })
            .collect();
        rows.sort_by_key(|r| {
            (
                r.status,
                get(r.v, "hours_left")
                    .and_then(Value::as_i64)
                    .unwrap_or(i64::MIN),
                get_str(r.v, "id"),
            )
        });
        rows
    }

    /// The nodes, worst first, filtered.
    fn node_rows(&self) -> Vec<Row2<'_>> {
        let mut rows: Vec<Row2<'_>> = self
            .array("nodes")
            .iter()
            .filter(|n| self.matches(n, &["name", "ip"]))
            .map(|n| Row2 {
                status: super::super::status::node_row_status(n),
                v: n,
            })
            .collect();
        rows.sort_by_key(|r| (r.status, get_str(r.v, "name")));
        rows
    }

    fn rows_len(&self) -> usize {
        match self.tab {
            CERTS => self.cert_rows().len(),
            NODES => self.node_rows().len(),
            ROUTES => self.route_rows().len(),
            RENEW => self.renew_rows().len(),
            AUDIT => self.audit_rows().len(),
            _ => 0,
        }
    }

    fn selected(&self) -> usize {
        let n = self.rows_len();
        self.sel
            .get(self.tab)
            .copied()
            .unwrap_or(0)
            .min(n.saturating_sub(1))
    }
}

// ═══ Drawing ═════════════════════════════════════════════════════════════

fn tone_style(tone: Tone, color: bool) -> Style {
    if !color {
        return match tone {
            Tone::Structure => Style::default().add_modifier(Modifier::BOLD),
            _ => Style::default(),
        };
    }
    match tone {
        Tone::Good => Style::default().fg(Color::Green),
        Tone::Attention => Style::default().fg(Color::Yellow),
        Tone::Broken => Style::default().fg(Color::Red),
        Tone::Secondary => Style::default().add_modifier(Modifier::DIM),
        Tone::Structure => Style::default().add_modifier(Modifier::BOLD),
    }
}

fn mark_for(status: Status, unicode: bool) -> &'static str {
    match status.tone() {
        Tone::Good => Mark::Success.symbol(unicode),
        Tone::Attention => Mark::Warning.symbol(unicode),
        Tone::Broken => Mark::Error.symbol(unicode),
        _ => "-",
    }
}

/// `✔ ok` in its colour: the mark, then the word.
fn status_span(sh: &Shell, status: Status) -> Span<'static> {
    Span::styled(
        format!("{} {}", mark_for(status, sh.style.unicode), status.word()),
        tone_style(status.tone(), sh.style.color),
    )
}

fn role_of(ha: Option<&Value>) -> &'static str {
    match ha.and_then(|h| get(h, "role")).and_then(Value::as_str) {
        Some("primary") => "primary",
        Some("standby") => "standby",
        Some("fenced") => "FENCED",
        _ => "standalone",
    }
}

fn clock() -> String {
    let now = ca_core::time::Utc::from_unix(ca_core::time::now());
    format!("{:02}:{:02} UTC", now.hour, now.minute)
}

/// `2026-12-16 10:24 UTC`
fn clock_utc() -> String {
    ca_core::time::Utc::from_unix(ca_core::time::now()).minute_utc()
}

/// How many rows have a status of each tone: (good, attention, broken).
fn tones(rows: &[Row2<'_>]) -> (usize, usize, usize) {
    let n = |t: Tone| rows.iter().filter(|r| r.status.tone() == t).count();
    (n(Tone::Good), n(Tone::Attention), n(Tone::Broken))
}

fn counts_spans(sh: &Shell, label: &str, rows: &[Row2<'_>]) -> Vec<Span<'static>> {
    let u = sh.style.unicode;
    let (ok, warn, bad) = tones(rows);
    let c = sh.style.color;
    let mut s = vec![Span::raw(format!("{label} {} ", rows.len()))];
    s.push(Span::styled(
        format!("{} {ok} ", Mark::Success.symbol(u)),
        tone_style(Tone::Good, c),
    ));
    if warn > 0 {
        s.push(Span::styled(
            format!("{} {warn} ", Mark::Warning.symbol(u)),
            tone_style(Tone::Attention, c),
        ));
    }
    if bad > 0 {
        s.push(Span::styled(
            format!("{} {bad} ", Mark::Error.symbol(u)),
            tone_style(Tone::Broken, c),
        ));
    }
    s
}

fn draw_header(f: &mut Frame, area: Rect, sh: &Shell, width: Width) {
    let name = sh
        .status
        .as_ref()
        .map(|s| get_str(s, "ca_name"))
        .filter(|n| !n.is_empty())
        .unwrap_or_else(|| "StarWalk CA".to_owned());
    let left = Line::from(vec![
        Span::styled(name, Style::default().add_modifier(Modifier::BOLD)),
        Span::raw(format!("  {}  {}", role_of(sh.ha.as_ref()), clock())),
    ]);
    let bar = Style::default().add_modifier(Modifier::REVERSED);
    f.render_widget(Paragraph::new(left).style(bar), area);
    if width != Width::Compact {
        let certs = sh.cert_rows();
        let nodes = sh.node_rows();
        let mut right = counts_spans(sh, "certs", &certs);
        right.push(Span::raw("  "));
        right.extend(counts_spans(sh, "nodes", &nodes));
        f.render_widget(
            Paragraph::new(Line::from(right))
                .alignment(Alignment::Right)
                .style(bar),
            area,
        );
    }
}

fn draw_tabs(f: &mut Frame, area: Rect, sh: &Shell, width: Width) {
    let names = if width == Width::Compact {
        &TABS_COMPACT
    } else {
        &TABS
    };
    let mut spans = Vec::new();
    for (i, n) in names.iter().enumerate() {
        let label = format!("{} {n}", i + 1);
        let style = if i == sh.tab {
            Style::default()
                .add_modifier(Modifier::BOLD)
                .add_modifier(Modifier::UNDERLINED)
        } else {
            Style::default().add_modifier(Modifier::DIM)
        };
        spans.push(Span::styled(label, style));
        spans.push(Span::raw("  "));
    }
    f.render_widget(Paragraph::new(Line::from(spans)), area);
}

fn draw_hint(f: &mut Frame, area: Rect, sh: &Shell, width: Width) {
    let text = match (sh.tab, width) {
        (OVERVIEW, _) => "1-8 or tab: switch   m classic menu   ? help   q quit",
        (CERTS | NODES, Width::Wide) => {
            "/ filter   r renew selected   enter actions   ? help   q quit"
        }
        (CERTS | NODES, _) => "/ filter   r renew   enter detail   ? help   q quit",
        (ROUTES, Width::Wide) => "/ filter   a add   r renew   enter actions   ? help   q quit",
        (ROUTES, _) => "/ filter   a add   r renew   enter detail   ? help   q quit",
        (RENEW, _) => "/ filter   d due   A all   enter renew selected   ? help   q quit",
        (HA, _) => match role_of(sh.ha.as_ref()) {
            "primary" => "s sync now   l ask the standby   R refresh   ? help   q quit",
            "standby" => "p promote   R refresh   ? help   q quit",
            _ => "R refresh   ? help   q quit",
        },
        (DOCTOR, _) => "up/down scroll   a passing checks   R run again   ? help   q quit",
        (AUDIT, Width::Wide) => "/ filter   up/down move   R refresh   ? help   q quit",
        (AUDIT, _) => "/ filter   enter detail   R refresh   ? help   q quit",
        _ => "1-8 or tab: switch   ? help   q quit",
    };
    f.render_widget(
        Paragraph::new(Span::styled(
            text,
            Style::default().add_modifier(Modifier::DIM),
        )),
        area,
    );
}

fn header_row(cells: &[&'static str]) -> Row<'static> {
    Row::new(cells.to_vec()).style(Style::default().add_modifier(Modifier::BOLD))
}

fn expiry(v: &Value) -> String {
    match get(v, "hours_left").and_then(Value::as_i64) {
        Some(h) => relative(h * 3600),
        None => "-".to_owned(),
    }
}

fn seen(v: &Value, key: &str) -> String {
    match get(v, key)
        .and_then(Value::as_str)
        .and_then(ca_core::time::parse_iso)
    {
        Some(t) => relative(t - ca_core::time::now()),
        None => "-".to_owned(),
    }
}

/// An error text without the internal `[✗] ` or `[!] ` prefix an agent's note carries.
fn clean(s: &str) -> String {
    s.replace("[✗] ", "").replace("[!] ", "")
}

fn highlight() -> Style {
    Style::default().add_modifier(Modifier::REVERSED)
}

fn draw_certs_table(f: &mut Frame, area: Rect, sh: &Shell, width: Width) {
    let rows = sh.cert_rows();
    if rows.is_empty() {
        let msg = if sh.filter.is_empty() {
            "No certs yet. Add one from the classic menu (m) or with ca cert add."
        } else {
            "No cert matches the filter."
        };
        f.render_widget(Paragraph::new(msg), area);
        return;
    }
    let compact = width == Width::Compact;
    let body: Vec<Row> = rows
        .iter()
        .map(|r| {
            let id = get_str(r.v, "id");
            let st = status_span(sh, r.status);
            if compact {
                Row::new(vec![
                    ratatui::widgets::Cell::from(id),
                    ratatui::widgets::Cell::from(Line::from(st)),
                    ratatui::widgets::Cell::from(expiry(r.v)),
                ])
            } else {
                Row::new(vec![
                    ratatui::widgets::Cell::from(id),
                    ratatui::widgets::Cell::from(get_str(r.v, "node")),
                    ratatui::widgets::Cell::from(Line::from(st)),
                    ratatui::widgets::Cell::from(expiry(r.v)),
                ])
            }
        })
        .collect();
    let (head, widths) = if compact {
        (
            header_row(&["NAME", "STATUS", "EXPIRY"]),
            vec![
                Constraint::Min(8),
                Constraint::Length(14),
                Constraint::Length(8),
            ],
        )
    } else {
        (
            header_row(&["NAME", "NODE", "STATUS", "EXPIRY"]),
            vec![
                Constraint::Max(30),
                Constraint::Length(14),
                Constraint::Length(16),
                Constraint::Length(10),
            ],
        )
    };
    let table = Table::new(body, widths)
        .header(head)
        .row_highlight_style(highlight());
    let mut state = TableState::default().with_selected(Some(sh.selected()));
    f.render_stateful_widget(table, area, &mut state);
}

fn draw_nodes_table(f: &mut Frame, area: Rect, sh: &Shell, width: Width) {
    let rows = sh.node_rows();
    if rows.is_empty() {
        let msg = if sh.filter.is_empty() {
            "No nodes yet. Add one from the classic menu (m) or with ca node add."
        } else {
            "No node matches the filter."
        };
        f.render_widget(Paragraph::new(msg), area);
        return;
    }
    let compact = width == Width::Compact;
    let body: Vec<Row> = rows
        .iter()
        .map(|r| {
            let name = get_str(r.v, "name");
            let st = ratatui::widgets::Cell::from(Line::from(status_span(sh, r.status)));
            if compact {
                Row::new(vec![
                    ratatui::widgets::Cell::from(name),
                    st,
                    ratatui::widgets::Cell::from(seen(r.v, "last_seen")),
                ])
            } else {
                Row::new(vec![
                    ratatui::widgets::Cell::from(name),
                    ratatui::widgets::Cell::from(get_str(r.v, "ip")),
                    st,
                    ratatui::widgets::Cell::from(get_str_opt(r.v, "agent").unwrap_or("-".into())),
                    ratatui::widgets::Cell::from(seen(r.v, "last_seen")),
                ])
            }
        })
        .collect();
    let (head, widths) = if compact {
        (
            header_row(&["NAME", "STATUS", "SEEN"]),
            vec![
                Constraint::Min(8),
                Constraint::Length(14),
                Constraint::Length(8),
            ],
        )
    } else {
        (
            header_row(&["NAME", "ADDRESS", "STATUS", "AGENT", "SEEN"]),
            vec![
                Constraint::Max(24),
                Constraint::Length(16),
                Constraint::Length(16),
                Constraint::Length(12),
                Constraint::Length(10),
            ],
        )
    };
    let table = Table::new(body, widths)
        .header(head)
        .row_highlight_style(highlight());
    let mut state = TableState::default().with_selected(Some(sh.selected()));
    f.render_stateful_widget(table, area, &mut state);
}

fn pair(key: &str, value: impl Into<String>) -> Line<'static> {
    Line::from(vec![
        Span::styled(
            format!("{key:<10}"),
            Style::default().add_modifier(Modifier::DIM),
        ),
        Span::raw(value.into()),
    ])
}

/// The detail of the selected row: what `ca cert show` and `ca node show` print, in short.
fn detail_lines(sh: &Shell) -> (String, Vec<Line<'static>>) {
    let none = || ("Nothing selected".to_owned(), Vec::new());
    match sh.tab {
        CERTS => {
            let rows = sh.cert_rows();
            let Some(r) = rows.get(sh.selected()) else {
                return none();
            };
            let mut l = vec![
                Line::from(vec![
                    Span::styled(
                        format!("{:<10}", "Status"),
                        Style::default().add_modifier(Modifier::DIM),
                    ),
                    status_span(sh, r.status),
                ]),
                pair("Node", get_str(r.v, "node")),
                pair("Service", get_str(r.v, "service")),
            ];
            if let Some(route) = get_str_opt(r.v, "route") {
                l.push(pair("Route", route));
            }
            l.push(pair(
                "Enabled",
                if get(r.v, "enabled") == Some(&Value::Bool(false)) {
                    "no"
                } else {
                    "yes"
                },
            ));
            l.push(pair("Expires", expiry(r.v)));
            l.push(pair("Renewed", seen(r.v, "last_success")));
            l.push(pair("Tried", seen(r.v, "last_attempt")));
            l.push(pair("Type", get_str(r.v, "type")));
            l.push(pair(
                "Profile",
                get_str_opt(r.v, "profile").unwrap_or("-".into()),
            ));
            if let Some(g) = get_str_opt(r.v, "group") {
                l.push(pair("Group", g));
            }
            if let Some(serial) = get_str_opt(r.v, "serial") {
                l.push(pair("Serial", serial));
            }
            let failures = get(r.v, "failures").and_then(Value::as_i64).unwrap_or(0);
            if failures > 0 {
                l.push(pair("Failures", failures.to_string()));
            }
            if let Some(e) = get_str_opt(r.v, "last_error") {
                l.push(Line::default());
                l.push(Line::from(Span::styled(
                    format!("{} {}", Mark::Error.symbol(sh.style.unicode), clean(&e)),
                    tone_style(Tone::Broken, sh.style.color),
                )));
            }
            (get_str(r.v, "id"), l)
        }
        NODES => {
            let rows = sh.node_rows();
            let Some(r) = rows.get(sh.selected()) else {
                return none();
            };
            let mut l = vec![
                Line::from(vec![
                    Span::styled(
                        format!("{:<10}", "Status"),
                        Style::default().add_modifier(Modifier::DIM),
                    ),
                    status_span(sh, r.status),
                ]),
                pair(
                    "Address",
                    format!("{}:{}", get_str(r.v, "ip"), get_str(r.v, "port")),
                ),
                pair("Distro", get_str(r.v, "distro")),
                pair("Agent", get_str_opt(r.v, "agent").unwrap_or("-".into())),
                pair("Seen", seen(r.v, "last_seen")),
                pair("Checked", seen(r.v, "last_check")),
            ];
            // what is on it: the certs the status lists for this node
            let name = get_str(r.v, "name");
            let on: Vec<Row2<'_>> = sh
                .array("certs")
                .iter()
                .filter(|c| get_str(c, "node") == name)
                .map(|c| Row2 {
                    status: super::super::view::cert_status(c),
                    v: c,
                })
                .collect();
            l.push(pair("Certs", cert_summary(&on)));
            if let Some(e) = get_str_opt(r.v, "error") {
                l.push(Line::default());
                l.push(Line::from(Span::styled(
                    format!("{} {}", Mark::Error.symbol(sh.style.unicode), clean(&e)),
                    tone_style(Tone::Broken, sh.style.color),
                )));
            }
            (get_str(r.v, "name"), l)
        }
        ROUTES => panels::route_detail(sh),
        AUDIT => panels::audit_detail(sh),
        _ => none(),
    }
}

fn draw_detail(f: &mut Frame, area: Rect, sh: &Shell, wide: bool) {
    let (title, mut lines) = detail_lines(sh);
    if !lines.is_empty() && sh.tab != AUDIT {
        lines.push(Line::default());
        lines.push(Line::from(vec![
            Span::styled("r", Style::default().add_modifier(Modifier::BOLD)),
            Span::raw(" renew now    "),
            Span::styled("enter", Style::default().add_modifier(Modifier::BOLD)),
            Span::raw(if wide { " more actions" } else { " actions" }),
        ]));
    }
    let block = Block::default()
        .borders(if wide { Borders::LEFT } else { Borders::ALL })
        .title(Span::styled(
            format!(" {title} "),
            Style::default().add_modifier(Modifier::BOLD),
        ));
    if !wide {
        f.render_widget(Clear, area);
    }
    f.render_widget(Paragraph::new(lines).block(block), area);
}

/// What needs attention first, then the counts, for the Overview tab.
fn draw_overview(f: &mut Frame, area: Rect, sh: &Shell) {
    let u = sh.style.unicode;
    let c = sh.style.color;
    let mut lines: Vec<Line<'static>> = Vec::new();
    if sh.status.is_none() {
        lines.push(Line::from(Span::styled(
            format!("{} cannot read the status", Mark::Error.symbol(u)),
            tone_style(Tone::Broken, c),
        )));
        for l in sh.err.lines() {
            lines.push(Line::from(format!("  {l}")));
        }
        f.render_widget(Paragraph::new(lines), area);
        return;
    }
    let certs = sh.cert_rows();
    let nodes = sh.node_rows();
    let mut attention: Vec<Line<'static>> = Vec::new();
    for r in certs
        .iter()
        .filter(|r| matches!(r.status.tone(), Tone::Attention | Tone::Broken))
    {
        // an error, or when it expires; nothing for a cert that was never issued (no expiry)
        let why = get_str_opt(r.v, "last_error").map_or_else(|| expiry(r.v), |e| clean(&e));
        let why = if why == "-" { String::new() } else { why };
        let mark = if r.status.tone() == Tone::Broken {
            Mark::Error
        } else {
            Mark::Warning
        };
        attention.push(Line::from(vec![
            Span::styled(
                format!("{} ", mark.symbol(u)),
                tone_style(r.status.tone(), c),
            ),
            Span::raw(
                format!(
                    "{} ({}/{}): {} {}",
                    get_str(r.v, "id"),
                    get_str(r.v, "node"),
                    get_str(r.v, "service"),
                    r.status.word(),
                    why
                )
                .trim_end()
                .to_owned(),
            ),
        ]));
    }
    for r in nodes
        .iter()
        .filter(|r| matches!(r.status.tone(), Tone::Attention | Tone::Broken))
    {
        let why = get_str_opt(r.v, "error")
            .map(|e| clean(&e))
            .unwrap_or_default();
        attention.push(Line::from(vec![
            Span::styled(
                format!("{} ", Mark::Error.symbol(u)),
                tone_style(r.status.tone(), c),
            ),
            Span::raw(format!(
                "node {}: {} {why}",
                get_str(r.v, "name"),
                r.status.word()
            )),
        ]));
    }
    lines.push(Line::from(Span::styled(
        "Needs attention",
        Style::default().add_modifier(Modifier::BOLD),
    )));
    if attention.is_empty() {
        lines.push(Line::from(Span::styled(
            format!("{} nothing needs attention", Mark::Success.symbol(u)),
            tone_style(Tone::Good, c),
        )));
    } else {
        lines.extend(attention);
    }
    lines.push(Line::default());
    lines.push(pair("Certs", cert_summary(&certs)));
    lines.push(pair("Nodes", cert_summary(&nodes)));
    lines.push(pair("Role", role_of(sh.ha.as_ref())));
    f.render_widget(Paragraph::new(lines), area);
}

/// `3 ok, 1 expiring, 1 failing`: how many of each status, worst first.
fn cert_summary(rows: &[Row2<'_>]) -> String {
    if rows.is_empty() {
        return "none".to_owned();
    }
    let parts: Vec<String> = Status::ALL
        .iter()
        .filter_map(|s| {
            let n = rows.iter().filter(|r| r.status == *s).count();
            (n > 0).then(|| format!("{n} {}", s.word()))
        })
        .collect();
    parts.join(", ")
}

fn draw_help(f: &mut Frame, area: Rect) {
    let rows = [
        ("1-8, tab", "switch tabs"),
        ("up, down", "move in a table"),
        ("/", "filter the rows (empty clears)"),
        ("r", "renew the selected cert, node or route"),
        ("a", "add a route (Routes); show passing checks (Doctor)"),
        ("d, A", "renew what is due, or everything (Renew)"),
        ("s, l, p", "sync, ask the standby, promote (HA)"),
        (
            "enter",
            "actions for the row (the detail first on a narrow terminal)",
        ),
        ("m", "the classic menu: every screen and action"),
        ("R", "read the status again"),
        ("q, esc", "close this, then quit"),
    ];
    let lines: Vec<Line<'static>> = rows
        .iter()
        .map(|(k, d)| {
            Line::from(vec![
                Span::styled(
                    format!("{k:<10}"),
                    Style::default().add_modifier(Modifier::BOLD),
                ),
                Span::raw((*d).to_owned()),
            ])
        })
        .collect();
    f.render_widget(Clear, area);
    f.render_widget(
        Paragraph::new(lines).block(Block::default().borders(Borders::ALL).title(" Keys ")),
        area,
    );
}

fn overlay_area(body: Rect) -> Rect {
    let h = (body.height * 2 / 3).clamp(8, body.height);
    Rect::new(body.x, body.y + body.height - h, body.width, h)
}

fn draw(f: &mut Frame, sh: &Shell) {
    let area = f.area();
    let width = width_of(area.width);
    let [header, tabs, body, hint] = Layout::vertical([
        Constraint::Length(1),
        Constraint::Length(1),
        Constraint::Min(1),
        Constraint::Length(1),
    ])
    .areas(area);
    draw_header(f, header, sh, width);
    draw_tabs(f, tabs, sh, width);
    match sh.tab {
        OVERVIEW => draw_overview(f, body, sh),
        RENEW => panels::draw_renew(f, body, sh, width),
        HA => panels::draw_ha(f, body, sh),
        DOCTOR => panels::draw_doctor(f, body, sh),
        CERTS | NODES | ROUTES | AUDIT => {
            let table = |f: &mut Frame, a: Rect| match sh.tab {
                CERTS => draw_certs_table(f, a, sh, width),
                NODES => draw_nodes_table(f, a, sh, width),
                ROUTES => panels::draw_routes_table(f, a, sh, width),
                _ => panels::draw_audit_table(f, a, sh, width),
            };
            if width == Width::Wide {
                let [left, right] =
                    Layout::horizontal([Constraint::Percentage(58), Constraint::Percentage(42)])
                        .areas(body);
                table(f, left);
                draw_detail(f, right, sh, true);
            } else {
                table(f, body);
                if sh.detail {
                    draw_detail(f, overlay_area(body), sh, false);
                }
            }
        }
        _ => {}
    }
    if sh.help {
        draw_help(f, overlay_area(body));
    }
    draw_hint(f, hint, sh, width);
}

// ═══ The loop ════════════════════════════════════════════════════════════

/// Read the status and the HA state again, and what the current tab shows.
fn refresh(t: &mut Tui, sh: &mut Shell) {
    sh.ha = t.fetch(&["ha", "status"]).ok();
    sh.ha_lines = sh
        .ha
        .as_ref()
        .map(|h| super::fmt_ha(&t.out, h))
        .unwrap_or_default();
    match t.fetch(&["status"]) {
        Ok(v) => {
            sh.status = Some(v);
            sh.err.clear();
        }
        Err(()) => {
            sh.status = None;
            sh.err = t.err.clone();
        }
    }
    load_tab(t, sh);
}

/// What a tab shows beyond the status: the renewal plan, the checks, the audit log. Read when
/// the tab is opened and when it is refreshed, not on every timer tick of the other tabs.
fn load_tab(t: &mut Tui, sh: &mut Shell) {
    match sh.tab {
        RENEW => sh.due = t.fetch(&["renew", "--due", "--dry-run"]).ok(),
        AUDIT => sh.audit = t.fetch(&["audit", "--tail", "200"]).ok(),
        DOCTOR => {
            t.tty.draw_once(|f| {
                f.render_widget(
                    Paragraph::new(
                        "\n  Checking tools, config, PKI, registry, nodes, scheduling ..."
                            .to_owned(),
                    ),
                    f.area(),
                );
            });
            // a failed check makes `ca doctor` exit 1, but its JSON is the report all the same
            let result = t.fetch(&["doctor"]);
            sh.doctor = match result {
                Ok(v) => Some(v),
                Err(()) => t.last_json.clone().filter(|j| get(j, "checks").is_some()),
            };
            sh.scroll = 0;
        }
        _ => {}
    }
}

/// Go to a tab and read what it shows.
fn goto(t: &mut Tui, sh: &mut Shell, tab: usize) {
    if sh.tab != tab {
        sh.tab = tab;
        sh.detail = false;
        load_tab(t, sh);
    }
}

fn move_sel(sh: &mut Shell, key: KeyCode) {
    let n = sh.rows_len();
    if n == 0 {
        return;
    }
    let i = sh.selected();
    let slot = sh.tab;
    let to = match key {
        KeyCode::Down | KeyCode::Char('j') => (i + 1).min(n - 1),
        KeyCode::Up | KeyCode::Char('k') => i.saturating_sub(1),
        KeyCode::PageDown => (i + 10).min(n - 1),
        KeyCode::PageUp => i.saturating_sub(10),
        KeyCode::Home => 0,
        _ => n - 1,
    };
    if let Some(s) = sh.sel.get_mut(slot) {
        *s = to;
    }
}

/// Scroll the Doctor page.
fn scroll(sh: &mut Shell, key: KeyCode) {
    let end = sh.scroll_max.get();
    sh.scroll = match key {
        KeyCode::Down | KeyCode::Char('j') => sh.scroll + 1,
        KeyCode::Up | KeyCode::Char('k') => sh.scroll.saturating_sub(1),
        KeyCode::PageDown => sh.scroll + 10,
        KeyCode::PageUp => sh.scroll.saturating_sub(10),
        KeyCode::Home => 0,
        _ => end,
    }
    .min(end);
}

/// The name of the selected row: a cert's id, a node's or a route's name.
fn selected_name(sh: &Shell) -> Option<String> {
    let i = sh.selected();
    match sh.tab {
        CERTS => sh.cert_rows().get(i).map(|r| get_str(r.v, "id")),
        RENEW => sh.renew_rows().get(i).map(|r| get_str(r.v, "id")),
        NODES => sh.node_rows().get(i).map(|r| get_str(r.v, "name")),
        ROUTES => sh.route_rows().get(i).map(|r| get_str(r.v, "name")),
        _ => None,
    }
}

/// `enter`: the actions of the selected row, from the classic screens.
fn actions(t: &mut Tui, sh: &Shell) {
    let Some(name) = selected_name(sh) else {
        return;
    };
    match sh.tab {
        CERTS => {
            let row = sh
                .array("certs")
                .iter()
                .find(|c| get_str(c, "id") == name)
                .cloned();
            if let Some(row) = row {
                t.back = "back".to_owned();
                super::cert_actions(t, &row);
            }
        }
        NODES => super::node_menu(t, &name),
        ROUTES => super::route_menu(t, &name),
        RENEW => super::renew_go(t, &["--cert", &name]),
        _ => {}
    }
}

/// `r`: renew the selected cert, node or route.
fn renew_selected(t: &mut Tui, sh: &Shell) {
    let Some(name) = selected_name(sh) else {
        return;
    };
    match sh.tab {
        CERTS | RENEW => super::renew_go(t, &["--cert", &name]),
        NODES => super::renew_go(t, &["--node", &name]),
        ROUTES => super::renew_go(t, &["--route", &name]),
        _ => {}
    }
}

/// The keys of the page tabs (Renew, HA, Doctor), which are not about the selected row.
fn tab_key(t: &mut Tui, sh: &mut Shell, key: KeyCode) -> bool {
    match (sh.tab, key) {
        (RENEW, KeyCode::Char('d')) => super::renew_go(t, &["--due"]),
        (RENEW, KeyCode::Char('A')) => super::renew_go(t, &["--all"]),
        (ROUTES, KeyCode::Char('a')) => super::route_add(t),
        (HA, KeyCode::Char('s')) if role_of(sh.ha.as_ref()) == "primary" => {
            t.run(&["ha", "sync"]);
        }
        (HA, KeyCode::Char('l')) if role_of(sh.ha.as_ref()) == "primary" => {
            t.show("HA status, live", &["ha", "status", "--live"]);
        }
        (HA, KeyCode::Char('p')) if role_of(sh.ha.as_ref()) == "standby" => super::ha_promote(t),
        (DOCTOR, KeyCode::Char('a')) => {
            sh.doctor_all = !sh.doctor_all;
            sh.scroll = 0;
            return false;
        }
        _ => return false,
    }
    true
}

/// Run the shell until the user quits. `true`: the classic menu's Quit ended the TUI too.
pub(super) fn run(t: &mut Tui, refresh_secs: u64) {
    let mut sh = Shell {
        tab: OVERVIEW,
        sel: [0; 8],
        filter: String::new(),
        detail: false,
        help: false,
        status: None,
        ha: None,
        ha_lines: Vec::new(),
        due: None,
        doctor: None,
        doctor_all: false,
        audit: None,
        scroll: 0,
        scroll_max: std::cell::Cell::new(0),
        err: String::new(),
        style: CaStyle::detect(t.out.color, false),
    };
    refresh(t, &mut sh);
    loop {
        let timeout = (refresh_secs > 0).then(|| Duration::from_secs(refresh_secs));
        let key: Option<KeyEvent> = t.tty.draw_and_wait(timeout, |f| draw(f, &sh));
        let Some(key) = key else {
            // a timeout: read the status again; no more scripted keys: leave
            if refresh_secs > 0 && t.tty.is_real() {
                refresh(t, &mut sh);
                continue;
            }
            break;
        };
        if sh.help {
            sh.help = false;
            continue;
        }
        match key.code {
            KeyCode::Char('q') | KeyCode::Esc => {
                if sh.detail {
                    sh.detail = false;
                } else {
                    break;
                }
            }
            KeyCode::Char(d @ '1'..='8') => goto(t, &mut sh, usize::from(d as u8 - b'1')),
            KeyCode::Tab | KeyCode::Right => {
                let to = (sh.tab + 1) % TABS.len();
                goto(t, &mut sh, to);
            }
            KeyCode::BackTab | KeyCode::Left => {
                let to = (sh.tab + TABS.len() - 1) % TABS.len();
                goto(t, &mut sh, to);
            }
            KeyCode::Down
            | KeyCode::Up
            | KeyCode::PageDown
            | KeyCode::PageUp
            | KeyCode::Home
            | KeyCode::End
            | KeyCode::Char('j' | 'k')
                if is_table(sh.tab) =>
            {
                move_sel(&mut sh, key.code);
            }
            KeyCode::Down
            | KeyCode::Up
            | KeyCode::PageDown
            | KeyCode::PageUp
            | KeyCode::Home
            | KeyCode::End
            | KeyCode::Char('j' | 'k')
                if sh.tab == DOCTOR =>
            {
                scroll(&mut sh, key.code);
            }
            KeyCode::Char('/') if is_table(sh.tab) => {
                if let Some(f) = t.ask_opt("Filter the rows (Enter alone clears)", "", "") {
                    sh.filter = f;
                    if let Some(s) = sh.sel.get_mut(sh.tab) {
                        *s = 0;
                    }
                }
            }
            KeyCode::Char('r') if matches!(sh.tab, CERTS | NODES | ROUTES | RENEW) => {
                renew_selected(t, &sh);
                refresh(t, &mut sh);
            }
            KeyCode::Char('R') => refresh(t, &mut sh),
            KeyCode::Char('?') => sh.help = true,
            KeyCode::Char('m') => {
                if super::classic_menu(t, refresh_secs) {
                    break;
                }
                refresh(t, &mut sh);
            }
            KeyCode::Enter => match sh.tab {
                CERTS | NODES | ROUTES => {
                    let wide = width_of(t.tty.cols()) == Width::Wide;
                    if wide || sh.detail {
                        actions(t, &sh);
                        sh.detail = false;
                        refresh(t, &mut sh);
                    } else {
                        sh.detail = true;
                    }
                }
                AUDIT => {
                    if width_of(t.tty.cols()) != Width::Wide {
                        sh.detail = !sh.detail;
                    }
                }
                RENEW => {
                    actions(t, &sh);
                    refresh(t, &mut sh);
                }
                _ => {}
            },
            code => {
                if tab_key(t, &mut sh, code) {
                    refresh(t, &mut sh);
                }
            }
        }
    }
    t.tty.shutdown();
}
