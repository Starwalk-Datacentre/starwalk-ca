//! The tabs after Nodes: Routes, Renew, HA, Doctor and Audit.
//!
//! Each reads what `ca ... --json` prints (the status, `renew --due --dry-run`, `ha status`,
//! `doctor`, `audit`) and draws it in the same words and colours as the CLI. Routes, Renew and
//! Audit are tables like Certs and Nodes; HA and Doctor are pages. The actions are the CLI's own
//! (`route add`, `renew`, `ha sync`, ...), run through the same helpers as the classic screens.

use ansi_to_tui::IntoText;
use ratatui::widgets::{Cell, Wrap};

use super::{
    Frame, Line, Modifier, Paragraph, Rect, Row, Row2, Shell, Span, Status, Style, Table,
    TableState, Tone, Width, clean, expiry, get, get_str, get_str_opt, header_row, highlight, pair,
    status_span, tone_style,
};
use ca_core::json::{Value, tostring};
use ratatui::layout::{Constraint, Layout};

/// The worst status among a route's certs.
fn route_status(route: &Value) -> Status {
    get(route, "certs")
        .and_then(Value::as_array)
        .and_then(|c| {
            c.iter()
                .map(crate::cmd::view::cert_status)
                .min_by_key(|s| *s)
        })
        .unwrap_or(Status::Unchecked)
}

/// The nodes of a route's certs with that role (`outreach` or `app`), comma separated.
fn pool(route: &Value, role: &str) -> String {
    let mut nodes: Vec<String> = Vec::new();
    for c in get(route, "certs")
        .and_then(Value::as_array)
        .map_or(&[][..], Vec::as_slice)
    {
        if get_str(c, "role") == role {
            let n = get_str(c, "node");
            if !nodes.contains(&n) {
                nodes.push(n);
            }
        }
    }
    if nodes.is_empty() {
        "-".to_owned()
    } else {
        nodes.join(",")
    }
}

impl Shell {
    /// The routes, worst first, filtered.
    pub(super) fn route_rows(&self) -> Vec<Row2<'_>> {
        let mut rows: Vec<Row2<'_>> = self
            .array("routes")
            .iter()
            .filter(|r| self.matches(r, &["name", "domain"]))
            .map(|r| Row2 {
                status: route_status(r),
                v: r,
            })
            .collect();
        rows.sort_by_key(|r| (r.status, get_str(r.v, "name")));
        rows
    }

    /// The enabled certs, the soonest to expire first, filtered: what the Renew tab lists.
    pub(super) fn renew_rows(&self) -> Vec<Row2<'_>> {
        let mut rows: Vec<Row2<'_>> = self
            .array("certs")
            .iter()
            .filter(|c| get(c, "enabled") != Some(&Value::Bool(false)))
            .filter(|c| self.matches(c, &["id", "node", "service"]))
            .map(|c| Row2 {
                status: crate::cmd::view::cert_status(c),
                v: c,
            })
            .collect();
        rows.sort_by_key(|r| {
            (
                get(r.v, "hours_left")
                    .and_then(Value::as_i64)
                    .unwrap_or(i64::MAX),
                get_str(r.v, "id"),
            )
        });
        rows
    }

    /// The audit log, newest first, filtered.
    pub(super) fn audit_rows(&self) -> Vec<Row2<'_>> {
        self.audit
            .as_ref()
            .and_then(Value::as_array)
            .map_or(&[][..], Vec::as_slice)
            .iter()
            .rev()
            .filter(|e| self.matches(e, &["verb", "user", "args", "result"]))
            .map(|e| Row2 {
                status: if get_str(e, "result") == "ok" {
                    Status::Ok
                } else {
                    Status::Failing
                },
                v: e,
            })
            .collect()
    }

    /// Why a cert is due now, from the renewal plan (`renew --due --dry-run`).
    fn due_reason(&self, id: &str) -> Option<String> {
        self.due
            .as_ref()
            .and_then(|p| get(p, "certs"))
            .and_then(Value::as_array)?
            .iter()
            .find(|c| get_str(c, "id") == id)
            .map(|c| get_str_opt(c, "due_reason").unwrap_or_else(|| "due".to_owned()))
    }

    /// How many certs the plan says are due, or `None` when it could not be read.
    pub(super) fn due_count(&self) -> Option<usize> {
        self.due
            .as_ref()
            .and_then(|p| get(p, "certs"))
            .and_then(Value::as_array)
            .map(Vec::len)
    }
}

/// `web.test  Outreach  ...`: a command as it was typed, from an audit entry.
pub(super) fn command_of(e: &Value) -> String {
    let args: Vec<String> = get(e, "args")
        .and_then(Value::as_array)
        .map(|a| a.iter().map(tostring).collect())
        .unwrap_or_default();
    format!("{} {}", get_str(e, "verb"), args.join(" "))
        .trim()
        .to_owned()
}

fn empty(f: &mut Frame, area: Rect, sh: &Shell, none: &str, filtered: &str) {
    let msg = if sh.filter.is_empty() { none } else { filtered };
    f.render_widget(Paragraph::new(msg.to_owned()), area);
}

// ── Routes ──────────────────────────────────────────────────────────────────

pub(super) fn draw_routes_table(f: &mut Frame, area: Rect, sh: &Shell, width: Width) {
    let rows = sh.route_rows();
    if rows.is_empty() {
        empty(
            f,
            area,
            sh,
            "No routes yet. Press a to add one, or use ca route add.",
            "No route matches the filter.",
        );
        return;
    }
    let compact = width == Width::Compact;
    let body: Vec<Row> = rows
        .iter()
        .map(|r| {
            let name = Cell::from(get_str(r.v, "name"));
            let st = Cell::from(Line::from(status_span(sh, r.status)));
            if compact {
                Row::new(vec![name, st])
            } else {
                Row::new(vec![
                    name,
                    Cell::from(get_str(r.v, "domain")),
                    Cell::from(pool(r.v, "outreach")),
                    Cell::from(pool(r.v, "app")),
                    st,
                ])
            }
        })
        .collect();
    let (head, widths) = if compact {
        (
            header_row(&["NAME", "STATUS"]),
            vec![Constraint::Min(8), Constraint::Length(14)],
        )
    } else {
        (
            header_row(&["NAME", "DOMAIN", "OUTREACH", "APP", "STATUS"]),
            vec![
                Constraint::Max(18),
                Constraint::Max(26),
                Constraint::Max(18),
                Constraint::Max(18),
                Constraint::Length(16),
            ],
        )
    };
    let table = Table::new(body, widths)
        .header(head)
        .row_highlight_style(highlight());
    let mut state = TableState::default().with_selected(Some(sh.selected()));
    f.render_stateful_widget(table, area, &mut state);
}

pub(super) fn route_detail(sh: &Shell) -> (String, Vec<Line<'static>>) {
    let rows = sh.route_rows();
    let Some(r) = rows.get(sh.selected()) else {
        return ("Nothing selected".to_owned(), Vec::new());
    };
    let mut l = vec![
        Line::from(vec![
            Span::styled(
                format!("{:<10}", "Status"),
                Style::default().add_modifier(Modifier::DIM),
            ),
            status_span(sh, r.status),
        ]),
        pair("Domain", get_str(r.v, "domain")),
        pair("Outreach", pool(r.v, "outreach")),
        pair("App", pool(r.v, "app")),
        Line::default(),
    ];
    for c in get(r.v, "certs")
        .and_then(Value::as_array)
        .map_or(&[][..], Vec::as_slice)
    {
        l.push(Line::from(vec![
            Span::raw(format!("{}  ", get_str(c, "id"))),
            status_span(sh, crate::cmd::view::cert_status(c)),
            Span::raw(format!("  {}", expiry(c))),
        ]));
    }
    (get_str(r.v, "name"), l)
}

// ── Renew ───────────────────────────────────────────────────────────────────

pub(super) fn draw_renew(f: &mut Frame, area: Rect, sh: &Shell, width: Width) {
    let [top, table_area] =
        Layout::vertical([Constraint::Length(3), Constraint::Min(1)]).areas(area);
    let u = sh.style.unicode;
    let c = sh.style.color;
    let summary = match sh.due_count() {
        None => Line::from(Span::styled(
            format!(
                "{} cannot plan the renewal: R reads it again",
                ca_core::render::Mark::Error.symbol(u)
            ),
            tone_style(Tone::Broken, c),
        )),
        Some(0) => Line::from(Span::styled(
            format!(
                "{} nothing is due: no cert is inside its renewal window",
                ca_core::render::Mark::Success.symbol(u)
            ),
            tone_style(Tone::Good, c),
        )),
        Some(n) => Line::from(Span::styled(
            format!(
                "{} {n} cert{} due now: the timer renews them within 15 minutes",
                ca_core::render::Mark::Warning.symbol(u),
                if n == 1 { "" } else { "s" }
            ),
            tone_style(Tone::Attention, c),
        )),
    };
    let compact = width == Width::Compact;
    let bold = Style::default().add_modifier(Modifier::BOLD);
    let keys = Line::from(vec![
        Span::styled("d", bold),
        Span::raw(if compact {
            " due   "
        } else {
            " renew what is due   "
        }),
        Span::styled("A", bold),
        Span::raw(if compact {
            " all   "
        } else {
            " renew everything   "
        }),
        Span::styled("enter", bold),
        Span::raw(if compact {
            " selected"
        } else {
            " renew the selected cert"
        }),
    ]);
    f.render_widget(Paragraph::new(vec![summary, keys, Line::default()]), top);

    let rows = sh.renew_rows();
    if rows.is_empty() {
        empty(
            f,
            table_area,
            sh,
            "No enabled certs.",
            "No cert matches the filter.",
        );
        return;
    }
    let body: Vec<Row> = rows
        .iter()
        .map(|r| {
            let id = get_str(r.v, "id");
            let due = sh.due_reason(&id);
            let due_cell = match &due {
                Some(why) => Cell::from(Span::styled(why.clone(), tone_style(Tone::Attention, c))),
                None => Cell::from(Span::styled("-", tone_style(Tone::Secondary, c))),
            };
            if compact {
                Row::new(vec![Cell::from(id), Cell::from(expiry(r.v)), due_cell])
            } else {
                Row::new(vec![
                    Cell::from(id),
                    Cell::from(get_str(r.v, "node")),
                    Cell::from(expiry(r.v)),
                    Cell::from(Line::from(status_span(sh, r.status))),
                    due_cell,
                ])
            }
        })
        .collect();
    let (head, widths) = if compact {
        (
            header_row(&["NAME", "EXPIRY", "DUE"]),
            vec![
                Constraint::Min(8),
                Constraint::Length(8),
                Constraint::Length(13),
            ],
        )
    } else {
        (
            header_row(&["NAME", "NODE", "EXPIRY", "STATUS", "DUE"]),
            vec![
                Constraint::Max(30),
                Constraint::Length(14),
                Constraint::Length(10),
                Constraint::Length(16),
                Constraint::Min(8),
            ],
        )
    };
    let table = Table::new(body, widths)
        .header(head)
        .row_highlight_style(highlight());
    let mut state = TableState::default().with_selected(Some(sh.selected()));
    f.render_stateful_widget(table, table_area, &mut state);
}

// ── HA ──────────────────────────────────────────────────────────────────────

pub(super) fn draw_ha(f: &mut Frame, area: Rect, sh: &Shell) {
    let mut lines: Vec<Line<'static>> = Vec::new();
    if sh.ha_lines.is_empty() {
        lines.push(Line::from(
            "Could not read the HA status: R reads it again.".to_owned(),
        ));
    } else {
        let text = sh.ha_lines.join("\n").into_text().unwrap_or_default();
        lines.extend(text.lines);
    }
    lines.push(Line::default());
    let key = |k: &'static str, what: &'static str| {
        [
            Span::styled(k, Style::default().add_modifier(Modifier::BOLD)),
            Span::raw(format!(" {what}   ")),
        ]
    };
    let mut keys: Vec<Span<'static>> = Vec::new();
    match super::role_of(sh.ha.as_ref()) {
        "primary" => {
            keys.extend(key("s", "sync to the standby now"));
            keys.extend(key("l", "ask the standby (live)"));
        }
        "standby" => keys.extend(key("p", "promote this control plane")),
        "FENCED" => {}
        _ => lines.insert(
            lines.len().saturating_sub(1),
            Line::from(Span::styled(
                "No standby: add one with sudo ca ha standby add --host <standby>",
                tone_style(Tone::Secondary, sh.style.color),
            )),
        ),
    }
    if !keys.is_empty() {
        lines.push(Line::from(keys));
    }
    f.render_widget(Paragraph::new(lines), area);
}

// ── Doctor ──────────────────────────────────────────────────────────────────

pub(super) fn draw_doctor(f: &mut Frame, area: Rect, sh: &Shell) {
    let Some(doc) = &sh.doctor else {
        f.render_widget(
            Paragraph::new("Could not run the checks: R tries again.".to_owned()),
            area,
        );
        return;
    };
    let checks: Vec<Value> = get(doc, "checks")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let lines = crate::cmd::doctor::report(&sh.style, &checks, sh.doctor_all, &super::clock_utc());
    let text = lines.join("\n").into_text().unwrap_or_default();
    // a long message wraps, so the page is as tall as its wrapped lines
    let w = usize::from(area.width.max(1));
    let height: usize = text
        .lines
        .iter()
        .map(|l| l.width().div_ceil(w).max(1))
        .sum();
    let max = height.saturating_sub(usize::from(area.height));
    sh.scroll_max.set(max);
    let scroll = u16::try_from(sh.scroll.min(max)).unwrap_or(u16::MAX);
    f.render_widget(
        Paragraph::new(text)
            .wrap(Wrap { trim: false })
            .scroll((scroll, 0)),
        area,
    );
}

// ── Audit ───────────────────────────────────────────────────────────────────

/// `2026-12-16T10:24:56Z` as `12-16 10:24`.
fn short_time(ts: &str) -> String {
    ts.get(5..16).unwrap_or(ts).replace('T', " ")
}

fn result_cell(sh: &Shell, e: &Value) -> Cell<'static> {
    if get_str(e, "result") == "ok" {
        Cell::from(Span::styled("ok", tone_style(Tone::Good, sh.style.color)))
    } else {
        Cell::from(Span::styled(
            format!("failed ({})", get_str(e, "exit")),
            tone_style(Tone::Broken, sh.style.color),
        ))
    }
}

pub(super) fn draw_audit_table(f: &mut Frame, area: Rect, sh: &Shell, width: Width) {
    if sh.audit.is_none() {
        f.render_widget(
            Paragraph::new("Could not read the audit log: R tries again.".to_owned()),
            area,
        );
        return;
    }
    let rows = sh.audit_rows();
    if rows.is_empty() {
        empty(
            f,
            area,
            sh,
            "No audit entries yet.",
            "No entry matches the filter.",
        );
        return;
    }
    let compact = width == Width::Compact;
    let body: Vec<Row> = rows
        .iter()
        .map(|r| {
            let cmd = Cell::from(command_of(r.v));
            if compact {
                Row::new(vec![cmd, result_cell(sh, r.v)])
            } else {
                Row::new(vec![
                    Cell::from(short_time(&get_str(r.v, "ts"))),
                    Cell::from(get_str(r.v, "user")),
                    cmd,
                    result_cell(sh, r.v),
                ])
            }
        })
        .collect();
    let (head, widths) = if compact {
        (
            header_row(&["COMMAND", "RESULT"]),
            vec![Constraint::Min(8), Constraint::Length(11)],
        )
    } else {
        (
            header_row(&["TIME", "USER", "COMMAND", "RESULT"]),
            vec![
                Constraint::Length(12),
                Constraint::Length(10),
                Constraint::Min(16),
                Constraint::Length(11),
            ],
        )
    };
    let table = Table::new(body, widths)
        .header(head)
        .row_highlight_style(highlight());
    let mut state = TableState::default().with_selected(Some(sh.selected()));
    f.render_stateful_widget(table, area, &mut state);
}

pub(super) fn audit_detail(sh: &Shell) -> (String, Vec<Line<'static>>) {
    let rows = sh.audit_rows();
    let Some(r) = rows.get(sh.selected()) else {
        return ("Nothing selected".to_owned(), Vec::new());
    };
    let e = r.v;
    let result = if get_str(e, "result") == "ok" {
        "ok".to_owned()
    } else {
        format!("failed (exit {})", get_str(e, "exit"))
    };
    let mut l = vec![
        pair("Time", get_str(e, "ts")),
        pair("User", get_str(e, "user")),
        pair("Via", get_str(e, "via")),
        pair("Result", result),
        pair("Version", get_str(e, "version")),
    ];
    if let Some(d) = get(e, "detail").and_then(Value::as_object)
        && !d.is_empty()
    {
        l.push(Line::default());
        for (k, v) in d {
            l.push(pair(k, clean(&tostring(v))));
        }
    }
    (command_of(e), l)
}
