//! The five interactive primitives every screen is built from — a menu, a
//! multi-select menu, a text field, a yes/no confirm and a scrollable
//! pager — replacing `gum choose`/`input`/`confirm`/`pager` one for one.

use std::time::{Duration, Instant};

use ansi_to_tui::IntoText;
use ratatui::crossterm::event::{KeyCode, KeyModifiers};
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span, Text};
use ratatui::widgets::{List, ListItem, ListState, Paragraph, Wrap};
use zeroize::Zeroizing;

use super::term::Tty;

fn status_line(hint: &str) -> Line<'static> {
    Line::from(hint.to_owned()).style(Style::default().add_modifier(Modifier::DIM))
}

/// A line count as a row height, clamped rather than ever panicking on a
/// pathologically long block of text.
fn rows(n: usize) -> u16 {
    u16::try_from(n).unwrap_or(u16::MAX)
}

/// `tui_choose`: one item, picked with ↑/↓ and enter. `Err(124)`: the
/// refresh timeout ran out (only possible when `timeout` is `Some`).
/// `Err(_)`: cancelled (esc/q/ctrl-c).
pub(super) fn menu(
    tty: &mut Tty,
    header: &Text<'static>,
    title: &str,
    items: &[String],
    back_hint: &str,
    timeout: Option<Duration>,
) -> Result<String, i32> {
    if items.is_empty() {
        return Err(1);
    }
    let mut state = ListState::default();
    state.select(Some(0));
    let deadline = timeout.map(|d| Instant::now() + d);
    loop {
        let remaining = deadline.map(|d| d.saturating_duration_since(Instant::now()));
        let hint = format!("{title}   (↑/↓ move · enter select · esc/q: {back_hint})");
        let key = tty.draw_and_wait(remaining, |f| {
            let area = f.area();
            let header_h = rows(header.lines.len()).min(area.height.saturating_sub(3));
            let [header_area, rest] =
                Layout::vertical([Constraint::Length(header_h), Constraint::Min(2)]).areas(area);
            f.render_widget(Paragraph::new(header.clone()), header_area);
            let [status_area, list_area] =
                Layout::vertical([Constraint::Length(1), Constraint::Min(1)]).areas(rest);
            f.render_widget(Paragraph::new(status_line(&hint)), status_area);
            let list = List::new(items.iter().map(|s| ListItem::new(s.as_str())))
                .highlight_style(Style::default().add_modifier(Modifier::REVERSED))
                .highlight_symbol("> ");
            f.render_stateful_widget(list, list_area, &mut state);
        });
        let Some(key) = key else {
            // a real timeout: the caller refreshes and reopens the menu. A
            // scripted run has no clock — an exhausted script is a dead
            // end, not something to retry forever — so it cancels outright.
            return Err(if tty.is_real() { 124 } else { 1 });
        };
        let n = items.len();
        let sel = state.selected().unwrap_or(0);
        match key.code {
            KeyCode::Up | KeyCode::Char('k') => state.select(Some((sel + n - 1) % n)),
            KeyCode::Down | KeyCode::Char('j') => state.select(Some((sel + 1) % n)),
            KeyCode::Enter => return items.get(sel).cloned().ok_or(1),
            KeyCode::Esc | KeyCode::Char('q') => return Err(1),
            KeyCode::Char('c') if key.modifiers.contains(KeyModifiers::CONTROL) => return Err(1),
            _ => {}
        }
    }
}

/// `tui_choose_many`: at least one item, space toggles, enter confirms.
pub(super) fn menu_many(tty: &mut Tty, header: &str, items: &[String]) -> Option<Vec<String>> {
    if items.is_empty() {
        return None;
    }
    let mut state = ListState::default();
    state.select(Some(0));
    let mut picked = vec![false; items.len()];
    loop {
        let hint = format!("{header}   (space selects · enter confirms · esc cancels)");
        let key = tty.draw_and_wait(None, |f| {
            let area = f.area();
            let [status_area, list_area] =
                Layout::vertical([Constraint::Length(1), Constraint::Min(1)]).areas(area);
            f.render_widget(Paragraph::new(status_line(&hint)), status_area);
            let list =
                List::new(items.iter().zip(&picked).map(|(s, p)| {
                    ListItem::new(format!("{} {s}", if *p { "[x]" } else { "[ ]" }))
                }))
                .highlight_style(Style::default().add_modifier(Modifier::REVERSED))
                .highlight_symbol("> ");
            f.render_stateful_widget(list, list_area, &mut state);
        })?;
        let n = items.len();
        let sel = state.selected().unwrap_or(0);
        match key.code {
            KeyCode::Up | KeyCode::Char('k') => state.select(Some((sel + n - 1) % n)),
            KeyCode::Down | KeyCode::Char('j') => state.select(Some((sel + 1) % n)),
            KeyCode::Char(' ') => {
                if let Some(p) = picked.get_mut(sel) {
                    *p = !*p;
                }
            }
            KeyCode::Enter => {
                let chosen: Vec<String> = items
                    .iter()
                    .zip(&picked)
                    .filter(|(_, p)| **p)
                    .map(|(s, _)| s.clone())
                    .collect();
                return (!chosen.is_empty()).then_some(chosen);
            }
            KeyCode::Esc | KeyCode::Char('q') => return None,
            KeyCode::Char('c') if key.modifiers.contains(KeyModifiers::CONTROL) => return None,
            _ => {}
        }
    }
}

/// `tui_ask`/`tui_ask_opt`/`tui_ask_secret`: one line of text, prefilled
/// with `default`. `secret`: typed characters are masked on screen. A
/// `prompt` with embedded newlines shows everything before the last one as
/// a static intro block above the field (`node_add`'s installer note).
fn input_core(
    tty: &mut Tty,
    prompt: &str,
    default: &str,
    placeholder: &str,
    secret: bool,
) -> Option<Zeroizing<String>> {
    let (intro, label) = match prompt.rsplit_once('\n') {
        Some((a, b)) => (Some(a.to_owned()), b.to_owned()),
        None => (None, prompt.to_owned()),
    };
    let mut buf = Zeroizing::new(default.to_owned());
    loop {
        let shown: String = if buf.is_empty() && !placeholder.is_empty() {
            placeholder.to_owned()
        } else if secret {
            "*".repeat(buf.chars().count())
        } else {
            buf.to_string()
        };
        let line = format!("{label}: {shown}▌");
        let key = tty.draw_and_wait(None, |f| {
            let area = f.area();
            let intro_h = intro.as_ref().map_or(0, |s| rows(s.lines().count()) + 1);
            let [intro_area, field_area, status_area] = Layout::vertical([
                Constraint::Length(intro_h),
                Constraint::Length(1),
                Constraint::Length(1),
            ])
            .areas(area);
            if let Some(intro) = &intro {
                f.render_widget(
                    Paragraph::new(intro.clone()).wrap(Wrap { trim: false }),
                    intro_area,
                );
            }
            f.render_widget(Paragraph::new(Line::from(line.clone())), field_area);
            f.render_widget(
                Paragraph::new(status_line("(enter: ok · esc: cancel)")),
                status_area,
            );
        })?;
        match key.code {
            KeyCode::Enter => return Some(buf),
            KeyCode::Esc => return None,
            KeyCode::Char('c') if key.modifiers.contains(KeyModifiers::CONTROL) => return None,
            KeyCode::Backspace => {
                buf.pop();
            }
            KeyCode::Char(c) => buf.push(c),
            _ => {}
        }
    }
}

pub(super) fn ask_opt(
    tty: &mut Tty,
    prompt: &str,
    default: &str,
    placeholder: &str,
) -> Option<String> {
    input_core(tty, prompt, default, placeholder, false).map(|z| z.to_string())
}
pub(super) fn ask(tty: &mut Tty, prompt: &str, default: &str) -> Option<String> {
    ask_opt(tty, prompt, default, "").filter(|s| !s.is_empty())
}
pub(super) fn ask_secret(tty: &mut Tty, prompt: &str) -> Option<Zeroizing<String>> {
    input_core(tty, prompt, "", "", true)
}

/// `tui_confirm`: a yes/no choice, "Yes" the default (enter accepts it).
pub(super) fn confirm(tty: &mut Tty, question: &str) -> bool {
    confirm_with_body(tty, None, question)
}

/// `confirm`, with a block of plain text (`renew_go`'s renewal plan) shown
/// above the question.
pub(super) fn confirm_with_body(tty: &mut Tty, body: Option<&str>, question: &str) -> bool {
    let mut yes = true;
    loop {
        let key = match tty.draw_and_wait(None, |f| {
            let area = f.area();
            let body_h = body.map_or(0, |b| rows(b.lines().count()) + 1);
            let [body_area, question_area, buttons_area] = Layout::vertical([
                Constraint::Length(body_h),
                Constraint::Length(1),
                Constraint::Length(1),
            ])
            .areas(area);
            if let Some(b) = body {
                f.render_widget(Paragraph::new(b.to_owned()), body_area);
            }
            f.render_widget(
                Paragraph::new(Line::from(question.to_owned())).wrap(Wrap { trim: false }),
                question_area,
            );
            let yes_s = if yes { "[ Yes ]" } else { "  Yes  " };
            let no_s = if yes { "  No  " } else { "[ No ]" };
            let line = Line::from(vec![
                Span::styled(
                    yes_s,
                    if yes {
                        Style::default().add_modifier(Modifier::REVERSED)
                    } else {
                        Style::default()
                    },
                ),
                Span::raw("   "),
                Span::styled(
                    no_s,
                    if yes {
                        Style::default()
                    } else {
                        Style::default().add_modifier(Modifier::REVERSED)
                    },
                ),
            ]);
            f.render_widget(Paragraph::new(line), buttons_area);
        }) {
            Some(k) => k,
            None => return false,
        };
        match key.code {
            KeyCode::Left | KeyCode::Char('h') => yes = true,
            KeyCode::Right | KeyCode::Char('l') | KeyCode::Tab => yes = !yes,
            KeyCode::Char('y' | 'Y') => return true,
            KeyCode::Char('n' | 'N') => return false,
            KeyCode::Enter => return yes,
            KeyCode::Esc => return false,
            KeyCode::Char('c') if key.modifiers.contains(KeyModifiers::CONTROL) => return false,
            _ => {}
        }
    }
}

/// `tui_page`: scrollable text (ANSI-colored, the same text `gum pager`
/// used to get), closed with enter/esc/q.
pub(super) fn pager(tty: &mut Tty, content: &str) {
    let text: Text<'static> = content
        .into_text()
        .unwrap_or_else(|_| Text::from(content.to_owned()));
    let total = text.lines.len();
    let mut offset: usize = 0;
    let mut last_height: u16 = 1;
    loop {
        let key = tty.draw_and_wait(None, |f: &mut ratatui::Frame| {
            let area: Rect = f.area();
            last_height = area.height;
            f.render_widget(Paragraph::new(text.clone()).scroll((rows(offset), 0)), area);
        });
        let page = last_height.max(1) as usize;
        let max_offset = total.saturating_sub(page);
        let Some(key) = key else {
            return;
        };
        match key.code {
            KeyCode::Up | KeyCode::Char('k') => offset = offset.saturating_sub(1),
            KeyCode::Down | KeyCode::Char('j') => offset = (offset + 1).min(max_offset),
            KeyCode::PageUp => offset = offset.saturating_sub(page),
            KeyCode::PageDown => offset = (offset + page).min(max_offset),
            KeyCode::Home | KeyCode::Char('g') => offset = 0,
            KeyCode::End | KeyCode::Char('G') => offset = max_offset,
            KeyCode::Enter | KeyCode::Esc | KeyCode::Char('q') => return,
            KeyCode::Char('c') if key.modifiers.contains(KeyModifiers::CONTROL) => return,
            _ => {}
        }
    }
}
