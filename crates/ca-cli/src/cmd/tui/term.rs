//! The terminal and its events, abstracted so the rest of `tui` never
//! touches `crossterm` or a real tty directly.
//!
//! Two backends: `Real` (an actual terminal, alternate screen + raw mode)
//! and `Test` (an in-memory buffer driven by a scripted key sequence —
//! `CA_TUI_KEYS`, for bats). Every draw call is captured as plain text
//! (via a widget that reads the buffer it was just given, the only public
//! way to do that), so a script can print the screen at any point with the
//! `dump` token: a black-box test asserts on that text, never on internals.

use std::collections::VecDeque;
use std::time::{Duration, Instant};

use ratatui::Frame;
use ratatui::backend::{CrosstermBackend, TestBackend};
use ratatui::buffer::Buffer;
use ratatui::crossterm::event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use ratatui::layout::Rect;
use ratatui::widgets::Widget;

/// A scripted key, or a mid-script instruction to print the screen so far.
pub(super) enum Script {
    Key(KeyEvent),
    Dump,
}

/// `CA_TUI_KEYS`: pipe-separated tokens — `up down left right enter esc tab
/// space backspace pgup pgdn home end`, a single other character typed as
/// itself, `text:<literal>` typed one character at a time, and `dump` to
/// print the screen (between `===CA_TUI_DUMP===`/`===END===`) without
/// consuming a key.
pub(super) fn parse_script(s: &str) -> VecDeque<Script> {
    fn key(code: KeyCode) -> Script {
        Script::Key(KeyEvent::new(code, KeyModifiers::NONE))
    }
    let mut out = VecDeque::new();
    for tok in s.split('|').map(str::trim).filter(|t| !t.is_empty()) {
        if let Some(text) = tok.strip_prefix("text:") {
            for c in text.chars() {
                out.push_back(key(KeyCode::Char(c)));
            }
            continue;
        }
        match tok {
            "dump" => out.push_back(Script::Dump),
            "up" => out.push_back(key(KeyCode::Up)),
            "down" => out.push_back(key(KeyCode::Down)),
            "left" => out.push_back(key(KeyCode::Left)),
            "right" => out.push_back(key(KeyCode::Right)),
            "enter" => out.push_back(key(KeyCode::Enter)),
            "esc" => out.push_back(key(KeyCode::Esc)),
            "tab" => out.push_back(key(KeyCode::Tab)),
            "space" => out.push_back(key(KeyCode::Char(' '))),
            "backspace" => out.push_back(key(KeyCode::Backspace)),
            "pgup" => out.push_back(key(KeyCode::PageUp)),
            "pgdn" => out.push_back(key(KeyCode::PageDown)),
            "home" => out.push_back(key(KeyCode::Home)),
            "end" => out.push_back(key(KeyCode::End)),
            "ctrl-c" => out.push_back(Script::Key(KeyEvent::new(
                KeyCode::Char('c'),
                KeyModifiers::CONTROL,
            ))),
            _ => {
                for c in tok.chars() {
                    out.push_back(key(KeyCode::Char(c)));
                }
            }
        }
    }
    out
}

enum Backend {
    Real(ratatui::Terminal<CrosstermBackend<std::io::Stdout>>),
    Test(ratatui::Terminal<TestBackend>),
}

enum Source {
    Real,
    Scripted(VecDeque<Script>),
}

/// The terminal plus its event source: every screen draws and waits
/// through this, never through `crossterm` directly.
pub(super) struct Tty {
    backend: Backend,
    source: Source,
}

/// A widget that, as a side effect of being rendered, copies the buffer it
/// was given into plain text — the only public way to read back what a
/// `Frame` just drew (its own buffer field is private to ratatui).
struct Capture<'a>(&'a mut String);
impl Widget for Capture<'_> {
    fn render(self, area: Rect, buf: &mut Buffer) {
        let mut s = String::new();
        for y in area.top()..area.bottom() {
            if y > area.top() {
                s.push('\n');
            }
            let mut line = String::new();
            for x in area.left()..area.right() {
                line.push_str(buf[(x, y)].symbol());
            }
            s.push_str(line.trim_end());
        }
        *self.0 = s;
    }
}

impl Tty {
    /// A real terminal: alternate screen, raw mode.
    pub(super) fn real() -> std::io::Result<Self> {
        Ok(Self {
            backend: Backend::Real(ratatui::try_init()?),
            source: Source::Real,
        })
    }

    /// A scripted in-memory terminal (`CA_TUI_KEYS`), `cols`x`rows`.
    pub(super) fn scripted(script: VecDeque<Script>, cols: u16, rows: u16) -> Self {
        let backend = TestBackend::new(cols, rows);
        let terminal = ratatui::Terminal::new(backend).expect("TestBackend::new never fails");
        Self {
            backend: Backend::Test(terminal),
            source: Source::Scripted(script),
        }
    }

    /// The width in columns (80 if it cannot be read).
    pub(super) fn cols(&self) -> u16 {
        match &self.backend {
            Backend::Real(t) => t.size().map_or(80, |s| s.width),
            Backend::Test(t) => t.size().map_or(80, |s| s.width),
        }
    }

    pub(super) fn is_real(&self) -> bool {
        matches!(self.backend, Backend::Real(_))
    }

    /// Draw one frame without waiting for a key — a "working on it" frame
    /// shown just before a blocking fetch (`live`, `doctor_screen`).
    pub(super) fn draw_once(&mut self, render: impl FnOnce(&mut Frame)) {
        let _ = self.draw(render);
    }

    /// Draw one frame, returning its plain-text content (for `dump`).
    fn draw(&mut self, render: impl FnOnce(&mut Frame)) -> String {
        let mut captured = String::new();
        let draw_and_capture = |f: &mut Frame| {
            render(f);
            f.render_widget(Capture(&mut captured), f.area());
        };
        match &mut self.backend {
            Backend::Real(t) => {
                let _ = t.draw(draw_and_capture);
            }
            Backend::Test(t) => {
                let _ = t.draw(draw_and_capture);
            }
        }
        captured
    }

    /// Draw, then wait for one key (consuming any leading `dump`s along the
    /// way by printing the frame just drawn). `None` timeout: wait forever
    /// (or, scripted, until the script runs out). `Some`: `None` on timeout.
    pub(super) fn draw_and_wait(
        &mut self,
        timeout: Option<Duration>,
        mut render: impl FnMut(&mut Frame),
    ) -> Option<KeyEvent> {
        let mut text = self.draw(&mut render);
        let deadline = timeout.map(|d| Instant::now() + d);
        loop {
            match &mut self.source {
                Source::Scripted(q) => match q.pop_front() {
                    Some(Script::Key(k)) => return Some(k),
                    Some(Script::Dump) => {
                        println!("===CA_TUI_DUMP===\n{text}\n===END===");
                        continue;
                    }
                    None => return None,
                },
                Source::Real => {
                    let remaining = match deadline {
                        Some(d) => {
                            let now = Instant::now();
                            if now >= d {
                                return None;
                            }
                            d - now
                        }
                        None => Duration::from_millis(250),
                    };
                    match event::poll(remaining) {
                        Ok(true) => match event::read() {
                            Ok(Event::Key(k)) if k.kind == KeyEventKind::Press => return Some(k),
                            // the window changed size: the layout follows it
                            Ok(Event::Resize(..)) => text = self.draw(&mut render),
                            _ => {}
                        },
                        Ok(false) => {
                            if deadline.is_some() {
                                return None;
                            }
                        }
                        Err(_) => return None,
                    }
                }
            }
        }
    }

    /// Leave the alternate screen and raw mode (a real terminal only) so a
    /// child process can use the real tty — `ca node add`'s own prompts,
    /// for instance — then come back once it is done.
    pub(super) fn suspend(&mut self) {
        if self.is_real() {
            let _ = ratatui::try_restore();
        }
    }
    pub(super) fn resume(&mut self) {
        if let Backend::Real(t) = &mut self.backend
            && let Ok(fresh) = ratatui::try_init()
        {
            *t = fresh;
        }
    }

    /// Leave the alternate screen for good (`main_loop`'s own exit).
    pub(super) fn shutdown(&mut self) {
        if self.is_real() {
            let _ = ratatui::try_restore();
        }
    }
}
