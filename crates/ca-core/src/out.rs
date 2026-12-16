//! Output, as lib/core.sh does it:
//! - progress (`say`, `info`, `ok`) goes to stdout, or to stderr in `--json`
//!   mode so the one JSON document on stdout can never be corrupted;
//! - warnings and errors always go to stderr;
//! - colours only when stdout is a terminal, `NO_COLOR` is unset and the
//!   output is not JSON, unless `--no-color` says never (`CLICOLOR_FORCE=1`
//!   forces them on); see `render::Style`, which decides.

use crate::render::Mark;
use std::io::Write;

/// `--no-color` (never) or automatic.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ColorMode {
    Auto,
    Never,
}

const RED: &str = "\x1b[0;31m";
const GREEN: &str = "\x1b[0;32m";
const YELLOW: &str = "\x1b[1;33m";
const CYAN: &str = "\x1b[0;36m";
const BOLD: &str = "\x1b[1m";
const DIM: &str = "\x1b[2m";
const RESET: &str = "\x1b[0m";

/// The output settings of one command run.
#[derive(Debug, Clone)]
pub struct Out {
    pub quiet: bool,
    pub json: bool,
    pub color: ColorMode,
    colors: bool,
    /// UTF-8 marks (`✔ ▲ ✖ ●`); plain ASCII (`+ ! x *`) where the locale is not UTF-8
    unicode: bool,
    /// prints nothing at all (`2>/dev/null` around a helper)
    mute: bool,
}

impl Default for Out {
    fn default() -> Self {
        let mut o = Self {
            quiet: false,
            json: false,
            color: ColorMode::Auto,
            colors: false,
            unicode: true,
            mute: false,
        };
        o.init_colors();
        o
    }
}

impl Out {
    /// Decide on colours again (after the flags are parsed: `core_init_colors`).
    pub fn init_colors(&mut self) {
        // the same rules as everything else that draws (render.rs, docs/output.md): a terminal,
        // not `NO_COLOR`, not `--no-color`, not `--json`; `CLICOLOR_FORCE=1` colours a pipe
        let style = crate::render::Style::detect(self.color, self.json);
        self.colors = style.color;
        self.unicode = style.unicode;
    }

    /// The mark that starts a message line, painted: `✔ ▲ ✖ ●`, or `+ ! x *` in plain ASCII.
    #[must_use]
    pub fn mark(&self, mark: Mark) -> String {
        crate::render::Style {
            color: self.colors,
            unicode: self.unicode,
            width: None,
        }
        .mark(mark)
    }

    /// The same settings, printing nothing.
    #[must_use]
    pub fn muted(&self) -> Self {
        Self {
            mute: true,
            ..self.clone()
        }
    }

    fn c(&self, code: &'static str) -> &'static str {
        if self.colors { code } else { "" }
    }
    pub fn red(&self) -> &'static str {
        self.c(RED)
    }
    pub fn green(&self) -> &'static str {
        self.c(GREEN)
    }
    pub fn yellow(&self) -> &'static str {
        self.c(YELLOW)
    }
    pub fn cyan(&self) -> &'static str {
        self.c(CYAN)
    }
    pub fn bold(&self) -> &'static str {
        self.c(BOLD)
    }
    pub fn dim(&self) -> &'static str {
        self.c(DIM)
    }
    pub fn reset(&self) -> &'static str {
        self.c(RESET)
    }

    /// Progress text, unless `--quiet`: stdout, or stderr in JSON mode.
    pub fn say(&self, line: &str) {
        if self.quiet || self.mute {
            return;
        }
        if self.json {
            let _ = writeln!(std::io::stderr().lock(), "{line}");
        } else {
            let _ = writeln!(std::io::stdout().lock(), "{line}");
        }
    }

    pub fn info(&self, msg: &str) {
        self.say(&format!("{} {msg}", self.mark(Mark::Progress)));
    }

    pub fn ok(&self, msg: &str) {
        self.say(&format!("{} {msg}", self.mark(Mark::Success)));
    }

    pub fn warn(&self, msg: &str) {
        if self.mute {
            return;
        }
        let _ = writeln!(
            std::io::stderr().lock(),
            "{} {msg}",
            self.mark(Mark::Warning)
        );
    }

    pub fn err(&self, msg: &str) {
        if self.mute {
            return;
        }
        let _ = writeln!(std::io::stderr().lock(), "{} {msg}", self.mark(Mark::Error));
    }

    /// Raw text to stderr (continuation lines of an error).
    pub fn stderr(&self, text: &str) {
        if self.mute {
            return;
        }
        let _ = std::io::stderr().lock().write_all(text.as_bytes());
    }

    /// Plain output a command writes to its standard output (tables, `jq -r`
    /// text), not subject to `--quiet`. In JSON mode the Bash version points
    /// fd 1 at stderr, so this goes there and the JSON stream stays clean.
    pub fn data(&self, text: &str) {
        if self.json {
            self.stderr(text);
        } else {
            self.stdout(text);
        }
    }

    /// Raw text to the command's real output (stdout). In JSON mode this is
    /// the JSON document; otherwise plain output such as help or a table.
    pub fn stdout(&self, text: &str) {
        if self.mute {
            return;
        }
        let _ = std::io::stdout().lock().write_all(text.as_bytes());
    }
}
