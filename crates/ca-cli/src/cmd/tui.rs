//! `ca tui` (lib/tui.sh): the interactive terminal UI, drawn with `gum`.
//!
//! The TUI is a client of the CLI and nothing else: it never reads
//! registry.json, state.json or keys. Everything it shows comes from
//! `ca <command> --json`, parsed natively; every change is an ordinary
//! `ca ...` command run in the foreground (so its own prompts, such as the
//! host key fingerprint check of `ca node add`, still reach the user) and
//! recorded in the audit log like any other. `gum` and the `ca` binary this
//! runs are both fixed external programs with fixed argv — no shell, no
//! string interpolation into one.
//!
//! Test hooks: `CA_TUI_GUM` (the gum binary), `CA_TUI_CA` (the ca binary),
//! `CA_TUI_NOTTY` (skip the terminal check).

use std::io::{IsTerminal, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::PathBuf;
use std::process::{Command, Stdio};

use ca_core::json::{self, Value, get, json, truthy};
use ca_core::out::Out;
use ca_core::{Fail, VERSION, exit};
use zeroize::Zeroizing;

use super::{die, flag};
use crate::Ctx;
use crate::spec::Parsed;

const ROWS: usize = 12;

/// `cmd_tui`
pub(super) fn tui(ctx: &mut Ctx, p: &Parsed) -> Result<u8, Fail> {
    let once = flag(p, "ONCE");
    let refresh: u64 = p.get("REFRESH").parse().unwrap_or(30);

    let gum_bin = std::env::var("CA_TUI_GUM")
        .ok()
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| "gum".to_owned());
    let ca_bin = std::env::var_os("CA_TUI_CA")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| ctx.paths.code_dir.join("ca"));
    let mut t = Tui {
        out: ctx.out.clone(),
        ca_bin,
        gum_bin,
        timeout: None,
        back: "quit".to_owned(),
        err: String::new(),
        last_json: None,
    };

    if once {
        let (text, ok) = dashboard_text(&mut t);
        ctx.out.stdout(&text);
        return Ok(if ok { exit::OK } else { exit::PRECOND });
    }

    if !ca_core::secret::have(&t.gum_bin) {
        ctx.out
            .err("ca tui needs gum, the terminal toolkit it is drawn with.");
        ctx.out.stderr(&format!(
            "\n    Linux            sudo bash {cd}/packaging/install-tools.sh gum\n                     (a pinned, checksum-verified release into /usr/local/bin;\n                      install.sh and the .deb/.rpm do this for you unless CA_SKIP_TOOLS=1 was set)\n    macOS            brew install gum\n    anywhere         a release binary from https://github.com/charmbracelet/gum/releases\n\n    Everything the TUI does is also a plain command (ca help); 'ca tui --once' needs no gum.\n",
            cd = ctx.paths.code_dir.display(),
        ));
        return Ok(exit::PRECOND);
    }

    let notty_override = std::env::var("CA_TUI_NOTTY").is_ok_and(|v| !v.is_empty());
    if !notty_override && !(std::io::stdin().is_terminal() && std::io::stdout().is_terminal()) {
        return Err(die(
            exit::PRECOND,
            "ca tui needs a terminal (use 'ca tui --once' for plain text)",
        ));
    }

    main_loop(&mut t, refresh);
    Ok(exit::OK)
}

// ═══ Talking to gum and to ca ═══════════════════════════════════════════════

struct Tui {
    out: Out,
    ca_bin: PathBuf,
    gum_bin: String,
    /// Some(n): the main menu's `choose` is wrapped in `timeout --foreground n`
    /// (a dashboard refresh); n == 0 or None: no timeout.
    timeout: Option<u64>,
    /// what a cancelled `choose`'s header hints at (ctrl-c: ...).
    back: String,
    /// the last lines `ca` wrote to stderr on the last `fetch` (`fail`).
    err: String,
    /// the last `fetch`'s parsed JSON, even when its exit code was not 0
    /// (`doctor` exits nonzero on failing checks but still prints good JSON).
    last_json: Option<Value>,
}

/// Run a program with its stdout captured, stdin and stderr left attached to
/// the real terminal (so an interactive `gum` can still draw and read keys).
fn spawn_capture(prog: &str, args: &[String]) -> (i32, String) {
    let mut cmd = Command::new(prog);
    cmd.args(args)
        .stdin(Stdio::inherit())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit());
    let Ok(mut child) = cmd.spawn() else {
        return (127, String::new());
    };
    let mut out = String::new();
    if let Some(mut so) = child.stdout.take() {
        let _ = so.read_to_string(&mut out);
    }
    let code = child.wait().ok().and_then(|s| s.code()).unwrap_or(1);
    (code, out)
}

/// `$ ca <args> 2>&1`, captured as one string (`tui_show`'s pager text): both
/// streams joined into one pipe, since neither the fake `ca` recorder nor the
/// real one can be told to interleave them any other way from here.
fn run_capture_combined(ca_bin: &std::path::Path, args: &[&str]) -> (i32, String) {
    let Ok((r, w)) = rustix::pipe::pipe() else {
        return (1, String::new());
    };
    let w = std::fs::File::from(w);
    let Ok(w2) = w.try_clone() else {
        return (1, String::new());
    };
    let mut cmd = Command::new(ca_bin);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::from(w))
        .stderr(Stdio::from(w2));
    let Ok(mut child) = cmd.spawn() else {
        return (127, String::new());
    };
    // `cmd` still holds its own copies of the write end (stdout/stderr); drop
    // it now, or our read below never sees EOF — we'd be one of the writers.
    drop(cmd);
    let mut out = String::new();
    let mut rf = std::fs::File::from(r);
    let _ = rf.read_to_string(&mut out);
    let code = child.wait().ok().and_then(|s| s.code()).unwrap_or(1);
    (code, out)
}

/// `\x1b[...letter` sequences removed (`tui_fetch`'s stderr cleanup).
fn strip_ansi(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\u{1b}' && chars.peek() == Some(&'[') {
            chars.next();
            for nc in chars.by_ref() {
                if nc.is_ascii_alphabetic() {
                    break;
                }
            }
        } else {
            out.push(c);
        }
    }
    out
}

fn last_n_lines(s: &str, n: usize) -> String {
    let lines: Vec<&str> = s.lines().collect();
    let start = lines.len().saturating_sub(n);
    lines.get(start..).unwrap_or(&[]).join("\n")
}

/// A password handed to a child on `--pass-file`, in a fresh 0600 file (never
/// argv): `tui_node_add`'s `mktemp`.
fn write_secret_tempfile(secret: &str) -> Option<PathBuf> {
    let dir = std::env::temp_dir();
    let pid = std::process::id();
    for i in 0..1000u32 {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let path = dir.join(format!(".ca-tui-{pid}-{i}-{nanos:x}"));
        let opened = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path);
        if let Ok(mut f) = opened {
            if f.write_all(format!("{secret}\n").as_bytes()).is_ok() {
                return Some(path);
            }
            let _ = std::fs::remove_file(&path);
            return None;
        }
    }
    None
}

impl Tui {
    /// `tui_choose`: one item, picked from a plain-text menu.
    /// `Err(124)`: the refresh timeout ran out. `Err(_)`: cancelled (esc).
    fn choose(&self, header: &str, items: &[String]) -> Result<String, i32> {
        let header = format!("{header}   (ctrl-c: {})", self.back);
        let mut gum_args: Vec<String> = vec![
            "choose".into(),
            "--header".into(),
            header,
            "--height".into(),
            "16".into(),
        ];
        gum_args.extend(items.iter().cloned());
        let (code, out) = match self.timeout {
            Some(secs) if secs > 0 && ca_core::secret::have("timeout") => {
                let mut a: Vec<String> = vec![
                    "--foreground".into(),
                    secs.to_string(),
                    self.gum_bin.clone(),
                ];
                a.extend(gum_args);
                spawn_capture("timeout", &a)
            }
            _ => spawn_capture(&self.gum_bin, &gum_args),
        };
        if code == 0 {
            Ok(out.trim_end_matches('\n').to_owned())
        } else {
            Err(code)
        }
    }

    /// `tui_choose_many`: at least one item from a multi-select menu.
    fn choose_many(&self, header: &str, items: &[String]) -> Option<Vec<String>> {
        let header = format!("{header} (space selects, enter confirms)");
        let mut args: Vec<String> = vec![
            "choose".into(),
            "--no-limit".into(),
            "--header".into(),
            header,
            "--height".into(),
            "16".into(),
        ];
        args.extend(items.iter().cloned());
        let (code, out) = spawn_capture(&self.gum_bin, &args);
        if code != 0 || out.trim().is_empty() {
            return None;
        }
        Some(out.lines().map(str::to_owned).collect())
    }

    /// `tui_ask_opt`: a line of text; empty is allowed.
    fn ask_opt(&self, prompt: &str, default: &str, placeholder: &str) -> Option<String> {
        let args: Vec<String> = vec![
            "input".into(),
            "--prompt".into(),
            format!("{prompt}: "),
            "--value".into(),
            default.to_owned(),
            "--placeholder".into(),
            placeholder.to_owned(),
            "--width".into(),
            "60".into(),
        ];
        let (code, out) = spawn_capture(&self.gum_bin, &args);
        (code == 0).then(|| out.trim_end_matches('\n').to_owned())
    }

    /// `tui_ask`: a required line of text.
    fn ask(&self, prompt: &str, default: &str) -> Option<String> {
        self.ask_opt(prompt, default, "").filter(|s| !s.is_empty())
    }

    /// `tui_ask_secret`.
    fn ask_secret(&self, prompt: &str) -> Option<Zeroizing<String>> {
        let args: Vec<String> = vec![
            "input".into(),
            "--password".into(),
            "--prompt".into(),
            format!("{prompt}: "),
            "--width".into(),
            "60".into(),
        ];
        let (code, out) = spawn_capture(&self.gum_bin, &args);
        (code == 0).then(|| Zeroizing::new(out.trim_end_matches('\n').to_owned()))
    }

    /// `tui_confirm`.
    fn confirm(&self, question: &str) -> bool {
        let args: Vec<String> = vec!["confirm".into(), question.to_owned()];
        spawn_capture(&self.gum_bin, &args).0 == 0
    }

    /// `tui_page`: show text in a scrollable pager.
    fn page(&self, content: &str) {
        let mut cmd = Command::new(&self.gum_bin);
        cmd.arg("pager")
            .stdin(Stdio::piped())
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit());
        if let Ok(mut child) = cmd.spawn() {
            if let Some(mut si) = child.stdin.take() {
                let _ = si.write_all(content.as_bytes());
            }
            let _ = child.wait();
        }
    }

    fn pause(&self) {
        self.out.stdout(&format!(
            "\n  {}press enter to go on{} ",
            self.out.dim(),
            self.out.reset()
        ));
        let mut l = String::new();
        let _ = std::io::stdin().read_line(&mut l);
    }

    fn clear(&self) {
        if std::io::stdout().is_terminal() {
            self.out.stdout("\x1b[H\x1b[2J");
        }
    }

    /// `tui_fetch`: `ca <args> --json`, parsed. Sets `self.err`/`self.last_json`.
    fn fetch(&mut self, args: &[&str]) -> Result<Value, ()> {
        let mut cmd = Command::new(&self.ca_bin);
        cmd.args(args).arg("--json");
        let Ok(out) = cmd.output() else {
            self.err = String::new();
            self.last_json = None;
            return Err(());
        };
        self.err = last_n_lines(&strip_ansi(&String::from_utf8_lossy(&out.stderr)), 3);
        let parsed = json::parse(&String::from_utf8_lossy(&out.stdout));
        self.last_json = parsed.clone();
        if !out.status.success() {
            return Err(());
        }
        match parsed {
            Some(v) => Ok(v),
            None => {
                self.err = format!("ca {} printed no JSON", args.first().unwrap_or(&""));
                Err(())
            }
        }
    }

    /// `tui_fail`.
    fn fail(&self, what: &str) {
        self.out.stdout(&format!(
            "\n  {}✗ {what}{}\n",
            self.out.red(),
            self.out.reset()
        ));
        if !self.err.is_empty() {
            for line in self.err.lines() {
                self.out.stdout(&format!("    {line}\n"));
            }
        }
        self.pause();
    }

    /// `tui_run`: `ca <args>` in the foreground, its own prompts intact.
    fn run(&self, args: &[&str]) -> i32 {
        self.out.stdout(&format!(
            "\n  {}$ ca {}{}\n\n",
            self.out.dim(),
            args.join(" "),
            self.out.reset()
        ));
        let code = Command::new(&self.ca_bin)
            .args(args)
            .status()
            .ok()
            .and_then(|s| s.code())
            .unwrap_or(1);
        if code == 0 {
            self.out.stdout(&format!(
                "\n  {}✓ done{}\n",
                self.out.green(),
                self.out.reset()
            ));
        } else {
            self.out.stdout(&format!(
                "\n  {}✗ failed (exit {code}){}\n",
                self.out.red(),
                self.out.reset()
            ));
        }
        self.pause();
        code
    }

    /// `tui_act`: confirm, then run with `--yes` (the TUI has asked already).
    fn act(&self, question: &str, args: &[&str]) {
        if !self.confirm(question) {
            return;
        }
        let mut full: Vec<&str> = args.to_vec();
        full.push("--yes");
        self.run(&full);
    }

    /// `tui_show`: a command's own text output in the pager.
    fn show(&self, title: &str, args: &[&str]) {
        let (code, text) = run_capture_combined(&self.ca_bin, args);
        let mut content = format!(
            "  {}{title}{}  ($ ca {})\n{text}\n",
            self.out.bold(),
            self.out.reset(),
            args.join(" ")
        );
        if code != 0 {
            content.push_str(&format!(
                "\n  {}✗ exit {code}{}\n",
                self.out.red(),
                self.out.reset()
            ));
        }
        self.page(&content);
    }

    /// `tui_pick_node`: one node's name.
    fn pick_node(&mut self, header: &str) -> Option<String> {
        let nodes = match self.fetch(&["node", "ls"]) {
            Ok(v) => v,
            Err(()) => {
                self.fail("Could not list nodes");
                return None;
            }
        };
        let items: Vec<String> = nodes
            .as_array()
            .map(|a| {
                a.iter()
                    .map(|n| format!("{}  {}", get_str(n, "name"), get_str(n, "ip")))
                    .collect()
            })
            .unwrap_or_default();
        if items.is_empty() {
            self.out.stdout("\n  No nodes enrolled yet.\n");
            self.pause();
            return None;
        }
        match self.choose(header, &items) {
            Ok(reply) => Some(reply.split_whitespace().next().unwrap_or("").to_owned()),
            Err(_) => None,
        }
    }

    /// `tui_pick_nodes`: at least one node's name.
    fn pick_nodes(&mut self, header: &str) -> Option<Vec<String>> {
        let nodes = match self.fetch(&["node", "ls"]) {
            Ok(v) => v,
            Err(()) => {
                self.fail("Could not list nodes");
                return None;
            }
        };
        let items: Vec<String> = nodes
            .as_array()
            .map(|a| a.iter().map(|n| get_str(n, "name")).collect())
            .unwrap_or_default();
        if items.is_empty() {
            self.out.stdout("\n  No nodes enrolled yet.\n");
            self.pause();
            return None;
        }
        self.choose_many(header, &items)
    }
}

/// A screen's own menus must not time out under the user's hands
/// (`tui_sub`): no refresh timeout, and cancelling hints at "back".
fn sub(t: &mut Tui, f: fn(&mut Tui)) {
    let saved_timeout = t.timeout.take();
    let saved_back = std::mem::replace(&mut t.back, "back".to_owned());
    f(t);
    t.timeout = saved_timeout;
    t.back = saved_back;
}

// ═══ Renderers (pure: JSON in, text out) ════════════════════════════════════

fn get_str(v: &Value, k: &str) -> String {
    get(v, k).map_or_else(String::new, json::tostring)
}
fn get_str_opt(v: &Value, k: &str) -> Option<String> {
    get(v, k).filter(|v| !v.is_null()).map(json::tostring)
}

fn pad(s: &str, n: usize) -> String {
    let len = s.chars().count();
    if n > len {
        format!("{s}{}", " ".repeat(n - len))
    } else {
        s.to_owned()
    }
}
fn cut(s: &str, n: usize) -> String {
    let chars: Vec<char> = s.chars().collect();
    if chars.len() > n {
        let mut out: String = chars
            .get(..n.saturating_sub(1))
            .unwrap_or(&[])
            .iter()
            .collect();
        out.push('…');
        out
    } else {
        s.to_owned()
    }
}
fn cell(s: &str, n: usize) -> String {
    pad(&cut(s, n.saturating_sub(1)), n)
}

/// `span($h)`: "in 3h", "2d ago", or "-" for `None`.
fn span(h: Option<i64>) -> String {
    match h {
        None => "-".to_owned(),
        Some(h) => {
            let a = h.abs();
            let t = if a >= 48 {
                format!("{}d", a / 24)
            } else {
                format!("{a}h")
            };
            if h < 0 {
                format!("{t} ago")
            } else {
                format!("in {t}")
            }
        }
    }
}

/// `when`: an ISO timestamp as "YYYY-MM-DD HH:MM", or "never".
fn when(v: &Value) -> String {
    match v.as_str() {
        None | Some("") => "never".to_owned(),
        Some(s) => {
            let s = if s.chars().count() > 16 {
                &s[..s.char_indices().nth(16).map_or(s.len(), |(i, _)| i)]
            } else {
                s
            };
            s.replacen('T', " ", 1)
        }
    }
}

fn status_color<'a>(out: &'a Out, status: &str) -> &'a str {
    match status {
        "ok" => out.green(),
        "due" | "expiring" => out.yellow(),
        "expired" | "never" => out.red(),
        "disabled" => out.dim(),
        _ => "",
    }
}

/// `tui_fmt_header`: one line, version/role (if `ha` parsed) and the clock
/// (if `show_clock`).
fn fmt_header(out: &Out, ha: Option<&Value>, show_clock: bool) -> String {
    let role = ha.map(|ha| match get(ha, "role").and_then(Value::as_str) {
        Some("primary") => format!("primary, epoch {}", get_str(ha, "epoch")),
        Some("standby") => format!(
            "{}standby{} of {}, epoch {}",
            out.yellow(),
            out.reset(),
            get(ha, "primary")
                .and_then(Value::as_str)
                .unwrap_or("the primary"),
            get_str(ha, "epoch"),
        ),
        Some("fenced") => format!(
            "{}FENCED{}, epoch {}",
            out.red(),
            out.reset(),
            get_str(ha, "epoch")
        ),
        _ => "standalone".to_owned(),
    });
    let mut s = format!("  {}ca v{VERSION}{}", out.bold(), out.reset());
    if let Some(r) = role {
        s.push_str(&format!("  ·  {r}"));
    }
    if show_clock {
        let now = ca_core::time::Utc::from_unix(ca_core::time::now());
        s.push_str(&format!(
            "  ·  {:02}:{:02}:{:02} UTC",
            now.hour, now.minute, now.second
        ));
    }
    s.push('\n');
    s
}

fn fmt_cert_row(out: &Out, c: &Value) -> String {
    let hours = get(c, "hours_left").and_then(Value::as_i64);
    let status = get_str(c, "status");
    format!(
        "  {}{}{}{}{}{}{}{}",
        cell(&get_str(c, "id"), 28),
        cell(&get_str(c, "node"), 14),
        cell(&get_str(c, "service"), 10),
        status_color(out, &status),
        pad(&status, 10),
        out.reset(),
        pad(&span(hours), 12),
        when(get(c, "last_success").unwrap_or(&Value::Null)),
    )
}

/// `tui_fmt_dashboard`.
fn fmt_dashboard(out: &Out, st: &Value, rows: usize) -> Vec<String> {
    let null = Value::Null;
    let summary_certs = get(st, "summary")
        .and_then(|s| get(s, "certs"))
        .cloned()
        .unwrap_or_else(|| json!({}));
    let summary_nodes = get(st, "summary")
        .and_then(|s| get(s, "nodes"))
        .cloned()
        .unwrap_or_else(|| json!({}));
    let num = |v: &Value, k: &str| get(v, k).and_then(Value::as_i64).unwrap_or(0);
    let certs: Vec<Value> = get(st, "certs")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let nodes: Vec<Value> = get(st, "nodes")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let drift: Vec<Value> = get(st, "drift")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let failing = certs
        .iter()
        .filter(|c| get(c, "last_error").is_some_and(|v| !v.is_null()))
        .count();

    let mut lines = vec![String::new()];

    let mut certs_line = format!(
        "  {b}Certs{z}  {total} total   {g}{ok} ok{z}   {y}{due} due{z}   {y}{expiring} expiring{z}   {r}{expired} expired{z}   {r}{never} never issued{z}",
        b = out.bold(),
        z = out.reset(),
        g = out.green(),
        y = out.yellow(),
        r = out.red(),
        total = num(&summary_certs, "total"),
        ok = num(&summary_certs, "ok"),
        due = num(&summary_certs, "due"),
        expiring = num(&summary_certs, "expiring"),
        expired = num(&summary_certs, "expired"),
        never = num(&summary_certs, "never"),
    );
    if failing > 0 {
        certs_line.push_str(&format!("   {}{failing} failing{}", out.red(), out.reset()));
    }
    lines.push(certs_line);

    let unreachable = num(&summary_nodes, "unreachable");
    let unknown = num(&summary_nodes, "unknown");
    let mut nodes_line = format!(
        "  {b}Nodes{z}  {total} total   {g}{reachable} reachable{z}",
        b = out.bold(),
        z = out.reset(),
        g = out.green(),
        total = num(&summary_nodes, "total"),
        reachable = num(&summary_nodes, "reachable"),
    );
    if unreachable > 0 {
        nodes_line.push_str(&format!(
            "   {}{unreachable} unreachable{}",
            out.red(),
            out.reset()
        ));
    }
    if unknown > 0 {
        nodes_line.push_str(&format!(
            "   {}{unknown} not seen yet{}",
            out.dim(),
            out.reset()
        ));
    }
    lines.push(nodes_line);
    lines.push(String::new());

    if certs.is_empty() {
        lines.push("  No certs yet — add one under Certs or Routes.".to_owned());
    } else {
        lines.push(format!(
            "  {d}{}{}{}{}{}{z}",
            pad("CERT", 28),
            pad("NODE", 14),
            pad("SERVICE", 10),
            pad("STATUS", 10),
            pad("EXPIRES", 12),
            d = out.dim(),
            z = out.reset(),
        ));
        let mut sorted: Vec<&Value> = certs.iter().collect();
        sorted.sort_by_key(|c| {
            if get(c, "status").and_then(Value::as_str) == Some("disabled") {
                i64::MAX
            } else {
                get(c, "hours_left")
                    .and_then(Value::as_i64)
                    .unwrap_or(-1_000_000_000)
            }
        });
        for c in sorted.iter().take(rows) {
            lines.push(fmt_cert_row(out, c));
        }
        if sorted.len() > rows {
            lines.push(format!(
                "  {}… {} more — see Certs{}",
                out.dim(),
                sorted.len() - rows,
                out.reset()
            ));
        }
    }

    let mut attention: Vec<String> = Vec::new();
    for c in &certs {
        if let Some(err) = get(c, "last_error").filter(|v| !v.is_null()) {
            attention.push(format!(
                "  {}✗{} {} ({}/{}): {}",
                out.red(),
                out.reset(),
                get_str(c, "id"),
                get_str(c, "node"),
                get_str(c, "service"),
                cut(&json::tostring(err), 100),
            ));
        }
    }
    for n in &nodes {
        let unreach = get(n, "reachable") == Some(&Value::Bool(false))
            || get(n, "ssh_ok") == Some(&Value::Bool(false));
        if unreach {
            let err = get_str_opt(n, "error").unwrap_or_else(|| "unreachable".to_owned());
            attention.push(format!(
                "  {}✗{} node {}: {}",
                out.red(),
                out.reset(),
                get_str(n, "name"),
                cut(&err, 100)
            ));
        }
    }
    for d in &drift {
        let sev = get_str(d, "severity");
        if sev != "info" {
            let mark = if sev == "critical" {
                out.red()
            } else {
                out.yellow()
            };
            let node = get_str_opt(d, "node").unwrap_or_default();
            let who = match get_str_opt(d, "cert") {
                Some(c) => format!("{node}/{c}"),
                None => node,
            };
            let detail = get(d, "detail").map_or(String::new(), |v| cut(&json::tostring(v), 90));
            attention.push(format!(
                "  {mark}!{} {who}: {} — {detail}",
                out.reset(),
                get_str(d, "type"),
            ));
        }
    }
    let _ = &null;
    if !attention.is_empty() {
        lines.push(String::new());
        lines.push(format!("  {}Needs attention{}", out.bold(), out.reset()));
        lines.extend(attention);
    }
    lines
}

/// `tui_fmt_doctor`.
fn fmt_doctor(out: &Out, doc: &Value) -> Vec<String> {
    let mut lines = vec![String::new()];
    let checks: Vec<Value> = get(doc, "checks")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let mut sections: Vec<String> = Vec::new();
    for c in &checks {
        let s = get_str(c, "section");
        if !sections.contains(&s) {
            sections.push(s);
        }
    }
    for sec in &sections {
        lines.push(format!("  {}{sec}{}", out.bold(), out.reset()));
        for c in checks.iter().filter(|c| get_str(c, "section") == *sec) {
            let status = get_str(c, "status");
            let msg = get_str(c, "message");
            lines.push(match status.as_str() {
                "ok" => format!("    {}[✓]{} {msg}", out.green(), out.reset()),
                "warn" => format!("    {}[!]{} {msg}", out.yellow(), out.reset()),
                "fail" => format!("    {}[✗]{} {msg}", out.red(), out.reset()),
                _ => format!("    {}[·] {msg}{}", out.dim(), out.reset()),
            });
            if let Some(h) = get(c, "hint").filter(|v| !v.is_null()) {
                lines.push(format!("        → {}", json::tostring(h)));
            }
        }
    }
    lines.push(String::new());
    let summary = get(doc, "summary").cloned().unwrap_or_else(|| json!({}));
    lines.push(format!(
        "  {} ok, {} warning(s), {} failed",
        get_str(&summary, "ok"),
        get_str(&summary, "warn"),
        get_str(&summary, "fail"),
    ));
    lines
}

/// `tui_fmt_audit`.
fn fmt_audit(out: &Out, arr: &Value) -> Vec<String> {
    let entries: Vec<Value> = arr.as_array().cloned().unwrap_or_default();
    if entries.is_empty() {
        return vec!["  No audit entries.".to_owned()];
    }
    let mut lines = vec![format!(
        "  {}{}{}RESULT",
        pad("TIME", 21),
        pad("USER", 12),
        pad("COMMAND", 40),
    )];
    for e in entries.iter().rev() {
        let args: Vec<String> = get(e, "args")
            .and_then(Value::as_array)
            .map(|a| a.iter().map(json::tostring).collect())
            .unwrap_or_default();
        let cmd = format!("{} {}", get_str(e, "verb"), args.join(" "));
        let tail = if get_str(e, "result") == "ok" {
            "ok".to_owned()
        } else {
            format!(
                "{}FAILED ({}){}",
                out.red(),
                get_str(e, "exit"),
                out.reset()
            )
        };
        lines.push(format!(
            "  {}{}{}{tail}",
            cell(&get_str(e, "ts"), 21),
            cell(&get_str(e, "user"), 12),
            cell(&cmd, 40),
        ));
    }
    lines
}

/// `tui_fmt_ha`.
fn fmt_ha(out: &Out, h: &Value) -> Vec<String> {
    let mut lines = vec![String::new()];
    let role = get_str(h, "role");
    let mut role_line = format!(
        "  {}Role{}        {role}   epoch {}",
        out.bold(),
        out.reset(),
        get_str(h, "epoch"),
    );
    if let Some(since) = get_str_opt(h, "since") {
        role_line.push_str(&format!("   (since {since})"));
    }
    lines.push(role_line);
    match role.as_str() {
        "primary" => {
            let peer = get(h, "peer").filter(|p| !p.is_null());
            match peer.and_then(|p| get_str_opt(p, "host").map(|host| (p, host))) {
                Some((peer, host)) => {
                    let user = get_str_opt(peer, "user").unwrap_or_default();
                    let port = get(peer, "port").and_then(Value::as_i64).unwrap_or(22);
                    lines.push(format!(
                        "  {}Standby{}     {user}@{host}:{port}",
                        out.bold(),
                        out.reset()
                    ));
                }
                None => lines.push(format!(
                    "  {}Standby{}     none — add one: sudo ca ha standby add --host <standby>",
                    out.bold(),
                    out.reset()
                )),
            }
            match get(h, "sync").filter(|v| !v.is_null()) {
                None => lines.push(format!("  {}Last sync{}   never", out.bold(), out.reset())),
                Some(sync) if get(sync, "ok") == Some(&Value::Bool(true)) => lines.push(format!(
                    "  {}Last sync{}   {}{}{}  (seq {})",
                    out.bold(),
                    out.reset(),
                    out.green(),
                    get_str(sync, "at"),
                    out.reset(),
                    get_str(sync, "seq"),
                )),
                Some(sync) => lines.push(format!(
                    "  {}Last sync{}   {}failed{} at {}",
                    out.bold(),
                    out.reset(),
                    out.red(),
                    out.reset(),
                    get_str_opt(sync, "at").unwrap_or_else(|| "?".to_owned()),
                )),
            }
        }
        "standby" => {
            lines.push(format!(
                "  {}Primary{}     {}",
                out.bold(),
                out.reset(),
                get_str_opt(h, "primary").unwrap_or_else(|| "?".to_owned()),
            ));
            let hb_age = get(h, "heartbeat_age_s").and_then(Value::as_i64);
            let stale_s = get(h, "stale_minutes").and_then(Value::as_i64).unwrap_or(0) * 60;
            let hb = match hb_age {
                None => "none yet".to_owned(),
                Some(age) if age > stale_s => format!(
                    "{}{} min ago — the primary has gone quiet{}",
                    out.yellow(),
                    age / 60,
                    out.reset()
                ),
                Some(age) => format!("{}{age}s ago{}", out.green(), out.reset()),
            };
            lines.push(format!("  {}Heartbeat{}   {hb}", out.bold(), out.reset()));
            let ap = if get(h, "auto_promote") == Some(&Value::Bool(true)) {
                format!("on (after {} min)", get_str(h, "promote_after_minutes"))
            } else {
                "off — promote by hand".to_owned()
            };
            lines.push(format!("  {}Auto-promote{} {ap}", out.bold(), out.reset()));
        }
        "fenced" => lines.push(format!(
            "  {}A newer control plane took over; this one changes nothing.{}",
            out.red(),
            out.reset()
        )),
        _ => {}
    }
    lines
}

// ═══ Screens ═════════════════════════════════════════════════════════════

/// `tui_dashboard_text`.
fn dashboard_text(t: &mut Tui) -> (String, bool) {
    let ha = t.fetch(&["ha", "status"]).ok();
    match t.fetch(&["status"]) {
        Ok(st) => {
            let mut s = fmt_header(&t.out, ha.as_ref(), true);
            s.push_str(&fmt_dashboard(&t.out, &st, ROWS).join("\n"));
            s.push('\n');
            (s, true)
        }
        Err(()) => {
            let mut s = fmt_header(&t.out, ha.as_ref(), false);
            s.push_str(&format!(
                "\n  {}✗ cannot read the status{}\n",
                t.out.red(),
                t.out.reset()
            ));
            for line in t.err.lines() {
                s.push_str(&format!("    {line}\n"));
            }
            (s, false)
        }
    }
}

fn main_loop(t: &mut Tui, refresh: u64) {
    t.back = "quit".to_owned();
    if refresh != 0 {
        t.timeout = Some(refresh);
    }
    let items: Vec<String> = [
        "Nodes",
        "Services",
        "Certs",
        "Routes",
        "Renew",
        "High availability",
        "Doctor",
        "Audit log",
        "Live status (asks the nodes)",
        "Quit",
    ]
    .iter()
    .map(|s| (*s).to_owned())
    .collect();
    loop {
        t.clear();
        let (text, _ok) = dashboard_text(t);
        t.out.stdout(&text);
        t.out.stdout("\n");
        match t.choose("Go to", &items) {
            Ok(pick) => match pick.as_str() {
                "Nodes" => nodes(t),
                "Services" => services(t),
                "Certs" => certs(t),
                "Routes" => routes(t),
                "Renew" => renew_screen(t),
                "High availability" => ha_screen(t),
                "Doctor" => doctor_screen(t),
                "Audit log" => audit_screen(t),
                "Live status (asks the nodes)" => live(t),
                _ => break,
            },
            Err(124) => continue,
            Err(_) => break,
        }
    }
    t.clear();
}

fn live(t: &mut Tui) {
    t.out.stdout("\n  Asking the nodes …\n");
    match t.fetch(&["status", "--live"]) {
        Ok(st) => {
            let mut content = fmt_header(&t.out, None, true);
            content.push_str(&fmt_dashboard(&t.out, &st, 200).join("\n"));
            content.push('\n');
            for d in get(&st, "drift")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
            {
                let node = get_str_opt(d, "node").unwrap_or_default();
                let who = match get_str_opt(d, "cert") {
                    Some(c) => format!("{node}/{c}"),
                    None => node,
                };
                content.push_str(&format!(
                    "  {}  {who}  {}  {}\n",
                    get_str(d, "severity"),
                    get_str(d, "type"),
                    get(d, "detail").map_or(String::new(), json::tostring),
                ));
            }
            t.page(&content);
        }
        Err(()) => t.fail("Live status failed"),
    }
}

// ── Nodes ──

fn nodes(t: &mut Tui) {
    sub(t, nodes_inner);
}
fn nodes_inner(t: &mut Tui) {
    loop {
        t.clear();
        let json = match t.fetch(&["node", "ls"]) {
            Ok(v) => v,
            Err(()) => {
                t.fail("Could not list nodes");
                return;
            }
        };
        let mut items: Vec<String> = json
            .as_array()
            .map(|a| {
                a.iter()
                    .map(|n| {
                        let services = get(n, "services")
                            .and_then(Value::as_array)
                            .map_or(0, Vec::len);
                        let routes = get(n, "routes")
                            .and_then(Value::as_array)
                            .map_or(0, Vec::len);
                        format!(
                            "{}  {}  {services} service(s), {routes} route(s)",
                            get_str(n, "name"),
                            get_str(n, "ip"),
                        )
                    })
                    .collect()
            })
            .unwrap_or_default();
        items.push("+ Add a node".to_owned());
        items.push("← Back".to_owned());
        let reply = match t.choose("Nodes", &items) {
            Ok(r) => r,
            Err(_) => return,
        };
        if reply.starts_with("+ Add") {
            node_add(t);
        } else if reply == "← Back" {
            return;
        } else {
            let name = reply.split_whitespace().next().unwrap_or("").to_owned();
            node_menu(t, &name);
        }
    }
}

fn node_add(t: &mut Tui) {
    t.out.stdout(
        "\n  Run the node installer on the machine first; it prints the bootstrap port, user and password.\n\n",
    );
    let Some(name) = t.ask("Node name (e.g. web-01)", "") else {
        return;
    };
    let Some(ip) = t.ask("IP address or hostname", "") else {
        return;
    };
    let Some(port) = t.ask("Bootstrap SSH port", "") else {
        return;
    };
    let Some(user) = t.ask("Bootstrap user", "") else {
        return;
    };
    let Some(pass) = t.ask_secret("Bootstrap password (empty: ca asks itself)") else {
        return;
    };
    let mut args: Vec<String> = vec![
        "node".into(),
        "add".into(),
        name,
        "--ip".into(),
        ip,
        "--port".into(),
        port,
        "--user".into(),
        user,
    ];
    let mut pf: Option<PathBuf> = None;
    if !pass.is_empty()
        && let Some(path) = write_secret_tempfile(&pass)
    {
        args.push("--pass-file".into());
        args.push(path.to_string_lossy().into_owned());
        pf = Some(path);
    }
    // no --yes: ca shows the host key fingerprint and asks the user to confirm it
    let refs: Vec<&str> = args.iter().map(String::as_str).collect();
    t.run(&refs);
    if let Some(p) = pf {
        let _ = std::fs::remove_file(p);
    }
}

fn node_menu(t: &mut Tui, n: &str) {
    loop {
        t.clear();
        t.out.stdout(&format!(
            "\n  Node {}{n}{}\n\n",
            t.out.bold(),
            t.out.reset()
        ));
        let items: Vec<String> = [
            "Show details",
            "Renew its certs",
            "Live status",
            "Upgrade the agent",
            "Remove from the registry",
            "← Back",
        ]
        .iter()
        .map(|s| (*s).to_owned())
        .collect();
        let reply = match t.choose(n, &items) {
            Ok(r) => r,
            Err(_) => return,
        };
        match reply.as_str() {
            "Show details" => t.show(&format!("Node {n}"), &["node", "show", n]),
            "Renew its certs" => renew_go(t, &["--node", n]),
            "Live status" => t.show(
                &format!("Node {n}, live"),
                &["status", "--live", "--node", n],
            ),
            "Upgrade the agent" => t.act(
                &format!("Install or update the agent on {n}?"),
                &["node", "upgrade", n],
            ),
            "Remove from the registry" => {
                if t.confirm(&format!(
                    "Remove node {n} from the registry? (The node itself is not touched.)"
                )) {
                    t.run(&["node", "rm", n, "--yes"]);
                    return;
                }
            }
            _ => return,
        }
    }
}

// ── Services ──

fn services(t: &mut Tui) {
    sub(t, services_inner);
}
fn services_inner(t: &mut Tui) {
    loop {
        t.clear();
        let json = match t.fetch(&["service", "ls"]) {
            Ok(v) => v,
            Err(()) => {
                t.fail("Could not list services");
                return;
            }
        };
        let mut items: Vec<String> = json
            .as_array()
            .map(|a| {
                a.iter()
                    .map(|s| {
                        let certs = get(s, "certs")
                            .and_then(Value::as_array)
                            .map_or(0, Vec::len);
                        let err = get_str_opt(s, "error")
                            .map(|e| format!("  ⚠ {e}"))
                            .unwrap_or_default();
                        format!(
                            "{}/{}  {}  {certs} cert(s){err}",
                            get_str(s, "node"),
                            get_str(s, "name"),
                            get_str(s, "template"),
                        )
                    })
                    .collect()
            })
            .unwrap_or_default();
        items.push("+ Add a service".to_owned());
        items.push("← Back".to_owned());
        let reply = match t.choose("Services", &items) {
            Ok(r) => r,
            Err(_) => return,
        };
        if reply.starts_with("+ Add") {
            service_add(t);
            continue;
        }
        if reply == "← Back" {
            return;
        }
        let w = reply.split_whitespace().next().unwrap_or("").to_owned();
        let Some((node, svc)) = w.split_once('/') else {
            continue;
        };
        let (node, svc) = (node.to_owned(), svc.to_owned());
        let sub_items: Vec<String> = [
            "Show",
            "Change template or reload command",
            "Remove",
            "← Back",
        ]
        .iter()
        .map(|s| (*s).to_owned())
        .collect();
        let Ok(reply2) = t.choose(&w, &sub_items) else {
            continue;
        };
        match reply2.as_str() {
            "Show" => {
                if let Some(obj) = json.as_array().and_then(|a| {
                    a.iter()
                        .find(|s| get_str(s, "node") == node && get_str(s, "name") == svc)
                }) {
                    t.page(&json::pretty(obj));
                }
            }
            "Change template or reload command" => service_set(t, &node, &svc),
            "Remove" => t.act(
                &format!("Remove service {svc} from {node}?"),
                &["service", "rm", &svc, "--node", &node],
            ),
            _ => {}
        }
    }
}

fn service_add(t: &mut Tui) {
    let Some(node) = t.pick_node("Which node runs it?") else {
        return;
    };
    let Some(svc) = t.ask("Service name (e.g. nginx, haproxy)", "") else {
        return;
    };
    let Some(tpl) = t.ask("Template", &svc) else {
        return;
    };
    let Some(rel) = t.ask_opt("Reload command (empty: the template's)", "", "") else {
        return;
    };
    let mut args: Vec<String> = vec![
        "service".into(),
        "add".into(),
        svc.clone(),
        "--node".into(),
        node.clone(),
        "--template".into(),
        tpl.clone(),
    ];
    if !rel.is_empty() {
        args.push("--reload".into());
        args.push(rel);
    }
    let refs: Vec<&str> = args.iter().map(String::as_str).collect();
    t.act(&format!("Register {svc} ({tpl}) on {node}?"), &refs);
}

fn service_set(t: &mut Tui, node: &str, svc: &str) {
    let Some(tpl) = t.ask_opt("New template (empty: keep)", "", "") else {
        return;
    };
    let Some(rel) = t.ask_opt("New reload command (empty: keep)", "", "") else {
        return;
    };
    let mut args: Vec<String> = vec![
        "service".into(),
        "set".into(),
        svc.to_owned(),
        "--node".into(),
        node.to_owned(),
    ];
    if !tpl.is_empty() {
        args.push("--template".into());
        args.push(tpl);
    }
    if !rel.is_empty() {
        args.push("--reload".into());
        args.push(rel);
    }
    // 1.2.x's own guard here (`(( ${#args[@]} > 4 ))`) is always true: the
    // base argv is already 5 long. Kept as a no-op for byte-for-byte parity.
    let refs: Vec<&str> = args.iter().map(String::as_str).collect();
    t.run(&refs);
}

// ── Certs ──

fn certs(t: &mut Tui) {
    sub(t, certs_inner);
}
fn certs_inner(t: &mut Tui) {
    loop {
        t.clear();
        let json = match t.fetch(&["status"]) {
            Ok(v) => v,
            Err(()) => {
                t.fail("Could not read the status");
                return;
            }
        };
        let mut certs_arr: Vec<&Value> = get(&json, "certs")
            .and_then(Value::as_array)
            .map(|a| a.iter().collect())
            .unwrap_or_default();
        certs_arr.sort_by_key(|c| {
            get(c, "hours_left")
                .and_then(Value::as_i64)
                .unwrap_or(-1_000_000_000)
        });
        let mut items: Vec<String> = certs_arr
            .iter()
            .map(|c| {
                let err = if get(c, "last_error").is_some_and(|v| !v.is_null()) {
                    "  ✗"
                } else {
                    ""
                };
                format!(
                    "{}  {}/{}  {}  {}{err}",
                    get_str(c, "id"),
                    get_str(c, "node"),
                    get_str(c, "service"),
                    get_str(c, "status"),
                    span(get(c, "hours_left").and_then(Value::as_i64)),
                )
            })
            .collect();
        items.push("+ Add a standalone cert".to_owned());
        items.push("← Back".to_owned());
        let reply = match t.choose("Certs", &items) {
            Ok(r) => r,
            Err(_) => return,
        };
        if reply.starts_with("+ Add") {
            cert_add(t);
            continue;
        }
        if reply == "← Back" {
            return;
        }
        let id = reply.split_whitespace().next().unwrap_or("").to_owned();
        let Some(row) = certs_arr.iter().find(|c| get_str(c, "id") == id).copied() else {
            continue;
        };
        let enabled = get(row, "enabled") != Some(&Value::Bool(false));
        let route = get_str_opt(row, "route");
        let mut acts: Vec<String> = vec!["Show details".into(), "Renew now".into()];
        if enabled {
            acts.push("Disable".into());
        } else {
            acts.push("Enable".into());
        }
        if route.is_none() {
            acts.push("Remove".into());
        }
        acts.push("← Back".into());
        let title = match &route {
            Some(r) => format!("{id}  (route {r})"),
            None => id.clone(),
        };
        let Ok(a) = t.choose(&title, &acts) else {
            continue;
        };
        match a.as_str() {
            "Show details" => t.show(&format!("Cert {id}"), &["cert", "show", &id]),
            "Renew now" => renew_go(t, &["--cert", &id]),
            "Enable" => {
                t.run(&["cert", "enable", &id]);
            }
            "Disable" => t.act(
                &format!("Skip {id} in renewals (a route cert disables the whole route)?"),
                &["cert", "disable", &id],
            ),
            "Remove" => t.act(
                &format!("Remove cert {id}? (Files already on the node stay.)"),
                &["cert", "rm", &id],
            ),
            _ => {}
        }
    }
}

fn cert_add(t: &mut Tui) {
    let Some(id) = t.ask("Cert id (also the file name on the node)", "") else {
        return;
    };
    let Some(node) = t.pick_node("Installed on which node?") else {
        return;
    };
    let nodes = match t.fetch(&["node", "ls"]) {
        Ok(v) => v,
        Err(()) => {
            t.fail("Could not list nodes");
            return;
        }
    };
    let svcs: Vec<String> = nodes
        .as_array()
        .and_then(|a| a.iter().find(|n| get_str(n, "name") == node))
        .and_then(|n| get(n, "services"))
        .and_then(Value::as_array)
        .map(|a| a.iter().map(|s| get_str(s, "name")).collect())
        .unwrap_or_default();
    if svcs.is_empty() {
        t.out.stdout(&format!(
            "\n  {node} has no services yet — add one under Services first.\n"
        ));
        t.pause();
        return;
    }
    let Ok(svc) = t.choose("Used by which service?", &svcs) else {
        return;
    };
    let types: Vec<String> = ["server", "client", "both"]
        .iter()
        .map(|s| (*s).to_owned())
        .collect();
    let Ok(ty) = t.choose("Type", &types) else {
        return;
    };
    let Some(sans) = t.ask_opt(
        "Subject alternative names, comma separated (empty: the id)",
        "",
        "",
    ) else {
        return;
    };
    let Some(profile) = t.ask("Profile", "default") else {
        return;
    };
    let Some(group) = t.ask_opt("Rolling group (empty: none)", "", "") else {
        return;
    };
    let mut args: Vec<String> = vec![
        "cert".into(),
        "add".into(),
        id.clone(),
        "--node".into(),
        node.clone(),
        "--service".into(),
        svc.clone(),
        "--type".into(),
        ty,
        "--profile".into(),
        profile,
    ];
    for s in sans.split(',') {
        let s = s.trim();
        if !s.is_empty() {
            args.push("--san".into());
            args.push(s.to_owned());
        }
    }
    if !group.is_empty() {
        args.push("--group".into());
        args.push(group);
    }
    if !t.confirm(&format!("Add cert {id} on {node}/{svc}?")) {
        return;
    }
    let refs: Vec<&str> = args.iter().map(String::as_str).collect();
    t.run(&refs);
}

// ── Routes ──

fn routes(t: &mut Tui) {
    sub(t, routes_inner);
}
fn routes_inner(t: &mut Tui) {
    loop {
        t.clear();
        let json = match t.fetch(&["route", "ls"]) {
            Ok(v) => v,
            Err(()) => {
                t.fail("Could not list routes");
                return;
            }
        };
        let mut items: Vec<String> = json
            .as_array()
            .map(|a| {
                a.iter()
                    .map(|r| {
                        let outreach: Vec<String> = get(r, "outreach_nodes")
                            .and_then(Value::as_array)
                            .map(|a| a.iter().map(json::tostring).collect())
                            .unwrap_or_default();
                        let app: Vec<String> = get(r, "app_nodes")
                            .and_then(Value::as_array)
                            .map(|a| a.iter().map(json::tostring).collect())
                            .unwrap_or_default();
                        let disabled = if get(r, "enabled") == Some(&Value::Bool(false)) {
                            "  (disabled)"
                        } else {
                            ""
                        };
                        format!(
                            "{}  {}  outreach: {}  app: {}{disabled}",
                            get_str(r, "name"),
                            get_str(r, "domain"),
                            outreach.join(","),
                            app.join(","),
                        )
                    })
                    .collect()
            })
            .unwrap_or_default();
        items.push("+ Add a route".to_owned());
        items.push("← Back".to_owned());
        let reply = match t.choose("mTLS routes", &items) {
            Ok(r) => r,
            Err(_) => return,
        };
        if reply.starts_with("+ Add") {
            route_add(t);
            continue;
        }
        if reply == "← Back" {
            return;
        }
        let name = reply.split_whitespace().next().unwrap_or("").to_owned();
        route_menu(t, &name);
    }
}

fn route_add(t: &mut Tui) {
    let Some(name) = t.ask("Route name (e.g. entertainment)", "") else {
        return;
    };
    let Some(domain) = t.ask("Domain", "") else {
        return;
    };
    let Some(outreach) = t.pick_nodes("Outreach nodes (the proxies clients reach)") else {
        return;
    };
    let Some(app) = t.pick_nodes("App nodes (the backends)") else {
        return;
    };
    let Some(port) = t.ask("Port the app listens on for mTLS", "8443") else {
        return;
    };
    let mut args: Vec<String> = vec![
        "route".into(),
        "add".into(),
        name.clone(),
        "--domain".into(),
        domain.clone(),
        "--app-port".into(),
        port,
    ];
    for n in &outreach {
        if !n.is_empty() {
            args.push("--outreach".into());
            args.push(n.clone());
        }
    }
    for n in &app {
        if !n.is_empty() {
            args.push("--app".into());
            args.push(n.clone());
        }
    }
    if !t.confirm(&format!("Add route {name} ({domain})?")) {
        return;
    }
    let refs: Vec<&str> = args.iter().map(String::as_str).collect();
    t.run(&refs);
}

fn route_menu(t: &mut Tui, r: &str) {
    loop {
        t.clear();
        t.out.stdout(&format!(
            "\n  Route {}{r}{}\n\n",
            t.out.bold(),
            t.out.reset()
        ));
        let items: Vec<String> = [
            "Show",
            "Renew its certs",
            "Config to paste on the nodes",
            "Add a node to a pool",
            "Take a node out of a pool",
            "Remove the route",
            "← Back",
        ]
        .iter()
        .map(|s| (*s).to_owned())
        .collect();
        let Ok(reply) = t.choose(r, &items) else {
            return;
        };
        match reply.as_str() {
            "Show" => t.show(&format!("Route {r}"), &["route", "show", r]),
            "Renew its certs" => renew_go(t, &["--route", r]),
            "Config to paste on the nodes" => {
                t.show(&format!("Config for route {r}"), &["route", "snippet", r])
            }
            "Add a node to a pool" => route_member_add(t, r),
            "Take a node out of a pool" => route_member_rm(t, r),
            "Remove the route" => {
                t.act(
                    &format!(
                        "Remove route {r}? (Certs already on the nodes stay until they expire.)"
                    ),
                    &["route", "rm", r],
                );
                return;
            }
            _ => return,
        }
    }
}

fn route_member_add(t: &mut Tui, r: &str) {
    let pools: Vec<String> = ["outreach", "app"]
        .iter()
        .map(|s| (*s).to_owned())
        .collect();
    let Ok(role) = t.choose("Which pool?", &pools) else {
        return;
    };
    let Some(node) = t.pick_node(&format!("Node to add to the {role} pool")) else {
        return;
    };
    let flag = format!("--{role}");
    t.act(
        &format!("Add {node} to the {role} pool of {r}? (Its certs are issued on the next renew.)"),
        &["route", "member", "add", r, &flag, &node],
    );
}

fn route_member_rm(t: &mut Tui, r: &str) {
    let json = match t.fetch(&["route", "show", r]) {
        Ok(v) => v,
        Err(()) => {
            t.fail(&format!("Could not read route {r}"));
            return;
        }
    };
    let mut items: Vec<String> = Vec::new();
    for n in get(&json, "outreach_nodes")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        items.push(format!("outreach  {}", json::tostring(n)));
    }
    for n in get(&json, "app_nodes")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        items.push(format!("app  {}", json::tostring(n)));
    }
    if items.is_empty() {
        return;
    }
    let Ok(reply) = t.choose("Take which node out?", &items) else {
        return;
    };
    let role = reply.split_whitespace().next().unwrap_or("").to_owned();
    let node = reply.rsplit(' ').next().unwrap_or("").to_owned();
    let flag = format!("--{role}");
    t.act(
        &format!("Take {node} out of the {role} pool of {r}? (Its certs stay on the node until removed by hand.)"),
        &["route", "member", "rm", r, &flag, &node],
    );
}

// ── Renew ──

fn renew_screen(t: &mut Tui) {
    sub(t, renew_screen_inner);
}
fn renew_screen_inner(t: &mut Tui) {
    loop {
        t.clear();
        t.out
            .stdout("\n  Renewing shows what it would do first, then asks.\n\n");
        let items: Vec<String> = [
            "What is due now (what the timer does)",
            "Everything",
            "One route",
            "One node",
            "One cert",
            "← Back",
        ]
        .iter()
        .map(|s| (*s).to_owned())
        .collect();
        let Ok(reply) = t.choose("Renew", &items) else {
            return;
        };
        match reply.as_str() {
            "What is due now (what the timer does)" => renew_go(t, &["--due"]),
            "Everything" => renew_go(t, &["--all"]),
            "One route" => {
                let json = match t.fetch(&["route", "ls"]) {
                    Ok(v) => v,
                    Err(()) => {
                        t.fail("Could not list routes");
                        continue;
                    }
                };
                let items: Vec<String> = json
                    .as_array()
                    .map(|a| {
                        a.iter()
                            .filter(|r| get(r, "enabled") != Some(&Value::Bool(false)))
                            .map(|r| get_str(r, "name"))
                            .collect()
                    })
                    .unwrap_or_default();
                if items.is_empty() {
                    t.out.stdout("\n  No routes.\n");
                    t.pause();
                    continue;
                }
                if let Ok(route) = t.choose("Which route?", &items) {
                    renew_go(t, &["--route", &route]);
                }
            }
            "One node" => {
                if let Some(n) = t.pick_node("Which node?") {
                    renew_go(t, &["--node", &n]);
                }
            }
            "One cert" => {
                let json = match t.fetch(&["cert", "ls"]) {
                    Ok(v) => v,
                    Err(()) => {
                        t.fail("Could not list certs");
                        continue;
                    }
                };
                let items: Vec<String> = json
                    .as_array()
                    .map(|a| {
                        a.iter()
                            .filter(|c| truthy(get(c, "enabled")))
                            .map(|c| get_str(c, "id"))
                            .collect()
                    })
                    .unwrap_or_default();
                if items.is_empty() {
                    t.out.stdout("\n  No certs.\n");
                    t.pause();
                    continue;
                }
                if let Ok(id) = t.choose("Which cert?", &items) {
                    renew_go(t, &["--cert", &id]);
                }
            }
            _ => return,
        }
    }
}

/// `tui_renew_go`: preview with `--dry-run`, confirm, then run for real.
fn renew_go(t: &mut Tui, sel: &[&str]) {
    let mut dry: Vec<&str> = vec!["renew"];
    dry.extend_from_slice(sel);
    dry.push("--dry-run");
    let plan = match t.fetch(&dry) {
        Ok(v) => v,
        Err(()) => {
            t.fail("Cannot plan the renewal");
            return;
        }
    };
    let certs: Vec<Value> = get(&plan, "certs")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let n = certs.len();
    if n == 0 {
        t.out
            .stdout("\n  Nothing to renew: no cert is inside its renewal window.\n");
        t.pause();
        return;
    }
    t.out.stdout(&format!("\n  Would renew {n} cert(s):\n"));
    for c in &certs {
        let reason = get_str_opt(c, "due_reason")
            .map(|r| format!("  — {r}"))
            .unwrap_or_default();
        t.out.stdout(&format!(
            "    {}  ({}/{}){reason}\n",
            get_str(c, "id"),
            get_str(c, "node"),
            get_str(c, "service"),
        ));
    }
    t.out.stdout("\n");
    if !t.confirm(&format!("Renew {n} cert(s) now?")) {
        return;
    }
    let mut run: Vec<&str> = vec!["renew"];
    run.extend_from_slice(sel);
    t.run(&run);
}

// ── High availability ──

fn ha_screen(t: &mut Tui) {
    sub(t, ha_screen_inner);
}
fn ha_screen_inner(t: &mut Tui) {
    loop {
        t.clear();
        let json = match t.fetch(&["ha", "status"]) {
            Ok(v) => v,
            Err(()) => {
                t.fail("Could not read the HA status");
                return;
            }
        };
        t.out.stdout(&fmt_ha(&t.out, &json).join("\n"));
        t.out.stdout("\n");
        let role = get_str(&json, "role");
        let mut acts: Vec<String> = vec!["Refresh".to_owned()];
        if role == "primary" {
            acts.push("Ask the standby now".to_owned());
            acts.push("Sync to the standby now".to_owned());
        }
        if role == "standby" {
            acts.push("Promote this control plane".to_owned());
        }
        acts.push("← Back".to_owned());
        t.out.stdout("\n");
        let Ok(reply) = t.choose("High availability", &acts) else {
            return;
        };
        match reply.as_str() {
            "Ask the standby now" => t.show("HA status, live", &["ha", "status", "--live"]),
            "Sync to the standby now" => {
                t.run(&["ha", "sync"]);
            }
            "Promote this control plane" => ha_promote(t),
            "Refresh" => {}
            _ => return,
        }
    }
}

fn ha_promote(t: &mut Tui) {
    t.out
        .stdout("\n  Promoting raises the epoch: the nodes then refuse the old primary.\n");
    t.out.stdout(
        "  Only do this when the primary is really gone (ca refuses while it is alive).\n\n",
    );
    let Some(reply) = t.ask("Type promote to continue", "") else {
        return;
    };
    if reply != "promote" {
        t.out.stdout("\n  Not promoted.\n");
        t.pause();
        return;
    }
    t.run(&["ha", "promote", "--yes"]);
}

// ── Doctor and audit ──

fn doctor_screen(t: &mut Tui) {
    t.out
        .stdout("\n  Checking tools, config, PKI, registry, nodes, scheduling ...\n");
    let result = t.fetch(&["doctor"]);
    let has_checks = t
        .last_json
        .as_ref()
        .is_some_and(|j| get(j, "checks").is_some());
    if result.is_ok() || has_checks {
        let json = result.unwrap_or_else(|()| t.last_json.clone().unwrap_or(Value::Null));
        let content = fmt_doctor(&t.out, &json).join("\n") + "\n";
        t.page(&content);
    } else {
        t.fail("Doctor failed");
    }
}

fn audit_screen(t: &mut Tui) {
    match t.fetch(&["audit", "--tail", "200"]) {
        Ok(json) => {
            let content = fmt_audit(&t.out, &json).join("\n") + "\n";
            t.page(&content);
        }
        Err(()) => t.fail("Could not read the audit log"),
    }
}
