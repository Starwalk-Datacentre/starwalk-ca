//! One flag parser and help printer for every command, as lib/cli.sh:
//!
//! - flags are `--flag value` or `--flag=value`; a `bool` flag takes no value;
//! - `list` flags repeat; a required flag (`!` in Bash) must be given;
//! - positional arguments fill the variables named by `args`, in order, and are
//!   checked against the type of the flag that fills the same variable;
//! - the global flags `--json --dry-run --yes/-y --quiet/-q --no-color --help/-h`
//!   are accepted everywhere, except `--dry-run` where a command cannot honour it.
//!
//! The command table itself is spec_data.rs.

use std::collections::HashMap;
use std::fmt::Write as _;

use ca_core::out::{ColorMode, Out};
use ca_core::{exit, valid};

/// The type of a flag's value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kind {
    Str,
    Name,
    Host,
    User,
    Port,
    Int,
    Bool,
    List,
}

impl Kind {
    fn label(self) -> &'static str {
        match self {
            Kind::Str => "str",
            Kind::Name => "name",
            Kind::Host => "host",
            Kind::User => "user",
            Kind::Port => "port",
            Kind::Int => "int",
            Kind::Bool => "bool",
            Kind::List => "list",
        }
    }
}

/// One flag.
#[derive(Debug)]
pub(crate) struct OptSpec {
    pub flag: &'static str,
    pub kind: Kind,
    pub required: bool,
    pub var: &'static str,
    pub help: &'static str,
    pub default: &'static str,
}

/// One command: its words, description, supported globals, positionals, flags
/// and examples.
#[derive(Debug)]
pub(crate) struct CommandSpec {
    pub path: &'static str,
    pub desc: &'static str,
    pub globals: &'static str,
    pub args: &'static [&'static str],
    pub opts: &'static [OptSpec],
    pub examples: &'static [&'static str],
}

/// The command with these words, if there is one.
pub(crate) fn find(path: &str) -> Option<&'static CommandSpec> {
    crate::spec_data::COMMANDS.iter().find(|c| c.path == path)
}

/// Fill in what Bash computes at run time ({yyyymmdd}, {tpl:<kind>}, {template_dir}).
pub(crate) fn fill(text: &str, ctx: &crate::Ctx) -> String {
    let mut s = text.replace(
        "{yyyymmdd}",
        &ca_core::time::Utc::from_unix(ca_core::time::now()).ymd_compact(),
    );
    for kind in ["services", "profiles", "snippets"] {
        let key = format!("{{tpl:{kind}}}");
        if s.contains(&key) {
            s = s.replace(&key, &ctx.template_names(kind).join(" "));
        }
    }
    s.replace("{template_dir}", &ctx.paths.template_dir.to_string_lossy())
}

/// What a command was given. Values are kept by variable name, as Bash does.
#[derive(Debug, Default)]
pub(crate) struct Parsed {
    values: HashMap<&'static str, String>,
    lists: HashMap<&'static str, Vec<String>>,
    pub dry_run: bool,
    pub yes: bool,
}

impl Parsed {
    /// A scalar flag or positional, "" when not given and without a default.
    pub(crate) fn get(&self, var: &str) -> &str {
        self.values.get(var).map_or("", String::as_str)
    }
    /// A repeatable flag.
    pub(crate) fn list(&self, var: &str) -> &[String] {
        self.lists.get(var).map_or(&[], Vec::as_slice)
    }
}

/// Pad to a width in bytes, as Bash's `printf '%-34s'` does: a label with a
/// multi-byte character (`…`) is printed that much shorter.
fn pad_bytes(s: &str, width: usize) -> String {
    let mut out = s.to_owned();
    out.extend(std::iter::repeat_n(' ', width.saturating_sub(s.len())));
    out
}

/// Text for a machine: the placeholders the terminal help fills in at run time become fixed words,
/// so the same binary always prints the same document.
fn plain(text: &str) -> String {
    let mut s = text
        .replace("{yyyymmdd}", "YYYYMMDD")
        .replace("{template_dir}", "/etc/ca/templates");
    for kind in ["services", "profiles", "snippets"] {
        s = s.replace(
            &format!("{{tpl:{kind}}}"),
            &format!("ca template ls --kind {kind}"),
        );
    }
    s
}

/// `ca help --json`: every command with its words, description, arguments, flags and examples,
/// generated from the same table as `--help` and the shell completion, so it cannot drift from the
/// binary. Commands marked internal are left out.
pub(crate) fn commands_json(version: &str) -> ca_core::json::Value {
    use ca_core::json::{Value, json};
    let commands: Vec<Value> = crate::spec_data::COMMANDS
        .iter()
        .filter(|c| !c.desc.starts_with("(internal)"))
        .map(|c| {
            let (noun, verb) = c.path.split_once(' ').unwrap_or((c.path, ""));
            let flags: Vec<Value> = c
                .opts
                .iter()
                .map(|o| {
                    json!({
                        "flag": o.flag,
                        "type": o.kind.label(),
                        "required": o.required,
                        "default": if o.default.is_empty() { Value::Null } else { Value::from(o.default) },
                        "help": plain(o.help),
                    })
                })
                .collect();
            json!({
                "path": c.path,
                "noun": noun,
                "verb": verb,
                "description": plain(c.desc),
                "args": c.args.iter().map(|a| a.to_lowercase()).collect::<Vec<_>>(),
                "flags": flags,
                "globals": c.globals.split_whitespace().collect::<Vec<_>>(),
                "examples": c.examples.iter().map(|e| plain(e)).collect::<Vec<_>>(),
            })
        })
        .collect();
    json!({
        "schema": 1,
        "version": version,
        "global_flags": [
            {"flag": "--json", "help": "Machine-readable output on stdout"},
            {"flag": "--dry-run", "help": "Show what would change, change nothing"},
            {"flag": "--yes", "short": "-y", "help": "Do not ask for confirmation"},
            {"flag": "--quiet", "short": "-q", "help": "Only print warnings and errors"},
            {"flag": "--no-color", "help": "Disable colored output"},
            {"flag": "--help", "short": "-h", "help": "Show help"},
        ],
        "exit_codes": {
            "0": "ok",
            "1": "failed (renew: some targets failed)",
            "2": "renew: every target failed",
            "3": "precondition failed (config, CA key, lock, unknown target)",
            "64": "usage error",
        },
        "commands": commands,
    })
}

/// `ca <command> --help`
pub(crate) fn help(spec: &CommandSpec, ctx: &crate::Ctx) -> String {
    let mut h = format!("\nUsage:\n  ca {}", spec.path);
    for a in spec.args {
        let _ = write!(h, " [{}]", a.to_lowercase());
    }
    let _ = write!(h, " [flags]\n\n  {}\n\nFlags:\n", spec.desc);
    for o in spec.opts {
        let mut label = match o.kind {
            Kind::Bool => o.flag.to_owned(),
            Kind::List => format!("{} <list…>", o.flag),
            k => format!("{} <{}>", o.flag, k.label()),
        };
        if o.required {
            label.push_str("  (required)");
        }
        let _ = writeln!(h, "  {} {}", pad_bytes(&label, 34), o.help);
    }
    h.push_str("\nGlobal flags:\n");
    let g = format!(" {} ", spec.globals);
    let line = |h: &mut String, flag: &str, text: &str| {
        let _ = writeln!(h, "  {} {}", pad_bytes(flag, 34), text);
    };
    if g.contains(" json ") {
        line(&mut h, "--json", "Machine-readable output on stdout");
    }
    if g.contains(" dry-run ") {
        line(
            &mut h,
            "--dry-run",
            "Show what would change, change nothing",
        );
    }
    if g.contains(" yes ") {
        line(&mut h, "--yes, -y", "Do not ask for confirmation");
    }
    line(&mut h, "--quiet, -q", "Only print warnings and errors");
    line(&mut h, "--no-color", "Disable colored output");
    if !spec.examples.is_empty() {
        h.push_str("\nExamples:\n");
        for e in spec.examples {
            let _ = writeln!(h, "  {e}");
        }
    }
    h.push('\n');
    fill(&h, ctx)
}

/// How parsing ended without a result: help was printed, or a usage error.
#[derive(Debug)]
pub(crate) enum Stop {
    Exit(u8),
}

/// `Unexpected argument: x`, and, when the command has a required option that has no value yet,
/// the option it was probably meant for (`ca restore my.cabackup` wants `--input`).
fn unexpected(spec: &CommandSpec, p: &Parsed, arg: &str) -> String {
    let wanted = spec.opts.iter().find(|o| {
        o.required && o.kind != Kind::Bool && o.kind != Kind::List && p.get(o.var).is_empty()
    });
    match wanted {
        Some(o) => format!(
            "Unexpected argument: {arg} — did you mean: ca {} {} {arg}?",
            spec.path, o.flag
        ),
        None => format!("Unexpected argument: {arg}"),
    }
}

/// A usage error: the message and how to get help (`_cli_usage_error`).
pub(crate) fn usage_error(out: &Out, spec: &CommandSpec, msg: &str) -> Stop {
    out.err(msg);
    out.stderr(&format!("    Run: ca {} --help\n", spec.path));
    Stop::Exit(exit::USAGE)
}

fn check_type(
    out: &Out,
    spec: &CommandSpec,
    flag: &str,
    kind: Kind,
    val: &str,
) -> Result<(), Stop> {
    let bad = |what: &str| Err(usage_error(out, spec, &format!("{flag}: '{val}' {what}")));
    match kind {
        Kind::Name if !valid::name(val) => {
            bad("is not a valid name (letters, digits, '.', '_', '-')")
        }
        Kind::Host if !valid::host(val) => bad("is not a valid address or hostname"),
        Kind::User if !valid::user(val) => bad("is not a valid username"),
        Kind::Port if !valid::port(val) => bad("is not a port (1-65535)"),
        Kind::Int if !valid::int(val) => bad("is not a number"),
        _ => Ok(()),
    }
}

/// Parse a command's arguments (`cli_parse`). `--help` prints help and stops
/// with exit 0. On success the output settings in `ctx.out` reflect the
/// global flags.
pub(crate) fn parse(
    spec: &CommandSpec,
    args: &[String],
    ctx: &mut crate::Ctx,
) -> Result<Parsed, Stop> {
    let mut p = Parsed::default();
    for o in spec.opts {
        match o.kind {
            Kind::List => {
                p.lists.insert(o.var, Vec::new());
            }
            Kind::Bool => {
                let d = if o.default.is_empty() {
                    "false"
                } else {
                    o.default
                };
                p.values.insert(o.var, d.to_owned());
            }
            _ => {
                p.values.insert(o.var, o.default.to_owned());
            }
        }
    }
    let globals = format!(" {} ", spec.globals);
    let mut pos = 0usize;
    let mut i = 0usize;
    while let Some(arg) = args.get(i) {
        i += 1;
        match arg.as_str() {
            "--json" => {
                ctx.out.json = true;
                continue;
            }
            "--dry-run" => {
                if !globals.contains(" dry-run ") {
                    return Err(usage_error(
                        &ctx.out,
                        spec,
                        &format!("'ca {}' has no --dry-run — nothing was done", spec.path),
                    ));
                }
                p.dry_run = true;
                continue;
            }
            "--yes" | "-y" => {
                p.yes = true;
                continue;
            }
            "--quiet" | "-q" => {
                ctx.out.quiet = true;
                continue;
            }
            "--no-color" => {
                ctx.out.color = ColorMode::Never;
                continue;
            }
            "--help" | "-h" => {
                ctx.out.stdout(&help(spec, ctx));
                return Err(Stop::Exit(exit::OK));
            }
            "--" => {
                if let Some(extra) = args.get(i) {
                    return Err(usage_error(
                        &ctx.out,
                        spec,
                        &format!("Unexpected argument: {extra}"),
                    ));
                }
                break;
            }
            _ => {}
        }
        // `-o` is `--output` on the list commands (the one that picks wide or name; `ca backup`'s
        // `--output` is a file and has no short form)
        let owned;
        let arg = if arg == "-o" && spec.opts.iter().any(|o| o.var == "OUTPUT_MODE") {
            owned = "--output".to_owned();
            &owned
        } else {
            arg
        };
        if let Some(body) = arg.strip_prefix("--") {
            let (flag, inline) = match body.split_once('=') {
                Some((f, v)) => (format!("--{f}"), Some(v.to_owned())),
                None => (arg.clone(), None),
            };
            let Some(o) = spec.opts.iter().find(|o| o.flag == flag) else {
                return Err(usage_error(
                    &ctx.out,
                    spec,
                    &format!("Unknown flag: {flag}"),
                ));
            };
            if o.kind == Kind::Bool {
                if inline.is_some() {
                    return Err(usage_error(
                        &ctx.out,
                        spec,
                        &format!("{flag} takes no value"),
                    ));
                }
                p.values.insert(o.var, "true".into());
                continue;
            }
            let val = match inline {
                Some(v) => v,
                None => {
                    let Some(v) = args.get(i) else {
                        return Err(usage_error(
                            &ctx.out,
                            spec,
                            &format!("{flag} needs a value"),
                        ));
                    };
                    i += 1;
                    v.clone()
                }
            };
            check_type(&ctx.out, spec, &flag, o.kind, &val)?;
            if o.kind == Kind::List {
                p.lists.entry(o.var).or_default().push(val);
            } else {
                p.values.insert(o.var, val);
            }
        } else if arg.starts_with('-') && arg != "-" {
            return Err(usage_error(&ctx.out, spec, &format!("Unknown flag: {arg}")));
        } else {
            let Some(&var) = spec.args.get(pos) else {
                return Err(usage_error(&ctx.out, spec, &unexpected(spec, &p, arg)));
            };
            pos += 1;
            // a positional fills the same variable as its flag, and is checked like it
            let flag_of_var = spec.opts.iter().find(|o| o.var == var);
            if let Some(o) = flag_of_var {
                check_type(&ctx.out, spec, o.flag, o.kind, arg)?;
            }
            if flag_of_var.is_some_and(|o| o.kind == Kind::List) {
                // Bash's printf -v on an array sets its first element
                let l = p.lists.entry(var).or_default();
                match l.first_mut() {
                    Some(first) => first.clone_from(arg),
                    None => l.push(arg.clone()),
                }
            } else {
                p.values.insert(var, arg.clone());
            }
        }
    }
    for o in spec.opts.iter().filter(|o| o.required) {
        let missing = if o.kind == Kind::List {
            p.list(o.var).is_empty()
        } else {
            p.get(o.var).is_empty()
        };
        if missing {
            // what the value is (the option's own help), and that it can come first, when it can
            let mut msg = format!("{} is required — {}", o.flag, o.help);
            if spec.args.contains(&o.var) {
                msg.push_str(&format!(
                    " (or first: ca {} <{}> ...)",
                    spec.path,
                    o.flag.trim_start_matches('-')
                ));
            }
            return Err(usage_error(&ctx.out, spec, &msg));
        }
    }
    ctx.out.init_colors();
    Ok(p)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_command_in_the_table_is_well_formed() {
        let cmds = crate::spec_data::COMMANDS;
        assert!(cmds.len() >= 64);
        for c in cmds {
            assert!(!c.desc.is_empty(), "{} has no description", c.path);
            for o in c.opts {
                assert!(o.flag.starts_with("--"), "{}: {}", c.path, o.flag);
            }
            for a in c.args {
                // positionals fill a flag's variable or one of their own
                assert!(
                    a.chars().all(|ch| ch.is_ascii_uppercase() || ch == '_'),
                    "{}: {a}",
                    c.path
                );
            }
        }
    }

    // ── the parser, on a command made up for the purpose ──

    static OPTS: [OptSpec; 5] = [
        OptSpec {
            flag: "--name",
            kind: Kind::Name,
            required: true,
            var: "NAME",
            help: "Name",
            default: "",
        },
        OptSpec {
            flag: "--port",
            kind: Kind::Port,
            required: false,
            var: "PORT",
            help: "Port",
            default: "22",
        },
        OptSpec {
            flag: "--san",
            kind: Kind::List,
            required: false,
            var: "SANS",
            help: "SANs",
            default: "",
        },
        OptSpec {
            flag: "--force",
            kind: Kind::Bool,
            required: false,
            var: "FORCE",
            help: "Force",
            default: "false",
        },
        OptSpec {
            flag: "--note",
            kind: Kind::Str,
            required: false,
            var: "NOTE",
            help: "Free text",
            default: "",
        },
    ];
    static SPEC: CommandSpec = CommandSpec {
        path: "test cmd",
        desc: "A test command",
        globals: "json dry-run yes",
        args: &["NAME"],
        opts: &OPTS,
        examples: &[],
    };
    static NO_DRY_RUN: CommandSpec = CommandSpec {
        path: "test cmd",
        desc: "A test command",
        globals: "json yes",
        args: &["NAME"],
        opts: &OPTS,
        examples: &[],
    };

    fn ctx() -> crate::Ctx {
        crate::Ctx {
            out: Out::default(),
            paths: ca_core::paths::Paths::from_env(),
            opened: crate::gate::Opened::default(),
            child_env: Vec::new(),
            not_ported: false,
            audit: None,
            audit_detail: None,
        }
    }

    fn run(spec: &CommandSpec, args: &[&str]) -> Result<Parsed, u8> {
        let args: Vec<String> = args.iter().map(|a| (*a).to_owned()).collect();
        parse(spec, &args, &mut ctx()).map_err(|Stop::Exit(c)| c)
    }

    #[test]
    fn flags_defaults_and_flag_equals_value() {
        let p = run(&SPEC, &["--name", "web-01", "--port=2222", "--note", "a b"]).expect("parses");
        assert_eq!(p.get("NAME"), "web-01");
        assert_eq!(p.get("PORT"), "2222");
        assert_eq!(p.get("NOTE"), "a b");
        assert_eq!(p.get("FORCE"), "false");
        // a flag that is not given keeps its default
        assert_eq!(
            run(&SPEC, &["--name", "x"]).expect("parses").get("PORT"),
            "22"
        );
    }

    #[test]
    fn a_positional_fills_the_variable_of_its_flag() {
        let p = run(&SPEC, &["web-02", "--force"]).expect("parses");
        assert_eq!(p.get("NAME"), "web-02");
        assert_eq!(p.get("FORCE"), "true");
    }

    #[test]
    fn a_list_flag_collects_every_value() {
        let p = run(
            &SPEC,
            &[
                "--name",
                "x",
                "--san",
                "a.test",
                "--san",
                "10.0.0.1",
                "--san=b.test",
            ],
        )
        .expect("parses");
        assert_eq!(p.list("SANS"), ["a.test", "10.0.0.1", "b.test"]);
    }

    #[test]
    fn global_flags_are_recognised_anywhere() {
        let mut c = ctx();
        let args: Vec<String> = ["--dry-run", "--name", "x", "-y", "--quiet", "--json"]
            .iter()
            .map(|a| (*a).to_owned())
            .collect();
        let p = parse(&SPEC, &args, &mut c).expect("parses");
        assert!(p.dry_run && p.yes && c.out.quiet && c.out.json);
    }

    #[test]
    fn a_command_that_cannot_dry_run_refuses_the_flag() {
        assert_eq!(
            run(&NO_DRY_RUN, &["--name", "x", "--dry-run"]).err(),
            Some(exit::USAGE)
        );
        assert!(run(&SPEC, &["--name", "x", "--dry-run"]).is_ok());
    }

    #[test]
    fn a_bad_command_line_is_a_usage_error() {
        for args in [
            vec!["--port", "22"],               // --name is required
            vec!["--name", "x", "--nope"],      // unknown flag
            vec!["--name", "x", "-z"],          // unknown short flag
            vec!["--name"],                     // a flag without its value
            vec!["--name", "x", "--force=yes"], // a bool flag with a value
            vec!["a", "b"],                     // one positional too many
            vec!["--name", "x", "--", "extra"], // something after --
            vec!["--name", "x", "--port", "0"], // not a port
            vec!["--name", "x", "--port", "70000"],
            vec!["--name", "x", "--port", "22; id"],
            vec!["--name", "a;b"], // not a name: shell syntax in it
            vec!["--name", "$(id)"],
            vec!["--name", "`id`"],
            vec!["--name", "-x"],
            vec!["--name", "a b"],
            vec!["--name", "a/b"],
        ] {
            assert_eq!(
                run(&SPEC, &args).err(),
                Some(exit::USAGE),
                "{args:?} was accepted"
            );
        }
    }

    #[test]
    fn the_command_list_is_complete_deterministic_and_has_no_placeholders() {
        let doc = commands_json("9.9.9");
        let text = ca_core::json::pretty(&doc);
        assert!(
            !text.contains("{tpl:")
                && !text.contains("{yyyymmdd}")
                && !text.contains("{template_dir}"),
            "{text}"
        );
        assert!(!text.contains("(internal)"));
        let n = doc
            .get("commands")
            .and_then(ca_core::json::Value::as_array)
            .map_or(0, Vec::len);
        let internal = crate::spec_data::COMMANDS
            .iter()
            .filter(|c| c.desc.starts_with("(internal)"))
            .count();
        assert_eq!(n, crate::spec_data::COMMANDS.len() - internal);
        assert_eq!(text, ca_core::json::pretty(&commands_json("9.9.9")));
    }

    #[test]
    fn help_lists_the_flags_and_exits_zero() {
        assert_eq!(run(&SPEC, &["--help"]).err(), Some(exit::OK));
        assert_eq!(run(&SPEC, &["-h"]).err(), Some(exit::OK));
        let text = help(&SPEC, &ctx());
        for want in [
            "--name",
            "--port",
            "--san",
            "--force",
            "--dry-run",
            "(required)",
        ] {
            assert!(text.contains(want), "{want} is not in:\n{text}");
        }
    }

    #[test]
    fn byte_padding_matches_bash_printf() {
        assert_eq!(pad_bytes("--san <list…>", 34).len(), 34);
        assert_eq!(pad_bytes("--san <list…>", 34).chars().count(), 32);
        assert_eq!(pad_bytes(&"x".repeat(40), 34).len(), 40);
    }
}
