//! `ca` — the StarWalk CA command line (Rust implementation, in development).
//!
//! Dispatch follows the Bash `ca` script: `ca <noun> <verb> [args] [flags]`,
//! or a top-level command. Commands move over phase by phase
//! (docs/rust/contract.md); until one exists here, it parses its flags (so
//! `--help` and usage errors already match) and then says so.

mod bundle;
mod cmd;
mod completion;
mod gate;
mod http;
mod notifier;
mod remote;
mod renew;
mod spec;
#[rustfmt::skip] // the command table: one entry per command, flags and help text
mod spec_data;

use std::process::ExitCode;

use ca_core::out::Out;
use ca_core::paths::Paths;
use ca_core::{VERSION, exit};

/// Everything a command run shares.
#[derive(Debug)]
pub(crate) struct Ctx {
    pub out: Out,
    pub paths: Paths,
    /// files root opened before dropping privileges (`--pass-file`)
    pub opened: gate::Opened,
    /// environment for programs this run starts (`HOME` etc. after the drop)
    pub child_env: Vec<(String, String)>,
    /// the command is not in the Rust build yet: nothing happened, nothing is audited
    pub not_ported: bool,
    /// a command's own say on the audit log (`ca renew` records only runs
    /// that got the renew lock, and not timer ticks with nothing to do)
    pub audit: Option<bool>,
}

impl Ctx {
    /// Template names of one kind: shipped ones and local overrides, sorted
    /// and unique (`tpl_names`).
    pub(crate) fn template_names(&self, kind: &str) -> Vec<String> {
        ca_core::templates::Templates::new(&self.paths).names(kind)
    }
}

const NOUNS: &[&str] = &[
    "node", "service", "cert", "route", "template", "profile", "pki", "trust", "notify", "ha",
];
const TOPS: &[&str] = &[
    "renew",
    "status",
    "list",
    "doctor",
    "audit",
    "metrics",
    "tui",
    "init",
    "migrate",
    "backup",
    "restore",
    "upgrade",
    "update",
    "uninstall",
    "completion",
];

fn overview() -> String {
    spec_data::OVERVIEW.replace("{version}", VERSION)
}

fn noun_usage(noun: &str, ctx: &Ctx) -> String {
    spec_data::NOUN_USAGE
        .iter()
        .find(|(n, _)| *n == noun)
        .map_or_else(String::new, |(_, text)| spec::fill(text, ctx))
}

fn main() -> ExitCode {
    gate::harden_process();
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut ctx = Ctx {
        out: Out::default(),
        paths: Paths::from_env(),
        opened: gate::Opened::default(),
        child_env: Vec::new(),
        not_ported: false,
        audit: None,
    };
    let code = run(&mut ctx, &args);
    ca_core::secret::forget();
    ExitCode::from(code)
}

fn run(ctx: &mut Ctx, args: &[String]) -> u8 {
    let Some(cmd) = args.first() else {
        ctx.out.stdout(&overview());
        return exit::OK;
    };
    // hidden: the names the shell completion offers (`ca __names node|route|cert|profile`)
    if cmd == "__names" {
        return completion::names(args.get(1).map_or("", String::as_str));
    }
    if let Err(code) = gate::gate(ctx, args) {
        return code;
    }
    if let Some(code) = ha_guard(ctx, args) {
        return code;
    }
    // commands that can change something are recorded with their exit code
    let audit = ca_core::audit::wanted(args) && cmd != "renew";
    let code = dispatch(ctx, cmd, args);
    if ctx.audit.unwrap_or(audit) && !ctx.not_ported {
        ca_core::audit::log(&ctx.paths, &ctx.out, code, args, None);
    }
    // a primary hands every change to its standby right away (the timer is
    // only the safety net); renew (excluded from `audit`) does this itself,
    // on every run, from its own housekeeping
    if audit && code == exit::OK && !ctx.not_ported {
        cmd::ha_push_after_change(ctx);
    }
    code
}

/// `ha_guard`: a standby (or fenced) control plane changes nothing.
fn ha_guard(ctx: &Ctx, args: &[String]) -> Option<u8> {
    if std::env::var_os("CA_HA_BYPASS").is_some_and(|v| !v.is_empty()) {
        return None;
    }
    let role = ca_core::ha::role(&ctx.paths);
    if role != "standby" && role != "fenced" {
        return None;
    }
    let cmd = args.first().map_or("", String::as_str);
    let verb = args.get(1).map_or("", String::as_str);
    const READ_VERBS: &[&str] = &[
        "ls", "show", "list", "status", "doctor", "audit", "metrics", "snippet", "inspect", "help",
        "version",
    ];
    match cmd {
        "node" | "service" | "cert" | "route" | "trust" | "pki" | "profile" => {
            if verb.is_empty()
                || (READ_VERBS.contains(&verb) && !args.iter().any(|a| a == "--install"))
            {
                return None;
            }
        }
        "renew" => {
            if args
                .iter()
                .any(|a| matches!(a.as_str(), "--dry-run" | "--help" | "-h"))
            {
                return None;
            }
            if role == "standby" && args.iter().any(|a| a == "--due") {
                ctx.out.say("Standby control plane: renewals are the primary's job (promote with: ca ha promote)");
                return Some(exit::OK);
            }
        }
        _ => return None,
    }
    let f = ca_core::registry::ha_refuse(&ctx.paths, &role);
    ctx.out.err(&f.msg);
    Some(f.code)
}

fn dispatch(ctx: &mut Ctx, cmd: &str, args: &[String]) -> u8 {
    let rest = args.get(1..).unwrap_or(&[]);
    let removed = |old: &str, new: &str| format!("'ca {old}' was removed in 1.0 — use '{new}'");
    match cmd {
        c if NOUNS.contains(&c) => run_noun(ctx, c, rest),
        c if TOPS.contains(&c) => run_command(ctx, c, rest),
        "version" | "--version" | "-v" => {
            ctx.out.stdout(&format!("ca v{VERSION}\n"));
            exit::OK
        }
        "add-node" => usage(ctx, &removed("add-node", "ca node add")),
        "remove" => usage(ctx, &removed("remove", "ca node rm")),
        "add-service" => usage(ctx, &removed("add-service", "ca service add")),
        "add-domain" | "domain" => usage(
            ctx,
            &format!(
                "'ca {cmd}' was removed in 1.0 — a domain is a server cert: 'ca cert add <domain> --type server --san <domain>'"
            ),
        ),
        "add-cert" => usage(ctx, &removed("add-cert", "ca cert add")),
        "add-route" => usage(ctx, &removed("add-route", "ca route add")),
        "help" | "--help" | "-h" => {
            ctx.out.stdout(&overview());
            exit::OK
        }
        other => {
            ctx.out.err(&format!("Unknown command: {other}"));
            ctx.out.stderr("    Run 'ca help' for usage\n");
            exit::USAGE
        }
    }
}

fn usage(ctx: &Ctx, msg: &str) -> u8 {
    ctx.out.err(msg);
    exit::USAGE
}

fn run_noun(ctx: &mut Ctx, noun: &str, rest: &[String]) -> u8 {
    let verb = rest.first().map_or("", String::as_str);
    let verb = match verb {
        "" | "help" | "--help" | "-h" => {
            ctx.out.stdout(&noun_usage(noun, ctx));
            return exit::OK;
        }
        "remove" | "delete" => "rm",
        "list" => "ls",
        "inspect" => "show",
        v => v,
    };
    let rest = rest.get(1..).unwrap_or(&[]);
    // commands of three words choose their last word themselves
    match (noun, verb) {
        ("route", "member") => {
            const U: &str =
                "Usage: ca route member add|rm <route> --outreach <node> | --app <node[:ip]>";
            return match rest.first().map(String::as_str) {
                Some(a @ ("add" | "rm")) => run_command(
                    ctx,
                    &format!("route member {a}"),
                    rest.get(1..).unwrap_or(&[]),
                ),
                None | Some("-h" | "--help" | "") => {
                    ctx.out.stdout(&format!("{U}\n"));
                    exit::OK
                }
                Some(_) => usage(ctx, U),
            };
        }
        ("pki", "root") => {
            return match rest.first().map(String::as_str) {
                Some("export") => run_command(ctx, "pki root export", rest.get(1..).unwrap_or(&[])),
                Some("-h" | "--help") => {
                    ctx.out.stdout(
                        "Usage: ca pki root export --output <file> [--remove]   (run 'ca pki root export --help' for flags)\n",
                    );
                    exit::OK
                }
                _ => usage(ctx, "Usage: ca pki root export --output <file> [--remove]"),
            };
        }
        ("ha", "standby") => {
            return match rest.first().map(String::as_str) {
                Some(a @ ("add" | "rm")) => run_command(
                    ctx,
                    &format!("ha standby {a}"),
                    rest.get(1..).unwrap_or(&[]),
                ),
                None | Some("-h" | "--help" | "") => {
                    ctx.out.stdout(&noun_usage("ha", ctx));
                    exit::OK
                }
                Some(_) => usage(ctx, "Usage: ca ha standby add|rm"),
            };
        }
        // the standby's forced command: SSH_ORIGINAL_COMMAND, not argv — no
        // spec entry, no flag parsing, nothing that could be mistaken for one
        ("ha", "recv") => return cmd::ha_recv(ctx),
        _ => {}
    }
    let path = format!("{noun} {verb}");
    if spec::find(&path).is_none() {
        // (hidden 1.2.x verbs such as `ha recv` are not here yet)
        if let Some(code) = fallback() {
            ctx.not_ported = true;
            return code;
        }
        ctx.out.err(&format!("Unknown command: ca {noun} {verb}"));
        ctx.out.stderr(&noun_usage(noun, ctx));
        return exit::USAGE;
    }
    run_command(ctx, &path, rest)
}

/// Parse a command's flags, then run it.
fn run_command(ctx: &mut Ctx, path: &str, rest: &[String]) -> u8 {
    let Some(spec) = spec::find(path) else {
        ctx.out.err(&format!("Unknown command: {path}"));
        return exit::USAGE;
    };
    let parsed = match spec::parse(spec, rest, ctx) {
        Ok(p) => p,
        Err(spec::Stop::Exit(code)) => return code,
    };
    // a schema-1 registry is upgraded by the first command that loads it
    ca_core::upgrade::set_context(&ctx.out, parsed.dry_run);
    if path == "completion" {
        return completion(ctx, spec, &parsed);
    }
    if let Some(code) = cmd::run(ctx, path, spec, &parsed) {
        return code;
    }
    ctx.not_ported = true;
    if let Some(code) = fallback() {
        return code;
    }
    let f = cmd::not_ported(path);
    ctx.out.err(&f.msg);
    exit::USAGE
}

/// Test builds only: `CA_FALLBACK=<Bash ca>` runs a command that is not
/// ported yet with the Bash ca (nothing has happened yet when that is known),
/// so the 1.2.x suites can drive this ca as a whole. Release builds have none.
#[cfg(feature = "test-backend")]
pub(crate) fn fallback() -> Option<u8> {
    let bash = std::env::var_os("CA_FALLBACK").filter(|v| !v.is_empty())?;
    let st = std::process::Command::new(bash)
        .args(std::env::args_os().skip(1))
        .status()
        .ok()?;
    Some(st.code().map_or(1, |c| u8::try_from(c).unwrap_or(1)))
}

#[cfg(not(feature = "test-backend"))]
pub(crate) fn fallback() -> Option<u8> {
    None
}

/// `ca completion bash|zsh`
fn completion(ctx: &Ctx, spec: &spec::CommandSpec, p: &spec::Parsed) -> u8 {
    match p.get("SHELL_NAME") {
        "bash" => ctx.out.stdout(&completion::bash()),
        "zsh" => ctx.out.stdout(&completion::zsh()),
        "" => {
            let spec::Stop::Exit(code) =
                spec::usage_error(&ctx.out, spec, "Say which shell: bash or zsh");
            return code;
        }
        other => {
            let spec::Stop::Exit(code) = spec::usage_error(
                &ctx.out,
                spec,
                &format!("No completion script for '{other}' (bash and zsh are provided)"),
            );
            return code;
        }
    }
    exit::OK
}
