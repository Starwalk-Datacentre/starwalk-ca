//! `ca link`: pair this CA with a platform that shows it, and send it signed snapshots.
//!
//! Two accounts share the work, and neither can do the other's part. `ca` holds the state of the CA and
//! the key that signs a snapshot, and makes no connection. `ca-link`, a program and an account of its
//! own, has the connection and the link key, and can read nothing of the CA but the files that are to
//! be sent. They meet in one folder ([`ca_link::folder`]), outside the data of the CA: a backup does
//! not hold it and a standby does not get it.
//!
//! `add`, `send` and `rm` begin as root, because only root can start a program as another account.
//! They do that first, and are `ca` for the rest.
//!
//! The timer needs no root: ca-export.service makes what is due as `ca` (`ca link run`), and after it
//! ca-link.service sends what waits as `ca-link` (`ca-link run`).

use std::io::{BufRead as _, BufReader, IsTerminal as _, Read as _, Write as _};
use std::os::unix::fs::PermissionsExt as _;
use std::os::unix::process::CommandExt as _;
use std::path::Path;
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::time::Duration;

use ca_core::json::{Value, json};
use ca_core::paths::{Layout, Paths};
use ca_core::store::{self, Lock};
use ca_core::time::{Utc, now, parse_iso};
use ca_core::{Fail, exit};
use ca_link::folder::{Folder, Paired, Problem, Sent, is_id};
use ca_link::pair::{self, Document};
use ca_link::string::PairString;
use ca_link::tls::PublicKey;
use ca_pki::sshsig;

use super::export::Shows;
use super::snapshot::{self, Run, When};
use super::{confirm, die, flag, print_json, usage};
use crate::spec::{CommandSpec, Parsed};
use crate::{Ctx, gate};

/// The program and the account that have the network.
pub(super) const ACCOUNT: &str = "ca-link";

/// What sends by itself.
pub(super) const TIMER: &str = "ca-link.timer";
const SERVICES: [&str; 2] = ["ca-link.service", "ca-export.service"];

/// Is this an installation with accounts of its own? In a single directory (a container, a test)
/// everything belongs to whoever runs `ca`.
fn accounts(paths: &Paths) -> bool {
    paths.layout == Layout::Fhs
}

pub(super) fn folder(paths: &Paths) -> Folder {
    Folder::new(if accounts(paths) {
        paths.data_dir.with_file_name(ACCOUNT) // /var/lib/ca-link, beside /var/lib/ca
    } else {
        paths.data_dir.join("link")
    })
}

fn cannot(what: &Path, e: &std::io::Error) -> Fail {
    die(exit::FAIL, format!("{}: {e}", what.display()))
}

/// Text from the other account or from the network, as it can be shown on a terminal.
fn tidy(s: &str) -> String {
    s.chars()
        .take(300)
        .map(|c| if matches!(c, ' '..='~') { c } else { '?' })
        .collect()
}

// ── The other account ───────────────────────────────────────────────────────

/// Make the folder: `out` for `ca` to write in, `state` for `ca-link`. What is made in either belongs
/// to the group of the other one, which can read it. That is what the setgid bit is for.
fn make_folder(paths: &Paths, f: &Folder) -> Result<(), Fail> {
    let ids = if accounts(paths) {
        let of = |user: &str| {
            gate::user_group_ids(user).ok_or_else(|| {
                die(
                    exit::PRECOND,
                    format!(
                        "System user '{user}' is missing. Install this release again: its installer makes it"
                    ),
                )
            })
        };
        Some((of(&paths.ca_user)?, of(ACCOUNT)?))
    } else {
        None
    };
    for d in [f.root().to_path_buf(), f.out(), f.state()] {
        match std::fs::create_dir(&d) {
            Err(e) if e.kind() != std::io::ErrorKind::AlreadyExists => return Err(cannot(&d, &e)),
            _ => {}
        }
        let (owner, mode) = match ids {
            None => (None, 0o700),
            Some((ca, link)) if d == f.out() => (Some((ca.0, link.1)), 0o2750),
            Some((ca, link)) if d == f.state() => (Some((link.0, ca.1)), 0o2750),
            Some(_) => (Some((0, 0)), 0o755),
        };
        if let Some((uid, gid)) = owner {
            store::chown_ids(&d, uid, gid);
        }
        std::fs::set_permissions(&d, std::fs::Permissions::from_mode(mode))
            .map_err(|e| cannot(&d, &e))?;
    }
    Ok(())
}

/// One `add`, `send` or `rm` at a time.
fn lock(f: &Folder) -> Result<Lock, Fail> {
    let p = f.root().join("lock");
    let l = Lock::acquire(&p, Duration::from_secs(5))
        .map_err(|_| die(exit::FAIL, "Another ca link command is running"))?;
    let _ = std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600));
    Ok(l)
}

/// `ca-link` at work, and the two pipes to it.
struct Sender {
    child: Child,
    to: Option<ChildStdin>,
    from: BufReader<ChildStdout>,
}

impl Sender {
    fn start(paths: &Paths, f: &Folder, verb: &str) -> Result<Self, Fail> {
        // the one that was installed with this `ca`; no variable can name another
        let exe = std::env::current_exe()
            .and_then(std::fs::canonicalize)
            .map(|p| p.with_file_name(ACCOUNT))
            .map_err(|e| die(exit::FAIL, format!("Cannot find {ACCOUNT}: {e}")))?;
        let mut cmd = Command::new(&exe);
        cmd.arg(verb)
            .arg(f.root())
            .env_clear()
            .current_dir("/")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            // Ctrl-C ends `ca`; this one sees that and puts its things in order
            .process_group(0);
        if accounts(paths) {
            let (uid, gid) = gate::user_group_ids(ACCOUNT)
                .ok_or_else(|| die(exit::PRECOND, format!("System user '{ACCOUNT}' is missing")))?;
            cmd.uid(uid).gid(gid); // and in no other group
        }
        let mut child = cmd.spawn().map_err(|e| {
            die(
                exit::PRECOND,
                format!("Cannot start {}: {e}", exe.display()),
            )
        })?;
        match (child.stdin.take(), child.stdout.take()) {
            (Some(to), Some(from)) => Ok(Self {
                child,
                to: Some(to),
                from: BufReader::new(from),
            }),
            _ => Err(die(exit::FAIL, format!("No pipes to {ACCOUNT}"))),
        }
    }

    fn tell(&mut self, parts: &[&[u8]]) -> Result<(), Fail> {
        let gone = |e: std::io::Error| die(exit::FAIL, format!("{ACCOUNT} stopped: {e}"));
        let Some(to) = &mut self.to else {
            return Err(die(exit::FAIL, format!("{ACCOUNT} stopped")));
        };
        for p in parts {
            to.write_all(p).map_err(gone)?;
        }
        to.flush().map_err(gone)
    }

    fn line(&mut self) -> Result<String, Fail> {
        let mut s = String::new();
        let n = (&mut self.from).take(2000).read_line(&mut s);
        match (n, s.strip_suffix('\n')) {
            (Ok(_), Some(l)) => Ok(l.to_owned()),
            _ => Err(die(exit::FAIL, format!("{ACCOUNT} stopped without a word"))),
        }
    }

    /// Say that nothing more comes, and wait until it has ended.
    fn end(mut self) {
        self.to = None;
        let _ = self.child.wait();
    }
}

// ── add ─────────────────────────────────────────────────────────────────────

/// The pairing string, from the terminal or from a pipe. It is no argument: those are in `ps` and in
/// the history of the shell.
fn ask_string(ctx: &Ctx) -> Result<PairString, Fail> {
    if std::io::stdin().is_terminal() {
        ctx.out
            .stderr("  Pairing string, as the platform shows it: ");
    }
    let mut s = zeroize::Zeroizing::new(String::new());
    let _ = std::io::stdin().lock().take(1000).read_line(&mut s);
    PairString::parse(s.trim()).ok_or_else(|| {
        die(
            exit::USAGE,
            "That is no pairing string. The platform makes it, and it begins with swlink1:",
        )
    })
}

/// What the platform is shown: said with a flag, or asked at the terminal.
fn ask_shows(ctx: &Ctx, spec: &CommandSpec, p: &Parsed) -> Result<Shows, Fail> {
    match (flag(p, "OWN"), flag(p, "ALL")) {
        (true, true) => Err(usage(ctx, spec, "--own and --all do not go together")),
        (true, false) => Ok(Shows::Own),
        (false, true) => Ok(Shows::All),
        (false, false) if std::io::stdin().is_terminal() => {
            ctx.out.stderr(
                "  What may the platform see?\n    own  the CA alone: its certificates, health and revocation lists\n    all  every node, route and certificate too, with addresses, and the ledger\n",
            );
            loop {
                ctx.out.stderr("  own or all [own]: ");
                let mut s = String::new();
                if !matches!(std::io::stdin().lock().read_line(&mut s), Ok(n) if n > 0) {
                    return Err(die(exit::USAGE, "Nothing was answered"));
                }
                match s.trim() {
                    "" | "own" => return Ok(Shows::Own),
                    "all" => return Ok(Shows::All),
                    _ => {}
                }
            }
        }
        _ => Err(usage(
            ctx,
            spec,
            "Say what the platform is shown: --own or --all",
        )),
    }
}

/// The paired platforms, as (reader id, pairing), by name. One that cannot be read is named, and does
/// not stand in the way of the others.
fn links(ctx: &Ctx, f: &Folder) -> Result<Vec<(String, Paired)>, Fail> {
    let mut l = Vec::new();
    for id in f.links().map_err(|e| cannot(&f.out(), &e))? {
        match Paired::load(f, &id) {
            Ok(p) => l.push((id, p)),
            Err(e) => ctx.out.warn(&format!(
                "A link cannot be read, and nothing is sent over it ({e}). Remove it: sudo ca link rm {id}"
            )),
        }
    }
    l.sort_by(|a, b| a.1.name.cmp(&b.1.name));
    Ok(l)
}

fn is_root() -> bool {
    rustix::process::geteuid().is_root()
}

/// Does a timer of systemd send here?
pub(super) fn timer_here(paths: &Paths) -> bool {
    accounts(paths) && super::init::has_systemd()
}

fn systemctl(args: &[&str]) -> bool {
    Command::new("systemctl")
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

/// Set for the process that pairs, when root waits for it.
const INNER: &str = "CA_LINK_ADD";

/// Pairing ends as `ca`, and only root can turn on the timer. So root pairs in a second process, and
/// turns the timer on when that has gone well.
fn add_and_turn_on(ctx: &mut Ctx) -> Result<u8, Fail> {
    ctx.audit = Some(false); // the other process writes it down
    let code = std::env::current_exe()
        .and_then(|exe| {
            Command::new(exe)
                .args(std::env::args_os().skip(1))
                .env(INNER, "1")
                .status()
        })
        .map_err(|e| die(exit::FAIL, format!("Cannot start ca again: {e}")))?
        .code()
        .and_then(|c| u8::try_from(c).ok())
        .unwrap_or(exit::FAIL);
    if code != exit::OK {
        return Ok(code);
    }
    let on = super::ha::enable_timer(TIMER);
    if ctx.out.json {
        return Ok(exit::OK);
    }
    if on {
        ctx.out.say(
            "    After the yes it gets a snapshot within five minutes, then after each change and at least once an hour",
        );
    } else {
        ctx.out.warn(&format!(
            "Nothing is sent by itself: {TIMER} could not be turned on. Run: sudo systemctl enable --now {TIMER}"
        ));
    }
    Ok(exit::OK)
}

/// `ca link add <name> [--own|--all]`
pub(super) fn add(ctx: &mut Ctx, spec: &CommandSpec, p: &Parsed) -> Result<u8, Fail> {
    let name = p.get("NAME").to_owned();
    let paths = ctx.paths.clone();
    let inner = std::env::var_os(INNER).is_some();
    if !inner && is_root() && timer_here(&paths) {
        return add_and_turn_on(ctx);
    }
    ca_core::registry::require(&paths)?;
    if paths.layout == Layout::Legacy {
        return Err(die(
            exit::PRECOND,
            "This CA is still in the old layout. Move it first: sudo ca migrate --layout",
        ));
    }
    let conf = ca_core::conf::Config::load(&paths, &|w| ctx.out.warn(w))?;
    let f = folder(&paths);
    if links(ctx, &f)?.iter().any(|(_, l)| l.name == name) {
        return Err(die(
            exit::PRECOND,
            format!("{name} is paired already. To pair again: sudo ca link rm {name}, then this"),
        ));
    }
    let string = ask_string(ctx)?;
    let shows = ask_shows(ctx, spec, p)?;

    make_folder(&paths, &f)?;
    let _lock = lock(&f)?;
    f.sweep().map_err(|e| cannot(f.root(), &e))?;
    let mut sender = Sender::start(&paths, &f, "pair")?;
    gate::become_ca(ctx).map_err(Fail::quiet)?;
    // the other account reads through the group, whatever the umask of root's shell is
    rustix::process::umask(rustix::fs::Mode::from_raw_mode(0o027));

    let mut run = Run::start(&paths)?;
    let reader = run.new_link(&name, shows)?;
    let id = reader.id.clone();
    let done = std::fs::create_dir(f.outbox(&id))
        .map_err(|e| cannot(&f.out(), &e))
        .and_then(|()| {
            let platform_key = introduce(&mut sender, &paths, &run, &string, &id, shows, conf.get("CA_NAME"))?;
            run.keep(&paths, reader)?;
            Paired {
                name: name.clone(),
                host: string.host.clone(),
                port: string.port,
                platform_key,
                shows: match shows {
                    Shows::Own => pair::Shows::Own,
                    Shows::All => pair::Shows::All,
                },
                paired_at: Utc::from_unix(now()).iso(),
            }
            .save(&f, &id)
            .map_err(|e| {
                die(
                    exit::FAIL,
                    format!("The platform took the pairing, and this host could not keep it: {e}. Answer no on the platform, and begin again with a new string"),
                )
            })
        });
    if done.is_err() {
        let _ = std::fs::remove_dir_all(f.outbox(&id));
        let _ = run.forget(&paths, &id);
    }
    sender.end();
    done?;

    if ctx.out.json {
        print_json(
            ctx,
            &json!({
                "ok": true, "name": name, "platform": format!("{}:{}", string.host, string.port),
                "reader": id, "shows": shows.word(), "key": run.print,
            }),
        );
        return Ok(exit::OK);
    }
    let o = &ctx.out;
    o.ok(&format!(
        "{} has the pairing, and waits for a yes there",
        string.host
    ));
    o.say("    Compare the fingerprint it shows with this one. Say yes only if they are the same:");
    o.say("");
    o.say(&format!("      {}", run.print));
    o.say("");
    o.say(match shows {
        Shows::Own => {
            "    It is shown the CA alone: no nodes, routes or certificates. It can tell roughly how many certificates were signed"
        }
        Shows::All => "    It is shown every node, route and certificate, with addresses, and the ledger",
    });
    if !inner {
        o.say(&format!("    After the yes: sudo ca link send {name}"));
        o.say("    To send by itself, let ca link run start every five minutes. The container does that already");
    }
    Ok(exit::OK)
}

/// Show this CA to the platform. Returns the platform's key when it has taken the pairing.
fn introduce(
    s: &mut Sender,
    paths: &Paths,
    run: &Run,
    string: &PairString,
    id: &str,
    shows: Shows,
    ca_name: &str,
) -> Result<PublicKey, Fail> {
    let hash = ca_link::hex(&string.key_hash);
    s.tell(&[format!("{} {} {hash} {id}\n", string.host, string.port).as_bytes()])?;
    let first = s.line()?;
    if let Some(why) = first.strip_prefix("failed connect ") {
        return Err(die(
            exit::FAIL,
            format!(
                "Not paired: {}. Nothing was sent, so the string can be used again until its time is over",
                tidy(why)
            ),
        ));
    }
    let key = |l: &str, k: &str| {
        l.strip_prefix(k)
            .and_then(PublicKey::from_openssh)
            .ok_or_else(|| die(exit::FAIL, format!("Not paired: {}", tidy(l))))
    };
    let link_key = key(&first, "link ")?;
    let platform_key = key(&s.line()?, "platform ")?;
    if platform_key.hash() != string.key_hash {
        return Err(die(
            exit::FAIL,
            "Not paired: that is not the key in the string",
        ));
    }

    let held =
        ca_pki::ledger::held(paths).map_err(|e| die(exit::FAIL, format!("The ledger: {e}")))?;
    let ca = snapshot::ca_id(paths, &held)?;
    let export = sshsig::PublicKey::of(&run.key)
        .map_err(|e| die(exit::FAIL, format!("The export key: {e}")))?;
    let text = zeroize::Zeroizing::new(
        Document {
            secret: &string.secret,
            ca: &ca,
            ca_name,
            export_key: &export.to_string(),
            link_key: &link_key,
            platform_key: &platform_key,
            reader: id,
            shows: match shows {
                Shows::Own => pair::Shows::Own,
                Shows::All => pair::Shows::All,
            },
        }
        .text(),
    );
    let sig = sshsig::sign(&run.key, text.as_bytes(), pair::FORMAT)
        .map_err(|e| die(exit::FAIL, format!("Cannot sign: {e}")))?;
    s.tell(&[
        format!("{} {}\n", sig.len(), text.len()).as_bytes(),
        sig.as_bytes(),
        text.as_bytes(),
    ])?;
    let answer = s.line()?;
    if answer == "answer 202" {
        return Ok(platform_key);
    }
    let why = match answer.strip_prefix("answer ") {
        Some("403") => {
            "the platform does not take this string. It is wrong, was used before, or is older than 15 minutes. Make a new one there".to_owned()
        }
        Some("429") => "the platform had too many tries. Wait a minute, then use a new string".to_owned(),
        Some("503") => "the platform is not ready. Try again with a new string".to_owned(),
        Some(n) => format!(
            "the platform answered {}. Its release may not fit this one (v{})",
            tidy(n),
            crate::VERSION
        ),
        // it may have the pairing, and this host cannot know
        None => format!(
            "{}. Whether the platform took the string is not known. Nothing is kept here: answer no if it asks, and make a new string",
            tidy(answer.strip_prefix("failed closed ").unwrap_or(&answer))
        ),
    };
    Err(die(exit::FAIL, format!("Not paired: {why}")))
}

// ── send ────────────────────────────────────────────────────────────────────

/// What a person is told about a problem, and what to do.
fn told(name: &str, p: &Problem) -> (String, String) {
    let again = format!("To pair again: sudo ca link rm {name}, then sudo ca link add {name}");
    match p {
        Problem::Connect(why) => (
            tidy(why),
            "Nothing is lost: it is sent with the next try".into(),
        ),
        Problem::Closed(why) => (
            tidy(why),
            format!("The platform may not know this CA any more. Look at its page. {again}"),
        ),
        Problem::Answer(409) => (
            "the platform still waits for a yes to this pairing".into(),
            "Compare the fingerprint there with: sudo ca export key".into(),
        ),
        Problem::Answer(403) => (
            "the platform has stopped taking snapshots of this CA".into(),
            format!("Its page says why. {again}"),
        ),
        Problem::Answer(n @ (429 | 500..)) => (
            format!("the platform cannot take a snapshot now ({n})"),
            "Nothing is lost: it is sent with the next try".into(),
        ),
        Problem::Answer(n) => (
            format!("the platform does not take this file ({n})"),
            "Its release may not fit this one. Nothing more goes there before that is settled"
                .into(),
        ),
    }
}

/// `ca link send [<name>]`
pub(super) fn send(ctx: &mut Ctx, p: &Parsed) -> Result<u8, Fail> {
    let name = p.get("NAME").to_owned();
    let paths = ctx.paths.clone();
    ca_core::registry::require(&paths)?;
    let f = folder(&paths);
    let mut list = links(ctx, &f)?;
    if !name.is_empty() {
        list.retain(|(_, l)| l.name == name);
    }
    if list.is_empty() {
        return Err(none(&name));
    }
    let _lock = lock(&f)?;
    let mut sender = Sender::start(&paths, &f, "send")?;
    gate::become_ca(ctx).map_err(Fail::quiet)?;

    let mut all = Vec::new();
    let mut code = exit::OK;
    for (id, link) in &list {
        let (sent, error) = match send_one(ctx, &f, &mut sender, id, When::Now) {
            Ok(s) => (Some(s), None),
            Err(e) => (None, Some(e.msg)),
        };
        let bad = error.is_some() || sent.as_ref().is_some_and(|s| s.problem.is_some());
        if bad {
            code = exit::FAIL;
        }
        if ctx.out.json {
            all.push(match (&sent, &error) {
                (Some(_), _) => status_of(&f, id, link)?,
                (None, e) => json!({"name": link.name, "reader": id, "error": e}),
            });
        } else if let Some(s) = sent {
            match &s.problem {
                None => ctx
                    .out
                    .ok(&format!("{}: has snapshot {}", link.name, s.seq)),
                Some(problem) => {
                    let (what, hint) = told(&link.name, problem);
                    ctx.out.err(&format!("{}: {what}", link.name));
                    ctx.out.stderr(&format!("    {hint}\n"));
                }
            }
        } else if let Some(e) = error {
            ctx.out.err(&format!("{}: {e}", link.name));
        }
    }
    sender.end();
    if ctx.out.json {
        print_json(ctx, &json!({"ok": code == exit::OK, "links": all}));
    }
    Ok(code)
}

fn none(name: &str) -> Fail {
    die(
        exit::PRECOND,
        if name.is_empty() {
            "This CA is paired with no platform: sudo ca link add <name>".to_owned()
        } else {
            format!("This CA is not paired with {name} (ca link status lists the platforms)")
        },
    )
}

/// First what waits, then how the CA is now. While something waits nothing new is made, so a platform
/// that is gone for weeks costs no more room than one snapshot. The next one has all that is new.
fn send_one(
    ctx: &mut Ctx,
    f: &Folder,
    sender: &mut Sender,
    id: &str,
    when: When,
) -> Result<Sent, Fail> {
    let mut go = |f: &Folder| {
        sender.tell(&[id.as_bytes(), b"\n"])?;
        match sender.line()?.as_str() {
            "done" => Sent::load(f, id).map_err(|e| die(exit::FAIL, e.to_string())),
            l => Err(die(
                exit::FAIL,
                tidy(l.strip_prefix("failed here ").unwrap_or(l)),
            )),
        }
    };
    let sent = go(f)?;
    if next(ctx, f, id, &sent, when)? {
        return go(f);
    }
    Ok(sent)
}

/// Make the next snapshot for a platform, unless one waits. False: none was made.
fn next(ctx: &mut Ctx, f: &Folder, id: &str, sent: &Sent, when: When) -> Result<bool, Fail> {
    let left = f
        .waiting(id, sent.seq)
        .map_err(|e| cannot(&f.outbox(id), &e))?;
    if !left.is_empty() {
        return Ok(false);
    }
    snapshot::for_link(ctx, id, &f.outbox(id), &|| f.clear(id, sent.seq), when)
}

/// `ca link run`: what a timer or cron starts every five minutes. It makes what is due, and sends it if
/// it can: as `ca` it has no way to the network, and ca-link.service does that right after it.
pub(super) fn run(ctx: &mut Ctx) -> Result<u8, Fail> {
    let paths = ctx.paths.clone();
    let f = folder(&paths);
    // a standby and a host that was fenced have nothing to tell, and that is no error
    if !paths.registry.is_file() || ca_core::ha::blocks_changes(&ca_core::ha::role(&paths)) {
        return Ok(exit::OK);
    }
    let list = links(ctx, &f)?;
    if list.is_empty() {
        return Ok(exit::OK);
    }
    let sends = !accounts(&paths) || is_root();
    let _lock = if sends { Some(lock(&f)?) } else { None };
    let mut sender = if sends {
        Some(Sender::start(&paths, &f, "send")?)
    } else {
        None
    };
    gate::become_ca(ctx).map_err(Fail::quiet)?;

    let mut code = exit::OK;
    for (id, link) in &list {
        let before = match Sent::load(&f, id) {
            Ok(s) => s,
            Err(e) => {
                ctx.out.err(&format!("{}: {e}", link.name));
                code = exit::FAIL;
                continue;
            }
        };
        // a person has to look at this one, and `ca link send` tries it again
        if before.problem.as_ref().is_some_and(Problem::stops) {
            continue;
        }
        let done = match &mut sender {
            Some(s) => send_one(ctx, &f, s, id, When::Due),
            None => next(ctx, &f, id, &before, When::Due).map(|_| before.clone()),
        };
        match done {
            Ok(s) => match &s.problem {
                // this run has not sent anything, so it has nothing to say about it
                _ if s == before => {}
                None => ctx
                    .out
                    .say(&format!("{}: has snapshot {}", link.name, s.seq)),
                Some(p) => ctx
                    .out
                    .warn(&format!("{}: {}", link.name, told(&link.name, p).0)),
            },
            Err(e) => {
                ctx.out.err(&format!("{}: {}", link.name, e.msg));
                code = exit::FAIL;
            }
        }
    }
    if let Some(s) = sender {
        s.end();
    }
    Ok(code)
}

/// A platform with nothing new for this long is told of in `ca doctor`, in seconds. While all is well
/// it gets something every hour.
const QUIET: i64 = 2 * 3600;

/// For `ca doctor`: how many platforms there are, and for each that gets nothing (what is wrong, what to
/// do).
pub(super) fn troubles(ctx: &Ctx) -> (usize, Vec<(String, String)>) {
    let f = folder(&ctx.paths);
    let look = |m: String| (m, "ca link status".to_owned());
    let ids = match f.links() {
        Ok(l) => l,
        Err(e) => return (1, vec![look(format!("{}: {e}", f.out().display()))]),
    };
    let mut bad = Vec::new();
    for id in &ids {
        let (link, sent) = match (Paired::load(&f, id), Sent::load(&f, id)) {
            (Ok(l), Ok(s)) => (l, s),
            (Err(e), _) | (_, Err(e)) => {
                bad.push(look(format!(
                    "a link cannot be read: {}",
                    tidy(&e.to_string())
                )));
                continue;
            }
        };
        let since = sent.at.as_deref().unwrap_or(&link.paired_at);
        let old = now() - parse_iso(since).unwrap_or(0) > QUIET;
        match &sent.problem {
            // these do not go away by themselves
            Some(p) if old || p.stops() || *p == Problem::Answer(403) => {
                let (what, hint) = told(&link.name, p);
                bad.push((
                    format!(
                        "{} has had nothing since {}: {what}",
                        link.name,
                        minute(since)
                    ),
                    hint,
                ));
            }
            None if old => bad.push((
                format!("{} has had nothing since {}", link.name, minute(since)),
                format!("sudo ca link send {} says why", link.name),
            )),
            _ => {}
        }
    }
    (ids.len(), bad)
}

// ── status and rm ───────────────────────────────────────────────────────────

fn status_of(f: &Folder, id: &str, l: &Paired) -> Result<Value, Fail> {
    let sent = Sent::load(f, id);
    let mut v = json!({
        "name": l.name, "platform": format!("{}:{}", l.host, l.port),
        "platform_key": l.platform_key.to_string(),
        "reader": id, "shows": l.shows.word(), "paired_at": l.paired_at,
    });
    let more = match &sent {
        Err(e) => json!({"error": e.to_string()}),
        Ok(s) => {
            let left = f
                .waiting(id, s.seq)
                .map_err(|e| cannot(&f.outbox(id), &e))?;
            let problem = s.problem.as_ref().map(|p| {
                let (what, hint) = told(&l.name, p);
                let answer = match p {
                    Problem::Answer(n) => Some(*n),
                    _ => None,
                };
                json!({"answer": answer, "message": what, "hint": hint})
            });
            json!({
                "sent": (s.seq > 0).then_some(s.seq), "sent_at": s.at.as_deref().map(tidy), "waiting": left.len(),
                "tried_at": s.tried_at.as_deref().map(tidy), "failures": s.failures, "problem": problem,
            })
        }
    };
    if let (Value::Object(a), Value::Object(b)) = (&mut v, more) {
        a.extend(b);
    }
    Ok(v)
}

fn minute(iso: &str) -> String {
    parse_iso(iso).map_or_else(|| "?".into(), |t| Utc::from_unix(t).minute_utc())
}

/// `ca link status`
pub(super) fn status(ctx: &Ctx) -> Result<u8, Fail> {
    ca_core::registry::require(&ctx.paths)?;
    let f = folder(&ctx.paths);
    let list = links(ctx, &f)?;
    if ctx.out.json {
        let l = list
            .iter()
            .map(|(id, l)| status_of(&f, id, l))
            .collect::<Result<Vec<_>, _>>()?;
        print_json(ctx, &json!({"links": l}));
        return Ok(exit::OK);
    }
    let o = &ctx.out;
    if list.is_empty() {
        o.say("This CA is paired with no platform, and sends nothing: sudo ca link add <name>");
        return Ok(exit::OK);
    }
    for (id, l) in &list {
        o.say(&format!(
            "{}{}{}  {}:{}",
            o.bold(),
            l.name,
            o.reset(),
            l.host,
            l.port
        ));
        o.say(&format!(
            "    Paired {}, and shown {}",
            minute(&l.paired_at),
            match l.shows {
                pair::Shows::Own => "the CA alone",
                pair::Shows::All => "everything",
            }
        ));
        let s = match Sent::load(&f, id) {
            Ok(s) => s,
            Err(e) => {
                o.warn(&format!(
                    "It is not known what was sent ({e}). Pair again: sudo ca link rm {0}, then sudo ca link add {0}",
                    l.name
                ));
                continue;
            }
        };
        let left = f
            .waiting(id, s.seq)
            .map_err(|e| cannot(&f.outbox(id), &e))?;
        o.say(&match &s.at {
            Some(at) => format!("    Snapshot {} sent {}", s.seq, minute(at)),
            None => format!("    Nothing sent yet: sudo ca link send {}", l.name),
        });
        if !left.is_empty() {
            o.say(&format!("    {} waiting to be sent", left.len()));
        }
        if let Some(p) = &s.problem {
            let (what, hint) = told(&l.name, p);
            let when = s.tried_at.as_deref().map_or_else(String::new, minute);
            o.warn(&format!("{when}: {what}"));
            o.say(&format!("    {hint}"));
        }
    }
    Ok(exit::OK)
}

/// `ca link rm <name>`
pub(super) fn rm(ctx: &mut Ctx, p: &Parsed) -> Result<u8, Fail> {
    let name = p.get("NAME").to_owned();
    let paths = ctx.paths.clone();
    let f = folder(&paths);
    let known = links(ctx, &f)?.into_iter().find(|(_, l)| l.name == name);
    let (id, host) = match known {
        Some((id, l)) => (id, l.host),
        // one whose file is damaged has only its id
        None if is_id(&name)
            && !f
                .no_link(&name)
                .map_err(|e| cannot(&f.link_file(&name), &e))? =>
        {
            (name.clone(), "the platform".to_owned())
        }
        None => return Err(none(&name)),
    };
    if !confirm(
        ctx,
        p,
        &format!("Send nothing more to {name}, and delete the keys of this link?"),
    )? {
        ctx.out.say("Aborted.");
        return Ok(exit::OK);
    }
    let _lock = lock(&f)?;
    let timer = timer_here(&paths);
    let on = timer && systemctl(&["is-active", TIMER]);
    if timer {
        // what the timer started must not write into a link that goes
        systemctl(&["stop", TIMER, SERVICES[0], SERVICES[1]]);
    }
    // the pairing first: whatever stops this in between, nothing more is sent
    let gone = std::fs::remove_file(f.link_file(&id))
        .map_err(|e| cannot(&f.link_file(&id), &e))
        .and_then(|()| f.sweep().map_err(|e| cannot(f.root(), &e)));
    if timer {
        match f.links() {
            Ok(l) if l.is_empty() => systemctl(&["disable", TIMER]),
            // for the others, unless somebody had turned it off
            _ => on && systemctl(&["start", TIMER]),
        };
    }
    gone?;
    gate::become_ca(ctx).map_err(Fail::quiet)?;
    if let Err(e) = Run::start(&paths).and_then(|mut r| r.forget(&paths, &id)) {
        ctx.out.warn(&e.msg);
    }
    if ctx.out.json {
        print_json(ctx, &json!({"ok": true, "name": name, "reader": id}));
        return Ok(exit::OK);
    }
    ctx.out
        .ok(&format!("{name} gets nothing more from this CA"));
    ctx.out.say(&format!(
        "    What {host} has already stays there. Remove this CA there too"
    ));
    Ok(exit::OK)
}

/// Remove every link. For a host that becomes a standby: its export key goes too.
pub(super) fn forget_all(ctx: &Ctx) {
    let f = folder(&ctx.paths);
    if timer_here(&ctx.paths) {
        systemctl(&["disable", "--now", TIMER]);
        systemctl(&["stop", SERVICES[0], SERVICES[1]]);
    }
    if let Err(e) = f.remove() {
        ctx.out.warn(&format!(
            "The links to platforms could not be removed ({}: {e}). A standby sends nothing, so this can wait",
            f.root().display()
        ));
    }
}
