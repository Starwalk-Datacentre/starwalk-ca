//! `ca audit` (commands/audit.sh, lib/audit.sh `audit_files`): reads the
//! append-only audit log back. Writing it moves over with the changing commands.

use std::cmp::Ordering;

use ca_core::json::{self, Value, get, json, tostring};
use ca_core::table::{column, header};
use ca_core::{Fail, exit};

use super::{flag, print_json};
use crate::Ctx;
use crate::spec::Parsed;

/// `audit_files`: rotated files oldest first, then the current one.
fn audit_files(file: &std::path::Path) -> Vec<std::path::PathBuf> {
    let keep = std::env::var("CA_AUDIT_KEEP")
        .ok()
        .filter(|k| !k.is_empty() && k.chars().all(|c| c.is_ascii_digit()))
        .and_then(|k| k.parse::<u32>().ok())
        .unwrap_or(5);
    let readable = |p: &std::path::Path| std::fs::File::open(p).is_ok();
    let mut out = Vec::new();
    for i in (1..=keep).rev() {
        let p = std::path::PathBuf::from(format!("{}.{i}", file.display()));
        if readable(&p) {
            out.push(p);
        }
    }
    if readable(file) {
        out.push(file.to_path_buf());
    }
    out
}

/// Is `--since` a date (`2026-11-16`) or a time (`2026-11-16T08:00:00Z`)? Anything else would
/// compare as text and match nothing, or everything, without a word.
fn valid_since(s: &str) -> bool {
    let full = if s.len() == 10 {
        format!("{s}T00:00:00Z")
    } else {
        s.to_owned()
    };
    ca_core::time::parse_iso(&full).is_some()
}

/// `cmd_audit`
pub(super) fn audit(ctx: &mut Ctx, p: &Parsed) -> Result<u8, Fail> {
    let since = p.get("SINCE");
    if !since.is_empty() && !valid_since(since) {
        return Err(Fail::new(
            exit::USAGE,
            format!(
                "Not a date or time: '{since}' — use 2026-11-16 or 2026-11-16T08:00:00Z (--since)"
            ),
        ));
    }
    let file = &ctx.paths.audit_file;
    let files = if flag(p, "ALLF") {
        audit_files(file)
    } else if std::fs::File::open(file).is_ok() {
        vec![file.clone()]
    } else {
        Vec::new()
    };
    if files.is_empty() {
        if ctx.out.json {
            print_json(ctx, &json!([]));
        } else {
            ctx.out
                .say(&format!("  No audit entries yet ({})", file.display()));
        }
        return Ok(exit::OK);
    }
    // every entry in the files, in order. A line that is not JSON (a torn write, a hand edit) is
    // skipped and counted: the lines after it are still read, and stdout stays one array.
    let mut rows: Vec<Value> = Vec::new();
    let mut damaged = 0usize;
    for f in &files {
        let text = std::fs::read(f)
            .map(|b| String::from_utf8_lossy(&b).into_owned())
            .unwrap_or_default();
        for line in text.lines().filter(|l| !l.trim().is_empty()) {
            // two writes that met can leave two entries on one line: whatever parses is kept
            let mut bad = false;
            for v in serde_json::Deserializer::from_str(line).into_iter::<Value>() {
                match v {
                    Ok(v) => rows.push(v),
                    Err(_) => {
                        bad = true;
                        break;
                    }
                }
            }
            if bad {
                damaged += 1;
            }
        }
    }
    if damaged > 0 {
        ctx.out.warn(&format!(
            "{damaged} damaged line(s) in the audit log were skipped (the other entries are shown)"
        ));
    }
    let (since, verb, user) = (p.get("SINCE"), p.get("VERB"), p.get("USER_F"));
    let failed = flag(p, "FAILED");
    let rows: Vec<Value> = rows
        .into_iter()
        .filter(|r| {
            let field = |k: &str| get(r, k).cloned().unwrap_or(Value::Null);
            (since.is_empty() || json::cmp(&field("ts"), &json!(since)) != Ordering::Less)
                && (verb.is_empty() || json::eq(&field("verb"), &json!(verb)))
                && (user.is_empty() || json::eq(&field("user"), &json!(user)))
                && (!failed || json::eq(&field("result"), &json!("fail")))
        })
        .collect();
    // .[-$tail:]: the last N (0 means all, as -0 does in jq)
    let tail: usize = p.get("TAIL").trim_start_matches('0').parse().unwrap_or(0);
    let rows = if tail == 0 || tail >= rows.len() {
        rows
    } else {
        rows.get(rows.len() - tail..)
            .map(<[Value]>::to_vec)
            .unwrap_or_default()
    };
    if ctx.out.json {
        print_json(ctx, &Value::Array(rows));
        return Ok(exit::OK);
    }
    if rows.is_empty() {
        ctx.out.say("  No matching audit entries");
        return Ok(exit::OK);
    }
    let null = Value::Null;
    let mut t = vec![header("TIME\tUSER\tVIA\tVERB\tARGS\tRESULT")];
    for r in &rows {
        let args: Vec<String> = get(r, "args")
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .map(|x| {
                        if x.is_null() {
                            String::new()
                        } else {
                            tostring(x)
                        }
                    })
                    .collect()
            })
            .unwrap_or_default();
        let args = args.join(" ");
        let args = if args.chars().count() > 48 {
            format!("{}...", args.chars().take(45).collect::<String>())
        } else {
            args
        };
        let mut result = if get(r, "result") == Some(&json!("ok")) {
            "ok".to_owned()
        } else {
            format!("FAILED ({})", tostring(get(r, "exit").unwrap_or(&null)))
        };
        if let Some(d) = get(r, "detail").filter(|d| json::truthy(Some(d))) {
            let f = |k: &str| tostring(get(d, k).unwrap_or(&null));
            result.push_str(&format!(
                "  {} renewed, {} failed",
                f("renewed"),
                f("failed")
            ));
        }
        t.push(vec![
            json::tsv(get(r, "ts").unwrap_or(&null)),
            json::tsv(get(r, "user").unwrap_or(&null)),
            json::tsv(get(r, "via").unwrap_or(&null)),
            json::tsv(get(r, "verb").unwrap_or(&null)),
            json::tsv_str(&args),
            json::tsv_str(&result),
        ]);
    }
    ctx.out.data(&column(&t));
    Ok(exit::OK)
}
