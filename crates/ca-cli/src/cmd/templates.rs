//! `ca template ls|show`, `ca profile ls|show` (commands/template.sh, profile.sh).

use ca_core::json::{self, Value, get, json, tostring};
use ca_core::table::{column, header};
use ca_core::{Fail, exit};

use super::{print_json, templates};
use crate::Ctx;
use crate::spec::{self, CommandSpec, Parsed};

/// The first `description = ...` line of a template, as `grep | head -1 | sed` finds it.
fn description(text: &str) -> String {
    for line in text.split('\n') {
        let t = line.trim_start_matches(ca_core::conf::is_space);
        let Some(rest) = t.strip_prefix("description") else {
            continue;
        };
        let rest = rest.trim_start_matches(ca_core::conf::is_space);
        if let Some(v) = rest.strip_prefix('=') {
            return v.trim_start_matches(ca_core::conf::is_space).to_owned();
        }
    }
    String::new()
}

/// `template_ls`
pub(super) fn template_ls(ctx: &mut Ctx) -> Result<u8, Fail> {
    let tpl = templates(ctx);
    let mut items = Vec::new();
    for kind in ["services", "profiles", "snippets"] {
        for name in tpl.names(kind) {
            let (path, is_override, desc) = if kind == "snippets" {
                let (path, o, roles) = tpl.snippet_set(&name);
                (path, o, format!("roles: {}", roles.join(",")))
            } else {
                match tpl.find(kind, &name) {
                    Some(f) => {
                        let d = description(&f.text);
                        (f.path, f.is_override, d)
                    }
                    None => (String::new(), false, String::new()),
                }
            };
            items.push(json!({"kind": kind, "name": name, "path": path, "override": is_override, "description": desc}));
        }
    }
    if ctx.out.json {
        print_json(ctx, &Value::Array(items));
        return Ok(exit::OK);
    }
    let mut rows = vec![header("KIND\tNAME\tDESCRIPTION")];
    for i in &items {
        let star = if json::truthy(get(i, "override")) {
            " *"
        } else {
            ""
        };
        rows.push(vec![
            json::tsv(&i["kind"]),
            json::tsv_str(&format!("{}{star}", tostring(&i["name"]))),
            json::tsv(&i["description"]),
        ]);
    }
    ctx.out.data(&column(&rows));
    ctx.out.say("");
    ctx.out.say(&format!(
        "  * = local override in {}",
        ctx.paths.template_dir.display()
    ));
    Ok(exit::OK)
}

/// `template_show`
pub(super) fn template_show(ctx: &mut Ctx, spec: &CommandSpec, p: &Parsed) -> Result<u8, Fail> {
    let tpl = templates(ctx);
    let name = p.get("NAME");
    let (kind, parsed) = match p.get("KIND") {
        "services" | "service" => ("services", Some(tpl.service(name))),
        "profiles" | "profile" => ("profiles", Some(tpl.profile(name))),
        "snippets" | "snippet" => ("snippets", None),
        _ => {
            let spec::Stop::Exit(code) = spec::usage_error(
                &ctx.out,
                spec,
                "kind must be services, profiles or snippets",
            );
            return Ok(code);
        }
    };
    let j = match parsed {
        Some(Ok(j)) => Some(j),
        Some(Err(e)) => return Err(Fail::new(exit::PRECOND, e)),
        None => None,
    };
    let f = tpl.find(kind, name).ok_or_else(|| {
        Fail::new(
            exit::PRECOND,
            format!("No {kind} template '{name}' (see: ca template ls)"),
        )
    })?;
    if ctx.out.json {
        let v = match &j {
            // $(cat "$f") drops the trailing newlines
            None => {
                json!({"kind": kind, "name": name, "path": f.path, "text": f.text.trim_end_matches('\n')})
            }
            Some(j) => json::merge_values(&json!({"kind": kind, "name": name, "path": f.path}), j),
        };
        print_json(ctx, &v);
        return Ok(exit::OK);
    }
    ctx.out.say(&format!("  # {}", f.path));
    match &j {
        None => ctx.out.data(&f.text),
        Some(j) => ctx.out.data(&entries(j, &[])),
    }
    Ok(exit::OK)
}

/// `to_entries[] | "  \(.key | (. + 16 spaces)[0:16]) \(.value)"`, minus some keys.
fn entries(j: &Value, skip: &[&str]) -> String {
    let mut t = String::new();
    if let Some(o) = j.as_object() {
        for (k, v) in o {
            if skip.contains(&k.as_str()) {
                continue;
            }
            let mut key = k.clone();
            key.push_str("                ");
            let key: String = key.chars().take(16).collect();
            t.push_str(&format!("  {key} {}\n", tostring(v)));
        }
    }
    t
}

/// `profile_ls`
pub(super) fn profile_ls(ctx: &mut Ctx) -> Result<u8, Fail> {
    let tpl = templates(ctx);
    let mut items = Vec::new();
    for name in tpl.names("profiles") {
        let Some(f) = tpl.find("profiles", &name) else {
            continue;
        };
        if let Ok(j) = tpl.profile(&name) {
            let head = json!({"name": name, "path": f.path, "override": f.is_override});
            items.push(json::merge_values(&head, &j));
        }
    }
    if ctx.out.json {
        print_json(ctx, &Value::Array(items));
        return Ok(exit::OK);
    }
    if items.is_empty() {
        ctx.out.say("  No cert profiles found");
        return Ok(exit::OK);
    }
    let mut rows = vec![header(
        "NAME\tLIFETIME\tRENEW-BEFORE\tKEY\tEKU\tDESCRIPTION",
    )];
    for i in &items {
        let star = if json::truthy(get(i, "override")) {
            " *"
        } else {
            ""
        };
        let null = Value::Null;
        let f = |k: &str| json::tsv(get(i, k).unwrap_or(&null));
        rows.push(vec![
            json::tsv_str(&format!("{}{star}", tostring(&i["name"]))),
            f("lifetime"),
            f("renew_before"),
            f("key_type"),
            f("eku"),
            json::tsv_str(&json::get_or(i, "description", "-")),
        ]);
    }
    ctx.out.data(&column(&rows));
    ctx.out.say("");
    ctx.out.say(&format!(
        "  * = local override in {} (upgrades never touch it)",
        ctx.paths.template_dir.display()
    ));
    Ok(exit::OK)
}

/// `profile_show`
pub(super) fn profile_show(ctx: &mut Ctx, p: &Parsed) -> Result<u8, Fail> {
    let tpl = templates(ctx);
    let name = p.get("NAME");
    let f = tpl.find("profiles", name).ok_or_else(|| {
        Fail::new(
            exit::PRECOND,
            format!("No cert profile '{name}' (see: ca profile ls)"),
        )
    })?;
    let j = tpl.profile(name).map_err(|e| Fail::new(exit::PRECOND, e))?;
    if ctx.out.json {
        let tail = json!({"path": f.path, "override": f.is_override});
        print_json(ctx, &json::merge_values(&j, &tail));
        return Ok(exit::OK);
    }
    ctx.out.say(&format!("  # {}", f.path));
    ctx.out.data(&entries(
        &j,
        &["lifetime_s", "renew_before_s", "san_patterns", "name"],
    ));
    let pats: Vec<String> = get(&j, "san_patterns")
        .and_then(Value::as_array)
        .map(|a| a.iter().map(tostring).collect())
        .unwrap_or_default();
    ctx.out
        .say(&format!("  san_patterns    {}", pats.join(", ")));
    Ok(exit::OK)
}
