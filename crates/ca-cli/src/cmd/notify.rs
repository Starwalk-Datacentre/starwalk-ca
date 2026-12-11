//! `ca notify show` and `ca notify test` (commands/notify.sh).

use ca_core::conf::Config;
use ca_core::json::{Value, json};
use ca_core::{Fail, exit};

use super::print_json;
use crate::Ctx;
use crate::notifier::{destinations, mask};

/// `notify_show`
pub(super) fn show(ctx: &mut Ctx) -> Result<u8, Fail> {
    let conf = if ctx.paths.conf.is_file() {
        Config::load(&ctx.paths, &|w| ctx.out.warn(w))?
    } else {
        Config::from_env()
    };
    let dests: Vec<String> = destinations(&conf)
        .iter()
        .map(|d| {
            if d.starts_with("mail:") {
                d.clone()
            } else {
                mask(d)
            }
        })
        .collect();
    let events = if conf.get("NOTIFY_EVENTS").is_empty() {
        "all".to_owned()
    } else {
        conf.get("NOTIFY_EVENTS").to_owned()
    };
    let repeat = if conf.get("NOTIFY_REPEAT_HOURS").is_empty() {
        "6".to_owned()
    } else {
        conf.get("NOTIFY_REPEAT_HOURS").to_owned()
    };
    if ctx.out.json {
        let r: Value = repeat
            .parse::<i64>()
            .map(Value::from)
            .or_else(|_| repeat.parse::<f64>().map(Value::from))
            .map_err(|_| Fail::quiet(5))?;
        print_json(
            ctx,
            &json!({"destinations": dests, "events": events, "repeat_hours": r}),
        );
        return Ok(exit::OK);
    }
    let o = &ctx.out;
    if dests.is_empty() {
        o.say(&format!(
            "  No destination configured. In {}:",
            ctx.paths.conf.display()
        ));
        o.say("    NOTIFY_WEBHOOKS=\"https://hooks.slack.com/services/... text+https://ntfy.sh/my-topic\"");
        o.say("    NOTIFY_MAIL=\"ops@example.com\"");
        return Ok(exit::OK);
    }
    o.say("  Destinations:");
    let lines: String = dests.iter().map(|d| format!("    {d}\n")).collect();
    o.data(&lines);
    o.say(&format!("  Events:        {events}"));
    o.say(&format!("  Repeat every:  {repeat}h while a problem lasts"));
    Ok(exit::OK)
}

/// `notify_test`: a test message to every destination.
pub(super) fn test(ctx: &mut Ctx, p: &crate::spec::Parsed) -> Result<u8, Fail> {
    let event = p.get("EVENT").to_owned();
    if !crate::notifier::ALL_EVENTS.contains(&event.as_str()) {
        return Err(Fail::new(exit::USAGE, format!("Unknown event '{event}'")));
    }
    let conf = if ctx.paths.conf.is_file() {
        Config::load(&ctx.paths, &|w| ctx.out.warn(w))?
    } else {
        Config::from_env()
    };
    let n = crate::notifier::Notifier {
        paths: &ctx.paths,
        conf: &conf,
        out: &ctx.out,
        dry_run: false,
    };
    if !n.configured() {
        return Err(Fail::new(
            exit::PRECOND,
            "No notification destination configured (ca notify show)".into(),
        ));
    }
    let events = conf.get("NOTIFY_EVENTS");
    if !events.is_empty() && !events.split_ascii_whitespace().any(|e| e == event) {
        return Err(Fail::new(
            exit::PRECOND,
            format!("'{event}' is not in NOTIFY_EVENTS ({events})"),
        ));
    }
    let summary = format!("Test message from ca {}", ca_core::VERSION);
    if n.send(&event, "info", &summary, &json!({"test": true}), &|w| {
        ctx.out.warn(w);
    }) {
        if ctx.out.json {
            print_json(ctx, &json!({"ok": true}));
        }
        ctx.out.ok(&format!(
            "Sent '{event}' to {} destination(s)",
            destinations(&conf).len()
        ));
        Ok(exit::OK)
    } else {
        Err(Fail::new(
            exit::FAIL,
            "Could not deliver the message (details above)".into(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn masks_like_the_sed() {
        assert_eq!(
            mask("https://hooks.slack.com/services/T0/B0/xyz"),
            "https://hooks.slack.com/…"
        );
        assert_eq!(
            mask("text+https://ntfy.sh/topic?x=1"),
            "text+https://ntfy.sh/…"
        );
        assert_eq!(mask("https://example.com"), "https://example.com/…");
        assert_eq!(mask("ftp://x/y"), "ftp://x/y");
    }
}
