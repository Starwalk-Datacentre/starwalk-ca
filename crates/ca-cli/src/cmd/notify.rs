//! `ca notify show` (commands/notify.sh). `notify test` sends over the network
//! and comes with the notification client.

use ca_core::conf::Config;
use ca_core::json::{Value, json};
use ca_core::{Fail, exit};

use super::print_json;
use crate::Ctx;

/// `notify_destinations`: webhook URLs, then `mail:<address>`.
fn destinations(conf: &Config) -> Vec<String> {
    let mut d: Vec<String> = conf
        .get("NOTIFY_WEBHOOKS")
        .split_ascii_whitespace()
        .map(str::to_owned)
        .collect();
    if !conf.get("NOTIFY_MAIL").is_empty() {
        d.push(format!("mail:{}", conf.get("NOTIFY_MAIL")));
    }
    d
}

/// `notify_mask`: a URL without its path or query, which often hold the secret.
fn mask(d: &str) -> String {
    let rest = d.strip_prefix("text+").unwrap_or(d);
    let scheme = if rest.starts_with("https://") {
        "https://"
    } else if rest.starts_with("http://") {
        "http://"
    } else {
        return d.to_owned();
    };
    let prefix_len = d.len() - rest.len() + scheme.len();
    let host_len = d[prefix_len..]
        .find(['/', '?'])
        .unwrap_or(d.len() - prefix_len);
    if host_len == 0 {
        return d.to_owned();
    }
    format!("{}/…", &d[..prefix_len + host_len])
}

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
