//! JSON as the Bash version prints and reads it through `jq`.
//!
//! Objects keep their key order (serde_json's `preserve_order`), with jq's
//! merge rule: `a + b` keeps a key where `a` had it and takes `b`'s value.
//! `pretty` prints exactly what `jq .` prints; `compact` what `jq -c` prints.
//! The small helpers below are the jq operators the commands use (`//`,
//! `tostring`, `@tsv`), so a port reads like the filter it replaces.

use std::cmp::Ordering;
use std::fmt::Write as _;

pub use serde_json::{Map, Value, json};

/// `jq .`: two-space indent, one document, a newline at the end.
pub fn pretty(v: &Value) -> String {
    let mut s = String::new();
    write_value(&mut s, v, Some(0));
    s.push('\n');
    s
}

/// `jq -S .`: like `pretty`, with every object's keys sorted (by code point).
pub fn pretty_sorted(v: &Value) -> String {
    pretty(&sort_keys(v))
}

fn sort_keys(v: &Value) -> Value {
    match v {
        Value::Object(o) => {
            let mut keys: Vec<&String> = o.keys().collect();
            keys.sort();
            let mut m = Map::new();
            for k in keys {
                if let Some(x) = o.get(k) {
                    m.insert(k.clone(), sort_keys(x));
                }
            }
            Value::Object(m)
        }
        Value::Array(a) => Value::Array(a.iter().map(sort_keys).collect()),
        other => other.clone(),
    }
}

/// `jq -c .` without the newline.
pub fn compact(v: &Value) -> String {
    let mut s = String::new();
    write_value(&mut s, v, None);
    s
}

fn indent(s: &mut String, n: usize) {
    s.extend(std::iter::repeat_n(' ', n));
}

fn write_value(s: &mut String, v: &Value, level: Option<usize>) {
    match v {
        Value::Null => s.push_str("null"),
        Value::Bool(b) => s.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => s.push_str(&number(n)),
        Value::String(t) => write_string(s, t),
        Value::Array(a) if a.is_empty() => s.push_str("[]"),
        Value::Object(o) if o.is_empty() => s.push_str("{}"),
        Value::Array(a) => {
            s.push('[');
            for (i, item) in a.iter().enumerate() {
                if i > 0 {
                    s.push(',');
                }
                if let Some(l) = level {
                    s.push('\n');
                    indent(s, (l + 1) * 2);
                }
                write_value(s, item, level.map(|l| l + 1));
            }
            if let Some(l) = level {
                s.push('\n');
                indent(s, l * 2);
            }
            s.push(']');
        }
        Value::Object(o) => {
            s.push('{');
            for (i, (k, item)) in o.iter().enumerate() {
                if i > 0 {
                    s.push(',');
                }
                if let Some(l) = level {
                    s.push('\n');
                    indent(s, (l + 1) * 2);
                }
                write_string(s, k);
                s.push(':');
                if level.is_some() {
                    s.push(' ');
                }
                write_value(s, item, level.map(|l| l + 1));
            }
            if let Some(l) = level {
                s.push('\n');
                indent(s, l * 2);
            }
            s.push('}');
        }
    }
}

/// A number as jq prints it: integers as integers, `1.0` as `1`.
fn number(n: &serde_json::Number) -> String {
    if n.is_i64() || n.is_u64() {
        return n.to_string();
    }
    match n.as_f64() {
        Some(f) if f.is_finite() && f.fract() == 0.0 && f.abs() < 1e17 => format!("{f:.0}"),
        Some(f) if f.is_finite() => format!("{f}"),
        _ => "null".into(),
    }
}

/// jq's string escaping: `"` `\` and control characters (and DEL); everything
/// else, non-ASCII included, as is.
fn write_string(s: &mut String, t: &str) {
    s.push('"');
    for c in t.chars() {
        match c {
            '"' => s.push_str("\\\""),
            '\\' => s.push_str("\\\\"),
            '\n' => s.push_str("\\n"),
            '\t' => s.push_str("\\t"),
            '\r' => s.push_str("\\r"),
            '\u{8}' => s.push_str("\\b"),
            '\u{c}' => s.push_str("\\f"),
            c if (c as u32) < 0x20 || c == '\u{7f}' => {
                let _ = write!(s, "\\u{:04x}", c as u32);
            }
            c => s.push(c),
        }
    }
    s.push('"');
}

/// jq truthiness: everything but `null` and `false`.
pub fn truthy(v: Option<&Value>) -> bool {
    !matches!(v, None | Some(Value::Null | Value::Bool(false)))
}

/// `a // b`
pub fn alt<'a>(v: Option<&'a Value>, default: &'a Value) -> &'a Value {
    match v {
        Some(x) if truthy(Some(x)) => x,
        _ => default,
    }
}

/// `.key` of an object (null for anything else or a missing key).
pub fn get<'a>(v: &'a Value, key: &str) -> Option<&'a Value> {
    v.as_object().and_then(|o| o.get(key))
}

/// `.key // "default"` as a string, through `tostring`.
pub fn get_or(v: &Value, key: &str, default: &str) -> String {
    match get(v, key) {
        Some(x) if truthy(Some(x)) => tostring(x),
        _ => default.to_owned(),
    }
}

/// `tostring` (also what `"\(x)"` interpolation prints).
pub fn tostring(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        other => compact(other),
    }
}

/// One `@tsv` field.
pub fn tsv(v: &Value) -> String {
    match v {
        Value::Null => String::new(),
        Value::String(s) => tsv_str(s),
        other => tsv_str(&tostring(other)),
    }
}

/// `@tsv` escaping of a string field.
pub fn tsv_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '\t' => out.push_str("\\t"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            c => out.push(c),
        }
    }
    out
}

/// `a + b` for objects: b's keys replace a's in place, new ones go last.
pub fn merge(mut a: Map<String, Value>, b: Map<String, Value>) -> Map<String, Value> {
    for (k, v) in b {
        a.insert(k, v);
    }
    a
}

/// `a + b` where both are JSON values that should be objects (null counts as {}).
pub fn merge_values(a: &Value, b: &Value) -> Value {
    let am = a.as_object().cloned().unwrap_or_default();
    let bm = b.as_object().cloned().unwrap_or_default();
    Value::Object(merge(am, bm))
}

fn type_rank(v: &Value) -> u8 {
    match v {
        Value::Null => 0,
        Value::Bool(false) => 1,
        Value::Bool(true) => 2,
        Value::Number(_) => 3,
        Value::String(_) => 4,
        Value::Array(_) => 5,
        Value::Object(_) => 6,
    }
}

/// jq's total order (`sort`, `min`, `<`): null < false < true < numbers <
/// strings < arrays < objects. Strings compare by code point.
pub fn cmp(a: &Value, b: &Value) -> Ordering {
    match (a, b) {
        (Value::Number(x), Value::Number(y)) => {
            let (x, y) = (x.as_f64().unwrap_or(0.0), y.as_f64().unwrap_or(0.0));
            x.partial_cmp(&y).unwrap_or(Ordering::Equal)
        }
        (Value::String(x), Value::String(y)) => x.as_bytes().cmp(y.as_bytes()),
        (Value::Array(x), Value::Array(y)) => {
            for (p, q) in x.iter().zip(y) {
                let o = cmp(p, q);
                if o != Ordering::Equal {
                    return o;
                }
            }
            x.len().cmp(&y.len())
        }
        (Value::Object(x), Value::Object(y)) => {
            let mut xk: Vec<&String> = x.keys().collect();
            let mut yk: Vec<&String> = y.keys().collect();
            xk.sort();
            yk.sort();
            match xk.cmp(&yk) {
                Ordering::Equal => {}
                o => return o,
            }
            for k in xk {
                if let (Some(p), Some(q)) = (x.get(k), y.get(k)) {
                    let o = cmp(p, q);
                    if o != Ordering::Equal {
                        return o;
                    }
                }
            }
            Ordering::Equal
        }
        _ => type_rank(a).cmp(&type_rank(b)),
    }
}

/// jq `==`: numbers by value, everything else structurally.
pub fn eq(a: &Value, b: &Value) -> bool {
    cmp(a, b) == Ordering::Equal && type_rank(a) == type_rank(b)
}

/// Parse a file's text the way the Bash version accepted it with jq: one JSON
/// document (surrounding whitespace allowed).
pub fn parse(text: &str) -> Option<Value> {
    serde_json::from_str(text).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prints_like_jq() {
        let v = json!({"a": 1, "b": [], "c": {}, "d": [1, {"e": null}], "f": "x\"\\\u{1}\u{7f}é"});
        assert_eq!(
            pretty(&v),
            "{\n  \"a\": 1,\n  \"b\": [],\n  \"c\": {},\n  \"d\": [\n    1,\n    {\n      \"e\": null\n    }\n  ],\n  \"f\": \"x\\\"\\\\\\u0001\\u007fé\"\n}\n"
        );
        assert_eq!(
            compact(&v),
            r#"{"a":1,"b":[],"c":{},"d":[1,{"e":null}],"f":"x\"\\\u0001\u007fé"}"#
        );
        assert_eq!(compact(&json!(2.0)), "2");
        assert_eq!(compact(&json!(1.5)), "1.5");
    }

    #[test]
    fn merge_keeps_positions() {
        let a = json!({"x": 1, "y": 2});
        let b = json!({"z": 3, "x": 9});
        assert_eq!(compact(&merge_values(&a, &b)), r#"{"x":9,"y":2,"z":3}"#);
    }

    #[test]
    fn operators() {
        assert!(!truthy(Some(&json!(false))));
        assert!(truthy(Some(&json!(""))));
        assert_eq!(tsv(&json!("a\tb\\")), "a\\tb\\\\");
        assert_eq!(tsv(&json!(22)), "22");
        assert_eq!(cmp(&json!(null), &json!("a")), Ordering::Less);
        assert!(eq(&json!(1), &json!(1.0)));
    }
}
