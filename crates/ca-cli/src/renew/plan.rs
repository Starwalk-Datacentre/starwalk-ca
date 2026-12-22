//! Which certs are due, and how a run is cut into jobs (lib/renew.sh
//! `renew_due`, `renew_plan`, `renew_dry_run`).

use std::collections::{BTreeMap, HashMap};

use ca_core::json::{self, Value, json};
use ca_core::state::State;
use ca_core::templates::Templates;

/// One service's certs on one node: staged one by one, activated once.
#[derive(Debug, Clone)]
pub(super) struct Batch {
    pub service: String,
    pub certs: Vec<Value>,
}

#[derive(Debug, Clone)]
pub(super) struct NodePlan {
    pub node: String,
    pub batches: Vec<Batch>,
}

/// The unit that runs in parallel: a node, or nodes that must take turns.
#[derive(Debug, Clone)]
pub(super) struct Job {
    pub id: usize,
    pub nodes: Vec<NodePlan>,
}

pub(super) fn s(v: &Value, k: &str) -> String {
    json::get(v, k).map(json::tostring).unwrap_or_default()
}

fn present(v: &Value, k: &str) -> bool {
    json::truthy(json::get(v, k))
}

/// `jq unique` / `group_by` order for strings: by code point.
fn unique_sorted(mut v: Vec<String>) -> Vec<String> {
    v.sort();
    v.dedup();
    v
}

/// `renew_due`: the certs that need renewing now, each with `due_reason`. A cert that already ends
/// when the signing CA does (`ca_end`) is not due however little is left: a new one would end the
/// same day, and the timer would issue it again every tick until the CA is rotated.
pub(super) fn due(
    certs: Vec<Value>,
    st: &State,
    tpl: &Templates,
    now: i64,
    ca_end: Option<i64>,
) -> Vec<Value> {
    let mut rb_of: HashMap<String, Option<f64>> = HashMap::new();
    certs
        .into_iter()
        .filter_map(|c| {
            let sc = st.cert(json::get(&c, "id").unwrap_or(&Value::Null));
            let na = json::get(&sc, "not_after")
                .filter(|v| json::truthy(Some(v)))
                .map(json::tostring);
            let pname = s(&c, "profile");
            let rb = *rb_of.entry(pname.clone()).or_insert_with(|| {
                tpl.profile(&pname)
                    .ok()
                    .and_then(|p| json::get(&p, "renew_before_s").and_then(Value::as_f64))
            });
            let (is_due, why) = match (na.as_deref().and_then(ca_core::time::parse_iso), rb) {
                (None, _) => (true, "never issued".to_owned()),
                (Some(_), None) => (true, "profile unusable".to_owned()),
                (Some(t), Some(rb)) => {
                    let left = t - now;
                    let at_ca_end = left > 0 && ca_end.is_some_and(|end| t >= end);
                    #[allow(clippy::cast_precision_loss)]
                    let d = (left as f64) <= rb && !at_ca_end;
                    let why = if left <= 0 {
                        "expired".to_owned()
                    } else {
                        format!("{}h left", left.div_euclid(3600))
                    };
                    (d, why)
                }
            };
            is_due.then(|| ca_core::registry::with(&c, "due_reason", Value::from(why)))
        })
        .collect()
}

/// `renew_plan`: certs → jobs. Nodes joined by a rolling group label, or that
/// are the same machine and login (equal `targets` value), form one job run
/// one node at a time in registry order; every other node is a job of its own.
pub(super) fn plan(
    certs: &[Value],
    order: &[String],
    targets: &HashMap<String, String>,
) -> Vec<Job> {
    let nodes = unique_sorted(certs.iter().map(|c| s(c, "node")).collect());
    // groups of nodes that must take turns
    let mut groups: Vec<Vec<String>> = Vec::new();
    let mut by_group: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut grouped: Vec<(&Value, String)> = certs
        .iter()
        .filter(|c| json::get(c, "group").is_some_and(|g| !g.is_null()))
        .map(|c| (json::get(c, "group").unwrap_or(&Value::Null), s(c, "node")))
        .collect();
    grouped.sort_by(|a, b| json::cmp(a.0, b.0));
    let mut last: Option<&Value> = None;
    let mut cur: Vec<String> = Vec::new();
    for (g, n) in grouped {
        if last.is_some_and(|l| !json::eq(l, g)) {
            groups.push(std::mem::take(&mut cur));
        }
        last = Some(g);
        cur.push(n);
    }
    if !cur.is_empty() {
        groups.push(cur);
    }
    let mut groups: Vec<Vec<String>> = groups
        .into_iter()
        .map(unique_sorted)
        .filter(|g| g.len() > 1)
        .collect();
    for n in &nodes {
        if let Some(t) = targets.get(n) {
            by_group.entry(t.clone()).or_default().push(n.clone());
        }
    }
    groups.extend(by_group.into_values().filter(|g| g.len() > 1));

    // connected components, labelled by their smallest name
    let mut label: HashMap<&str, &str> = nodes.iter().map(|n| (n.as_str(), n.as_str())).collect();
    loop {
        let mut changed = false;
        for g in &groups {
            let min = g
                .iter()
                .filter_map(|n| label.get(n.as_str()).copied())
                .min()
                .unwrap_or("");
            for n in g {
                if let Some(l) = label.get_mut(n.as_str())
                    && *l != min
                {
                    *l = min;
                    changed = true;
                }
            }
        }
        if !changed {
            break;
        }
    }
    let rank = |n: &str| order.iter().position(|o| o == n).unwrap_or(9999);
    let mut comps: BTreeMap<&str, Vec<String>> = BTreeMap::new();
    for n in &nodes {
        let l = label.get(n.as_str()).copied().unwrap_or(n.as_str());
        comps.entry(l).or_default().push(n.clone());
    }
    let mut comps: Vec<Vec<String>> = comps
        .into_values()
        .map(|mut c| {
            c.sort_by_key(|n| rank(n));
            c
        })
        .collect();
    comps.sort_by_key(|c| c.first().map_or(9999, |n| rank(n)));

    comps
        .into_iter()
        .enumerate()
        .map(|(id, members)| Job {
            id,
            nodes: members
                .into_iter()
                .map(|n| {
                    let mut batches: Vec<Batch> = Vec::new();
                    for c in certs.iter().filter(|c| s(c, "node") == n) {
                        let svc = s(c, "service");
                        match batches.iter_mut().find(|b| b.service == svc) {
                            Some(b) => b.certs.push(c.clone()),
                            None => batches.push(Batch {
                                service: svc,
                                certs: vec![c.clone()],
                            }),
                        }
                    }
                    NodePlan { node: n, batches }
                })
                .collect(),
        })
        .collect()
}

pub(super) fn plan_certs(plan: &[Job]) -> impl Iterator<Item = &Value> {
    plan.iter()
        .flat_map(|j| &j.nodes)
        .flat_map(|n| &n.batches)
        .flat_map(|b| &b.certs)
}

/// `group_by(.key)[] | select(.[0].key != null)`: (key, members) in jq's order.
pub(super) fn group_by<'a>(items: &'a [Value], key: &str) -> Vec<(Value, Vec<&'a Value>)> {
    let mut v: Vec<&Value> = items.iter().collect();
    let null = Value::Null;
    v.sort_by(|a, b| {
        json::cmp(
            json::get(a, key).unwrap_or(&null),
            json::get(b, key).unwrap_or(&null),
        )
    });
    let mut out: Vec<(Value, Vec<&Value>)> = Vec::new();
    for i in v {
        let k = json::get(i, key).cloned().unwrap_or(Value::Null);
        match out.last_mut() {
            Some((lk, members)) if json::eq(lk, &k) => members.push(i),
            _ => out.push((k, vec![i])),
        }
    }
    out.retain(|(k, _)| !k.is_null());
    out
}

/// `renew_dry_run`: the text (progress header, then the plan) and the JSON.
pub(super) fn dry_run(plan: &[Job], skipped: usize, parallel: usize) -> (String, String, Value) {
    let n_certs = plan_certs(plan).count();
    let head = format!(
        "[dry-run] would renew {n_certs} cert(s) in {} job(s), up to {parallel} at a time — nothing is issued, pushed or reloaded:",
        plan.len()
    );
    let mut text = String::new();
    for j in plan {
        if j.nodes.len() > 1 {
            text.push_str(&format!(
                "  job {}: one node at a time (rolling group or shared host)\n",
                j.id + 1
            ));
        } else {
            text.push_str(&format!("  job {}:\n", j.id + 1));
        }
        for n in &j.nodes {
            text.push_str(&format!("    {}:\n", n.node));
            for b in &n.batches {
                text.push_str(&format!("      {}:\n", b.service));
                for c in &b.certs {
                    let mut extra = String::new();
                    if present(c, "route") {
                        extra.push_str(&format!(", route {}", s(c, "route")));
                    }
                    if present(c, "group") {
                        extra.push_str(&format!(", group {}", s(c, "group")));
                    }
                    if present(c, "due_reason") {
                        extra.push_str(&format!(" — {}", s(c, "due_reason")));
                    }
                    text.push_str(&format!(
                        "          {}  ({}, profile {}{extra})\n",
                        s(c, "id"),
                        s(c, "type"),
                        s(c, "profile")
                    ));
                }
            }
        }
    }
    let null = Value::Null;
    let g = |c: &Value, k: &str| json::get(c, k).cloned().unwrap_or(Value::Null);
    let certs: Vec<Value> = plan_certs(plan).cloned().collect();
    let doc = json!({
        "dry_run": true, "skipped": skipped, "parallel": parallel,
        "jobs": plan.iter().map(|j| json!({"id": j.id, "nodes": j.nodes.iter().map(|n| n.node.clone()).collect::<Vec<_>>()})).collect::<Vec<_>>(),
        "batches": plan.iter().flat_map(|j| &j.nodes).flat_map(|n| n.batches.iter().map(move |b| json!({
            "node": n.node, "service": b.service,
            "certs": b.certs.iter().map(|c| g(c, "id")).collect::<Vec<_>>(),
        }))).collect::<Vec<_>>(),
        "certs": certs.iter().map(|c| json!({
            "id": g(c, "id"), "node": g(c, "node"), "service": g(c, "service"), "type": g(c, "type"),
            "profile": g(c, "profile"), "route": g(c, "route"), "group": g(c, "group"),
            "due_reason": g(c, "due_reason"),
        })).collect::<Vec<_>>(),
        "routes": group_by(&certs, "route").into_iter().map(|(k, m)| json!({
            "name": k, "certs": m.iter().map(|c| json::get(c, "id").unwrap_or(&null).clone()).collect::<Vec<_>>(),
        })).collect::<Vec<_>>(),
    });
    (head, text, doc)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cert(id: &str, node: &str, svc: &str, group: Option<&str>) -> Value {
        json!({"id": id, "node": node, "service": svc, "group": group, "route": null, "type": "server", "profile": "default"})
    }

    #[test]
    fn jobs_follow_groups_and_hosts() {
        let certs = vec![
            cert("a", "n3", "nginx", Some("g")),
            cert("b", "n1", "nginx", Some("g")),
            cert("c", "n2", "nginx", None),
            cert("d", "n2", "haproxy", None),
            cert("e", "n2", "nginx", None),
            cert("f", "n4", "x", None),
            cert("h", "n5", "x", None),
        ];
        let order: Vec<String> = ["n5", "n2", "n3", "n1", "n4"]
            .iter()
            .map(|s| (*s).to_owned())
            .collect();
        let targets: HashMap<String, String> = [
            ("n4", "1:22:cert"),
            ("n5", "1:22:cert"),
            ("n2", "2:22:cert"),
        ]
        .iter()
        .map(|(a, b)| ((*a).to_owned(), (*b).to_owned()))
        .collect();
        let p = plan(&certs, &order, &targets);
        let shape: Vec<Vec<&str>> = p
            .iter()
            .map(|j| j.nodes.iter().map(|n| n.node.as_str()).collect())
            .collect();
        assert_eq!(shape, vec![vec!["n5", "n4"], vec!["n2"], vec!["n3", "n1"]]);
        let n2 = &p[1].nodes[0];
        assert_eq!(n2.batches.len(), 2);
        assert_eq!(n2.batches[0].service, "nginx");
        assert_eq!(n2.batches[0].certs.len(), 2);
    }
}
