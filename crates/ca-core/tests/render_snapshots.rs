//! What the renderer prints, kept as plain files in `tests/snapshots/`, at 60, 80 and 120
//! columns and piped, with and without colour. A change to how output looks shows up as a change
//! to one of these files, in the diff of the pull request that makes it.
//!
//! Escape characters are written as `␛` so the files read like the screen. To accept a change on
//! purpose: `UPDATE_SNAPSHOTS=1 cargo test -p ca-core --test render_snapshots`, then read the diff.

#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)]

use std::path::PathBuf;

use ca_core::render::{Block, Cell, Column, Layout, Mark, Status, Style, Table, Tone, relative};

fn snapshot(name: &str, actual: &str) {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/snapshots")
        .join(format!("{name}.txt"));
    let shown = actual.replace('\x1b', "␛");
    if std::env::var_os("UPDATE_SNAPSHOTS").is_some() {
        std::fs::write(&path, &shown).expect("writes the snapshot");
        return;
    }
    let want = std::fs::read_to_string(&path).unwrap_or_else(|_| {
        panic!(
            "no snapshot {name}: UPDATE_SNAPSHOTS=1 cargo test -p ca-core --test render_snapshots"
        )
    });
    assert_eq!(
        shown, want,
        "{name} changed. If that is meant: UPDATE_SNAPSHOTS=1 cargo test -p ca-core --test render_snapshots"
    );
}

struct Row {
    id: &'static str,
    node: &'static str,
    service: &'static str,
    status: Status,
    expires: Option<i64>,
    renewed: Option<i64>,
    ty: &'static str,
    profile: &'static str,
    group: &'static str,
    not_after: &'static str,
}

impl Row {
    #[allow(clippy::too_many_arguments)]
    fn new(
        id: &'static str,
        node: &'static str,
        service: &'static str,
        status: Status,
        expires: Option<i64>,
        renewed: Option<i64>,
        ty: &'static str,
        profile: &'static str,
        group: &'static str,
        not_after: &'static str,
    ) -> Self {
        Self {
            id,
            node,
            service,
            status,
            expires,
            renewed,
            ty,
            profile,
            group,
            not_after,
        }
    }
}

/// The certs of a small datacentre, in the order `ca cert ls` will show them: worst first.
fn certs() -> Table {
    let mut t = Table::new(vec![
        Column::new("CERT", 10).keep().shrink(),
        Column::new("NODE", 7),
        Column::new("SERVICE", 6),
        Column::new("STATUS", 10).keep(),
        Column::new("EXPIRES", 8),
        Column::new("RENEWED", 5),
        Column::new("TYPE", 3),
        Column::new("PROFILE", 2),
        Column::new("GROUP", 1),
        Column::new("NOT AFTER", 1).wide(),
    ]);
    let h = 3600;
    // id, node, service, status, expires in, renewed, type, profile, group, not after
    let rows = [
        Row::new(
            "db-replica-eu-west-02.internal.example",
            "db-03",
            "postgres",
            Status::Expired,
            Some(-5 * h),
            Some(-7 * 24 * h),
            "server",
            "default",
            "",
            "2026-12-15T09:00:00Z",
        ),
        Row::new(
            "api-internal-2",
            "app-01",
            "nginx",
            Status::Failing,
            Some(30 * h),
            Some(-2 * h),
            "both",
            "mtls-short",
            "",
            "2026-12-17T10:00:00Z",
        ),
        Row::new(
            "api-internal-1",
            "app-01",
            "nginx",
            Status::Expiring,
            Some(8 * h),
            Some(-6 * 24 * h),
            "server",
            "default",
            "",
            "2026-12-15T22:00:00Z",
        ),
        Row::new(
            "web-outreach",
            "outreach-01",
            "nginx",
            Status::RenewDue,
            Some(40 * h),
            Some(-5 * 24 * h),
            "client",
            "default",
            "web/outreach",
            "2026-12-17T12:00:00Z",
        ),
        Row::new(
            "web-app",
            "app-02",
            "haproxy",
            Status::Ok,
            Some(6 * 24 * h),
            Some(-h),
            "server",
            "default",
            "web/app",
            "2026-12-21T14:00:00Z",
        ),
        Row::new(
            "old-batch-job",
            "app-03",
            "generic",
            Status::Disabled,
            None,
            None,
            "client",
            "default",
            "",
            "",
        ),
    ];
    let when = |v: Option<i64>| v.map_or_else(Cell::none, |s| Cell::plain(relative(s)));
    let or_dash = |v: &str| if v.is_empty() { Cell::none() } else { v.into() };
    for r in rows {
        t.row(vec![
            r.id.into(),
            r.node.into(),
            r.service.into(),
            r.status.cell(),
            if r.status == Status::Disabled {
                Cell::none()
            } else {
                when(r.expires)
            },
            when(r.renewed),
            r.ty.into(),
            r.profile.into(),
            or_dash(r.group),
            or_dash(r.not_after),
        ]);
    }
    t
}

fn style(width: Option<usize>, color: bool, unicode: bool) -> Style {
    Style {
        color,
        unicode,
        width,
    }
}

#[test]
fn certs_at_each_width_without_colour() {
    for (name, width) in [
        ("w60", Some(60)),
        ("w80", Some(80)),
        ("w120", Some(120)),
        ("piped", None),
    ] {
        snapshot(
            &format!("certs-{name}-plain"),
            &certs().render(&style(width, false, true), Layout::default()),
        );
    }
}

#[test]
fn certs_at_each_width_with_colour() {
    for (name, width) in [
        ("w60", Some(60)),
        ("w80", Some(80)),
        ("w120", Some(120)),
        ("piped", None),
    ] {
        snapshot(
            &format!("certs-{name}-color"),
            &certs().render(&style(width, true, true), Layout::default()),
        );
    }
}

#[test]
fn certs_wide_ascii_and_without_headers() {
    snapshot(
        "certs-wide",
        &certs().render(
            &style(Some(60), false, true),
            Layout {
                wide: true,
                headers: true,
            },
        ),
    );
    snapshot(
        "certs-ascii-w60",
        &certs().render(&style(Some(60), false, false), Layout::default()),
    );
    snapshot(
        "certs-no-headers",
        &certs().render(
            &style(None, false, true),
            Layout {
                wide: false,
                headers: false,
            },
        ),
    );
    snapshot("certs-names", &certs().names(0));
    // narrower than the name and the status: the long name is shortened in the middle
    snapshot(
        "certs-w40-plain",
        &certs().render(&style(Some(40), false, true), Layout::default()),
    );
}

#[test]
fn the_marks_in_each_style() {
    let mut out = String::new();
    for (label, st) in [
        ("utf-8, colour", style(None, true, true)),
        ("utf-8", style(None, false, true)),
        ("ascii", style(None, false, false)),
    ] {
        out.push_str(&format!("{label}\n"));
        for (mark, text) in [
            (Mark::Success, "CA created"),
            (Mark::Warning, "the passphrase is kept in a plain file"),
            (Mark::Error, "no route named web"),
            (Mark::Progress, "renewing 3 certs"),
        ] {
            out.push_str(&format!("  {} {text}\n", st.mark(mark)));
        }
        out.push_str(&format!(
            "  {}  {}  {}  {}\n\n",
            st.paint(Tone::Structure, "title"),
            st.paint(Tone::Secondary, "dim"),
            st.paint(Tone::Good, "good"),
            st.paint(Tone::Broken, "broken"),
        ));
    }
    snapshot("marks", &out);
}

#[test]
fn a_show_block() {
    let block = Block::new()
        .title("api-internal-2")
        .pair(
            "status",
            vec![
                Status::Failing.cell(),
                Cell::plain("expires in 18h"),
                Cell::toned("2026-12-16T06:00:00Z", Tone::Secondary),
            ],
        )
        .text("node/service", "app-01 / nginx")
        .text("type", "server")
        .text("sans", "api2.test, 10.0.0.2")
        .pair("route", vec![Cell::none()])
        .text(
            "profile",
            "default (7d lifetime, renew at 56h left, ec-p256)",
        )
        .gap()
        .text("last renewed", "6d ago")
        .pair(
            "last error",
            vec![Cell::toned("ssh timeout (3 in a row)", Tone::Broken)],
        );
    snapshot("block-plain", &block.render(&Style::PLAIN));
    snapshot("block-color", &block.render(&style(None, true, true)));
}
