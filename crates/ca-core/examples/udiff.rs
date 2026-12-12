//! `udiff <old> <new>`: the dry-run diff of two files, for comparing with GNU
//! diff (tests/rust/diff-vs-gnu.py). A test tool; not part of any binary.

#![allow(clippy::print_stderr)] // a test tool reports its own usage errors

use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [old, new] = args.as_slice() else {
        eprintln!("usage: udiff <old> <new>");
        return ExitCode::from(64);
    };
    match (std::fs::read_to_string(old), std::fs::read_to_string(new)) {
        (Ok(a), Ok(b)) => {
            print!(
                "{}",
                ca_core::diff::unified(&a, &b, "nodes.json", "nodes.json (proposed)")
            );
            ExitCode::SUCCESS
        }
        _ => {
            eprintln!("udiff: cannot read the files");
            ExitCode::from(1)
        }
    }
}
