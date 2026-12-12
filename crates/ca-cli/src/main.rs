//! `ca` — the StarWalk CA command line (Rust implementation, in development).
//!
//! Commands move over phase by phase (docs/rust/contract.md). Until a command
//! exists here, the Bash `ca` is the one to use.

use std::process::ExitCode;

use ca_core::{VERSION, exit};

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("version" | "--version" | "-v") => {
            println!("ca v{VERSION}");
            ExitCode::from(exit::OK)
        }
        _ => {
            #[allow(clippy::print_stderr)]
            {
                eprintln!("[✗] Not available in the Rust build of ca yet (v{VERSION})");
            }
            ExitCode::from(exit::USAGE)
        }
    }
}
