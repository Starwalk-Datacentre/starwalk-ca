//! `ca-agent-priv` — the agent's root half: validate or reload a registered
//! service, change key ownership. In development: refuses everything.

use std::process::ExitCode;

use ca_core::exit;

fn main() -> ExitCode {
    println!("ERR this agent build does not implement any verb yet");
    ExitCode::from(exit::USAGE)
}
