//! `ca-agent` — the only program the control plane can run on a node (an ssh
//! forced command). Protocol: docs/agent-protocol.md. In development: every
//! request is refused until the verbs move over (phase 3).

use std::process::ExitCode;

use ca_core::exit;

fn main() -> ExitCode {
    println!("ERR this agent build does not implement any verb yet");
    ExitCode::from(exit::USAGE)
}
