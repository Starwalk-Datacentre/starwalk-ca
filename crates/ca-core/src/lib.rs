//! Shared building blocks of StarWalk CA: configuration, the registry and
//! state files, templates, output and exit codes.

pub mod exit;

/// The version every StarWalk CA binary reports (`ca version`, the agent's `hello`).
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
