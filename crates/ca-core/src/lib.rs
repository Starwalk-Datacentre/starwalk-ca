//! Shared building blocks of StarWalk CA: paths, output, validation, time,
//! the shipped templates, and exit codes.

pub mod embedded;
pub mod exit;
pub mod out;
pub mod paths;
pub mod time;
pub mod valid;

/// The version every StarWalk CA binary reports (`ca version`, the agent's `hello`).
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
