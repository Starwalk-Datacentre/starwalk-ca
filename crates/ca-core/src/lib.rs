//! Shared building blocks of StarWalk CA: paths, configuration, the registry
//! and state files, templates, output, validation, time and exit codes.

pub mod archive;
pub mod audit;
pub mod b64;
pub mod conf;
pub mod diff;
pub mod embedded;
pub mod exit;
pub mod ha;
pub mod json;
pub mod out;
pub mod paths;
pub mod registry;
pub mod render;
pub mod secret;
pub mod state;
pub mod store;
pub mod table;
pub mod templates;
pub mod time;
pub mod upgrade;
pub mod valid;

#[cfg(test)]
mod testutil;

/// The version every StarWalk CA binary reports (`ca version`, the agent's `hello`).
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// A command stops: print `msg` as an error (if not empty) and exit with `code`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fail {
    pub code: u8,
    pub msg: String,
}

impl Fail {
    pub fn new(code: u8, msg: String) -> Self {
        Self { code, msg }
    }

    /// Exit with a code and nothing printed (the reason was printed already).
    pub fn quiet(code: u8) -> Self {
        Self {
            code,
            msg: String::new(),
        }
    }
}
