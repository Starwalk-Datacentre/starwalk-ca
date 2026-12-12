//! Exit codes. They are part of the command-line contract (docs/cli.md) and
//! match the Bash implementation's `EX_*` constants in lib/core.sh.

/// Success.
pub const OK: u8 = 0;
/// Failed (`renew`: some targets failed).
pub const FAIL: u8 = 1;
/// `renew`: every target failed.
pub const ALL_FAIL: u8 = 2;
/// A precondition was not met: config, CA key, lock, unknown target.
pub const PRECOND: u8 = 3;
/// Bad flags or arguments.
pub const USAGE: u8 = 64;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes_match_the_bash_implementation() {
        let core = include_str!("../../../lib/core.sh");
        for (name, code) in [
            ("EX_OK", OK),
            ("EX_FAIL", FAIL),
            ("EX_ALLFAIL", ALL_FAIL),
            ("EX_PRECOND", PRECOND),
            ("EX_USAGE", USAGE),
        ] {
            let line = format!("{name}={code} ");
            assert!(core.contains(&line), "lib/core.sh has no `{line}`");
        }
    }
}
