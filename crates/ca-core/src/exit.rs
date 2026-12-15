//! Exit codes. They are part of the command-line contract (docs/cli.md).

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
    fn codes_match_the_documented_contract() {
        let doc = include_str!("../../../docs/cli.md");
        for code in [OK, FAIL, ALL_FAIL, PRECOND, USAGE] {
            assert!(
                doc.contains(&format!("| {code} ")) || doc.contains(&format!("`{code}`")),
                "docs/cli.md does not list exit code {code}"
            );
        }
    }
}
