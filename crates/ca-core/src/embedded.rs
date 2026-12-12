//! Files compiled into the binary: the shipped templates and the shell
//! completion scripts (see build.rs).

include!(concat!(env!("OUT_DIR"), "/embedded.rs"));

/// Names of the shipped templates of one kind (`services`, `profiles` or
/// `snippets`), sorted. Services and profiles are `<name>.conf` files;
/// snippets are directories.
pub fn shipped_names(kind: &str) -> Vec<&'static str> {
    let mut names: Vec<&str> = SHIPPED
        .iter()
        .filter_map(|(path, _)| {
            let rest = path.strip_prefix(kind)?.strip_prefix('/')?;
            if kind == "snippets" {
                rest.split_once('/').map(|(dir, _)| dir)
            } else if rest.contains('/') {
                None
            } else {
                rest.strip_suffix(".conf")
            }
        })
        .collect();
    names.sort_unstable();
    names.dedup();
    names
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_shipped_templates_are_embedded() {
        assert!(shipped_names("services").contains(&"nginx"));
        assert!(shipped_names("profiles").contains(&"default"));
        assert!(shipped_names("snippets").contains(&"nginx"));
        assert!(COMPLETION_BASH.contains("complete"));
    }
}
