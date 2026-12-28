## What changes for an operator

<!-- What was wrong or missing, and what is different now. Link the issue if there is one. -->

## How it was tested

<!-- Commands you ran, and on which system. -->

## Checklist

- [ ] One topic
- [ ] A test covers the change (or it only changes documentation)
- [ ] Rust: `cargo fmt --all --check`, `cargo clippy --locked --workspace --all-targets --all-features -- -D warnings` and `cargo test --locked --workspace --all-features` pass
- [ ] Commands, `--json`, exit codes, files and protocols keep to `docs/rust/contract.md`, or it changes in this PR
- [ ] `cargo deny --locked check` passes, if a dependency changed
- [ ] A line in the top section of `CHANGELOG.md`, if users will notice
- [ ] Documentation and `--help` match the new behaviour
- [ ] `crates/ca-cli/src/spec_data.rs` was updated, if a command or flag changed (completions follow from it)
- [ ] No secrets, host names or private addresses in the diff
