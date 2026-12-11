#!/bin/bash
# crates/ca-cli/spec/additions.sh — what 2.0 adds to the 1.2.2 command line.
#
# extract.sh reads every command's flags from the Bash declarations, then calls
# spec_additions for it. Each addition here is a deliberate change of the
# compatibility contract, listed in docs/rust/contract.md ("Deliberate changes"),
# with the recordings it changes in tests/golden/expected-2.0/.

spec_additions() {
  case "$1" in
    backup)
      cli_opt --format str FORMAT "v2 (the default: authenticated, AES-256-GCM) or legacy (what 1.2.x reads, for a rollback)" v2 ;;
  esac
}
