#!/bin/bash
# crates/ca-cli/spec/additions.sh — what 2.0 adds to the 1.2.2 command line.
#
# extract.sh reads every command's flags from the Bash declarations, then calls
# spec_additions for it. Each addition here is a deliberate change of the
# compatibility contract, listed in docs/rust/contract.md ("Deliberate changes"),
# with the recordings it changes in tests/golden/expected-2.0/.
#
# spec_reword rewrites help text that 1.2.2 wrote about itself and that 2.0 makes
# untrue (every description, flag help, noun usage and the overview pass through it).

spec_additions() {
  case "$1" in
    backup)
      cli_opt --format str FORMAT "v2 (the default: authenticated, AES-256-GCM) or legacy (what 1.2.x reads, for a rollback)" v2 ;;
  esac
}

# spec_reword <text> — the text as 2.0 shows it
spec_reword() {
  local t="$1"
  # `ca tui` draws itself (ratatui): gum is not needed, by 2.0 or by anything else
  t="${t// (needs gum)./.}"
  t="${t// (needs gum);/;}"
  t="${t//(no gum, no terminal needed)/(no terminal needed)}"
  printf '%s' "$t"
}
