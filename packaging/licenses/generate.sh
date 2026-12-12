#!/bin/bash
# packaging/licenses/generate.sh — regenerate THIRD_PARTY_LICENSES.md (needs cargo-about:
# `cargo install --locked cargo-about --features cli`). Run from anywhere in the repository.
set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$root"
cargo about generate --locked --workspace --offline --fail \
  -c packaging/licenses/about.toml packaging/licenses/about.hbs -o THIRD_PARTY_LICENSES.md
# Some crates ship their licence with CRLF line endings or trailing spaces: normalise them,
# so the file is plain LF text (.editorconfig) and survives a patch or a diff unchanged.
sed -i -e 's/\r$//' -e 's/[[:space:]]*$//' THIRD_PARTY_LICENSES.md
sed -i -e :a -e '/^\n*$/{$d;N;ba' -e '}' THIRD_PARTY_LICENSES.md
echo "THIRD_PARTY_LICENSES.md: $(grep -c '^### ' THIRD_PARTY_LICENSES.md) licence texts"
