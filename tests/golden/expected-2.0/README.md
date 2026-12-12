# Recordings where 2.0 differs from 1.2.2 on purpose

`capture.sh --check` with `CA_BIN` set to another `ca` compares against
`expected/`, except that a file here replaces the one of the same name there.
Each file belongs to a deliberate change listed in docs/rust/contract.md
("Deliberate changes"); nothing else may be put here.

- `005-help-backup.txt`: `ca backup --format v2|legacy`
- `001-help.txt`, `003-no-args.txt`, `065-help-tui.txt`: `ca tui` no longer needs gum
