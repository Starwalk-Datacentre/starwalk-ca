#!/bin/bash
# commands/completion.sh — ca completion bash|zsh
#
# Prints the completion script (generated into completions/ by packaging/gen-completions.sh):
#   source <(ca completion bash)                      # this shell
#   ca completion zsh > "${fpath[1]}/_ca"             # zsh, once
# Package and install.sh installs put the files where the shells look for them already.

cmd_completion() {
  local SHELL_NAME=""
  cli_begin "completion" "Print the shell completion script for bash or zsh." ""
  cli_arg SHELL_NAME
  cli_example "source <(ca completion bash)"
  cli_example "ca completion zsh > \"\${fpath[1]}/_ca\""
  cli_parse "$@"
  case "$SHELL_NAME" in
    bash) cat "$CA_CODE_DIR/completions/ca.bash" ;;
    zsh)  cat "$CA_CODE_DIR/completions/_ca" ;;
    "")   _cli_usage_error "Say which shell: bash or zsh" ;;
    *)    _cli_usage_error "No completion script for '$SHELL_NAME' (bash and zsh are provided)" ;;
  esac
}
