# zsh-tab.zsh <completion-dir> <line> <expected-substring>
# Types <line> + Tab into a real interactive zsh that loads <completion-dir>/_ca; exit 0 once the
# completion output contains <expected-substring> (polls up to 10 s).
zmodload zsh/zpty
dir="$1" line="$2" want="$3"
zdump="$(mktemp -u)"
zpty -b z "zsh -f -i"
zpty -w z "PS1='%'; stty rows 50 cols 150; COLUMNS=150; LINES=50; fpath=($dir \$fpath); autoload -Uz compinit; compinit -u -d $zdump; stty -echo; setopt autolist nolistambiguous nobeep; zstyle ':completion:*' list-prompt ''; zstyle ':completion:*' menu no; print R\"\"EADY"
out=""; for i in {1..60}; do zpty -r -t z chunk && out+="$chunk"; [[ "$out" == *READY* ]] && break; sleep 0.2; done
sleep 1      # let zle draw its first prompt: input that arrives before it is not completed
while zpty -r -t z chunk; do :; done
zpty -w -n z "$line"$'\t'
out=""
for i in {1..50}; do
  while zpty -r -t z chunk; do out+="$chunk"; done
  [[ "$out" == *"$want"* ]] && { zpty -d z; rm -f "$zdump"; exit 0 }
  sleep 0.2
done
zpty -d z; rm -f "$zdump"
print -u2 -- "zsh did not offer '$want' after '$line'; got: ${out//$'\r'/}"
exit 1
