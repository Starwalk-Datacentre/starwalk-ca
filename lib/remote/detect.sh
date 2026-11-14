# shellcheck shell=bash
# lib/remote/detect.sh — runs on a node during enrollment (piped to bash).
# Prints one sentinel line so banners/MOTDs can't confuse the parser.
. /etc/os-release
DISTRO_ID="${ID,,}"
DISTRO_ID_LIKE="${ID_LIKE:-}"
DISTRO_ID_LIKE="${DISTRO_ID_LIKE,,}"

if [[ "$DISTRO_ID" =~ ^(ubuntu|debian|linuxmint|pop)$ ]] || [[ "$DISTRO_ID_LIKE" =~ debian ]]; then
  FAMILY="debian"; SSH_SVC="ssh"
elif [[ "$DISTRO_ID" =~ ^(rhel|centos|almalinux|rocky|fedora|ol)$ ]] || [[ "$DISTRO_ID_LIKE" =~ rhel|fedora ]]; then
  FAMILY="rhel"; SSH_SVC="sshd"
elif [[ "$DISTRO_ID" =~ ^(arch|manjaro|endeavouros|garuda)$ ]] || [[ "$DISTRO_ID_LIKE" =~ arch ]]; then
  FAMILY="arch"; SSH_SVC="sshd"
else
  FAMILY="unknown"; SSH_SVC="sshd"
fi

echo "RESULT:${FAMILY}|${SSH_SVC}"
