#!/bin/bash
# lib/distro.sh
# Sets DISTRO_* / PKG_INSTALL / *_SERVICE globals for scripts that source it.
# shellcheck disable=SC2034

detect_distro() {
  if [[ ! -f /etc/os-release ]]; then
    echo "[✗] Cannot detect OS — /etc/os-release missing" >&2
    exit 1
  fi

  . /etc/os-release
  DISTRO_ID="${ID,,}"
  DISTRO_ID_LIKE="${ID_LIKE,,}"

  if [[ "$DISTRO_ID" =~ ^(ubuntu|debian|linuxmint|pop)$ ]] \
  || [[ "$DISTRO_ID_LIKE" =~ debian ]]; then
    DISTRO_FAMILY="debian"
    PKG_INSTALL="apt-get install -y -q"
    SSH_SERVICE="ssh"

  elif [[ "$DISTRO_ID" =~ ^(rhel|centos|almalinux|rocky|fedora|ol)$ ]] \
  || [[ "$DISTRO_ID_LIKE" =~ rhel|fedora ]]; then
    DISTRO_FAMILY="rhel"
    PKG_INSTALL="dnf install -y -q"
    SSH_SERVICE="sshd"

  elif [[ "$DISTRO_ID" =~ ^(arch|manjaro|endeavouros|garuda)$ ]] \
  || [[ "$DISTRO_ID_LIKE" =~ arch ]]; then
    DISTRO_FAMILY="arch"
    PKG_INSTALL="pacman -S --noconfirm --needed"
    SSH_SERVICE="sshd"

  else
    echo "[!] Unknown distro: $DISTRO_ID — defaulting to sshd" >&2
    DISTRO_FAMILY="unknown"
    PKG_INSTALL=""
    SSH_SERVICE="sshd"
  fi

  NGINX_SERVICE="nginx"
}

detect_distro