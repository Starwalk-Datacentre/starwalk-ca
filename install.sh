#!/bin/bash
# install.sh — ca control plane full installer

set -euo pipefail

RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'
CYAN='\033[0;36m'; BOLD='\033[1m'; RESET='\033[0m'

info()    { echo -e "${CYAN}[*]${RESET} $*"; }
ok()      { echo -e "${GREEN}[✓]${RESET} $*"; }
warn()    { echo -e "${YELLOW}[!]${RESET} $*"; }
fail()    { echo -e "${RED}[✗]${RESET} $*"; exit 1; }
heading() { echo -e "\n${BOLD}$*${RESET}"; }

[[ "$EUID" -ne 0 ]] && fail "Run as root or with sudo"

if [[ -f /etc/os-release ]]; then
  . /etc/os-release
  DISTRO_ID="${ID,,}"
  if [[ ! "$DISTRO_ID" =~ ^(ubuntu|debian)$ ]]; then
    fail "Control plane requires Ubuntu or Debian. Detected: $DISTRO_ID"
  fi
else
  fail "Cannot detect OS — /etc/os-release missing"
fi

CA_DIR="/opt/ca"
BIN_DIR="/usr/local/bin"
STEP_VERSION="0.28.7"
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
CRON_FILE="/etc/cron.d/ca-renewal"
LOG_FILE="$CA_DIR/logs/renewal.log"

# Copy code into $CA_DIR. Old command files are removed first so commands
# dropped in a release cannot linger and be run by mistake.
install_cli_files() {
  mkdir -p "$CA_DIR"/{commands,lib/remote}
  rm -f "$CA_DIR/commands/"*.sh "$CA_DIR/lib/"*.sh "$CA_DIR/lib/remote/"*.sh
  cp "$SCRIPT_DIR/ca"                "$CA_DIR/ca"
  cp "$SCRIPT_DIR/commands/"*.sh     "$CA_DIR/commands/"
  cp "$SCRIPT_DIR/lib/"*.sh          "$CA_DIR/lib/"
  cp "$SCRIPT_DIR/lib/remote/"*.sh   "$CA_DIR/lib/remote/"
  chmod 755 "$CA_DIR/ca" "$CA_DIR/commands" "$CA_DIR/lib" "$CA_DIR/lib/remote"
  chmod 644 "$CA_DIR/commands/"*.sh "$CA_DIR/lib/"*.sh "$CA_DIR/lib/remote/"*.sh
  ln -sfn "$CA_DIR/ca" "$BIN_DIR/ca"
}

# ── Existing install: update CLI files only, never re-initialise the CA ─────
if [[ -f "$CA_DIR/config/ca.conf" ]]; then
  heading "Existing CA found at $CA_DIR"
  echo "  Updating CLI files only. The CA, keys, registry and cron are left untouched."
  install_cli_files
  mkdir -p "$CA_DIR/run" && chmod 700 "$CA_DIR/run"
  if ! grep -q '^CA_CHAIN=' "$CA_DIR/config/ca.conf"; then
    warn "ca.conf has no CA_CHAIN — renew will push CA_CERT as root_ca.crt"
  fi
  command -v flock &>/dev/null || apt-get install -y -q util-linux
  ok "CLI updated to $("$CA_DIR/ca" --version)"
  echo "  Nodes enrolled before v0.2 get their SSH host key pinned on first contact."
  echo "  To pin them all now (after checking fingerprints): ca node pin --all"
  exit 0
fi

echo ""
echo -e "${BOLD}╔══════════════════════════════════════════════════════╗${RESET}"
echo -e "${BOLD}║         CA Control Plane Installer                   ║${RESET}"
echo -e "${BOLD}╚══════════════════════════════════════════════════════╝${RESET}"
echo ""

heading "Step 1 — Dependencies"

info "Updating apt..."
apt-get update -q

info "Installing required packages..."
apt-get install -y -q \
  curl \
  jq \
  sshpass \
  openssl \
  openssh-client \
  util-linux \
  bsdextrautils

ok "Dependencies installed"

if command -v step &>/dev/null; then
  ok "step CLI already installed: $(step version 2>/dev/null | head -1)"
else
  info "Installing step CLI v${STEP_VERSION}..."

  ARCH="$(uname -m)"
  case "$ARCH" in
    x86_64)  STEP_ARCH="amd64" ;;
    aarch64) STEP_ARCH="arm64" ;;
    *) fail "Unsupported architecture: $ARCH" ;;
  esac

  STEP_URL="https://dl.smallstep.com/gh-release/cli/gh-release-header/v${STEP_VERSION}/step_linux_${STEP_VERSION}_${STEP_ARCH}.tar.gz"
  curl -fsSL "$STEP_URL" -o /tmp/step.tar.gz
  tar xzf /tmp/step.tar.gz -C /tmp
  cp "/tmp/step_${STEP_VERSION}/bin/step" "$BIN_DIR/step"
  chmod +x "$BIN_DIR/step"
  ln -sf "$BIN_DIR/step" "$BIN_DIR/step-cli" 2>/dev/null || true
  rm -rf /tmp/step.tar.gz "/tmp/step_${STEP_VERSION}"

  ok "step CLI installed: $(step version 2>/dev/null | head -1)"
fi

heading "Step 2 — CA Identity"

echo ""
echo "  Configure your Certificate Authority identity."
echo "  This is used in all issued certificates and the CA banner."
echo ""

while true; do
  read -rp "  Datacenter / CA name (e.g. SkillHive Datacenter): " CA_NAME
  [[ -n "$CA_NAME" ]] && break
  warn "Name cannot be empty"
done

while true; do
  HOST_DOMAIN="$(hostname -d 2>/dev/null || true)"
  DEFAULT_DNS="ca.${HOST_DOMAIN:-internal}"
  read -rp "  CA internal DNS hostname [$DEFAULT_DNS]: " CA_DNS
  CA_DNS="${CA_DNS:-$DEFAULT_DNS}"
  [[ -n "$CA_DNS" ]] && break
done

read -rp "  CA listening port [9000]: " CA_PORT
CA_PORT="${CA_PORT:-9000}"

while true; do
  read -rp "  Provisioner email (admin contact): " CA_PROVISIONER
  [[ "$CA_PROVISIONER" =~ ^[^@]+@[^@]+\.[^@]+$ ]] && break
  warn "Enter a valid email address"
done

echo ""
echo "  Set a passphrase to encrypt the root CA key."
echo "  This is the single most sensitive secret in your infrastructure."
echo "  Store it somewhere safe (password manager, offline)."
echo ""
while true; do
  read -rsp "  Root CA key passphrase: " CA_PASSPHRASE; echo ""
  read -rsp "  Confirm passphrase:      " CA_PASSPHRASE2; echo ""
  [[ "$CA_PASSPHRASE" == "$CA_PASSPHRASE2" ]] && break
  warn "Passphrases do not match — try again"
done

echo ""
read -rp "  Daily renewal hour in UTC [3] (0-23): " RENEW_HOUR
RENEW_HOUR="${RENEW_HOUR:-3}"
if ! [[ "$RENEW_HOUR" =~ ^[0-9]+$ ]] || (( RENEW_HOUR > 23 )); then
  warn "Invalid hour — defaulting to 3"
  RENEW_HOUR=3
fi

echo ""
echo "  ┌─────────────────────────────────────────────────┐"
echo "  │  CA Name:       $CA_NAME"
echo "  │  DNS:           $CA_DNS"
echo "  │  Port:          $CA_PORT"
echo "  │  Provisioner:   $CA_PROVISIONER"
echo "  │  Renewal cron:  daily at ${RENEW_HOUR}:00 UTC"
echo "  └─────────────────────────────────────────────────┘"
echo ""
read -rp "  Proceed with installation? [Y/n] " confirm
[[ "$confirm" =~ ^[Nn]$ ]] && echo "Aborted." && exit 0

heading "Step 3 — Directory Structure"

info "Creating CA directory structure at $CA_DIR..."

mkdir -p "$CA_DIR"/{commands,lib,config,keys,logs,run}
chmod 700 "$CA_DIR"
chmod 700 "$CA_DIR/keys"
chmod 700 "$CA_DIR/config"
chmod 755 "$CA_DIR/commands"
chmod 755 "$CA_DIR/lib"
chmod 755 "$CA_DIR/logs"
chmod 700 "$CA_DIR/run"

[[ ! -f "$CA_DIR/config/nodes.json" ]] && echo '{"nodes":[],"routes":[]}' > "$CA_DIR/config/nodes.json"
touch "$CA_DIR/config/known_hosts"
chmod 600 "$CA_DIR/config/nodes.json"

ok "Directory structure ready"

heading "Step 4 — Install CLI Files"

info "Copying CLI files..."

install_cli_files

ok "CLI installed to $BIN_DIR/ca"

heading "Step 5 — Initialise Step CA"

info "Initialising CA: '$CA_NAME'..."
echo ""

PASS_TMP=$(mktemp)
echo "$CA_PASSPHRASE" > "$PASS_TMP"
chmod 600 "$PASS_TMP"

step ca init \
  --name          "$CA_NAME" \
  --dns           "$CA_DNS" \
  --address       ":${CA_PORT}" \
  --provisioner   "$CA_PROVISIONER" \
  --password-file "$PASS_TMP"

echo ""
ok "CA initialised"

heading "Step 6 — Encrypt and Secure Root CA Key"

ROOT_CA_KEY="$HOME/.step/secrets/root_ca_key"
ROOT_CA_CERT="$HOME/.step/certs/root_ca.crt"
ENCRYPTED_KEY="$CA_DIR/keys/root_ca_key.enc"
CA_PASS_FILE="$CA_DIR/config/ca_pass.txt"

info "Encrypting root CA key with AES-256-CBC..."

openssl enc -aes-256-cbc -pbkdf2 -iter 600000 \
  -in  "$ROOT_CA_KEY" \
  -out "$ENCRYPTED_KEY" \
  -pass "file:$PASS_TMP"

chmod 600 "$ENCRYPTED_KEY"

cp "$PASS_TMP" "$CA_PASS_FILE"
chmod 600 "$CA_PASS_FILE"
chown root:root "$CA_PASS_FILE"

if openssl enc -aes-256-cbc -pbkdf2 -iter 600000 -d \
  -in "$ENCRYPTED_KEY" -pass "file:$CA_PASS_FILE" > /dev/null 2>&1; then
  ok "Encryption verified — key decrypts successfully"
else
  fail "Encryption verification failed — do not proceed"
fi

# Shred the plaintext temp passphrase file
shred -u "$PASS_TMP" 2>/dev/null || rm -f "$PASS_TMP"

# Warn about plaintext key still in step's default location
warn "The plaintext root_ca_key still exists at: $ROOT_CA_KEY"
warn "The encrypted copy is at: $ENCRYPTED_KEY"
echo ""
read -rp "  Shred the plaintext key now? (recommended) [Y/n] " shred_confirm
if [[ ! "$shred_confirm" =~ ^[Nn]$ ]]; then
  shred -u "$ROOT_CA_KEY" 2>/dev/null || rm -f "$ROOT_CA_KEY"
  ok "Plaintext key shredded"
  warn "Renewal will decrypt from $ENCRYPTED_KEY automatically"
  warn "If you lose the passphrase, the CA cannot sign new certs"
else
  warn "Plaintext key kept at $ROOT_CA_KEY — consider securing it"
fi

cat > "$CA_DIR/config/ca.conf" << CONF
CA_NAME="$CA_NAME"
CA_DNS="$CA_DNS"
CA_PORT="$CA_PORT"
CA_PROVISIONER="$CA_PROVISIONER"
CA_CERT="$ROOT_CA_CERT"
CA_CHAIN="$ROOT_CA_CERT"
CA_KEY_ENC="$ENCRYPTED_KEY"
CA_PASS_FILE="$CA_PASS_FILE"
LOCAL_CERT_DIR="/etc/certs"
REMOTE_CERT_DIR="/etc/certs"
CONF

chmod 600 "$CA_DIR/config/ca.conf"
ok "CA config written to $CA_DIR/config/ca.conf"

heading "Step 7 — Configure Cron for Automatic Renewal"

info "Writing cron job for daily renewal at ${RENEW_HOUR}:00 UTC..."

JITTER=$((RANDOM % 30))

cat > "$CRON_FILE" << CRON

SHELL=/bin/bash
PATH=/usr/local/sbin:/usr/local/bin:/sbin:/bin:/usr/sbin:/usr/bin

${JITTER} ${RENEW_HOUR} * * * root $BIN_DIR/ca renew --all >> $LOG_FILE 2>&1
CRON

chmod 644 "$CRON_FILE"
ok "Cron job written to $CRON_FILE"
ok "Renewal scheduled: daily at ${RENEW_HOUR}:${JITTER} UTC"

heading "Step 8 — Finalise Permissions"

chown -R root:root "$CA_DIR"
chmod 700 "$CA_DIR/keys"
chmod 600 "$CA_DIR/keys/"* 2>/dev/null || true
chmod 700 "$CA_DIR/config"
chmod 600 "$CA_DIR/config/"*
chmod 644 "$CA_DIR/commands/"*.sh "$CA_DIR/lib/"*.sh "$CA_DIR/lib/remote/"*.sh
chmod 700 "$CA_DIR/run"

ok "Permissions locked down"

heading "Done"

echo ""
echo -e "${BOLD}╔══════════════════════════════════════════════════════════════╗${RESET}"
echo -e "${BOLD}║  CA Control Plane Ready                                      ║${RESET}"
echo -e "${BOLD}╚══════════════════════════════════════════════════════════════╝${RESET}"
echo ""
echo "  CA Name:         $CA_NAME"
echo "  CA DNS:          $CA_DNS"
echo "  Root cert:       $ROOT_CA_CERT"
echo "  Encrypted key:   $ENCRYPTED_KEY"
echo "  Pass file:       $CA_PASS_FILE"
echo "  Registry:        $CA_DIR/config/nodes.json"
echo "  Renewal cron:    daily at ${RENEW_HOUR}:${JITTER} UTC → $LOG_FILE"
echo ""
echo "  Next steps:"
echo ""
echo "  1. On each node, run the node installer (node/install.sh in this repo)"
echo "  2. Enroll it with the values it prints:"
echo "       ca node add <name> --ip <ip> --port 2222 --user <bootstrap-user> --pass-file <file>"
echo "  3. Add a service and a route, then issue certs:"
echo "       ca service add nginx --node <name> --reload 'sudo /usr/bin/systemctl reload nginx'"
echo "       ca route add <route> --domain <d> --outreach <node> --app <node> --app-ip <ip>"
echo "       ca renew --route <route>"
echo "  4. Check status anytime: ca status"
echo ""
echo "  This source checkout is no longer needed: $SCRIPT_DIR"
echo -e "  ${YELLOW}Keep the CA passphrase stored safely offline.${RESET}"
echo -e "  ${YELLOW}It is the only thing that can sign new certificates.${RESET}"
echo ""