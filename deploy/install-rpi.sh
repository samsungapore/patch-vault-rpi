#!/usr/bin/env bash
set -euo pipefail

# Hardened bare-metal installer for Raspberry Pi OS / Debian (arm64 or armv7).
# Usage: sudo ./deploy/install-rpi.sh [path_to_prebuilt_binary]

if [[ "${EUID}" -ne 0 ]]; then
  echo "This script must be run as root: sudo $0" >&2
  exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
PREBUILT_BIN="${1:-}"

echo "[1/5] Creating unprivileged system user 'patchvault'..."
if ! id -u patchvault >/dev/null 2>&1; then
  useradd --system --no-create-home --shell /usr/sbin/nologin patchvault
fi

echo "[2/5] Installing binary to /usr/local/bin/patch-vault..."
if [[ -n "${PREBUILT_BIN}" ]]; then
  if [[ ! -f "${PREBUILT_BIN}" ]]; then
    echo "Binary not found: ${PREBUILT_BIN}" >&2
    exit 1
  fi
  install -m 0755 -o root -g root "${PREBUILT_BIN}" /usr/local/bin/patch-vault
else
  if ! command -v go >/dev/null 2>&1; then
    echo "Go is not installed on this host." >&2
    echo "Either install Go >= 1.24, or cross-compile on a workstation (make build-rpi64) and run:" >&2
    echo "  sudo $0 ./dist/patch-vault-linux-arm64" >&2
    exit 1
  fi
  (cd "${REPO_ROOT}" && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /usr/local/bin/patch-vault ./cmd/patch-vault)
  chown root:root /usr/local/bin/patch-vault
  chmod 0755 /usr/local/bin/patch-vault
fi

echo "[3/5] Preparing directories (/var/lib/patch-vault and /etc/patch-vault)..."
install -d -m 0700 -o patchvault -g patchvault /var/lib/patch-vault
install -d -m 0750 -o root -g patchvault /etc/patch-vault
if [[ ! -f /etc/patch-vault/patch-vault.env ]]; then
  install -m 0640 -o root -g patchvault "${SCRIPT_DIR}/systemd/patch-vault.env.example" /etc/patch-vault/patch-vault.env
fi

echo "[4/5] Installing hardened systemd unit..."
install -m 0644 -o root -g root "${SCRIPT_DIR}/systemd/patch-vault.service" /etc/systemd/system/patch-vault.service
systemctl daemon-reload
systemctl enable patch-vault.service

echo "[5/5] Done."
cat <<'EOF'

Next steps:
  1. Initialize a project (the upload token is printed ONCE):
       sudo -u patchvault /usr/local/bin/patch-vault init-project \
         --data /var/lib/patch-vault \
         --id my-project \
         --title "My Project Releases" \
         --base-url "https://files.example.com" \
         --quota-mb 20480 \
         --max-file-mb 2048

  2. (Optional) Set PATCH_VAULT_DEFAULT_PROJECT=my-project in /etc/patch-vault/patch-vault.env

  3. Start and verify locally:
       sudo systemctl start patch-vault
       sudo systemctl status patch-vault
       curl -sS http://127.0.0.1:3045/healthz

  4. Expose over HTTPS using Cloudflare Tunnel (0 open router ports) or Caddy (see README.md).
EOF
