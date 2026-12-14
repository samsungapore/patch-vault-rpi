#!/usr/bin/env bash
set -euo pipefail

# Backs up critical signing metadata only (Ed25519 private keys + projects.json).
# Published files can always be re-uploaded, whereas losing the Ed25519 signing key
# breaks verification for clients that pinned the public key.
#
# Usage: sudo ./scripts/backup-keys.sh /var/lib/patch-vault ./patch-vault-keys.tar.gz

DATA_DIR="${1:-/var/lib/patch-vault}"
OUT_FILE="${2:-./patch-vault-keys-$(date +%Y%m%d-%H%M%S).tar.gz}"

umask 077
tar -czf "${OUT_FILE}" -C "${DATA_DIR}" keys projects.json
chmod 0600 "${OUT_FILE}"
echo "Backup created (mode 0600): ${OUT_FILE}"
echo "Encrypt and store this archive off-device (contains Ed25519 private signing keys)."
