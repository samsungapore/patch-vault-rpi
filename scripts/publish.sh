#!/usr/bin/env bash
set -euo pipefail

# Publishes a release artifact to patch-vault with end-to-end SHA-256 verification.
#
# Usage:
#   PATCH_URL="https://files.example.com" PATCH_PROJECT="my-project" PATCH_TOKEN="pv_..." \
#     ./scripts/publish.sh ./release-v1.0.zip "1.0.0"
#
# Cloudflare Tunnel tip: Cloudflare's free tier caps inbound HTTP upload requests at
# 100 MiB. For larger files, run this script directly on the host over SSH with
# PATCH_URL="http://127.0.0.1:3045" — generated URLs inside manifest.json and .torrent
# files will still use the project's configured public HTTPS --base-url.

FILE="${1:-}"
VERSION="${2:-}"

if [[ -z "${FILE}" || ! -f "${FILE}" ]]; then
  echo "Usage: PATCH_URL=... PATCH_PROJECT=... PATCH_TOKEN=... $0 <file> [version]" >&2
  exit 2
fi
: "${PATCH_URL:?Set PATCH_URL (e.g. https://files.example.com or http://127.0.0.1:3045)}"
: "${PATCH_PROJECT:?Set PATCH_PROJECT (e.g. my-project)}"
: "${PATCH_TOKEN:?Set PATCH_TOKEN}"

BASENAME="$(basename "${FILE}")"
if command -v sha256sum >/dev/null 2>&1; then
  SHA256="$(sha256sum "${FILE}" | awk '{print $1}')"
else
  SHA256="$(shasum -a 256 "${FILE}" | awk '{print $1}')"
fi

QUERY="latest=true"
if [[ -n "${VERSION}" ]]; then
  QUERY="${QUERY}&version=${VERSION}"
fi

echo "Uploading ${BASENAME} (sha256=${SHA256})..." >&2
curl --fail-with-body -sS -X PUT \
  -H "Authorization: Bearer ${PATCH_TOKEN}" \
  -H "X-File-SHA256: ${SHA256}" \
  --data-binary "@${FILE}" \
  "${PATCH_URL%/}/v1/p/${PATCH_PROJECT}/files/${BASENAME}?${QUERY}"
echo
