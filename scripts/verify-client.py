#!/usr/bin/env python3
"""
Reference client-side verification script (Ed25519 manifest signature + SHA-256).

Requirements:
    pip install cryptography

Usage:
    python3 scripts/verify-client.py \
      --base-url https://files.example.com \
      --project my-project \
      --pubkey "<BASE64_ED25519_PUBLIC_KEY>" \
      --file ./release-v1.0.zip
"""

import argparse
import base64
import hashlib
import hmac
import json
import os
import sys
import urllib.request

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def main() -> int:
    p = argparse.ArgumentParser(description="Verify an Ed25519-signed manifest and optional downloaded file")
    p.add_argument("--base-url", required=True)
    p.add_argument("--project", required=True)
    p.add_argument("--pubkey", required=True, help="Pinned Ed25519 public key (base64)")
    p.add_argument("--file", help="Optional local file to check SHA-256 against the signed manifest")
    args = p.parse_args()

    base = args.base_url.rstrip("/")
    with urllib.request.urlopen(f"{base}/v1/p/{args.project}/manifest.json", timeout=15) as r:
        manifest_bytes = r.read()
        sig_b64 = r.headers.get("X-Manifest-Signature", "").strip()

    if not sig_b64:
        with urllib.request.urlopen(f"{base}/v1/p/{args.project}/manifest.json.sig", timeout=15) as r:
            sig_b64 = r.read().decode().strip()

    pub = Ed25519PublicKey.from_public_bytes(base64.b64decode(args.pubkey))
    sig = base64.b64decode(sig_b64)
    pub.verify(sig, manifest_bytes)  # Raises InvalidSignature if tampered

    manifest = json.loads(manifest_bytes.decode("utf-8"))
    print(f"OK: Ed25519 signature valid ({manifest['project']}, {len(manifest.get('files', []))} file(s))")

    if args.file:
        target = os.path.basename(args.file)
        entry = next((f for f in manifest.get("files", []) if f["name"] == target), None)
        if entry is None:
            print(f"ERROR: {target} not listed in signed manifest", file=sys.stderr)
            return 1
        got = sha256_file(args.file)
        if not hmac.compare_digest(got, entry["sha256"]):
            print(f"ERROR: SHA-256 mismatch (expected {entry['sha256']}, got {got})", file=sys.stderr)
            return 1
        print(f"OK: SHA-256 verified for {target}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
