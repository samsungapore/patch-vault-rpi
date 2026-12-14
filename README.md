# patch-vault

Hardened, zero-dependency static release and patch distribution server written in pure Go, designed to run 24/7 on a **Raspberry Pi** (or any low-power Linux host).

It provides authenticated streaming uploads, strict per-project quotas, **Ed25519-signed manifests**, and automatic **BEP-19 WebSeed `.torrent` + `magnet:` generation** so clients can download over plain HTTPS today and seamlessly offload bandwidth to BitTorrent P2P whenever needed.

## Features

- **Zero third-party dependencies**: single statically linked Go binary (~8.5 MB, ~10 MB RAM) for `linux/arm64`, `linux/armv7`, and `amd64`.
- **End-to-end integrity**: every upload computes SHA-256 and BitTorrent piece hashes in a single streaming pass, updates `manifest.json`, and signs it with a per-project **Ed25519** key. Clients can pin the public key to detect any tampering across mirrors or P2P peers.
- **Built-in P2P bridge (BEP-19 WebSeed)**: automatically generates a `.torrent` file with `url-list` pointing to the HTTPS endpoint (with native `HTTP Range` 206 support). Standard HTTP downloaders work out of the box, while BitTorrent clients can share pieces peer-to-peer with your server acting as a permanent fallback seed.
- **Built for Raspberry Pi longevity**: streaming I/O (constant memory even on multi-GB uploads), disabled reverse-proxy buffering to minimize microSD wear, and strict `128 MB` memory caps.

## Security Model

- **Scoped, hashed API tokens**: 256-bit Bearer tokens (`pv_...`) are scoped to a single project namespace. Only the SHA-256 digest is persisted on disk (`0600`) and verified with `subtle.ConstantTimeCompare`. Tokens can be rotated immediately with `rotate-token`.
- **Kernel-enforced filesystem containment**: strict regex allowlists for project slugs and filenames combined with Go `os.OpenRoot` prevent path traversal and symlink escapes.
- **Anti-XSS & anti-phishing headers**: strict file extension allowlist (blocks `.html`, `.svg`, `.js`, `.php`, `.sh`, `.exe`, `.dmg` by default), forced `Content-Type: application/octet-stream`, `Content-Disposition: attachment`, `X-Content-Type-Options: nosniff`, and `Content-Security-Policy: default-src 'none'; sandbox`.
- **Hard quotas & DoS controls**: per-file size cap, total project storage quota, atomic file swaps, bounded-memory per-IP token-bucket rate limiter, exponential lockout after repeated auth failures, download/upload concurrency semaphores, and loopback-only binding by default (`127.0.0.1`).
- **OS hardening**: unprivileged systemd unit (`ProtectSystem=strict`, empty `CapabilityBoundingSet`, `NoNewPrivileges=true`, `MemoryMax=128M`) and read-only `distroless:nonroot` Docker image (`cap_drop: ALL`).

---

## Quick Start (Raspberry Pi / Linux)

### Option A — Bare-Metal with systemd (Recommended for Raspberry Pi)

1. **Build the binary** (either directly on the Pi with Go >= 1.24, or cross-compile from any workstation):

```bash
# On a workstation for 64-bit Raspberry Pi OS (Pi 3/4/5/Zero 2W):
make build-rpi64
scp dist/patch-vault-linux-arm64 user@<PI_IP>:/tmp/patch-vault

# For 32-bit Raspberry Pi OS (ARMv7):
# make build-rpi32
```

2. **Install the hardened systemd service** on the Raspberry Pi:

```bash
git clone https://github.com/samsungapore/patch-vault-rpi.git
cd patch-vault-rpi
sudo ./deploy/install-rpi.sh /tmp/patch-vault
# Or omit the binary path to compile locally if Go >= 1.24 is installed:
# sudo ./deploy/install-rpi.sh
```

> **Storage tip for Raspberry Pi**: to reduce microSD wear, store data on an external USB SSD/drive (e.g., `/mnt/usb/patch-vault`) by updating `PATCH_VAULT_DATA` in `/etc/patch-vault/patch-vault.env` and `ReadWritePaths=` in `/etc/systemd/system/patch-vault.service`.

3. **Initialize a project** *(prints the upload token once — store it securely)*:

```bash
sudo -u patchvault /usr/local/bin/patch-vault init-project \
  --data /var/lib/patch-vault \
  --id my-project \
  --title "My Project Releases" \
  --base-url "https://files.example.com" \
  --quota-mb 20480 \
  --max-file-mb 2048
```

4. **Start and verify locally**:

```bash
sudo systemctl start patch-vault
curl -sS http://127.0.0.1:3045/healthz
```

### Option B — Docker Compose

```bash
mkdir -p ./data
sudo chown 65532:65532 ./data

# Initialize a project inside ./data
docker compose run --rm patch-vault init-project \
  --data /data \
  --id my-project \
  --title "My Project Releases" \
  --base-url "https://files.example.com" \
  --quota-mb 20480 \
  --max-file-mb 2048

# Start on loopback only (127.0.0.1:3045)
docker compose up -d patch-vault

# Or with Cloudflare Tunnel (zero router ports opened):
# CLOUDFLARE_TUNNEL_TOKEN=... docker compose --profile cloudflared up -d

# Or with Caddy automatic HTTPS (requires ports 80/443 forwarded):
# docker compose --profile caddy up -d
```

---

## Exposing Safely Over HTTPS

Choose the exposure method that fits your network:

| Feature | Cloudflare Tunnel (`cloudflared`) | Caddy + Router Port Forwarding |
|---|---|---|
| Open ports on home router | **0** (outbound tunnel only) | TCP 80 + 443 |
| Hides home IP address | **Yes** | No |
| DDoS mitigation / edge TLS | **Included (free tier)** | Self-managed |
| Domain requirement | Domain on Cloudflare DNS (free plan) | Any domain or free Dynamic DNS |
| HTTP upload size limit | 100 MiB through free tunnel (upload larger files locally over LAN/SSH to `http://127.0.0.1:3045`; public GET downloads are unaffected) | Unlimited |

Ready-to-use templates:
- Cloudflare Tunnel: `deploy/cloudflare/config.yml.example`
- Caddy (automatic Let's Encrypt): `deploy/caddy/Caddyfile`
- nginx (optional): `deploy/nginx/patch-vault.conf`

If exposing ports 80/443 directly via Caddy or nginx, lock down the host firewall:

```bash
sudo apt install -y ufw
sudo ufw default deny incoming
sudo ufw default allow outgoing
sudo ufw allow from 192.168.0.0/16 to any port 22 proto tcp
sudo ufw allow 80/tcp
sudo ufw allow 443/tcp
sudo ufw enable
```

---

## Publishing & Client Integration

### Publish a Release (Single Command)

```bash
PATCH_URL="https://files.example.com" \
PATCH_PROJECT="my-project" \
PATCH_TOKEN="pv_..." \
  ./scripts/publish.sh ./release-v1.0.zip "1.0.0"
```

*(When using Cloudflare Tunnel's free tier for files larger than 100 MiB, run the command over SSH on the host with `PATCH_URL="http://127.0.0.1:3045"`. Public links inside `manifest.json` and `.torrent` files still use the project's configured `--base-url`.)*

### Public Read Endpoints

| Method | Path | Purpose |
|---|---|---|
| `GET` | `/healthz` | Minimal JSON health check |
| `GET` | `/p/{project}/` | Minimal read-only download index |
| `GET` | `/v1/p/{project}/manifest.json` | Signed manifest JSON (files, SHA-256, HTTPS URL, `.torrent`, `magnet`) + `X-Manifest-Signature` header |
| `GET` | `/v1/p/{project}/manifest.json.sig` | Detached Ed25519 signature (base64) |
| `GET` | `/v1/p/{project}/pubkey` | Project Ed25519 public key (base64) |
| `GET` | `/v1/p/{project}/latest` | `302` redirect to latest file (or JSON metadata with `?format=json`) |
| `GET/HEAD` | `/v1/p/{project}/files/{file}` | Direct binary download (`Accept-Ranges: bytes`, BEP-19 WebSeed) |
| `GET` | `/v1/p/{project}/torrents/{file}.torrent` | Auto-generated BEP-19 WebSeed `.torrent` |

### Authenticated Write Endpoints (`Authorization: Bearer <TOKEN>`)

| Method | Path | Purpose |
|---|---|---|
| `PUT` | `/v1/p/{project}/files/{file}` | Streaming upload (`?latest=true&version=...`, optional `X-File-SHA256`) |
| `PUT` | `/v1/p/{project}/latest` | Update the `latest` release pointer |
| `DELETE` | `/v1/p/{project}/files/{file}` | Delete file + `.torrent` and re-sign manifest |
| `GET` | `/v1/p/{project}/quota` | Storage usage and remaining quota |

### Offline & Client-Side Verification

- Reference Python verifier: `scripts/verify-client.py`
- Built-in CLI verification:

```bash
patch-vault verify \
  --manifest manifest.json \
  --sig manifest.json.sig \
  --pubkey pubkey.txt \
  --file release-v1.0.zip
```

### Backups & Key Rotation

- **Back up your Ed25519 signing keys** off-device so clients with pinned keys continue validating releases after hardware replacement:
  ```bash
  sudo ./scripts/backup-keys.sh /var/lib/patch-vault
  ```
- **Rotate an upload token immediately**:
  ```bash
  sudo -u patchvault /usr/local/bin/patch-vault rotate-token --data /var/lib/patch-vault --id my-project
  ```

## Development

```bash
make vet
make test
make build
```

## License

MIT — see [LICENSE](LICENSE).
