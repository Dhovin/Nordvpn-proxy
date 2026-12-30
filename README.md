# NordVPN Proxy Docker for Unraid

This Docker container runs the native NordVPN Linux app (NordLynx) and provides:
- **HTTP Proxy** via **Privoxy** (`:8118`)
- **SOCKS5 Proxy (TCP/UDP)** via **Gost v3** (`:1080`)
- **Built-in Web Portal, Diagnostics API & Supervisor** (`:8080`)

All proxy traffic is routed through the encrypted NordVPN tunnel with killswitch, IPv6 leak hardening, and automatic proxy supervision.

## Features
- **Native NordVPN app**: NordLynx (WireGuard), killswitch, private DNS, and IPv6 off inside the container.
- **Dual Proxy**: HTTP (`:8118`) and SOCKS5 TCP/UDP (`:1080`) powered by **Gost v3** (with automatic backwards compatibility for existing Gost v2 `/config/gost.json` files).
- **Web Portal (`:8080`)**:
  - Live tunnel status, exit IP / city / hostname, uptime, and real-time RX/TX bandwidth sparkline.
  - Connect / Reconnect / Disconnect, Country + City + Specialty Group selector (optionally persisted in `/config/portal.json`).
  - Safe security toggles (Killswitch, Threat Protection Lite, Obfuscate) and individual proxy restarts.
  - One-click end-to-end **Diagnostics** (NordVPN daemon, NordLynx interface, DNS leak check, IPv6 leak check, HTTP `:8118` round-trip, SOCKS5 `:1080` round-trip, killswitch audit) + downloadable redacted JSON report.
  - Real-time **SSE Live Log Viewer** with automatic secret/token redaction.
- **GUI-Managed External API Keys & Prometheus `/metrics`**:
  - Generate named `nvpn_...` API keys right from the **API Keys** tab (stored hashed with SHA-256 in `/config/portal.json`, shown once on creation).
  - `/api/v1/health` remains open for Docker `HEALTHCHECK`, Unraid, Uptime Kuma, and Kubernetes probes.
- **Smart Auto-Update (Leak-Safe, Scheduled & Activity-Aware)**:
  - Checks for NordVPN updates non-disruptively in the background and installs **only inside your maintenance window** (`AUTO_UPDATE_WINDOW`, default `03:00-05:00`).
  - Detects active streaming or heavy transfers and **postpones** updates until traffic stays below `AUTO_UPDATE_IDLE_KBPS` (default `128` kbps) for `AUTO_UPDATE_IDLE_MINUTES` (default `5` min).
  - Stops Privoxy & Gost *before* restarting `nordvpnd` so zero traffic can leak over clearnet during upgrades.
- **Self-Healing Supervision**: Detects stalled/disconnected NordLynx tunnels (not just interface presence) and auto-restarts Privoxy or Gost if either exits unexpectedly.

## Setup Instructions

### 1. Get a NordVPN Token
1. Go to your [NordVPN Account dashboard](https://my.nordaccount.com/).
2. Navigate to **Services > NordVPN**.
3. Scroll down to **Access Token** and click **Generate new token**.
4. Choose "Never expire" (or your preferred duration) and copy the token.

### 2. Configuration (Environment Variables)
| Variable | Default | Description |
| :--- | :--- | :--- |
| `NORDVPN_TOKEN` | *(Required)* | Your NordVPN access token. |
| `CONNECT` | `Canada` | Default country to connect to (can be overridden & persisted in the Web Portal). |
| `GROUP` | *(Empty)* | Optional NordVPN specialty group (e.g., `Double_VPN`, `P2P`). |
| `NETWORK` | `192.168.0.0/16,172.16.0.0/12,10.0.0.0/8` | Comma-separated LAN CIDR(s) allowed to reach the proxies and Web Portal. |
| `WEB_PORT` | `8080` | Port for the Web Portal, Diagnostics API, and `/metrics`. |
| `WEB_USER` | `admin` | Optional username when `WEB_PASS` is set. |
| `WEB_PASS` | *(Empty)* | Optional password to require Web Portal login. Leave unset for zero-config LAN access. |
| `AUTO_UPDATE` | `false` | Set to `true` to enable startup and smart scheduled NordVPN updates. |
| `AUTO_UPDATE_WINDOW` | `03:00-05:00` | Daily maintenance window (`HH:MM-HH:MM`, supports overnight ranges like `23:00-02:00`, or `any`). |
| `AUTO_UPDATE_IDLE_MINUTES` | `5` | Consecutive minutes of low traffic required before installing an update. |
| `AUTO_UPDATE_IDLE_KBPS` | `128` | Maximum combined throughput (kbps) considered idle (streams automatically postpone updates). |
| `TZ` | `UTC` | Container timezone so `AUTO_UPDATE_WINDOW` matches your local time. |
| `PUID` / `PGID` | *(Unset)* | File ownership UID/GID for `/config` (Unraid typical: `99` / `100`). |
| `UMASK` | `022` | File creation mask (`000` for permissive Unraid shares). |

### 3. Configuration Persistence (`/config` Volume)
Mount a host directory to `/config` to persist customizations across container updates:
- `/config/privoxy/config`: Main Privoxy configuration file.
- `/config/privoxy/user.action`: User Privoxy rules (e.g., CDN/Cloudflare bypasses).
- `/config/privoxy/user.filter`: User Privoxy filters.
- `/config/gost.json`: Gost configuration file (both **v3** `services` JSON and legacy **v2** `ServeNodes` JSON are supported automatically).
- `/config/portal.json`: Persisted Web Portal target override, smart auto-update policy, and hashed external API keys (`nvpn_...`).

Existing files in `/config` are never overwritten on upgrade.

### 4. Web Portal & External API Authentication
1. Open `http://<HOST_IP>:8080` in your browser.
2. Open the **API Keys & Integrations** tab to generate a named API key for external tools (Homepage, Uptime Kuma, Home Assistant, scripts).
3. Copy the `nvpn_...` token immediately — only its SHA-256 hash is stored in `/config/portal.json`.
4. Pass it in requests using `X-API-Key: nvpn_...` or `Authorization: Bearer nvpn_...`.

#### Key Endpoints
| Method & Path | Auth | Purpose |
| :--- | :--- | :--- |
| `GET /api/v1/health` | Open | Minimal health status (`200` healthy / `503` unhealthy). |
| `GET /api/v1/status` | UI / API Key | Full VPN, proxy, traffic sparkline, and auto-update state. |
| `GET /api/v1/locations` | UI / API Key | Available countries, specialty groups, and `?country=` cities. |
| `POST /api/v1/vpn/connect` | UI / API Key | Connect to `{ country, city, group, persist }`. |
| `POST /api/v1/vpn/reconnect` | UI / API Key | Reconnect active target. |
| `POST /api/v1/vpn/disconnect` | UI / API Key | Disconnect VPN (pauses watchdog until reconnect). |
| `POST /api/v1/vpn/settings` | UI / API Key | Toggle `killswitch`, `threatprotectionlite` / `protection`, `post-quantum`, `obfuscate`, or `lan-discovery`. |
| `POST /api/v1/proxies/restart` | UI / API Key | Restart `privoxy`, `gost`, or `all`. |
| `GET /api/v1/autoupdate` / `PUT` | UI / API Key | View or update smart auto-update window & idle policy. |
| `POST /api/v1/autoupdate/check` / `apply` | UI / API Key | Manually check for or trigger a leak-safe NordVPN upgrade. |
| `GET /api/v1/diagnostics` / `POST /run` | UI / API Key | View (`?download=1` for attachment) or run active diagnostics. |
| `GET /api/v1/logs` & `/logs/stream` | UI / API Key | Redacted log snapshot and real-time SSE stream. |
| `GET / POST / DELETE /api/v1/keys` | UI Only | Manage external API keys (external tokens cannot mint/revoke keys). |
| `GET /metrics` | UI / API Key | Prometheus exposition metrics. |

### 5. Bypassing CDN/Cloudflare Issues
If you encounter issues with Cloudflare-protected sites or CDNs through Privoxy:
1. Open `/config/privoxy/user.action` in your editor.
2. Add domains under the `fragile` or `-filter` exception blocks.
3. Restart Privoxy from the Web Portal (no full container restart required).

### 6. Running with Docker Compose
```yaml
services:
  nordvpn-proxy:
    image: dhovin/nordvpn-proxy:latest
    container_name: nordvpn-proxy
    cap_add:
      - NET_ADMIN
    devices:
      - /dev/net/tun:/dev/net/tun
    environment:
      - NORDVPN_TOKEN=your_token_here
      - CONNECT=Canada
      - NETWORK=192.168.1.0/24
      - WEB_PORT=8080
      - AUTO_UPDATE=true
      - AUTO_UPDATE_WINDOW=03:00-05:00
      - AUTO_UPDATE_IDLE_MINUTES=5
      - AUTO_UPDATE_IDLE_KBPS=128
      - TZ=America/Chicago
    volumes:
      - ./config:/config
    ports:
      - "8118:8118"
      - "1080:1080"
      - "8080:8080"
    sysctls:
      - net.ipv6.conf.all.disable_ipv6=1
    restart: unless-stopped
```

### 7. Setup in Unraid
1. **Repository**: `dhovin/nordvpn-proxy:latest`
2. **Network Type**: `Bridge`
3. **Privileged**: `Off` (Recommended)
4. **Extra Parameters**: `--cap-add=NET_ADMIN --sysctl net.ipv6.conf.all.disable_ipv6=1`
5. **Port 8118**: HTTP Proxy (Host: `8118`, Container: `8118`)
6. **Port 1080**: SOCKS5 Proxy (Host: `1080`, Container: `1080`)
7. **Port 8080**: Web Portal & API (Host: `8080`, Container: `8080`)
8. **Variable `NORDVPN_TOKEN`**: Paste your access token.
9. **Variable `CONNECT`**: Set your country (e.g., `Canada`).
10. **Variable `NETWORK`**: Set your local subnet (e.g., `192.168.10.0/24`).
11. **Variable `AUTO_UPDATE`**: Set to `true` (optionally set `AUTO_UPDATE_WINDOW`, `TZ`).
12. **Device**: Map `/dev/net/tun` to `/dev/net/tun`.
13. **Path**: Map `/mnt/user/appdata/nordvpn-proxy` to `/config`.

### 8. Setup in TrueNAS SCALE (Custom App)
1. **Application Name**: `nordvpn-proxy`
2. **Container Image**: `dhovin/nordvpn-proxy:latest`
3. **Environment Variables**: `NORDVPN_TOKEN`, `CONNECT`, `NETWORK`, `WEB_PORT=8080`, optional `AUTO_UPDATE=true`, `AUTO_UPDATE_WINDOW=03:00-05:00`, `TZ`.
4. **Networking**: Forward ports `8118` (HTTP), `1080` (SOCKS5), and `8080` (Web Portal).
5. **Security Context**: `Privileged Mode: Off`, add capability `NET_ADMIN`.
6. **Storage / Devices**: Pass `/dev/net/tun` to `/dev/net/tun`, mount persistent app config volume to `/config`.

## Usage
- **HTTP Proxy**: Configure your browser or app to use `[Server-IP]:8118`.
- **SOCKS5 Proxy**: Configure `[Server-IP]:1080`.
  - **Firefox**: Enable **"Proxy DNS when using SOCKS v5"**.
- **Web Portal**: Open `http://[Server-IP]:8080`.
