# NordVPN Proxy Project Overview

This project provides a Dockerized implementation of the official NordVPN Linux client, functioning as a self-healing network gateway. It exposes an HTTP proxy (Privoxy), a SOCKS5 TCP/UDP proxy (Gost v3), and an embedded Go Web Portal / Diagnostics API / Supervisor (`nordvpn-portal`).

## Architecture & Technology Stack
- **Base OS**: Ubuntu 22.04 (multi-stage build with `golang:1.25-alpine` builder)
- **VPN Client**: Official NordVPN Linux App (Native, NordLynx)
- **Control Plane & Web Portal**: `nordvpn-portal` (pure stdlib Go binary, Port `8080`, configurable via `WEB_PORT`)
  - Embedded dark/light responsive Web UI (`portal/web/`)
  - REST API (`/api/v1/*`) + Prometheus `/metrics` + SSE live log stream (`/api/v1/logs/stream`)
  - GUI-generated external API keys (`nvpn_...`, SHA-256 hashed at rest in `/config/portal.json`)
  - Smart Auto-Update scheduler with maintenance window (`AUTO_UPDATE_WINDOW`) and traffic idle detection (`AUTO_UPDATE_IDLE_MINUTES`, `AUTO_UPDATE_IDLE_KBPS`) to postpone updates while streaming
  - Leak-safe update & shutdown sequence (stops Privoxy & Gost *before* stopping `nordvpnd` or disconnecting)
- **Proxies**:
  - **HTTP**: Privoxy (Port `8118`)
  - **SOCKS5**: Gost v3 (Port `1080`, TCP/UDP support; automatically bridges legacy Gost v2 `ServeNodes` configs in `/config/gost.json`)
- **Config Persistence**: `/config` volume preserves `/config/privoxy/*`, `/config/gost.json`, and `/config/portal.json`.
- **Permission Management**: Supports `PUID`, `PGID`, and `UMASK`; ownership and read permissions are applied *after* seeding and `sed` edits.

## Key Files
- `Dockerfile`: Multi-stage build compiling `nordvpn-portal`, installing NordVPN/Privoxy/Gost v3 (`amd64`/`arm64`/`armv7`), and probing `/api/v1/health`.
- `entrypoint.sh`: Bootstrap script (v28) handling DNS unlock, `nordvpnd` startup, scoped `NETWORK` whitelisting, `ipv6 off`, `/config` seeding/rotation/permissions, persisted target lookup, initial VPN connect, and `exec /usr/local/bin/nordvpn-portal`.
- `portal/`: Go module (`cmd/nordvpn-portal`, `internal/{api,diagnostics,logs,store,supervisor,vpn}`, `web/`).
- `privoxy/`: Default Privoxy configuration files (`enable-remote-toggle 0`).
- `gost.json`: Default Gost v3 configuration template (`socks5` on `:1080` with `udp: true`).
- `docker-compose.yml` / `kubernetes.yaml`: Deployment manifests exposing `8118`, `1080`, and `8080`.
- `README.md`: End-user documentation.

## Building & Testing
- Go tests: `Set-Location portal; go test -v -race ./...`
- Docker build: `docker build -t dhovin/nordvpn-proxy:latest .`
- Compose run: `docker-compose up -d`

## Development Conventions
- **Versioning**: Current startup/portal version is `v28`.
- **DNS Handling**: Proactive unlock (`chattr -i /etc/resolv.conf`) after connects/disconnects.
- **Unraid/TrueNAS Safety**: Never clobber existing `/config` files; preserve Gost v2 `ServeNodes` compatibility.
