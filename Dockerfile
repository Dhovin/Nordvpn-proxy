# Stage 1: Build static Go Web Portal, Diagnostics API & Supervisor binary
FROM golang:1.25-alpine AS portal-builder

WORKDIR /src
COPY portal/go.mod ./
COPY portal/ ./
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/nordvpn-portal ./cmd/nordvpn-portal

# Stage 2: Runtime image with native NordVPN, Privoxy, Gost v3, and nordvpn-portal
FROM ubuntu:22.04

ENV DEBIAN_FRONTEND=noninteractive \
    WEB_PORT=8080

# 1. Install prerequisites & setup NordVPN repository
RUN apt-get update && apt-get install -y --no-install-recommends \
    wget \
    curl \
    ca-certificates \
    gnupg \
    && wget -qO - https://repo.nordvpn.com/gpg/nordvpn_public.asc | gpg --dearmor > /usr/share/keyrings/nordvpn-keyring.gpg \
    && echo "deb [signed-by=/usr/share/keyrings/nordvpn-keyring.gpg] https://repo.nordvpn.com/deb/nordvpn/debian stable main" > /etc/apt/sources.list.d/nordvpn.list \
    && apt-get update && apt-get install -y --no-install-recommends \
    iproute2 \
    iptables \
    nftables \
    privoxy \
    dos2unix \
    e2fsprogs \
    net-tools \
    iputils-ping \
    dbus \
    procps \
    nordvpn \
    && rm -rf /var/lib/apt/lists/* /tmp/* /var/tmp/*

# 2. Install Gost v3 (maintained SOCKS5 with TCP/UDP support) - auto-detects architecture
ARG GOST_VERSION=3.3.3
RUN ARCH="$(dpkg --print-architecture)" && \
    case "${ARCH}" in \
      amd64) GOST_ARCH="amd64" ;; \
      arm64) GOST_ARCH="arm64" ;; \
      armhf) GOST_ARCH="armv7" ;; \
      *) GOST_ARCH="amd64" ;; \
    esac && \
    wget -qO /tmp/gost.tar.gz "https://github.com/go-gost/gost/releases/download/v${GOST_VERSION}/gost_${GOST_VERSION}_linux_${GOST_ARCH}.tar.gz" && \
    tar -xzf /tmp/gost.tar.gz -C /usr/local/bin gost && \
    chmod +x /usr/local/bin/gost && \
    rm -f /tmp/gost.tar.gz

# 3. Copy portal binary, configuration files & prepare entrypoint
COPY --from=portal-builder /out/nordvpn-portal /usr/local/bin/nordvpn-portal
COPY entrypoint.sh /entrypoint.sh
COPY privoxy/ /etc/privoxy/
COPY gost.json /etc/gost/gost.json

RUN dos2unix /entrypoint.sh && chmod +x /entrypoint.sh /usr/local/bin/nordvpn-portal

# Config Volume
VOLUME /config

# Expose HTTP (Privoxy), SOCKS5 (Gost), and Web Portal / Diagnostics API
EXPOSE 8118 1080 8080

# Healthcheck probes the unauthenticated minimal portal health endpoint
HEALTHCHECK --interval=30s --timeout=10s --start-period=45s --retries=3 \
  CMD curl -fsS "http://127.0.0.1:${WEB_PORT:-8080}/api/v1/health" > /dev/null || exit 1

ENTRYPOINT ["/entrypoint.sh"]
