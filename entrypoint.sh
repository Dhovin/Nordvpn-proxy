#!/bin/bash

# Pre-flight check
if [ -z "$NORDVPN_TOKEN" ]; then
    echo "--- FATAL ERROR ---"
    echo "NORDVPN_TOKEN environment variable is missing!"
    sleep 300
    exit 1
fi

# 1. PERMISSIONS & UMASK
UMASK_SET=${UMASK:-022}
umask "$UMASK_SET"

# 2. IMMEDIATE HOST-LEVEL DNS UNLOCK
chattr -i /etc/resolv.conf 2>/dev/null || true

WEB_PORT="${WEB_PORT:-8080}"
DEFAULT_NETWORKS="192.168.0.0/16,172.16.0.0/12,10.0.0.0/8"
# Only fall back to all RFC1918 subnets when NETWORK is unset/empty.
NETWORK_LIST=$(echo "${NETWORK:-$DEFAULT_NETWORKS}" | tr -d ' ')
COUNTRY=${CONNECT:-Canada}
GROUP=${GROUP:-""}

echo "--- NordVPN Docker Startup (v28 - Web Portal, Diagnostics API & Smart Auto-Update) ---"
echo "Installed NordVPN Version: $(nordvpn --version 2>/dev/null || echo 'Unknown')"

# 3. OPTIONAL STARTUP AUTO-UPDATE (safe before proxies launch)
if [ "$AUTO_UPDATE" = "true" ]; then
    echo "Checking for NordVPN app updates..."
    apt-get update && apt-get install -y --only-upgrade --no-install-recommends nordvpn || echo "Update failed, continuing with current version."
    echo "Current NordVPN Version: $(nordvpn --version 2>/dev/null || echo 'Unknown')"
fi

# 4. DAEMON PREP
rm -rf /run/nordvpn /var/run/nordvpn 2>/dev/null || true
mkdir -p /run/nordvpn /var/run/nordvpn 2>/dev/null || true

/usr/sbin/nordvpnd &

echo "Waiting for NordVPN socket..."
MAX_RETRIES=25
COUNT=0
while [ ! -S /run/nordvpn/nordvpnd.sock ] && [ $COUNT -lt $MAX_RETRIES ]; do
    sleep 1
    COUNT=$((COUNT + 1))
done
sleep 2

echo "Applying Protection..."
nordvpn set dns off || true
nordvpn set ipv6 off || true
nordvpn set protocol nordlynx 2>/dev/null || nordvpn set technology nordlynx 2>/dev/null || true
nordvpn set killswitch on || true
nordvpn set lan-discovery on || true

# Set private NordVPN DNS
echo "nameserver 103.86.96.100" > /etc/resolv.conf
echo "nameserver 103.86.99.100" >> /etc/resolv.conf

echo "Logging in..."
nordvpn login --token "$NORDVPN_TOKEN"

# 5. SCOPED SUBNET & PORT ALLOWLISTING (NordVPN 6.x uses `allowlist`; older versions use `whitelist`)
add_allowlist() {
    nordvpn allowlist add "$@" 2>/dev/null || nordvpn whitelist add "$@" 2>/dev/null || true
}

add_allowlist subnet 127.0.0.1/32

# Always allow the container's own attached subnet(s) so Docker bridge/health/LAN routing works.
DETECTED_SUBNETS=$(ip -o -f inet addr show scope global 2>/dev/null | awk '{print $4}')
for s in $DETECTED_SUBNETS; do
    add_allowlist subnet "$s"
done

IFS=',' read -ra ADDR <<< "$NETWORK_LIST"
for i in "${ADDR[@]}"; do
    [ -n "$i" ] && add_allowlist subnet "$i" || true
done

add_allowlist port 1080
add_allowlist port 8118
add_allowlist port "$WEB_PORT"

# 6. CONFIGURATION INITIALIZATION (Preserves existing /config files)
mkdir -p /config

# Privoxy Seed
if [ ! -f /config/privoxy/config ]; then
    echo "Seeding default Privoxy configs..."
    mkdir -p /config/privoxy
    cp -r /etc/privoxy/* /config/privoxy/
fi

# Gost Seed (v3 schema for fresh installs; existing v2 configs are auto-bridged by nordvpn-portal)
if [ ! -f /config/gost.json ]; then
    echo "Seeding default Gost v3 config..."
    if [ -f /etc/gost/gost.json ]; then
        cp /etc/gost/gost.json /config/gost.json
    else
        cat <<EOF > /config/gost.json
{
    "services": [
        {
            "name": "socks5-proxy",
            "addr": ":1080",
            "handler": {
                "type": "socks5",
                "metadata": {
                    "udp": true,
                    "udpBufferSize": 65535
                }
            },
            "listener": {
                "type": "tcp"
            }
        }
    ]
}
EOF
    fi
fi

# Bound Privoxy logfile size on startup (rotate if > 5 MB)
if [ -f /config/privoxy/logfile ]; then
    LOG_SIZE=$(stat -c%s /config/privoxy/logfile 2>/dev/null || echo 0)
    if [ "$LOG_SIZE" -gt 5242880 ]; then
        echo "Rotating oversized /config/privoxy/logfile (${LOG_SIZE} bytes)..."
        tail -n 1000 /config/privoxy/logfile > /config/privoxy/logfile.tmp && mv /config/privoxy/logfile.tmp /config/privoxy/logfile
    fi
fi

# Configure Privoxy (Applying scoped permit-access rules to /config/privoxy/config)
echo "Configuring Privoxy access rules..."
sed -i '/^permit-access/d' /config/privoxy/config
echo "permit-access 127.0.0.1" >> /config/privoxy/config
for s in $DETECTED_SUBNETS; do
    echo "permit-access $s" >> /config/privoxy/config
done
for i in "${ADDR[@]}"; do
    [ -n "$i" ] && echo "permit-access $i" >> /config/privoxy/config
done

# Apply PUID/PGID ownership & safe read permissions AFTER seeding and sed edits
if [ -n "$PUID" ] && [ -n "$PGID" ]; then
    echo "Applying ownership (PUID: $PUID, PGID: $PGID) to /config..."
    chown -R "$PUID:$PGID" /config
fi
chmod a+rX /config /config/privoxy 2>/dev/null || true
chmod a+r /config/privoxy/* 2>/dev/null || true

# 7. INITIAL VPN CONNECT (Respects persisted override in /config/portal.json)
SAVED_TARGET=$(/usr/local/bin/nordvpn-portal --print-connect-target 2>/dev/null || true)
CONNECT_CITY=""
if [ -n "$SAVED_TARGET" ]; then
    IFS=$'\t' read -r SAVED_COUNTRY SAVED_CITY SAVED_GROUP <<< "$SAVED_TARGET"
    [ -n "$SAVED_COUNTRY" ] && COUNTRY="$SAVED_COUNTRY"
    CONNECT_CITY="$SAVED_CITY"
    GROUP="$SAVED_GROUP"
    echo "Using saved portal target: country=$COUNTRY city=${CONNECT_CITY:-any} group=${GROUP:-standard}"
fi

echo "Connecting to $COUNTRY..."
if [ -n "$GROUP" ] && [ -n "$CONNECT_CITY" ]; then
    nordvpn connect --group "$GROUP" "$COUNTRY" "$CONNECT_CITY" || nordvpn connect "$COUNTRY" "$CONNECT_CITY"
elif [ -n "$GROUP" ]; then
    nordvpn connect --group "$GROUP" "$COUNTRY" || nordvpn connect "$COUNTRY" "$GROUP"
elif [ -n "$CONNECT_CITY" ]; then
    nordvpn connect "$COUNTRY" "$CONNECT_CITY"
else
    nordvpn connect "$COUNTRY"
fi

# Detect VPN Interface
VPN_IFACE=""
COUNT=0
while [ -z "$VPN_IFACE" ] && [ $COUNT -lt 30 ]; do
    VPN_IFACE=$(ip addr show | grep -E 'nordlynx|tun0' | awk -F': ' '{print $2}' | cut -d'@' -f1 | head -n1)
    [ -z "$VPN_IFACE" ] && sleep 1 && COUNT=$((COUNT + 1))
done

if [ -z "$VPN_IFACE" ]; then
    echo "ERROR: No VPN interface detected."
    sleep 300
    exit 1
fi

echo "Unlocking resolv.conf for host safety..."
chattr -i /etc/resolv.conf 2>/dev/null || true

echo "--- VPN Connected ($VPN_IFACE) ---"
nordvpn status

echo "Handing off supervision to nordvpn-portal on :${WEB_PORT}..."
exec /usr/local/bin/nordvpn-portal
