package api

import (
	"fmt"
	"strings"

	"github.com/dhovin/nordvpn-proxy/portal/internal/diagnostics"
	"github.com/dhovin/nordvpn-proxy/portal/internal/supervisor"
)

func boolMetric(b bool) int {
	if b {
		return 1
	}
	return 0
}

// RenderPrometheusMetrics formats live VPN, proxy, throughput, and diagnostic metrics.
func RenderPrometheusMetrics(snap supervisor.StatusSnapshot, lastDiag *diagnostics.Report) string {
	var b strings.Builder

	fmt.Fprintf(&b, "# HELP nordvpn_connected Whether the NordVPN tunnel is connected (1=yes, 0=no).\n")
	fmt.Fprintf(&b, "# TYPE nordvpn_connected gauge\n")
	fmt.Fprintf(&b, "nordvpn_connected %d\n", boolMetric(snap.VPN.Connected))

	fmt.Fprintf(&b, "# HELP nordvpn_maintenance Whether the container is currently in leak-safe maintenance mode.\n")
	fmt.Fprintf(&b, "# TYPE nordvpn_maintenance gauge\n")
	fmt.Fprintf(&b, "nordvpn_maintenance %d\n", boolMetric(snap.Maintenance))

	fmt.Fprintf(&b, "# HELP nordvpn_proxy_up Whether each supervised proxy process is running.\n")
	fmt.Fprintf(&b, "# TYPE nordvpn_proxy_up gauge\n")
	fmt.Fprintf(&b, "nordvpn_proxy_up{proxy=\"privoxy\",port=\"%s\"} %d\n", snap.Privoxy.Port, boolMetric(snap.Privoxy.Running))
	fmt.Fprintf(&b, "nordvpn_proxy_up{proxy=\"gost\",port=\"%s\"} %d\n", snap.Gost.Port, boolMetric(snap.Gost.Running))

	fmt.Fprintf(&b, "# HELP nordvpn_proxy_restarts_total Unexpected restarts for each proxy process.\n")
	fmt.Fprintf(&b, "# TYPE nordvpn_proxy_restarts_total counter\n")
	fmt.Fprintf(&b, "nordvpn_proxy_restarts_total{proxy=\"privoxy\"} %d\n", snap.Privoxy.Restarts)
	fmt.Fprintf(&b, "nordvpn_proxy_restarts_total{proxy=\"gost\"} %d\n", snap.Gost.Restarts)

	fmt.Fprintf(&b, "# HELP nordvpn_tunnel_rx_bytes_total Cumulative bytes received over the VPN interface.\n")
	fmt.Fprintf(&b, "# TYPE nordvpn_tunnel_rx_bytes_total counter\n")
	fmt.Fprintf(&b, "nordvpn_tunnel_rx_bytes_total %d\n", snap.RxBytesTotal)

	fmt.Fprintf(&b, "# HELP nordvpn_tunnel_tx_bytes_total Cumulative bytes transmitted over the VPN interface.\n")
	fmt.Fprintf(&b, "# TYPE nordvpn_tunnel_tx_bytes_total counter\n")
	fmt.Fprintf(&b, "nordvpn_tunnel_tx_bytes_total %d\n", snap.TxBytesTotal)

	fmt.Fprintf(&b, "# HELP nordvpn_tunnel_rx_bps Current tunnel receive rate in bits per second.\n")
	fmt.Fprintf(&b, "# TYPE nordvpn_tunnel_rx_bps gauge\n")
	fmt.Fprintf(&b, "nordvpn_tunnel_rx_bps %d\n", snap.RxBps)

	fmt.Fprintf(&b, "# HELP nordvpn_tunnel_tx_bps Current tunnel transmit rate in bits per second.\n")
	fmt.Fprintf(&b, "# TYPE nordvpn_tunnel_tx_bps gauge\n")
	fmt.Fprintf(&b, "nordvpn_tunnel_tx_bps %d\n", snap.TxBps)

	fmt.Fprintf(&b, "# HELP nordvpn_active_proxy_connections Active established TCP connections to proxy ports.\n")
	fmt.Fprintf(&b, "# TYPE nordvpn_active_proxy_connections gauge\n")
	fmt.Fprintf(&b, "nordvpn_active_proxy_connections %d\n", snap.ActiveProxyConnections)

	fmt.Fprintf(&b, "# HELP nordvpn_update_available Whether a NordVPN package update is available.\n")
	fmt.Fprintf(&b, "# TYPE nordvpn_update_available gauge\n")
	fmt.Fprintf(&b, "nordvpn_update_available %d\n", boolMetric(snap.AutoUpdate.UpdateAvailable))

	fmt.Fprintf(&b, "# HELP nordvpn_uptime_seconds Portal supervisor uptime in seconds.\n")
	fmt.Fprintf(&b, "# TYPE nordvpn_uptime_seconds gauge\n")
	fmt.Fprintf(&b, "nordvpn_uptime_seconds %d\n", snap.UptimeSeconds)

	if lastDiag != nil {
		fmt.Fprintf(&b, "# HELP nordvpn_diagnostic_latency_ms Measured latency from the most recent diagnostic run.\n")
		fmt.Fprintf(&b, "# TYPE nordvpn_diagnostic_latency_ms gauge\n")
		for _, c := range lastDiag.Checks {
			fmt.Fprintf(&b, "nordvpn_diagnostic_latency_ms{check=%q,status=%q} %d\n", c.ID, c.Status, c.LatencyMs)
		}
	}
	return b.String()
}
