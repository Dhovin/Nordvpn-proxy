package diagnostics

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/dhovin/nordvpn-proxy/portal/internal/supervisor"
	"github.com/dhovin/nordvpn-proxy/portal/internal/vpn"
)

// CheckResult holds the outcome of a single diagnostic probe.
type CheckResult struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Status    string `json:"status"` // pass | warn | fail
	LatencyMs int64  `json:"latency_ms"`
	Summary   string `json:"summary"`
	Details   string `json:"details,omitempty"`
}

// Report contains the complete diagnostic bundle (redacted, safe for support downloads).
type Report struct {
	GeneratedAt    time.Time     `json:"generated_at"`
	Overall        string        `json:"overall"` // pass | warn | fail
	NordVPNVersion string        `json:"nordvpn_version"`
	TunnelIP       string        `json:"tunnel_ip,omitempty"`
	ExitIP         string        `json:"exit_ip,omitempty"`
	Checks         []CheckResult `json:"checks"`
}

// Service executes and caches diagnostic suites.
type Service struct {
	vpn *vpn.Client
	sup *supervisor.Supervisor

	mu   sync.RWMutex
	last *Report
}

// NewService constructs a diagnostic runner.
func NewService(vpnClient *vpn.Client, sup *supervisor.Supervisor) *Service {
	return &Service{vpn: vpnClient, sup: sup}
}

// LastReport returns the most recent cached diagnostic report, or nil.
func (s *Service) LastReport() *Report {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.last == nil {
		return nil
	}
	cp := *s.last
	cp.Checks = append([]CheckResult(nil), s.last.Checks...)
	return &cp
}

// Run executes all 7 active health, leak, and proxy round-trip diagnostics.
func (s *Service) Run(ctx context.Context) Report {
	snap := s.sup.Snapshot()
	checks := make([]CheckResult, 7)
	var wg sync.WaitGroup

	// 1. Daemon & Status
	wg.Add(1)
	go func() {
		defer wg.Done()
		checks[0] = s.checkDaemon(ctx)
	}()

	// 2. Tunnel Interface & Routing
	wg.Add(1)
	go func() {
		defer wg.Done()
		checks[1] = checkInterface(snap.Interface, snap.InterfaceIP)
	}()

	// 3. DNS Leak Protection & Lookup Latency
	wg.Add(1)
	go func() {
		defer wg.Done()
		checks[2] = s.checkDNS(ctx)
	}()

	// 4. IPv6 Leak Protection
	wg.Add(1)
	go func() {
		defer wg.Done()
		checks[3] = checkIPv6Leak(snap.Settings.IPv6)
	}()

	// 5. HTTP Proxy Round-Trip (:8118)
	var httpExitIP string
	wg.Add(1)
	go func() {
		defer wg.Done()
		res, ip := checkHTTPProxy(ctx, "http://127.0.0.1:8118", expectedIP(snap.Geo))
		checks[4] = res
		httpExitIP = ip
	}()

	// 6. SOCKS5 Proxy Round-Trip (:1080)
	wg.Add(1)
	go func() {
		defer wg.Done()
		res, _ := checkSOCKS5Proxy(ctx, "127.0.0.1:1080", expectedIP(snap.Geo))
		checks[5] = res
	}()

	// 7. Killswitch & Whitelist Audit
	wg.Add(1)
	go func() {
		defer wg.Done()
		checks[6] = checkKillswitch(snap.Settings)
	}()

	wg.Wait()

	overall := "pass"
	for _, c := range checks {
		if c.Status == "fail" {
			overall = "fail"
			break
		}
		if c.Status == "warn" && overall == "pass" {
			overall = "warn"
		}
	}

	exitIP := expectedIP(snap.Geo)
	if exitIP == "" {
		exitIP = httpExitIP
	}

	report := Report{
		GeneratedAt:    time.Now().UTC(),
		Overall:        overall,
		NordVPNVersion: snap.AutoUpdate.InstalledVersion,
		TunnelIP:       snap.InterfaceIP,
		ExitIP:         exitIP,
		Checks:         checks,
	}
	s.mu.Lock()
	s.last = &report
	s.mu.Unlock()
	return report
}

func expectedIP(geo *vpn.GeoInfo) string {
	if geo == nil {
		return ""
	}
	return geo.IP
}

func (s *Service) checkDaemon(ctx context.Context) CheckResult {
	start := time.Now()
	_, sockErr := os.Stat("/run/nordvpn/nordvpnd.sock")
	if sockErr != nil {
		return CheckResult{
			ID:        "daemon",
			Name:      "NordVPN Daemon & Account",
			Status:    "fail",
			LatencyMs: time.Since(start).Milliseconds(),
			Summary:   "nordvpnd socket missing",
			Details:   sockErr.Error(),
		}
	}
	st, err := s.vpn.Status(ctx)
	lat := time.Since(start).Milliseconds()
	if err != nil {
		return CheckResult{
			ID:        "daemon",
			Name:      "NordVPN Daemon & Account",
			Status:    "fail",
			LatencyMs: lat,
			Summary:   "Failed to query nordvpn status",
			Details:   err.Error(),
		}
	}
	if !st.Connected {
		return CheckResult{
			ID:        "daemon",
			Name:      "NordVPN Daemon & Account",
			Status:    "warn",
			LatencyMs: lat,
			Summary:   fmt.Sprintf("Daemon online; VPN state is %s", st.State),
			Details:   fmt.Sprintf("Server: %s", st.Hostname),
		}
	}
	var detailParts []string
	if st.Technology != "" {
		detailParts = append(detailParts, "Technology: "+st.Technology)
	}
	if st.Protocol != "" {
		detailParts = append(detailParts, "Protocol: "+st.Protocol)
	}
	return CheckResult{
		ID:        "daemon",
		Name:      "NordVPN Daemon & Account",
		Status:    "pass",
		LatencyMs: lat,
		Summary:   fmt.Sprintf("Connected to %s (%s)", st.Hostname, st.Country),
		Details:   strings.Join(detailParts, " | "),
	}
}

func checkInterface(ifaceName, ifaceIP string) CheckResult {
	if ifaceName == "" {
		return CheckResult{
			ID:      "interface",
			Name:    "Tunnel Interface (NordLynx)",
			Status:  "fail",
			Summary: "No active nordlynx/tun0 interface found",
		}
	}
	iface, err := net.InterfaceByName(ifaceName)
	if err != nil {
		return CheckResult{
			ID:      "interface",
			Name:    "Tunnel Interface (NordLynx)",
			Status:  "fail",
			Summary: fmt.Sprintf("Interface %s could not be inspected", ifaceName),
			Details: err.Error(),
		}
	}
	if ifaceIP == "" {
		return CheckResult{
			ID:      "interface",
			Name:    "Tunnel Interface (NordLynx)",
			Status:  "warn",
			Summary: fmt.Sprintf("%s is UP (MTU %d) but has no IPv4 address", ifaceName, iface.MTU),
		}
	}
	return CheckResult{
		ID:      "interface",
		Name:    "Tunnel Interface (NordLynx)",
		Status:  "pass",
		Summary: fmt.Sprintf("%s UP — %s (MTU %d)", ifaceName, ifaceIP, iface.MTU),
		Details: fmt.Sprintf("Flags: %s", iface.Flags.String()),
	}
}

func (s *Service) checkDNS(ctx context.Context) CheckResult {
	start := time.Now()
	resolvBytes, err := os.ReadFile("/etc/resolv.conf")
	resolvText := string(resolvBytes)
	nameservers := make([]string, 0)
	for _, line := range strings.Split(resolvText, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "nameserver ") {
			nameservers = append(nameservers, strings.TrimSpace(strings.TrimPrefix(line, "nameserver ")))
		}
	}

	immutableNote := "unlocked"
	if out, lErr := s.vpn.Runner().Run(ctx, "lsattr", "/etc/resolv.conf"); lErr == nil {
		fields := strings.Fields(string(out))
		if len(fields) > 0 && strings.Contains(fields[0], "i") {
			immutableNote = "IMMUTABLE (+i set)"
		}
	}

	rCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	addrs, dnsErr := net.DefaultResolver.LookupHost(rCtx, "api.ipify.org")
	lat := time.Since(start).Milliseconds()

	if dnsErr != nil || err != nil {
		return CheckResult{
			ID:        "dns",
			Name:      "DNS Leak Protection",
			Status:    "fail",
			LatencyMs: lat,
			Summary:   "DNS resolution failed",
			Details:   fmt.Sprintf("nameservers=%v | resolv.conf=%s | err=%v", nameservers, immutableNote, dnsErr),
		}
	}

	hasNordDNS := false
	for _, ns := range nameservers {
		if ns == "103.86.96.100" || ns == "103.86.99.100" {
			hasNordDNS = true
		}
	}
	status := "pass"
	summary := fmt.Sprintf("Resolved via NordVPN DNS (%d ms)", lat)
	if !hasNordDNS || immutableNote != "unlocked" {
		status = "warn"
		summary = fmt.Sprintf("Resolved (%d ms), check DNS/immutable flags", lat)
	}
	return CheckResult{
		ID:        "dns",
		Name:      "DNS Leak Protection",
		Status:    status,
		LatencyMs: lat,
		Summary:   summary,
		Details:   fmt.Sprintf("Nameservers: %s | resolv.conf: %s | Sample: %v", strings.Join(nameservers, ", "), immutableNote, addrs),
	}
}

func checkIPv6Leak(nordIPv6Enabled bool) CheckResult {
	sysctlDisabled := false
	if b, err := os.ReadFile("/proc/sys/net/ipv6/conf/all/disable_ipv6"); err == nil {
		sysctlDisabled = strings.TrimSpace(string(b)) == "1"
	}

	var globalIPv6 []string
	if ifaces, err := net.Interfaces(); err == nil {
		for _, iface := range ifaces {
			if iface.Name == "lo" || iface.Name == "nordlynx" || iface.Name == "tun0" {
				continue
			}
			addrs, err := iface.Addrs()
			if err != nil {
				continue
			}
			for _, a := range addrs {
				ipNet, ok := a.(*net.IPNet)
				if !ok || ipNet.IP.To4() != nil {
					continue
				}
				if ipNet.IP.IsGlobalUnicast() && !ipNet.IP.IsPrivate() {
					globalIPv6 = append(globalIPv6, fmt.Sprintf("%s:%s", iface.Name, ipNet.IP.String()))
				}
			}
		}
	}

	if len(globalIPv6) > 0 {
		return CheckResult{
			ID:      "ipv6",
			Name:    "IPv6 Leak Protection",
			Status:  "fail",
			Summary: "Global IPv6 address detected on non-tunnel interface",
			Details: strings.Join(globalIPv6, ", "),
		}
	}
	if !sysctlDisabled && nordIPv6Enabled {
		return CheckResult{
			ID:      "ipv6",
			Name:    "IPv6 Leak Protection",
			Status:  "warn",
			Summary: "IPv6 enabled in NordVPN settings and kernel sysctl not disabled",
			Details: "Recommend --sysctl net.ipv6.conf.all.disable_ipv6=1",
		}
	}
	return CheckResult{
		ID:      "ipv6",
		Name:    "IPv6 Leak Protection",
		Status:  "pass",
		Summary: "No global IPv6 leak surface detected",
		Details: fmt.Sprintf("kernel disable_ipv6=%v | nordvpn ipv6=%v", sysctlDisabled, nordIPv6Enabled),
	}
}

func checkHTTPProxy(ctx context.Context, proxyURLStr, expectedExitIP string) (CheckResult, string) {
	proxyURL, err := url.Parse(proxyURLStr)
	if err != nil {
		return CheckResult{ID: "http_proxy", Name: "HTTP Proxy (Privoxy :8118)", Status: "fail", Summary: err.Error()}, ""
	}
	client := &http.Client{
		Timeout: 8 * time.Second,
		Transport: &http.Transport{
			Proxy:             http.ProxyURL(proxyURL),
			DisableKeepAlives: true,
		},
	}
	defer client.CloseIdleConnections()
	start := time.Now()
	ip, err := fetchExitIP(ctx, client)
	lat := time.Since(start).Milliseconds()
	if err != nil {
		return CheckResult{
			ID:        "http_proxy",
			Name:      "HTTP Proxy (Privoxy :8118)",
			Status:    "fail",
			LatencyMs: lat,
			Summary:   "HTTP proxy round-trip failed",
			Details:   err.Error(),
		}, ""
	}
	status := "pass"
	summary := fmt.Sprintf("OK — exit IP %s (%d ms)", ip, lat)
	if expectedExitIP != "" && ip != expectedExitIP {
		status = "warn"
		summary = fmt.Sprintf("Exit IP mismatch: proxy=%s vs tunnel=%s", ip, expectedExitIP)
	}
	return CheckResult{
		ID:        "http_proxy",
		Name:      "HTTP Proxy (Privoxy :8118)",
		Status:    status,
		LatencyMs: lat,
		Summary:   summary,
		Details:   fmt.Sprintf("Tested through %s", proxyURLStr),
	}, ip
}

func checkSOCKS5Proxy(ctx context.Context, proxyAddr, expectedExitIP string) (CheckResult, string) {
	client := &http.Client{
		Timeout: 8 * time.Second,
		Transport: &http.Transport{
			DisableKeepAlives: true,
			DialContext: func(dCtx context.Context, network, addr string) (net.Conn, error) {
				return DialSOCKS5H(dCtx, proxyAddr, addr)
			},
		},
	}
	defer client.CloseIdleConnections()
	start := time.Now()
	ip, err := fetchExitIP(ctx, client)
	lat := time.Since(start).Milliseconds()
	if err != nil {
		return CheckResult{
			ID:        "socks5_proxy",
			Name:      "SOCKS5 Proxy (Gost :1080)",
			Status:    "fail",
			LatencyMs: lat,
			Summary:   "SOCKS5 round-trip failed",
			Details:   err.Error(),
		}, ""
	}
	status := "pass"
	summary := fmt.Sprintf("OK — exit IP %s (%d ms)", ip, lat)
	if expectedExitIP != "" && ip != expectedExitIP {
		status = "warn"
		summary = fmt.Sprintf("Exit IP mismatch: proxy=%s vs tunnel=%s", ip, expectedExitIP)
	}
	return CheckResult{
		ID:        "socks5_proxy",
		Name:      "SOCKS5 Proxy (Gost :1080)",
		Status:    status,
		LatencyMs: lat,
		Summary:   summary,
		Details:   fmt.Sprintf("Tested socks5h through %s", proxyAddr),
	}, ip
}

func fetchExitIP(ctx context.Context, client *http.Client) (string, error) {
	endpoints := []string{
		"https://api.ipify.org?format=json",
		"https://ipinfo.io/json",
	}
	var lastErr error
	for _, ep := range endpoints {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, ep, nil)
		if err != nil {
			lastErr = err
			continue
		}
		req.Header.Set("User-Agent", "nordvpn-proxy-diag/1.0")
		resp, err := client.Do(req)
		if err != nil {
			lastErr = err
			continue
		}
		var payload struct {
			IP string `json:"ip"`
		}
		decErr := json.NewDecoder(io.LimitReader(resp.Body, 16*1024)).Decode(&payload)
		resp.Body.Close()
		if decErr == nil && payload.IP != "" {
			return payload.IP, nil
		}
		lastErr = decErr
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("empty exit IP response")
	}
	return "", lastErr
}

func checkKillswitch(s vpn.Settings) CheckResult {
	status := "pass"
	summary := "Killswitch ENABLED"
	if !s.KillSwitch {
		status = "warn"
		summary = "Killswitch is DISABLED"
	}
	subnets := "None"
	if len(s.WhitelistedSubnets) > 0 {
		subnets = strings.Join(s.WhitelistedSubnets, ", ")
	}
	ports := "None"
	if len(s.WhitelistedPorts) > 0 {
		ports = strings.Join(s.WhitelistedPorts, ", ")
	}
	details := fmt.Sprintf("Subnets: %s | Ports: %s", subnets, ports)
	return CheckResult{
		ID:      "killswitch",
		Name:    "Killswitch & Firewall Whitelists",
		Status:  status,
		Summary: summary,
		Details: details,
	}
}

// DialSOCKS5H establishes a TCP connection through an unauthenticated RFC 1928 SOCKS5 proxy
// sending the destination hostname for remote DNS resolution (ATYP 0x03).
func DialSOCKS5H(ctx context.Context, proxyAddr, targetAddr string) (net.Conn, error) {
	host, portStr, err := net.SplitHostPort(targetAddr)
	if err != nil {
		return nil, fmt.Errorf("invalid target address %q: %w", targetAddr, err)
	}
	if len(host) > 255 {
		return nil, fmt.Errorf("target hostname too long: %d", len(host))
	}
	var portNum uint16
	if _, err := fmt.Sscanf(portStr, "%d", &portNum); err != nil {
		return nil, fmt.Errorf("invalid port %q: %w", portStr, err)
	}

	dialer := &net.Dialer{Timeout: 5 * time.Second}
	conn, err := dialer.DialContext(ctx, "tcp", proxyAddr)
	if err != nil {
		return nil, err
	}
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	} else {
		_ = conn.SetDeadline(time.Now().Add(8 * time.Second))
	}

	// Greeting: VER=5, NMETHODS=1, METHOD=0 (no auth)
	if _, err := conn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		conn.Close()
		return nil, err
	}
	methodResp := make([]byte, 2)
	if _, err := io.ReadFull(conn, methodResp); err != nil {
		conn.Close()
		return nil, err
	}
	if methodResp[0] != 0x05 || methodResp[1] != 0x00 {
		conn.Close()
		return nil, fmt.Errorf("socks5 auth negotiation failed: %v", methodResp)
	}

	// CONNECT request with ATYP=0x03 (domain name)
	req := make([]byte, 0, 7+len(host))
	req = append(req, 0x05, 0x01, 0x00, 0x03, byte(len(host)))
	req = append(req, host...)
	portBytes := make([]byte, 2)
	binary.BigEndian.PutUint16(portBytes, portNum)
	req = append(req, portBytes...)

	if _, err := conn.Write(req); err != nil {
		conn.Close()
		return nil, err
	}

	hdr := make([]byte, 4)
	if _, err := io.ReadFull(conn, hdr); err != nil {
		conn.Close()
		return nil, err
	}
	if hdr[0] != 0x05 || hdr[1] != 0x00 {
		conn.Close()
		return nil, fmt.Errorf("socks5 connect failed with reply code 0x%02x", hdr[1])
	}

	// Drain bound address + port.
	var discard int
	switch hdr[3] {
	case 0x01: // IPv4
		discard = 4 + 2
	case 0x04: // IPv6
		discard = 16 + 2
	case 0x03: // Domain
		lenBuf := make([]byte, 1)
		if _, err := io.ReadFull(conn, lenBuf); err != nil {
			conn.Close()
			return nil, err
		}
		discard = int(lenBuf[0]) + 2
	default:
		conn.Close()
		return nil, fmt.Errorf("socks5 unknown address type 0x%02x", hdr[3])
	}
	if _, err := io.CopyN(io.Discard, conn, int64(discard)); err != nil {
		conn.Close()
		return nil, err
	}
	_ = conn.SetDeadline(time.Time{})
	return conn, nil
}
