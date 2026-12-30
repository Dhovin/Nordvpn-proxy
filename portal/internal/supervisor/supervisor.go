package supervisor

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/dhovin/nordvpn-proxy/portal/internal/logs"
	"github.com/dhovin/nordvpn-proxy/portal/internal/store"
	"github.com/dhovin/nordvpn-proxy/portal/internal/vpn"
)

// Config configures the Supervisor runtime.
type Config struct {
	PrivoxyConfigPath string
	GostConfigPath    string
	WebPort           string
	NordVPNToken      string
	Networks          []string
	DefaultTarget     store.ConnectionTarget
}

// ThroughputSample holds a single 5-second interface throughput reading.
type ThroughputSample struct {
	Timestamp time.Time `json:"timestamp"`
	RxBytes   uint64    `json:"rx_bytes"`
	TxBytes   uint64    `json:"tx_bytes"`
	RxBps     uint64    `json:"rx_bps"`
	TxBps     uint64    `json:"tx_bps"`
}

// ProxyInfo describes the live state of a supervised proxy process.
type ProxyInfo struct {
	Name       string     `json:"name"`
	Port       string     `json:"port"`
	Running    bool       `json:"running"`
	PID        int        `json:"pid,omitempty"`
	Mode       string     `json:"mode,omitempty"`
	StartedAt  *time.Time `json:"started_at,omitempty"`
	Restarts   int        `json:"restarts"`
	LastError  string     `json:"last_error,omitempty"`
	ConfigPath string     `json:"config_path,omitempty"`
}

type managedProcess struct {
	name       string
	port       string
	configPath string
	mode       string
	cmd        *exec.Cmd
	running    bool
	startedAt  *time.Time
	restarts   int
	lastError  string
	stopWanted bool
}

// StatusSnapshot aggregates VPN, proxy, traffic, and update state.
type StatusSnapshot struct {
	StartedAt              time.Time          `json:"started_at"`
	UptimeSeconds          int64              `json:"uptime_seconds"`
	Maintenance            bool               `json:"maintenance"`
	ManualPaused           bool               `json:"manual_paused"`
	ActiveTarget           store.ConnectionTarget `json:"active_target"`
	HasPersistedTarget     bool               `json:"has_persisted_target"`
	VPN                    vpn.Status         `json:"vpn"`
	Settings               vpn.Settings       `json:"settings"`
	Geo                    *vpn.GeoInfo       `json:"geo,omitempty"`
	Interface              string             `json:"interface,omitempty"`
	InterfaceIP            string             `json:"interface_ip,omitempty"`
	RxBps                  uint64             `json:"rx_bps"`
	TxBps                  uint64             `json:"tx_bps"`
	RxBytesTotal           uint64             `json:"rx_bytes_total"`
	TxBytesTotal           uint64             `json:"tx_bytes_total"`
	ActiveProxyConnections int                `json:"active_proxy_connections"`
	ThroughputHistory      []ThroughputSample `json:"throughput_history"`
	Privoxy                ProxyInfo          `json:"privoxy"`
	Gost                   ProxyInfo          `json:"gost"`
	AutoUpdate             AutoUpdateState    `json:"auto_update"`
}

// Supervisor manages Privoxy, Gost, VPN reconnection watchdog, throughput telemetry, and smart updates.
type Supervisor struct {
	cfg   Config
	store *store.ConfigStore
	vpn   *vpn.Client
	logs  *logs.RingBuffer

	startedAt time.Time

	mu              sync.RWMutex
	maintenance     bool
	manualPaused    bool
	proxiesEnabled  bool
	lastVPN         vpn.Status
	lastSettings    vpn.Settings
	lastGeo         *vpn.GeoInfo
	activeIface     string
	activeIfaceIP   string
	samples         []ThroughputSample
	lastRxBytes     uint64
	lastTxBytes     uint64
	lastSampleTime  time.Time
	activeConns     int
	update          AutoUpdateState
	lastPostponeLog time.Time
	lastPkgCheck    time.Time

	privoxy *managedProcess
	gost    *managedProcess

	procCtx    context.Context
	procCancel context.CancelFunc
}

// New creates a new Supervisor instance.
func New(cfg Config, st *store.ConfigStore, vpnClient *vpn.Client, logBuf *logs.RingBuffer) *Supervisor {
	if cfg.PrivoxyConfigPath == "" {
		cfg.PrivoxyConfigPath = "/config/privoxy/config"
	}
	if cfg.GostConfigPath == "" {
		cfg.GostConfigPath = "/config/gost.json"
	}
	if cfg.WebPort == "" {
		cfg.WebPort = "8080"
	}
	if cfg.DefaultTarget.Country == "" {
		cfg.DefaultTarget.Country = "Canada"
	}

	s := &Supervisor{
		cfg:       cfg,
		store:     st,
		vpn:       vpnClient,
		logs:      logBuf,
		startedAt: time.Now().UTC(),
		lastVPN:   vpn.Status{State: "Starting"},
		samples:   make([]ThroughputSample, 0, 360),
		privoxy: &managedProcess{
			name:       "privoxy",
			port:       "8118",
			configPath: cfg.PrivoxyConfigPath,
			mode:       "http",
		},
		gost: &managedProcess{
			name:       "gost",
			port:       "1080",
			configPath: cfg.GostConfigPath,
		},
	}
	return s
}

// Start launches supervised proxies and background loops.
func (s *Supervisor) Start(ctx context.Context) {
	s.procCtx, s.procCancel = context.WithCancel(ctx)

	installed := s.vpn.Version(ctx)
	s.mu.Lock()
	s.update.InstalledVersion = installed
	s.mu.Unlock()

	s.logs.Addf("portal", "info", "Supervisor starting (NordVPN %s)", installed)
	s.refreshVPNOnce(ctx)
	s.StartProxies()

	go s.telemetryLoop(s.procCtx)
	go s.watchdogLoop(s.procCtx)
	go s.updaterLoop(s.procCtx)
}

// Shutdown cleanly stops proxies before disconnecting VPN so no clearnet leak occurs.
func (s *Supervisor) Shutdown(ctx context.Context) {
	s.logs.Add("portal", "info", "Shutting down: stopping proxies first...")
	if s.procCancel != nil {
		s.procCancel()
	}
	s.StopProxies()
	s.logs.Add("portal", "info", "Disconnecting NordVPN tunnel...")
	_, _ = s.vpn.Disconnect(ctx)
	s.vpn.UnlockResolv(ctx)
}

// ActiveTarget returns the persisted override target or falls back to env defaults.
func (s *Supervisor) ActiveTarget() store.ConnectionTarget {
	if ov := s.store.ConnectionOverride(); ov != nil && strings.TrimSpace(ov.Country) != "" {
		return *ov
	}
	return s.cfg.DefaultTarget
}

// SetManualPaused controls whether the watchdog should refrain from auto-reconnecting.
func (s *Supervisor) SetManualPaused(paused bool) {
	s.mu.Lock()
	s.manualPaused = paused
	s.mu.Unlock()
}

// StartProxies launches both Privoxy and Gost with auto-restart enabled.
func (s *Supervisor) StartProxies() {
	s.mu.Lock()
	s.proxiesEnabled = true
	s.privoxy.stopWanted = false
	s.gost.stopWanted = false
	s.mu.Unlock()

	go s.runManagedProxy(s.privoxy)
	go s.runManagedProxy(s.gost)
}

// StopProxies gracefully terminates both Privoxy and Gost and waits briefly for exit.
func (s *Supervisor) StopProxies() {
	s.mu.Lock()
	s.proxiesEnabled = false
	s.privoxy.stopWanted = true
	s.gost.stopWanted = true
	pCmd := s.privoxy.cmd
	gCmd := s.gost.cmd
	s.mu.Unlock()

	var wg sync.WaitGroup
	for _, cmd := range []*exec.Cmd{pCmd, gCmd} {
		if cmd == nil || cmd.Process == nil {
			continue
		}
		wg.Add(1)
		go func(c *exec.Cmd) {
			defer wg.Done()
			_ = c.Process.Signal(syscall.SIGTERM)
			done := make(chan struct{})
			go func() {
				_, _ = c.Process.Wait()
				close(done)
			}()
			select {
			case <-done:
			case <-time.After(4 * time.Second):
				_ = c.Process.Kill()
			}
		}(cmd)
	}
	wg.Wait()

	s.mu.Lock()
	s.privoxy.running = false
	s.privoxy.cmd = nil
	s.gost.running = false
	s.gost.cmd = nil
	s.mu.Unlock()
}

// RestartProxy restarts privoxy, gost, or all supervised proxies.
func (s *Supervisor) RestartProxy(target string) error {
	target = strings.ToLower(strings.TrimSpace(target))
	switch target {
	case "privoxy":
		s.stopSingle(s.privoxy)
		s.mu.Lock()
		s.privoxy.stopWanted = false
		s.mu.Unlock()
		go s.runManagedProxy(s.privoxy)
		return nil
	case "gost":
		s.stopSingle(s.gost)
		s.mu.Lock()
		s.gost.stopWanted = false
		s.mu.Unlock()
		go s.runManagedProxy(s.gost)
		return nil
	case "all", "":
		s.StopProxies()
		time.Sleep(300 * time.Millisecond)
		s.StartProxies()
		return nil
	default:
		return fmt.Errorf("invalid proxy target %q; expected privoxy, gost, or all", target)
	}
}

func (s *Supervisor) stopSingle(mp *managedProcess) {
	s.mu.Lock()
	mp.stopWanted = true
	cmd := mp.cmd
	s.mu.Unlock()
	if cmd != nil && cmd.Process != nil {
		_ = cmd.Process.Signal(syscall.SIGTERM)
		time.Sleep(500 * time.Millisecond)
		_ = cmd.Process.Kill()
	}
	s.mu.Lock()
	mp.running = false
	mp.cmd = nil
	s.mu.Unlock()
}

func (s *Supervisor) runManagedProxy(mp *managedProcess) {
	for {
		s.mu.RLock()
		stop := mp.stopWanted || s.procCtx.Err() != nil
		alreadyRunning := mp.running
		s.mu.RUnlock()
		if stop || alreadyRunning {
			return
		}

		var bin string
		var args []string
		var mode string
		if mp.name == "privoxy" {
			bin = "privoxy"
			args = []string{"--no-daemon", mp.configPath}
			mode = "http"
		} else {
			bin = "/usr/local/bin/gost"
			var err error
			args, mode, err = BuildGostArgs(mp.configPath)
			if err != nil {
				s.mu.Lock()
				mp.lastError = err.Error()
				s.mu.Unlock()
				s.logs.Addf("gost", "error", "Config error: %v (falling back to default SOCKS5)", err)
				args = []string{"-L", "socks5://:1080?udp=true"}
				mode = "cli-fallback"
			}
		}

		cmd := exec.CommandContext(s.procCtx, bin, args...)
		stdout, _ := cmd.StdoutPipe()
		stderr, _ := cmd.StderrPipe()

		if err := cmd.Start(); err != nil {
			s.mu.Lock()
			mp.running = false
			mp.lastError = err.Error()
			mp.restarts++
			s.mu.Unlock()
			s.logs.Addf(mp.name, "error", "Failed to start %s (%v); retrying in 5s", bin, err)
			select {
			case <-time.After(5 * time.Second):
				continue
			case <-s.procCtx.Done():
				return
			}
		}

		now := time.Now().UTC()
		s.mu.Lock()
		mp.cmd = cmd
		mp.running = true
		mp.mode = mode
		mp.startedAt = &now
		mp.lastError = ""
		s.mu.Unlock()
		s.logs.Addf(mp.name, "info", "Started %s (pid=%d, mode=%s)", mp.name, cmd.Process.Pid, mode)

		if stdout != nil {
			go s.pipeOutput(mp.name, stdout)
		}
		if stderr != nil {
			go s.pipeOutput(mp.name, stderr)
		}

		err := cmd.Wait()

		s.mu.Lock()
		mp.running = false
		mp.cmd = nil
		stopNow := mp.stopWanted || s.procCtx.Err() != nil
		if !stopNow {
			mp.restarts++
			if err != nil {
				mp.lastError = err.Error()
			}
		}
		s.mu.Unlock()

		if stopNow {
			s.logs.Addf(mp.name, "info", "Stopped %s.", mp.name)
			return
		}
		s.logs.Addf(mp.name, "warn", "%s exited unexpectedly (%v); restarting in 3s...", mp.name, err)
		select {
		case <-time.After(3 * time.Second):
		case <-s.procCtx.Done():
			return
		}
	}
}

func (s *Supervisor) pipeOutput(source string, r interface{ Read([]byte) (int, error) }) {
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 0, 16*1024), 64*1024)
	for scanner.Scan() {
		s.logs.Add(source, "", scanner.Text())
	}
}

func (s *Supervisor) telemetryLoop(ctx context.Context) {
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()

	s.sampleTraffic()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.sampleTraffic()
		}
	}
}

func (s *Supervisor) sampleTraffic() {
	iface, ifaceIP := detectVPNInterface()
	rx, tx := readInterfaceBytes(iface)
	conns := countEstablishedProxyConns([]int{8118, 1080})
	now := time.Now().UTC()

	s.mu.Lock()
	defer s.mu.Unlock()

	s.activeIface = iface
	s.activeIfaceIP = ifaceIP
	s.activeConns = conns

	var rxBps, txBps uint64
	if !s.lastSampleTime.IsZero() && iface != "" && rx >= s.lastRxBytes && tx >= s.lastTxBytes {
		dt := now.Sub(s.lastSampleTime).Seconds()
		if dt > 0.5 {
			rxBps = uint64(float64(rx-s.lastRxBytes) * 8 / dt)
			txBps = uint64(float64(tx-s.lastTxBytes) * 8 / dt)
		}
	}
	if iface != "" {
		s.lastRxBytes = rx
		s.lastTxBytes = tx
		s.lastSampleTime = now
	}

	sample := ThroughputSample{
		Timestamp: now,
		RxBytes:   rx,
		TxBytes:   tx,
		RxBps:     rxBps,
		TxBps:     txBps,
	}
	if len(s.samples) >= 360 {
		copy(s.samples, s.samples[1:])
		s.samples[len(s.samples)-1] = sample
	} else {
		s.samples = append(s.samples, sample)
	}
}

func (s *Supervisor) watchdogLoop(ctx context.Context) {
	ticker := time.NewTicker(20 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.refreshVPNOnce(ctx)
		}
	}
}

func (s *Supervisor) refreshVPNOnce(ctx context.Context) {
	s.mu.RLock()
	maint := s.maintenance
	paused := s.manualPaused
	s.mu.RUnlock()

	st, err := s.vpn.Status(ctx)
	if err == nil {
		settings, _ := s.vpn.Settings(ctx)
		var geo *vpn.GeoInfo
		if st.Connected {
			if g, gErr := s.vpn.PublicGeo(ctx, st.Hostname, false); gErr == nil {
				geo = g
			}
		}
		s.mu.Lock()
		s.lastVPN = st
		s.lastSettings = settings
		if geo != nil {
			s.lastGeo = geo
		} else if !st.Connected {
			s.lastGeo = nil
		}
		s.mu.Unlock()
	}

	if maint || paused {
		return
	}

	iface, ifaceIP := detectVPNInterface()
	if !st.Connected || iface == "" || ifaceIP == "" {
		target := s.ActiveTarget()
		s.logs.Addf("vpn", "warn", "VPN health check failed (state=%s, iface=%s, ip=%s). Reconnecting to %s...", st.State, iface, ifaceIP, target.Country)
		if _, connErr := s.vpn.Connect(ctx, target); connErr != nil {
			s.logs.Addf("vpn", "error", "Auto-reconnect failed: %v", connErr)
		} else {
			s.logs.Addf("vpn", "info", "Auto-reconnect succeeded (%s).", target.Country)
			if newSt, sErr := s.vpn.Status(ctx); sErr == nil {
				s.mu.Lock()
				s.lastVPN = newSt
				s.mu.Unlock()
			}
		}
	}
}

func (s *Supervisor) updaterLoop(ctx context.Context) {
	// Wait briefly after startup before first background package check.
	select {
	case <-time.After(2 * time.Minute):
	case <-ctx.Done():
		return
	}

	ticker := time.NewTicker(1 * time.Minute)
	defer ticker.Stop()

	for {
		policy := s.store.AutoUpdatePolicy()
		if policy.Enabled {
			s.mu.RLock()
			lastCheck := s.lastPkgCheck
			avail := s.update.UpdateAvailable
			updating := s.update.Updating
			lastPostponeLog := s.lastPostponeLog
			s.mu.RUnlock()

			// Check apt non-disruptively every 6 hours.
			if lastCheck.IsZero() || time.Since(lastCheck) >= 6*time.Hour {
				s.mu.Lock()
				s.lastPkgCheck = time.Now()
				s.mu.Unlock()
				st := s.CheckForUpdates(ctx)
				avail = st.UpdateAvailable
			}

			if avail && !updating {
				within := IsWithinWindow(time.Now(), policy.WindowStart, policy.WindowEnd)
				if within {
					idle := true
					var reason string
					if policy.PostponeActive {
						idle, _, reason = IsTrafficIdle(s.SamplesCopy(), policy.IdleMinutes, policy.IdleMaxKbps, s.ActiveProxyConnections())
					}
					if !idle {
						now := time.Now().UTC()
						s.mu.Lock()
						s.update.PostponedAt = &now
						s.update.PostponedReason = reason
						shouldLog := lastPostponeLog.IsZero() || time.Since(lastPostponeLog) >= 15*time.Minute
						if shouldLog {
							s.lastPostponeLog = now
						}
						s.mu.Unlock()
						if shouldLog {
							s.logs.Addf("updater", "warn", "Postponing scheduled NordVPN update: %s", reason)
						}
					} else {
						_ = s.ApplyUpdateNow(ctx, "scheduled maintenance window (traffic idle)")
					}
				}
			}
		}

		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (s *Supervisor) ensureNordDaemon(ctx context.Context) {
	if _, err := os.Stat("/run/nordvpn/nordvpnd.sock"); err == nil {
		return
	}
	cmd := exec.Command("/usr/sbin/nordvpnd")
	if err := cmd.Start(); err != nil {
		s.logs.Addf("updater", "error", "Failed to start nordvpnd: %v", err)
		return
	}
	deadline := time.Now().Add(25 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Stat("/run/nordvpn/nordvpnd.sock"); err == nil {
			time.Sleep(1500 * time.Millisecond)
			return
		}
		select {
		case <-time.After(500 * time.Millisecond):
		case <-ctx.Done():
			return
		}
	}
}

func (s *Supervisor) reapplyProtectionAndWhitelists(ctx context.Context) {
	runner := s.vpn.Runner()
	if _, err := runner.Run(ctx, "nordvpn", "set", "protocol", "nordlynx"); err != nil {
		_, _ = runner.Run(ctx, "nordvpn", "set", "technology", "nordlynx")
	}
	cmds := [][]string{
		{"nordvpn", "set", "dns", "off"},
		{"nordvpn", "set", "ipv6", "off"},
		{"nordvpn", "set", "killswitch", "on"},
		{"nordvpn", "set", "lan-discovery", "on"},
	}
	for _, c := range cmds {
		_, _ = runner.Run(ctx, c[0], c[1:]...)
	}

	loggedIn, _ := s.vpn.AccountInfo(ctx)
	if !loggedIn && s.cfg.NordVPNToken != "" {
		s.logs.Add("updater", "info", "Re-authenticating NordVPN daemon after upgrade...")
		_, _ = runner.Run(ctx, "nordvpn", "login", "--token", s.cfg.NordVPNToken)
	}

	addAllowlist := func(kind, val string) {
		if _, err := runner.Run(ctx, "nordvpn", "allowlist", "add", kind, val); err != nil {
			_, _ = runner.Run(ctx, "nordvpn", "whitelist", "add", kind, val)
		}
	}

	addAllowlist("subnet", "127.0.0.1/32")
	for _, cidr := range s.cfg.Networks {
		cidr = strings.TrimSpace(cidr)
		if cidr != "" {
			addAllowlist("subnet", cidr)
		}
	}
	for _, port := range []string{"1080", "8118", s.cfg.WebPort} {
		if port != "" {
			addAllowlist("port", port)
		}
	}

	_ = os.WriteFile("/etc/resolv.conf", []byte("nameserver 103.86.96.100\nnameserver 103.86.99.100\n"), 0o644)
	s.vpn.UnlockResolv(ctx)
}

// RefreshNow immediately refreshes VPN status and settings (used after UI actions).
func (s *Supervisor) RefreshNow(ctx context.Context) {
	st, err := s.vpn.Status(ctx)
	if err == nil {
		settings, _ := s.vpn.Settings(ctx)
		var geo *vpn.GeoInfo
		if st.Connected {
			if g, gErr := s.vpn.PublicGeo(ctx, st.Hostname, true); gErr == nil {
				geo = g
			}
		}
		s.mu.Lock()
		s.lastVPN = st
		s.lastSettings = settings
		s.lastGeo = geo
		s.mu.Unlock()
	}
	s.sampleTraffic()
}

// SamplesCopy returns a snapshot of collected throughput samples.
func (s *Supervisor) SamplesCopy() []ThroughputSample {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]ThroughputSample, len(s.samples))
	copy(out, s.samples)
	return out
}

// ActiveProxyConnections returns the count of active client TCP sessions on 8118/1080.
func (s *Supervisor) ActiveProxyConnections() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.activeConns
}

// HealthSummary returns minimal health booleans for /api/v1/health.
func (s *Supervisor) HealthSummary() (healthy bool, vpnOK, privoxyOK, gostOK, maint bool, uptime int64) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	vpnOK = s.lastVPN.Connected && s.activeIface != ""
	privoxyOK = s.privoxy.running
	gostOK = s.gost.running
	maint = s.maintenance
	uptime = int64(time.Since(s.startedAt).Seconds())
	healthy = vpnOK && privoxyOK && gostOK && !maint
	return
}

// Snapshot returns the full state for /api/v1/status.
func (s *Supervisor) Snapshot() StatusSnapshot {
	s.mu.RLock()
	var geo *vpn.GeoInfo
	if s.lastGeo != nil {
		cp := *s.lastGeo
		geo = &cp
	}
	historyStart := 0
	if len(s.samples) > 60 {
		historyStart = len(s.samples) - 60
	}
	history := make([]ThroughputSample, len(s.samples)-historyStart)
	copy(history, s.samples[historyStart:])

	var rxBps, txBps uint64
	if len(s.samples) > 0 {
		last := s.samples[len(s.samples)-1]
		rxBps = last.RxBps
		txBps = last.TxBps
	}

	pInfo := ProxyInfo{
		Name:       s.privoxy.name,
		Port:       s.privoxy.port,
		Running:    s.privoxy.running,
		Mode:       s.privoxy.mode,
		StartedAt:  s.privoxy.startedAt,
		Restarts:   s.privoxy.restarts,
		LastError:  s.privoxy.lastError,
		ConfigPath: s.privoxy.configPath,
	}
	if s.privoxy.cmd != nil && s.privoxy.cmd.Process != nil {
		pInfo.PID = s.privoxy.cmd.Process.Pid
	}

	gInfo := ProxyInfo{
		Name:       s.gost.name,
		Port:       s.gost.port,
		Running:    s.gost.running,
		Mode:       s.gost.mode,
		StartedAt:  s.gost.startedAt,
		Restarts:   s.gost.restarts,
		LastError:  s.gost.lastError,
		ConfigPath: s.gost.configPath,
	}
	if s.gost.cmd != nil && s.gost.cmd.Process != nil {
		gInfo.PID = s.gost.cmd.Process.Pid
	}

	snap := StatusSnapshot{
		StartedAt:              s.startedAt,
		UptimeSeconds:          int64(time.Since(s.startedAt).Seconds()),
		Maintenance:            s.maintenance,
		ManualPaused:           s.manualPaused,
		VPN:                    s.lastVPN,
		Settings:               s.lastSettings,
		Geo:                    geo,
		Interface:              s.activeIface,
		InterfaceIP:            s.activeIfaceIP,
		RxBps:                  rxBps,
		TxBps:                  txBps,
		RxBytesTotal:           s.lastRxBytes,
		TxBytesTotal:           s.lastTxBytes,
		ActiveProxyConnections: s.activeConns,
		ThroughputHistory:      history,
		Privoxy:                pInfo,
		Gost:                   gInfo,
	}
	s.mu.RUnlock()

	ov := s.store.ConnectionOverride()
	snap.HasPersistedTarget = ov != nil && ov.Country != ""
	snap.ActiveTarget = s.ActiveTarget()
	snap.AutoUpdate = s.AutoUpdateSnapshot()
	return snap
}

func detectVPNInterface() (string, string) {
	candidates := []string{"nordlynx", "tun0"}
	for _, name := range candidates {
		iface, err := net.InterfaceByName(name)
		if err != nil {
			continue
		}
		if iface.Flags&net.FlagUp == 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			return name, ""
		}
		for _, a := range addrs {
			if ipNet, ok := a.(*net.IPNet); ok && ipNet.IP.To4() != nil {
				return name, ipNet.IP.String()
			}
		}
		return name, ""
	}
	return "", ""
}

func readInterfaceBytes(iface string) (uint64, uint64) {
	if iface == "" {
		return 0, 0
	}
	rxBytes := readUintFile(filepath.Join("/sys/class/net", iface, "statistics", "rx_bytes"))
	txBytes := readUintFile(filepath.Join("/sys/class/net", iface, "statistics", "tx_bytes"))
	return rxBytes, txBytes
}

func readUintFile(path string) uint64 {
	b, err := os.ReadFile(path)
	if err != nil {
		return 0
	}
	v, err := strconv.ParseUint(strings.TrimSpace(string(b)), 10, 64)
	if err != nil {
		return 0
	}
	return v
}

func countEstablishedProxyConns(ports []int) int {
	portHex := make(map[string]struct{}, len(ports))
	for _, p := range ports {
		portHex[fmt.Sprintf("%04X", p)] = struct{}{}
	}
	total := 0
	for _, procFile := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
		data, err := os.ReadFile(procFile)
		if err != nil {
			continue
		}
		lines := strings.Split(string(data), "\n")
		for i, line := range lines {
			if i == 0 {
				continue
			}
			fields := strings.Fields(line)
			if len(fields) < 4 {
				continue
			}
			// State 01 = TCP_ESTABLISHED
			if fields[3] != "01" {
				continue
			}
			_, lPort, ok := strings.Cut(fields[1], ":")
			if !ok {
				continue
			}
			if _, match := portHex[strings.ToUpper(lPort)]; match {
				total++
			}
		}
	}
	return total
}
