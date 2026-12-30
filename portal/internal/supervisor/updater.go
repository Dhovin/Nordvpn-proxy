package supervisor

import (
	"context"
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"

	"github.com/dhovin/nordvpn-proxy/portal/internal/store"
)

// AutoUpdateState represents the runtime status of the smart NordVPN updater.
type AutoUpdateState struct {
	Policy           store.AutoUpdatePolicy `json:"policy"`
	InstalledVersion string                 `json:"installed_version"`
	CandidateVersion string                 `json:"candidate_version,omitempty"`
	UpdateAvailable  bool                   `json:"update_available"`
	Updating         bool                   `json:"updating"`
	WithinWindow     bool                   `json:"within_window"`
	TrafficIdle      bool                   `json:"traffic_idle"`
	ObservedKbps     float64                `json:"observed_kbps"`
	LastCheckedAt    *time.Time             `json:"last_checked_at,omitempty"`
	LastUpdatedAt    *time.Time             `json:"last_updated_at,omitempty"`
	PostponedAt      *time.Time             `json:"postponed_at,omitempty"`
	PostponedReason  string                 `json:"postponed_reason,omitempty"`
	LastError        string                 `json:"last_error,omitempty"`
	StatusSummary    string                 `json:"status_summary"`
}

func parseHHMM(s string) (int, bool) {
	s = strings.TrimSpace(s)
	parts := strings.Split(s, ":")
	if len(parts) != 2 {
		return 0, false
	}
	h, err1 := strconv.Atoi(parts[0])
	m, err2 := strconv.Atoi(parts[1])
	if err1 != nil || err2 != nil || h < 0 || h > 23 || m < 0 || m > 59 {
		return 0, false
	}
	return h*60 + m, true
}

// ParseWindowString parses "03:00-05:00" into start and end HH:MM strings.
func ParseWindowString(raw string) (string, string) {
	raw = strings.TrimSpace(raw)
	if raw == "" || strings.EqualFold(raw, "any") {
		return "", ""
	}
	start, end, ok := strings.Cut(raw, "-")
	if !ok {
		return "03:00", "05:00"
	}
	start = strings.TrimSpace(start)
	end = strings.TrimSpace(end)
	if _, ok := parseHHMM(start); !ok {
		return "03:00", "05:00"
	}
	if _, ok := parseHHMM(end); !ok {
		return "03:00", "05:00"
	}
	return start, end
}

// IsWithinWindow checks whether now falls inside [startHHMM, endHHMM).
// Empty start/end means "always allowed". Handles midnight-wrapping ranges like 23:00-02:00.
func IsWithinWindow(now time.Time, startHHMM, endHHMM string) bool {
	startHHMM = strings.TrimSpace(startHHMM)
	endHHMM = strings.TrimSpace(endHHMM)
	if startHHMM == "" && endHHMM == "" {
		return true
	}
	if strings.EqualFold(startHHMM, "any") || strings.EqualFold(endHHMM, "any") {
		return true
	}
	startMin, ok1 := parseHHMM(startHHMM)
	endMin, ok2 := parseHHMM(endHHMM)
	if !ok1 || !ok2 {
		return true
	}
	if startMin == endMin {
		return true
	}
	cur := now.Hour()*60 + now.Minute()
	if startMin < endMin {
		return cur >= startMin && cur < endMin
	}
	// Overnight window (e.g., 23:00 to 02:00)
	return cur >= startMin || cur < endMin
}

// IsTrafficIdle evaluates whether recent tunnel throughput stays below maxKbps
// across the configured idleMinutes window (plus checking recent 30s bursts).
func IsTrafficIdle(samples []ThroughputSample, idleMinutes int, maxKbps int, activeConns int) (bool, float64, string) {
	if idleMinutes <= 0 {
		idleMinutes = 5
	}
	if maxKbps <= 0 {
		maxKbps = 128
	}
	if len(samples) == 0 {
		if activeConns > 0 {
			return false, 0, fmt.Sprintf("%d active proxy connection(s) detected", activeConns)
		}
		return true, 0, ""
	}

	// Samples arrive every 5s -> 12 samples per minute.
	want := idleMinutes * 12
	if want > len(samples) {
		want = len(samples)
	}
	window := samples[len(samples)-want:]

	var sumKbps float64
	var peakRecentKbps float64
	recentStart := len(window) - 6 // last ~30 seconds
	if recentStart < 0 {
		recentStart = 0
	}
	for i, s := range window {
		kbps := float64(s.RxBps+s.TxBps) / 1000.0
		sumKbps += kbps
		if i >= recentStart && kbps > peakRecentKbps {
			peakRecentKbps = kbps
		}
	}
	avgKbps := sumKbps / float64(len(window))
	observed := math.Round(math.Max(avgKbps, peakRecentKbps)*10) / 10

	if avgKbps > float64(maxKbps) {
		return false, observed, fmt.Sprintf("Active traffic detected (%.0f kbps avg > %d kbps threshold)", avgKbps, maxKbps)
	}
	if peakRecentKbps > float64(maxKbps)*1.5 {
		return false, observed, fmt.Sprintf("Recent burst detected (%.0f kbps > %d kbps threshold)", peakRecentKbps, maxKbps)
	}
	return true, observed, ""
}

// ParseAptCandidate extracts the candidate version from `apt-get --just-print upgrade nordvpn`.
func ParseAptCandidate(out string) (available bool, version string) {
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "Inst nordvpn ") {
			// Format: "Inst nordvpn [3.18.0] (3.19.0 NordVPN:stable [amd64])"
			if open := strings.Index(line, "("); open >= 0 {
				rest := line[open+1:]
				fields := strings.Fields(rest)
				if len(fields) > 0 {
					return true, fields[0]
				}
			}
			return true, "available"
		}
	}
	return false, ""
}

// CheckForUpdates checks apt for a newer nordvpn package without touching active tunnels.
func (s *Supervisor) CheckForUpdates(ctx context.Context) AutoUpdateState {
	runner := s.vpn.Runner()
	uCtx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()

	s.logs.Add("updater", "info", "Checking for NordVPN package updates...")
	installed := s.vpn.Version(ctx)
	_, updErr := runner.Run(uCtx, "apt-get", "update", "-qq")
	now := time.Now().UTC()

	s.mu.Lock()
	s.update.InstalledVersion = installed
	s.update.LastCheckedAt = &now
	s.mu.Unlock()

	if updErr != nil {
		s.mu.Lock()
		s.update.LastError = fmt.Sprintf("apt-get update failed: %v", updErr)
		s.mu.Unlock()
		s.logs.Addf("updater", "warn", "apt-get update failed: %v", updErr)
		return s.AutoUpdateSnapshot()
	}

	simOut, simErr := runner.Run(uCtx, "apt-get", "--just-print", "upgrade", "nordvpn")
	if simErr != nil && len(simOut) == 0 {
		s.mu.Lock()
		s.update.LastError = fmt.Sprintf("apt-get check failed: %v", simErr)
		s.mu.Unlock()
		return s.AutoUpdateSnapshot()
	}

	avail, candidate := ParseAptCandidate(string(simOut))
	s.mu.Lock()
	s.update.UpdateAvailable = avail
	s.update.CandidateVersion = candidate
	s.update.LastError = ""
	if !avail {
		s.update.PostponedAt = nil
		s.update.PostponedReason = ""
	}
	s.mu.Unlock()

	if avail {
		s.logs.Addf("updater", "info", "NordVPN update available: %s (installed: %s)", candidate, installed)
	} else {
		s.logs.Addf("updater", "info", "NordVPN is up to date (%s).", installed)
	}
	return s.AutoUpdateSnapshot()
}

// ApplyUpdateNow performs a leak-safe NordVPN upgrade:
// stops proxies -> disconnects & stops nordvpnd -> upgrades -> restores protection -> reconnects -> starts proxies.
func (s *Supervisor) ApplyUpdateNow(ctx context.Context, reason string) error {
	s.mu.Lock()
	if s.update.Updating || s.maintenance {
		s.mu.Unlock()
		return fmt.Errorf("an update or maintenance task is already running")
	}
	s.update.Updating = true
	s.update.LastError = ""
	s.update.PostponedAt = nil
	s.update.PostponedReason = ""
	s.maintenance = true
	s.mu.Unlock()

	defer func() {
		s.mu.Lock()
		s.update.Updating = false
		s.maintenance = false
		s.mu.Unlock()
	}()

	s.logs.Addf("updater", "info", "Starting leak-safe NordVPN upgrade (%s)...", reason)

	// 1. Stop proxies FIRST so no clearnet leak occurs while nordvpnd restarts.
	s.StopProxies()
	s.logs.Add("updater", "info", "Proxies stopped during maintenance to prevent traffic leaks.")

	runner := s.vpn.Runner()
	_, _ = s.vpn.Disconnect(ctx)
	_, _ = runner.Run(ctx, "pkill", "-x", "nordvpnd")
	time.Sleep(1 * time.Second)

	// 2. Upgrade NordVPN package.
	instCtx, cancel := context.WithTimeout(ctx, 4*time.Minute)
	defer cancel()
	out, err := runner.Run(instCtx, "apt-get", "install", "-y", "--only-upgrade", "--no-install-recommends", "nordvpn")
	if err != nil {
		errMsg := fmt.Sprintf("nordvpn upgrade failed: %v (%s)", err, strings.TrimSpace(string(out)))
		s.logs.Add("updater", "error", errMsg)
		s.mu.Lock()
		s.update.LastError = errMsg
		s.mu.Unlock()
	}

	// 3. Restart nordvpnd and wait for its UNIX socket.
	s.ensureNordDaemon(ctx)

	// 4. Re-apply hardened settings, verify login, and whitelist subnets/ports.
	s.reapplyProtectionAndWhitelists(ctx)

	// 5. Reconnect VPN tunnel (unless user had manually paused prior to update).
	s.mu.RLock()
	paused := s.manualPaused
	s.mu.RUnlock()
	if !paused {
		target := s.ActiveTarget()
		if _, connErr := s.vpn.Connect(ctx, target); connErr != nil {
			s.logs.Addf("updater", "error", "Reconnect after upgrade failed: %v", connErr)
		} else {
			s.logs.Addf("updater", "info", "Reconnected to %s after upgrade.", target.Country)
		}
	}

	// 6. Restart proxies.
	s.StartProxies()

	newVer := s.vpn.Version(ctx)
	now := time.Now().UTC()
	s.mu.Lock()
	s.update.InstalledVersion = newVer
	if err == nil {
		s.update.UpdateAvailable = false
		s.update.CandidateVersion = ""
		s.update.LastUpdatedAt = &now
	}
	s.mu.Unlock()

	s.logs.Addf("updater", "info", "Maintenance complete. Installed NordVPN version: %s", newVer)
	return err
}

func (s *Supervisor) AutoUpdateSnapshot() AutoUpdateState {
	policy := s.store.AutoUpdatePolicy()
	samples := s.SamplesCopy()
	activeConns := s.ActiveProxyConnections()
	within := IsWithinWindow(time.Now(), policy.WindowStart, policy.WindowEnd)
	idle, obsKbps, idleReason := IsTrafficIdle(samples, policy.IdleMinutes, policy.IdleMaxKbps, activeConns)

	s.mu.RLock()
	st := s.update
	s.mu.RUnlock()

	st.Policy = policy
	st.WithinWindow = within
	st.TrafficIdle = idle
	st.ObservedKbps = obsKbps

	switch {
	case st.Updating:
		st.StatusSummary = "Installing update (proxies paused for leak protection)"
	case !st.UpdateAvailable && st.LastCheckedAt == nil:
		if policy.Enabled {
			st.StatusSummary = fmt.Sprintf("Scheduled (window %s)", formatWindowLabel(policy))
		} else {
			st.StatusSummary = "Auto-update disabled"
		}
	case !st.UpdateAvailable:
		st.StatusSummary = "Up to date"
	case !policy.Enabled:
		st.StatusSummary = fmt.Sprintf("Update %s available (manual install)", st.CandidateVersion)
	case !within:
		st.StatusSummary = fmt.Sprintf("Update %s queued for window %s", st.CandidateVersion, formatWindowLabel(policy))
	case policy.PostponeActive && !idle:
		if st.PostponedReason == "" {
			st.PostponedReason = idleReason
		}
		st.StatusSummary = fmt.Sprintf("Postponed: %s", idleReason)
	default:
		st.StatusSummary = fmt.Sprintf("Ready to install %s", st.CandidateVersion)
	}
	return st
}

func formatWindowLabel(p store.AutoUpdatePolicy) string {
	if p.WindowStart == "" && p.WindowEnd == "" {
		return "anytime"
	}
	return p.WindowStart + "–" + p.WindowEnd
}
