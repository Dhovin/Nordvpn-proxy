package vpn

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os/exec"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/dhovin/nordvpn-proxy/portal/internal/store"
)

// Runner abstracts external command execution for testing.
type Runner interface {
	Run(ctx context.Context, name string, args ...string) ([]byte, error)
}

// ExecRunner runs real OS commands via exec.CommandContext.
type ExecRunner struct{}

func (ExecRunner) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	var buf bytes.Buffer
	cmd.Stdout = &buf
	cmd.Stderr = &buf
	err := cmd.Run()
	return buf.Bytes(), err
}

// Status holds parsed output from `nordvpn status`.
type Status struct {
	Connected    bool   `json:"connected"`
	State        string `json:"state"`
	Hostname     string `json:"hostname,omitempty"`
	ServerIP     string `json:"server_ip,omitempty"`
	Country      string `json:"country,omitempty"`
	City         string `json:"city,omitempty"`
	Technology   string `json:"technology,omitempty"`
	Protocol     string `json:"protocol,omitempty"`
	TransferRx   string `json:"transfer_rx,omitempty"`
	TransferTx   string `json:"transfer_tx,omitempty"`
	UptimeString string `json:"uptime,omitempty"`
	Raw          string `json:"-"`
}

// Settings holds parsed output from `nordvpn settings`.
type Settings struct {
	Technology           string   `json:"technology,omitempty"`
	Protocol             string   `json:"protocol,omitempty"`
	KillSwitch           bool     `json:"killswitch"`
	ThreatProtectionLite bool     `json:"threat_protection_lite"`
	Obfuscate            bool     `json:"obfuscate"`
	PostQuantum          bool     `json:"post_quantum"`
	IPv6                 bool     `json:"ipv6"`
	LANDiscovery         bool     `json:"lan_discovery"`
	DNS                  string   `json:"dns,omitempty"`
	WhitelistedSubnets   []string `json:"whitelisted_subnets"`
	WhitelistedPorts     []string `json:"whitelisted_ports"`
}

// GeoInfo holds public exit IP and geolocation data over the VPN tunnel.
type GeoInfo struct {
	IP           string    `json:"ip"`
	Country      string    `json:"country,omitempty"`
	CountryCode  string    `json:"country_code,omitempty"`
	Region       string    `json:"region,omitempty"`
	City         string    `json:"city,omitempty"`
	Org          string    `json:"org,omitempty"`
	LastChecked  time.Time `json:"last_checked"`
	LastHostname string    `json:"-"`
}

// Locations holds cached NordVPN countries and specialty groups.
type Locations struct {
	Countries []string `json:"countries"`
	Groups    []string `json:"groups"`
	Cities    []string `json:"cities,omitempty"`
}

var (
	ansiRe       = regexp.MustCompile(`\x1b\[[0-9;?]*[a-zA-Z]`)
	identifierRe = regexp.MustCompile(`^[A-Za-z0-9_.\-]{1,64}$`)
	spinnerRe    = regexp.MustCompile(`(?m)^[\s\-\\|/]+$`)
)

// CleanCLIOutput strips ANSI escape sequences and NordVPN spinner frames.
func CleanCLIOutput(raw string) string {
	s := ansiRe.ReplaceAllString(raw, "")
	s = strings.ReplaceAll(s, "\r\n", "\n")
	// NordVPN uses \r to overwrite spinner frames on the same line.
	lines := strings.Split(s, "\n")
	out := make([]string, 0, len(lines))
	for _, line := range lines {
		if idx := strings.LastIndex(line, "\r"); idx >= 0 {
			line = line[idx+1:]
		}
		line = strings.TrimSpace(line)
		if line == "" || spinnerRe.MatchString(line) {
			continue
		}
		out = append(out, line)
	}
	return strings.Join(out, "\n")
}

// ValidateIdentifier ensures CLI arguments contain only safe characters and cannot inject flags.
func ValidateIdentifier(s string) error {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil
	}
	if strings.HasPrefix(s, "-") {
		return fmt.Errorf("invalid identifier %q: must not start with '-'", s)
	}
	if !identifierRe.MatchString(s) {
		return fmt.Errorf("invalid identifier %q: contains disallowed characters", s)
	}
	return nil
}

// Client wraps the NordVPN Linux CLI with caching and input validation.
type Client struct {
	runner Runner

	mu           sync.Mutex
	cachedLocs   Locations
	locsCachedAt time.Time
	cachedCities map[string]cachedCityList
	cachedGeo    *GeoInfo
}

type cachedCityList struct {
	cities []string
	at     time.Time
}

// NewClient constructs a VPN Client using the provided command runner.
func NewClient(runner Runner) *Client {
	if runner == nil {
		runner = ExecRunner{}
	}
	return &Client{
		runner:       runner,
		cachedCities: make(map[string]cachedCityList),
	}
}

// Runner returns the underlying command runner.
func (c *Client) Runner() Runner {
	return c.runner
}

// UnlockResolv best-effort clears the immutable attribute on /etc/resolv.conf.
func (c *Client) UnlockResolv(ctx context.Context) {
	uCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	_, _ = c.runner.Run(uCtx, "chattr", "-i", "/etc/resolv.conf")
}

// CleanVersion strips leading "NordVPN Version " prefix from `nordvpn --version`.
func CleanVersion(raw string) string {
	clean := CleanCLIOutput(raw)
	if clean == "" {
		return "Unknown"
	}
	lower := strings.ToLower(clean)
	if strings.HasPrefix(lower, "nordvpn version ") {
		return strings.TrimSpace(clean[len("nordvpn version "):])
	}
	return clean
}

// Version returns the installed NordVPN CLI version string.
func (c *Client) Version(ctx context.Context) string {
	vCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	out, err := c.runner.Run(vCtx, "nordvpn", "--version")
	if err != nil {
		return "Unknown"
	}
	return CleanVersion(string(out))
}

// ParseStatus parses output from `nordvpn status`.
func ParseStatus(raw string) Status {
	clean := CleanCLIOutput(raw)
	st := Status{
		State: "Disconnected",
		Raw:   clean,
	}
	for _, line := range strings.Split(clean, "\n") {
		key, val, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		k := strings.ToLower(strings.TrimSpace(key))
		v := strings.TrimSpace(val)
		switch k {
		case "status":
			st.State = v
			st.Connected = strings.EqualFold(v, "connected")
		case "hostname", "server":
			st.Hostname = v
		case "ip":
			st.ServerIP = v
		case "country":
			st.Country = v
		case "city":
			st.City = v
		case "current technology", "technology":
			st.Technology = v
		case "current protocol", "protocol":
			st.Protocol = v
		case "transfer":
			parseTransferLine(v, &st)
		case "uptime":
			st.UptimeString = v
		}
	}
	return st
}

func parseTransferLine(val string, st *Status) {
	// Typical format: "12.34 MiB received, 5.67 MiB sent"
	parts := strings.Split(val, ",")
	for _, p := range parts {
		p = strings.TrimSpace(p)
		lower := strings.ToLower(p)
		if strings.Contains(lower, "received") {
			st.TransferRx = strings.TrimSpace(strings.TrimSuffix(lower, "received"))
			// Preserve original unit casing.
			st.TransferRx = strings.TrimSpace(p[:len(p)-len("received")])
		} else if strings.Contains(lower, "sent") {
			st.TransferTx = strings.TrimSpace(p[:len(p)-len("sent")])
		}
	}
}

// Status executes `nordvpn status` and parses the response.
func (c *Client) Status(ctx context.Context) (Status, error) {
	sCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	out, err := c.runner.Run(sCtx, "nordvpn", "status")
	parsed := ParseStatus(string(out))
	if err != nil {
		if parsed.Raw == "" {
			return parsed, fmt.Errorf("nordvpn status: %w", err)
		}
	}
	return parsed, nil
}

// ParseSettings parses output from `nordvpn settings`.
func ParseSettings(raw string) Settings {
	clean := CleanCLIOutput(raw)
	s := Settings{
		WhitelistedSubnets: []string{},
		WhitelistedPorts:   []string{},
	}
	section := ""
	for _, line := range strings.Split(clean, "\n") {
		if strings.Contains(line, ":") {
			key, val, _ := strings.Cut(line, ":")
			k := strings.ToLower(strings.TrimSpace(key))
			v := strings.TrimSpace(val)
			vLower := strings.ToLower(v)
			switch k {
			case "technology":
				s.Technology = v
				section = ""
			case "protocol":
				s.Protocol = v
				section = ""
			case "kill switch":
				s.KillSwitch = vLower == "enabled"
				section = ""
			case "real-time protection", "threat protection lite", "cybersec":
				s.ThreatProtectionLite = vLower == "enabled"
				section = ""
			case "post-quantum vpn", "post-quantum":
				s.PostQuantum = vLower == "enabled"
				section = ""
			case "obfuscate":
				s.Obfuscate = vLower == "enabled"
				section = ""
			case "ipv6":
				s.IPv6 = vLower == "enabled"
				section = ""
			case "lan discovery":
				s.LANDiscovery = vLower == "enabled"
				section = ""
			case "dns":
				s.DNS = v
				section = ""
			case "allowlisted subnets", "whitelisted subnets":
				section = "subnets"
			case "allowlisted ports", "whitelisted ports":
				section = "ports"
			default:
				section = ""
			}
			continue
		}
		item := strings.TrimSpace(line)
		if item == "" {
			continue
		}
		switch section {
		case "subnets":
			s.WhitelistedSubnets = append(s.WhitelistedSubnets, item)
		case "ports":
			s.WhitelistedPorts = append(s.WhitelistedPorts, item)
		}
	}
	return s
}

// Settings queries `nordvpn settings`.
func (c *Client) Settings(ctx context.Context) (Settings, error) {
	sCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	out, err := c.runner.Run(sCtx, "nordvpn", "settings")
	if err != nil && len(out) == 0 {
		return Settings{}, fmt.Errorf("nordvpn settings: %w", err)
	}
	return ParseSettings(string(out)), nil
}

// AccountInfo checks whether the NordVPN daemon currently has a logged-in account.
func (c *Client) AccountInfo(ctx context.Context) (bool, string) {
	aCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	out, err := c.runner.Run(aCtx, "nordvpn", "account")
	clean := CleanCLIOutput(string(out))
	lower := strings.ToLower(clean)
	if err != nil || strings.Contains(lower, "not logged in") {
		return false, clean
	}
	return true, clean
}

// ParseTokenList splits whitespace/comma-separated country, city, or group listings.
func ParseTokenList(raw string) []string {
	clean := CleanCLIOutput(raw)
	if clean == "" {
		return []string{}
	}
	// Replace commas with spaces so both comma-separated and column output parse consistently.
	clean = strings.ReplaceAll(clean, ",", " ")
	fields := strings.Fields(clean)
	seen := make(map[string]struct{}, len(fields))
	out := make([]string, 0, len(fields))
	for _, f := range fields {
		f = strings.TrimSpace(f)
		if f == "" || strings.HasPrefix(f, "-") || strings.Contains(f, ":") {
			continue
		}
		if _, exists := seen[f]; !exists {
			seen[f] = struct{}{}
			out = append(out, f)
		}
	}
	sort.Strings(out)
	return out
}

// Locations returns cached countries and groups (30-minute TTL).
func (c *Client) Locations(ctx context.Context) (Locations, error) {
	c.mu.Lock()
	if time.Since(c.locsCachedAt) < 30*time.Minute && len(c.cachedLocs.Countries) > 0 {
		cp := c.cachedLocs
		c.mu.Unlock()
		return cp, nil
	}
	c.mu.Unlock()

	lCtx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	cOut, err := c.runner.Run(lCtx, "nordvpn", "countries")
	if err != nil && len(cOut) == 0 {
		return Locations{}, fmt.Errorf("nordvpn countries: %w", err)
	}
	gOut, _ := c.runner.Run(lCtx, "nordvpn", "groups")

	locs := Locations{
		Countries: ParseTokenList(string(cOut)),
		Groups:    ParseTokenList(string(gOut)),
	}
	c.mu.Lock()
	c.cachedLocs = locs
	c.locsCachedAt = time.Now()
	c.mu.Unlock()
	return locs, nil
}

// Cities returns cached cities for a given country (30-minute TTL).
func (c *Client) Cities(ctx context.Context, country string) ([]string, error) {
	country = strings.TrimSpace(country)
	if err := ValidateIdentifier(country); err != nil {
		return nil, err
	}
	if country == "" {
		return []string{}, nil
	}

	c.mu.Lock()
	if entry, ok := c.cachedCities[country]; ok && time.Since(entry.at) < 30*time.Minute {
		out := append([]string(nil), entry.cities...)
		c.mu.Unlock()
		return out, nil
	}
	c.mu.Unlock()

	lCtx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	out, err := c.runner.Run(lCtx, "nordvpn", "cities", country)
	if err != nil && len(out) == 0 {
		return []string{}, fmt.Errorf("nordvpn cities %s: %w", country, err)
	}
	cities := ParseTokenList(string(out))
	c.mu.Lock()
	c.cachedCities[country] = cachedCityList{cities: cities, at: time.Now()}
	c.mu.Unlock()
	return cities, nil
}

// Connect connects NordVPN to the validated country/city/group target.
func (c *Client) Connect(ctx context.Context, target store.ConnectionTarget) (string, error) {
	country := strings.TrimSpace(target.Country)
	city := strings.TrimSpace(target.City)
	group := strings.TrimSpace(target.Group)
	for _, id := range []string{country, city, group} {
		if err := ValidateIdentifier(id); err != nil {
			return "", err
		}
	}

	args := []string{"connect"}
	if group != "" {
		args = append(args, "--group", group)
	}
	if country != "" {
		args = append(args, country)
	}
	if city != "" {
		args = append(args, city)
	}

	cCtx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	out, err := c.runner.Run(cCtx, "nordvpn", args...)
	clean := CleanCLIOutput(string(out))
	if err != nil && group != "" && city == "" {
		// Fallback for older NordVPN CLI syntax: `nordvpn connect <Country> <Group>`
		fbArgs := []string{"connect"}
		if country != "" {
			fbArgs = append(fbArgs, country)
		}
		fbArgs = append(fbArgs, group)
		fbOut, fbErr := c.runner.Run(cCtx, "nordvpn", fbArgs...)
		if fbErr == nil {
			clean = CleanCLIOutput(string(fbOut))
			err = nil
		}
	}
	c.UnlockResolv(ctx)
	c.InvalidateGeoCache()
	if err != nil {
		return clean, fmt.Errorf("nordvpn connect failed: %s (%w)", clean, err)
	}
	return clean, nil
}

// Disconnect disconnects the VPN tunnel and unlocks /etc/resolv.conf.
func (c *Client) Disconnect(ctx context.Context) (string, error) {
	dCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	out, err := c.runner.Run(dCtx, "nordvpn", "disconnect")
	c.UnlockResolv(ctx)
	c.InvalidateGeoCache()
	clean := CleanCLIOutput(string(out))
	if err != nil {
		return clean, fmt.Errorf("nordvpn disconnect failed: %s (%w)", clean, err)
	}
	return clean, nil
}

// SetSetting updates a strictly allowlisted NordVPN boolean setting.
func (c *Client) SetSetting(ctx context.Context, setting string, enabled bool) (string, error) {
	setting = strings.ToLower(strings.TrimSpace(setting))
	val := "off"
	if enabled {
		val = "on"
	}
	var cmdName string
	var fallbacks []string
	switch setting {
	case "killswitch":
		cmdName = "killswitch"
	case "threatprotectionlite", "threat-protection-lite", "tpl", "cybersec", "protection", "real-time-protection":
		cmdName = "protection"
		fallbacks = []string{"threat-protection-lite", "threatprotectionlite", "cybersec"}
	case "post-quantum", "post_quantum", "pq":
		cmdName = "post-quantum"
		fallbacks = []string{"pq"}
	case "obfuscate":
		cmdName = "obfuscate"
	case "lan-discovery", "landiscovery":
		cmdName = "lan-discovery"
	default:
		return "", errors.New("unsupported setting; allowed: killswitch, threatprotectionlite/protection, post-quantum, obfuscate, lan-discovery")
	}

	sCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	out, err := c.runner.Run(sCtx, "nordvpn", "set", cmdName, val)
	clean := CleanCLIOutput(string(out))
	if err != nil && len(fallbacks) > 0 {
		for _, alt := range fallbacks {
			altOut, altErr := c.runner.Run(sCtx, "nordvpn", "set", alt, val)
			if altErr == nil {
				return CleanCLIOutput(string(altOut)), nil
			}
			clean = CleanCLIOutput(string(altOut))
		}
	}
	if err != nil {
		return clean, fmt.Errorf("nordvpn set %s %s: %s (%w)", cmdName, val, clean, err)
	}
	return clean, nil
}

// InvalidateGeoCache clears the cached public exit-IP lookup.
func (c *Client) InvalidateGeoCache() {
	c.mu.Lock()
	c.cachedGeo = nil
	c.mu.Unlock()
}

// PublicGeo fetches (and caches for 10m) the container's public exit IP and location.
func (c *Client) PublicGeo(ctx context.Context, activeHostname string, force bool) (*GeoInfo, error) {
	c.mu.Lock()
	if !force && c.cachedGeo != nil && c.cachedGeo.LastHostname == activeHostname && time.Since(c.cachedGeo.LastChecked) < 10*time.Minute {
		cp := *c.cachedGeo
		c.mu.Unlock()
		return &cp, nil
	}
	c.mu.Unlock()

	httpClient := &http.Client{Timeout: 6 * time.Second}
	geo, err := fetchIPAPI(ctx, httpClient)
	if err != nil {
		geo, err = fetchIPInfo(ctx, httpClient)
		if err != nil {
			return nil, err
		}
	}
	geo.LastChecked = time.Now().UTC()
	geo.LastHostname = activeHostname

	c.mu.Lock()
	c.cachedGeo = geo
	c.mu.Unlock()
	cp := *geo
	return &cp, nil
}

func fetchIPAPI(ctx context.Context, client *http.Client) (*GeoInfo, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://ipapi.co/json/", nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "nordvpn-proxy-portal/1.0")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("ipapi status %d", resp.StatusCode)
	}
	var payload struct {
		IP          string `json:"ip"`
		CountryName string `json:"country_name"`
		CountryCode string `json:"country_code"`
		Region      string `json:"region"`
		City        string `json:"city"`
		Org         string `json:"org"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 64*1024)).Decode(&payload); err != nil {
		return nil, err
	}
	if payload.IP == "" {
		return nil, errors.New("ipapi returned empty ip")
	}
	return &GeoInfo{
		IP:          payload.IP,
		Country:     payload.CountryName,
		CountryCode: payload.CountryCode,
		Region:      payload.Region,
		City:        payload.City,
		Org:         payload.Org,
	}, nil
}

func fetchIPInfo(ctx context.Context, client *http.Client) (*GeoInfo, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://ipinfo.io/json", nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "nordvpn-proxy-portal/1.0")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("ipinfo status %d", resp.StatusCode)
	}
	var payload struct {
		IP      string `json:"ip"`
		Country string `json:"country"`
		Region  string `json:"region"`
		City    string `json:"city"`
		Org     string `json:"org"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 64*1024)).Decode(&payload); err != nil {
		return nil, err
	}
	if payload.IP == "" {
		return nil, errors.New("ipinfo returned empty ip")
	}
	return &GeoInfo{
		IP:          payload.IP,
		CountryCode: payload.Country,
		Country:     payload.Country,
		Region:      payload.Region,
		City:        payload.City,
		Org:         payload.Org,
	}, nil
}
