package store

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ConnectionTarget stores a persisted NordVPN destination override.
type ConnectionTarget struct {
	Country string `json:"country"`
	City    string `json:"city,omitempty"`
	Group   string `json:"group,omitempty"`
}

// AutoUpdatePolicy controls scheduled and activity-aware NordVPN package updates.
type AutoUpdatePolicy struct {
	Enabled        bool   `json:"enabled"`
	WindowStart    string `json:"window_start"`
	WindowEnd      string `json:"window_end"`
	IdleMinutes    int    `json:"idle_minutes"`
	IdleMaxKbps    int    `json:"idle_max_kbps"`
	PostponeActive bool   `json:"postpone_active"`
}

// APIKeyRecord stores only the SHA-256 hash and display metadata of an external API key.
type APIKeyRecord struct {
	ID         string     `json:"id"`
	Name       string     `json:"name"`
	Prefix     string     `json:"prefix"`
	SHA256Hash string     `json:"sha256_hash"`
	CreatedAt  time.Time  `json:"created_at"`
	LastUsedAt *time.Time `json:"last_used_at,omitempty"`
}

// PublicAPIKey strips the hash for API responses.
type PublicAPIKey struct {
	ID         string     `json:"id"`
	Name       string     `json:"name"`
	Prefix     string     `json:"prefix"`
	CreatedAt  time.Time  `json:"created_at"`
	LastUsedAt *time.Time `json:"last_used_at,omitempty"`
}

// PortalState is the persisted JSON structure in /config/portal.json.
type PortalState struct {
	ConnectionOverride    *ConnectionTarget `json:"connection_override,omitempty"`
	RequireExternalAPIKey bool              `json:"require_external_api_key"`
	APIKeys               []APIKeyRecord    `json:"api_keys"`
	AutoUpdate            *AutoUpdatePolicy `json:"auto_update,omitempty"`
}

// EnvDefaults provides initial values when portal.json does not yet exist.
type EnvDefaults struct {
	AutoUpdateEnabled bool
	WindowStart       string
	WindowEnd         string
	IdleMinutes       int
	IdleMaxKbps       int
	PUID              string
	PGID              string
}

// ConfigStore manages atomic, thread-safe access to /config/portal.json.
type ConfigStore struct {
	mu           sync.RWMutex
	path         string
	state        PortalState
	puid         int
	pgid         int
	hasOwnership bool
	lastFlush    map[string]time.Time
}

// DefaultAutoUpdatePolicy returns safe off-hours defaults that postpone during active streaming.
func DefaultAutoUpdatePolicy(defaults EnvDefaults) AutoUpdatePolicy {
	start := strings.TrimSpace(defaults.WindowStart)
	end := strings.TrimSpace(defaults.WindowEnd)
	if start == "" && end == "" {
		start = "03:00"
		end = "05:00"
	}
	idleMin := defaults.IdleMinutes
	if idleMin <= 0 {
		idleMin = 5
	}
	idleKbps := defaults.IdleMaxKbps
	if idleKbps <= 0 {
		idleKbps = 128
	}
	return AutoUpdatePolicy{
		Enabled:        defaults.AutoUpdateEnabled,
		WindowStart:    start,
		WindowEnd:      end,
		IdleMinutes:    idleMin,
		IdleMaxKbps:    idleKbps,
		PostponeActive: true,
	}
}

// Open loads or initializes the portal configuration store at path.
func Open(path string, defaults EnvDefaults) (*ConfigStore, error) {
	s := &ConfigStore{
		path:      path,
		lastFlush: make(map[string]time.Time),
	}
	if puid, err1 := strconv.Atoi(strings.TrimSpace(defaults.PUID)); err1 == nil {
		if pgid, err2 := strconv.Atoi(strings.TrimSpace(defaults.PGID)); err2 == nil {
			s.puid = puid
			s.pgid = pgid
			s.hasOwnership = true
		}
	}

	defaultPolicy := DefaultAutoUpdatePolicy(defaults)
	data, err := os.ReadFile(path)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("read config store: %w", err)
		}
		s.state = PortalState{
			APIKeys:    []APIKeyRecord{},
			AutoUpdate: &defaultPolicy,
		}
		return s, nil
	}

	if err := json.Unmarshal(data, &s.state); err != nil {
		return nil, fmt.Errorf("parse config store %s: %w", path, err)
	}
	if s.state.APIKeys == nil {
		s.state.APIKeys = []APIKeyRecord{}
	}
	if s.state.AutoUpdate == nil {
		s.state.AutoUpdate = &defaultPolicy
	} else {
		if s.state.AutoUpdate.IdleMinutes <= 0 {
			s.state.AutoUpdate.IdleMinutes = 5
		}
		if s.state.AutoUpdate.IdleMaxKbps <= 0 {
			s.state.AutoUpdate.IdleMaxKbps = 128
		}
	}
	return s, nil
}

func (s *ConfigStore) saveLocked() error {
	dir := filepath.Dir(s.path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("create config dir: %w", err)
	}
	payload, err := json.MarshalIndent(s.state, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal config store: %w", err)
	}
	payload = append(payload, '\n')

	tmp := filepath.Join(dir, ".portal.json.tmp")
	if err := os.WriteFile(tmp, payload, 0o600); err != nil {
		return fmt.Errorf("write temp config store: %w", err)
	}
	if s.hasOwnership {
		_ = os.Chown(tmp, s.puid, s.pgid)
	}
	if err := os.Rename(tmp, s.path); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("commit config store: %w", err)
	}
	return nil
}

// ConnectionOverride returns a copy of the persisted connection target, or nil.
func (s *ConfigStore) ConnectionOverride() *ConnectionTarget {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.state.ConnectionOverride == nil {
		return nil
	}
	cp := *s.state.ConnectionOverride
	return &cp
}

// SetConnectionOverride saves or clears the persisted connection target.
func (s *ConfigStore) SetConnectionOverride(target *ConnectionTarget) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if target == nil {
		s.state.ConnectionOverride = nil
	} else {
		cp := *target
		s.state.ConnectionOverride = &cp
	}
	return s.saveLocked()
}

// AutoUpdatePolicy returns a copy of the persisted auto-update policy.
func (s *ConfigStore) AutoUpdatePolicy() AutoUpdatePolicy {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.state.AutoUpdate == nil {
		return AutoUpdatePolicy{
			WindowStart:    "03:00",
			WindowEnd:      "05:00",
			IdleMinutes:    5,
			IdleMaxKbps:    128,
			PostponeActive: true,
		}
	}
	return *s.state.AutoUpdate
}

// SetAutoUpdatePolicy validates and persists the auto-update policy.
func (s *ConfigStore) SetAutoUpdatePolicy(p AutoUpdatePolicy) error {
	p.WindowStart = strings.TrimSpace(p.WindowStart)
	p.WindowEnd = strings.TrimSpace(p.WindowEnd)
	if p.IdleMinutes < 1 {
		p.IdleMinutes = 1
	}
	if p.IdleMinutes > 60 {
		p.IdleMinutes = 60
	}
	if p.IdleMaxKbps < 8 {
		p.IdleMaxKbps = 8
	}
	if p.IdleMaxKbps > 100000 {
		p.IdleMaxKbps = 100000
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	cp := p
	s.state.AutoUpdate = &cp
	return s.saveLocked()
}

// RequireExternalAPIKey returns whether external API calls require an nvpn_ API key.
func (s *ConfigStore) RequireExternalAPIKey() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.state.RequireExternalAPIKey
}

// SetRequireExternalAPIKey toggles external API key enforcement.
func (s *ConfigStore) SetRequireExternalAPIKey(require bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.state.RequireExternalAPIKey = require
	return s.saveLocked()
}

// ListAPIKeys returns sanitized metadata for all stored API keys.
func (s *ConfigStore) ListAPIKeys() []PublicAPIKey {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]PublicAPIKey, 0, len(s.state.APIKeys))
	for _, k := range s.state.APIKeys {
		var lu *time.Time
		if k.LastUsedAt != nil {
			t := *k.LastUsedAt
			lu = &t
		}
		out = append(out, PublicAPIKey{
			ID:         k.ID,
			Name:       k.Name,
			Prefix:     k.Prefix,
			CreatedAt:  k.CreatedAt,
			LastUsedAt: lu,
		})
	}
	return out
}

// KeyCount returns the number of stored API keys.
func (s *ConfigStore) KeyCount() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.state.APIKeys)
}

// CreateAPIKey mints a new random nvpn_ token, stores only its SHA-256 hash,
// and auto-enables RequireExternalAPIKey when the first key is created.
func (s *ConfigStore) CreateAPIKey(name string) (string, PublicAPIKey, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return "", PublicAPIKey{}, errors.New("api key name is required")
	}
	if len(name) > 64 {
		return "", PublicAPIKey{}, errors.New("api key name must be 64 characters or fewer")
	}

	rawBytes := make([]byte, 24)
	if _, err := rand.Read(rawBytes); err != nil {
		return "", PublicAPIKey{}, fmt.Errorf("generate api key: %w", err)
	}
	idBytes := make([]byte, 8)
	if _, err := rand.Read(idBytes); err != nil {
		return "", PublicAPIKey{}, fmt.Errorf("generate key id: %w", err)
	}

	rawToken := "nvpn_" + hex.EncodeToString(rawBytes)
	hashBytes := sha256.Sum256([]byte(rawToken))
	hashHex := hex.EncodeToString(hashBytes[:])
	now := time.Now().UTC()

	rec := APIKeyRecord{
		ID:         hex.EncodeToString(idBytes),
		Name:       name,
		Prefix:     rawToken[:12],
		SHA256Hash: hashHex,
		CreatedAt:  now,
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.state.APIKeys) == 0 {
		s.state.RequireExternalAPIKey = true
	}
	s.state.APIKeys = append(s.state.APIKeys, rec)
	if err := s.saveLocked(); err != nil {
		return "", PublicAPIKey{}, err
	}

	return rawToken, PublicAPIKey{
		ID:        rec.ID,
		Name:      rec.Name,
		Prefix:    rec.Prefix,
		CreatedAt: rec.CreatedAt,
	}, nil
}

// ValidateAPIKey verifies a bearer/header token in constant time and updates LastUsedAt.
func (s *ConfigStore) ValidateAPIKey(rawToken string) (*PublicAPIKey, bool) {
	rawToken = strings.TrimSpace(rawToken)
	if !strings.HasPrefix(rawToken, "nvpn_") {
		return nil, false
	}
	sum := sha256.Sum256([]byte(rawToken))
	cand := []byte(hex.EncodeToString(sum[:]))

	s.mu.Lock()
	defer s.mu.Unlock()

	matchedIdx := -1
	for i := range s.state.APIKeys {
		stored := []byte(s.state.APIKeys[i].SHA256Hash)
		if subtle.ConstantTimeCompare(stored, cand) == 1 {
			matchedIdx = i
		}
	}
	if matchedIdx == -1 {
		return nil, false
	}

	now := time.Now().UTC()
	rec := &s.state.APIKeys[matchedIdx]
	rec.LastUsedAt = &now

	// Throttle disk flushes for last_used_at to avoid excessive writes on high-frequency polling.
	if last, ok := s.lastFlush[rec.ID]; !ok || now.Sub(last) >= time.Minute {
		s.lastFlush[rec.ID] = now
		_ = s.saveLocked()
	}

	lu := now
	return &PublicAPIKey{
		ID:         rec.ID,
		Name:       rec.Name,
		Prefix:     rec.Prefix,
		CreatedAt:  rec.CreatedAt,
		LastUsedAt: &lu,
	}, true
}

// DeleteAPIKey revokes a stored API key by ID.
func (s *ConfigStore) DeleteAPIKey(id string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, k := range s.state.APIKeys {
		if k.ID == id {
			s.state.APIKeys = append(s.state.APIKeys[:i], s.state.APIKeys[i+1:]...)
			delete(s.lastFlush, id)
			if err := s.saveLocked(); err != nil {
				return false, err
			}
			return true, nil
		}
	}
	return false, nil
}
