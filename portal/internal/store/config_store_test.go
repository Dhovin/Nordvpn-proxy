package store

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAPIKeyLifecycleAndPersistence(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "portal.json")

	st, err := Open(cfgPath, EnvDefaults{
		AutoUpdateEnabled: true,
		WindowStart:       "02:00",
		WindowEnd:         "04:00",
		IdleMinutes:       7,
		IdleMaxKbps:       256,
	})
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	if st.RequireExternalAPIKey() {
		t.Fatalf("expected RequireExternalAPIKey=false initially")
	}

	raw, rec, err := st.CreateAPIKey("Uptime Kuma")
	if err != nil {
		t.Fatalf("CreateAPIKey failed: %v", err)
	}
	if !strings.HasPrefix(raw, "nvpn_") || len(raw) != 53 {
		t.Fatalf("unexpected token format: %q", raw)
	}
	if !st.RequireExternalAPIKey() {
		t.Fatalf("expected RequireExternalAPIKey=true after first key creation")
	}

	// Ensure plaintext token is NOT written to disk.
	diskBytes, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatalf("read persisted file: %v", err)
	}
	if strings.Contains(string(diskBytes), raw) {
		t.Fatalf("plaintext API key leaked into portal.json!")
	}

	// Reload store from disk and validate.
	st2, err := Open(cfgPath, EnvDefaults{})
	if err != nil {
		t.Fatalf("reload failed: %v", err)
	}
	if _, ok := st2.ValidateAPIKey(raw); !ok {
		t.Fatalf("expected valid API key after reload")
	}
	if _, ok := st2.ValidateAPIKey("nvpn_wrongtoken000000000000000000000000000000"); ok {
		t.Fatalf("expected invalid API key to fail")
	}

	deleted, err := st2.DeleteAPIKey(rec.ID)
	if err != nil || !deleted {
		t.Fatalf("DeleteAPIKey failed: deleted=%v err=%v", deleted, err)
	}
	if _, ok := st2.ValidateAPIKey(raw); ok {
		t.Fatalf("revoked API key should no longer validate")
	}
}
