package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/dhovin/nordvpn-proxy/portal/internal/diagnostics"
	"github.com/dhovin/nordvpn-proxy/portal/internal/logs"
	"github.com/dhovin/nordvpn-proxy/portal/internal/store"
	"github.com/dhovin/nordvpn-proxy/portal/internal/supervisor"
	"github.com/dhovin/nordvpn-proxy/portal/internal/vpn"
)

func TestAPIKeyAuthFlowAndMetrics(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "portal.json"), store.EnvDefaults{})
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	logBuf := logs.NewRingBuffer(100, nil)
	vpnClient := vpn.NewClient(vpn.ExecRunner{})
	sup := supervisor.New(supervisor.Config{DefaultTarget: store.ConnectionTarget{Country: "Canada"}}, st, vpnClient, logBuf)
	diagSvc := diagnostics.NewService(vpnClient, sup)
	webFS := fstest.MapFS{
		"index.html": {Data: []byte("<html>ok</html>")},
		"styles.css": {Data: []byte("body{}")},
		"app.js":     {Data: []byte("")},
	}

	srv := NewServer("v28", st, vpnClient, sup, diagSvc, logBuf, webFS, "", "")
	h := srv.Handler()

	// 1. /api/v1/health is always open (503 while proxies/VPN aren't started in unit test)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/health", nil))
	if rec.Code != http.StatusServiceUnavailable && rec.Code != http.StatusOK {
		t.Fatalf("unexpected health status: %d", rec.Code)
	}

	// 2. Visit "/" to obtain zero-config UI session cookie
	homeRec := httptest.NewRecorder()
	h.ServeHTTP(homeRec, httptest.NewRequest(http.MethodGet, "/", nil))
	if homeRec.Code != http.StatusOK {
		t.Fatalf("GET / failed: %d", homeRec.Code)
	}
	cookies := homeRec.Result().Cookies()
	if len(cookies) == 0 {
		t.Fatalf("expected session cookie on GET /")
	}

	// 3. Create API key via UI session (with X-Portal-UI CSRF header)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/keys", bytes.NewBufferString(`{"name":"Homepage"}`))
	req.AddCookie(cookies[0])
	req.Header.Set("X-Portal-UI", "1")
	keyRec := httptest.NewRecorder()
	h.ServeHTTP(keyRec, req)
	if keyRec.Code != http.StatusCreated {
		t.Fatalf("expected 201 Created, got %d (%s)", keyRec.Code, keyRec.Body.String())
	}
	var created struct {
		Token string             `json:"token"`
		Key   store.PublicAPIKey `json:"key"`
	}
	if err := json.Unmarshal(keyRec.Body.Bytes(), &created); err != nil {
		t.Fatalf("unmarshal key response: %v", err)
	}

	// 4. External request WITHOUT API key must now be rejected with 401
	unauthRec := httptest.NewRecorder()
	h.ServeHTTP(unauthRec, httptest.NewRequest(http.MethodGet, "/api/v1/status", nil))
	if unauthRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 Unauthorized without API key, got %d", unauthRec.Code)
	}

	// 5. External request WITH X-API-Key succeeds on /api/v1/status and /metrics
	statusReq := httptest.NewRequest(http.MethodGet, "/api/v1/status", nil)
	statusReq.Header.Set("X-API-Key", created.Token)
	statusRec := httptest.NewRecorder()
	h.ServeHTTP(statusRec, statusReq)
	if statusRec.Code != http.StatusOK {
		t.Fatalf("expected 200 with valid X-API-Key, got %d", statusRec.Code)
	}

	metricsReq := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	metricsReq.Header.Set("Authorization", "Bearer "+created.Token)
	metricsRec := httptest.NewRecorder()
	h.ServeHTTP(metricsRec, metricsReq)
	if metricsRec.Code != http.StatusOK || !strings.Contains(metricsRec.Body.String(), "nordvpn_connected") {
		t.Fatalf("expected Prometheus metrics with Bearer key, got %d %s", metricsRec.Code, metricsRec.Body.String())
	}

	// 6. External API key is FORBIDDEN from managing/minting API keys
	mintReq := httptest.NewRequest(http.MethodPost, "/api/v1/keys", bytes.NewBufferString(`{"name":"Evil"}`))
	mintReq.Header.Set("X-API-Key", created.Token)
	mintRec := httptest.NewRecorder()
	h.ServeHTTP(mintRec, mintReq)
	if mintRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 Forbidden for API key accessing /api/v1/keys, got %d", mintRec.Code)
	}
}

func TestPasswordOnlyWhenEnvSet(t *testing.T) {
	newTestHandler := func(webUser, webPass string) http.Handler {
		st, err := store.Open(filepath.Join(t.TempDir(), "portal.json"), store.EnvDefaults{})
		if err != nil {
			t.Fatalf("store.Open: %v", err)
		}
		logBuf := logs.NewRingBuffer(100, nil)
		vpnClient := vpn.NewClient(vpn.ExecRunner{})
		sup := supervisor.New(supervisor.Config{DefaultTarget: store.ConnectionTarget{Country: "Canada"}}, st, vpnClient, logBuf)
		diagSvc := diagnostics.NewService(vpnClient, sup)
		webFS := fstest.MapFS{
			"index.html": {Data: []byte("<html>ok</html>")},
			"styles.css": {Data: []byte("body{}")},
			"app.js":     {Data: []byte("")},
		}
		return NewServer("v28", st, vpnClient, sup, diagSvc, logBuf, webFS, webUser, webPass).Handler()
	}

	// Whitespace-only WEB_PASS must NOT enable password login.
	hBlank := newTestHandler("admin", "   ")
	reqBlank := httptest.NewRequest(http.MethodGet, "/api/v1/auth/session", nil)
	reqBlank.Header.Set("X-Portal-UI", "1")
	recBlank := httptest.NewRecorder()
	hBlank.ServeHTTP(recBlank, reqBlank)
	if recBlank.Code != http.StatusOK {
		t.Fatalf("expected 200 on session check, got %d", recBlank.Code)
	}
	var blankSess struct {
		PasswordRequired bool `json:"password_required"`
		Authenticated    bool `json:"authenticated"`
	}
	if err := json.Unmarshal(recBlank.Body.Bytes(), &blankSess); err != nil {
		t.Fatalf("unmarshal blank session: %v", err)
	}
	if blankSess.PasswordRequired || !blankSess.Authenticated {
		t.Fatalf("whitespace WEB_PASS should not require login: %+v", blankSess)
	}

	// Non-empty WEB_PASS MUST require login.
	hSet := newTestHandler("admin", "secret")
	reqSet := httptest.NewRequest(http.MethodGet, "/api/v1/auth/session", nil)
	reqSet.Header.Set("X-Portal-UI", "1")
	recSet := httptest.NewRecorder()
	hSet.ServeHTTP(recSet, reqSet)
	var setSess struct {
		PasswordRequired bool `json:"password_required"`
		Authenticated    bool `json:"authenticated"`
	}
	if err := json.Unmarshal(recSet.Body.Bytes(), &setSess); err != nil {
		t.Fatalf("unmarshal set session: %v", err)
	}
	if !setSess.PasswordRequired || setSess.Authenticated {
		t.Fatalf("expected password_required=true, authenticated=false; got %+v", setSess)
	}

	// Wrong password rejected; correct password accepted.
	badLogin := httptest.NewRecorder()
	hSet.ServeHTTP(badLogin, httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", bytes.NewBufferString(`{"username":"admin","password":"wrong"}`)))
	if badLogin.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on wrong password, got %d", badLogin.Code)
	}
	goodLogin := httptest.NewRecorder()
	hSet.ServeHTTP(goodLogin, httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", bytes.NewBufferString(`{"username":"admin","password":"secret"}`)))
	if goodLogin.Code != http.StatusOK {
		t.Fatalf("expected 200 on correct password, got %d", goodLogin.Code)
	}
}
