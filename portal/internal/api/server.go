package api

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/dhovin/nordvpn-proxy/portal/internal/diagnostics"
	"github.com/dhovin/nordvpn-proxy/portal/internal/logs"
	"github.com/dhovin/nordvpn-proxy/portal/internal/store"
	"github.com/dhovin/nordvpn-proxy/portal/internal/supervisor"
	"github.com/dhovin/nordvpn-proxy/portal/internal/vpn"
)

// Server serves the embedded Web UI, REST API, SSE logs, and Prometheus metrics.
type Server struct {
	version string
	store   *store.ConfigStore
	vpn     *vpn.Client
	sup     *supervisor.Supervisor
	diag    *diagnostics.Service
	logs    *logs.RingBuffer
	auth    *authManager
	webFS   fs.FS
	mux     *http.ServeMux
}

// NewServer builds the HTTP handler with all routes registered.
func NewServer(
	version string,
	st *store.ConfigStore,
	vpnClient *vpn.Client,
	sup *supervisor.Supervisor,
	diag *diagnostics.Service,
	logBuf *logs.RingBuffer,
	webFS fs.FS,
	webUser string,
	webPass string,
) *Server {
	s := &Server{
		version: version,
		store:   st,
		vpn:     vpnClient,
		sup:     sup,
		diag:    diag,
		logs:    logBuf,
		auth:    newAuthManager(webUser, webPass),
		webFS:   webFS,
		mux:     http.NewServeMux(),
	}
	s.registerRoutes()
	return s
}

func (s *Server) Handler() http.Handler {
	return s.withSecurityHeaders(s.mux)
}

func (s *Server) withSecurityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "same-origin")
		if !strings.HasPrefix(r.URL.Path, "/api/") && r.URL.Path != "/metrics" {
			w.Header().Set("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; script-src 'self'; connect-src 'self'; frame-ancestors 'none'")
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) registerRoutes() {
	// Open health probe (Docker HEALTHCHECK, Unraid, Kubernetes, Uptime Kuma)
	s.mux.HandleFunc("GET /api/v1/health", s.handleHealth)

	// Session / Auth endpoints
	s.mux.HandleFunc("GET /api/v1/auth/session", s.handleAuthSession)
	s.mux.HandleFunc("POST /api/v1/auth/login", s.handleAuthLogin)
	s.mux.HandleFunc("POST /api/v1/auth/logout", s.handleAuthLogout)

	// Status, Locations & Metrics (UI session or External API Key)
	s.mux.HandleFunc("GET /api/v1/status", s.requireAuth(false, s.handleStatus))
	s.mux.HandleFunc("GET /api/v1/locations", s.requireAuth(false, s.handleLocations))
	s.mux.HandleFunc("GET /metrics", s.requireAuth(false, s.handleMetrics))

	// VPN & Proxy Controls (UI session or External API Key)
	s.mux.HandleFunc("POST /api/v1/vpn/connect", s.requireAuth(false, s.handleVPNConnect))
	s.mux.HandleFunc("POST /api/v1/vpn/reconnect", s.requireAuth(false, s.handleVPNReconnect))
	s.mux.HandleFunc("POST /api/v1/vpn/disconnect", s.requireAuth(false, s.handleVPNDisconnect))
	s.mux.HandleFunc("POST /api/v1/vpn/settings", s.requireAuth(false, s.handleVPNSettings))
	s.mux.HandleFunc("POST /api/v1/proxies/restart", s.requireAuth(false, s.handleProxyRestart))

	// Smart Auto-Update controls
	s.mux.HandleFunc("GET /api/v1/autoupdate", s.requireAuth(false, s.handleAutoUpdateGet))
	s.mux.HandleFunc("PUT /api/v1/autoupdate", s.requireAuth(false, s.handleAutoUpdatePut))
	s.mux.HandleFunc("POST /api/v1/autoupdate/check", s.requireAuth(false, s.handleAutoUpdateCheck))
	s.mux.HandleFunc("POST /api/v1/autoupdate/apply", s.requireAuth(false, s.handleAutoUpdateApply))

	// Diagnostics & Logs
	s.mux.HandleFunc("GET /api/v1/diagnostics", s.requireAuth(false, s.handleDiagnosticsGet))
	s.mux.HandleFunc("POST /api/v1/diagnostics/run", s.requireAuth(false, s.handleDiagnosticsRun))
	s.mux.HandleFunc("GET /api/v1/logs", s.requireAuth(false, s.handleLogsGet))
	s.mux.HandleFunc("GET /api/v1/logs/stream", s.requireAuth(false, s.handleLogsStream))

	// API Key Management (Strictly UI session only — external API keys cannot mint/revoke keys)
	s.mux.HandleFunc("GET /api/v1/keys", s.requireAuth(true, s.handleKeysList))
	s.mux.HandleFunc("POST /api/v1/keys", s.requireAuth(true, s.handleKeysCreate))
	s.mux.HandleFunc("DELETE /api/v1/keys/{id}", s.requireAuth(true, s.handleKeysDelete))
	s.mux.HandleFunc("PATCH /api/v1/keys/policy", s.requireAuth(true, s.handleKeysPolicy))

	// Static embedded Web UI
	s.mux.HandleFunc("GET /", s.handleStatic)
}

func (s *Server) authenticate(r *http.Request) authMode {
	// 1. Check valid Web UI session cookie
	if s.auth.hasValidSession(r) {
		return authUI
	}
	// 2. Check external API key header
	if rawKey := extractAPIKey(r); rawKey != "" {
		if _, ok := s.store.ValidateAPIKey(rawKey); ok {
			return authAPIKey
		}
		return authNone
	}
	// 3. When neither password nor API key enforcement is active, allow zero-config LAN access
	// (mutating requests still enforce CSRF header & same-origin when coming from browsers).
	if !s.auth.passwordRequired() && !s.store.RequireExternalAPIKey() {
		return authOpenLAN
	}
	return authNone
}

func (s *Server) isMutating(method string) bool {
	return method == http.MethodPost || method == http.MethodPut || method == http.MethodPatch || method == http.MethodDelete
}

func (s *Server) requireAuth(uiOnly bool, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		mode := s.authenticate(r)
		if mode == authNone {
			writeJSON(w, http.StatusUnauthorized, map[string]any{
				"error": "authentication required; provide a valid API key or sign in to the Web Portal",
			})
			return
		}
		if uiOnly && mode == authAPIKey {
			writeJSON(w, http.StatusForbidden, map[string]any{
				"error": "API key management is restricted to Web Portal sessions",
			})
			return
		}
		// Enforce CSRF header + same-origin check on UI cookie or zero-config browser mutations.
		if s.isMutating(r.Method) && (mode == authUI || mode == authOpenLAN) {
			if !isSameOriginRequest(r) {
				writeJSON(w, http.StatusForbidden, map[string]any{"error": "cross-origin request blocked"})
				return
			}
			if mode == authUI && r.Header.Get("X-Portal-UI") != "1" {
				writeJSON(w, http.StatusForbidden, map[string]any{"error": "missing X-Portal-UI CSRF header"})
				return
			}
			if uiOnly && mode == authOpenLAN && r.Header.Get("X-Portal-UI") != "1" {
				writeJSON(w, http.StatusForbidden, map[string]any{"error": "API key management requires Web Portal UI header"})
				return
			}
		}
		next(w, r)
	}
}

func (s *Server) handleStatic(w http.ResponseWriter, r *http.Request) {
	path := strings.TrimPrefix(r.URL.Path, "/")
	if path == "" || path == "index.html" {
		// Automatically issue a UI session cookie on zero-config LAN visits (no WEB_PASS set).
		if !s.auth.passwordRequired() && !s.auth.hasValidSession(r) {
			s.auth.createSession(w, r)
		}
		path = "index.html"
	}

	data, err := fs.ReadFile(s.webFS, path)
	if err != nil {
		// Fallback to index.html for unknown UI paths.
		if !strings.Contains(path, ".") {
			data, err = fs.ReadFile(s.webFS, "index.html")
			path = "index.html"
		}
		if err != nil {
			http.NotFound(w, r)
			return
		}
	}

	switch {
	case strings.HasSuffix(path, ".html"):
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
	case strings.HasSuffix(path, ".css"):
		w.Header().Set("Content-Type", "text/css; charset=utf-8")
		w.Header().Set("Cache-Control", "no-cache")
	case strings.HasSuffix(path, ".js"):
		w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
		w.Header().Set("Cache-Control", "no-cache")
	case strings.HasSuffix(path, ".svg"):
		w.Header().Set("Content-Type", "image/svg+xml")
	}
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	healthy, vpnOK, privoxyOK, gostOK, maint, uptime := s.sup.HealthSummary()
	code := http.StatusOK
	status := "healthy"
	if !healthy {
		code = http.StatusServiceUnavailable
		if maint {
			status = "maintenance"
		} else {
			status = "unhealthy"
		}
	}
	writeJSON(w, code, map[string]any{
		"status":         status,
		"vpn_connected":  vpnOK,
		"privoxy_up":     privoxyOK,
		"gost_up":        gostOK,
		"maintenance":    maint,
		"uptime_seconds": uptime,
		"version":        s.version,
	})
}

func (s *Server) handleAuthSession(w http.ResponseWriter, r *http.Request) {
	pwReq := s.auth.passwordRequired()
	authenticated := s.auth.hasValidSession(r)
	if !pwReq && !authenticated && isSameOriginRequest(r) && r.Header.Get("X-Portal-UI") == "1" {
		s.auth.createSession(w, r)
		authenticated = true
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"password_required":        pwReq,
		"authenticated":            authenticated,
		"require_external_api_key": s.store.RequireExternalAPIKey(),
		"version":                  s.version,
	})
}

func (s *Server) handleAuthLogin(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	if !s.auth.checkCredentials(body.Username, body.Password) {
		s.logs.Add("portal", "warn", "Failed Web Portal login attempt")
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "invalid username or password"})
		return
	}
	s.auth.createSession(w, r)
	writeJSON(w, http.StatusOK, map[string]any{"authenticated": true})
}

func (s *Server) handleAuthLogout(w http.ResponseWriter, r *http.Request) {
	s.auth.revokeSession(w, r)
	writeJSON(w, http.StatusOK, map[string]any{"authenticated": false})
}

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.sup.Snapshot())
}

func (s *Server) handleMetrics(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(w, RenderPrometheusMetrics(s.sup.Snapshot(), s.diag.LastReport()))
}

func (s *Server) handleLocations(w http.ResponseWriter, r *http.Request) {
	country := strings.TrimSpace(r.URL.Query().Get("country"))
	if country != "" {
		cities, err := s.vpn.Cities(r.Context(), country)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"country": country, "cities": cities})
		return
	}
	locs, err := s.vpn.Locations(r.Context())
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, locs)
}

func (s *Server) handleVPNConnect(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Country string `json:"country"`
		City    string `json:"city"`
		Group   string `json:"group"`
		Persist bool   `json:"persist"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	target := store.ConnectionTarget{
		Country: strings.TrimSpace(body.Country),
		City:    strings.TrimSpace(body.City),
		Group:   strings.TrimSpace(body.Group),
	}
	if target.Country == "" && target.Group == "" {
		target = s.sup.ActiveTarget()
	}

	s.sup.SetManualPaused(false)
	s.logs.Addf("vpn", "info", "Connecting to country=%q city=%q group=%q (persist=%v)...", target.Country, target.City, target.Group, body.Persist)
	out, err := s.vpn.Connect(r.Context(), target)
	if err != nil {
		s.logs.Addf("vpn", "error", "Manual connect failed: %v", err)
		writeJSON(w, http.StatusBadGateway, map[string]any{"error": err.Error(), "output": out})
		return
	}
	if body.Persist {
		if err := s.store.SetConnectionOverride(&target); err != nil {
			s.logs.Addf("portal", "warn", "Failed to persist connection override: %v", err)
		}
	}
	s.sup.RefreshNow(r.Context())
	writeJSON(w, http.StatusOK, map[string]any{"message": out, "status": s.sup.Snapshot()})
}

func (s *Server) handleVPNReconnect(w http.ResponseWriter, r *http.Request) {
	target := s.sup.ActiveTarget()
	s.sup.SetManualPaused(false)
	s.logs.Addf("vpn", "info", "Reconnecting to %s...", target.Country)
	out, err := s.vpn.Connect(r.Context(), target)
	if err != nil {
		s.logs.Addf("vpn", "error", "Reconnect failed: %v", err)
		writeJSON(w, http.StatusBadGateway, map[string]any{"error": err.Error(), "output": out})
		return
	}
	s.sup.RefreshNow(r.Context())
	writeJSON(w, http.StatusOK, map[string]any{"message": out, "status": s.sup.Snapshot()})
}

func (s *Server) handleVPNDisconnect(w http.ResponseWriter, r *http.Request) {
	s.sup.SetManualPaused(true)
	s.logs.Add("vpn", "warn", "Manual VPN disconnect requested (watchdog paused until reconnect).")
	out, err := s.vpn.Disconnect(r.Context())
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]any{"error": err.Error(), "output": out})
		return
	}
	s.sup.RefreshNow(r.Context())
	writeJSON(w, http.StatusOK, map[string]any{"message": out, "status": s.sup.Snapshot()})
}

func (s *Server) handleVPNSettings(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Setting string `json:"setting"`
		Enabled bool   `json:"enabled"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	out, err := s.vpn.SetSetting(r.Context(), body.Setting, body.Enabled)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	s.logs.Addf("vpn", "info", "Updated setting %s=%v", body.Setting, body.Enabled)
	s.sup.RefreshNow(r.Context())
	writeJSON(w, http.StatusOK, map[string]any{"message": out, "settings": s.sup.Snapshot().Settings})
}

func (s *Server) handleProxyRestart(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Target string `json:"target"`
	}
	if err := decodeJSON(r, &body); err != nil && err != io.EOF {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	if body.Target == "" {
		body.Target = "all"
	}
	s.logs.Addf("portal", "info", "Restarting proxy target: %s", body.Target)
	if err := s.sup.RestartProxy(body.Target); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"message": fmt.Sprintf("restarted %s", body.Target)})
}

func (s *Server) handleAutoUpdateGet(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.sup.AutoUpdateSnapshot())
}

func (s *Server) handleAutoUpdatePut(w http.ResponseWriter, r *http.Request) {
	var p store.AutoUpdatePolicy
	if err := decodeJSON(r, &p); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	if err := s.store.SetAutoUpdatePolicy(p); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	s.logs.Addf("updater", "info", "Updated auto-update policy: enabled=%v window=%s-%s postpone_active=%v idle=%dm@%dkbps",
		p.Enabled, p.WindowStart, p.WindowEnd, p.PostponeActive, p.IdleMinutes, p.IdleMaxKbps)
	writeJSON(w, http.StatusOK, s.sup.AutoUpdateSnapshot())
}

func (s *Server) handleAutoUpdateCheck(w http.ResponseWriter, r *http.Request) {
	state := s.sup.CheckForUpdates(r.Context())
	writeJSON(w, http.StatusOK, state)
}

func (s *Server) handleAutoUpdateApply(w http.ResponseWriter, r *http.Request) {
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 6*time.Minute)
		defer cancel()
		_ = s.sup.ApplyUpdateNow(ctx, "manual trigger from Web Portal")
	}()
	writeJSON(w, http.StatusAccepted, map[string]any{
		"message": "Leak-safe NordVPN upgrade started in background. Proxies are paused during update.",
	})
}

func (s *Server) handleDiagnosticsGet(w http.ResponseWriter, r *http.Request) {
	report := s.diag.LastReport()
	if report == nil {
		rep := s.diag.Run(r.Context())
		report = &rep
	}
	if r.URL.Query().Get("download") == "1" {
		w.Header().Set("Content-Disposition", `attachment; filename="nordvpn-diagnostics.json"`)
	}
	writeJSON(w, http.StatusOK, report)
}

func (s *Server) handleDiagnosticsRun(w http.ResponseWriter, r *http.Request) {
	s.logs.Add("portal", "info", "Running full diagnostic suite...")
	rep := s.diag.Run(r.Context())
	s.logs.Addf("portal", "info", "Diagnostics complete: overall=%s", rep.Overall)
	writeJSON(w, http.StatusOK, rep)
}

func (s *Server) handleLogsGet(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	source := q.Get("source")
	search := q.Get("search")
	limit := 300
	if lStr := q.Get("limit"); lStr != "" {
		if parsed, err := strconv.Atoi(lStr); err == nil && parsed > 0 {
			limit = parsed
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"entries": s.logs.Query(source, search, limit)})
}

func (s *Server) handleLogsStream(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "streaming unsupported"})
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")

	ch := s.logs.Subscribe()
	defer s.logs.Unsubscribe(ch)

	keepAlive := time.NewTicker(20 * time.Second)
	defer keepAlive.Stop()

	_, _ = io.WriteString(w, ": connected\n\n")
	flusher.Flush()

	for {
		select {
		case <-r.Context().Done():
			return
		case entry, open := <-ch:
			if !open {
				return
			}
			b, err := json.Marshal(entry)
			if err != nil {
				continue
			}
			_, _ = fmt.Fprintf(w, "data: %s\n\n", b)
			flusher.Flush()
		case <-keepAlive.C:
			_, _ = io.WriteString(w, ": ping\n\n")
			flusher.Flush()
		}
	}
}

func (s *Server) handleKeysList(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"require_external_api_key": s.store.RequireExternalAPIKey(),
		"keys":                     s.store.ListAPIKeys(),
	})
}

func (s *Server) handleKeysCreate(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Name string `json:"name"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	rawToken, rec, err := s.store.CreateAPIKey(body.Name)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	s.logs.Addf("portal", "info", "Generated external API key %q (%s...)", rec.Name, rec.Prefix)
	writeJSON(w, http.StatusCreated, map[string]any{
		"token":                    rawToken,
		"key":                      rec,
		"require_external_api_key": s.store.RequireExternalAPIKey(),
	})
}

func (s *Server) handleKeysDelete(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	deleted, err := s.store.DeleteAPIKey(id)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	if !deleted {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "API key not found"})
		return
	}
	s.logs.Addf("portal", "warn", "Revoked external API key id=%s", id)
	writeJSON(w, http.StatusOK, map[string]any{
		"deleted":                  true,
		"keys":                     s.store.ListAPIKeys(),
		"require_external_api_key": s.store.RequireExternalAPIKey(),
	})
}

func (s *Server) handleKeysPolicy(w http.ResponseWriter, r *http.Request) {
	var body struct {
		RequireExternalAPIKey bool `json:"require_external_api_key"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	if err := s.store.SetRequireExternalAPIKey(body.RequireExternalAPIKey); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	s.logs.Addf("portal", "info", "Updated external API key policy: require=%v", body.RequireExternalAPIKey)
	writeJSON(w, http.StatusOK, map[string]any{
		"require_external_api_key": s.store.RequireExternalAPIKey(),
	})
}

func decodeJSON(r *http.Request, dst any) error {
	dec := json.NewDecoder(io.LimitReader(r.Body, 256*1024))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	return nil
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}
