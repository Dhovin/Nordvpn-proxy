package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/dhovin/nordvpn-proxy/portal/internal/api"
	"github.com/dhovin/nordvpn-proxy/portal/internal/diagnostics"
	"github.com/dhovin/nordvpn-proxy/portal/internal/logs"
	"github.com/dhovin/nordvpn-proxy/portal/internal/store"
	"github.com/dhovin/nordvpn-proxy/portal/internal/supervisor"
	"github.com/dhovin/nordvpn-proxy/portal/internal/vpn"
	"github.com/dhovin/nordvpn-proxy/portal/web"
)

const portalVersion = "v28"

func main() {
	showVersion := flag.Bool("version", false, "Print portal version and exit")
	printTarget := flag.Bool("print-connect-target", false, "Print persisted connection override from /config/portal.json as tab-separated country, city, group")
	flag.Parse()

	if *showVersion {
		fmt.Printf("nordvpn-portal %s\n", portalVersion)
		return
	}

	configPath := envOr("PORTAL_CONFIG_PATH", "/config/portal.json")
	if *printTarget {
		st, err := store.Open(configPath, envDefaults())
		if err != nil {
			os.Exit(0)
		}
		if ov := st.ConnectionOverride(); ov != nil && strings.TrimSpace(ov.Country) != "" {
			fmt.Printf("%s\t%s\t%s\n", ov.Country, ov.City, ov.Group)
		}
		return
	}

	webPort := envOr("WEB_PORT", "8080")
	st, err := store.Open(configPath, envDefaults())
	if err != nil {
		fmt.Fprintf(os.Stderr, "ERROR: failed to open %s: %v\n", configPath, err)
		os.Exit(1)
	}

	logBuf := logs.NewRingBuffer(2000, []string{
		os.Getenv("NORDVPN_TOKEN"),
		os.Getenv("WEB_PASS"),
	})
	logBuf.SetEcho(func(e logs.Entry) {
		fmt.Printf("[%s] [%s] %s\n", e.Timestamp.Format("15:04:05"), strings.ToUpper(e.Source), e.Message)
	})

	vpnClient := vpn.NewClient(vpn.ExecRunner{})
	sup := supervisor.New(supervisor.Config{
		PrivoxyConfigPath: envOr("PRIVOXY_CONFIG", "/config/privoxy/config"),
		GostConfigPath:    envOr("GOST_CONFIG", "/config/gost.json"),
		WebPort:           webPort,
		NordVPNToken:      os.Getenv("NORDVPN_TOKEN"),
		Networks:          parseCSV(envOr("NETWORK", "192.168.0.0/16,172.16.0.0/12,10.0.0.0/8")),
		DefaultTarget: store.ConnectionTarget{
			Country: envOr("CONNECT", "Canada"),
			Group:   strings.TrimSpace(os.Getenv("GROUP")),
		},
	}, st, vpnClient, logBuf)

	diagSvc := diagnostics.NewService(vpnClient, sup)
	webFS, err := web.StaticFS()
	if err != nil {
		fmt.Fprintf(os.Stderr, "ERROR: embedded web assets unavailable: %v\n", err)
		os.Exit(1)
	}

	srv := api.NewServer(
		portalVersion,
		st,
		vpnClient,
		sup,
		diagSvc,
		logBuf,
		webFS,
		os.Getenv("WEB_USER"),
		os.Getenv("WEB_PASS"),
	)

	httpServer := &http.Server{
		Addr:              ":" + webPort,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       90 * time.Second,
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	sup.Start(ctx)

	go func() {
		logBuf.Addf("portal", "info", "Web Portal & Diagnostics API (%s) listening on :%s", portalVersion, webPort)
		if os.Getenv("WEB_PASS") != "" {
			logBuf.Add("portal", "info", "Web Portal password authentication ENABLED.")
		}
		if st.RequireExternalAPIKey() {
			logBuf.Addf("portal", "info", "External API key enforcement ENABLED (%d key(s) configured).", st.KeyCount())
		}
		if err := httpServer.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			logBuf.Addf("portal", "error", "HTTP server failed: %v", err)
			stop()
		}
	}()

	<-ctx.Done()
	logBuf.Add("portal", "info", "Shutdown signal received; performing graceful teardown...")

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	_ = httpServer.Shutdown(shutdownCtx)
	sup.Shutdown(shutdownCtx)
}

func envDefaults() store.EnvDefaults {
	winStart, winEnd := supervisor.ParseWindowString(envOr("AUTO_UPDATE_WINDOW", "03:00-05:00"))
	idleMin, _ := strconv.Atoi(envOr("AUTO_UPDATE_IDLE_MINUTES", "5"))
	idleKbps, _ := strconv.Atoi(envOr("AUTO_UPDATE_IDLE_KBPS", "128"))
	return store.EnvDefaults{
		AutoUpdateEnabled: strings.EqualFold(strings.TrimSpace(os.Getenv("AUTO_UPDATE")), "true"),
		WindowStart:       winStart,
		WindowEnd:         winEnd,
		IdleMinutes:       idleMin,
		IdleMaxKbps:       idleKbps,
		PUID:              os.Getenv("PUID"),
		PGID:              os.Getenv("PGID"),
	}
}

func envOr(key, fallback string) string {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return fallback
	}
	return v
}

func parseCSV(raw string) []string {
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}
