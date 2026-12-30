package logs

import (
	"strings"
	"testing"
)

func TestRingBufferRedactionAndBounds(t *testing.T) {
	rb := NewRingBuffer(3, []string{"super-secret-nord-token"})

	e1 := rb.Add("vpn", "info", "login with super-secret-nord-token")
	if strings.Contains(e1.Message, "super-secret-nord-token") {
		t.Fatalf("expected secret token to be redacted, got %q", e1.Message)
	}
	e2 := rb.Add("vpn", "info", "nordvpn login --token abcdef1234567890")
	if strings.Contains(e2.Message, "abcdef1234567890") {
		t.Fatalf("expected --token value to be redacted, got %q", e2.Message)
	}
	e3 := rb.Add("portal", "info", "created key nvpn_0123456789abcdef0123456789abcdef")
	if strings.Contains(e3.Message, "0123456789abcdef") {
		t.Fatalf("expected nvpn_ API key to be redacted, got %q", e3.Message)
	}
	e4 := rb.Add("privoxy", "info", "Request: 172.18.0.3:8080/api?mode=queue&apikey=9cf455db5e43422a8215cdf75b823f56&output=json")
	if strings.Contains(e4.Message, "9cf455db5e43422a8215cdf75b823f56") || !strings.Contains(e4.Message, "apikey=[REDACTED]&output=json") {
		t.Fatalf("expected URL apikey query param to be redacted, got %q", e4.Message)
	}
	rb.Add("gost", "info", "line 5 evicts older lines")

	all := rb.Query("all", "", 10)
	if len(all) != 3 {
		t.Fatalf("expected ring buffer capped at 3, got %d", len(all))
	}
	if all[0].Source != "portal" || all[1].Source != "privoxy" || all[2].Source != "gost" {
		t.Fatalf("unexpected chronological order: %+v", all)
	}
}
