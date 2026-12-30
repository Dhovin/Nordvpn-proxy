package supervisor

import (
	"testing"
	"time"
)

func TestIsWithinWindow(t *testing.T) {
	at := func(h, m int) time.Time {
		return time.Date(2026, 12, 30, h, m, 0, 0, time.Local)
	}
	if !IsWithinWindow(at(3, 30), "03:00", "05:00") {
		t.Fatalf("03:30 should be inside 03:00-05:00")
	}
	if IsWithinWindow(at(5, 0), "03:00", "05:00") {
		t.Fatalf("05:00 end boundary should be exclusive")
	}
	if IsWithinWindow(at(20, 0), "03:00", "05:00") {
		t.Fatalf("20:00 should be outside 03:00-05:00")
	}
	// Overnight window wrapping midnight
	if !IsWithinWindow(at(23, 45), "23:00", "02:00") || !IsWithinWindow(at(1, 15), "23:00", "02:00") {
		t.Fatalf("overnight window 23:00-02:00 failed")
	}
	if IsWithinWindow(at(12, 0), "23:00", "02:00") {
		t.Fatalf("12:00 should be outside overnight window 23:00-02:00")
	}
	if !IsWithinWindow(at(14, 0), "", "") {
		t.Fatalf("empty window should allow anytime")
	}
}

func TestIsTrafficIdle(t *testing.T) {
	idleSamples := []ThroughputSample{
		{RxBps: 12000, TxBps: 4000},
		{RxBps: 20000, TxBps: 5000},
		{RxBps: 8000, TxBps: 2000},
	}
	idle, obs, _ := IsTrafficIdle(idleSamples, 5, 128, 0)
	if !idle {
		t.Fatalf("expected idle=true, got obs=%.1f", obs)
	}

	// Simulate active video stream (4.5 Mbps)
	streamingSamples := []ThroughputSample{
		{RxBps: 4_500_000, TxBps: 120_000},
		{RxBps: 4_800_000, TxBps: 110_000},
		{RxBps: 4_200_000, TxBps: 90_000},
	}
	idle, obs, reason := IsTrafficIdle(streamingSamples, 5, 128, 1)
	if idle || reason == "" || obs < 4000 {
		t.Fatalf("expected streaming traffic to postpone update: idle=%v obs=%.1f reason=%q", idle, obs, reason)
	}
}

func TestParseAptCandidate(t *testing.T) {
	out := "Reading package lists...\nInst nordvpn [3.18.4] (3.19.2 NordVPN:stable [amd64])\nConf nordvpn (3.19.2 NordVPN:stable [amd64])\n"
	avail, ver := ParseAptCandidate(out)
	if !avail || ver != "3.19.2" {
		t.Fatalf("unexpected candidate: avail=%v ver=%q", avail, ver)
	}
	avail, _ = ParseAptCandidate("0 upgraded, 0 newly installed.")
	if avail {
		t.Fatalf("expected no update available")
	}
}
