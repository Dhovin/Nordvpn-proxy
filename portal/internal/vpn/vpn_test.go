package vpn

import (
	"testing"
)

func TestParseStatusAndCleaning(t *testing.T) {
	raw := "\r-\r\\\r|\r/\r\x1b[32mStatus: Connected\x1b[0m\n" +
		"Hostname: ca1234.nordvpn.com\n" +
		"IP: 185.100.87.10\n" +
		"Country: Canada\n" +
		"City: Toronto\n" +
		"Current technology: NORDLYNX\n" +
		"Current protocol: UDP\n" +
		"Transfer: 12.34 MiB received, 5.67 MiB sent\n" +
		"Uptime: 2 hours 14 minutes\n"

	st := ParseStatus(raw)
	if !st.Connected {
		t.Fatalf("expected Connected=true")
	}
	if st.Hostname != "ca1234.nordvpn.com" || st.City != "Toronto" || st.Country != "Canada" {
		t.Fatalf("unexpected parsed status: %+v", st)
	}
	if st.TransferRx != "12.34 MiB" || st.TransferTx != "5.67 MiB" {
		t.Fatalf("unexpected transfer: rx=%q tx=%q", st.TransferRx, st.TransferTx)
	}
}

func TestParseSettings(t *testing.T) {
	raw := `Technology: NORDLYNX
Kill Switch: enabled
Threat Protection Lite: disabled
Obfuscate: disabled
IPv6: disabled
LAN Discovery: enabled
Allowlisted subnets:
  192.168.1.0/24
  127.0.0.1/32
Allowlisted ports:
  8118 (UDP|TCP)
  1080 (UDP|TCP)
`
	s := ParseSettings(raw)
	if !s.KillSwitch || !s.LANDiscovery || s.IPv6 || s.ThreatProtectionLite {
		t.Fatalf("unexpected settings flags: %+v", s)
	}
	if len(s.WhitelistedSubnets) != 2 || len(s.WhitelistedPorts) != 2 {
		t.Fatalf("unexpected whitelists: %+v", s)
	}
}

func TestValidateIdentifierRejectsInjection(t *testing.T) {
	valid := []string{"", "Canada", "United_States", "Double_VPN", "New-York"}
	for _, v := range valid {
		if err := ValidateIdentifier(v); err != nil {
			t.Fatalf("expected %q to be valid, got %v", v, err)
		}
	}
	invalid := []string{"--group", "-h", "Canada;id", "Canada && whoami", "../etc"}
	for _, v := range invalid {
		if err := ValidateIdentifier(v); err == nil {
			t.Fatalf("expected %q to be rejected", v)
		}
	}
}
