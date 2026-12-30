package supervisor

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
)

// BuildGostArgs inspects /config/gost.json and returns Gost v3 CLI arguments
// while transparently supporting legacy Gost v2 JSON configs (`ServeNodes` / `ChainNodes`).
func BuildGostArgs(configPath string) (args []string, mode string, err error) {
	data, err := os.ReadFile(configPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return []string{"-L", "socks5://:1080?udp=true"}, "cli-fallback", nil
		}
		return nil, "", fmt.Errorf("read gost config %s: %w", configPath, err)
	}

	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, "", fmt.Errorf("parse gost config %s: %w", configPath, err)
	}

	// Native Gost v3 config schema uses `services`, `chains`, `authers`, etc.
	if _, hasServices := raw["services"]; hasServices {
		return []string{"-C", configPath}, "v3-config", nil
	}
	if _, hasServicesCap := raw["Services"]; hasServicesCap {
		return []string{"-C", configPath}, "v3-config", nil
	}

	// Legacy Gost v2 config schema (`ServeNodes` / `ChainNodes`) used on existing Unraid volumes.
	var legacy struct {
		ServeNodes []string `json:"ServeNodes"`
		ChainNodes []string `json:"ChainNodes"`
	}
	if err := json.Unmarshal(data, &legacy); err != nil {
		return nil, "", fmt.Errorf("parse legacy gost config %s: %w", configPath, err)
	}

	if len(legacy.ServeNodes) > 0 || len(legacy.ChainNodes) > 0 {
		out := make([]string, 0, (len(legacy.ServeNodes)+len(legacy.ChainNodes))*2)
		for _, node := range legacy.ServeNodes {
			node = strings.TrimSpace(node)
			if node != "" {
				out = append(out, "-L", node)
			}
		}
		for _, node := range legacy.ChainNodes {
			node = strings.TrimSpace(node)
			if node != "" {
				out = append(out, "-F", node)
			}
		}
		if len(out) == 0 {
			return []string{"-L", "socks5://:1080?udp=true"}, "cli-fallback", nil
		}
		return out, "v2-compat-bridge", nil
	}

	// Unknown JSON layout: pass straight through to Gost v3.
	return []string{"-C", configPath}, "v3-config", nil
}
