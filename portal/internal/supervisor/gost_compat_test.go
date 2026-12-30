package supervisor

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestBuildGostArgsCompat(t *testing.T) {
	dir := t.TempDir()

	// 1. Native Gost v3 config
	v3Path := filepath.Join(dir, "gost-v3.json")
	_ = os.WriteFile(v3Path, []byte(`{"services":[{"name":"socks5","addr":":1080","handler":{"type":"socks5","metadata":{"udp":true}},"listener":{"type":"tcp"}}]}`), 0o644)
	args, mode, err := BuildGostArgs(v3Path)
	if err != nil || mode != "v3-config" || !reflect.DeepEqual(args, []string{"-C", v3Path}) {
		t.Fatalf("v3 config mismatch: args=%v mode=%s err=%v", args, mode, err)
	}

	// 2. Legacy Gost v2 ServeNodes config (existing Unraid volumes)
	v2Path := filepath.Join(dir, "gost-v2.json")
	_ = os.WriteFile(v2Path, []byte(`{"ServeNodes":["socks5://:1080?udp=true","http://:8090"],"ChainNodes":["socks5://10.0.0.1:1081"]}`), 0o644)
	args, mode, err = BuildGostArgs(v2Path)
	want := []string{"-L", "socks5://:1080?udp=true", "-L", "http://:8090", "-F", "socks5://10.0.0.1:1081"}
	if err != nil || mode != "v2-compat-bridge" || !reflect.DeepEqual(args, want) {
		t.Fatalf("v2 compat mismatch: args=%v mode=%s err=%v", args, mode, err)
	}

	// 3. Missing file fallback
	args, mode, err = BuildGostArgs(filepath.Join(dir, "missing.json"))
	if err != nil || mode != "cli-fallback" || !reflect.DeepEqual(args, []string{"-L", "socks5://:1080?udp=true"}) {
		t.Fatalf("fallback mismatch: args=%v mode=%s err=%v", args, mode, err)
	}
}
