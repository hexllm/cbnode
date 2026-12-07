package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeTemp(t *testing.T, content string) string {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestLoad_ValidMachineConfig(t *testing.T) {
	path := writeTemp(t, `
panel:
  url: "https://panel.example.com"
machine:
  machine_id: 5
  token: "secret-token"
kernel:
  type: singbox
  log_level: warn
log:
  level: debug
`)
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Panel.URL != "https://panel.example.com" {
		t.Errorf("url: got %q", cfg.Panel.URL)
	}
	if cfg.Machine.MachineID != 5 {
		t.Errorf("machine_id: got %d", cfg.Machine.MachineID)
	}
	if cfg.Machine.Token != "secret-token" {
		t.Errorf("token: got %q", cfg.Machine.Token)
	}
	if cfg.Kernel.Type != "singbox" {
		t.Errorf("kernel.type: got %q", cfg.Kernel.Type)
	}
	if cfg.Log.Level != "debug" {
		t.Errorf("log.level: got %q", cfg.Log.Level)
	}
}

func TestLoad_Defaults(t *testing.T) {
	path := writeTemp(t, `
panel:
  url: "https://panel.example.com"
machine:
  machine_id: 1
  token: "tok"
`)
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Kernel.Type != "singbox" {
		t.Errorf("default kernel.type: got %q, want singbox", cfg.Kernel.Type)
	}
	// config_dir should default to the directory containing the config file.
	expectedDir := filepath.Dir(path)
	if cfg.Kernel.ConfigDir != expectedDir {
		t.Errorf("default config_dir: got %q, want %q", cfg.Kernel.ConfigDir, expectedDir)
	}
	if cfg.Kernel.LogLevel != "warn" {
		t.Errorf("default kernel log_level: got %q, want warn", cfg.Kernel.LogLevel)
	}
	if cfg.Log.Level != "info" {
		t.Errorf("default log.level: got %q, want info", cfg.Log.Level)
	}
	if cfg.Log.Output != "stdout" {
		t.Errorf("default log.output: got %q, want stdout", cfg.Log.Output)
	}
	if cfg.Cert.HTTPPort != 80 {
		t.Errorf("default http_port: got %d, want 80", cfg.Cert.HTTPPort)
	}
	expectedCertDir := filepath.Join(expectedDir, "certs")
	if cfg.Cert.CertDir != expectedCertDir {
		t.Errorf("default cert_dir: got %q, want %q", cfg.Cert.CertDir, expectedCertDir)
	}
	if cfg.Node.TrackInterval != DefaultTrackIntervalSeconds {
		t.Errorf("track interval: got %d", cfg.Node.TrackInterval)
	}
}

func TestLoad_MissingURL(t *testing.T) {
	path := writeTemp(t, `
machine:
  machine_id: 1
  token: "tok"
`)
	if _, err := Load(path); err == nil {
		t.Fatal("expected error for missing url")
	}
}

func TestLoad_MissingMachineID(t *testing.T) {
	for _, raw := range []string{"0", "-1"} {
		t.Run(raw, func(t *testing.T) {
			path := writeTemp(t, `
panel:
  url: "https://example.com"
machine:
  machine_id: `+raw+`
  token: "tok"
`)
			if _, err := Load(path); err == nil {
				t.Fatalf("expected error for machine_id=%s", raw)
			}
		})
	}
}

func TestLoad_MissingToken(t *testing.T) {
	path := writeTemp(t, `
panel:
  url: "https://example.com"
machine:
  machine_id: 1
`)
	if _, err := Load(path); err == nil {
		t.Fatal("expected error for missing machine token")
	}
}

func TestLoad_TokenEnv(t *testing.T) {
	t.Setenv("MY_MACHINE_TOKEN", "from-env")
	path := writeTemp(t, `
panel:
  url: "https://example.com"
machine:
  machine_id: 4
  token_env: "MY_MACHINE_TOKEN"
`)
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Machine.Token != "from-env" {
		t.Errorf("token_env: got %q", cfg.Machine.Token)
	}
}

func TestLoad_UnknownKernelTypeIgnored(t *testing.T) {
	path := writeTemp(t, `
panel:
  url: "https://example.com"
machine:
  machine_id: 1
  token: "tok"
kernel:
  type: "xray"
`)
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("legacy kernel.type must be tolerated: %v", err)
	}
	if cfg.Kernel.Type != "singbox" {
		t.Errorf("kernel.type: got %q, want singbox", cfg.Kernel.Type)
	}
}

func TestLoad_AutoTLS_NoDomain(t *testing.T) {
	path := writeTemp(t, `
panel:
  url: "https://example.com"
machine:
  machine_id: 1
  token: "tok"
cert:
  auto_tls: true
`)
	if _, err := Load(path); err == nil {
		t.Fatal("expected error for auto_tls without domain")
	}
}

func TestLoad_AutoTLS_WithDomain(t *testing.T) {
	path := writeTemp(t, `
panel:
  url: "https://example.com"
machine:
  machine_id: 1
  token: "tok"
cert:
  auto_tls: true
  domain: "node.example.com"
  email: "admin@example.com"
`)
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !cfg.Cert.AutoTLS {
		t.Error("auto_tls should be true")
	}
	if cfg.Cert.Domain != "node.example.com" {
		t.Errorf("domain: got %q", cfg.Cert.Domain)
	}
}

func TestLoad_FileNotFound(t *testing.T) {
	if _, err := Load("/nonexistent/path/config.yaml"); err == nil {
		t.Fatal("expected error for missing file")
	}
}

func TestLoad_InvalidYAML(t *testing.T) {
	path := writeTemp(t, "{{{{invalid yaml}}}")
	if _, err := Load(path); err == nil {
		t.Fatal("expected error for invalid YAML")
	}
}

func TestLoad_CustomCert(t *testing.T) {
	path := writeTemp(t, `
panel:
  url: "https://example.com"
machine:
  machine_id: 1
  token: "tok"
cert:
  cert_file: "/custom/cert.pem"
  key_file: "/custom/key.pem"
`)
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Cert.CertFile != "/custom/cert.pem" {
		t.Errorf("cert_file: got %q", cfg.Cert.CertFile)
	}
	if cfg.Cert.KeyFile != "/custom/key.pem" {
		t.Errorf("key_file: got %q", cfg.Cert.KeyFile)
	}
}

func TestLoad_RuntimeConfig(t *testing.T) {
	path := writeTemp(t, `
panel:
  url: "https://example.com"
machine:
  machine_id: 1
  token: "tok"
health_port: 65530
runtime:
  gomemlimit: "256MiB"
  gogc: 50
`)
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.HealthPort != 65530 {
		t.Errorf("health_port: got %d", cfg.HealthPort)
	}
	if cfg.Runtime.GoMemLimit != "256MiB" || cfg.Runtime.GoGCPercent != 50 {
		t.Errorf("runtime: got %+v", cfg.Runtime)
	}
}

func TestExpandMachineNodeIsolatesDirs(t *testing.T) {
	base := t.TempDir()
	cfg := &Config{}
	cfg.Kernel.ConfigDir = base
	cfg.Cert.CertDir = filepath.Join(base, "certs")

	n1, err := cfg.ExpandMachineNode(1)
	if err != nil {
		t.Fatalf("ExpandMachineNode(1): %v", err)
	}
	n2, err := cfg.ExpandMachineNode(2)
	if err != nil {
		t.Fatalf("ExpandMachineNode(2): %v", err)
	}
	if n1.Kernel.ConfigDir != filepath.Join(base, "node-1") {
		t.Errorf("node 1 config_dir: got %q", n1.Kernel.ConfigDir)
	}
	if n1.Cert.CertDir != filepath.Join(base, "node-1", "certs") {
		t.Errorf("node 1 cert_dir: got %q", n1.Cert.CertDir)
	}
	if n1.Kernel.ConfigDir == n2.Kernel.ConfigDir {
		t.Error("node dirs must be isolated")
	}
	if cfg.Kernel.ConfigDir != base {
		t.Errorf("original config mutated: %q", cfg.Kernel.ConfigDir)
	}
	// The per-node dirs must exist before sing-box opens
	// <config_dir>/cache.db for geo rule-set caching.
	for _, dir := range []string{n1.Kernel.ConfigDir, n1.Cert.CertDir, n2.Kernel.ConfigDir} {
		info, err := os.Stat(dir)
		if err != nil {
			t.Errorf("expected dir %q: %v", dir, err)
			continue
		}
		if !info.IsDir() {
			t.Errorf("%q is not a directory", dir)
		}
	}
}

func TestExpandMachineNodeCreateDirError(t *testing.T) {
	base := t.TempDir()
	// A regular file where node-9 should be makes MkdirAll fail with ENOTDIR.
	if err := os.WriteFile(filepath.Join(base, "node-9"), []byte("x"), 0o600); err != nil {
		t.Fatalf("seed file: %v", err)
	}
	cfg := &Config{}
	cfg.Kernel.ConfigDir = base
	if _, err := cfg.ExpandMachineNode(9); err == nil {
		t.Fatal("expected an error when the node config dir cannot be created")
	}
}

func TestValidate_NegativeInternalIntervals(t *testing.T) {
	base := Config{
		Panel:   PanelConfig{URL: "https://panel.example.com"},
		Machine: &MachineConfig{MachineID: 1, Token: "tok"},
	}
	cases := []struct {
		name string
		set  func(*Config)
		want string
	}{
		{"track", func(c *Config) { c.Node.TrackInterval = -1 }, "node.track_interval must not be negative"},
		{"device", func(c *Config) { c.Node.DeviceReportInterval = -1 }, "node.device_report_interval must not be negative"},
		{"ws-handshake", func(c *Config) { c.WS.HandshakeTimeout = -1 }, "ws.handshake_timeout must not be negative"},
		{"ws-backoff", func(c *Config) { c.WS.BackoffInitial = -1 }, "ws.backoff_initial must not be negative"},
		{"ws-backoff-max", func(c *Config) { c.WS.BackoffMax = -1 }, "ws.backoff_max must not be negative"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := base
			tc.set(&c)
			err := c.validate()
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("validate() error = %v, want %q", err, tc.want)
			}
		})
	}
}
