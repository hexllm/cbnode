package config

import (
	"path/filepath"
	"testing"
)

// missingPath returns a config path that does not exist, forcing Load to build
// the configuration entirely from environment variables.
func missingPath(t *testing.T) string {
	t.Helper()
	return filepath.Join(t.TempDir(), "config.yml")
}

func TestLoadEnv_MachineMode_UpperCase(t *testing.T) {
	t.Setenv("API_HOST", "https://panel.example.com")
	t.Setenv("MACHINE_ID", "3")
	t.Setenv("MACHINE_TOKEN", "machine-secret")
	t.Setenv("LOG_LEVEL", "debug")

	cfg, err := Load(missingPath(t))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Panel.URL != "https://panel.example.com" {
		t.Errorf("panel.url: got %q", cfg.Panel.URL)
	}
	if cfg.Machine.MachineID != 3 {
		t.Errorf("machine_id: got %d, want 3", cfg.Machine.MachineID)
	}
	if cfg.Machine.Token != "machine-secret" {
		t.Errorf("machine token: got %q", cfg.Machine.Token)
	}
	if cfg.Log.Level != "debug" {
		t.Errorf("log.level: got %q", cfg.Log.Level)
	}
	if cfg.Kernel.Type != "singbox" {
		t.Errorf("kernel.type: got %q, want singbox", cfg.Kernel.Type)
	}
}

func TestLoadEnv_MachineMode_CamelCase(t *testing.T) {
	t.Setenv("apiHost", "https://panel.example.com")
	t.Setenv("machineID", "7")
	t.Setenv("machineToken", "machine-secret")
	t.Setenv("logLevel", "warn")

	cfg, err := Load(missingPath(t))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Machine.MachineID != 7 || cfg.Machine.Token != "machine-secret" {
		t.Errorf("machine config: got %+v", cfg.Machine)
	}
	if cfg.Log.Level != "warn" {
		t.Errorf("log.level: got %q", cfg.Log.Level)
	}
}

func TestLoadEnv_MachineID_Invalid(t *testing.T) {
	for _, raw := range []string{"abc", "0", "-3", "1.5"} {
		t.Run("value="+raw, func(t *testing.T) {
			t.Setenv("API_HOST", "https://panel.example.com")
			t.Setenv("MACHINE_TOKEN", "tok")
			t.Setenv("MACHINE_ID", raw)
			if _, err := Load(missingPath(t)); err == nil {
				t.Fatalf("expected error for MACHINE_ID=%q", raw)
			}
		})
	}
}

func TestLoadEnv_MissingMachineID(t *testing.T) {
	t.Setenv("MACHINE_ID", "")
	t.Setenv("machineID", "")
	t.Setenv("API_HOST", "https://panel.example.com")
	t.Setenv("MACHINE_TOKEN", "tok")
	if _, err := Load(missingPath(t)); err == nil {
		t.Fatal("expected error when MACHINE_ID is not set")
	}
}

func TestLoadEnv_MissingToken(t *testing.T) {
	t.Setenv("MACHINE_TOKEN", "")
	t.Setenv("machineToken", "")
	t.Setenv("API_HOST", "https://panel.example.com")
	t.Setenv("MACHINE_ID", "1")
	if _, err := Load(missingPath(t)); err == nil {
		t.Fatal("expected error when MACHINE_TOKEN is not set")
	}
}

func TestLoadEnv_MissingPanelURL(t *testing.T) {
	t.Setenv("API_HOST", "")
	t.Setenv("apiHost", "")
	t.Setenv("MACHINE_ID", "1")
	t.Setenv("MACHINE_TOKEN", "tok")
	if _, err := Load(missingPath(t)); err == nil {
		t.Fatal("expected error when API_HOST is not set")
	}
}

// The legacy single-node env vars are gone: API_KEY must not be reused as the
// machine token and NODE_ID must not satisfy machine_id.
func TestLoadEnv_LegacyNodeVarsIgnored(t *testing.T) {
	t.Setenv("MACHINE_ID", "")
	t.Setenv("machineID", "")
	t.Setenv("MACHINE_TOKEN", "")
	t.Setenv("machineToken", "")
	t.Setenv("API_HOST", "https://panel.example.com")
	t.Setenv("API_KEY", "legacy-node-token")
	t.Setenv("NODE_ID", "9")
	t.Setenv("NODE_TYPE", "trojan")
	if _, err := Load(missingPath(t)); err == nil {
		t.Fatal("expected error: legacy NODE_ID/API_KEY must not configure machine mode")
	}
}

func TestLoadEnv_TokenEnv(t *testing.T) {
	t.Setenv("MACHINE_TOKEN", "")
	t.Setenv("machineToken", "")
	t.Setenv("MY_MACHINE_TOKEN", "token-env-token")
	path := writeTemp(t, `
panel:
  url: "https://panel.example.com"
machine:
  machine_id: 4
  token_env: "MY_MACHINE_TOKEN"
`)
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Machine.Token != "token-env-token" {
		t.Errorf("token_env not resolved, got %q", cfg.Machine.Token)
	}
}

func TestLoadEnv_MachineTokenWithoutID(t *testing.T) {
	t.Setenv("MACHINE_ID", "")
	t.Setenv("machineID", "")
	t.Setenv("API_HOST", "https://panel.example.com")
	t.Setenv("MACHINE_TOKEN", "mt")
	if _, err := Load(missingPath(t)); err == nil {
		t.Fatal("machine token alone must not satisfy validation")
	}
}
