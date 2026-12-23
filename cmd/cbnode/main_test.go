package main

import (
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/hexllm/cbnode/internal/config"
)

func TestParseMemLimit(t *testing.T) {
	cases := []struct {
		in      string
		want    int64
		wantErr bool
	}{
		{"30MB", 30 << 20, false},
		{"30MiB", 30 << 20, false},
		{"30mb", 30 << 20, false},
		{"1GB", 1 << 30, false},
		{"1GiB", 1 << 30, false},
		{"512KB", 512 << 10, false},
		{"512KiB", 512 << 10, false},
		{"2TB", 2 << 40, false},
		{"2TiB", 2 << 40, false},
		{"1T", 1 << 40, false},
		{"4G", 4 << 30, false},
		{"64M", 64 << 20, false},
		{"8K", 8 << 10, false},
		{"100B", 100, false},
		{"1024", 1024, false},
		{" 2 GiB ", 2 << 30, false},
		{"invalid", 0, true},
		{"-5", 0, true},
		{"0", 0, true},
		{"-5MB", 0, true},
		{"30MBjunk", 0, true},
		{"12.5MB", 0, true},
		{"", 0, true},
		{"9999999TiB", 0, true}, // overflow
	}
	for _, tc := range cases {
		got, err := parseMemLimit(tc.in)
		if tc.wantErr {
			if err == nil {
				t.Errorf("parseMemLimit(%q) = %d, want error", tc.in, got)
			}
			continue
		}
		if err != nil {
			t.Errorf("parseMemLimit(%q) unexpected error: %v", tc.in, err)
			continue
		}
		if got != tc.want {
			t.Errorf("parseMemLimit(%q) = %d, want %d", tc.in, got, tc.want)
		}
	}
}

// 3.10: GOGC / GOMEMLIMIT environment variables take precedence over the
// config file values; config values apply only when the env var is unset.
func TestApplyRuntimeConfigEnvPrecedence(t *testing.T) {
	oldGC := debug.SetGCPercent(60)
	defer debug.SetGCPercent(oldGC)
	oldMem := debug.SetMemoryLimit(123 << 20)
	defer debug.SetMemoryLimit(oldMem)

	t.Run("env wins", func(t *testing.T) {
		t.Setenv("GOGC", "60")
		t.Setenv("GOMEMLIMIT", "123MiB")
		applyRuntimeConfig(config.RuntimeConfig{GoGCPercent: 200, GoMemLimit: "512MiB"})
		// Setting the same value returns the current one: it must be unchanged.
		if got := debug.SetGCPercent(60); got != 60 {
			t.Fatalf("GOGC overridden despite env: got %d, want 60", got)
		}
		if got := debug.SetMemoryLimit(123 << 20); got != 123<<20 {
			t.Fatalf("GOMEMLIMIT overridden despite env: got %d, want %d", got, 123<<20)
		}
	})

	t.Run("config applies when env unset", func(t *testing.T) {
		t.Setenv("GOGC", "")
		t.Setenv("GOMEMLIMIT", "")
		applyRuntimeConfig(config.RuntimeConfig{GoGCPercent: 77, GoMemLimit: "64MiB"})
		if got := debug.SetGCPercent(77); got != 77 {
			t.Fatalf("GOGC config not applied: got %d, want 77", got)
		}
		if got := debug.SetMemoryLimit(64 << 20); got != 64<<20 {
			t.Fatalf("GOMEMLIMIT config not applied: got %d, want %d", got, 64<<20)
		}
	})
}

// CN-BUG-009: every applyRuntimeConfig call must align the runtime to the
// target value (env wins); clearing or invalid config restores Go defaults.
func TestApplyRuntimeConfigResetsAndRecoversDefaults(t *testing.T) {
	oldGC := debug.SetGCPercent(100)
	defer debug.SetGCPercent(oldGC)
	oldMem := debug.SetMemoryLimit(math.MaxInt64)
	defer debug.SetMemoryLimit(oldMem)

	t.Run("clearing restores defaults", func(t *testing.T) {
		debug.SetGCPercent(33)
		debug.SetMemoryLimit(64 << 20)
		t.Setenv("GOGC", "")
		t.Setenv("GOMEMLIMIT", "")
		applyRuntimeConfig(config.RuntimeConfig{})
		if got := debug.SetGCPercent(100); got != 100 {
			t.Fatalf("GOGC not restored to default 100: got %d", got)
		}
		if got := debug.SetMemoryLimit(math.MaxInt64); got != math.MaxInt64 {
			t.Fatalf("GOMEMLIMIT not restored to default %d: got %d", int64(math.MaxInt64), got)
		}
	})

	t.Run("invalid gomemlimit restores default", func(t *testing.T) {
		debug.SetGCPercent(33)
		debug.SetMemoryLimit(64 << 20)
		t.Setenv("GOGC", "")
		t.Setenv("GOMEMLIMIT", "")
		applyRuntimeConfig(config.RuntimeConfig{GoGCPercent: 34, GoMemLimit: "bogus"})
		if got := debug.SetGCPercent(34); got != 34 {
			t.Fatalf("GOGC config not applied: got %d, want 34", got)
		}
		if got := debug.SetMemoryLimit(math.MaxInt64); got != math.MaxInt64 {
			t.Fatalf("invalid GOMEMLIMIT did not restore default %d: got %d", int64(math.MaxInt64), got)
		}
	})

	t.Run("config values then cleared", func(t *testing.T) {
		t.Setenv("GOGC", "")
		t.Setenv("GOMEMLIMIT", "")
		applyRuntimeConfig(config.RuntimeConfig{GoGCPercent: 50, GoMemLimit: "32MiB"})
		if got := debug.SetGCPercent(50); got != 50 {
			t.Fatalf("GOGC 50 not applied: got %d", got)
		}
		if got := debug.SetMemoryLimit(32 << 20); got != 32<<20 {
			t.Fatalf("GOMEMLIMIT 32MiB not applied: got %d", got)
		}
		applyRuntimeConfig(config.RuntimeConfig{})
		if got := debug.SetGCPercent(100); got != 100 {
			t.Fatalf("GOGC not restored to 100 after clear: got %d", got)
		}
		if got := debug.SetMemoryLimit(math.MaxInt64); got != math.MaxInt64 {
			t.Fatalf("GOMEMLIMIT not restored to default %d after clear: got %d", int64(math.MaxInt64), got)
		}
	})
}

// P1-3: a signal received while waiting for the old agent to exit during a
// reload marks stopping and prevents a restart; a second signal force-exits.
func TestWaitAgentShutdownGracefulThenForce(t *testing.T) {
	done := make(chan struct{})
	stopCh := make(chan os.Signal, 2)
	codes := make(chan int, 1)
	var stopping atomic.Bool
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		waitAgentShutdown(done, stopCh, &stopping, func(code int) { codes <- code }, time.Second, 1)
	}()

	stopCh <- syscall.SIGTERM
	deadline := time.Now().Add(time.Second)
	for !stopping.Load() && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if !stopping.Load() {
		t.Fatal("a signal during reload must mark the service as stopping")
	}
	close(done)
	select {
	case <-finished:
	case <-time.After(time.Second):
		t.Fatal("waitAgentShutdown did not return after the agent exited")
	}
	select {
	case code := <-codes:
		t.Fatalf("unexpected forced exit code %d after a graceful signal", code)
	default:
	}
}

func TestWaitAgentShutdownForcesOnSecondSignal(t *testing.T) {
	done := make(chan struct{})
	stopCh := make(chan os.Signal, 1)
	codes := make(chan int, 1)
	go waitAgentShutdown(done, stopCh, nil, func(code int) { codes <- code }, time.Second, 0)

	stopCh <- syscall.SIGINT
	select {
	case code := <-codes:
		if code != 1 {
			t.Fatalf("second signal exit code = %d, want 1", code)
		}
	case <-time.After(time.Second):
		t.Fatal("second signal did not force exit")
	}
}

func TestWaitAgentShutdownTimeout(t *testing.T) {
	done := make(chan struct{})
	stopCh := make(chan os.Signal, 1)
	codes := make(chan int, 1)
	go waitAgentShutdown(done, stopCh, nil, func(code int) { codes <- code }, 20*time.Millisecond, 1)

	select {
	case code := <-codes:
		if code != 2 {
			t.Fatalf("timeout exit code = %d, want 2", code)
		}
	case <-time.After(time.Second):
		t.Fatal("shutdown timeout did not force exit")
	}
}

// clearConfigEnv removes environment overrides that config.Load applies, so a
// test's temporary config file is the only source of configuration.
func clearConfigEnv(t *testing.T) {
	t.Helper()
	for _, key := range []string{
		"apiHost", "API_HOST",
		"machineID", "MACHINE_ID",
		"machineToken", "MACHINE_TOKEN",
		"certFile", "CERT_FILE",
		"keyFile", "KEY_FILE",
		"domain", "DOMAIN",
		"logLevel", "LOG_LEVEL",
	} {
		t.Setenv(key, "")
	}
}

// TestReloadRereadsConfigBeforeTakeover covers the watcher-stop/restart gap: a
// valid save made while the old watcher is stopped must win over the pending
// config, an invalid save must fall back to the pending config with an error,
// and an equivalent file must leave the pending config untouched.
func TestReloadRereadsConfigBeforeTakeover(t *testing.T) {
	clearConfigEnv(t)

	const baseConfig = `panel:
  url: "https://panel.example.com"
machine:
  machine_id: 7
  token: "pending-token"
log:
  level: info
`
	const newerConfig = `panel:
  url: "https://panel-new.example.com"
machine:
  machine_id: 7
  token: "pending-token"
log:
  level: info
`

	path := filepath.Join(t.TempDir(), "config.yml")
	if err := os.WriteFile(path, []byte(baseConfig), 0o600); err != nil {
		t.Fatalf("write pending config: %v", err)
	}
	pending, err := config.Load(path)
	if err != nil {
		t.Fatalf("load pending config: %v", err)
	}

	cases := []struct {
		name        string
		content     string
		wantUpdated bool
		wantErr     string
		wantPanel   string
	}{
		{
			name:        "newer valid file wins",
			content:     newerConfig,
			wantUpdated: true,
			wantPanel:   "https://panel-new.example.com",
		},
		{
			name:        "invalid file keeps pending",
			content:     "panel: [unterminated\n",
			wantUpdated: false,
			wantErr:     "reread config before takeover",
			wantPanel:   pending.Panel.URL,
		},
		{
			name:        "equivalent file keeps pending",
			content:     baseConfig,
			wantUpdated: false,
			wantPanel:   pending.Panel.URL,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := os.WriteFile(path, []byte(tc.content), 0o600); err != nil {
				t.Fatalf("write config: %v", err)
			}

			got, updated, err := rereadConfigBeforeTakeover(path, pending)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("error = %v, want containing %q", err, tc.wantErr)
				}
			} else if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if updated != tc.wantUpdated {
				t.Fatalf("updated = %v, want %v", updated, tc.wantUpdated)
			}
			if got == nil {
				t.Fatal("returned nil config")
			}
			if got.Panel.URL != tc.wantPanel {
				t.Fatalf("panel.url = %q, want %q", got.Panel.URL, tc.wantPanel)
			}
			if !tc.wantUpdated && got != pending {
				t.Fatal("expected the pending config to be returned unchanged")
			}
			if tc.wantUpdated && got == pending {
				t.Fatal("expected the reread config to replace the pending config")
			}
		})
	}
}

// J7: binding the optional health listener must return an error instead of
// exiting the process. The caller logs it and keeps the proxy running.
func TestStartHealthServer(t *testing.T) {
	t.Run("occupied port returns error", func(t *testing.T) {
		occupied, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen: %v", err)
		}
		defer occupied.Close()

		srv, ln, err := startHealthServer(occupied.Addr().(*net.TCPAddr).Port)
		if err == nil {
			t.Fatal("startHealthServer must fail on an occupied port")
		}
		if srv != nil || ln != nil {
			t.Fatalf("failed bind returned server=%v listener=%v, want nil", srv, ln)
		}
	})

	t.Run("serves healthz", func(t *testing.T) {
		reserve, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("reserve port: %v", err)
		}
		port := reserve.Addr().(*net.TCPAddr).Port
		reserve.Close()

		srv, ln, err := startHealthServer(port)
		if err != nil {
			t.Fatalf("startHealthServer: %v", err)
		}
		defer srv.Close()
		defer ln.Close()
		client := &http.Client{Timeout: 2 * time.Second}
		resp, err := client.Get(fmt.Sprintf("http://127.0.0.1:%d/healthz", port))
		if err != nil {
			t.Fatalf("GET /healthz: %v", err)
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatalf("read /healthz: %v", err)
		}
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("status = %d, want 200", resp.StatusCode)
		}
		if got, want := string(body), `{"status":"ok"}`; got != want {
			t.Fatalf("body = %q, want %q", got, want)
		}
		if got := resp.Header.Get("Content-Type"); got != "application/json" {
			t.Fatalf("Content-Type = %q, want application/json", got)
		}
	})
}
