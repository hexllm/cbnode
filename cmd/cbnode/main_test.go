package main

import (
	"os"
	"runtime/debug"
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
