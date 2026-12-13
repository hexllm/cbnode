package machine

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestPendingUpgradeSaveLoadClear(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state", "upgrade-pending.json")
	want := PendingUpgrade{
		RequestID:     "req-1",
		TargetVersion: "v2.0.0",
		StartedAt:     time.Now().UTC(),
	}

	if err := SavePendingUpgrade(path, want); err != nil {
		t.Fatalf("SavePendingUpgrade: %v", err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat pending upgrade: %v", err)
	}
	if got := info.Mode().Perm(); got != 0o600 {
		t.Fatalf("pending upgrade mode = %o, want 600", got)
	}
	entries, err := os.ReadDir(filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != filepath.Base(path) {
		t.Fatalf("pending upgrade dir entries = %v, want only the marker", entries)
	}

	got, err := LoadPendingUpgrade(path)
	if err != nil {
		t.Fatalf("LoadPendingUpgrade: %v", err)
	}
	if got == nil || got.RequestID != want.RequestID ||
		got.TargetVersion != want.TargetVersion || !got.StartedAt.Equal(want.StartedAt) {
		t.Fatalf("loaded pending upgrade = %+v, want %+v", got, want)
	}

	if err := ClearPendingUpgrade(path); err != nil {
		t.Fatalf("ClearPendingUpgrade: %v", err)
	}
	if got, err := LoadPendingUpgrade(path); err != nil || got != nil {
		t.Fatalf("load after clear = %+v err=%v, want nil", got, err)
	}
	// Clearing an already-cleared marker (e.g. two startups racing) is a no-op.
	if err := ClearPendingUpgrade(path); err != nil {
		t.Fatalf("second ClearPendingUpgrade: %v", err)
	}
}

func TestPendingUpgradeDefaultPath(t *testing.T) {
	if got := pendingUpgradeFile(""); got != defaultPendingUpgradePath {
		t.Fatalf("empty path resolved to %q, want %q", got, defaultPendingUpgradePath)
	}
	custom := filepath.Join(t.TempDir(), "marker.json")
	if got := pendingUpgradeFile(custom); got != custom {
		t.Fatalf("custom path resolved to %q, want %q", got, custom)
	}
}

func TestAgentOps_ReportPendingUpgrade(t *testing.T) {
	newOps := func(t *testing.T) *AgentOps {
		t.Helper()
		a := NewAgentOps(nil, "v2.0.0")
		a.pendingUpgradePath = filepath.Join(t.TempDir(), "upgrade-pending.json")
		return a
	}

	t.Run("matching version reports succeeded and clears", func(t *testing.T) {
		a := newOps(t)
		if err := SavePendingUpgrade(a.pendingUpgradePath, PendingUpgrade{
			RequestID: "req-1", TargetVersion: "v2.0.0", StartedAt: time.Now().UTC(),
		}); err != nil {
			t.Fatal(err)
		}

		ack := a.ReportPendingUpgrade("v2.0.0")
		if ack == nil {
			t.Fatal("ReportPendingUpgrade returned nil for the running target version")
		}
		if ack.RequestID != "req-1" || ack.Action != ActionUpgrade || ack.Status != "succeeded" ||
			ack.CurrentVersion != "v2.0.0" || ack.TargetVersion != "v2.0.0" {
			t.Fatalf("report ack = %+v, want req-1/upgrade/succeeded v2.0.0", ack)
		}
		if cached, ok := a.cachedAck("req-1"); !ok || cached.Status != "succeeded" {
			t.Fatalf("pending upgrade ack was not cached for replay: %+v ok=%v", cached, ok)
		}
		if err := a.ClearPendingUpgrade(); err != nil {
			t.Fatalf("ClearPendingUpgrade: %v", err)
		}
		if got, err := LoadPendingUpgrade(a.pendingUpgradePath); err != nil || got != nil {
			t.Fatalf("pending marker after confirmation = %+v err=%v, want cleared", got, err)
		}
		if ack := a.ReportPendingUpgrade("v2.0.0"); ack != nil {
			t.Fatalf("second confirmation = %+v, want nil", ack)
		}
	})

	t.Run("mismatched version keeps marker", func(t *testing.T) {
		a := newOps(t)
		if err := SavePendingUpgrade(a.pendingUpgradePath, PendingUpgrade{
			RequestID: "req-1", TargetVersion: "v2.0.0", StartedAt: time.Now().UTC(),
		}); err != nil {
			t.Fatal(err)
		}

		if ack := a.ReportPendingUpgrade("v1.9.9"); ack != nil {
			t.Fatalf("wrong-version report = %+v, want nil", ack)
		}
		pending, err := LoadPendingUpgrade(a.pendingUpgradePath)
		if err != nil || pending == nil || pending.TargetVersion != "v2.0.0" {
			t.Fatalf("pending marker after mismatch = %+v err=%v, want retained v2.0.0", pending, err)
		}
	})

	t.Run("missing marker is nil", func(t *testing.T) {
		a := newOps(t)
		if ack := a.ReportPendingUpgrade("v2.0.0"); ack != nil {
			t.Fatalf("report without a marker = %+v, want nil", ack)
		}
	})

	t.Run("malformed marker is rejected and retained", func(t *testing.T) {
		a := newOps(t)
		if err := os.WriteFile(a.pendingUpgradePath, []byte("{not-json"), 0o600); err != nil {
			t.Fatal(err)
		}
		if ack := a.ReportPendingUpgrade("v2.0.0"); ack != nil {
			t.Fatalf("report for malformed marker = %+v, want nil", ack)
		}
		if _, err := os.Stat(a.pendingUpgradePath); err != nil {
			t.Fatalf("malformed marker must be kept for inspection: %v", err)
		}
	})
}
