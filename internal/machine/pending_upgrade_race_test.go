package machine

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hexllm/cbnode/internal/config"
	"github.com/hexllm/cbnode/internal/panel"
)

// failingReleaseCounter returns a release API base that counts lookups and
// always fails, so an unintended runUpgrade would show up as a lookup and a
// running/failed ack stream instead of touching the filesystem.
func failingReleaseCounter(t *testing.T) (string, *atomic.Int32) {
	t.Helper()
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		http.NotFound(w, r)
	}))
	t.Cleanup(srv.Close)
	return srv.URL, &calls
}

// CN-BUG-006: a resubmitted upgrade request with the same request_id as a
// verified pending marker must replay the succeeded receipt and clear the
// marker without downloading, replacing, or exiting.
func TestAgentOps_HandleOpPendingMarkerReplaysSucceededWithoutUpgrade(t *testing.T) {
	rec := &ackRecorder{}
	ws := newConnectedWS(t, rec)
	exits := make(chan int, 4)
	a := newTestOps(t, ws, "v2.0.0", exits)

	var exeCalls atomic.Int32
	origExe := a.executablePath
	a.executablePath = func() (string, error) {
		exeCalls.Add(1)
		return origExe()
	}
	apiBase, lookupCalls := failingReleaseCounter(t)
	a.apiBase = apiBase

	if err := SavePendingUpgrade(a.pendingUpgradePath, PendingUpgrade{
		RequestID: "req-pending", TargetVersion: "v2.0.0", StartedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatal(err)
	}

	a.HandleOp(AgentOpRequest{
		RequestID: "req-pending", Action: ActionUpgrade,
		Params: map[string]any{"version": "v2.0.0"},
	})

	acks := rec.wait(t, 1)
	if len(acks) != 1 {
		t.Fatalf("pending marker replay produced %d acks, want 1: %+v", len(acks), acks)
	}
	ack := acks[0]
	if ack.RequestID != "req-pending" || ack.Action != ActionUpgrade || ack.Status != "succeeded" ||
		ack.CurrentVersion != "v2.0.0" || ack.TargetVersion != "v2.0.0" ||
		ack.Message != "upgrade verified; target version is running" {
		t.Fatalf("pending marker replay ack = %+v, want succeeded req-pending v2.0.0", ack)
	}
	if cached, ok := a.cachedAck("req-pending"); !ok || cached.Status != "succeeded" ||
		cached.TargetVersion != "v2.0.0" {
		t.Fatalf("pending marker replay ack not cached: %+v ok=%v", cached, ok)
	}
	if pending, err := LoadPendingUpgrade(a.pendingUpgradePath); err != nil || pending != nil {
		t.Fatalf("pending marker after successful replay = %+v err=%v, want cleared", pending, err)
	}
	if got := exeCalls.Load(); got != 0 {
		t.Fatalf("executablePath called %d times during pending replay", got)
	}
	if got := lookupCalls.Load(); got != 0 {
		t.Fatalf("release lookup called %d times during pending replay", got)
	}
	assertNoExit(t, exits)
}

// A marker whose target does not match the running version must reject the
// upgrade with a cached failed ack and leave the marker untouched.
func TestAgentOps_HandleOpPendingMarkerVersionMismatchRejected(t *testing.T) {
	rec := &ackRecorder{}
	ws := newConnectedWS(t, rec)
	exits := make(chan int, 4)
	a := newTestOps(t, ws, "v1.0.0", exits)

	var exeCalls atomic.Int32
	a.executablePath = func() (string, error) {
		exeCalls.Add(1)
		return filepath.Join(t.TempDir(), "cbnode"), nil
	}
	apiBase, lookupCalls := failingReleaseCounter(t)
	a.apiBase = apiBase

	wantMarker := PendingUpgrade{
		RequestID: "req-pending", TargetVersion: "v2.0.0", StartedAt: time.Now().UTC(),
	}
	if err := SavePendingUpgrade(a.pendingUpgradePath, wantMarker); err != nil {
		t.Fatal(err)
	}

	req := AgentOpRequest{
		RequestID: "req-pending", Action: ActionUpgrade,
		Params: map[string]any{"version": "v2.0.0"},
	}
	a.HandleOp(req)

	acks := rec.wait(t, 1)
	ack := acks[0]
	if ack.Status != "failed" || !strings.Contains(ack.Message, "a pending upgrade to v2.0.0 is awaiting confirmation") {
		t.Fatalf("mismatched pending upgrade ack = %+v, want failed pending-upgrade rejection", ack)
	}
	if cached, ok := a.cachedAck("req-pending"); !ok || cached.Status != "failed" {
		t.Fatalf("pending rejection not cached: %+v ok=%v", cached, ok)
	}

	// The same request_id is replayed from the failed ack cache and stays rejected.
	a.HandleOp(req)
	acks = rec.wait(t, 2)
	if len(acks) < 2 {
		t.Fatalf("last ack = %+v, want the rejection replayed", acks)
	}
	for _, got := range acks {
		if got.RequestID == "req-pending" && got.Status != "failed" {
			t.Fatalf("pending rejection replay ack = %+v, want failed", got)
		}
	}

	pending, err := LoadPendingUpgrade(a.pendingUpgradePath)
	if err != nil || pending == nil || pending.RequestID != wantMarker.RequestID ||
		pending.TargetVersion != wantMarker.TargetVersion {
		t.Fatalf("pending marker after rejection = %+v err=%v, want retained %+v", pending, err, wantMarker)
	}
	if got := exeCalls.Load(); got != 0 {
		t.Fatalf("executablePath called %d times during rejected upgrade", got)
	}
	if got := lookupCalls.Load(); got != 0 {
		t.Fatalf("release lookup called %d times during rejected upgrade", got)
	}
	assertNoExit(t, exits)
}

// A different request_id while a matching-version marker is pending must be
// rejected without clearing the marker; the matching request_id then replays
// succeeded and clears it.
func TestAgentOps_HandleOpPendingMarkerRequestIDMismatchThenMatch(t *testing.T) {
	rec := &ackRecorder{}
	ws := newConnectedWS(t, rec)
	exits := make(chan int, 4)
	a := newTestOps(t, ws, "v2.0.0", exits)

	var exeCalls atomic.Int32
	a.executablePath = func() (string, error) {
		exeCalls.Add(1)
		return filepath.Join(t.TempDir(), "cbnode"), nil
	}
	apiBase, lookupCalls := failingReleaseCounter(t)
	a.apiBase = apiBase

	if err := SavePendingUpgrade(a.pendingUpgradePath, PendingUpgrade{
		RequestID: "req-pending", TargetVersion: "v2.0.0", StartedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatal(err)
	}

	a.HandleOp(AgentOpRequest{
		RequestID: "req-other", Action: ActionUpgrade,
		Params: map[string]any{"version": "v2.0.0"},
	})
	ack := rec.wait(t, 1)[0]
	if ack.Status != "failed" || !strings.Contains(ack.Message, "a pending upgrade to v2.0.0") {
		t.Fatalf("different request_id ack = %+v, want failed pending-upgrade rejection", ack)
	}
	if pending, err := LoadPendingUpgrade(a.pendingUpgradePath); err != nil || pending == nil ||
		pending.RequestID != "req-pending" || pending.TargetVersion != "v2.0.0" {
		t.Fatalf("pending marker after request_id mismatch = %+v err=%v, want retained", pending, err)
	}

	a.HandleOp(AgentOpRequest{
		RequestID: "req-pending", Action: ActionUpgrade,
		Params: map[string]any{"version": "v2.0.0"},
	})
	acks := rec.wait(t, 2)
	if rec.find("req-pending", "succeeded") == nil {
		t.Fatalf("matching request_id after rejection = %+v, want succeeded", acks)
	}
	if rec.find("req-pending", "failed") != nil {
		t.Fatalf("matching request_id unexpectedly failed: %+v", acks)
	}
	if pending, err := LoadPendingUpgrade(a.pendingUpgradePath); err != nil || pending != nil {
		t.Fatalf("pending marker after matching replay = %+v err=%v, want cleared", pending, err)
	}
	if got := exeCalls.Load(); got != 0 {
		t.Fatalf("executablePath called %d times during pending-marker handling", got)
	}
	if got := lookupCalls.Load(); got != 0 {
		t.Fatalf("release lookup called %d times during pending-marker handling", got)
	}
	assertNoExit(t, exits)
}

// An unreadable marker conservatively fails the upgrade and is left in place
// for manual inspection.
func TestAgentOps_HandleOpMalformedPendingMarkerRejectedAndRetained(t *testing.T) {
	rec := &ackRecorder{}
	ws := newConnectedWS(t, rec)
	exits := make(chan int, 4)
	a := newTestOps(t, ws, "v2.0.0", exits)
	apiBase, lookupCalls := failingReleaseCounter(t)
	a.apiBase = apiBase

	const malformed = "{not-json"
	if err := os.WriteFile(a.pendingUpgradePath, []byte(malformed), 0o600); err != nil {
		t.Fatal(err)
	}

	a.HandleOp(AgentOpRequest{
		RequestID: "req-malformed", Action: ActionUpgrade,
		Params: map[string]any{"version": "v2.0.0"},
	})
	ack := rec.wait(t, 1)[0]
	if ack.Status != "failed" || !strings.Contains(ack.Message, "pending upgrade marker is unreadable") {
		t.Fatalf("malformed pending marker ack = %+v, want failed unreadable rejection", ack)
	}
	got, err := os.ReadFile(a.pendingUpgradePath)
	if err != nil || string(got) != malformed {
		t.Fatalf("malformed marker after rejection = %q err=%v, want preserved", got, err)
	}
	if got := lookupCalls.Load(); got != 0 {
		t.Fatalf("release lookup called %d times for malformed marker", got)
	}
	assertNoExit(t, exits)
}

// ConfirmPendingUpgrade sends via the supplied callback and clears the marker
// only on send success; a failed send retains the marker for a later retry.
func TestAgentOps_ConfirmPendingUpgradeRetainsMarkerOnSendFailure(t *testing.T) {
	a := NewAgentOps(nil, "v2.0.0")
	a.pendingUpgradePath = filepath.Join(t.TempDir(), "upgrade-pending.json")
	want := PendingUpgrade{
		RequestID: "req-confirm", TargetVersion: "v2.0.0", StartedAt: time.Now().UTC(),
	}
	if err := SavePendingUpgrade(a.pendingUpgradePath, want); err != nil {
		t.Fatal(err)
	}

	var sent []panel.AgentAck
	ok := a.ConfirmPendingUpgrade("v2.0.0", func(ack panel.AgentAck) bool {
		sent = append(sent, ack)
		return false
	})
	if ok {
		t.Fatal("ConfirmPendingUpgrade returned true for a failed send")
	}
	if len(sent) != 1 || sent[0].Status != "succeeded" || sent[0].RequestID != "req-confirm" ||
		sent[0].Action != ActionUpgrade || sent[0].CurrentVersion != "v2.0.0" ||
		sent[0].TargetVersion != "v2.0.0" {
		t.Fatalf("confirmation ack = %+v, want succeeded req-confirm v2.0.0", sent)
	}
	if pending, err := LoadPendingUpgrade(a.pendingUpgradePath); err != nil || pending == nil ||
		pending.RequestID != want.RequestID || pending.TargetVersion != want.TargetVersion {
		t.Fatalf("pending marker after failed send = %+v err=%v, want retained", pending, err)
	}
	if cached, ok := a.cachedAck("req-confirm"); ok {
		t.Fatalf("undelivered confirmation should not stay cached for replay: %+v", cached)
	}

	ok = a.ConfirmPendingUpgrade("v2.0.0", func(ack panel.AgentAck) bool {
		sent = append(sent, ack)
		return true
	})
	if !ok {
		t.Fatal("ConfirmPendingUpgrade returned false for a successful retry send")
	}
	if len(sent) != 2 || sent[1].Status != "succeeded" || sent[1].RequestID != "req-confirm" {
		t.Fatalf("retry confirmation ack = %+v, want succeeded req-confirm", sent)
	}
	if pending, err := LoadPendingUpgrade(a.pendingUpgradePath); err != nil || pending != nil {
		t.Fatalf("pending marker after successful confirmation = %+v err=%v, want cleared", pending, err)
	}
	if cached, ok := a.cachedAck("req-confirm"); !ok || cached.Status != "succeeded" {
		t.Fatalf("successful confirmation ack not cached: %+v ok=%v", cached, ok)
	}
}

// With no live WS the pending confirmation cannot be delivered: the marker is
// retained and the same HandleOp request can confirm and clear it later.
func TestAgentOps_HandleOpPendingMarkerSendFailureRetainsMarker(t *testing.T) {
	exits := make(chan int, 4)
	a := newTestOps(t, nil, "v2.0.0", exits)
	apiBase, lookupCalls := failingReleaseCounter(t)
	a.apiBase = apiBase

	var exeCalls atomic.Int32
	a.executablePath = func() (string, error) {
		exeCalls.Add(1)
		return filepath.Join(t.TempDir(), "cbnode"), nil
	}

	if err := SavePendingUpgrade(a.pendingUpgradePath, PendingUpgrade{
		RequestID: "req-retry", TargetVersion: "v2.0.0", StartedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatal(err)
	}

	req := AgentOpRequest{
		RequestID: "req-retry", Action: ActionUpgrade,
		Params: map[string]any{"version": "v2.0.0"},
	}
	a.HandleOp(req)

	if pending, err := LoadPendingUpgrade(a.pendingUpgradePath); err != nil || pending == nil ||
		pending.RequestID != "req-retry" || pending.TargetVersion != "v2.0.0" {
		t.Fatalf("pending marker after undelivered confirmation = %+v err=%v, want retained", pending, err)
	}
	if got := lookupCalls.Load(); got != 0 {
		t.Fatalf("release lookup called %d times while pending marker exists", got)
	}
	assertNoExit(t, exits)

	rec := &ackRecorder{}
	a.ws = newConnectedWS(t, rec)
	a.HandleOp(req)
	acks := rec.wait(t, 1)
	if acks[0].Status != "succeeded" || acks[0].RequestID != "req-retry" ||
		acks[0].CurrentVersion != "v2.0.0" || acks[0].TargetVersion != "v2.0.0" {
		t.Fatalf("retried confirmation ack = %+v, want succeeded req-retry v2.0.0", acks[0])
	}
	if pending, err := LoadPendingUpgrade(a.pendingUpgradePath); err != nil || pending != nil {
		t.Fatalf("pending marker after retried confirmation = %+v err=%v, want cleared", pending, err)
	}
	if got := exeCalls.Load(); got != 0 {
		t.Fatalf("executablePath called %d times during retried confirmation", got)
	}
	if got := lookupCalls.Load(); got != 0 {
		t.Fatalf("release lookup called %d times during retried confirmation", got)
	}
	assertNoExit(t, exits)
}

// Once the pending marker is confirmed and cleared, a new upgrade request with
// a new request_id enters the normal runUpgrade flow (first ack is running).
func TestAgentOps_PendingConfirmationAllowsNextUpgrade(t *testing.T) {
	rec := &ackRecorder{}
	ws := newConnectedWS(t, rec)
	exits := make(chan int, 4)
	a := newTestOps(t, ws, "v2.0.0", exits)
	apiBase, lookupCalls := failingReleaseCounter(t)
	a.apiBase = apiBase

	if err := SavePendingUpgrade(a.pendingUpgradePath, PendingUpgrade{
		RequestID: "req-confirmed", TargetVersion: "v2.0.0", StartedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatal(err)
	}
	if !a.ConfirmPendingUpgrade("v2.0.0", func(ack panel.AgentAck) bool {
		return ws.SendAgentAck(ack, 2*time.Second)
	}) {
		t.Fatal("ConfirmPendingUpgrade failed with live WS")
	}
	acks := rec.wait(t, 1)
	if acks[0].Status != "succeeded" || acks[0].RequestID != "req-confirmed" ||
		acks[0].TargetVersion != "v2.0.0" {
		t.Fatalf("confirmation ack = %+v, want succeeded req-confirmed v2.0.0", acks[0])
	}
	if pending, err := LoadPendingUpgrade(a.pendingUpgradePath); err != nil || pending != nil {
		t.Fatalf("pending marker after confirmation = %+v err=%v, want cleared", pending, err)
	}

	a.HandleOp(AgentOpRequest{
		RequestID: "req-new", Action: ActionUpgrade,
		Params: map[string]any{"version": "v2.0.0"},
	})
	rec.wait(t, 2)
	if rec.find("req-new", "running") == nil {
		t.Fatalf("new upgrade request did not enter normal flow: %+v", rec.snapshot())
	}
	if got := lookupCalls.Load(); got == 0 {
		t.Fatal("new upgrade request did not reach release lookup after marker was cleared")
	}
	assertNoExit(t, exits)
}

// The orchestrator's async report path uses the same unified confirmation and
// clears the marker after the WS send succeeds.
func TestOrchestrator_ReportPendingUpgradeClearsMarkerAfterSend(t *testing.T) {
	rec := &ackRecorder{}
	ws := newConnectedWS(t, rec)
	exits := make(chan int, 4)
	ops := newTestOps(t, ws, "v2.0.0", exits)
	if err := SavePendingUpgrade(ops.pendingUpgradePath, PendingUpgrade{
		RequestID: "req-boot", TargetVersion: "v2.0.0", StartedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatal(err)
	}

	o := New(&config.Config{Machine: &config.MachineConfig{}})
	o.version = "v2.0.0"
	o.mu.Lock()
	o.agentOps, o.ws = ops, ws
	o.mu.Unlock()

	o.reportPendingUpgrade()

	acks := rec.wait(t, 1)
	if acks[0].Status != "succeeded" || acks[0].RequestID != "req-boot" ||
		acks[0].CurrentVersion != "v2.0.0" || acks[0].TargetVersion != "v2.0.0" {
		t.Fatalf("orchestrator pending ack = %+v, want succeeded req-boot v2.0.0", acks[0])
	}
	if pending, err := LoadPendingUpgrade(ops.pendingUpgradePath); err != nil || pending != nil {
		t.Fatalf("pending marker after orchestrator report = %+v err=%v, want cleared", pending, err)
	}
	if cached, ok := ops.cachedAck("req-boot"); !ok || cached.Status != "succeeded" {
		t.Fatalf("orchestrator confirmation ack not cached: %+v ok=%v", cached, ok)
	}
	assertNoExit(t, exits)
}
