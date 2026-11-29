package machine

import (
	"testing"
	"time"

	"github.com/hexllm/cbnode/internal/config"
)

// TestOrchestrator_StopNodesOnlyKeepsWS guards the P1 uninstall/reboot ack
// ordering at the wiring level: the agent stop callback must stop nodes
// WITHOUT cancelling the shared WS connection, so terminal agent.ack receipts
// can still be flushed before requestExit.
func TestOrchestrator_StopNodesOnlyKeepsWS(t *testing.T) {
	rec := &ackRecorder{}
	ws := newConnectedWS(t, rec)
	o := New(&config.Config{Machine: &config.MachineConfig{}})
	o.ws = ws
	o.wsCancel = func() { t.Error("stopNodesOnly must not cancel the shared WS") }

	o.stopNodesOnly()

	if !ws.IsConnected() {
		t.Error("shared WS must stay connected after stopNodesOnly")
	}
}

// TestOrchestrator_StopAllCancelsWS ensures the full shutdown path still tears
// the shared WS down after the nodes are stopped.
func TestOrchestrator_StopAllCancelsWS(t *testing.T) {
	rec := &ackRecorder{}
	ws := newConnectedWS(t, rec)
	o := New(&config.Config{Machine: &config.MachineConfig{}})
	o.ws = ws
	cancelled := false
	o.wsCancel = func() { cancelled = true }

	o.stopAll()

	if !cancelled {
		t.Error("stopAll must cancel the shared WS")
	}
}

// TestStopNodeTimeoutDoesNotBlock guards rediscover: a service that ignores
// cancellation must not block stopNode forever.
func TestStopNodeTimeoutDoesNotBlock(t *testing.T) {
	o := New(&config.Config{Machine: &config.MachineConfig{}})
	o.nodeStopTimeout = 20 * time.Millisecond
	o.nodes[1] = &nodeHandle{cancel: func() {}, done: make(chan struct{})}

	start := time.Now()
	o.stopNode(1)
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("stopNode blocked for %s, want ~20ms timeout", elapsed)
	}

	o.mu.Lock()
	_, exists := o.nodes[1]
	o.mu.Unlock()
	if exists {
		t.Fatal("stopNode must remove the handle even after timeout")
	}
}
