package machine

import (
	"testing"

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
