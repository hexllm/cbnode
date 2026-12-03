package machine

import (
	"context"
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hexllm/cbnode/internal/config"
	"github.com/hexllm/cbnode/internal/controlplane"
	"github.com/hexllm/cbnode/internal/panel"
)

// P2-1: a node started before the shared WS is available must observe the
// connection once tryStartWS publishes it (no stale nil client capture).
func TestMachineNodePushResolvesLateWS(t *testing.T) {
	o := New(&config.Config{Machine: &config.MachineConfig{}})
	p := &machineNodePush{nodeID: 1, getWS: o.getWS}
	if p.IsConnected() {
		t.Fatal("push adapter must report disconnected before WS starts")
	}
	if p.SendDeviceReport(map[int][]string{1: {"1.2.3.4"}}) {
		t.Fatal("device report must fail without a WS client")
	}

	rec := &ackRecorder{}
	ws := newConnectedWS(t, rec)
	o.setWS(ws)
	if !p.IsConnected() {
		t.Fatal("push adapter must pick up a WS connected after node start")
	}
}

// TestOrchestrator_RejectsAgentOpWhenDispatchSlotsFull guards the process-wide
// dispatch bound: when every slot is checked out, onWSEvent must ack failed
// immediately, without deriving a goroutine or running the handler.
func TestOrchestrator_RejectsAgentOpWhenDispatchSlotsFull(t *testing.T) {
	rec := &ackRecorder{}
	ws := newConnectedWS(t, rec)
	exits := make(chan int, 1)
	ops := newTestOps(t, ws, "v1.0.0", exits)
	ops.ackTimeout = time.Second
	var executed atomic.Bool
	ops.lookPath = func(name string) (string, error) {
		executed.Store(true)
		return "", fmt.Errorf("not found: %s", name)
	}

	o := New(&config.Config{Machine: &config.MachineConfig{}})
	o.mu.Lock()
	o.agentOps = ops
	o.mu.Unlock()
	for i := 0; i < cap(o.dispatchSlots); i++ {
		o.dispatchSlots <- struct{}{}
	}

	o.onWSEvent(panel.WSEvent{
		Type:           panel.WSEventAgentOp,
		AgentRequestID: "req-dispatch-full",
		AgentAction:    "logs",
	})

	acks := rec.wait(t, 1)
	if acks[0].RequestID != "req-dispatch-full" || acks[0].Action != "logs" ||
		acks[0].Status != "failed" || acks[0].Message != "too many concurrent operations" {
		t.Fatalf("dispatch-full ack = %+v, want failed/too many concurrent operations", acks[0])
	}
	if executed.Load() {
		t.Fatal("handler must not run when the dispatch slots are full")
	}
	if got, want := len(o.dispatchSlots), cap(o.dispatchSlots); got != want {
		t.Fatalf("dispatch slots checked out = %d, want %d", got, want)
	}
	// Give an incorrectly derived goroutine time to run before asserting that
	// the rejection produced the only receipt.
	time.Sleep(50 * time.Millisecond)
	if got := len(rec.snapshot()); got != 1 {
		t.Fatalf("ack receipts = %d, want only the immediate rejection", got)
	}
	if executed.Load() {
		t.Fatal("handler ran from a derived goroutine despite a full dispatcher")
	}
	assertNoExit(t, exits)
}

// TestOrchestrator_StopNodesOnlyKeepsWS guards the P1 uninstall/reboot ack
// ordering at the wiring level: the agent stop callback must stop nodes
// WITHOUT cancelling the shared WS connection, so terminal agent.ack receipts
// can still be flushed before requestExit.
func TestOrchestrator_StopNodesOnlyKeepsWS(t *testing.T) {
	rec := &ackRecorder{}
	ws := newConnectedWS(t, rec)
	o := New(&config.Config{Machine: &config.MachineConfig{}})
	o.setWS(ws)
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
	o.setWS(ws)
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
	h := &nodeHandle{
		mailbox: controlplane.NewNodeMailbox(),
		status:  make(chan controlplane.StatusChange, 1),
		done:    make(chan struct{}),
		cancel: func() {
			if len(o.nodes) != 0 || len(o.mailboxes) != 0 || len(o.statuses) != 0 {
				t.Error("stopNode must detach the handle, mailbox and status before cancelling")
			}
		},
	}
	o.nodes[1], o.mailboxes[1], o.statuses[1] = h, h.mailbox, h.status

	start := time.Now()
	o.stopNode(context.Background(), 1, h)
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

// P1-5: a stale service goroutine that exits after stopNode timed out must not
// unregister the mailbox/status of a newly restarted node with the same id.
func TestUnregisterNodeOnlyRemovesMatchingHandle(t *testing.T) {
	o := New(&config.Config{Machine: &config.MachineConfig{}})
	oldHandle := &nodeHandle{
		mailbox: controlplane.NewNodeMailbox(),
		status:  make(chan controlplane.StatusChange, 1),
	}
	current := &nodeHandle{
		mailbox: controlplane.NewNodeMailbox(),
		status:  make(chan controlplane.StatusChange, 1),
	}
	o.nodes[1], o.mailboxes[1], o.statuses[1] = current, current.mailbox, current.status

	o.unregisterNode(1, oldHandle)
	if o.nodes[1] != current || o.mailboxes[1] != current.mailbox || o.statuses[1] != current.status {
		t.Fatal("stale handle unregistered the replacement's slots")
	}

	o.unregisterNode(1, current)
	if len(o.nodes) != 0 || len(o.mailboxes) != 0 || len(o.statuses) != 0 {
		t.Fatal("current handle must unregister all of its slots")
	}
}

// P1-6: stopAll must wait for the WS Run goroutine to exit so a reload cannot
// overlap the old and new WS connections.
func TestOrchestrator_StopAllWaitsForWSExit(t *testing.T) {
	done := make(chan struct{})
	o := New(&config.Config{Machine: &config.MachineConfig{}})
	o.wsDone = done
	o.wsCancel = func() {
		go func() {
			time.Sleep(20 * time.Millisecond)
			close(done)
		}()
	}

	start := time.Now()
	o.stopAll()
	if elapsed := time.Since(start); elapsed < 20*time.Millisecond {
		t.Fatalf("stopAll returned in %s, before the WS goroutine exited", elapsed)
	}
}
