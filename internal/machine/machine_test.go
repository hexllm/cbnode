package machine

import (
	"testing"
	"time"

	"github.com/hexllm/cbnode/internal/config"
	"github.com/hexllm/cbnode/internal/controlplane"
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

// P1-5: a stale service goroutine that exits after stopNode timed out must not
// unregister the mailbox/status of a newly restarted node with the same id.
func TestUnregisterNodeOnlyRemovesMatchingHandle(t *testing.T) {
	o := New(&config.Config{Machine: &config.MachineConfig{}})
	oldHandle := &nodeHandle{
		mailbox: controlplane.NewNodeMailbox(),
		status:  make(chan controlplane.StatusChange, 1),
	}
	newMailbox := controlplane.NewNodeMailbox()
	var newStatus chan<- controlplane.StatusChange = make(chan controlplane.StatusChange, 1)
	o.mailboxes[1] = newMailbox
	o.statuses[1] = newStatus

	o.unregisterNode(1, oldHandle)

	o.eventsMu.RLock()
	gotMailbox := o.mailboxes[1]
	gotStatus := o.statuses[1]
	o.eventsMu.RUnlock()
	if gotMailbox != newMailbox {
		t.Fatal("stale handle unregistered the new node's mailbox")
	}
	if gotStatus != newStatus {
		t.Fatal("stale handle unregistered the new node's status channel")
	}

	// The current owner may still remove its own registration.
	current := &nodeHandle{mailbox: newMailbox, status: newStatus}
	o.unregisterNode(1, current)
	o.eventsMu.RLock()
	_, mailboxExists := o.mailboxes[1]
	_, statusExists := o.statuses[1]
	o.eventsMu.RUnlock()
	if mailboxExists || statusExists {
		t.Fatal("current handle must unregister its own slots")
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
