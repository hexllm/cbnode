package machine

import (
	"context"
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/hexllm/cbnode/internal/config"
	"github.com/hexllm/cbnode/internal/controlplane"
	"github.com/hexllm/cbnode/internal/panel"
)

func TestPublishNodeChecksContextAndOwnership(t *testing.T) {
	o := New(&config.Config{})
	const id = 1
	h := &nodeHandle{mailbox: controlplane.NewNodeMailbox()}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if o.publishNode(ctx, id, h) || len(o.nodes) != 0 || len(o.mailboxes) != 0 {
		t.Fatal("cancelled candidate published a handle or mailbox")
	}

	ctx = context.Background()
	if !o.publishNode(ctx, id, h) || o.nodes[id] != h || o.mailboxes[id] != h.mailbox {
		t.Fatal("live candidate did not publish both the handle and mailbox")
	}
	if h.status != nil || len(o.statuses) != 0 {
		t.Fatal("node published a status channel before initial snapshot registration")
	}
	other := &nodeHandle{mailbox: controlplane.NewNodeMailbox()}
	if o.publishNode(ctx, id, other) || o.nodes[id] != h || o.mailboxes[id] != h.mailbox {
		t.Fatal("duplicate publication displaced the current handle or mailbox")
	}
}

func TestRegisterStatusChecksNodeOwnership(t *testing.T) {
	for _, tc := range []struct {
		name                        string
		stale, cancelled, unmounted bool
	}{
		{name: "stale handle", stale: true},
		{name: "cancelled node", cancelled: true},
		{name: "unmounted mailbox", unmounted: true},
		{name: "current handle"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			o := New(&config.Config{})
			const id = 1
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			current := &nodeHandle{mailbox: controlplane.NewNodeMailbox()}
			o.nodes[id], o.mailboxes[id] = current, current.mailbox
			h := current
			if tc.stale {
				// Isolate the handle check, even when the mailbox matches.
				h = &nodeHandle{mailbox: current.mailbox}
				current.status = make(chan controlplane.StatusChange, 1)
				o.statuses[id] = current.status
			}
			if tc.cancelled {
				cancel()
			}
			if tc.unmounted {
				delete(o.mailboxes, id)
			}
			before := o.statuses[id]
			status := make(chan controlplane.StatusChange, 1)
			o.registerStatus(ctx, id, h, status)
			if tc.stale || tc.cancelled || tc.unmounted {
				if h.status != nil || o.statuses[id] != before {
					t.Fatal("invalid candidate changed its status or the mux status slot")
				}
				return
			}
			if h.status != status || o.statuses[id] != status {
				t.Fatal("current node did not register in both the handle and the mux")
			}
			o.onWSStatus(panel.WSStatusChange{Connected: true})
			select {
			case change := <-status:
				if !change.Connected {
					t.Fatal("current node received an incorrect WS status")
				}
			default:
				t.Fatal("current node did not receive the WS status")
			}
		})
	}
}

func TestStopNodeDoesNotDetachReplacement(t *testing.T) {
	o := New(&config.Config{})
	const id = 1
	old := &nodeHandle{
		mailbox: controlplane.NewNodeMailbox(),
		status:  make(chan controlplane.StatusChange, 1),
		cancel:  func() { t.Error("stale stop cancelled the old handle again") },
	}
	current := &nodeHandle{
		mailbox: controlplane.NewNodeMailbox(),
		status:  make(chan controlplane.StatusChange, 1),
		cancel:  func() { t.Error("stale stop cancelled the replacement handle") },
	}
	o.nodes[id], o.mailboxes[id], o.statuses[id] = current, current.mailbox, current.status

	o.stopNode(context.Background(), id, old)
	if o.nodes[id] != current || o.mailboxes[id] != current.mailbox || o.statuses[id] != current.status {
		t.Fatal("stale stop removed the replacement's slots")
	}
}

func TestStopAllFreezesNodePublicationBeforeWaiting(t *testing.T) {
	o := New(&config.Config{})
	ctx := context.Background() // Keep the caller live to exercise the shutdown gate itself.
	const id = 1
	cancelled := make(chan struct{})
	h := &nodeHandle{
		mailbox: controlplane.NewNodeMailbox(),
		cancel:  func() { close(cancelled) },
		done:    make(chan struct{}),
	}
	if !o.publishNode(ctx, id, h) {
		t.Fatal("could not publish initial handle")
	}

	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		o.stopAll()
	}()
	defer func() {
		close(h.done)
		awaitMachine(t, stopped, "stopAll to finish")
	}()
	awaitMachine(t, cancelled, "stopAll to cancel the current node")

	// The initial handle still owns its slots, but it must not register late
	// status, and a new handle must not escape the shutdown snapshot.
	o.registerStatus(ctx, id, h, make(chan controlplane.StatusChange, 1))
	if h.status != nil || o.statuses[id] != nil {
		t.Error("stopAll accepted a late status while waiting for the node")
	}
	other := &nodeHandle{mailbox: controlplane.NewNodeMailbox()}
	if o.publishNode(ctx, id+1, other) || o.nodes[id+1] != nil || o.mailboxes[id+1] != nil {
		t.Error("stopAll accepted a new handle or mailbox while waiting for the node")
	}
}

func TestTryStartWSRejectsHandshakeCompletedAfterStopAll(t *testing.T) {
	started, reply := make(chan struct{}), make(chan struct{})
	o := newTestMachine(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != machineHandshakePath {
			http.NotFound(w, r)
			return
		}
		close(started)
		select {
		case <-reply:
			_, _ = fmt.Fprintf(w, `{"websocket":{"enabled":true,"ws_url":"ws://%s/ws"}}`, r.Host)
		case <-r.Context().Done():
		}
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		o.tryStartWS(ctx)
	}()
	awaitMachine(t, started, "the machine handshake request")
	o.stopAll()
	close(reply)
	awaitMachine(t, done, "the late handshake to finish")
	if o.getWS() != nil || o.wsCancel != nil || o.wsDone != nil || o.agentOps != nil {
		t.Fatal("handshake published WS session state after stopAll")
	}
}

func TestStopNodesOnlyAllowsTerminalAckAndNodePublication(t *testing.T) {
	rec := &ackRecorder{}
	ws := newConnectedWS(t, rec)
	o := New(&config.Config{})
	o.setWS(ws)
	o.wsCancel = func() { t.Error("stopNodesOnly cancelled the shared WS") }

	const id = 1
	ctx := context.Background()
	h := &nodeHandle{mailbox: controlplane.NewNodeMailbox(), done: make(chan struct{})}
	h.cancel = func() {
		o.unregisterNode(id, h)
		close(h.done)
	}
	if !o.publishNode(ctx, id, h) {
		t.Fatal("could not publish initial handle")
	}
	o.stopNodesOnly()

	ack := panel.AgentAck{RequestID: "test-terminal-ack", Status: "succeeded"}
	if o.getWS() != ws || !ws.SendAgentAck(ack, time.Second) {
		t.Fatal("could not write terminal ACK on the original WS after stopping only nodes")
	}
	if got := rec.wait(t, 1)[0]; got.RequestID != ack.RequestID || got.Status != ack.Status {
		t.Fatal("loopback panel did not receive the terminal ACK")
	}
	other := &nodeHandle{mailbox: controlplane.NewNodeMailbox()}
	if !o.publishNode(ctx, id, other) {
		t.Fatal("discovery cannot publish a replacement after stopping only nodes")
	}
}

// setWS attaches a fake panel client for tests without a production WS session.
func (o *Orchestrator) setWS(ws *panel.WSClient) {
	o.mu.Lock()
	o.ws = ws
	o.mu.Unlock()
}
