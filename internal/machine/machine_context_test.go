package machine

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hexllm/cbnode/internal/config"
	"github.com/hexllm/cbnode/internal/monitor"
)

const (
	machineNodesPath     = "/api/v2/server/machine/nodes"
	machineStatusPath    = "/api/v2/server/machine/status"
	machineHandshakePath = "/api/v2/server/handshake"
	testMachineInventory = `{"nodes":[{"id":1,"type":"shadowsocks","name":"test-node"}]}`
)

func awaitMachine[T any](t *testing.T, ch <-chan T, description string) T {
	t.Helper()
	select {
	case v := <-ch:
		return v
	case <-time.After(4 * time.Second):
		t.Fatalf("timed out waiting for %s", description)
		var zero T
		return zero
	}
}

func newTestMachine(t *testing.T, handler http.HandlerFunc) *Orchestrator {
	t.Helper()
	stateDir := t.TempDir()
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	return New(&config.Config{
		Panel:   config.PanelConfig{URL: server.URL},
		Machine: &config.MachineConfig{MachineID: 7},
		Kernel:  config.KernelConfig{ConfigDir: stateDir},
	})
}

func unexpectedMachineRequest(t *testing.T, w http.ResponseWriter, r *http.Request) {
	t.Helper()
	t.Errorf("unexpected request to %s", r.URL.Path)
	w.WriteHeader(http.StatusServiceUnavailable)
}

func blockingMachinePanel(t *testing.T, path string, other, lateReply http.HandlerFunc) (o *Orchestrator, started, canceled <-chan struct{}) {
	t.Helper()
	return blockingMachinePanelAfter(t, path, 0, other, lateReply)
}

func blockingMachinePanelAfter(t *testing.T, path string, before int32, other, lateReply http.HandlerFunc) (o *Orchestrator, started, canceled <-chan struct{}) {
	t.Helper()
	arrived := make(chan struct{})
	requestCanceled := make(chan struct{})
	release := make(chan struct{})
	var reads atomic.Int32
	o = newTestMachine(t, func(w http.ResponseWriter, r *http.Request) {
		var read int32
		if r.URL.Path == path {
			read = reads.Add(1)
		}
		if read <= before && other != nil {
			other(w, r)
			return
		}
		if read != before+1 {
			unexpectedMachineRequest(t, w, r)
			return
		}
		// Read the POST body first so the server can observe the client
		// disconnect while the handler is waiting to send a response.
		if _, err := io.Copy(io.Discard, r.Body); err != nil {
			t.Error("could not read test request body")
			return
		}
		close(arrived)
		select {
		case <-r.Context().Done():
			if lateReply != nil {
				lateReply(w, r)
			}
			close(requestCanceled)
		case <-release:
			// Let a failed test clean up even if the caller never cancels HTTP.
			w.WriteHeader(http.StatusServiceUnavailable)
		}
	})
	t.Cleanup(func() { close(release) })
	return o, arrived, requestCanceled
}

func TestOrchestratorRunCancelsBlockedInitialInventory(t *testing.T) {
	o, started, canceled := blockingMachinePanel(t, machineNodesPath, nil, serveTestMachineInventory)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- o.Run(ctx) }()

	awaitMachine(t, started, "the initial /machine/nodes request")
	cancel()
	awaitMachine(t, canceled, "the server to observe initial discovery cancellation")
	if err := awaitMachine(t, done, "Run to return after cancellation"); err != nil {
		t.Fatalf("Run returned a startup error on cancellation: %v", err)
	}
	if len(o.nodes) != 0 || o.getWS() != nil {
		t.Fatal("canceled initial discovery started a node or published a WS client")
	}
}

func serveTestMachineInventory(w http.ResponseWriter, _ *http.Request) {
	_, _ = io.WriteString(w, testMachineInventory)
}

func TestOrchestratorRunReturnsInitialDiscoveryError(t *testing.T) {
	o := newTestMachine(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != machineNodesPath {
			unexpectedMachineRequest(t, w, r)
			return
		}
		w.WriteHeader(http.StatusServiceUnavailable)
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- o.Run(ctx) }()
	if err := awaitMachine(t, done, "initial discovery failure"); err == nil || !strings.Contains(err.Error(), "initial node discovery: machine nodes status 503") {
		t.Fatalf("Run returned %v, want the initial discovery error", err)
	}
}

func TestOrchestratorRunCancelsBlockedMachineHandshake(t *testing.T) {
	o, started, canceled := blockingMachinePanel(t, machineHandshakePath, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == machineNodesPath {
			serveTestMachineInventory(w, r)
			return
		}
		unexpectedMachineRequest(t, w, r)
	}, func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprintf(w, `{"websocket":{"enabled":true,"ws_url":"ws://%s/ws"}}`, r.Host)
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- o.Run(ctx) }()

	awaitMachine(t, started, "the machine handshake after discovery")
	cancel()
	awaitMachine(t, canceled, "the server to observe handshake cancellation")
	if err := awaitMachine(t, done, "Run to return after handshake cancellation"); err != nil {
		t.Fatalf("Run returned a startup error on cancellation: %v", err)
	}
	if len(o.nodes) != 0 || o.getWS() != nil {
		t.Fatal("canceled machine handshake started a node or published a WS client")
	}
}

func TestOrchestratorRunCancelsBlockedInventoryRefresh(t *testing.T) {
	o, started, canceled := blockingMachinePanelAfter(t, machineNodesPath, 1, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case machineNodesPath:
			serveTestMachineInventory(w, r)
		case machineHandshakePath:
			_, _ = io.WriteString(w, `{}`)
		default:
			unexpectedMachineRequest(t, w, r)
		}
	}, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, emptyInventory)
	})
	old, _ := publishInertInventoryNode(t, o, 1)
	_, ready := publishInertInventoryNode(t, o, 2)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- o.Run(ctx) }()

	awaitMachine(t, ready, "Run to commit the startup inventory")
	syncInventory(o)
	awaitMachine(t, started, "the WS-triggered inventory refresh")
	cancel()
	awaitMachine(t, canceled, "the server to observe inventory refresh cancellation")
	if err := awaitMachine(t, done, "Run to exit after canceling the refresh"); err != nil {
		t.Fatalf("Run returned an error on cancellation: %v", err)
	}
	// The inert handle remains published after stopAll cancels it, so a
	// canceled refresh detaching its slots would be visible here.
	assertInventoryNode(t, o, 1, old)
	if len(o.nodes) != 1 || o.getWS() != nil {
		t.Fatal("canceled refresh changed the inventory or published a WS client")
	}
}

func TestOrchestratorCancelsBlockedMachineStatus(t *testing.T) {
	o, started, canceled := blockingMachinePanel(t, machineStatusPath, nil, nil)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		o.reportMachineStatus(ctx, monitor.Status{CPU: 10, MemTotal: 1024})
	}()

	awaitMachine(t, started, "the machine status request")
	cancel()
	awaitMachine(t, canceled, "the server to observe status request cancellation")
	awaitMachine(t, done, "status reporting to return after cancellation")
}
