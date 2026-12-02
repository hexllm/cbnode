package machine

import (
	"context"
	"io"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/hexllm/cbnode/internal/config"
	"github.com/hexllm/cbnode/internal/controlplane"
	"github.com/hexllm/cbnode/internal/panel"
)

const emptyInventory = `{"nodes":[]}`

func publishInertInventoryNode(t *testing.T, o *Orchestrator, id int) (*nodeHandle, <-chan struct{}) {
	t.Helper()
	h, canceled := publishInventoryTestNode(t, o, id)
	close(h.done)
	return h, canceled
}

func publishInventoryTestNode(t *testing.T, o *Orchestrator, id int) (*nodeHandle, <-chan struct{}) {
	t.Helper()
	canceled := make(chan struct{})
	var once sync.Once
	h := &nodeHandle{
		mailbox: controlplane.NewNodeMailbox(),
		done:    make(chan struct{}),
		cancel:  func() { once.Do(func() { close(canceled) }) },
	}
	ctx := context.Background()
	if !o.publishNode(ctx, id, h) {
		t.Fatalf("could not publish inert handle %d", id)
	}
	o.registerStatus(ctx, id, h, make(chan controlplane.StatusChange, 1))
	return h, canceled
}

func assertInventoryNode(t *testing.T, o *Orchestrator, id int, h *nodeHandle) {
	t.Helper()
	o.mu.RLock()
	defer o.mu.RUnlock()
	o.eventsMu.RLock()
	defer o.eventsMu.RUnlock()
	if o.nodes[id] != h || o.mailboxes[id] != h.mailbox || o.statuses[id] != h.status {
		t.Fatalf("inventory removed or replaced the live handle, mailbox or status for node %d", id)
	}
}

func runInventoryTest(t *testing.T, o *Orchestrator) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- o.Run(ctx) }()
	t.Cleanup(func() {
		cancel()
		if err := awaitMachine(t, done, "Run to exit"); err != nil {
			t.Errorf("Run returned an error: %v", err)
		}
	})
}

func waitInventoryReply(r *http.Request, release <-chan struct{}) bool {
	select {
	case <-release:
		return true
	case <-r.Context().Done():
		return false
	}
}

func syncInventory(o *Orchestrator) {
	o.onWSEvent(panel.WSEvent{Type: panel.WSEventSyncNodes})
}

// retirementTestPanel answers only inventory and handshake requests in memory.
type retirementTestPanel struct {
	*panel.Client
	nodes []panel.MachineNode
}

func (p *retirementTestPanel) GetMachineNodesContext(context.Context) (*panel.MachineNodesResponse, error) {
	return &panel.MachineNodesResponse{Nodes: p.nodes}, nil
}

func (*retirementTestPanel) HandshakeContext(context.Context) (*panel.HandshakeResponse, error) {
	return &panel.HandshakeResponse{}, nil
}

func TestOrchestratorRunShutsDownDuringInventoryRetirement(t *testing.T) {
	for _, tc := range []struct {
		name          string
		sharedTimeout bool
	}{
		{name: "waits for retirement"},
		{name: "shares shutdown deadline", sharedTimeout: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				p := &retirementTestPanel{nodes: []panel.MachineNode{{ID: 1}, {ID: 2}}}
				o := New(&config.Config{})
				o.client = p
				kept, keptCanceled := publishInventoryTestNode(t, o, 1)
				old, oldCanceled := publishInventoryTestNode(t, o, 2)
				finishKept := sync.OnceFunc(func() { close(kept.done) })
				finishOld := sync.OnceFunc(func() { close(old.done) })
				defer finishKept()
				defer finishOld()

				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				done := make(chan error, 1)
				go func() { done <- o.Run(ctx) }()
				synctest.Wait()

				p.nodes = p.nodes[:1]
				syncInventory(o)
				awaitMachine(t, oldCanceled, "the inventory to cancel node 2")
				synctest.Wait()
				o.mu.RLock()
				detached := o.nodes[2] == nil
				o.mu.RUnlock()
				if !detached {
					t.Fatal("the inventory did not detach node 2")
				}
				assertInventoryNode(t, o, 1, kept)
				select {
				case <-keptCanceled:
					t.Fatal("inventory retirement canceled the retained node")
				default:
				}

				cancel()
				synctest.Wait()
				select {
				case <-keptCanceled:
				default:
					t.Fatal("machine cancellation did not stop the retained node while retirement was pending")
				}

				start := time.Now()
				if tc.sharedTimeout {
					// The retained node consumes part of the same shutdown budget.
					time.Sleep(10 * time.Second)
				}
				finishKept()
				synctest.Wait()
				select {
				case <-done:
					t.Fatal("Run exited before the retiring node finished")
				default:
				}

				if tc.sharedTimeout {
					// Leave the retiring node blocked. Run still has a total node
					// budget of 15s, even after waiting on the retained node.
					time.Sleep(5 * time.Second)
					synctest.Wait()
					select {
					case err := <-done:
						if err != nil {
							t.Fatalf("Run returned an error on shutdown: %v", err)
						}
					default:
						t.Fatal("Run exceeded the shared 15s node shutdown budget")
					}
					return
				}
				finishOld()
				if err := awaitMachine(t, done, "Run to exit after the retiring node finished"); err != nil {
					t.Fatalf("Run returned an error on shutdown: %v", err)
				}
				if elapsed := time.Since(start); elapsed != 0 {
					t.Fatalf("Run waited %s after all handles finished", elapsed)
				}
			})
		})
	}
}

func TestOrchestratorInventorySupersededDuringStartupHandshake(t *testing.T) {
	handshake, releaseHandshake := make(chan struct{}), make(chan struct{})
	refetch, releaseRefetch := make(chan struct{}), make(chan struct{})
	afterStartup := make(chan struct{})
	var reads atomic.Int32
	o := newTestMachine(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case machineHandshakePath:
			close(handshake)
			if waitInventoryReply(r, releaseHandshake) {
				_, _ = io.WriteString(w, `{}`)
			}
		case machineNodesPath:
			switch reads.Add(1) {
			case 1:
				_, _ = io.WriteString(w, `{"nodes":[],"base_config":{"pull_interval":32,"push_interval":12}}`)
			case 2:
				close(refetch)
				if waitInventoryReply(r, releaseRefetch) {
					_, _ = io.WriteString(w, `{"nodes":[{"id":1,"type":"shadowsocks","name":"test"}],"base_config":{"pull_interval":46,"push_interval":18}}`)
				}
			case 3:
				close(afterStartup)
				serveTestMachineInventory(w, r)
			default:
				unexpectedMachineRequest(t, w, r)
			}
		default:
			unexpectedMachineRequest(t, w, r)
		}
	})
	kept, keptCanceled := publishInertInventoryNode(t, o, 1)
	other, otherCanceled := publishInertInventoryNode(t, o, 2)
	runInventoryTest(t, o)

	awaitMachine(t, handshake, "startup handshake after the first inventory reply")
	syncInventory(o)
	close(releaseHandshake)
	awaitMachine(t, refetch, "replacement inventory request")
	assertInventoryNode(t, o, 1, kept)
	assertInventoryNode(t, o, 2, other)
	close(releaseRefetch)

	awaitMachine(t, otherCanceled, "only the replacement inventory to remove node 2")
	assertInventoryNode(t, o, 1, kept)
	select {
	case <-keptCanceled:
		t.Fatal("the superseded startup inventory canceled a retained node")
	default:
	}
	// Retirement happens before the cadence update. Observe Run handling a
	// subsequent hint to ensure the startup cadence has been applied.
	syncInventory(o)
	awaitMachine(t, afterStartup, "the first refresh after startup")
	o.mu.RLock()
	pull, push := o.pullInterval, o.pushInterval
	o.mu.RUnlock()
	if pull != 46*time.Second || push != 18*time.Second {
		t.Fatalf("startup used intervals from the superseded inventory: pull=%s push=%s", pull, push)
	}
}

func TestOrchestratorInventoryCoalescesHintsAndDiscardsStaleEmptyReply(t *testing.T) {
	handshake := make(chan struct{})
	staleRead, releaseStale := make(chan struct{}), make(chan struct{})
	refetch, releaseRefetch := make(chan struct{}), make(chan struct{})
	extraRead := make(chan struct{}, 1)
	var reads atomic.Int32
	o := newTestMachine(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case machineHandshakePath:
			_, _ = io.WriteString(w, `{}`)
			close(handshake)
		case machineNodesPath:
			switch reads.Add(1) {
			case 1:
				_, _ = io.WriteString(w, `{"nodes":[{"id":1,"type":"shadowsocks","name":"kept"},{"id":2,"type":"shadowsocks","name":"marker"}]}`)
			case 2:
				serveTestMachineInventory(w, r)
			case 3:
				close(staleRead)
				if waitInventoryReply(r, releaseStale) {
					_, _ = io.WriteString(w, emptyInventory)
				}
			case 4:
				close(refetch)
				if waitInventoryReply(r, releaseRefetch) {
					serveTestMachineInventory(w, r)
				}
			default:
				select {
				case extraRead <- struct{}{}:
				default:
				}
				_, _ = io.WriteString(w, emptyInventory)
			}
		default:
			unexpectedMachineRequest(t, w, r)
		}
	})
	kept, keptCanceled := publishInertInventoryNode(t, o, 1)
	_, ready := publishInertInventoryNode(t, o, 2)
	runInventoryTest(t, o)

	awaitMachine(t, handshake, "startup handshake")
	syncInventory(o)
	awaitMachine(t, ready, "acceptance of a current inventory")
	syncInventory(o)
	awaitMachine(t, staleRead, "the in-flight inventory request")
	for range 32 {
		syncInventory(o)
	}
	select {
	case <-refetch:
		t.Fatal("a hint started a replacement while the inventory request was still in flight")
	case <-time.After(50 * time.Millisecond):
	}
	close(releaseStale)
	awaitMachine(t, refetch, "one request for the accumulated hints")
	assertInventoryNode(t, o, 1, kept)
	select {
	case <-keptCanceled:
		t.Fatal("the stale empty inventory canceled an existing node")
	default:
	}

	// Wait for the follow-up to commit before checking for extra reads. A
	// current explicit empty inventory can still remove the kept node.
	_, committed := publishInertInventoryNode(t, o, 3)
	close(releaseRefetch)
	awaitMachine(t, committed, "acceptance of the replacement inventory")
	select {
	case <-extraRead:
		t.Fatal("the burst of sync.nodes hints caused more than one follow-up read")
	case <-time.After(50 * time.Millisecond):
	}
	assertInventoryNode(t, o, 1, kept)
	syncInventory(o)
	awaitMachine(t, extraRead, "a new hint after acceptance to trigger another read")
	awaitMachine(t, keptCanceled, "the current explicit empty inventory to remove the node")
	o.mu.RLock()
	defer o.mu.RUnlock()
	o.eventsMu.RLock()
	defer o.eventsMu.RUnlock()
	if len(o.nodes) != 0 || len(o.mailboxes) != 0 || len(o.statuses) != 0 {
		t.Fatal("a current explicit empty inventory left node slots installed")
	}
}
