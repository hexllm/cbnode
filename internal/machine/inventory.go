package machine

import (
	"context"
	"fmt"
	"maps"

	"github.com/hexllm/cbnode/internal/nlog"
	"github.com/hexllm/cbnode/internal/panel"
)

// notifyInventory records a hint and wakes Run without starting another read.
func (o *Orchestrator) notifyInventory() {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.stopping {
		return
	}
	o.inventoryRevision++
	select {
	case o.inventoryWake <- struct{}{}:
	default:
	}
}

func (o *Orchestrator) beginInventory(ctx context.Context) (uint64, bool) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.stopping || ctx.Err() != nil {
		return 0, false
	}
	// Consume hints covered by this read under the same lock used to record
	// them. Hints arriving after the capture leave a wakeup for the next read.
	select {
	case <-o.inventoryWake:
	default:
	}
	return o.inventoryRevision, true
}

// inventoryCurrentLocked requires mu to be held for reading or writing.
func (o *Orchestrator) inventoryCurrentLocked(ctx context.Context, revision uint64) bool {
	return !o.stopping && ctx.Err() == nil && o.inventoryRevision == revision
}

func (o *Orchestrator) fetchMachineNodes(ctx context.Context) (*panel.MachineNodesResponse, error) {
	requestCtx, cancel := context.WithTimeout(ctx, machineRequestTimeout)
	defer cancel()
	return o.client.GetMachineNodesContext(requestCtx)
}

// refreshInventory returns the accepted base config to Run after reconciling
// nodes. At startup, retry a superseded result before starting the tickers.
// In steady state, leave the wakeup for Run.
func (o *Orchestrator) refreshInventory(ctx context.Context, initial bool) (*panel.MachineBaseConfig, error) {
	handshakePending := initial
	for {
		revision, active := o.beginInventory(ctx)
		if !active {
			return nil, nil
		}
		resp, err := o.fetchMachineNodes(ctx)

		o.mu.RLock()
		if handshakePending && err == nil && o.inventoryCurrentLocked(ctx, revision) {
			o.mu.RUnlock()
			// Open the shared WS before attaching the first nodes. A hint during
			// the handshake supersedes even an otherwise valid startup reply.
			o.tryStartWS(ctx)
			handshakePending = false
			o.mu.RLock()
		}
		if !o.inventoryCurrentLocked(ctx, revision) {
			o.mu.RUnlock()
			if initial {
				continue
			}
			return nil, nil
		}
		if err != nil {
			o.mu.RUnlock()
			if initial {
				return nil, fmt.Errorf("initial node discovery: %w", err)
			}
			nlog.Core().Warn("machine node discovery failed", "error", err)
			return nil, nil
		}
		// Accept the revision and snapshot its reconciliation base under one
		// lock. New hints queue another read, even while nodes are stopping.
		previous := maps.Clone(o.nodes)
		o.mu.RUnlock()

		if initial {
			nlog.Core().Info(fmt.Sprintf("machine %d: discovered %d nodes",
				o.machineID(), len(resp.Nodes)))
		}
		o.applyInventory(ctx, previous, resp.Nodes)
		return &resp.BaseConfig, nil
	}
}

func (o *Orchestrator) applyInventory(ctx context.Context, previous map[int]*nodeHandle, nodes []panel.MachineNode) {
	wanted := make(map[int]struct{}, len(nodes))
	for _, n := range nodes {
		wanted[n.ID] = struct{}{}
	}
	for id, h := range previous {
		if ctx.Err() != nil {
			return
		}
		if _, ok := wanted[id]; !ok {
			o.stopNode(ctx, id, h)
		}
	}
	for _, n := range nodes {
		if ctx.Err() != nil {
			return
		}
		o.startNode(ctx, n) // no-op if already running
	}
}
