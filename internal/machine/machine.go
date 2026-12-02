// Package machine implements the machine-mode orchestrator that dynamically
// discovers nodes from the panel's machine API and manages their lifecycles.
package machine

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/hexllm/cbnode/internal/config"
	"github.com/hexllm/cbnode/internal/controlplane"
	"github.com/hexllm/cbnode/internal/monitor"
	"github.com/hexllm/cbnode/internal/nlog"
	"github.com/hexllm/cbnode/internal/panel"
	"github.com/hexllm/cbnode/internal/service"
)

// Bound each machine HTTP request below the outer 15s shutdown budget.
const machineRequestTimeout = 10 * time.Second

// nodeHandle tracks a running node service.
type nodeHandle struct {
	cancel  context.CancelFunc
	done    chan struct{}
	mailbox *controlplane.NodeMailbox
	// status is registered by the service after preparing its initial snapshot
	// and is guarded by eventsMu along with the mux slot it owns.
	status chan<- controlplane.StatusChange
}

// Orchestrator manages all nodes bound to a panel machine. It:
//   - discovers nodes via POST /machine/nodes
//   - starts / stops Service instances as nodes are added / removed
//   - maintains a shared WS connection that demuxes events by node_id
//   - reports machine-level load via POST /machine/status
type Orchestrator struct {
	cfg    *config.Config
	client *panel.Client // machine-level client (no node_id)

	// mu guards shutdown and node/WS publication. Acquire it before eventsMu
	// when both locks are needed.
	mu       sync.RWMutex
	stopping bool
	nodes    map[int]*nodeHandle // node_id → handle

	// Shared WS session (nil client when WS is disabled), guarded by mu.
	ws       *panel.WSClient
	wsCancel context.CancelFunc
	wsDone   chan struct{}
	agentOps *AgentOps

	// rediscoverMu serializes node discovery so a sync.nodes-triggered
	// rediscover can never race the periodic ticker and stop a node that the
	// other pass just started.
	rediscoverMu sync.Mutex

	// Per-node mailbox keyed by node_id. Shared WS events are aggregated here
	// and each node service drains the latest state when ready.
	eventsMu  sync.RWMutex
	mailboxes map[int]*controlplane.NodeMailbox
	statuses  map[int]chan<- controlplane.StatusChange

	// runCtx is stored from Run() so that onWSEvent can trigger rediscover
	// for sync.nodes events without blocking the main loop.
	runCtx    context.Context
	runCancel context.CancelFunc

	pullInterval time.Duration
	pushInterval time.Duration

	// nodeStopTimeout bounds how long stopNode waits for a service to exit.
	// Defaults to 15s; tests may shorten it.
	nodeStopTimeout time.Duration

	// version is the running binary version (reported in agent.ack).
	version string
}

// SetVersion records the running binary version for agent.ack receipts.
func (o *Orchestrator) SetVersion(v string) { o.version = v }

// machineID returns the configured machine ID (0 when Machine is unset).
func (o *Orchestrator) machineID() int {
	if o.cfg.Machine == nil {
		return 0
	}
	return o.cfg.Machine.MachineID
}

// machineToken returns the configured machine token.
func (o *Orchestrator) machineToken() string {
	if o.cfg.Machine == nil {
		return ""
	}
	return o.cfg.Machine.Token
}

// New creates a machine orchestrator from the given config.
func New(cfg *config.Config) *Orchestrator {
	o := &Orchestrator{cfg: cfg}
	panelCfg := panel.ClientConfig{
		URL:       cfg.Panel.URL,
		Token:     o.machineToken(),
		MachineID: o.machineID(),
	}
	o.client = panel.NewClient(panelCfg)
	o.nodes = make(map[int]*nodeHandle)
	o.mailboxes = make(map[int]*controlplane.NodeMailbox)
	o.statuses = make(map[int]chan<- controlplane.StatusChange)
	o.nodeStopTimeout = 15 * time.Second
	return o
}

// Run is the main loop. It blocks until ctx is cancelled.
func (o *Orchestrator) Run(ctx context.Context) error {
	o.runCtx, o.runCancel = context.WithCancel(ctx)
	defer o.runCancel()
	ctx = o.runCtx
	nodesResp, err := o.fetchMachineNodes(ctx)
	if ctx.Err() != nil {
		return nil
	}
	if err != nil {
		return fmt.Errorf("initial node discovery: %w", err)
	}

	o.applyIntervals(nodesResp.BaseConfig)
	nlog.Core().Info(fmt.Sprintf("machine %d: discovered %d nodes",
		o.machineID(), len(nodesResp.Nodes)))

	// Start machine-level WS as early as possible so sync.nodes can reach an
	// empty machine before the first node is attached.
	o.tryStartWS(ctx)
	if ctx.Err() != nil {
		// WS may have been published just before cancellation.
		o.stopAll()
		return nil
	}

	// Start initial nodes.
	for _, n := range nodesResp.Nodes {
		if ctx.Err() != nil {
			break
		}
		o.startNode(ctx, n)
	}

	discoveryTicker := time.NewTicker(o.pullInterval)
	statusTicker := time.NewTicker(o.pushInterval)
	defer discoveryTicker.Stop()
	defer statusTicker.Stop()

	for {
		select {
		case <-ctx.Done():
			o.stopAll()
			return nil

		case <-discoveryTicker.C:
			// A transient handshake failure at startup must not pin the
			// machine to REST-only forever: retry WS setup periodically.
			if o.getWS() == nil {
				o.tryStartWS(ctx)
			}
			o.rediscover(ctx)

		case <-statusTicker.C:
			if ctx.Err() == nil {
				o.reportMachineStatus(ctx, monitor.Collect())
			}
		}
	}
}

// ─── Node lifecycle ──────────────────────────────────────────────────────

// publishNode installs the handle and opens its mailbox to WS before the
// service starts its initial REST request.
func (o *Orchestrator) publishNode(ctx context.Context, nodeID int, h *nodeHandle) bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.eventsMu.Lock()
	defer o.eventsMu.Unlock()

	if o.stopping || ctx.Err() != nil || o.nodes[nodeID] != nil {
		return false
	}
	o.nodes[nodeID] = h
	o.mailboxes[nodeID] = h.mailbox
	return true
}

func (o *Orchestrator) startNode(ctx context.Context, mn panel.MachineNode) {
	nodeCtx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	mb := controlplane.NewNodeMailbox()
	h := &nodeHandle{cancel: cancel, done: done, mailbox: mb}
	if !o.publishNode(nodeCtx, mn.ID, h) {
		cancel()
		return
	}

	nodeCfg := o.cfg.ExpandMachineNode(mn.ID)

	perNodeClient := o.client.ForNode(mn.ID)

	// Always attach a push adapter, even when WS is not connected yet. The
	// adapter resolves the shared client dynamically so nodes started before
	// tryStartWS succeeds begin receiving WS events as soon as it connects.
	push := &machineNodePush{
		nodeID: mn.ID,
		getWS:  o.getWS,
	}

	// Initial registers the status channel after preparing the REST snapshot.
	nodeID := mn.ID
	registerStatus := func(st chan<- controlplane.StatusChange) {
		o.registerStatus(nodeCtx, nodeID, h, st)
	}

	cp := controlplane.NewMachinePanelControlPlane(perNodeClient, nodeCfg.Kernel, push, mb, registerStatus)
	svc := service.NewWithControlPlane(nodeCfg, cp)

	nlog.Core().Info(fmt.Sprintf("machine: starting node %d (%s/%s)",
		mn.ID, mn.Type, mn.Name))

	go func() {
		defer close(done)
		defer o.unregisterNode(nodeID, h)
		defer cancel() // release nodeCtx even when the service exits on its own
		if nodeCtx.Err() != nil {
			return
		}
		if err := svc.Run(nodeCtx); err != nil {
			nlog.Core().Error("machine node exited with error",
				"node_id", mn.ID, "error", err)
		}
	}()
}

func (o *Orchestrator) stopNode(ctx context.Context, nodeID int, h *nodeHandle) {
	o.mu.Lock()
	o.eventsMu.Lock()
	removed := !o.stopping && ctx.Err() == nil && o.detachNodeLocked(nodeID, h)
	o.eventsMu.Unlock()
	o.mu.Unlock()
	if !removed {
		return
	}

	nlog.Core().Info(fmt.Sprintf("machine: stopping node %d", nodeID))
	h.cancel()

	timeout := o.nodeStopTimeout
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	select {
	case <-h.done:
	case <-time.After(timeout):
		nlog.Core().Warn(fmt.Sprintf("machine: node %d did not stop within %s, abandoning wait", nodeID, timeout))
	}
}

// stopNodesOnly cancels every node service and waits for them to exit, but
// keeps the shared WS connection alive. Agent ops (uninstall/reboot) use it so
// terminal agent.ack receipts can still be flushed before requestExit tears
// the WS down.
func (o *Orchestrator) stopNodesOnly() {
	o.mu.RLock()
	handles := maps.Clone(o.nodes)
	o.mu.RUnlock()
	stopNodes(handles)
}

func stopNodes(handles map[int]*nodeHandle) {
	// Cancel all nodes first so their shutdowns overlap instead of running
	// serially (N nodes must not cost N × kernel-stop timeout).
	for id, h := range handles {
		nlog.Core().Info(fmt.Sprintf("machine: stopping node %d", id))
		h.cancel()
	}
	// Wait with a single overall deadline so one stuck node cannot block the
	// whole shutdown forever.
	timeout := time.NewTimer(15 * time.Second)
	defer timeout.Stop()
	for id, h := range handles {
		select {
		case <-h.done:
		case <-timeout.C:
			nlog.Core().Warn(fmt.Sprintf("machine: node %d did not stop within 15s, abandoning wait", id))
			return
		}
	}
}

func (o *Orchestrator) stopAll() {
	// Freeze publications before taking the snapshot of resources to stop.
	o.mu.Lock()
	o.stopping = true
	handles := maps.Clone(o.nodes)
	wsCancel, wsDone := o.wsCancel, o.wsDone
	o.mu.Unlock()

	stopNodes(handles)
	if wsCancel != nil {
		wsCancel()
	}
	// Wait for the WS run goroutine to actually exit (bounded) so a config
	// reload cannot briefly run the old and new machine WS connections at the
	// same time.
	if wsDone != nil {
		select {
		case <-wsDone:
		case <-time.After(3 * time.Second):
			nlog.Core().Warn("machine: ws client did not exit within 3s")
		}
	}
}

// ─── Node discovery ──────────────────────────────────────────────────────

func (o *Orchestrator) fetchMachineNodes(ctx context.Context) (*panel.MachineNodesResponse, error) {
	requestCtx, cancel := context.WithTimeout(ctx, machineRequestTimeout)
	defer cancel()
	return o.client.GetMachineNodesContext(requestCtx)
}

func (o *Orchestrator) rediscover(ctx context.Context) {
	// Serialize with the sync.nodes-triggered pass; the node list is fetched
	// under the lock so a queued pass always sees the latest state.
	o.rediscoverMu.Lock()
	defer o.rediscoverMu.Unlock()

	if ctx.Err() != nil {
		return
	}
	nodesResp, err := o.fetchMachineNodes(ctx)
	if ctx.Err() != nil {
		return
	}
	if err != nil {
		nlog.Core().Warn("machine node discovery failed", "error", err)
		return
	}

	wanted := make(map[int]panel.MachineNode, len(nodesResp.Nodes))
	for _, n := range nodesResp.Nodes {
		wanted[n.ID] = n
	}

	type removal struct {
		id int
		h  *nodeHandle
	}
	o.mu.Lock()
	var toRemove []removal
	for id, h := range o.nodes {
		if _, ok := wanted[id]; !ok {
			toRemove = append(toRemove, removal{id, h})
		}
	}
	o.mu.Unlock()

	for _, node := range toRemove {
		if ctx.Err() != nil {
			return
		}
		o.stopNode(ctx, node.id, node.h)
	}

	for _, n := range nodesResp.Nodes {
		if ctx.Err() != nil {
			return
		}
		o.startNode(ctx, n) // no-op if already running
	}
}

// ─── Machine status reporting ────────────────────────────────────────────

func (o *Orchestrator) reportMachineStatus(ctx context.Context, s monitor.Status) {
	requestCtx, cancel := context.WithTimeout(ctx, machineRequestTimeout)
	defer cancel()

	if err := o.client.ReportMachineStatusContext(
		requestCtx,
		s.CPU,
		[2]uint64{s.MemTotal, s.MemUsed},
		[2]uint64{s.SwapTotal, s.SwapUsed},
		[2]uint64{s.DiskTotal, s.DiskUsed},
		s.NetInSpeed, s.NetOutSpeed,
	); err != nil && ctx.Err() == nil {
		nlog.Core().Warn("machine status report failed", "error", err)
	}
}

// ─── WS mux ─────────────────────────────────────────────────────────────

// getWS returns the current shared WS client under the orchestrator lock.
func (o *Orchestrator) getWS() *panel.WSClient {
	o.mu.RLock()
	defer o.mu.RUnlock()
	return o.ws
}

func (o *Orchestrator) tryStartWS(ctx context.Context) {
	requestCtx, cancel := context.WithTimeout(ctx, machineRequestTimeout)
	hs, err := o.client.HandshakeContext(requestCtx)
	cancel()
	if ctx.Err() != nil {
		return
	}
	if err != nil {
		nlog.Core().Warn("machine ws handshake failed, REST only", "error", err)
		return
	}
	if !hs.WebSocket.Enabled || hs.WebSocket.WSURL == "" {
		nlog.Core().Info("machine: ws disabled by panel, REST only")
		return
	}

	wsCfg := panel.WSClientConfig{
		StatusInterval:   time.Duration(o.cfg.WS.StatusInterval) * time.Second,
		HandshakeTimeout: time.Duration(o.cfg.WS.HandshakeTimeout) * time.Second,
		BackoffInitial:   time.Duration(o.cfg.WS.BackoffInitial) * time.Second,
		BackoffMax:       time.Duration(o.cfg.WS.BackoffMax) * time.Second,
		MachineID:        o.machineID(),
	}

	ws := panel.NewWSClient(
		hs.WebSocket.WSURL,
		o.machineToken(),
		0, // no single node_id
		wsCfg,
		o.onWSEvent,
		o.onWSStatus,
		nil, // per-node status is sent via machineNodePush
	)
	// Prepare the callbacks before publishing the session: the first frame
	// may dispatch an agent op. The exit trigger drains the nodes and WS
	// before exiting so the supervisor can relaunch the process.
	ops := NewAgentOps(ws, o.version)
	ops.requestExit = func(code int) {
		nlog.Core().Info("agent: graceful shutdown before exit", "code", code)
		o.stopAll()
		os.Exit(code)
	}
	// Stop nodes WITHOUT tearing down the shared WS: uninstall/reboot must
	// still be able to flush their terminal agent.ack before requestExit.
	ops.stopNodes = o.stopNodesOnly
	ops.certDirs = func() []string {
		dirs := []string{o.cfg.Cert.CertDir}
		if matches, err := filepath.Glob(filepath.Join(o.cfg.Kernel.ConfigDir, "node-*", "certs")); err == nil {
			dirs = append(dirs, matches...)
		}
		return dirs
	}

	wsCtx, wsCancel := context.WithCancel(ctx)
	wsDone := make(chan struct{})
	o.mu.Lock()
	if o.stopping || ctx.Err() != nil || o.ws != nil {
		o.mu.Unlock()
		wsCancel()
		return
	}
	o.ws, o.wsCancel, o.wsDone, o.agentOps = ws, wsCancel, wsDone, ops
	o.mu.Unlock()

	go func() {
		defer close(wsDone)
		defer wsCancel()
		if wsCtx.Err() == nil {
			ws.Run(wsCtx)
		}
	}()

	nlog.Core().Info("machine: ws mux started")
}

// onWSEvent routes a WS event to the correct node's channel.
// sync.nodes is a machine-level event that triggers immediate rediscovery.
func (o *Orchestrator) onWSEvent(event panel.WSEvent) {
	// Machine-level agent operations (not per-node). agent.upgrade is the
	// legacy alias mapped onto the unified "upgrade" action by the WS layer.
	switch event.Type {
	case panel.WSEventAgentOp, panel.WSEventAgentUpgrade:
		o.mu.RLock()
		ops := o.agentOps
		o.mu.RUnlock()
		if ops != nil {
			go ops.HandleOp(AgentOpRequest{
				RequestID: event.AgentRequestID,
				Action:    event.AgentAction,
				Params:    event.AgentParams,
			})
		}
		return
	}

	// sync.nodes is a machine-level event, not per-node
	if event.Type == panel.WSEventSyncNodes {
		nlog.Core().Info("machine received sync.nodes, triggering immediate rediscovery")
		go o.rediscover(o.runCtx)
		return
	}

	nodeID := event.NodeID
	if nodeID == 0 {
		nlog.Core().Debug("machine ws event missing node_id, dropping", "type", event.Type)
		return
	}

	translated, err := controlplane.TranslateWSEvent(event, o.cfg.Kernel)
	if err != nil {
		nlog.Core().Warn("machine ws event translation failed",
			"type", event.Type, "node_id", nodeID, "error", err)
		return
	}

	o.eventsMu.RLock()
	mailbox, ok := o.mailboxes[nodeID]
	o.eventsMu.RUnlock()
	if !ok {
		nlog.Core().Debug("machine ws event for unknown node", "node_id", nodeID, "type", event.Type)
		return
	}
	mailbox.Apply(translated)
}

// onWSStatus broadcasts WS connectivity changes to all registered nodes.
func (o *Orchestrator) onWSStatus(status panel.WSStatusChange) {
	change := controlplane.StatusChange{Connected: status.Connected}
	o.eventsMu.RLock()
	defer o.eventsMu.RUnlock()
	for _, ch := range o.statuses {
		select {
		case ch <- change:
		default:
		}
	}
}

func (o *Orchestrator) registerStatus(nodeCtx context.Context, nodeID int, h *nodeHandle, st chan<- controlplane.StatusChange) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.eventsMu.Lock()
	defer o.eventsMu.Unlock()

	mb := o.mailboxes[nodeID]
	if o.stopping || nodeCtx.Err() != nil || h == nil || o.nodes[nodeID] != h || mb == nil || mb != h.mailbox {
		return
	}
	h.status = st
	o.statuses[nodeID] = st
}

// detachNodeLocked removes only slots still owned by h. The caller holds
// mu and eventsMu, so a replacement cannot be published between removals.
func (o *Orchestrator) detachNodeLocked(nodeID int, h *nodeHandle) bool {
	if h == nil || o.nodes[nodeID] != h {
		return false
	}
	delete(o.nodes, nodeID)
	if o.mailboxes[nodeID] == h.mailbox {
		delete(o.mailboxes, nodeID)
	}
	if o.statuses[nodeID] == h.status {
		delete(o.statuses, nodeID)
	}
	return true
}

// unregisterNode lets discovery restart an exited node when it still owns
// the slot, including when initial setup failed before status registration.
func (o *Orchestrator) unregisterNode(nodeID int, h *nodeHandle) {
	o.mu.Lock()
	o.eventsMu.Lock()
	o.detachNodeLocked(nodeID, h)
	o.eventsMu.Unlock()
	o.mu.Unlock()
}

func (o *Orchestrator) applyIntervals(bc panel.MachineBaseConfig) {
	o.pullInterval = time.Duration(bc.PullInterval) * time.Second
	if o.pullInterval < 30*time.Second {
		o.pullInterval = 60 * time.Second
	}
	o.pushInterval = time.Duration(bc.PushInterval) * time.Second
	if o.pushInterval < 10*time.Second {
		o.pushInterval = 60 * time.Second
	}
}

// ─── Virtual PushClient ─────────────────────────────────────────────────

// machineNodePush implements controlplane.PushClient for a single node
// backed by the shared machine WS connection. Events are routed by the
// WS mux directly to the Service's channels; this adapter only provides
// connectivity status and send capabilities.
type machineNodePush struct {
	nodeID int
	// getWS resolves the shared WS client on every call so a node that was
	// started before the WS connection came up starts reporting immediately
	// once tryStartWS succeeds.
	getWS func() *panel.WSClient
}

func (p *machineNodePush) client() *panel.WSClient {
	if p.getWS == nil {
		return nil
	}
	return p.getWS()
}

func (p *machineNodePush) Run(ctx context.Context) {
	// The shared WS mux pushes events into our channels; we just wait.
	<-ctx.Done()
}

func (p *machineNodePush) IsConnected() bool {
	ws := p.client()
	return ws != nil && ws.IsConnected()
}

func (p *machineNodePush) SendDeviceReport(devices map[int][]string) bool {
	ws := p.client()
	if ws == nil {
		return false
	}
	payload := map[string]interface{}{
		"node_id": p.nodeID,
	}
	// Flatten into the standard format with node_id wrapper.
	strDevices := make(map[string][]string, len(devices))
	for uid, ips := range devices {
		strDevices[fmt.Sprintf("%d", uid)] = ips
	}
	payload["devices"] = strDevices
	data, err := json.Marshal(payload)
	if err != nil {
		return false
	}
	return ws.SendRaw(panel.WSEventReportDevices, data)
}
