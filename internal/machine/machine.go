// Package machine implements the machine-mode orchestrator that dynamically
// discovers nodes from the panel's machine API and manages their lifecycles.
package machine

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"net/url"
	"os"
	"path/filepath"
	"strings"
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

const defaultNodeStopTimeout = 15 * time.Second

// maxConcurrentAgentOpDispatches bounds in-flight agent.op dispatch goroutines
// for the whole process. It is intentionally above AgentOps' non-maintenance
// slot count (4) so admitted operations still reach HandleOp's own per-action
// checks, while a burst cannot create an unbounded number of goroutines.
const maxConcurrentAgentOpDispatches = 16

const (
	defaultMachineInterval    = time.Minute
	maxMachineIntervalSeconds = 86400
)

// nodeHandle tracks a running node service.
type nodeHandle struct {
	cancel  context.CancelFunc
	done    chan struct{}
	mailbox *controlplane.NodeMailbox
	// svc is the running node service. It is set before the handle is
	// published and never replaced, so route_test can read the applied
	// NodeSpec/kernel config without copying service state.
	svc *service.Service
	// status is registered by the service after preparing its initial snapshot
	// and is guarded by eventsMu along with the mux slot it owns.
	status chan<- controlplane.StatusChange
}

type machinePanelClient interface {
	GetMachineNodesContext(context.Context) (*panel.MachineNodesResponse, error)
	HandshakeContext(context.Context) (*panel.HandshakeResponse, error)
	ForNode(int) *panel.Client
	ReportMachineStatusContext(context.Context, float64, [2]uint64, [2]uint64, [2]uint64, float64, float64, string) error
}

// Orchestrator manages all nodes bound to a panel machine. It:
//   - discovers nodes via POST /machine/nodes
//   - starts / stops Service instances as nodes are added / removed
//   - maintains a shared WS connection that demuxes events by node_id
//   - reports machine-level load via POST /machine/status
type Orchestrator struct {
	cfg    *config.Config
	client machinePanelClient // machine-level client (no node_id)

	// mu guards shutdown, inventory revision, node lifecycles and WS publication.
	// Acquire it before eventsMu when both locks are needed.
	mu       sync.RWMutex
	stopping bool
	nodes    map[int]*nodeHandle // node_id → handle
	retiring map[*nodeHandle]int // detached handles awaiting service exit → node_id

	inventoryRevision uint64
	inventoryWake     chan struct{} // coalesces sync.nodes wakeups to Run

	// Shared WS session (nil client when WS is disabled), guarded by mu.
	ws               *panel.WSClient
	wsCancel         context.CancelFunc
	wsDone           chan struct{}
	agentOps         *AgentOps
	wsDownSince      time.Time     // zero while connected; set when the session drops
	wsReconnectAfter time.Duration // re-handshake threshold while WS stays down

	// upgradeAckMu serialises the pending-upgrade receipt. The status callback
	// sends it asynchronously so WS setup never waits on the 2s ack timeout
	// before the writer loop starts; the mutex keeps duplicate status events
	// from reading/clearing the same marker twice.
	upgradeAckMu sync.Mutex

	// dispatchSlots bounds in-flight agent.op goroutines created by
	// onWSEvent. It is initialized once by New and never replaced.
	dispatchSlots chan struct{}

	// Per-node mailbox keyed by node_id. Shared WS events are aggregated here
	// and each node service drains the latest state when ready.
	eventsMu  sync.RWMutex
	mailboxes map[int]*controlplane.NodeMailbox
	statuses  map[int]chan<- controlplane.StatusChange

	// Machine cadence is updated by Run under mu.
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
	o := &Orchestrator{
		cfg:           cfg,
		pullInterval:  defaultMachineInterval,
		pushInterval:  defaultMachineInterval,
		dispatchSlots: make(chan struct{}, maxConcurrentAgentOpDispatches),
	}
	panelCfg := panel.ClientConfig{
		URL:       cfg.Panel.URL,
		Token:     o.machineToken(),
		MachineID: o.machineID(),
	}
	o.client = panel.NewClient(panelCfg)
	o.nodes = make(map[int]*nodeHandle)
	o.retiring = make(map[*nodeHandle]int)
	o.inventoryWake = make(chan struct{}, 1)
	o.mailboxes = make(map[int]*controlplane.NodeMailbox)
	o.statuses = make(map[int]chan<- controlplane.StatusChange)
	o.nodeStopTimeout = defaultNodeStopTimeout
	o.wsReconnectAfter = 5 * time.Minute
	return o
}

// Run is the main loop. It blocks until ctx is cancelled.
func (o *Orchestrator) Run(ctx context.Context) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	// Run owns inventory reads and commits for startup and both refresh triggers.
	base, err := o.refreshInventory(ctx, true)
	if base == nil {
		// Startup can publish WS while the first inventory is still pending.
		if o.getWS() != nil {
			o.stopAll()
		}
		return err
	}
	defer o.stopAll()

	o.mu.Lock()
	if o.stopping || ctx.Err() != nil {
		o.mu.Unlock()
		return nil
	}
	o.applyIntervals(*base)
	discoveryTicker := time.NewTicker(o.pullInterval)
	statusTicker := time.NewTicker(o.pushInterval)
	o.mu.Unlock()
	defer discoveryTicker.Stop()
	defer statusTicker.Stop()

	refresh := func() {
		base, _ := o.refreshInventory(ctx, false)
		if base == nil {
			return
		}
		// Reconciliation may have waited for node shutdown. Serialize cadence
		// changes with stopAll, using the revision already accepted for the nodes.
		o.mu.Lock()
		defer o.mu.Unlock()
		if o.stopping || ctx.Err() != nil {
			return
		}
		previousPull, previousPush := o.pullInterval, o.pushInterval
		o.applyIntervals(*base)
		if o.pullInterval != previousPull {
			discoveryTicker.Reset(o.pullInterval)
		}
		if o.pushInterval != previousPush {
			statusTicker.Reset(o.pushInterval)
		}
	}

	for {
		select {
		case <-ctx.Done():
			return nil

		case <-discoveryTicker.C:
			// A transient handshake failure at startup must not pin the
			// machine to REST-only forever: retry WS setup periodically.
			o.resetStaleWS(ctx)
			if o.getWS() == nil {
				o.tryStartWS(ctx)
			}
			refresh()

		case <-o.inventoryWake:
			refresh()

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

// canPublishNode reports whether startNode may still build a service. It
// mirrors publishNode's guards so a node discovered while the orchestrator is
// stopping does not even create its per-node panel client; publishNode still
// performs the authoritative check after the service exists.
func (o *Orchestrator) canPublishNode(ctx context.Context, nodeID int) bool {
	o.mu.RLock()
	defer o.mu.RUnlock()
	return !o.stopping && ctx.Err() == nil && o.nodes[nodeID] == nil
}

func (o *Orchestrator) startNode(ctx context.Context, mn panel.MachineNode) {
	nodeCtx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	mb := controlplane.NewNodeMailbox()
	h := &nodeHandle{cancel: cancel, done: done, mailbox: mb}

	nodeCfg, err := o.cfg.ExpandMachineNode(mn.ID)
	if err != nil {
		nlog.Core().Error("machine: prepare node config dir failed",
			"node_id", mn.ID, "error", err)
		cancel()
		return
	}
	if !o.canPublishNode(nodeCtx, mn.ID) {
		cancel()
		return
	}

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
	h.svc = service.NewWithControlPlane(nodeCfg, cp)

	// Publish only after the service exists so a route_test for a freshly
	// discovered node either sees the complete handle or reports unknown node.
	if !o.publishNode(nodeCtx, mn.ID, h) {
		cancel()
		return
	}

	nlog.Core().Info(fmt.Sprintf("machine: starting node %d (%s/%s)",
		mn.ID, mn.Type, mn.Name))

	go func() {
		defer func() {
			o.unregisterNode(nodeID, h)
			close(done)
			o.mu.Lock()
			delete(o.retiring, h)
			o.mu.Unlock()
		}()
		defer cancel() // release nodeCtx even when the service exits on its own
		if nodeCtx.Err() != nil {
			return
		}
		if err := h.svc.Run(nodeCtx); err != nil {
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
	if removed {
		o.retiring[h] = nodeID
	}
	o.mu.Unlock()
	if !removed {
		return
	}

	nlog.Core().Info(fmt.Sprintf("machine: stopping node %d", nodeID))
	h.cancel()

	timeout := o.nodeStopTimeout
	if timeout <= 0 {
		timeout = defaultNodeStopTimeout
	}
	select {
	case <-h.done:
	case <-ctx.Done(): // stopAll owns the remaining wait on shutdown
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
	stopNodes(handles, nil)
}

func stopNodes(handles map[int]*nodeHandle, retiring map[*nodeHandle]int) {
	// Cancel all still-published nodes first so their shutdowns overlap.
	// stopNode owns cancellation of the detached handles.
	for id, h := range handles {
		nlog.Core().Info(fmt.Sprintf("machine: stopping node %d", id))
		h.cancel()
	}
	// Published and retiring handles share one overall wait deadline.
	timer := time.NewTimer(defaultNodeStopTimeout)
	defer timer.Stop()
	wait := func(id int, h *nodeHandle) bool {
		select {
		case <-h.done:
			return true
		case <-timer.C:
			nlog.Core().Warn(fmt.Sprintf("machine: node %d did not stop within %s, abandoning wait", id, defaultNodeStopTimeout))
			return false
		}
	}
	for id, h := range handles {
		if !wait(id, h) {
			return
		}
	}
	for h, id := range retiring {
		if !wait(id, h) {
			return
		}
	}
}

func (o *Orchestrator) stopAll() {
	// Freeze publications before taking the snapshot of resources to stop.
	o.mu.Lock()
	o.stopping = true
	handles := maps.Clone(o.nodes)
	retiring := maps.Clone(o.retiring)
	wsCancel, wsDone := o.wsCancel, o.wsDone
	o.mu.Unlock()

	stopNodes(handles, retiring)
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
		o.version,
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

func validateWSURL(panelURL, wsURL string) error {
	parsed, err := url.Parse(wsURL)
	if err != nil {
		return fmt.Errorf("invalid ws_url: %w", err)
	}
	scheme := strings.ToLower(parsed.Scheme)
	if parsed.Host == "" {
		return fmt.Errorf("ws_url has no host")
	}
	if scheme != "ws" && scheme != "wss" {
		return fmt.Errorf("ws_url scheme %q is not ws/wss", parsed.Scheme)
	}
	if strings.HasPrefix(strings.ToLower(strings.TrimSpace(panelURL)), "https://") && scheme != "wss" {
		return fmt.Errorf("panel.url is https but ws_url scheme is %q", parsed.Scheme)
	}
	return nil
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
	if err := validateWSURL(o.cfg.Panel.URL, hs.WebSocket.WSURL); err != nil {
		nlog.Core().Warn("machine: refusing insecure ws url, REST only", "error", err)
		return
	}

	wsCfg := panel.WSClientConfig{
		HandshakeTimeout: time.Duration(o.cfg.WS.HandshakeTimeout) * time.Second,
		BackoffInitial:   time.Duration(o.cfg.WS.BackoffInitial) * time.Second,
		BackoffMax:       time.Duration(o.cfg.WS.BackoffMax) * time.Second,
		MachineID:        o.machineID(),
	}

	ws := panel.NewWSClient(
		hs.WebSocket.WSURL,
		o.machineToken(),
		wsCfg,
		o.onWSEvent,
		o.onWSStatus,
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
	ops.routeTest = o.routeTestForNode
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
	o.wsDownSince = time.Now()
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
// sync.nodes queues an inventory refresh for Run.
func (o *Orchestrator) onWSEvent(event panel.WSEvent) {
	// Machine-level agent operations (not per-node). agent.upgrade is the
	// legacy alias mapped onto the unified "upgrade" action by the WS layer.
	switch event.Type {
	case panel.WSEventAgentOp, panel.WSEventAgentUpgrade:
		o.mu.RLock()
		ops := o.agentOps
		o.mu.RUnlock()
		if ops == nil {
			return
		}
		req := AgentOpRequest{
			RequestID: event.AgentRequestID,
			Action:    event.AgentAction,
			Params:    event.AgentParams,
		}
		// Take a process-level dispatch slot before deriving the goroutine.
		// When saturated, reject synchronously: no goroutine is created and
		// the panel gets an immediate failed receipt. HandleOp keeps its own
		// 4-slot / maintenance-lock checks for admitted work.
		select {
		case o.dispatchSlots <- struct{}{}:
			go func() {
				defer func() { <-o.dispatchSlots }()
				ops.HandleOp(req)
			}()
		default:
			ops.sendAck(panel.AgentAck{
				RequestID: req.RequestID,
				Action:    req.Action,
				Status:    "failed",
				Message:   "too many concurrent operations",
			})
		}
		return
	}

	// sync.nodes is a machine-level event, not per-node
	if event.Type == panel.WSEventSyncNodes {
		o.notifyInventory()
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

// reportPendingUpgrade sends the terminal ack for a binary replacement once
// the restarted process has a live WS session. AgentOps.ConfirmPendingUpgrade
// serialises the marker read/cache/send/clear sequence with HandleOp so the
// same request cannot race a second upgrade, and keeps the marker when the WS
// send fails so a later connection can retry. A version mismatch leaves the
// marker for manual inspection and returns silently.
func (o *Orchestrator) reportPendingUpgrade() {
	o.upgradeAckMu.Lock()
	defer o.upgradeAckMu.Unlock()

	o.mu.Lock()
	ops, ws := o.agentOps, o.ws
	o.mu.Unlock()
	if ops == nil || ws == nil {
		return
	}
	ops.ConfirmPendingUpgrade(o.version, func(ack panel.AgentAck) bool {
		return ws.SendAgentAck(ack, 2*time.Second)
	})
}

// onWSStatus broadcasts WS connectivity changes to all registered nodes.
// resetStaleWS drops a WS session that has stayed disconnected long enough
// that its original handshake URL may be stale (panel domain/port moved).
// WSClient.Run only reconnects the URL from the first handshake; without this,
// a moved panel leaves the node REST-only until the process restarts.
func (o *Orchestrator) resetStaleWS(ctx context.Context) {
	o.mu.Lock()
	ws, since := o.ws, o.wsDownSince
	if ws == nil || since.IsZero() || o.wsReconnectAfter <= 0 || time.Since(since) < o.wsReconnectAfter {
		o.mu.Unlock()
		return
	}
	cancel, done := o.wsCancel, o.wsDone
	o.ws, o.wsCancel, o.wsDone, o.agentOps = nil, nil, nil, nil
	o.wsDownSince = time.Time{}
	o.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	if done != nil {
		select {
		case <-done:
		case <-time.After(2 * time.Second):
		}
	}
	nlog.Core().Warn("machine: ws stayed disconnected; re-handshaking for a fresh url")
}

func (o *Orchestrator) onWSStatus(status panel.WSStatusChange) {
	o.mu.Lock()
	if status.Connected {
		o.wsDownSince = time.Time{}
	} else if o.wsDownSince.IsZero() {
		o.wsDownSince = time.Now()
	}
	o.mu.Unlock()
	if status.Connected {
		// Do not block WS setup: this callback runs before the writer loop is
		// started, and SendAgentAck waits up to 2s for that loop. The receipt
		// is best-effort and will be sent as soon as the session is writable.
		go o.reportPendingUpgrade()
	}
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

// applyIntervals requires mu to be held by Run.
func (o *Orchestrator) applyIntervals(bc panel.MachineBaseConfig) {
	if bc.HasPullInterval {
		o.pullInterval = machineInterval(bc.PullInterval, 30)
	}
	if bc.HasPushInterval {
		o.pushInterval = machineInterval(bc.PushInterval, 10)
	}
}

func machineInterval(seconds, minimum int) time.Duration {
	if seconds < minimum {
		return defaultMachineInterval
	}
	return time.Duration(min(seconds, maxMachineIntervalSeconds)) * time.Second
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
