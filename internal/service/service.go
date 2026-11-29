package service

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/hexllm/cbnode/internal/cert"
	"github.com/hexllm/cbnode/internal/cert/dnsproviders"
	"github.com/hexllm/cbnode/internal/config"
	"github.com/hexllm/cbnode/internal/controlplane"
	"github.com/hexllm/cbnode/internal/kernel"
	"github.com/hexllm/cbnode/internal/kernel/singbox"
	"github.com/hexllm/cbnode/internal/limiter"
	"github.com/hexllm/cbnode/internal/model"
	"github.com/hexllm/cbnode/internal/monitor"
	"github.com/hexllm/cbnode/internal/nlog"
	"github.com/hexllm/cbnode/internal/tracker"
)

type Service struct {
	cfg          *config.Config
	source       controlplane.Source
	sink         controlplane.Sink
	kernel       kernel.Kernel
	tracker      *tracker.Tracker
	limiter      *limiter.Limiter
	speedTracker *limiter.SpeedTracker
	cert         *cert.Manager

	lastConfig *model.NodeSpec
	lastUsers  []model.UserSpec

	// nodeLog is the logger with node context for this service instance.
	nodeLog *nlog.NodeLog

	pushInterval int // seconds
	pullInterval int // seconds

	lastUserHash   string     // hash of user list for change detection
	lastConfigHash string     // hash of full config for change detection
	pullBackoff    apiBackoff // backoff for panel pull failures
	pushBackoff    apiBackoff // backoff for panel push failures

	// pushActive prevents overlapping push/pull goroutines.
	pushActive atomic.Bool
	pullActive atomic.Bool
	// userVersion increments whenever a WS or REST user snapshot is applied.
	// An async REST pull that started before a newer WS user event must not
	// overwrite the fresher state when it completes. Only the service's main
	// goroutine mutates it; the pull goroutine just carries a snapshot value.
	userVersion uint64
	// configVersion is the symmetric guard for config snapshots: every WS
	// sync.config bump invalidates an in-flight REST poll captured earlier.
	configVersion uint64
	// pullResults delivers async pullViaAPI results back to the main goroutine.
	pullResults chan pullResult

	wsClient         controlplane.PushClient        // Push client (nil if push is not enabled)
	wsEvents         chan controlplane.Event        // receives data events from push transport
	wsStatusCh       chan controlplane.StatusChange // receives push connectivity notifications
	wsCancel         context.CancelFunc             // cancels the WS client goroutine
	wsDisconnectAt   time.Time                      // when WS last disconnected (zero if connected)
	wsResyncPending  atomic.Bool
	machineMailbox   *controlplane.NodeMailbox
	machineMailboxCh <-chan struct{}

	// metricsMu: lastUsers, lastConfig, wsClient, wsDisconnectAt (buildMetrics vs main loop).
	metricsMu sync.RWMutex
}

// pullResult carries the outcome of an async pullViaAPI back to the main goroutine.
type pullResult struct {
	config         *model.NodeSpec
	users          []model.UserSpec
	configHash     string
	userHash       string
	certChanged    bool
	startUserVer   uint64
	startConfigVer uint64
}

// apiBackoff implements simple exponential backoff for API failures.
type apiBackoff struct {
	mu            sync.Mutex
	skipRemaining int
}

func (b *apiBackoff) shouldSkip() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.skipRemaining > 0 {
		b.skipRemaining--
		return true
	}
	return false
}

func (b *apiBackoff) onSuccess() {
	b.mu.Lock()
	b.skipRemaining = 0
	b.mu.Unlock()
}

func (b *apiBackoff) onFailure() {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.skipRemaining <= 0 {
		b.skipRemaining = 1
	} else if b.skipRemaining < 8 {
		b.skipRemaining *= 2
	}
}

// NewWithControlPlane creates a Service with an externally-provided
// ControlPlane. Used by the machine orchestrator to inject a
// MachinePanelControlPlane with WS mux routing.
func NewWithControlPlane(cfg *config.Config, cp controlplane.ControlPlane) *Service {
	return newService(cfg, cp)
}

func newService(cfg *config.Config, cp controlplane.ControlPlane) *Service {
	certMgr := cert.NewManager(cfg.Cert)

	// Single-kernel node: always sing-box (legacy kernel.type values are
	// already normalised away by config loading).
	k := singbox.New(cfg.Kernel)

	l := limiter.New()
	st := limiter.NewSpeedTracker(l)

	return &Service{
		cfg:          cfg,
		source:       cp,
		sink:         cp,
		kernel:       k,
		tracker:      tracker.New(),
		limiter:      l,
		speedTracker: st,
		cert:         certMgr,
		wsEvents:     make(chan controlplane.Event, 16),
		wsStatusCh:   make(chan controlplane.StatusChange, 4),
		pullResults:  make(chan pullResult, 1),
	}
}

func (s *Service) Run(ctx context.Context) error {
	// Start cert manager (handles auto-TLS or manual cert verification)
	if err := s.cert.Start(ctx); err != nil {
		return fmt.Errorf("cert manager: %w", err)
	}
	defer s.cert.Stop()

	// Handshake: get WS config + initial data in one call
	if err := s.initialSetup(ctx); err != nil {
		return fmt.Errorf("initial setup: %w", err)
	}
	defer s.kernel.Stop()

	// Set up tickers. Local/bootstrapped intervals are clamped so a zero or
	// negative value can never panic time.NewTicker.
	trackTicker := time.NewTicker(tickerInterval(s.cfg.Node.TrackInterval, 1))
	pushInterval := tickerInterval(s.pushInterval, 5)
	pullInterval := tickerInterval(s.pullInterval, 1)
	reportTicker := time.NewTicker(pushInterval)
	pullTicker := time.NewTicker(pullInterval)
	deviceReportTicker := time.NewTicker(tickerInterval(s.cfg.Node.DeviceReportInterval, 1))

	// WS discovery: when in REST-only mode, periodically re-handshake to check
	// if WS has been enabled. When WS is disconnected for too long, re-check
	// if it's still available.
	wsDiscoveryTicker := time.NewTicker(tickerInterval(s.cfg.WS.DiscoveryInterval, 1))

	defer trackTicker.Stop()
	defer reportTicker.Stop()
	defer pullTicker.Stop()
	defer deviceReportTicker.Stop()
	defer wsDiscoveryTicker.Stop()

	s.startWSClient(ctx)

	for {
		select {
		case <-ctx.Done():
			s.pushReportSync()
			return nil

		case <-trackTicker.C:
			s.trackAndEnforce(ctx)
			// Consume cert renewal here too: when WS stays connected the REST
			// pull (which also checks CertRenewed) is skipped entirely, so
			// without this a renewed certificate would never be loaded.
			if s.cert.CertRenewed() {
				nlog.Core().Info("certificate renewed, reloading kernel")
				if !s.applyChanges(ctx, true) {
					// Re-arm so a later tick/pull can retry the reload.
					s.cert.MarkRenewed()
				}
			}

		case <-reportTicker.C:
			s.pushReportAsync()

		case <-deviceReportTicker.C:
			s.reportDevices()

		case <-pullTicker.C:
			// When WebSocket is connected, skip REST polling entirely.
			// Config/user updates arrive via WS push.
			if s.wsClient != nil && s.wsClient.IsConnected() {
				continue
			}
			nlog.Core().Debug("polling from API (ws not connected)")
			s.pullViaAPIAsync(ctx)

		case result := <-s.pullResults:
			s.applyPullResult(ctx, result)

		case <-wsDiscoveryTicker.C:
			s.wsDiscovery(ctx)

		case status := <-s.wsStatusCh:
			s.handleWSStatus(ctx, status)

		case <-s.machineMailboxCh:
			s.drainMachineMailbox(ctx)

		case event := <-s.wsEvents:
			s.handleWSEvent(ctx, event)
		}
	}
}

// resolveReportInterval applies the interval precedence local config (>0) →
// handshake bootstrap (>0) → NodeConfig.BaseConfig (>0) → default 60, and
// normalises every non-positive value to 60.
func resolveReportInterval(local, bootstrap, base int) int {
	for _, v := range []int{local, bootstrap, base} {
		if v > 0 {
			return v
		}
	}
	return 60
}

// tickerInterval converts seconds to a Duration and clamps it to minimum so
// time.NewTicker never panics on a zero or negative configured interval.
func tickerInterval(seconds, minimum int) time.Duration {
	if seconds < minimum {
		seconds = minimum
	}
	return time.Duration(seconds) * time.Second
}

func (s *Service) initialSetup(ctx context.Context) error {
	// Register speed limit lookup with kernel unconditionally (before push/poll branch).
	s.kernel.SetSpeedLimitFunc(s.speedTracker.GetLimiter)
	s.kernel.SetDeviceLimitFunc(s.limiter.GetDeviceLimitByUUID)

	bootstrap, err := s.source.Initial(ctx, s.wsMetrics, s.wsEvents, s.wsStatusCh)
	if err != nil {
		return err
	}

	s.pushInterval = resolveReportInterval(s.cfg.Node.PushInterval, bootstrap.PushInterval, bootstrap.ConfigPushInterval)
	s.pullInterval = resolveReportInterval(s.cfg.Node.PullInterval, bootstrap.PullInterval, bootstrap.ConfigPullInterval)

	if bootstrap.Push != nil {
		s.wsClient = bootstrap.Push
	}
	s.machineMailbox = bootstrap.Mailbox
	if s.machineMailbox != nil {
		s.machineMailboxCh = s.machineMailbox.NotifyCh()
	}
	if bootstrap.Config == nil {
		if bootstrap.Push != nil {
			// In machine mode a shared WS client may be available before the first
			// per-node snapshot arrives. In that case we wait for subsequent WS/REST
			// updates instead of failing startup.
			return nil
		}
		return fmt.Errorf("initial config is nil")
	}
	if err := validateNodeRuntime(s.cfg, s.kernel.Protocols(), bootstrap.Config, s.cert.TLSCert()); err != nil {
		return err
	}

	s.metricsMu.Lock()
	s.lastConfig = bootstrap.Config
	s.metricsMu.Unlock()
	s.lastConfigHash = computeConfigHash(bootstrap.Config)
	s.updateUserState(bootstrap.Users)

	nlog.Core().Info("initial snapshot ready",
		"protocol", bootstrap.Config.Protocol,
		"port", bootstrap.Config.ServerPort,
		"users", len(bootstrap.Users),
	)

	// Apply panel overrides (log level, cert_config) even with zero users so
	// the first user batch starts with the right cert/log settings; skipping
	// them here would lose the overrides and the same-hash config would be
	// ignored on the next push.
	if _, err := s.applyRemoteOverrides(ctx, bootstrap.Config); err != nil {
		return fmt.Errorf("apply panel overrides: %w", err)
	}

	if len(bootstrap.Users) == 0 {
		nlog.Core().Warn("no users, kernel will not start until users are available")
		s.markMailboxReadyAndDrain(ctx)
		return nil
	}

	if !s.startKernel(bootstrap.Config, bootstrap.Users) {
		return fmt.Errorf("start kernel")
	}
	s.markMailboxReadyAndDrain(ctx)
	return nil
}

// applyRemoteOverrides updates service-level settings (log level, cert config)
// from the panel's NodeConfig. Returns true if cert paths changed (kernel restart
// needed) and an error when the new configuration must not be applied.
func (s *Service) applyRemoteOverrides(ctx context.Context, nc *model.NodeSpec) (bool, error) {
	if nc == nil {
		return false, nil
	}

	// Dynamic Log Level (Kernel)
	if nc.KernelLogLevel != "" && nc.KernelLogLevel != s.cfg.Kernel.LogLevel {
		nlog.Core().Info("cert: kernel log level override", "old", s.cfg.Kernel.LogLevel, "new", nc.KernelLogLevel)
		s.cfg.Kernel.LogLevel = nc.KernelLogLevel
		s.kernel.SetLogLevel(nc.KernelLogLevel)
	}

	// Certificate configuration from panel (panel-first: takes precedence over local config)
	if nc.CertConfig != nil {
		return s.applyNodeCert(ctx, nc.CertConfig)
	}

	// Legacy fields (deprecated: prefer cert_config)
	if nc.AutoTLS != s.cfg.Cert.AutoTLS {
		nlog.Core().Info("cert: auto_tls policy changed (deprecated field)", "new", nc.AutoTLS)
		s.cfg.Cert.AutoTLS = nc.AutoTLS
	}
	if nc.Domain != "" && nc.Domain != s.cfg.Cert.Domain {
		s.cfg.Cert.Domain = nc.Domain
	}

	return false, nil
}

// applyPanelCert converts a panel CertConfig into the local config format and
// reconfigures the cert manager. Reports whether cert paths changed. An error
// means the new config was not applied and the previous cert state is kept.
func (s *Service) applyNodeCert(ctx context.Context, newCfg *config.CertConfig) (bool, error) {
	if newCfg == nil {
		return false, nil
	}
	// An all-empty cert_config (panel sent `cert_config: {}`) is not an
	// override: keep the currently loaded certificate instead of letting
	// Reconfigure fall back to mode "none" and wipe it.
	if cert.IsEmptyOverride(*newCfg) {
		return false, nil
	}
	cfgCopy := *newCfg
	cfgCopy.CertDir = s.cfg.Cert.CertDir

	changed, err := s.cert.Reconfigure(ctx, cfgCopy)
	if err != nil {
		nlog.Core().Error("failed to apply runtime cert config", "mode", cfgCopy.CertMode, "error", err)
		return false, fmt.Errorf("apply cert config: %w", err)
	}
	s.cfg.Cert = cfgCopy
	if changed {
		msg := fmt.Sprintf("cert: material updated, has_cert=%v", s.cert.HasCert())
		if s.nodeLog != nil {
			s.nodeLog.Info(msg)
		} else {
			nlog.Core().Info(msg)
		}
	}
	return changed, nil
}

// startWSClient starts the push client goroutine if a client is configured.
func (s *Service) startWSClient(ctx context.Context) {
	if s.wsClient == nil {
		return
	}
	wsCtx, wsCancel := context.WithCancel(ctx)
	s.wsCancel = wsCancel
	go s.wsClient.Run(wsCtx)
}

func (s *Service) markMailboxReadyAndDrain(ctx context.Context) {
	if s.machineMailbox == nil {
		return
	}
	// Seed mailbox with bootstrap state so delta events can be applied
	// incrementally instead of always triggering REST reconciliation.
	s.metricsMu.RLock()
	users := s.lastUsers
	config := s.lastConfig
	s.metricsMu.RUnlock()
	s.machineMailbox.SeedBaseline(users, config)
	s.machineMailbox.MarkReady()
	s.drainMachineMailbox(ctx)
}

func (s *Service) drainMachineMailbox(ctx context.Context) {
	if s.machineMailbox == nil {
		return
	}
	state := s.machineMailbox.DrainIfReady()
	if state.HasConfig {
		s.handleWSEvent(ctx, controlplane.Event{Type: controlplane.EventSyncConfig, Config: state.Config})
	}
	if state.HasUsers {
		s.handleWSEvent(ctx, controlplane.Event{Type: controlplane.EventSyncUsers, Users: state.Users})
	}
	if state.HasDevices {
		s.handleWSEvent(ctx, controlplane.Event{Type: controlplane.EventSyncDevices, DeviceUsers: state.DeviceUsers})
	}
	if state.NeedsReconcile {
		s.requestWSResync(ctx, "machine_mailbox_reconcile")
	}
}

func (s *Service) requestWSResync(ctx context.Context, reason string) {
	if !s.wsResyncPending.CompareAndSwap(false, true) {
		return
	}
	if s.nodeLog != nil {
		s.nodeLog.Warn("ws state may be stale, scheduling REST reconciliation", "reason", reason)
	} else {
		nlog.Core().Warn("ws state may be stale, scheduling REST reconciliation", "reason", reason)
	}
	s.pullViaAPIAsync(ctx)
}

func (s *Service) wsMetrics() map[string]interface{} {
	status := monitor.Collect()
	m := s.buildMetrics(status)
	m["kernel_status"] = s.kernel.IsRunning()
	return m
}

// handleWSStatus reacts to WS connectivity changes.

// - On disconnect: record timestamp, immediately REST poll.
// - On reconnect: clear disconnect timestamp, REST poll to catch missed events.
func (s *Service) handleWSStatus(ctx context.Context, status controlplane.StatusChange) {
	if status.NeedsResync {
		s.requestWSResync(ctx, "drop_detected")
	}
	if status.Connected {
		s.metricsMu.Lock()
		s.wsDisconnectAt = time.Time{}
		s.metricsMu.Unlock()
		// Use nodeLog if available, otherwise core
		if s.nodeLog != nil {
			s.nodeLog.Info("ws connected")
		} else {
			nlog.Core().Info("ws connected")
		}
		// After reconnect, proactively pull once to catch missed updates, and
		// clear the WS device dedup hash so a report missed while offline is
		// retransmitted immediately.
		if s.tracker != nil {
			s.tracker.ResetAliveIPsConsumer(tracker.ConsumerWS)
		}
		s.pullViaAPIAsync(ctx)
	} else {
		s.metricsMu.Lock()
		if s.wsDisconnectAt.IsZero() {
			s.wsDisconnectAt = time.Now()
		}
		s.metricsMu.Unlock()
		if s.nodeLog != nil {
			s.nodeLog.Info("ws disconnected")
		} else {
			nlog.Core().Info("ws disconnected")
		}
		// Clear global device state on disconnect
		s.kernel.ClearGlobalDevices()
		s.pullViaAPIAsync(ctx)
	}
}

// wsDiscovery periodically checks push availability:
//
//  1. REST-only mode (wsClient == nil): Re-handshake to check if the control
//     plane now has push enabled. If so, create and start a push client. This
//     handles the case where push was not enabled at startup but enabled later.
//
//  2. Push disconnected for >10 min: Re-handshake to check if push is now
//     disabled. If so, stop the push client and switch to REST-only.
func (s *Service) wsDiscovery(ctx context.Context) {
	if !s.source.SupportsDiscovery() {
		return
	}

	needsCheck := false
	if s.wsClient == nil {
		needsCheck = true
		nlog.Core().Debug("push discovery: no push client, checking if control plane enabled push")
	} else if !s.wsDisconnectAt.IsZero() && time.Since(s.wsDisconnectAt) > 10*time.Minute {
		needsCheck = true
		nlog.Core().Debug("push discovery: push disconnected for >10min, re-checking")
	}
	if !needsCheck {
		return
	}

	pushClient, err := s.source.Discover(ctx, s.wsMetrics, s.wsEvents, s.wsStatusCh)
	if err != nil {
		nlog.Core().Debug("push discovery failed", "error", err)
		return
	}
	if s.source.SupportsPolling() {
		s.pullViaAPIAsync(ctx)
	}

	if pushClient != nil {
		if s.wsClient == nil {
			nlog.Core().Info("push discovery: control plane enabled push, creating client")
			s.metricsMu.Lock()
			s.wsClient = pushClient
			s.wsDisconnectAt = time.Time{}
			s.metricsMu.Unlock()
			s.startWSClient(ctx)
		}
	} else if s.wsClient != nil {
		nlog.Core().Info("push discovery: control plane disabled push, switching to polling")
		if s.wsCancel != nil {
			s.wsCancel()
		}
		s.metricsMu.Lock()
		s.wsClient = nil
		s.wsDisconnectAt = time.Time{}
		s.metricsMu.Unlock()
		s.wsCancel = nil
	}
}

// handleWSEvent processes data events received via WebSocket
func (s *Service) handleWSEvent(ctx context.Context, event controlplane.Event) {
	switch event.Type {
	case controlplane.EventSyncConfig:
		if event.Config == nil {
			return
		}
		newConfigHash := computeConfigHash(event.Config)
		if newConfigHash == s.lastConfigHash {
			return
		}
		if err := validateNodeRuntime(s.cfg, s.kernel.Protocols(), event.Config, s.cert.TLSCert()); err != nil {
			nlog.Core().Warn("ws config validation failed, ignoring update", "error", err)
			return
		}
		// Refresh nodeLog whenever protocol/port changes on hot config update.
		// Apply overrides before committing the config: a cert reconfigure
		// failure must abort this update and leave the previous config in
		// place instead of starting the kernel with a missing certificate.
		if _, err := s.applyRemoteOverrides(ctx, event.Config); err != nil {
			nlog.Core().Warn("ws config override failed, ignoring update", "error", err)
			return
		}
		// Bump before committing so an in-flight REST poll that captured the
		// previous version cannot overwrite this newer WS config.
		s.configVersion++
		prevNodeLog := s.nodeLog
		s.nodeLog = nlog.ForNode(event.Config.Protocol, event.Config.ServerPort)
		s.nodeLog.Info(fmt.Sprintf("config updated, %d users", len(event.Users)))
		s.metricsMu.Lock()
		prevConfig := s.lastConfig
		s.lastConfig = event.Config
		s.metricsMu.Unlock()
		prevConfigHash := s.lastConfigHash
		s.lastConfigHash = newConfigHash
		if !s.applyChanges(ctx, true) {
			// Roll back so the next push/pull of the same config is not
			// skipped by the hash check and can retry the apply.
			nlog.Core().Warn("config apply failed, rolling back config state for retry")
			s.metricsMu.Lock()
			s.lastConfig = prevConfig
			s.metricsMu.Unlock()
			s.lastConfigHash = prevConfigHash
			s.nodeLog = prevNodeLog
		}

	case controlplane.EventSyncUsers:
		if event.Users == nil {
			return
		}
		newHash := computeUserHash(event.Users)
		if newHash == s.lastUserHash {
			return
		}
		if s.nodeLog != nil {
			s.nodeLog.Info(fmt.Sprintf("users updated, %d users", len(event.Users)))
		}
		s.applyUserUpdate(ctx, event.Users, newHash)

	case controlplane.EventSyncUserDelta:
		if len(event.DeltaUsers) == 0 {
			return
		}
		if s.nodeLog != nil {
			s.nodeLog.Info(fmt.Sprintf("users delta: %s, %d users", event.DeltaAction, len(event.DeltaUsers)))
		}
		s.applyUserDelta(ctx, event.DeltaAction, event.DeltaUsers)

	case controlplane.EventSyncDevices:
		// Sync global device state
		if event.DeviceUsers != nil {
			s.kernel.UpdateGlobalDevices(event.DeviceUsers)
		}

	default:
		nlog.Core().Debug(fmt.Sprintf("unknown ws event: %v", event.Type))
	}
}

// pullViaAPIAsync fetches config/users from the panel API in a background
// goroutine and sends the result to pullResults for the main goroutine to apply.
func (s *Service) pullViaAPIAsync(ctx context.Context) {
	if !s.source.SupportsPolling() {
		// REST reconciliation is impossible; clear the pending flag so it
		// cannot block future resync requests forever.
		s.wsResyncPending.Store(false)
		return
	}
	// Consume the renewal flag here, but re-arm it on every early return so a
	// skipped poll cannot lose the renewal notification forever.
	certChanged := s.cert.CertRenewed()
	if !s.pullActive.CompareAndSwap(false, true) {
		nlog.Core().Debug("pull already in progress, skipping")
		if certChanged {
			s.cert.MarkRenewed()
		}
		s.wsResyncPending.Store(false)
		return
	}
	if s.pullBackoff.shouldSkip() {
		nlog.Core().Debug("skipping pull due to backoff")
		s.pullActive.Store(false)
		if certChanged {
			s.cert.MarkRenewed()
		}
		s.wsResyncPending.Store(false)
		return
	}

	currentConfigHash := s.lastConfigHash
	startUserVer := s.userVersion
	startConfigVer := s.configVersion

	go func() {
		defer s.pullActive.Store(false)
		snapshot, err := s.source.Poll(ctx)
		if err != nil {
			nlog.Core().Error("poll control plane failed", "error", err)
			s.pullBackoff.onFailure()
			if certChanged {
				s.cert.MarkRenewed()
			}
			s.wsResyncPending.Store(false)
			return
		}
		s.pullBackoff.onSuccess()

		result := pullResult{certChanged: certChanged, startUserVer: startUserVer, startConfigVer: startConfigVer}
		if snapshot.Config != nil {
			result.config = snapshot.Config
			result.configHash = computeConfigHash(snapshot.Config)
			if result.configHash == currentConfigHash && !certChanged {
				result.config = nil
			}
		}
		if snapshot.Users != nil {
			result.users = snapshot.Users
			result.userHash = computeUserHash(snapshot.Users)
		}

		select {
		case s.pullResults <- result:
		case <-ctx.Done():
		}
	}()
}

// applyPullResult processes the result of an async pullViaAPI on the main goroutine.
func (s *Service) applyPullResult(ctx context.Context, result pullResult) {
	s.wsResyncPending.Store(false)
	if result.users != nil && s.userVersion != result.startUserVer {
		nlog.Core().Debug("discarding stale REST user snapshot; WS users are newer",
			"start_version", result.startUserVer, "current_version", s.userVersion)
		result.users = nil
	}
	if result.config != nil && s.configVersion != result.startConfigVer {
		nlog.Core().Debug("discarding stale REST config snapshot; WS config is newer",
			"start_version", result.startConfigVer, "current_version", s.configVersion)
		result.config = nil
	}
	configChanged := false
	s.metricsMu.Lock()
	prevConfig := s.lastConfig
	s.metricsMu.Unlock()
	prevConfigHash := s.lastConfigHash
	prevConfigVer := s.configVersion

	if result.certChanged {
		nlog.Core().Info("certificate renewed, kernel restart needed")
		configChanged = true
	}

	if result.config != nil {
		if err := validateNodeRuntime(s.cfg, s.kernel.Protocols(), result.config, s.cert.TLSCert()); err != nil {
			nlog.Core().Warn("runtime config validation failed", "error", err)
			result.config = nil
		} else if _, err := s.applyRemoteOverrides(ctx, result.config); err != nil {
			// Fail closed: do not commit/restart with a config whose
			// certificate could not be materialized.
			nlog.Core().Warn("runtime cert config failed, ignoring pull config", "error", err)
			result.config = nil
		} else {
			configChanged = true
			s.configVersion++
			// Initialize or update node logger
			s.nodeLog = nlog.ForNode(result.config.Protocol, result.config.ServerPort)
			s.nodeLog.Info(fmt.Sprintf("config updated, %d users", len(s.lastUsers)))
			s.metricsMu.Lock()
			s.lastConfig = result.config
			s.metricsMu.Unlock()
			s.lastConfigHash = result.configHash
		}
	}

	if result.users != nil {
		usersChanged := result.userHash != s.lastUserHash

		if usersChanged && !configChanged {
			s.applyUserUpdate(ctx, result.users, result.userHash)
		} else if usersChanged {
			s.updateUserState(result.users)
		}
	}

	if configChanged {
		if !s.applyChanges(ctx, true) {
			// Roll back so the next pull of the same config is not skipped
			// by the hash check and can retry the apply.
			nlog.Core().Warn("config apply failed, rolling back config state for retry")
			if result.certChanged {
				s.cert.MarkRenewed()
			}
			s.metricsMu.Lock()
			s.lastConfig = prevConfig
			s.metricsMu.Unlock()
			s.lastConfigHash = prevConfigHash
			s.configVersion = prevConfigVer
		}
	}
}

// ─── User state helpers ─────────────────────────────────────────────────────

func (s *Service) updateUserState(users []model.UserSpec) {
	if users == nil {
		users = []model.UserSpec{}
	}
	_, _ = s.prepareUserState(users)
}

func (s *Service) prepareUserState(users []model.UserSpec) (prevUsers []model.UserSpec, prevHash string) {
	if users == nil {
		users = []model.UserSpec{}
	}
	// Bump before applying so any REST poll that captured the previous version
	// cannot later overwrite this newer WS/REST user state.
	s.userVersion++

	s.metricsMu.RLock()
	prevUsers = append([]model.UserSpec(nil), s.lastUsers...)
	s.metricsMu.RUnlock()
	prevHash = s.lastUserHash

	s.limiter.UpdateUsers(users)
	s.speedTracker.UpdateBuckets()

	s.metricsMu.Lock()
	s.lastUsers = append([]model.UserSpec(nil), users...)
	s.metricsMu.Unlock()
	s.lastUserHash = computeUserHash(users)
	return prevUsers, prevHash
}

func (s *Service) restoreUserState(users []model.UserSpec, hash string) {
	if users == nil {
		users = []model.UserSpec{}
	}
	s.limiter.UpdateUsers(users)
	s.speedTracker.UpdateBuckets()
	s.metricsMu.Lock()
	s.lastUsers = append([]model.UserSpec(nil), users...)
	s.metricsMu.Unlock()
	s.lastUserHash = hash
}

// startKernel starts (or restarts) the kernel with the given config/users.
// Returns false on error.
func (s *Service) startKernel(nc *model.NodeSpec, users []model.UserSpec) bool {
	// Fail closed: anytls and non-Reality trojan terminate TLS locally unless
	// cert_mode is explicitly "none". Starting without materialized cert/key
	// would silently downgrade the inbound to plaintext.
	if requiresLocalTLS(nc) && !s.cert.TLSCert().HasCert() {
		nlog.Core().Error("refusing to start kernel: protocol requires a TLS certificate but none is loaded",
			"protocol", nc.Protocol, "tls", nc.TLS)
		return false
	}
	if err := s.kernel.Start(nc, users, s.cert.TLSCert()); err != nil {
		nlog.Core().Error("failed to start kernel", "error", err)
		return false
	}

	// Initialize node logger on first successful start
	if s.nodeLog == nil {
		s.nodeLog = nlog.ForNode(nc.Protocol, nc.ServerPort)
	}
	s.speedTracker.SetLogCallback(func(msg string) {
		fullMsg := fmt.Sprintf("speedtracker: %s active_limiters=%d", msg, s.speedTracker.LimitedUserCount())
		s.nodeLog.Info(fullMsg)
	})
	s.nodeLog.Info(fmt.Sprintf("started, %d users", len(users)))
	return true
}

// ─── User update entry points ───────────────────────────────────────────────

// applyUserUpdate replaces the full user set and hot-swaps the kernel.
// Called from WS sync.users and REST polling.
func (s *Service) applyUserUpdate(ctx context.Context, users []model.UserSpec, newHash string) {
	if !s.kernel.IsRunning() {
		// Kernel is not running (e.g. the node bootstrapped with 0 users).
		// Start it with the incoming user set instead of dropping the push.
		if len(users) > 0 && s.lastConfig != nil {
			prevUsers, prevHash := s.prepareUserState(users)
			if !s.startKernel(s.lastConfig, users) {
				s.restoreUserState(prevUsers, prevHash)
				return
			}
			if newHash != "" {
				s.lastUserHash = newHash
			}
			return
		}
		// No users or no config yet: persist the user state so that a later
		// config arrival (applyChanges) can start the kernel directly.
		s.prepareUserState(users)
		if newHash != "" {
			s.lastUserHash = newHash
		}
		return
	}

	if len(users) == 0 {
		// Zero users means there is nothing to serve: stop the kernel instead
		// of calling UpdateUsers/RemoveUsers, which would rebuild the inbound
		// with an empty user set (and starts SS2022 with a server_key-only
		// implicit user). Persist the empty state so a later user push starts
		// the kernel again from scratch.
		s.prepareUserState(users)
		s.kernel.Stop()
		if s.nodeLog != nil {
			s.nodeLog.Info("no users left, kernel stopped")
		}
		return
	}

	prevUsers, prevHash := s.prepareUserState(users)
	added, removed, err := s.kernel.UpdateUsers(users)
	if err != nil {
		nlog.Core().Warn(fmt.Sprintf("UpdateUsers failed, restarting kernel: %v", err))
		if !s.startKernel(s.lastConfig, users) {
			s.restoreUserState(prevUsers, prevHash)
		}
		return
	}
	if newHash != "" {
		s.lastUserHash = newHash
	}
	if s.nodeLog != nil && (added > 0 || removed > 0) {
		s.nodeLog.Info(fmt.Sprintf("users updated: +%d -%d", added, removed))
	}
}

// applyUserDelta applies an incremental user change (add or remove) directly
// via the kernel's atomic user API. Kernel updates run before updateUserState.
func (s *Service) applyUserDelta(ctx context.Context, action string, deltaUsers []model.UserSpec) {
	switch action {
	case "add":
		// Defensive check for empty or nil deltaUsers
		if deltaUsers == nil || len(deltaUsers) == 0 {
			return
		}
		merged := mergeUsers(s.lastUsers, deltaUsers)

		if !s.kernel.IsRunning() {
			// First users on a freshly bootstrapped 0-user node: start the
			// kernel with the merged set instead of dropping the delta.
			if len(merged) > 0 && s.lastConfig != nil {
				prevUsers, prevHash := s.prepareUserState(merged)
				if !s.startKernel(s.lastConfig, merged) {
					s.restoreUserState(prevUsers, prevHash)
					return
				}
				if s.nodeLog != nil {
					s.nodeLog.Info(fmt.Sprintf("users added: +%d (kernel started)", len(deltaUsers)))
				}
				return
			}
			// No config yet: persist the merged users; applyChanges starts
			// the kernel once the config arrives.
			s.updateUserState(merged)
			return
		}

		// UUID changed for an existing ID: drop the old identity first. If
		// RemoveUsers fails, fall back to a full UpdateUsers(merged) so the
		// stale UUID cannot linger in the kernel (P2-6: never swallow the
		// error).
		fallbackDone := false
		for _, delta := range deltaUsers {
			if fallbackDone {
				break
			}
			for _, old := range s.lastUsers {
				if old.ID == delta.ID && old.UUID != delta.UUID {
					if _, err := s.kernel.RemoveUsers([]model.UserSpec{old}); err != nil {
						nlog.Core().Warn(fmt.Sprintf("RemoveUsers failed on UUID change: %v, falling back to UpdateUsers", err))
						if _, _, err := s.kernel.UpdateUsers(merged); err != nil {
							nlog.Core().Error(fmt.Sprintf("UpdateUsers fallback failed: %v", err))
							return
						}
						fallbackDone = true
					}
					break
				}
			}
		}

		prevUsers, prevHash := s.prepareUserState(merged)
		if fallbackDone {
			// Kernel already holds the merged set via the fallback.
			if s.nodeLog != nil {
				s.nodeLog.Info(fmt.Sprintf("users added: +%d (full update fallback)", len(deltaUsers)))
			}
			return
		}
		added, err := s.kernel.AddUsers(deltaUsers)
		if err != nil {
			nlog.Core().Warn(fmt.Sprintf("AddUsers failed: %v, falling back to UpdateUsers", err))
			if _, _, err := s.kernel.UpdateUsers(merged); err != nil {
				nlog.Core().Error(fmt.Sprintf("UpdateUsers fallback failed: %v", err))
				s.restoreUserState(prevUsers, prevHash)
				return
			}
		}
		if s.nodeLog != nil && added > 0 {
			s.nodeLog.Info(fmt.Sprintf("users added: +%d", added))
		}

	case "remove":
		// Defensive check for empty or nil deltaUsers
		if deltaUsers == nil || len(deltaUsers) == 0 {
			return
		}
		filtered := subtractUsers(s.lastUsers, deltaUsers)

		if !s.kernel.IsRunning() {
			// Kernel not running: still keep the persisted user state
			// consistent so a later start uses the correct user set.
			s.updateUserState(filtered)
			return
		}

		if len(filtered) == 0 {
			// Removing the last user must stop the kernel, not restart it with
			// an empty inbound (see applyUserUpdate).
			s.prepareUserState(filtered)
			s.kernel.Stop()
			if s.nodeLog != nil {
				s.nodeLog.Info("no users left, kernel stopped")
			}
			return
		}

		prevUsers, prevHash := s.prepareUserState(filtered)
		removed, err := s.kernel.RemoveUsers(deltaUsers)
		if err != nil {
			nlog.Core().Warn(fmt.Sprintf("RemoveUsers failed: %v, falling back to UpdateUsers", err))
			if _, _, err := s.kernel.UpdateUsers(filtered); err != nil {
				nlog.Core().Error(fmt.Sprintf("UpdateUsers fallback failed: %v", err))
				s.restoreUserState(prevUsers, prevHash)
				return
			}
		}
		if s.nodeLog != nil && removed > 0 {
			s.nodeLog.Info(fmt.Sprintf("users removed: -%d", removed))
		}

	default:
		nlog.Core().Warn(fmt.Sprintf("unknown user delta action: %s", action))
	}
}

// mergeUsers overlays deltaUsers onto base (keyed by ID). New users are
// appended, existing users have their properties overwritten.
func mergeUsers(base, delta []model.UserSpec) []model.UserSpec {
	// Handle nil slices
	if base == nil {
		base = []model.UserSpec{}
	}
	if delta == nil {
		return base
	}

	m := make(map[int]model.UserSpec, len(base))
	for _, u := range base {
		m[u.ID] = u
	}
	for _, u := range delta {
		m[u.ID] = u
	}
	out := make([]model.UserSpec, 0, len(m))
	for _, u := range m {
		out = append(out, u)
	}
	return out
}

// subtractUsers returns base with all users in delta removed.
func subtractUsers(base, delta []model.UserSpec) []model.UserSpec {
	if base == nil {
		return nil
	}
	if delta == nil || len(delta) == 0 {
		return base
	}
	removeSet := make(map[int]struct{}, len(delta))
	for _, u := range delta {
		removeSet[u.ID] = struct{}{}
	}
	out := make([]model.UserSpec, 0, len(base))
	for _, u := range base {
		if _, ok := removeSet[u.ID]; !ok {
			out = append(out, u)
		}
	}
	return out
}

// applyChanges applies config changes to the kernel. User-only changes are
// handled by applyUserUpdate/applyUserDelta directly via the atomic user API.
// It reports whether the apply succeeded (Reload, or the restart fallback /
// startKernel); callers roll back lastConfig/lastConfigHash on failure so the
// next push/pull can retry instead of being skipped as "same hash".
func (s *Service) applyChanges(ctx context.Context, configChanged bool) bool {
	if !configChanged {
		return true
	}

	if s.lastConfig == nil || len(s.lastUsers) == 0 {
		if len(s.lastUsers) == 0 {
			s.kernel.Stop()
		}
		return true
	}

	// If config changed, delegate to kernel.Reload. The kernel implementation
	// decides whether to hot-swap users, reconstruct inbounds, or restart itself.
	if configChanged && s.kernel.IsRunning() {
		if err := s.kernel.Reload(s.lastConfig, s.lastUsers, s.cert.TLSCert()); err != nil {
			if errors.Is(err, kernel.ErrRolledBack) {
				// The kernel already restored the previous good config; a
				// second startKernel with lastConfig would just retry the bad
				// config and could take the node offline. Return false so the
				// caller rolls back its hash and a later fetch retries.
				nlog.Core().Warn("reload failed and kernel rolled back; keeping previous config", "error", err)
				return false
			}
			nlog.Core().Warn(fmt.Sprintf("reload failed, restarting: %v", err))
			return s.startKernel(s.lastConfig, s.lastUsers)
		}
		if s.nodeLog != nil {
			s.nodeLog.Info(fmt.Sprintf("config updated, %d users", len(s.lastUsers)))
		}
		return true
	} else if !s.kernel.IsRunning() {
		return s.startKernel(s.lastConfig, s.lastUsers)
	}
	return true
}

func (s *Service) trackAndEnforce(ctx context.Context) {
	if !s.kernel.IsRunning() {
		return
	}

	traffic, aliveIPs, connCount, err := s.kernel.GetUserTraffic(ctx)
	if err != nil {
		nlog.Core().Debug("get user traffic failed", "error", err)
		return
	}

	s.tracker.Process(traffic, aliveIPs, connCount)

	// Only log stats if there's actual traffic or connections
	if connCount > 0 || len(traffic) > 0 {
		if s.nodeLog != nil {
			s.nodeLog.Debug(fmt.Sprintf("tracker: %d conns, %d users online", connCount, len(traffic)))
		} else {
			nlog.TrackerStats(connCount, len(traffic))
		}
	}
}

// reportWithContext forwards a report with ctx when the sink supports it, and
// falls back to the legacy interface otherwise.
func (s *Service) reportWithContext(ctx context.Context, payload controlplane.ReportPayload) error {
	if cr, ok := s.sink.(interface {
		ReportWithContext(context.Context, controlplane.ReportPayload) error
	}); ok {
		return cr.ReportWithContext(ctx, payload)
	}
	return s.sink.Report(payload)
}

func (s *Service) buildReportPayload(traffic map[int][2]int64, reportID string, aliveIPs map[int][]string, online map[int]int, status monitor.Status, metrics map[string]interface{}) controlplane.ReportPayload {
	return controlplane.ReportPayload{
		Traffic:  traffic,
		Alive:    aliveIPs,
		Online:   online,
		CPU:      status.CPU,
		Mem:      [2]uint64{status.MemTotal, status.MemUsed},
		Swap:     [2]uint64{status.SwapTotal, status.SwapUsed},
		Disk:     [2]uint64{status.DiskTotal, status.DiskUsed},
		Metrics:  metrics,
		ReportID: reportID,
	}
}

// pushReportAsync sends the report in a background goroutine so the select
// loop is never blocked by slow HTTP. Only one push runs at a time.
func (s *Service) pushReportAsync() {
	if !s.sink.SupportsReporting() {
		return
	}
	if !s.pushActive.CompareAndSwap(false, true) {
		nlog.Core().Debug("push already in progress, skipping")
		return
	}
	if s.pushBackoff.shouldSkip() {
		nlog.Core().Debug("skipping report due to backoff")
		s.pushActive.Store(false)
		return
	}

	batch := s.tracker.FlushTrafficBatch()
	traffic := batch.Traffic
	aliveIPs := s.tracker.FlushAliveIPs()
	online := s.tracker.CurrentOnline()
	status := monitor.Collect()
	metrics := s.buildMetrics(status)
	metrics["kernel_status"] = s.kernel.IsRunning()
	payload := s.buildReportPayload(traffic, batch.ReportID, aliveIPs, online, status, metrics)

	go func() {
		defer s.pushActive.Store(false)
		if err := s.reportWithContext(context.Background(), payload); err != nil {
			nlog.Core().Warn("failed to push report", "error", err)
			if len(traffic) > 0 {
				// RestoreTraffic keeps batch.ReportID bound, so the retry
				// reuses the same idempotency key.
				s.tracker.RestoreTraffic(traffic)
			}
			if aliveIPs != nil {
				s.tracker.RestoreAliveIPs(tracker.ConsumerReport, aliveIPs)
			}
			s.pushBackoff.onFailure()
			return
		}
		s.tracker.CompleteTrafficReport(batch.ReportID)
		s.pushBackoff.onSuccess()
		nlog.ReportPushed(len(traffic), len(online))
	}()
}

// pushReportSync is used only during shutdown to ensure final data is sent.
// It uses a short bound so Service.Run finishes well inside the orchestrator's
// 15s node-stop budget (kernel.Stop still needs its own drain window).
func (s *Service) pushReportSync() {
	if !s.sink.SupportsReporting() {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	batch := s.tracker.FlushTrafficBatch()
	traffic := batch.Traffic
	aliveIPs := s.tracker.FlushAliveIPs()
	online := s.tracker.CurrentOnline()
	status := monitor.Collect()
	metrics := s.buildMetrics(status)
	metrics["kernel_status"] = s.kernel.IsRunning()
	payload := s.buildReportPayload(traffic, batch.ReportID, aliveIPs, online, status, metrics)

	if err := s.reportWithContext(ctx, payload); err != nil {
		nlog.Core().Warn("failed to push final report", "error", err)
		if len(traffic) > 0 {
			// Keep the batch (and its report_id) for a possible retry
			// instead of dropping the final traffic on a transient error.
			s.tracker.RestoreTraffic(traffic)
		}
		if aliveIPs != nil {
			s.tracker.RestoreAliveIPs(tracker.ConsumerReport, aliveIPs)
		}
		return
	}
	s.tracker.CompleteTrafficReport(batch.ReportID)
}

// buildMetrics aggregates node-level metrics to be reported to the panel.
// This includes active connections, per-core CPU, GC stats, API call stats,
// WebSocket status, and limiter hit counts.
func (s *Service) buildMetrics(status monitor.Status) map[string]interface{} {
	s.metricsMu.RLock()
	lastUsers := s.lastUsers
	wsClient := s.wsClient
	s.metricsMu.RUnlock()

	m := make(map[string]interface{})
	online := s.tracker.CurrentOnline()

	m["uptime"] = status.Uptime
	m["goroutines"] = status.Goroutines

	// Active connections (last measured during tracker.Process()).
	m["active_connections"] = s.tracker.ActiveConnections()
	m["active_users"] = len(online)
	m["total_users"] = len(lastUsers)

	// Speed
	m["inbound_speed"] = s.tracker.InboundSpeed()
	m["outbound_speed"] = s.tracker.OutboundSpeed()

	// Per-core CPU usage (if available).
	if len(status.CPUPerCore) > 0 {
		m["cpu_per_core"] = status.CPUPerCore
	}

	m["load"] = map[string]interface{}{
		"load1":  status.Load1,
		"load5":  status.Load5,
		"load15": status.Load15,
	}

	// Speed Limiter metrics
	m["speed_limiter"] = map[string]interface{}{
		"has_limits":    s.speedTracker.HasLimits(),
		"limited_users": s.speedTracker.LimitedUserCount(),
	}

	// GC metrics.
	m["gc"] = map[string]interface{}{
		"num_gc":        status.NumGC,
		"last_pause_ms": status.LastPauseMS,
	}

	// API metrics.
	api := s.source.Metrics()
	m["api"] = map[string]interface{}{
		"success": api.Success,
		"failure": api.Failure,
	}

	// WebSocket status.
	wsEnabled := wsClient != nil
	wsConnected := wsEnabled && wsClient.IsConnected()
	m["ws"] = map[string]interface{}{
		"enabled":   wsEnabled,
		"connected": wsConnected,
	}

	// Speed limiter metrics. Device-limit rejections are counted inside the
	// kernel gate, not here, so no synthetic zero-valued counter is reported.
	m["limits"] = map[string]interface{}{
		"speed_limited_users": s.speedTracker.LimitedUserCount(),
	}

	return m
}

// computeConfigHash returns a deterministic hash of the node config.
// It uses JSON marshaling to ensure all fields are captured, ensuring that
// any configuration change correctly triggers a kernel reload.
//
// The hash must be identical for REST and WS representations of the same
// config. Empty slices are normalized to nil and control-plane-only polling
// intervals are excluded (NodeSpec carries no BaseConfig today, so they are
// already outside the hash; keeping the copy below makes the invariant
// explicit for any future field addition).
func computeConfigHash(cfg *model.NodeSpec) string {
	if cfg == nil {
		return ""
	}
	hashCfg := *cfg
	if len(hashCfg.Routes) == 0 {
		hashCfg.Routes = nil
	}
	if len(hashCfg.CustomOutbounds) == 0 {
		hashCfg.CustomOutbounds = nil
	}
	if len(hashCfg.CustomRoutes) == 0 {
		hashCfg.CustomRoutes = nil
	}
	if len(hashCfg.CustomRouteRules) == 0 {
		hashCfg.CustomRouteRules = nil
	}
	h := sha256.New()
	// We marshal the entire config to be safe. Node config updates are low-frequency,
	// so the robustness of capturing all fields outweighs the micro-performance of manual hashing.
	data, _ := json.Marshal(&hashCfg)
	h.Write(data)
	return fmt.Sprintf("%x", h.Sum(nil))
}

// computeUserHash returns a deterministic hash of the user list for change detection.
// Uses direct byte encoding instead of binary.Write to avoid reflection overhead.
func computeUserHash(users []model.UserSpec) string {
	sorted := make([]model.UserSpec, len(users))
	copy(sorted, users)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].ID < sorted[j].ID })

	h := sha256.New()
	var buf [8]byte
	for _, u := range sorted {
		binary.LittleEndian.PutUint64(buf[:], uint64(u.ID))
		h.Write(buf[:])
		io.WriteString(h, u.UUID)
		binary.LittleEndian.PutUint64(buf[:], uint64(u.SpeedLimit))
		h.Write(buf[:])
		binary.LittleEndian.PutUint64(buf[:], uint64(u.DeviceLimit))
		h.Write(buf[:])
	}
	return fmt.Sprintf("%x", h.Sum(nil))
}

// ─── Device management ──────────────────────────────────────────────────

// sendDeviceBatch reports local device snapshot to panel via WS.
func (s *Service) sendDeviceBatch() {
	if s.wsClient == nil || !s.wsClient.IsConnected() {
		return
	}

	devices := s.tracker.FlushAliveIPsFor(tracker.ConsumerWS)
	// FlushAliveIPsFor returns nil if no changes since this consumer's last flush
	if devices == nil {
		nlog.Core().Debug("device snapshot unchanged, skipping")
		return
	}
	if !s.sink.ReportDevices(s.wsClient, devices) {
		// Enqueue failed (disconnected/slow socket): roll back the dedup hash so
		// the next opportunity retransmits instead of being suppressed forever.
		s.tracker.ResetAliveIPsConsumer(tracker.ConsumerWS)
		nlog.Core().Warn("device snapshot enqueue failed, will retransmit", "users", len(devices))
		return
	}
	nlog.Core().Debug("device snapshot sent", "users", len(devices))
}

// reportDevices periodically reports device snapshot to panel.
func (s *Service) reportDevices() {
	s.sendDeviceBatch()
}

// ─── Runtime validation ─────────────────────────────────────────────────

func validateNodeRuntime(cfg *config.Config, kcfgSupported []string, spec *model.NodeSpec, tls kernel.TLSCert) error {
	if spec == nil {
		return fmt.Errorf("node spec is nil")
	}
	if !containsString(kcfgSupported, spec.Protocol) {
		return fmt.Errorf("protocol %q is not supported by kernel %q", spec.Protocol, cfg.Kernel.Type)
	}
	if err := validateTLSRequirements(spec, tls); err != nil {
		return err
	}
	if err := validateRuntimeCertConfig(spec); err != nil {
		return err
	}
	return nil
}

// requiresLocalTLS reports whether the protocol terminates TLS locally and
// therefore cannot start without a loaded certificate. Trojan may delegate TLS
// to an upstream CDN/nginx, which is only allowed with an explicit
// cert_mode == "none"; Reality uses its own key pair.
func requiresLocalTLS(spec *model.NodeSpec) bool {
	if spec == nil {
		return false
	}
	switch spec.Protocol {
	case "anytls":
		return true
	case "trojan":
		if spec.TLS == 2 {
			return false
		}
		if spec.CertConfig != nil && strings.ToLower(strings.TrimSpace(spec.CertConfig.CertMode)) == "none" {
			return false
		}
		return true
	default:
		return false
	}
}

func validateTLSRequirements(spec *model.NodeSpec, tls kernel.TLSCert) error {
	needsCert := false
	switch spec.Protocol {
	case "anytls":
		needsCert = true
	case "trojan":
		if spec.TLS != 2 {
			// Trojan may terminate TLS upstream (CDN/Nginx), but only when
			// the panel explicitly opts out with cert_mode == "none".
			mode := ""
			if spec.CertConfig != nil {
				mode = strings.ToLower(strings.TrimSpace(spec.CertConfig.CertMode))
			}
			if mode != "none" {
				needsCert = true
			}
		}
	}
	if needsCert && !hasUsableTLSConfig(spec, tls) {
		return fmt.Errorf("protocol %q requires TLS certificate files", spec.Protocol)
	}
	if spec.TLS == 2 {
		if err := validateRealityRequirements(spec); err != nil {
			return err
		}
	}
	return nil
}

func hasUsableTLSConfig(spec *model.NodeSpec, tls kernel.TLSCert) bool {
	if tls.HasCert() {
		return true
	}
	if spec == nil || spec.CertConfig == nil {
		return false
	}
	mode := strings.ToLower(strings.TrimSpace(spec.CertConfig.CertMode))
	switch mode {
	case "self":
		return true
	case "content":
		return strings.TrimSpace(spec.CertConfig.CertContent) != "" && strings.TrimSpace(spec.CertConfig.KeyContent) != ""
	case "file":
		return strings.TrimSpace(spec.CertConfig.CertFile) != "" && strings.TrimSpace(spec.CertConfig.KeyFile) != ""
	case "http":
		return strings.TrimSpace(spec.CertConfig.Domain) != ""
	case "dns":
		return strings.TrimSpace(spec.CertConfig.Domain) != "" && strings.TrimSpace(spec.CertConfig.DNSProvider) != ""
	default:
		return false
	}
}

func validateRuntimeCertConfig(spec *model.NodeSpec) error {
	if spec == nil || spec.CertConfig == nil {
		return nil
	}
	mode := strings.ToLower(strings.TrimSpace(spec.CertConfig.CertMode))
	if mode != "dns" {
		return nil
	}
	provider := strings.TrimSpace(spec.CertConfig.DNSProvider)
	if provider == "" {
		return fmt.Errorf("dns cert mode requires cert_config.dns_provider")
	}
	if _, ok := dnsproviders.Get(provider); !ok {
		return fmt.Errorf("unsupported cert_config.dns_provider %q (supported: %s)", provider, strings.Join(dnsproviders.CanonicalNames(), ", "))
	}
	return nil
}

func validateRealityRequirements(spec *model.NodeSpec) error {
	if spec.TLSSettings == nil {
		return fmt.Errorf("reality tls requires tls_settings")
	}
	privateKey := strings.TrimSpace(stringValue(spec.TLSSettings["private_key"]))
	serverName := strings.TrimSpace(stringValue(spec.TLSSettings["server_name"]))
	dest := strings.TrimSpace(stringValue(spec.TLSSettings["dest"]))
	if privateKey == "" {
		return fmt.Errorf("reality tls requires tls_settings.private_key")
	}
	if serverName == "" && dest == "" {
		return fmt.Errorf("reality tls requires tls_settings.server_name or tls_settings.dest")
	}
	return nil
}

func containsString(items []string, target string) bool {
	for _, item := range items {
		if item == target {
			return true
		}
	}
	return false
}

func stringValue(v any) string {
	switch value := v.(type) {
	case string:
		return value
	default:
		return ""
	}
}
