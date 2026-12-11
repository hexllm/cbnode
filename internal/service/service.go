package service

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"sort"
	"strconv"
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
	"github.com/hexllm/cbnode/internal/panel"
	"github.com/hexllm/cbnode/internal/tracker"
)

// Shutdown report flush timeouts. Each of the two sequential final flushes
// gets its own context: a slow first report (retryBatch + pending) must not
// consume the deadline of the second one (deltas accumulated meanwhile).
// Package-level so tests can shorten them; production values stay 3s/2s.
//
// Worst case is kernel drain (5s) + waitPushIdle (3s) + first flush (3s) +
// second flush (2s) = 13s, leaving 2s of the orchestrator's 15s node-stop
// budget for scheduling and teardown overhead.
var (
	finalReportTimeout      = 3 * time.Second
	finalReportBatchTimeout = 2 * time.Second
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
	// certStartErr records a failed local cert manager start. The panel
	// bootstrap may still carry a valid cert_config override, so initialSetup
	// decides whether the runtime can start after applying it. Only written on
	// the startup goroutine before initialSetup runs.
	certStartErr error

	lastConfig *model.NodeSpec
	lastUsers  []model.UserSpec

	// nodeLog is the logger with node context for this service instance.
	nodeLog *nlog.NodeLog

	// Accepted sync intervals in seconds, owned by the service loop.
	pushInterval int
	pullInterval int

	lastUserHash   string     // hash of user list for change detection
	lastConfigHash string     // hash of runtime config for change detection
	pushBackoff    apiBackoff // backoff for panel push failures
	pushActive     atomic.Bool
	// pushDone publishes the completion handle of the in-flight async push.
	// It is set after pushActive is acquired and closed before the handle is
	// cleared, so shutdown can wait for the goroutine's failure restore to
	// finish instead of racing it for the tracker's retry batch.
	pushDone atomic.Pointer[chan struct{}]

	// Poll scheduling and application are owned by the service loop. A slow
	// config request does not occupy the user request slot.
	configReconcile  reconcileState
	userReconcile    reconcileState
	fullPoll         *pollRound
	userPullActive   bool
	configBlocked    bool // the last relevant config candidate could not be installed
	userBaselineLost bool // used without a mailbox when an apply leaves no trusted baseline
	// userVersion increments whenever a WS or REST user snapshot is applied.
	// An async REST pull that started before a newer WS user event must not
	// overwrite the fresher state when it completes. Only the service's main
	// goroutine mutates it; the pull goroutine just carries a snapshot value.
	userVersion uint64
	// configVersion is the symmetric guard for config snapshots: every WS
	// sync.config bump invalidates an in-flight REST poll captured earlier.
	configVersion uint64
	pullResults   chan pullResult

	wsClient         controlplane.PushClient        // Push client (nil if push is not enabled)
	wsStatusCh       chan controlplane.StatusChange // receives push connectivity notifications
	machineMailbox   *controlplane.NodeMailbox
	machineMailboxCh <-chan struct{}

	// metricsMu: lastUsers, lastConfig, wsClient (buildMetrics vs main loop).
	metricsMu sync.RWMutex
}

// pullResult carries one REST resource candidate back to the service loop.
type pullResult struct {
	config         *model.NodeSpec
	intervals      controlplane.SyncIntervals
	users          []model.UserSpec
	configHash     string
	userHash       string
	startUserVer   uint64
	startConfigVer uint64
	mailboxVersion controlplane.MailboxVersion
	acceptConfig   func()
	acceptUsers    func()
	configErr      error
	usersErr       error
	round          *pollRound
	usersResult    bool
	revokedOnly    bool // a mixed candidate has already applied its safe subset
	request        uint64
}

// A full poll associates the config and users candidates for grant gating.
// A user response can commit revocations before the config response arrives.
type pollRound struct {
	users *pullResult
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
	tr := tracker.New()

	s := &Service{
		cfg:          cfg,
		source:       cp,
		sink:         cp,
		kernel:       k,
		tracker:      tr,
		limiter:      l,
		speedTracker: st,
		cert:         certMgr,
		wsStatusCh:   make(chan controlplane.StatusChange, 4),
		pullResults:  make(chan pullResult, 1),
	}
	// Retired kernel generations hand their undelivered tail to the same
	// pending batch as the regular tracking ticks.
	s.registerTrackerSinks()
	return s
}

// registerTrackerSinks wires the tracker to kernel generation lifecycle events:
// retired tails are added as deltas, and a successful generation switch clears
// only the cumulative Process baseline.
func (s *Service) registerTrackerSinks() {
	s.kernel.SetTrafficSink(s.tracker.AddDelta)
	s.kernel.SetTrafficResetSink(s.tracker.ResetTrafficBaseline)
}

// LastConfig returns the node spec most recently applied by this service. The
// returned pointer is read-only for callers: the service replaces the pointer
// when a new snapshot is applied and never mutates an applied spec in place.
func (s *Service) LastConfig() *model.NodeSpec {
	s.metricsMu.RLock()
	defer s.metricsMu.RUnlock()
	return s.lastConfig
}

// KernelConfig returns this node's kernel configuration. Machine nodes carry
// an isolated config dir, so route tests must use the service's copy rather
// than the machine-level config to resolve rule-set/cache paths correctly.
func (s *Service) KernelConfig() config.KernelConfig {
	return s.cfg.Kernel
}

func (s *Service) Run(ctx context.Context) error {
	// Start cert manager (handles auto-TLS or manual cert verification). A
	// local failure is deferred instead of fatal: the panel bootstrap may carry
	// a valid cert_config override that repairs the manager state. initialSetup
	// fails closed when no override is applied and the runtime needs TLS.
	if err := s.cert.Start(ctx); err != nil {
		s.certStartErr = err
		nlog.Core().Warn("cert start deferred", "error", err)
	} else {
		s.certStartErr = nil
	}
	defer s.cert.Stop()
	// Register cleanup before initial setup, which may leave a partial start.
	kernelStopped := false
	defer func() {
		// The cancellation path stops the kernel before its final report so
		// shutdown-period traffic is flushed; avoid stopping it twice because
		// test double kernels may not be idempotent.
		if !kernelStopped {
			s.kernel.Stop()
		}
		// Keep the node snapshot until both current and retired listeners close.
		s.kernel.ClearGlobalDevices()
	}()

	// Handshake: get WS config + initial data in one call
	if err := s.initialSetup(ctx); err != nil {
		return fmt.Errorf("initial setup: %w", err)
	}

	// Set up tickers. Local/bootstrapped intervals are clamped so a zero or
	// negative value can never panic time.NewTicker.
	trackTicker := time.NewTicker(tickerInterval(s.cfg.Node.TrackInterval, 1))
	pushInterval := tickerInterval(s.pushInterval, 5)
	pullInterval := tickerInterval(s.pullInterval, 1)
	reportTicker := time.NewTicker(pushInterval)
	pullTicker := time.NewTicker(pullInterval)
	onlineUserTicker := time.NewTicker(onlineUserReconcileInterval)
	deviceReportTicker := time.NewTicker(tickerInterval(s.cfg.Node.DeviceReportInterval, 1))
	retry := time.NewTimer(time.Hour)
	retry.Stop()

	defer trackTicker.Stop()
	defer reportTicker.Stop()
	defer pullTicker.Stop()
	defer onlineUserTicker.Stop()
	defer deviceReportTicker.Stop()
	defer retry.Stop()

	s.startWSClient(ctx)

	for {
		// Preserve the next tick unless the effective cadence changed.
		if interval := tickerInterval(s.pushInterval, 5); interval != pushInterval {
			reportTicker.Reset(interval)
			pushInterval = interval
		}
		if interval := tickerInterval(s.pullInterval, 1); interval != pullInterval {
			pullTicker.Reset(interval)
			pullInterval = interval
		}

		now := time.Now()
		s.startDueReconcile(ctx, now)
		var retryCh <-chan time.Time
		if delay, ok := s.nextReconcile(now); ok {
			retry.Reset(delay)
			retryCh = retry.C
		} else {
			retry.Stop()
		}
		select {
		case <-ctx.Done():
			// Stop first: the kernel drains current and retired generations and
			// hands their undelivered tail to the tracker, so the final report
			// below includes shutdown-period traffic. The deferred cleanup skips
			// its Stop because test double kernels are not required to be
			// idempotent.
			s.kernel.Stop()
			kernelStopped = true
			s.pushReportSync()
			return nil

		case <-trackTicker.C:
			s.onTrackTick(ctx)

		case <-reportTicker.C:
			s.pushReportAsync()

		case <-deviceReportTicker.C:
			s.reportDevices()

		case <-pullTicker.C:
			if s.wsClient == nil || !s.wsClient.IsConnected() {
				s.requestFullPoll(ctx)
			}

		case <-onlineUserTicker.C:
			s.onOnlineUserReconcileTick(ctx, time.Now())

		case <-retryCh:
			// The next iteration starts all due resources.

		case result := <-s.pullResults:
			s.handlePollCompletion(ctx, time.Now(), result)

		case status := <-s.wsStatusCh:
			s.handleWSStatus(ctx, status)

		case <-s.machineMailboxCh:
			s.drainMachineMailbox(ctx)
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

// tickerInterval converts seconds to a Duration and clamps it to [minimum,
// maxTickerSeconds] so time.NewTicker never panics on a non-positive interval
// and multiplication can never overflow time.Duration.
func tickerInterval(seconds, minimum int) time.Duration {
	const maxTickerSeconds = 86400 // 24h
	if seconds < minimum {
		seconds = minimum
	}
	if seconds > maxTickerSeconds {
		seconds = maxTickerSeconds
	}
	return time.Duration(seconds) * time.Second
}

func (s *Service) initialSetup(ctx context.Context) error {
	// Register speed limit lookup with kernel unconditionally (before push/poll branch).
	s.kernel.SetSpeedLimitFunc(s.speedTracker.GetLimiter)
	s.kernel.SetDeviceLimitFunc(s.limiter.GetDeviceLimitByUUID)

	bootstrap, err := s.source.Initial(ctx, s.wsStatusCh)
	if err != nil {
		return err
	}

	s.pushInterval = resolveReportInterval(0, bootstrap.PushInterval, bootstrap.ConfigPushInterval)
	s.pullInterval = resolveReportInterval(0, bootstrap.PullInterval, bootstrap.ConfigPullInterval)

	if bootstrap.Push != nil {
		s.wsClient = bootstrap.Push
	}
	s.machineMailbox = bootstrap.Mailbox
	if s.machineMailbox != nil {
		s.machineMailboxCh = s.machineMailbox.NotifyCh()
	}
	if bootstrap.Config == nil {
		// Without a bootstrap config there is no panel cert_config that could
		// repair a deferred local cert failure, so waiting for a snapshot here
		// would run the node without the certificate its runtime may require.
		if s.certStartErr != nil {
			return fmt.Errorf("cert manager: %w", s.certStartErr)
		}
		if bootstrap.Push != nil {
			// If a source starts without a snapshot, allow its mailbox to
			// deliver the first WS snapshot or request REST reconciliation.
			s.markMailboxReadyAndDrain(ctx)
			if s.lastConfig == nil {
				s.requestFullPoll(ctx)
			} else if !s.hasUserBaseline() && !s.userReconcile.pending() {
				s.requestWSResync(ctx, "missing bootstrap users")
			}
			return nil
		}
		return fmt.Errorf("initial config is nil")
	}

	// Apply panel overrides (log level, cert_config) before validating the
	// runtime: a valid panel cert_config must be able to replace local material
	// whose cert manager start just failed. The overrides are still applied
	// even with zero users so the first user batch starts with the right
	// settings; skipping them would lose the overrides and the same-hash
	// config would be ignored on the next push.
	if _, err := s.applyRemoteOverrides(ctx, bootstrap.Config); err != nil {
		if s.certStartErr != nil {
			return fmt.Errorf("apply panel overrides: %w; cert manager: %w", err, s.certStartErr)
		}
		return fmt.Errorf("apply panel overrides: %w", err)
	}

	if err := validateNodeRuntime(s.cfg, s.kernel.Protocols(), bootstrap.Config, s.cert.TLSCert(), bootstrap.Users); err != nil {
		if s.certStartErr != nil {
			return fmt.Errorf("%w; cert manager: %w", err, s.certStartErr)
		}
		return err
	}

	s.metricsMu.Lock()
	s.lastConfig = bootstrap.Config
	s.metricsMu.Unlock()
	s.lastConfigHash = computeConfigHash(bootstrap.Config)
	if bootstrap.Users != nil {
		s.updateUserState(bootstrap.Users)
	}

	nlog.Core().Info("initial snapshot ready",
		"protocol", bootstrap.Config.Protocol,
		"port", bootstrap.Config.ServerPort,
		"users", len(bootstrap.Users),
	)

	if len(bootstrap.Users) == 0 {
		nlog.Core().Warn("no users, kernel will not start until users are available")
	} else if !s.startKernel(bootstrap.Config, bootstrap.Users) {
		return fmt.Errorf("start kernel")
	}
	if bootstrap.AcceptConfig != nil {
		bootstrap.AcceptConfig()
	}
	if bootstrap.Users != nil && bootstrap.AcceptUsers != nil {
		bootstrap.AcceptUsers()
	}
	s.markMailboxReadyAndDrain(ctx)
	if !s.hasUserBaseline() && !s.userReconcile.pending() {
		s.requestWSResync(ctx, "missing bootstrap users")
	}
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
	wsCtx, cancel := context.WithCancel(ctx)
	go func() {
		defer cancel()
		s.wsClient.Run(wsCtx)
	}()
}

func (s *Service) markMailboxReadyAndDrain(ctx context.Context) {
	if s.machineMailbox == nil {
		return
	}
	// nil is unknown; an explicit empty bootstrap remains a valid baseline.
	s.machineMailbox.SeedBaseline(s.snapshotUsers())
	s.machineMailbox.MarkReady()
	s.drainMachineMailbox(ctx)
}

func (s *Service) drainMachineMailbox(ctx context.Context) {
	if s.machineMailbox == nil {
		return
	}
	state := s.machineMailbox.DrainIfReady()
	if state.HasConfig {
		s.applyWSConfig(ctx, state.Config, state.Intervals, state.Version.Config)
	}
	if state.HasUsers && !s.applyWSUsers(ctx, state.Users) {
		// Discard the rejected baseline (including deltas merged into it)
		// and let the mailbox request REST reconciliation.
		s.machineMailbox.RejectUsers(state.Version.Users)
	}
	if state.HasDevices {
		s.handleWSEvent(ctx, controlplane.Event{
			Type:              controlplane.EventSyncDevices,
			DeviceUsers:       state.DeviceUsers,
			DeviceReceivedAt:  state.DeviceReceivedAt,
			DeviceSessionDone: state.DeviceSessionDone,
		})
	}
	if state.NeedsReconcile {
		s.requestWSResync(ctx, "machine_mailbox_reconcile")
	}
}

// handleWSStatus requests REST recovery on both disconnect and reconnect.
func (s *Service) handleWSStatus(ctx context.Context, status controlplane.StatusChange) {
	if status.Connected {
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
	} else {
		if s.nodeLog != nil {
			s.nodeLog.Info("ws disconnected")
		} else {
			nlog.Core().Info("ws disconnected")
		}
	}
	// Device snapshots expire with their own session, independently of status delivery.
	s.requestFullPoll(ctx)
}

// acceptSyncIntervals commits the positive fields of an accepted snapshot.
func (s *Service) acceptSyncIntervals(intervals controlplane.SyncIntervals) (changed bool) {
	if intervals.PushInterval > 0 && intervals.PushInterval != s.pushInterval {
		s.pushInterval = intervals.PushInterval
		changed = true
	}
	if intervals.PullInterval > 0 && intervals.PullInterval != s.pullInterval {
		s.pullInterval = intervals.PullInterval
		changed = true
	}
	return changed
}

func (s *Service) applyWSConfig(ctx context.Context, cfg *model.NodeSpec, intervals controlplane.SyncIntervals, mailboxVersion uint64) {
	if cfg == nil {
		return
	}
	s.configVersion++
	hash := computeConfigHash(cfg)
	runtimeChanged := hash != s.lastConfigHash
	if runtimeChanged {
		s.invalidateConfigETag()
	}
	s.configBlocked = !s.applyConfigSnapshot(ctx, cfg, hash)
	if s.configBlocked {
		if s.source != nil && s.source.SupportsPolling() && !s.configReconcile.pending() {
			s.configReconcile.request()
		}
		return
	}
	// A drained event retains its mailbox version. Check it after the kernel
	// work, since a newer config can arrive during the apply.
	if mailboxVersion != 0 && s.machineMailbox.Version().Config != mailboxVersion {
		return
	}
	if s.acceptSyncIntervals(intervals) && !runtimeChanged {
		// A REST validator covers the sync intervals as well as the runtime config.
		s.invalidateConfigETag()
	}
}

// handleWSEvent processes data events received via WebSocket
func (s *Service) handleWSEvent(ctx context.Context, event controlplane.Event) {
	switch event.Type {
	case controlplane.EventSyncConfig:
		s.applyWSConfig(ctx, event.Config, event.Intervals, 0)

	case controlplane.EventSyncUsers:
		if !s.applyWSUsers(ctx, event.Users) {
			s.requestWSResync(ctx, "WS users not applied")
		}

	case controlplane.EventSyncDevices:
		// Sync global device state
		if event.DeviceUsers != nil {
			s.kernel.UpdateGlobalDevices(event.DeviceUsers, event.DeviceReceivedAt, event.DeviceSessionDone)
		}

	default:
		nlog.Core().Debug(fmt.Sprintf("unknown ws event: %v", event.Type))
	}
}

func (s *Service) applyWSUsers(ctx context.Context, users []model.UserSpec) bool {
	if users == nil {
		return true
	}
	s.userVersion++
	hash := computeUserHash(users)
	changed := hash != s.lastUserHash
	if s.configBlocked && changed {
		// A rejected config cannot authorize new identities or changed limits.
		// Apply any removals now; anything more needs reconciliation.
		retained := retainAuthorizedUsers(s.lastUsers, users)
		retainedHash := computeUserHash(retained)
		ok := true
		if len(retained) < len(s.lastUsers) {
			ok = s.applyUserUpdateWithRollback(ctx, retained, retainedHash, retained)
			if ok {
				s.invalidateUsersETag()
			}
		}
		s.userBaselineLost = !ok || hash != retainedHash
		return !s.userBaselineLost
	}
	if changed || !s.configBlocked && s.needsUserStart(users) {
		if !s.applyUserUpdate(ctx, users, hash) {
			s.userBaselineLost = true
			return false
		}
		if changed {
			s.invalidateUsersETag()
		}
	}
	s.userBaselineLost = false
	return true
}

// ─── User state helpers ─────────────────────────────────────────────────────

// snapshotUsers returns a copy of the currently applied user list.
func (s *Service) snapshotUsers() []model.UserSpec {
	s.metricsMu.RLock()
	defer s.metricsMu.RUnlock()
	return slices.Clone(s.lastUsers)
}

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
	s.lastUsers = slices.Clone(users)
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
	s.lastUsers = slices.Clone(users)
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

func (s *Service) needsUserStart(users []model.UserSpec) bool {
	return len(users) != 0 && s.lastConfig != nil && !s.kernel.IsRunning()
}

// applyUserUpdate replaces the full user set and hot-swaps the kernel.
func (s *Service) applyUserUpdate(ctx context.Context, users []model.UserSpec, newHash string) bool {
	return s.applyUserUpdateWithRollback(ctx, users, newHash, nil)
}

// A non-nil retained set means the snapshot revoked authorization. It is the
// only state safe to keep if the kernel cannot apply the requested update.
func (s *Service) applyUserUpdateWithRollback(_ context.Context, users []model.UserSpec, newHash string, retained []model.UserSpec) bool {
	if !s.kernel.IsRunning() {
		// Kernel is not running (e.g. the node bootstrapped with 0 users).
		// Start it with the incoming user set instead of dropping the push.
		if len(users) > 0 && s.lastConfig != nil {
			prevUsers, prevHash := s.prepareUserState(users)
			if !s.startKernel(s.lastConfig, users) {
				s.rollbackUserUpdate(prevUsers, prevHash, retained)
				return false
			}
			if newHash != "" {
				s.lastUserHash = newHash
			}
			return true
		}
		// No users or no config yet: persist the user state so that a later
		// config arrival (applyChanges) can start the kernel directly.
		s.prepareUserState(users)
		if len(users) == 0 && s.tracker != nil {
			// The kernel is stopped and there is nobody left to report; clear
			// the last snapshot so stale online/connection metrics cannot be
			// pushed after an abnormal stop.
			s.tracker.Process(nil, nil, 0)
		}
		if newHash != "" {
			s.lastUserHash = newHash
		}
		return true
	}

	if len(users) == 0 {
		// Zero users means there is nothing to serve: stop the kernel instead
		// of calling UpdateUsers, which would rebuild the inbound with an
		// empty user set (and starts SS2022 with a server_key-only implicit
		// user). Persist the empty state so a later user push starts the
		// kernel again from scratch.
		s.prepareUserState(users)
		s.kernel.Stop()
		if s.tracker != nil {
			s.tracker.Process(nil, nil, 0)
		}
		if s.nodeLog != nil {
			s.nodeLog.Info("no users left, kernel stopped")
		}
		return true
	}

	prevUsers, prevHash := s.prepareUserState(users)
	added, removed, err := s.kernel.UpdateUsers(users)
	if err != nil {
		nlog.Core().Warn(fmt.Sprintf("UpdateUsers failed, restarting kernel: %v", err))
		if !s.startKernel(s.lastConfig, users) {
			s.rollbackUserUpdate(prevUsers, prevHash, retained)
			return false
		}
		return true
	}
	if newHash != "" {
		s.lastUserHash = newHash
	}
	if s.nodeLog != nil && (added > 0 || removed > 0) {
		s.nodeLog.Info(fmt.Sprintf("users updated: +%d -%d", added, removed))
	}
	return true
}

func (s *Service) rollbackUserUpdate(prevUsers []model.UserSpec, prevHash string, retained []model.UserSpec) {
	if retained == nil {
		s.restoreUserState(prevUsers, prevHash)
		return
	}
	// The previous kernel may still authorize revoked users. Stop it and
	// leave only confirmed users for a subsequent config or cert restart.
	s.kernel.Stop()
	s.restoreUserState(retained, computeUserHash(retained))
	if s.tracker != nil {
		s.tracker.Process(nil, nil, 0)
	}
	s.invalidateUsersETag()
	nlog.Core().Warn("user revocation apply failed, kernel stopped")
}

// applyChanges applies config changes to the kernel. User-only changes are
// handled by the full user update path.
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
			if s.tracker != nil {
				s.tracker.Process(nil, nil, 0)
			}
		}
		return true
	}

	// Enforce TLS fail-closed on Reload as well as cold start so clearing
	// certificates on an active AnyTLS/TLS-required Trojan node never reloads
	// into a plaintext listener.
	if requiresLocalTLS(s.lastConfig) && (s.cert == nil || !s.cert.TLSCert().HasCert()) {
		nlog.Core().Error("refusing to reload kernel: protocol requires a TLS certificate but none is loaded",
			"protocol", s.lastConfig.Protocol, "tls", s.lastConfig.TLS)
		return false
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

func (s *Service) onTrackTick(ctx context.Context) {
	if s.tracker != nil {
		s.trackAndEnforce(ctx)
	}
	// Renewal does not depend on REST or WS activity. Retain a failed reload
	// for the next track tick.
	if s.cert.CertRenewed() {
		nlog.Core().Info("certificate renewed, reloading kernel")
		if !s.applyChanges(ctx, true) {
			s.cert.MarkRenewed()
		}
	}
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

// reportTerminalStatus reports whether err is an HTTP 4xx that the panel will
// keep rejecting for this batch. 408 and 429 are explicitly retryable, and
// non-HTTP errors retain the existing retry path.
func reportTerminalStatus(err error) (int, bool) {
	var statusErr *panel.HTTPStatusError
	if !errors.As(err, &statusErr) {
		return 0, false
	}
	code := statusErr.StatusCode
	if code < 400 || code > 499 || code == 408 || code == 429 {
		return code, false
	}
	return code, true
}

// warnTerminalReportDropped records the discarded batch. The panel has
// definitively rejected it, so retrying the same payload would only block all
// newer traffic behind an idempotency key that can never succeed.
func warnTerminalReportDropped(batch tracker.ReportBatch, status int) {
	var bytes int64
	for _, delta := range batch.Traffic {
		bytes += delta[0] + delta[1]
	}
	nlog.Core().Warn("panel terminal status, dropping traffic batch",
		"report_id", batch.ReportID, "status", status,
		"users", len(batch.Traffic), "bytes", bytes)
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
	done := make(chan struct{})
	s.pushDone.Store(&done)
	if s.pushBackoff.shouldSkip() {
		nlog.Core().Debug("skipping report due to backoff")
		s.finishPush(done)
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
		defer s.finishPush(done)
		if err := s.reportWithContext(context.Background(), payload); err != nil {
			nlog.Core().Warn("failed to push report", "error", err)
			status, terminal := reportTerminalStatus(err)
			if terminal {
				// The panel will never accept this batch (disabled or migrated
				// node). Clear the retry slot so the next flush can send newer
				// traffic under a fresh report_id.
				s.tracker.CompleteTrafficReport(batch.ReportID)
				warnTerminalReportDropped(batch, status)
				s.pushBackoff.onSuccess()
			} else {
				if len(traffic) > 0 {
					// Re-queue the immutable failed batch so the retry resends the
					// exact same payload under its original idempotency key.
					s.tracker.RestoreTrafficBatch(batch)
				}
				s.pushBackoff.onFailure()
			}
			if aliveIPs != nil {
				s.tracker.RestoreAliveIPs(tracker.ConsumerReport, aliveIPs)
			}
			return
		}
		s.tracker.CompleteTrafficReport(batch.ReportID)
		s.pushBackoff.onSuccess()
		nlog.ReportPushed(len(traffic), len(online))
	}()
}

// finishPush retires an async push handle in the order shutdown waiters rely
// on: close the handle so waiters observe completion, clear it so no stale
// handle is reused, then release pushActive for the next async push.
func (s *Service) finishPush(done chan struct{}) {
	close(done)
	s.pushDone.Store(nil)
	s.pushActive.Store(false)
}

// pushReportSync is used only during shutdown to ensure final data is sent.
// It uses a short bound so Service.Run finishes well inside the orchestrator's
// 15s node-stop budget (kernel.Stop still needs its own drain window).
func (s *Service) pushReportSync() {
	if !s.sink.SupportsReporting() {
		return
	}
	// Wait for an in-flight async push to finish so a failed batch restored to
	// retryBatch (under its original report_id) is included in the final flush.
	// If the async push is still stuck at the deadline, skip the final report:
	// draining the tracker now would race the async goroutine's RestoreTrafficBatch
	// and send a split/merged batch under a new id.
	if !s.waitPushIdle(finalReportTimeout) {
		nlog.Core().Warn("final report skipped: async report still in flight after timeout",
			"timeout", finalReportTimeout)
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), finalReportTimeout)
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
		status, terminal := reportTerminalStatus(err)
		if terminal {
			// The panel permanently rejected this batch. Drop it so the
			// pending flush below can still deliver newer traffic.
			s.tracker.CompleteTrafficReport(batch.ReportID)
			warnTerminalReportDropped(batch, status)
		} else if len(traffic) > 0 {
			// Keep the immutable failed batch (and its report_id) for a
			// possible retry instead of dropping the final traffic.
			s.tracker.RestoreTrafficBatch(batch)
		}
		if aliveIPs != nil {
			s.tracker.RestoreAliveIPs(tracker.ConsumerReport, aliveIPs)
		}
		if !terminal {
			return
		}
	} else {
		s.tracker.CompleteTrafficReport(batch.ReportID)
	}

	// If the first flush drained a queued retryBatch, any newer deltas that
	// accumulated in pendingTraffic while the retry was waiting must also be
	// flushed under a fresh report_id before the service exits.
	if next := s.tracker.FlushTrafficBatch(); len(next.Traffic) > 0 {
		nextPayload := s.buildReportPayload(next.Traffic, next.ReportID, nil, online, status, metrics)
		nextCtx, nextCancel := context.WithTimeout(context.Background(), finalReportBatchTimeout)
		defer nextCancel()
		if err := s.reportWithContext(nextCtx, nextPayload); err != nil {
			nlog.Core().Warn("failed to push final pending report", "error", err)
			if status, terminal := reportTerminalStatus(err); terminal {
				s.tracker.CompleteTrafficReport(next.ReportID)
				warnTerminalReportDropped(next, status)
			} else {
				s.tracker.RestoreTrafficBatch(next)
			}
			return
		}
		s.tracker.CompleteTrafficReport(next.ReportID)
	}
}

// waitPushIdle waits until no async report is in flight or the timeout
// expires. It reports whether the service became idle within the deadline.
func (s *Service) waitPushIdle(timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for {
		if done := s.pushDone.Load(); done != nil {
			remaining := time.Until(deadline)
			if remaining <= 0 {
				select {
				case <-*done:
					return true
				default:
					return false
				}
			}
			timer := time.NewTimer(remaining)
			select {
			case <-*done:
				timer.Stop()
				return true
			case <-timer.C:
				// Re-check in case the handle closed concurrently with the timer.
				select {
				case <-*done:
					return true
				default:
					return false
				}
			}
		}
		if !s.pushActive.Load() {
			return true
		}
		// pushActive is acquired just before the handle is published. Poll that
		// tiny window instead of misreading it as an idle service.
		if !time.Now().Before(deadline) {
			return false
		}
		time.Sleep(10 * time.Millisecond)
	}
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

// computeConfigHash fingerprints runtime settings, defaulting to inclusion of
// new fields. REST and WS use the same representation; their sync intervals
// are carried separately and never require a kernel reload.
func computeConfigHash(cfg *model.NodeSpec) string {
	if cfg == nil {
		return ""
	}
	hashCfg := *cfg
	hashCfg.KernelType = ""                     // single-kernel sing-box, including validation
	hashCfg.AutoTLS, hashCfg.Domain = false, "" // legacy top-level fields, not CertConfig
	hashCfg.Plugin = ""                         // sing-box only warns about unsupported SS inbound plugins
	if hashCfg.CertConfig != nil && cert.IsEmptyOverride(*hashCfg.CertConfig) {
		hashCfg.CertConfig = nil
	}
	// A panel route ID is metadata. Match, action and rule order still matter.
	hashCfg.Routes = append([]model.RouteRule(nil), cfg.Routes...)
	for i := range hashCfg.Routes {
		hashCfg.Routes[i].ID = 0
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

func validateNodeRuntime(cfg *config.Config, kcfgSupported []string, spec *model.NodeSpec, tls kernel.TLSCert, users []model.UserSpec) error {
	if spec == nil {
		return fmt.Errorf("node spec is nil")
	}
	if !containsString(kcfgSupported, spec.Protocol) {
		return fmt.Errorf("protocol %q is not supported by kernel %q", spec.Protocol, cfg.Kernel.Type)
	}
	// snell unsafe-raw uses a plaintext first record that cannot be
	// trial-decrypted per PSK; a multi-user inbound would attribute every
	// connection to the first user. Reject it before the kernel starts.
	if strings.EqualFold(strings.TrimSpace(spec.Protocol), "snell") &&
		strings.EqualFold(strings.TrimSpace(spec.SnellMode), "unsafe-raw") &&
		len(users) > 1 {
		return fmt.Errorf("snell: unsafe-raw mode supports only a single user, got %d", len(users))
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
		// Trojan may terminate TLS upstream (CDN/Nginx) when panel omits
		// cert_config or explicitly sets cert_mode to empty/"none".
		if spec.CertConfig == nil {
			return false
		}
		mode := strings.ToLower(strings.TrimSpace(spec.CertConfig.CertMode))
		if mode == "" || mode == "none" {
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
			// Trojan may terminate TLS upstream (CDN/Nginx) when panel omits
			// cert_config or leaves cert_mode empty/"none".
			mode := ""
			if spec.CertConfig != nil {
				mode = strings.ToLower(strings.TrimSpace(spec.CertConfig.CertMode))
			}
			if mode != "" && mode != "none" {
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
	if dest != "" {
		fallbackPort := 443
		switch value := spec.TLSSettings["server_port"].(type) {
		case int:
			if value > 0 {
				fallbackPort = value
			}
		case int32:
			if value > 0 {
				fallbackPort = int(value)
			}
		case int64:
			if value > 0 {
				fallbackPort = int(value)
			}
		case float64:
			if value == float64(int(value)) && value > 0 {
				fallbackPort = int(value)
			}
		case string:
			if port, err := strconv.Atoi(strings.TrimSpace(value)); err == nil && port > 0 {
				fallbackPort = port
			}
		}
		if _, _, err := model.ParseRealityDest(dest, fallbackPort); err != nil {
			return fmt.Errorf("tls_settings.dest is invalid: %w", err)
		}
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
