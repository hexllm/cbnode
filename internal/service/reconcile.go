package service

import (
	"context"
	"maps"
	"time"

	"github.com/hexllm/cbnode/internal/config"
	"github.com/hexllm/cbnode/internal/model"
	"github.com/hexllm/cbnode/internal/nlog"
)

const (
	onlineUserReconcileInterval = time.Minute
	maxReconcileBackoff         = 30 * time.Second
)

// reconcileState is owned by the service loop. A completion may acknowledge
// only the request it actually observed when the fetch started.
type reconcileState struct {
	requested uint64
	completed uint64
	delay     time.Duration
	next      time.Time
}

func (r *reconcileState) pending() bool { return r.requested != r.completed }

func (r *reconcileState) request() { r.requested++ }

func (r *reconcileState) ready(now time.Time) bool {
	return r.pending() && !now.Before(r.next)
}

func (r *reconcileState) finish(now time.Time, seq uint64, success bool) {
	if success {
		if seq > r.completed {
			r.completed = seq
		}
		r.delay = 0
		r.next = time.Time{}
		return
	}
	if !r.pending() {
		r.request()
	}
	r.delay = min(maxReconcileBackoff, max(time.Second, r.delay*2))
	r.next = now.Add(r.delay)
}

func (s *Service) requestWSResync(ctx context.Context, reason string) {
	if s.source == nil || !s.source.SupportsPolling() {
		return
	}
	s.userReconcile.request()
	nlog.Core().Debug("scheduling REST user reconciliation", "reason", reason)
	s.startDueReconcile(ctx, time.Now())
}

func (s *Service) requestFullPoll(ctx context.Context) {
	if s.source == nil || !s.source.SupportsPolling() {
		return
	}
	s.configReconcile.request()
	s.userReconcile.request()
	s.startDueReconcile(ctx, time.Now())
}

func (s *Service) onOnlineUserReconcileTick(ctx context.Context, now time.Time) {
	if s.wsClient != nil && s.wsClient.IsConnected() && s.source != nil && s.source.SupportsPolling() {
		// Leave an in-flight or backed-off reconciliation alone. It already
		// promises a user read, so another periodic sequence is unnecessary.
		if !s.userReconcile.pending() {
			s.userReconcile.request()
		}
		s.startDueReconcile(ctx, now)
	}
}

func (s *Service) startDueReconcile(ctx context.Context, now time.Time) {
	if ctx.Err() != nil || s.source == nil || !s.source.SupportsPolling() {
		return
	}
	configDue := s.fullPoll == nil && s.configReconcile.ready(now)
	usersDue := !s.userSlotBusy() && s.userReconcile.ready(now)
	base := pullResult{startUserVer: s.userVersion, startConfigVer: s.configVersion}
	if s.machineMailbox != nil {
		base.mailboxVersion = s.machineMailbox.Version()
	}
	if configDue {
		round := &pollRound{}
		s.fullPoll = round
		result := base
		result.round = round
		result.request = s.configReconcile.requested
		go s.fetchConfig(ctx, result)
	}
	if usersDue {
		s.userPullActive = true
		base.round = s.fullPoll
		base.request = s.userReconcile.requested
		base.usersResult = true
		// A 304 cannot establish a missing baseline.
		full := !s.hasUserBaseline()
		go s.fetchUsers(ctx, base, full)
	}
}

func (s *Service) userSlotBusy() bool {
	return s.userPullActive || s.fullPoll != nil && s.fullPoll.users != nil
}

func (s *Service) hasUserBaseline() bool {
	if s.machineMailbox != nil {
		return s.machineMailbox.HasUserBaseline()
	}
	return !s.userBaselineLost && s.lastUsers != nil
}

func (s *Service) fetchConfig(ctx context.Context, result pullResult) {
	cfg, err := s.source.PollConfig(ctx)
	result.config, result.acceptConfig, result.configErr = cfg.Spec, cfg.Accept, err
	result.intervals = cfg.Intervals
	result.configHash = computeConfigHash(cfg.Spec)
	s.sendPullResult(ctx, result)
}

func (s *Service) fetchUsers(ctx context.Context, result pullResult, full bool) {
	users, err := s.source.PollUsers(ctx, full)
	result.users, result.acceptUsers, result.usersErr = users.Users, users.Accept, err
	if result.users != nil {
		result.userHash = computeUserHash(result.users)
	}
	s.sendPullResult(ctx, result)
}

func (s *Service) sendPullResult(ctx context.Context, result pullResult) {
	select {
	case s.pullResults <- result:
	case <-ctx.Done():
	}
}

// nextReconcile returns the next useful retry deadline. Busy slots are
// woken by results instead of timer polling. Other pending work gets its own
// deadline even when its sibling resource is slow or failed.
func (s *Service) nextReconcile(now time.Time) (time.Duration, bool) {
	var next time.Time
	pending := false
	for _, slot := range []struct {
		busy  bool
		state *reconcileState
	}{{s.fullPoll != nil, &s.configReconcile}, {s.userSlotBusy(), &s.userReconcile}} {
		if slot.busy || !slot.state.pending() {
			continue
		}
		if at := slot.state.next; at.IsZero() || !at.After(now) {
			return 0, true
		} else if !pending || at.Before(next) {
			next, pending = at, true
		}
	}
	return next.Sub(now), pending
}

// handlePollCompletion joins independent results only for granting users.
// A staged result has already done all it can do on the previous config.
func (s *Service) handlePollCompletion(ctx context.Context, now time.Time, result pullResult) {
	if result.usersResult {
		s.userPullActive = false
		s.handleUserPoll(ctx, now, result)
		return
	}

	round := result.round
	if round == nil || round != s.fullPoll {
		return
	}
	s.fullPoll = nil
	outcome := s.applyRESTConfig(ctx, result)
	applied := outcome == configPollApplied
	if outcome != configPollStale {
		s.configBlocked = !applied
	}
	s.configReconcile.finish(now, result.request, applied)
	if round.users != nil {
		users := *round.users
		// A failed or superseded config result cannot approve staged grants.
		ok := applied && s.canGrantRESTUsers(users) && s.applyRESTUsers(ctx, users)
		s.finishUserPoll(now, users, ok)
	}
}

func (s *Service) handleUserPoll(ctx context.Context, now time.Time, r pullResult) {
	if r.usersErr != nil {
		nlog.Core().Warn("poll users failed", "error", r.usersErr)
		s.finishUserPoll(now, r, false)
		return
	}
	if !s.userResultCurrent(r) {
		s.finishUserPoll(now, r, false)
		return
	}
	if r.users == nil {
		s.finishUserPoll(now, r, s.hasUserBaseline())
		return
	}
	if s.canGrantRESTUsers(r) {
		s.finishUserPoll(now, r, s.applyRESTUsers(ctx, r))
		return
	}
	// A pure revocation is independently complete. A mixed result must
	// retain old data for still-valid identities, then wait before granting.
	retained := retainAuthorizedUsers(s.lastUsers, r.users)
	if computeUserHash(retained) == r.userHash {
		s.finishUserPoll(now, r, s.applyRESTUsers(ctx, r))
		return
	}
	if len(retained) != len(s.lastUsers) && !s.applyRevocations(ctx, &r, retained) {
		s.finishUserPoll(now, r, false)
		return
	}
	if s.fullPoll != nil && s.userResultCurrent(r) {
		s.fullPoll.users = &r
		return
	}
	s.finishUserPoll(now, r, false)
}

func (s *Service) finishUserPoll(now time.Time, r pullResult, ok bool) {
	if !ok && r.revokedOnly {
		// A staged candidate keeps its callback while it can still commit.
		// If it can't, the old validator no longer represents local users.
		s.invalidateUsersETag()
	}
	s.userReconcile.finish(now, r.request, ok)
}

func (s *Service) canGrantRESTUsers(r pullResult) bool {
	return s.fullPoll == nil && !s.configBlocked && s.lastConfig != nil &&
		(s.machineMailbox == nil || s.machineMailbox.RESTConfigCurrent(r.mailboxVersion.Config))
}

// userResultCurrent handles both WS events waiting in the mailbox and applied
// snapshots from the service loop. The mailbox is the event-order authority
// when present; the service version also protects non-mailbox sources.
func (s *Service) userResultCurrent(r pullResult) bool {
	return r.startUserVer == s.userVersion &&
		(s.machineMailbox == nil || s.machineMailbox.RESTUsersCurrent(r.mailboxVersion.Users))
}

func (s *Service) configResultCurrent(r pullResult) bool {
	return r.startConfigVer == s.configVersion &&
		(s.machineMailbox == nil || s.machineMailbox.RESTConfigCurrent(r.mailboxVersion.Config))
}

type configPollOutcome uint8

const (
	configPollStale configPollOutcome = iota
	configPollFailed
	configPollApplied
)

func (s *Service) applyRESTConfig(ctx context.Context, r pullResult) configPollOutcome {
	if !s.configResultCurrent(r) {
		return configPollStale
	}
	if r.configErr != nil {
		nlog.Core().Warn("poll config failed", "error", r.configErr)
		return configPollFailed
	}
	if r.config == nil {
		// The validator still represents lastConfig. It can also confirm
		// that the panel reverted a failed candidate to this applied config.
		if s.lastConfig == nil {
			return configPollFailed
		}
		return configPollApplied
	}
	applied := s.applyConfigSnapshot(ctx, r.config, r.configHash)
	current := s.configResultCurrent(r)
	if applied {
		s.configVersion++
	}
	if !current {
		// A WS update arrived during processing. If the REST snapshot was
		// installed, the old validator may no longer describe it.
		if applied {
			s.invalidateConfigETag()
		}
		return configPollStale
	}
	if !applied {
		return configPollFailed
	}
	s.acceptSyncIntervals(r.intervals)
	if r.acceptConfig != nil {
		r.acceptConfig()
	}
	return configPollApplied
}

func (s *Service) applyConfigSnapshot(ctx context.Context, cfg *model.NodeSpec, hash string) bool {
	if hash == s.lastConfigHash {
		return true
	}
	if err := validateNodeRuntime(s.cfg, s.kernel.Protocols(), cfg, s.cert.TLSCert(), s.snapshotUsers()); err != nil {
		nlog.Core().Warn("runtime config validation failed", "error", err)
		return false
	}
	s.cfgMu.RLock()
	prevLevel := s.cfg.Kernel.LogLevel
	prevCertCfg := s.cfg.Cert
	s.cfgMu.RUnlock()
	restoreLogLevel := func() {
		s.cfgMu.Lock()
		changed := s.cfg.Kernel.LogLevel != prevLevel
		if changed {
			s.cfg.Kernel.LogLevel = prevLevel
		}
		s.cfgMu.Unlock()
		if changed {
			s.kernel.SetLogLevel(prevLevel)
		}
	}
	if _, err := s.applyRemoteOverrides(ctx, cfg); err != nil {
		restoreLogLevel()
		nlog.Core().Warn("runtime config override failed", "error", err)
		return false
	}
	prevConfig, prevHash, prevLog := s.lastConfig, s.lastConfigHash, s.nodeLog
	s.metricsMu.Lock()
	s.lastConfig = cfg
	s.metricsMu.Unlock()
	s.lastConfigHash = hash
	s.nodeLog = nlog.ForNode(cfg.Protocol, cfg.ServerPort)
	if s.applyChanges(ctx, true) {
		return true
	}
	nlog.Core().Warn("config apply failed, rolling back config state for retry")
	s.metricsMu.Lock()
	s.lastConfig = prevConfig
	s.metricsMu.Unlock()
	s.lastConfigHash, s.nodeLog = prevHash, prevLog
	// A successful override may already have replaced the manager's material.
	// Restore it first, then the log level. Both run even when the certificate
	// rollback fails; on failure the service config keeps the new value because
	// that is the state the manager was left in.
	s.cfgMu.RLock()
	certChanged := !sameCertConfig(s.cfg.Cert, prevCertCfg)
	s.cfgMu.RUnlock()
	if certChanged {
		if _, err := s.cert.Reconfigure(ctx, prevCertCfg); err != nil {
			nlog.Core().Error("failed to restore previous cert config after config apply failure; keeping current certificate", "error", err)
		} else {
			s.cfgMu.Lock()
			s.cfg.Cert = prevCertCfg
			s.cfgMu.Unlock()
		}
	}
	restoreLogLevel()
	return false
}

// sameCertConfig compares two CertConfig values. CertConfig contains a map
// (DNSEnv), so the struct is not directly comparable, but every field matters
// when deciding whether a cert override needs to be rolled back.
func sameCertConfig(a, b config.CertConfig) bool {
	return a.AutoTLS == b.AutoTLS &&
		a.Domain == b.Domain &&
		a.Email == b.Email &&
		a.CertFile == b.CertFile &&
		a.KeyFile == b.KeyFile &&
		a.CertDir == b.CertDir &&
		a.HTTPPort == b.HTTPPort &&
		a.CertMode == b.CertMode &&
		a.DNSProvider == b.DNSProvider &&
		maps.Equal(a.DNSEnv, b.DNSEnv) &&
		a.CertContent == b.CertContent &&
		a.KeyContent == b.KeyContent
}

// retainAuthorizedUsers keeps only still-authorized (ID, UUID) pairs with
// their original limits. A replacement UUID does not authorize the old one.
func retainAuthorizedUsers(current, wanted []model.UserSpec) []model.UserSpec {
	type identity struct {
		id   int
		uuid string
	}
	allowed := make(map[identity]struct{}, len(wanted))
	for _, u := range wanted {
		allowed[identity{u.ID, u.UUID}] = struct{}{}
	}
	retained := make([]model.UserSpec, 0, len(current))
	for _, u := range current {
		if _, ok := allowed[identity{u.ID, u.UUID}]; ok {
			retained = append(retained, u)
		}
	}
	return retained
}

func (s *Service) applyRevocations(ctx context.Context, r *pullResult, retained []model.UserSpec) bool {
	if s.machineMailbox != nil {
		version, ok := s.machineMailbox.DiscardRESTUserBaseline(r.mailboxVersion.Users)
		if !ok {
			return false
		}
		r.mailboxVersion.Users = version
	}
	s.userBaselineLost = true
	if !s.applyUserUpdateWithRollback(ctx, retained, computeUserHash(retained), retained) {
		return false
	}
	r.revokedOnly = true
	// Advance the staged result only past our own subset apply. A WS update
	// still invalidates it via the mailbox version above.
	r.startUserVer = s.userVersion
	return true
}

func (s *Service) applyRESTUsers(ctx context.Context, r pullResult) bool {
	if !s.userResultCurrent(r) {
		return false
	}
	var version uint64
	if s.machineMailbox != nil {
		var ok bool
		version, ok = s.machineMailbox.AcceptRESTUsers(r.mailboxVersion.Users, r.users)
		if !ok {
			return false
		}
	}
	if r.userHash != s.lastUserHash || s.needsUserStart(r.users) {
		retained := retainAuthorizedUsers(s.lastUsers, r.users)
		if len(retained) == len(s.lastUsers) {
			retained = nil // Non-revocation failures keep the existing rollback.
		}
		if !s.applyUserUpdateWithRollback(ctx, r.users, r.userHash, retained) {
			s.userBaselineLost = true
			if s.machineMailbox != nil {
				s.machineMailbox.RejectUsers(version)
			}
			return false
		}
	}
	s.userBaselineLost = false
	if s.machineMailbox != nil && !s.machineMailbox.RESTUsersCurrent(version) {
		// A newer event arrived during the apply. It will be drained using
		// the installed REST users as its merge base, but this ETag is stale.
		s.invalidateUsersETag()
		return false
	}
	if r.acceptUsers != nil {
		r.acceptUsers()
	}
	return true
}

func (s *Service) invalidateConfigETag() {
	if source, ok := s.source.(interface{ InvalidateConfigETag() }); ok {
		source.InvalidateConfigETag()
	}
}

func (s *Service) invalidateUsersETag() {
	if source, ok := s.source.(interface{ InvalidateUsersETag() }); ok {
		source.InvalidateUsersETag()
	}
}
