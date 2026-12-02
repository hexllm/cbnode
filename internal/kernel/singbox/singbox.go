package singbox

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strconv"
	"sync"
	"time"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/option"
	singJSON "github.com/sagernet/sing/common/json"
	"github.com/sagernet/sing/service"
	"golang.org/x/time/rate"

	"github.com/hexllm/cbnode/internal/config"
	"github.com/hexllm/cbnode/internal/kernel"
	"github.com/hexllm/cbnode/internal/model"
	"github.com/hexllm/cbnode/internal/nlog"
)

// drainTimeout is how long stop()/recycleOldBox wait for in-flight connections
// to finish naturally before hard-closing the instance.
const drainTimeout = 5 * time.Second

// SingBox implements kernel.Kernel by embedding sing-box as a Go library.
//
// Upstream sing-box (v1.14+) exposes no hot-swap APIs for users or rules
// (no UpdatableInbound / Router.UpdateRules / InboundManager.Remove), so any
// config, rule or user-list change is applied through startLocked's smooth
// restart: the old instance drains and closes in the background while the new
// instance starts (listeners share the port via reuse_addr during overlap).
type SingBox struct {
	cfg config.KernelConfig

	mu     sync.RWMutex
	box    *box.Box
	ctx    context.Context
	cancel context.CancelFunc

	users      []model.UserSpec
	nodeConfig *model.NodeSpec
	tls        kernel.TLSCert

	// connTracker is our lightweight in-process byte/IP tracker.
	// Created fresh on every full (re)start; a no-change Reload keeps it.
	connTracker *ConnTracker

	// Device snapshots belong to this logical node, not to a tracker generation.
	deviceSnapshot *globalDeviceSnapshot

	// speedLimitFunc resolves a user UUID to a *rate.Limiter.
	// Set once by SetSpeedLimitFunc and forwarded to every new ConnTracker.
	speedLimitFunc func(string) *rate.Limiter

	// deviceLimitFunc resolves a user UUID to (limit, hasLimit) for gate-keeping.
	// Set once by SetDeviceLimitFunc and forwarded to every new ConnTracker.
	deviceLimitFunc func(string) (int, bool)

	// trackerRegistered prevents duplicate AppendTracker calls on the same
	// Router instance during Reload. Reset to false on full restart.
	trackerRegistered bool

	// customHash fingerprints the outbounds + route rule_sets + custom_config
	// content of the last full build. Reload compares against it: those
	// sections cannot be hot-swapped, so any change forces a full Start rebuild.
	customHash string

	// remoteLists fetches/caches remote plain-text domain lists referenced by
	// dns unlock rules. Created lazily on start when ConfigDir is set; closed on
	// stop so no retry goroutine outlives the kernel.
	remoteLists *RemoteListManager
}

func New(cfg config.KernelConfig) *SingBox {
	return &SingBox{cfg: cfg, deviceSnapshot: newGlobalDeviceSnapshot(time.Now)}
}

var _ kernel.Kernel = (*SingBox)(nil)

func (s *SingBox) Protocols() []string {
	return []string{"shadowsocks", "trojan", "anytls", "snell"}
}

func (s *SingBox) Start(nodeConfig *model.NodeSpec, users []model.UserSpec, tls kernel.TLSCert) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.startLocked(nodeConfig, users, tls)
}

// SetLogLevel applies a panel-delivered kernel log level. sing-box reads the
// level at startup, so a running kernel is smoothly restarted with the same
// node config/users/TLS.
func (s *SingBox) SetLogLevel(level string) {
	if level == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cfg.LogLevel == level {
		return
	}
	s.cfg.LogLevel = level
	if s.box == nil || s.nodeConfig == nil {
		return
	}
	if err := s.startLocked(s.nodeConfig, s.users, s.tls); err != nil {
		nlog.Core().Warn("sing-box: failed to apply log level", "level", level, "error", err)
	}
}

// startLocked performs a full (re)start. Caller must hold s.mu.
func (s *SingBox) startLocked(nodeConfig *model.NodeSpec, users []model.UserSpec, tls kernel.TLSCert) error {
	// Never start a user-less inbound. For SS2022 this would make sing-box
	// accept the server_key as a single implicit user (traffic attributed to
	// nobody); for other protocols it fails deep inside the config build.
	// The service stops the kernel when the user set reaches zero instead.
	if len(users) == 0 {
		return fmt.Errorf("sing-box: refusing to start with an empty user set")
	}
	cfgMap, unlock := buildConfigPlan(s.cfg, nodeConfig, users, tls)
	data, err := json.Marshal(cfgMap)
	if err != nil {
		return fmt.Errorf("marshal config: %w", err)
	}

	// Ensure remote domain-list cache files exist (placeholders if needed) and
	// reconcile fetch/retry goroutines BEFORE sing-box loads the local rule_sets.
	if s.cfg.ConfigDir != "" {
		if s.remoteLists == nil {
			// The manager itself owns the "rulesets" subdirectory (see Path),
			// keeping the write path identical to rule_set.path in the config.
			s.remoteLists = NewRemoteListManager(s.cfg.ConfigDir, 0)
		}
		s.remoteLists.Sync(unlock.listURLs)
	}

	nlog.Core().Debug("sing-box config generated", "len", len(data))

	ctx, cancel := context.WithCancel(context.Background())
	ctx = include.Context(ctx)
	// Add cbnode's multi-PSK Snell v6 inbound ("cb-snell-multi") to this
	// instance's registry before options are unmarshaled.
	registerSnellMultiInbound(ctx)

	opts, err := singJSON.UnmarshalExtendedContext[option.Options](ctx, data)
	if err != nil {
		cancel()
		return fmt.Errorf("parse sing-box options: %w", err)
	}

	// Save old state before creating the new instance.
	oldBox := s.box
	oldCancel := s.cancel
	oldTracker := s.connTracker

	instance, err := box.New(box.Options{
		Context: ctx,
		Options: opts,
	})
	if err != nil {
		cancel()
		return fmt.Errorf("create sing-box instance: %w", err)
	}

	// Recycle the old instance in background (drain then close) BEFORE the new
	// instance starts: experimental.cache_file is backed by bbolt, which holds
	// an exclusive file lock for the whole instance lifetime. The new instance
	// can only open cache.db after the old one closes it (its Start retries the
	// lock for ~10s, comfortably covering the ≤ drainTimeout drain window).
	// box.New above already validated the config, so a bad config still leaves
	// the old instance untouched.
	if oldBox != nil {
		go recycleOldBox(oldBox, oldCancel, oldTracker)
	}

	if err := instance.Start(); err != nil {
		instance.Close()
		cancel()
		if oldBox != nil {
			// The old instance is already being recycled and may be closed.
			// Try to rebuild once from the last good config so a failed
			// update does not take the node fully offline. Clear the stale
			// handle first: the recursive startLocked then sees oldBox==nil
			// and cannot loop, and IsRunning() never reports a dead box.
			prevNodeConfig, prevUsers, prevTLS := s.nodeConfig, s.users, s.tls
			s.box = nil
			s.ctx = nil
			s.cancel = nil
			s.connTracker = nil
			s.users = nil
			s.nodeConfig = nil
			s.tls = kernel.TLSCert{}
			s.customHash = ""
			s.trackerRegistered = false
			if prevNodeConfig != nil {
				nlog.Core().Error("sing-box: start failed, attempting rollback to previous config", "error", err)
				if rbErr := s.startLocked(prevNodeConfig, prevUsers, prevTLS); rbErr != nil {
					nlog.Core().Error("sing-box: rollback start also failed, node offline", "error", rbErr)
					return fmt.Errorf("start sing-box: %w (rollback failed: %v)", err, rbErr)
				}
				return fmt.Errorf("start sing-box: %w (rolled back to previous config): %w", err, kernel.ErrRolledBack)
			}
		}
		return fmt.Errorf("start sing-box: %w", err)
	}

	// New instance started successfully — swap state.
	s.box = instance
	s.ctx = ctx
	s.cancel = cancel
	s.users = users
	s.nodeConfig = nodeConfig
	s.tls = tls
	s.customHash = s.customFingerprint(cfgMap)

	// Fresh tracker on full restart, sharing only the node's device snapshot.
	s.connTracker = s.initializeConnTracker(users)

	s.trackerRegistered = false
	s.registerTracker(ctx)

	nlog.Core().Debug("sing-box started", "users", len(users))
	return nil
}

// recycleOldBox gracefully shuts down a previous sing-box instance in the
// background. It waits for in-flight connections to drain, then hard-closes.
// This avoids blocking the new instance's startup.
//
// Upstream sing-box exposes no way to close only the old listeners
// (InboundManager has no Close/Remove), so the old instance keeps its listen
// sockets until Box.Close(). With reuse_addr the kernel may hand new
// connections to either instance during the drain window; those served by the
// old instance use the previous config and end when it is closed (≤ drainTimeout).
func recycleOldBox(oldBox *box.Box, oldCancel context.CancelFunc, oldTracker *ConnTracker) {
	// Step 1: drain in-flight connections (best-effort).
	if oldTracker != nil {
		deadline := time.Now().Add(drainTimeout)
		for time.Now().Before(deadline) {
			if oldTracker.ActiveCount() == 0 {
				break
			}
			time.Sleep(100 * time.Millisecond)
		}
	}

	// Step 2: hard-close everything (listeners, routers, outbounds, connections).
	oldBox.Close()
	if oldCancel != nil {
		oldCancel()
	}
	nlog.Core().Debug("sing-box: old instance recycled")
}

// customFingerprint hashes the config sections that cannot be hot-swapped:
// the final outbound list (panel custom_outbounds + static custom_outbound +
// anything merged from custom_config), the route rule_set definitions (new
// geoip/geosite rule_set tags must be loaded by a full rebuild) and the
// custom_config file content itself.
// Inbounds/users are excluded — they are covered by the node-config hash.
func (s *SingBox) customFingerprint(cfgMap M) string {
	h := sha256.New()
	if data, err := json.Marshal(cfgMap["outbounds"]); err == nil {
		h.Write(data)
	}
	if route, ok := cfgMap["route"].(M); ok {
		if data, err := json.Marshal(route["rule_set"]); err == nil {
			h.Write(data)
		}
	}
	if s.cfg.CustomConfig != "" {
		if custom, err := kernel.LoadCustomConfig(s.cfg.CustomConfig); err == nil {
			if data, err := json.Marshal(custom); err == nil {
				h.Write(data)
			}
		}
	}
	return hex.EncodeToString(h.Sum(nil))
}

// Reload applies panel changes. Upstream sing-box has no in-place rule or
// inbound update API, so any routing/config/TLS/user change goes through
// startLocked's smooth restart (old instance drains in the background while
// the new one starts). Rule changes are part of the NodeSpec hash and can
// never be silently skipped. When nothing changed, only the tracker's user
// map is refreshed (limits may have changed).
func (s *SingBox) Reload(nodeConfig *model.NodeSpec, users []model.UserSpec, tls kernel.TLSCert) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.box == nil {
		return fmt.Errorf("not running")
	}

	cfgMap := buildConfig(s.cfg, nodeConfig, users, tls)

	// Custom outbounds / custom_config changes cannot be applied in place:
	// new route rules may reference outbounds that only a full rebuild
	// creates. Detect them via fingerprint and fall back to a full Start.
	if fp := s.customFingerprint(cfgMap); fp != s.customHash {
		nlog.Core().Info("sing-box: custom outbounds/config changed, full restart")
		return s.startLocked(nodeConfig, users, tls)
	}

	// NodeSpec carries routes, custom rules, ports, protocol, transport, TLS
	// settings, etc.; ComputeHash also covers the user identities. Any change
	// here (including routing rules) requires a full smooth restart because
	// upstream sing-box cannot update rules or rebuild inbounds in place.
	tlsChanged := !bytes.Equal(s.tls.CertPEM, tls.CertPEM) || !bytes.Equal(s.tls.KeyPEM, tls.KeyPEM)
	configChanged := tlsChanged || s.nodeConfig == nil || kernel.ComputeHash(nodeConfig, users) != kernel.ComputeHash(s.nodeConfig, s.users)
	if configChanged {
		nlog.Core().Info("sing-box: configuration changed, full restart")
		return s.startLocked(nodeConfig, users, tls)
	}

	// Nothing structural changed — only user limits may differ. The Router
	// and its trackers stay alive; refresh the UUID→userID map in place.
	if s.connTracker != nil {
		s.connTracker.SetUserMap(buildUserMap(users))
	}

	nlog.Core().Debug("sing-box reloaded (no structural change)", "users", len(users))
	s.users = users
	s.nodeConfig = nodeConfig
	s.tls = tls
	return nil
}

// initializeConnTracker builds one tracker generation with node-wide device state.
func (s *SingBox) initializeConnTracker(users []model.UserSpec) *ConnTracker {
	if s.deviceSnapshot == nil {
		s.deviceSnapshot = newGlobalDeviceSnapshot(time.Now)
	}
	tracker := newConnTracker(s.deviceSnapshot)
	tracker.SetUserMap(buildUserMap(users))
	if s.speedLimitFunc != nil {
		tracker.SetSpeedLimitFunc(s.speedLimitFunc)
	}
	if s.deviceLimitFunc != nil {
		tracker.SetDeviceLimitFunc(s.deviceLimitFunc)
	}
	return tracker
}

// registerTracker wires the ConnTracker to the current Router exactly once.
// The ConnTracker handles both byte counting and optional rate limiting
// in a single wrapper, so no additional trackers are needed.
func (s *SingBox) registerTracker(ctx context.Context) {
	if s.trackerRegistered {
		return
	}
	router := service.FromContext[adapter.Router](ctx)
	if router == nil {
		return
	}
	if s.connTracker != nil {
		router.AppendTracker(s.connTracker)
	}
	s.trackerRegistered = true
}

func (s *SingBox) Stop() {
	// Snapshot the handles and clear all state under the lock, then drain
	// and close OUTSIDE the lock: the drain can take up to drainTimeout and
	// must not block IsRunning/GetUserTraffic, and readers must never observe
	// a half-stopped kernel (box gone but stale users/tracker still set).
	s.mu.Lock()
	boxToClose := s.box
	cancelFn := s.cancel
	tracker := s.connTracker
	remoteLists := s.remoteLists
	s.box = nil
	s.ctx = nil
	s.cancel = nil
	s.connTracker = nil
	s.users = nil
	s.nodeConfig = nil
	s.tls = kernel.TLSCert{}
	s.customHash = ""
	s.trackerRegistered = false
	s.remoteLists = nil
	s.mu.Unlock()

	// Cancel remote-list fetch/retry goroutines even if the box failed to start.
	if remoteLists != nil {
		remoteLists.Close()
	}
	if boxToClose == nil {
		return
	}

	// Step 1: wait for in-flight connections to drain naturally (best-effort).
	// Upstream sing-box has no inbound-only close API, so listeners stay open
	// during the drain window; Box.Close() below tears down everything.
	if tracker != nil {
		deadline := time.Now().Add(drainTimeout)
		for time.Now().Before(deadline) {
			if tracker.ActiveCount() == 0 {
				break
			}
			time.Sleep(100 * time.Millisecond)
		}
	}

	// Step 2: hard-close everything that is still open.
	boxToClose.Close()
	if cancelFn != nil {
		cancelFn()
	}
}

func (s *SingBox) IsRunning() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.box != nil
}

// connTrackerSafe returns the current connTracker under the instance lock.
func (s *SingBox) connTrackerSafe() *ConnTracker {
	s.mu.Lock()
	ct := s.connTracker
	s.mu.Unlock()
	return ct
}

// SetSpeedLimitFunc configures per-user bandwidth throttling.
func (s *SingBox) SetSpeedLimitFunc(fn func(uuid string) *rate.Limiter) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.speedLimitFunc = fn
	if s.connTracker != nil {
		s.connTracker.SetSpeedLimitFunc(fn)
	}
}

// SetDeviceLimitFunc configures per-user device limit gate-keeping.
// Connections exceeding the limit are rejected at connect time.
func (s *SingBox) SetDeviceLimitFunc(fn func(uuid string) (int, bool)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.deviceLimitFunc = fn
	if s.connTracker != nil {
		s.connTracker.SetDeviceLimitFunc(fn)
	}
}

// UpdateGlobalDevices updates the global device state from panel (for multi-node).
func (s *SingBox) UpdateGlobalDevices(users map[int][]string) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.deviceSnapshot == nil {
		return
	}
	s.deviceSnapshot.update(users)
}

// ClearGlobalDevices clears the global device state (on WS disconnect).
func (s *SingBox) ClearGlobalDevices() {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.deviceSnapshot != nil {
		s.deviceSnapshot.clear()
	}
}

// ─── User management ────────────────────────────────────────────────────────

// AddUsers registers new users. Upstream sing-box has no user hot-swap API,
// so this applies the merged user list through a smooth restart; in-flight
// connections keep running on the old instance until it drains.
func (s *SingBox) AddUsers(users []model.UserSpec) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.box == nil {
		return 0, fmt.Errorf("not running")
	}

	existing := make(map[int]struct{}, len(s.users))
	for _, u := range s.users {
		existing[u.ID] = struct{}{}
	}
	var toAdd []model.UserSpec
	for _, u := range users {
		if _, dup := existing[u.ID]; !dup {
			toAdd = append(toAdd, u)
		}
	}
	if len(toAdd) == 0 {
		return 0, nil
	}

	merged := append(append([]model.UserSpec{}, s.users...), toAdd...)
	if err := s.reloadInboundsLocked(merged); err != nil {
		return 0, err
	}
	s.users = merged
	return len(toAdd), nil
}

// RemoveUsers deregisters users via a smooth restart (see AddUsers).
// Connections of remaining users keep running on the old instance until it
// drains; removed users are rejected by the new instance immediately.
func (s *SingBox) RemoveUsers(users []model.UserSpec) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.box == nil {
		return 0, fmt.Errorf("not running")
	}

	removeSet := make(map[int]struct{}, len(users))
	for _, u := range users {
		removeSet[u.ID] = struct{}{}
	}
	var kept []model.UserSpec
	removed := 0
	for _, u := range s.users {
		if _, rm := removeSet[u.ID]; rm {
			removed++
		} else {
			kept = append(kept, u)
		}
	}
	if removed == 0 {
		return 0, nil
	}

	if err := s.reloadInboundsLocked(kept); err != nil {
		return 0, err
	}
	s.users = kept
	return removed, nil
}

// UpdateUsers replaces the entire user set. Limit-only changes refresh the
// tracker map in place; identity changes go through a smooth restart.
func (s *SingBox) UpdateUsers(users []model.UserSpec) (added, removed int, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.box == nil {
		return 0, 0, fmt.Errorf("not running")
	}

	toAdd, toRemove := kernel.UserDiff(s.users, users)
	added, removed = len(toAdd), len(toRemove)

	if added == 0 && removed == 0 {
		// Only limits may have changed — update tracker map.
		if s.connTracker != nil {
			s.connTracker.SetUserMap(buildUserMap(users))
		}
		s.users = users
		return 0, 0, nil
	}

	if err = s.reloadInboundsLocked(users); err != nil {
		return 0, 0, err
	}
	s.users = users
	return
}

// reloadInboundsLocked applies a new user list to the running node. Upstream
// sing-box exposes neither UpdatableInbound hot-swap nor an
// InboundManager.Remove/Create rebuild path, so the change is applied via
// startLocked's smooth restart: the old instance drains in the background
// while the new instance (with the new users) starts. The connTracker is
// rebuilt by startLocked and re-registered on the new Router.
// Must be called with s.mu held.
func (s *SingBox) reloadInboundsLocked(users []model.UserSpec) error {
	return s.startLocked(s.nodeConfig, users, s.tls)
}

// ─── Observability ──────────────────────────────────────────────────────────
func (s *SingBox) GetUserTraffic(_ context.Context) (traffic map[int][2]int64, aliveIPs map[int]map[string]bool, connCount int, err error) {
	ct := s.connTrackerSafe()
	if ct == nil {
		return nil, nil, 0, nil
	}
	traffic, aliveIPs, connCount = ct.GetUserTraffic()
	return traffic, aliveIPs, connCount, nil
}

// buildUserMap creates a UUID→userID mapping used by ConnTracker to attribute
// connections to the correct user. The decimal ID string is mapped as well so
// numeric-username lookups also resolve (harmless for protocols whose
// usernames are never purely numeric).
func buildUserMap(users []model.UserSpec) map[string]int {
	m := make(map[string]int, len(users)*2)
	for _, u := range users {
		m[u.UUID] = u.ID
		m[strconv.Itoa(u.ID)] = u.ID
	}
	return m
}
