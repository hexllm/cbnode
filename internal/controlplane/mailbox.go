package controlplane

import (
	"sync"
	"time"

	"github.com/hexllm/cbnode/internal/model"
)

// MailboxState is the coalesced snapshot drained from a NodeMailbox.
type MailboxState struct {
	Version        MailboxVersion
	Config         *model.NodeSpec
	Intervals      SyncIntervals
	Users          []model.UserSpec
	HasConfig      bool
	HasUsers       bool
	HasDevices     bool
	NeedsReconcile bool

	DeviceUsers       map[int][]string
	DeviceReceivedAt  time.Time       `json:"-"`
	DeviceSessionDone <-chan struct{} `json:"-"`
}

// MailboxVersion orders WS events against REST requests. It advances even
// for a same-content WS event, or a delta that needs reconciliation.
type MailboxVersion struct {
	Config uint64
	Users  uint64
}

// NodeMailbox coalesces WS updates and owns the user baseline shared with
// REST. The mutex protects ordering, not the service's kernel/HTTP work.
type NodeMailbox struct {
	mu             sync.Mutex
	ready          bool
	version        MailboxVersion
	lastFullUsers  uint64
	config         *model.NodeSpec
	intervals      SyncIntervals
	users          []model.UserSpec // nil denotes an unknown baseline
	dirtyConfig    bool
	dirtyUsers     bool
	needsReconcile bool
	notifyCh       chan struct{}

	deviceUsers       map[int][]string // nil denotes no pending device snapshot
	deviceReceivedAt  time.Time
	deviceSessionDone <-chan struct{}
}

func NewNodeMailbox() *NodeMailbox {
	return &NodeMailbox{notifyCh: make(chan struct{}, 1)}
}

func (m *NodeMailbox) MarkReady() {
	m.mu.Lock()
	m.ready = true
	m.mu.Unlock()
	m.notify()
}

func (m *NodeMailbox) Version() MailboxVersion {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.version
}

// RESTConfigCurrent includes WS arrivals that have not been drained yet.
func (m *NodeMailbox) RESTConfigCurrent(version uint64) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.version.Config == version && !m.dirtyConfig
}

// discardConfigThrough drops a queued config covered by an accepted REST
// snapshot. The version still counts those WS arrivals for future ordering.
func (m *NodeMailbox) discardConfigThrough(version uint64) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.dirtyConfig && m.version.Config <= version {
		m.config = nil
		m.intervals = SyncIntervals{}
		m.dirtyConfig = false
	}
}

// HasUserBaseline reports whether deltas have a snapshot to merge into.
// An explicit empty snapshot is a valid baseline.
func (m *NodeMailbox) HasUserBaseline() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.users != nil
}

// SeedBaseline supplies the bootstrap users only if no WS full state has
// arrived yet. Deltas received before a baseline still request a fresh read.
func (m *NodeMailbox) SeedBaseline(users []model.UserSpec) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.users == nil && !m.needsReconcile {
		m.users = cloneUsers(users)
	}
}

// RESTUsersCurrent also rejects snapshots taken while an unapplied WS
// update was already queued; accepting such a snapshot could erase it.
func (m *NodeMailbox) RESTUsersCurrent(version uint64) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.restUsersCurrentLocked(version)
}

func (m *NodeMailbox) restUsersCurrentLocked(version uint64) bool {
	return m.version.Users == version && !m.dirtyUsers
}

// AcceptRESTUsers orders a REST candidate against raw WS arrivals, not just
// against WS events already drained by the service. The merge baseline is
// installed here, before calling the kernel and without holding the lock
// during that call. On apply failure the service rejects this baseline.
func (m *NodeMailbox) AcceptRESTUsers(version uint64, users []model.UserSpec) (uint64, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if users == nil || !m.restUsersCurrentLocked(version) {
		return 0, false
	}
	m.version.Users++
	m.users = cloneUsers(users)
	m.needsReconcile = false
	return m.version.Users, true
}

// DiscardRESTUserBaseline reserves an ordered revocation-only apply. Neither
// the previous users nor the not-yet-installed grants are safe delta bases.
// The service already owns a pending REST request, so no wakeup is needed.
func (m *NodeMailbox) DiscardRESTUserBaseline(version uint64) (uint64, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.restUsersCurrentLocked(version) {
		return 0, false
	}
	m.version.Users++
	m.users = nil
	m.needsReconcile = false
	return m.version.Users, true
}

// RejectUsers discards a failed merge baseline and any deltas derived from
// it, but never discards a newer independent WS full snapshot.
func (m *NodeMailbox) RejectUsers(version uint64) {
	m.mu.Lock()
	if m.lastFullUsers <= version {
		m.invalidateUsersLocked()
	}
	m.mu.Unlock()
	m.notify()
}

func (m *NodeMailbox) invalidateUsersLocked() {
	m.version.Users++
	m.users = nil
	m.dirtyUsers = false
	m.needsReconcile = true
}

func (m *NodeMailbox) Apply(event Event) {
	m.mu.Lock()
	changed := false

	switch event.Type {
	case EventSyncConfig:
		if event.Config != nil {
			m.version.Config++
			m.config = cloneNodeSpec(event.Config)
			// Replace, don't merge: intervals in a coalesced-away config
			// were never accepted. Missing fields keep the running values.
			m.intervals = event.Intervals
			m.dirtyConfig = true
			changed = true
		}
	case EventSyncUsers:
		if event.Users != nil {
			m.version.Users++
			m.lastFullUsers = m.version.Users
			m.users = cloneUsers(event.Users)
			m.dirtyUsers = true
			m.needsReconcile = false
			changed = true
		}
	case EventSyncDevices:
		if event.DeviceUsers == nil || !deviceSessionActive(event.DeviceSessionDone) {
			break
		}
		devices := cloneDeviceUsers(event.DeviceUsers)
		// A late callback may lose its session while copying the device map.
		if !deviceSessionActive(event.DeviceSessionDone) {
			break
		}
		m.deviceUsers = devices
		m.deviceReceivedAt = event.DeviceReceivedAt
		m.deviceSessionDone = event.DeviceSessionDone
		changed = true
	case EventSyncUserDelta:
		if len(event.DeltaUsers) > 0 {
			if m.users == nil || !applyUserDelta(&m.users, event.DeltaAction, event.DeltaUsers) {
				m.invalidateUsersLocked()
			} else {
				m.version.Users++
				m.dirtyUsers = true
			}
			changed = true
		}
	}
	m.mu.Unlock()

	if changed {
		m.notify()
	}
}

func (m *NodeMailbox) notify() {
	select {
	case m.notifyCh <- struct{}{}:
	default:
	}
}

func (m *NodeMailbox) NotifyCh() <-chan struct{} { return m.notifyCh }

func (m *NodeMailbox) DrainIfReady() MailboxState {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.ready {
		return MailboxState{}
	}
	state := MailboxState{Version: m.version, NeedsReconcile: m.needsReconcile}
	if m.dirtyConfig && m.config != nil {
		state.Config = cloneNodeSpec(m.config)
		state.Intervals = m.intervals
		state.HasConfig = true
		m.dirtyConfig = false
	}
	if m.dirtyUsers {
		state.Users = cloneUsers(m.users)
		state.HasUsers = true
		m.dirtyUsers = false
	}
	if m.deviceUsers != nil {
		if deviceSessionActive(m.deviceSessionDone) {
			// Hand off the mailbox-owned copy; the session can still end after drain.
			state.DeviceUsers = m.deviceUsers
			state.DeviceReceivedAt = m.deviceReceivedAt
			state.DeviceSessionDone = m.deviceSessionDone
			state.HasDevices = true
		}
		m.deviceUsers = nil
		m.deviceReceivedAt = time.Time{}
		m.deviceSessionDone = nil
	}
	m.needsReconcile = false
	return state
}

func deviceSessionActive(done <-chan struct{}) bool {
	if done == nil {
		return false
	}
	select {
	case <-done:
		return false
	default:
		return true
	}
}

func cloneNodeSpec(spec *model.NodeSpec) *model.NodeSpec {
	if spec == nil {
		return nil
	}
	clone := *spec
	if spec.NetworkSettings != nil {
		clone.NetworkSettings = make(map[string]interface{}, len(spec.NetworkSettings))
		for k, v := range spec.NetworkSettings {
			clone.NetworkSettings[k] = v
		}
	}
	if spec.TLSSettings != nil {
		clone.TLSSettings = make(map[string]interface{}, len(spec.TLSSettings))
		for k, v := range spec.TLSSettings {
			clone.TLSSettings[k] = v
		}
	}
	// Keep empty and nil slices equivalent: PHP panels serialize an empty
	// array as [], and a REST vs WS round-trip must not change the config hash.
	if len(spec.Routes) > 0 {
		clone.Routes = append([]model.RouteRule(nil), spec.Routes...)
	} else {
		clone.Routes = nil
	}
	if len(spec.CustomOutbounds) > 0 {
		clone.CustomOutbounds = append([]model.OutboundConfig(nil), spec.CustomOutbounds...)
	} else {
		clone.CustomOutbounds = nil
	}
	if len(spec.CustomRoutes) > 0 {
		clone.CustomRoutes = make([]map[string]any, len(spec.CustomRoutes))
		for i, route := range spec.CustomRoutes {
			if route == nil {
				continue
			}
			copied := make(map[string]any, len(route))
			for k, v := range route {
				copied[k] = v
			}
			clone.CustomRoutes[i] = copied
		}
	} else {
		clone.CustomRoutes = nil
	}
	if len(spec.CustomRouteRules) > 0 {
		clone.CustomRouteRules = append([]model.CustomRouteRule(nil), spec.CustomRouteRules...)
	} else {
		clone.CustomRouteRules = nil
	}
	if spec.CertConfig != nil {
		certCopy := *spec.CertConfig
		if spec.CertConfig.DNSEnv != nil {
			certCopy.DNSEnv = make(map[string]string, len(spec.CertConfig.DNSEnv))
			for k, v := range spec.CertConfig.DNSEnv {
				certCopy.DNSEnv[k] = v
			}
		}
		clone.CertConfig = &certCopy
	}
	if spec.Multiplex != nil {
		muxCopy := *spec.Multiplex
		if spec.Multiplex.Brutal != nil {
			brutalCopy := *spec.Multiplex.Brutal
			muxCopy.Brutal = &brutalCopy
		}
		clone.Multiplex = &muxCopy
	}
	return &clone
}

func cloneUsers(users []model.UserSpec) []model.UserSpec {
	if users == nil {
		return nil
	}
	cloned := make([]model.UserSpec, len(users))
	copy(cloned, users)
	return cloned
}

func cloneDeviceUsers(devices map[int][]string) map[int][]string {
	if devices == nil {
		return nil
	}
	cloned := make(map[int][]string, len(devices))
	for uid, ips := range devices {
		dup := make([]string, len(ips))
		copy(dup, ips)
		cloned[uid] = dup
	}
	return cloned
}

func applyUserDelta(users *[]model.UserSpec, action string, delta []model.UserSpec) bool {
	current := cloneUsers(*users)
	index := make(map[int]int, len(current))
	for i, user := range current {
		index[user.ID] = i
	}

	switch action {
	case "add":
		for _, user := range delta {
			if idx, ok := index[user.ID]; ok {
				current[idx] = user
				continue
			}
			index[user.ID] = len(current)
			current = append(current, user)
		}
	case "remove":
		removeIDs := make(map[int]struct{}, len(delta))
		for _, user := range delta {
			removeIDs[user.ID] = struct{}{}
		}
		filtered := current[:0]
		for _, user := range current {
			if _, ok := removeIDs[user.ID]; ok {
				continue
			}
			filtered = append(filtered, user)
		}
		// Keep a non-nil empty slice when every user was removed so
		// downstream HasUsers consumers still apply the empty list.
		current = make([]model.UserSpec, len(filtered))
		copy(current, filtered)
	default:
		return false
	}

	*users = current
	return true
}
