package controlplane

import (
	"testing"
	"time"

	"github.com/hexllm/cbnode/internal/config"
	"github.com/hexllm/cbnode/internal/model"
	"github.com/hexllm/cbnode/internal/panel"
)

func TestNodeMailboxLatestStateAndNotifyCollapse(t *testing.T) {
	mb := NewNodeMailbox()
	cfg1 := &model.NodeSpec{Protocol: "vmess", ServerPort: 10010}
	cfg2 := &model.NodeSpec{Protocol: "trojan", ServerPort: 10020}

	mb.Apply(Event{Type: EventSyncConfig, Config: cfg1})
	mb.Apply(Event{Type: EventSyncConfig, Config: cfg2})

	select {
	case <-mb.NotifyCh():
	default:
		t.Fatal("expected collapsed notify signal")
	}

	mb.MarkReady()
	state := mb.DrainIfReady()
	if !state.HasConfig || state.Config == nil {
		t.Fatal("expected config state")
	}
	if state.Config.Protocol != "trojan" || state.Config.ServerPort != 10020 {
		t.Fatalf("unexpected config: %+v", state.Config)
	}
}

func TestNodeMailboxDiscardConfigThrough(t *testing.T) {
	for _, tc := range []struct {
		name      string
		newer     bool
		reconcile bool
	}{
		{name: "covered config with queued users"},
		{name: "covered config with reconcile pending", reconcile: true},
		{name: "newer config", newer: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mb := NewNodeMailbox()
			cfg := &model.NodeSpec{Protocol: "shadowsocks", ServerPort: 8388}
			mb.Apply(Event{Type: EventSyncConfig, Config: cfg, Intervals: SyncIntervals{PushInterval: 10}})
			beforeFetch := mb.Version().Config
			newIntervals := SyncIntervals{PullInterval: 37}
			if tc.newer {
				mb.Apply(Event{Type: EventSyncConfig, Config: cfg, Intervals: newIntervals})
			}
			users := []model.UserSpec{{ID: 1}}
			if tc.reconcile {
				mb.Apply(Event{Type: EventSyncUserDelta, DeltaAction: "add", DeltaUsers: users})
			} else {
				mb.Apply(Event{Type: EventSyncUsers, Users: users})
			}
			mb.Apply(Event{
				Type:              EventSyncDevices,
				DeviceUsers:       map[int][]string{1: {"192.0.2.1"}},
				DeviceReceivedAt:  time.Now(),
				DeviceSessionDone: make(chan struct{}),
			})
			version := mb.Version()

			mb.discardConfigThrough(beforeFetch)
			mb.MarkReady()
			state := mb.DrainIfReady()
			if state.HasConfig != tc.newer || tc.newer && state.Intervals != newIntervals {
				t.Errorf("discard through %d: has config=%v, intervals=%+v", beforeFetch, state.HasConfig, state.Intervals)
			}
			if state.Version != version || !state.HasDevices || state.NeedsReconcile != tc.reconcile {
				t.Errorf("config discard changed version, devices, or reconcile: %+v", state)
			}
			if !tc.reconcile && (!state.HasUsers || len(state.Users) != 1 || state.Users[0] != users[0]) {
				t.Error("config discard changed queued users")
			}
		})
	}
}

func TestNodeMailboxFullUsersOverwriteAndDeltaBeforeBaseline(t *testing.T) {
	mb := NewNodeMailbox()
	mb.Apply(Event{
		Type:        EventSyncUserDelta,
		DeltaAction: "add",
		DeltaUsers:  []model.UserSpec{{ID: 1, UUID: "u1"}},
	})
	mb.MarkReady()
	state := mb.DrainIfReady()
	if !state.NeedsReconcile {
		t.Fatal("expected reconcile when delta arrives before baseline")
	}

	mb.Apply(Event{Type: EventSyncUsers, Users: []model.UserSpec{{ID: 1, UUID: "u1"}}})
	mb.Apply(Event{Type: EventSyncUsers, Users: []model.UserSpec{{ID: 2, UUID: "u2"}}})
	state = mb.DrainIfReady()
	if !state.HasUsers {
		t.Fatal("expected users snapshot")
	}
	if len(state.Users) != 1 || state.Users[0].ID != 2 {
		t.Fatalf("unexpected users: %+v", state.Users)
	}
}

func TestNodeMailboxDevicesLatestWins(t *testing.T) {
	mb := NewNodeMailbox()
	event := Event{
		Type:              EventSyncDevices,
		DeviceUsers:       map[int][]string{1: {"192.0.2.1"}},
		DeviceReceivedAt:  time.Now(),
		DeviceSessionDone: make(chan struct{}),
	}
	mb.Apply(event)
	event.DeviceUsers = map[int][]string{1: {"192.0.2.2"}}
	mb.Apply(event)
	mb.MarkReady()
	state := mb.DrainIfReady()
	if !state.HasDevices {
		t.Fatal("expected devices state")
	}
	if got := state.DeviceUsers[1][0]; got != "192.0.2.2" {
		t.Fatalf("unexpected device state: %v", state.DeviceUsers)
	}
}

func TestNodeMailboxDeviceSessionOwnership(t *testing.T) {
	mb := NewNodeMailbox()
	oldDone := make(chan struct{})
	newDone := make(chan struct{})
	receivedAt := time.Now()
	apply := func(users map[int][]string, at time.Time, done <-chan struct{}) {
		t.Helper()
		event, err := TranslateWSEvent(panel.WSEvent{
			Type:              panel.WSEventSyncDevices,
			DeviceUsers:       users,
			DeviceReceivedAt:  at,
			DeviceSessionDone: done,
		}, config.KernelConfig{})
		if err != nil {
			t.Fatal(err)
		}
		mb.Apply(event)
	}
	oldDevices := map[int][]string{7: {"192.0.2.7"}}

	// A node that has yet to register for status can still receive a snapshot.
	apply(oldDevices, receivedAt, oldDone)
	close(oldDone)
	mb.MarkReady()
	if state := mb.DrainIfReady(); state.HasDevices || state.DeviceUsers != nil {
		t.Fatalf("drained a snapshot whose session ended during startup: %+v", state)
	}

	// A late callback from the ended session must not replace the new slot,
	// even with a later read timestamp and a coalesced mailbox wakeup.
	newAt := receivedAt.Add(time.Second)
	newDevices := map[int][]string{7: {"198.51.100.7"}}
	apply(newDevices, newAt, newDone)
	apply(oldDevices, newAt.Add(time.Second), oldDone)
	apply(nil, newAt, newDone)
	newDevices[7][0] = "203.0.113.7"
	state := mb.DrainIfReady()
	ips := state.DeviceUsers[7]
	if !state.HasDevices || len(ips) != 1 || ips[0] != "198.51.100.7" ||
		state.DeviceReceivedAt != newAt || state.DeviceSessionDone != newDone {
		t.Fatalf("did not drain the copied new session snapshot with its metadata: %+v", state)
	}

	apply(map[int][]string{}, newAt, newDone)
	if state := mb.DrainIfReady(); !state.HasDevices || state.DeviceUsers == nil || len(state.DeviceUsers) != 0 {
		t.Fatalf("explicit empty snapshot must still clear the device view: %+v", state)
	}
}

func TestNodeMailboxReconcileNotifies(t *testing.T) {
	mb := NewNodeMailbox()
	mb.MarkReady()

	// Drain the MarkReady notification
	select {
	case <-mb.NotifyCh():
	default:
	}

	// Delta without baseline should trigger reconcile AND notify
	mb.Apply(Event{
		Type:        EventSyncUserDelta,
		DeltaAction: "add",
		DeltaUsers:  []model.UserSpec{{ID: 1, UUID: "u1"}},
	})

	select {
	case <-mb.NotifyCh():
	default:
		t.Fatal("expected notify on reconcile path")
	}

	state := mb.DrainIfReady()
	if !state.NeedsReconcile {
		t.Fatal("expected NeedsReconcile")
	}
}

func TestNodeMailboxSeedBaselineEnablesDelta(t *testing.T) {
	mb := NewNodeMailbox()
	mb.SeedBaseline([]model.UserSpec{{ID: 1, UUID: "u1"}, {ID: 2, UUID: "u2"}})
	mb.MarkReady()

	// Drain MarkReady notify
	select {
	case <-mb.NotifyCh():
	default:
	}

	// Delta should now apply incrementally, not trigger reconcile
	mb.Apply(Event{
		Type:        EventSyncUserDelta,
		DeltaAction: "add",
		DeltaUsers:  []model.UserSpec{{ID: 3, UUID: "u3"}},
	})

	select {
	case <-mb.NotifyCh():
	default:
		t.Fatal("expected notify after delta")
	}

	state := mb.DrainIfReady()
	if state.NeedsReconcile {
		t.Fatal("should not need reconcile after seeded baseline")
	}
	if !state.HasUsers {
		t.Fatal("expected users")
	}
	if len(state.Users) != 3 {
		t.Fatalf("expected 3 users, got %d: %+v", len(state.Users), state.Users)
	}
}

func TestNodeMailboxRemoveAllUsersKeepsEmptySlice(t *testing.T) {
	mb := NewNodeMailbox()
	mb.SeedBaseline([]model.UserSpec{{ID: 1, UUID: "u1"}, {ID: 2, UUID: "u2"}})
	mb.MarkReady()

	// Drain MarkReady notify
	select {
	case <-mb.NotifyCh():
	default:
	}

	// Remove every user: the drained state must carry a non-nil empty
	// slice with HasUsers=true so the kernel clears all users.
	mb.Apply(Event{
		Type:        EventSyncUserDelta,
		DeltaAction: "remove",
		DeltaUsers:  []model.UserSpec{{ID: 1, UUID: "u1"}, {ID: 2, UUID: "u2"}},
	})
	state := mb.DrainIfReady()
	if state.NeedsReconcile {
		t.Fatal("removing all users should not need reconcile")
	}
	if !state.HasUsers {
		t.Fatal("expected HasUsers after removing all users")
	}
	if state.Users == nil {
		t.Fatal("users must be a non-nil empty slice, not nil")
	}
	if len(state.Users) != 0 {
		t.Fatalf("expected 0 users, got %d", len(state.Users))
	}
}

func TestNodeMailboxUserBaselineDistinguishesUnknownFromEmpty(t *testing.T) {
	mb := NewNodeMailbox()
	mb.MarkReady()
	mb.SeedBaseline(nil)
	if mb.HasUserBaseline() {
		t.Fatal("a nil seed is not a baseline")
	}
	mb.Apply(Event{Type: EventSyncUsers, Users: []model.UserSpec{}})
	state := mb.DrainIfReady()
	if !mb.HasUserBaseline() {
		t.Fatal("an explicit empty list is a baseline")
	}
	mb.RejectUsers(state.Version.Users)
	if mb.HasUserBaseline() || !mb.DrainIfReady().NeedsReconcile {
		t.Fatal("a rejected baseline requires a new snapshot")
	}
}

func TestNodeMailboxFullSyncEmptyUsers(t *testing.T) {
	mb := NewNodeMailbox()
	mb.SeedBaseline([]model.UserSpec{{ID: 1, UUID: "u1"}})
	mb.MarkReady()

	// Explicit empty full sync must also drain as non-nil empty.
	mb.Apply(Event{Type: EventSyncUsers, Users: []model.UserSpec{}})
	state := mb.DrainIfReady()
	if !state.HasUsers {
		t.Fatal("expected HasUsers for explicit empty sync")
	}
	if state.Users == nil || len(state.Users) != 0 {
		t.Fatalf("expected non-nil empty users, got %v", state.Users)
	}
}

func TestNodeMailboxDeltaFailedApplyNotifies(t *testing.T) {
	mb := NewNodeMailbox()
	mb.SeedBaseline([]model.UserSpec{{ID: 1, UUID: "u1"}})
	mb.MarkReady()

	// Drain MarkReady notify
	select {
	case <-mb.NotifyCh():
	default:
	}

	// Invalid action should trigger reconcile and still notify
	mb.Apply(Event{
		Type:        EventSyncUserDelta,
		DeltaAction: "invalid_action",
		DeltaUsers:  []model.UserSpec{{ID: 2, UUID: "u2"}},
	})

	select {
	case <-mb.NotifyCh():
	default:
		t.Fatal("expected notify on failed delta apply")
	}

	state := mb.DrainIfReady()
	if !state.NeedsReconcile {
		t.Fatal("expected NeedsReconcile for invalid delta action")
	}
}

// P2-7: empty slices in a panel config must clone to nil so REST/WS
// representations hash identically.
func TestCloneNodeSpecNormalizesEmptySlices(t *testing.T) {
	spec := &model.NodeSpec{
		Routes:           []model.RouteRule{},
		CustomOutbounds:  []model.OutboundConfig{},
		CustomRoutes:     []map[string]any{},
		CustomRouteRules: []model.CustomRouteRule{},
	}
	clone := cloneNodeSpec(spec)
	if clone.Routes != nil || clone.CustomOutbounds != nil || clone.CustomRoutes != nil || clone.CustomRouteRules != nil {
		t.Fatalf("empty slices must clone as nil, got %+v", clone)
	}
}
