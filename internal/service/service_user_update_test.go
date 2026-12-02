package service

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/hexllm/cbnode/internal/config"
	"github.com/hexllm/cbnode/internal/controlplane"
	"github.com/hexllm/cbnode/internal/model"
)

// Regression tests for the "0-user node never receives its first user push"
// deadlock: when the node bootstraps with 0 users the kernel stays stopped,
// and the first sync.users / sync.user.delta(add) push must start the kernel
// instead of being silently dropped by a stale-state ensureRunning() guard.

// userIDMap lets tests compare user identities independently of snapshot order.
func userIDMap(users []model.UserSpec) map[int]string {
	m := make(map[int]string, len(users))
	for _, u := range users {
		m[u.ID] = u.UUID
	}
	return m
}

func equalUserSets(a, b []model.UserSpec) bool {
	am, bm := userIDMap(a), userIDMap(b)
	if len(am) != len(bm) {
		return false
	}
	for id, uuid := range am {
		if bm[id] != uuid {
			return false
		}
	}
	return true
}

// newStoppedService returns a service whose kernel is NOT running, mimicking
// a node that bootstrapped with 0 users. config may be nil (not arrived yet).
func newStoppedService(k *fakeKernel, config *model.NodeSpec) *Service {
	s := newTestService(k)
	s.lastConfig = config
	s.updateUserState(nil) // 0 users, empty-user hash
	return s
}

func applyMailboxUserDelta(ctx context.Context, s *Service, action string, users []model.UserSpec) {
	s.machineMailbox.Apply(controlplane.Event{
		Type: controlplane.EventSyncUserDelta, DeltaAction: action, DeltaUsers: users,
	})
	s.drainMachineMailbox(ctx)
}

func TestMailboxDeltaAddStartsKernelOnFirstUsers(t *testing.T) {
	ctx := context.Background()
	k := &fakeKernel{}
	cfg := &model.NodeSpec{Protocol: "shadowsocks", ServerPort: 8388}
	s := newTestService(k)
	s.cfg = &config.Config{}
	s.source = &fakeSource{bootstrap: controlplane.Bootstrap{
		Config: cfg, Users: []model.UserSpec{}, Mailbox: controlplane.NewNodeMailbox(),
	}}
	if err := s.initialSetup(ctx); err != nil {
		t.Fatal(err)
	}
	if k.IsRunning() || k.startCalls != 0 || !s.hasUserBaseline() {
		t.Fatal("known-empty bootstrap must seed the mailbox and leave the kernel stopped")
	}

	delta := []model.UserSpec{{ID: 1, UUID: "uuid-1", SpeedLimit: 4, DeviceLimit: 2}}
	applyMailboxUserDelta(ctx, s, "add", delta)

	if !k.IsRunning() {
		t.Fatal("kernel must be started by the first user delta")
	}
	if k.startCalls != 1 {
		t.Fatalf("Start call count = %d, want 1", k.startCalls)
	}
	if k.addCalls != 0 || k.updateCalls != 0 {
		t.Fatalf("stopped kernel must be started via Start, not Add/UpdateUsers (add=%d update=%d)", k.addCalls, k.updateCalls)
	}
	if k.startConfig != cfg {
		t.Fatalf("Start config = %#v, want lastConfig", k.startConfig)
	}
	if !slices.Equal(k.startUsers, delta) || !slices.Equal(s.snapshotUsers(), delta) {
		t.Fatal("first user snapshot must be installed in the kernel and service")
	}
	if want := computeUserHash(delta); s.lastUserHash != want {
		t.Fatalf("lastUserHash = %q, want %q", s.lastUserHash, want)
	}
	assertKernelUserLimits(t, k, "uuid-1", 4, 2)
}

func TestApplyUserUpdateStartsKernelOnFirstUsers(t *testing.T) {
	k := &fakeKernel{running: false}
	cfg := &model.NodeSpec{Protocol: "shadowsocks"}
	s := newStoppedService(k, cfg)

	users := []model.UserSpec{{ID: 1, UUID: "uuid-1", SpeedLimit: 4}}
	newHash := computeUserHash(users)
	s.applyUserUpdate(context.Background(), users, newHash)

	if !k.IsRunning() {
		t.Fatal("kernel must be started by the first full user push")
	}
	if k.startCalls != 1 {
		t.Fatalf("Start call count = %d, want 1", k.startCalls)
	}
	if k.updateCalls != 0 {
		t.Fatalf("stopped kernel must be started via Start, not UpdateUsers (update=%d)", k.updateCalls)
	}
	if k.startConfig != cfg {
		t.Fatalf("Start config = %#v, want lastConfig", k.startConfig)
	}
	if !equalUserSets(k.startUsers, users) {
		t.Fatalf("Start users = %#v, want %#v", k.startUsers, users)
	}
	if !equalUserSets(s.lastUsers, users) {
		t.Fatalf("lastUsers = %#v, want %#v", s.lastUsers, users)
	}
	if s.lastUserHash != newHash {
		t.Fatalf("lastUserHash = %q, want %q", s.lastUserHash, newHash)
	}
	if s.speedTracker.GetLimiter("uuid-1") == nil {
		t.Fatal("expected limiter for the first user after successful start")
	}
}

func TestApplyUserUpdateFirstUsersEmptyHashFallsBackToComputed(t *testing.T) {
	k := &fakeKernel{running: false}
	s := newStoppedService(k, &model.NodeSpec{Protocol: "shadowsocks"})

	users := []model.UserSpec{{ID: 1, UUID: "uuid-1"}}
	s.applyUserUpdate(context.Background(), users, "")

	if !k.IsRunning() {
		t.Fatal("kernel must be started even when the caller passes no hash")
	}
	if want := computeUserHash(users); s.lastUserHash != want {
		t.Fatalf("lastUserHash = %q, want computed %q", s.lastUserHash, want)
	}
}

func TestMailboxDeltaAddStartFailureRollsBackState(t *testing.T) {
	ctx := context.Background()
	k := &fakeKernel{startErr: errors.New("start failed")}
	s := newStoppedService(k, &model.NodeSpec{Protocol: "shadowsocks"})
	prevHash := s.lastUserHash
	s.machineMailbox = controlplane.NewNodeMailbox()
	s.markMailboxReadyAndDrain(ctx)

	delta := []model.UserSpec{{ID: 1, UUID: "uuid-1", SpeedLimit: 4, DeviceLimit: 2}}
	applyMailboxUserDelta(ctx, s, "add", delta)

	if k.IsRunning() {
		t.Fatal("kernel must stay stopped after a failed start")
	}
	if k.startCalls != 1 {
		t.Fatalf("Start call count = %d, want 1", k.startCalls)
	}
	if len(s.lastUsers) != 0 {
		t.Fatalf("lastUsers = %#v, want restored empty set", s.lastUsers)
	}
	if s.lastUserHash != prevHash {
		t.Fatalf("lastUserHash = %q, want restored %q", s.lastUserHash, prevHash)
	}
	assertKernelUserLimits(t, k, "uuid-1", 0, 0)
	if s.hasUserBaseline() {
		t.Fatal("failed start must discard the mailbox candidate baseline")
	}
}

func TestApplyUserUpdateStartFailureRollsBackState(t *testing.T) {
	k := &fakeKernel{running: false, startErr: errors.New("start failed")}
	s := newStoppedService(k, &model.NodeSpec{Protocol: "shadowsocks"})
	prevHash := s.lastUserHash

	users := []model.UserSpec{{ID: 1, UUID: "uuid-1", SpeedLimit: 4}}
	s.applyUserUpdate(context.Background(), users, computeUserHash(users))

	if k.IsRunning() {
		t.Fatal("kernel must stay stopped after a failed start")
	}
	if k.startCalls != 1 {
		t.Fatalf("Start call count = %d, want 1", k.startCalls)
	}
	if len(s.lastUsers) != 0 {
		t.Fatalf("lastUsers = %#v, want restored empty set", s.lastUsers)
	}
	if s.lastUserHash != prevHash {
		t.Fatalf("lastUserHash = %q, want restored %q", s.lastUserHash, prevHash)
	}
	if s.speedTracker.GetLimiter("uuid-1") != nil {
		t.Fatal("expected limiter to be removed after rollback")
	}
}

func TestApplyUserUpdateWithoutConfigSavesUsersUntilConfigArrives(t *testing.T) {
	k := &fakeKernel{running: false}
	s := newStoppedService(k, nil) // config not arrived yet

	users := []model.UserSpec{{ID: 1, UUID: "uuid-1", SpeedLimit: 4}}
	newHash := computeUserHash(users)
	s.applyUserUpdate(context.Background(), users, newHash)

	if k.IsRunning() || k.startCalls != 0 {
		t.Fatal("kernel must not start before a config is available")
	}
	if !equalUserSets(s.lastUsers, users) {
		t.Fatalf("lastUsers = %#v, want persisted %#v", s.lastUsers, users)
	}
	if s.lastUserHash != newHash {
		t.Fatalf("lastUserHash = %q, want %q", s.lastUserHash, newHash)
	}

	// Config arrives later: applyChanges must start with the persisted users.
	cfg := &model.NodeSpec{Protocol: "shadowsocks"}
	s.lastConfig = cfg
	s.applyChanges(context.Background(), true)

	if !k.IsRunning() || k.startCalls != 1 {
		t.Fatalf("kernel must start once config arrives (running=%v starts=%d)", k.IsRunning(), k.startCalls)
	}
	if !equalUserSets(k.startUsers, users) {
		t.Fatalf("Start users = %#v, want persisted %#v", k.startUsers, users)
	}
}

func TestMailboxDeltaAddWithoutConfigSavesMergedUsers(t *testing.T) {
	ctx := context.Background()
	k := &fakeKernel{}
	s := newStoppedService(k, nil)
	s.cfg = &config.Config{}
	s.machineMailbox = controlplane.NewNodeMailbox()
	base := []model.UserSpec{{ID: 1, UUID: "uuid-1"}}
	s.updateUserState(base)
	s.markMailboxReadyAndDrain(ctx)

	delta := []model.UserSpec{{ID: 2, UUID: "uuid-2"}}
	applyMailboxUserDelta(ctx, s, "add", delta)

	if k.IsRunning() || k.startCalls != 0 {
		t.Fatal("kernel must not start before a config is available")
	}
	want := []model.UserSpec{base[0], delta[0]}
	if !slices.Equal(s.snapshotUsers(), want) {
		t.Fatal("service must save the merged snapshot while waiting for config")
	}
	if h := computeUserHash(want); s.lastUserHash != h {
		t.Fatalf("lastUserHash = %q, want %q", s.lastUserHash, h)
	}

	s.machineMailbox.Apply(controlplane.Event{
		Type: controlplane.EventSyncConfig, Config: &model.NodeSpec{Protocol: "shadowsocks", ServerPort: 8388},
	})
	s.drainMachineMailbox(ctx)

	if !k.IsRunning() || k.startCalls != 1 {
		t.Fatalf("kernel must start once config arrives (running=%v starts=%d)", k.IsRunning(), k.startCalls)
	}
	if !slices.Equal(k.startUsers, want) {
		t.Fatal("kernel must start with the merged snapshot")
	}
}

func TestMailboxDeltaRemoveWhileStoppedStartsWithRemainingUsers(t *testing.T) {
	ctx := context.Background()
	k := &fakeKernel{}
	s := newStoppedService(k, &model.NodeSpec{Protocol: "shadowsocks"})
	s.machineMailbox = controlplane.NewNodeMailbox()
	base := []model.UserSpec{
		{ID: 1, UUID: "uuid-1", SpeedLimit: 4, DeviceLimit: 2},
		{ID: 2, UUID: "uuid-2", SpeedLimit: 8, DeviceLimit: 3},
	}
	s.updateUserState(base)
	s.markMailboxReadyAndDrain(ctx)

	applyMailboxUserDelta(ctx, s, "remove", base[:1])

	// The full snapshot can start a stopped kernel once config and users are available.
	if !k.IsRunning() || k.startCalls != 1 || k.removeCalls != 0 || k.updateCalls != 0 {
		t.Fatalf("expected a single start with the remaining users (running=%v start=%d remove=%d update=%d)",
			k.IsRunning(), k.startCalls, k.removeCalls, k.updateCalls)
	}
	want := base[1:]
	if !slices.Equal(k.startUsers, want) || !slices.Equal(s.snapshotUsers(), want) {
		t.Fatal("the revoked user must be absent from both kernel and service snapshots")
	}
	if h := computeUserHash(want); s.lastUserHash != h {
		t.Fatalf("lastUserHash = %q, want %q", s.lastUserHash, h)
	}
	assertKernelUserLimits(t, k, "uuid-1", 0, 0)
	assertKernelUserLimits(t, k, "uuid-2", 8, 3)
}

func TestApplyUserUpdateEmptyUsersWhileStoppedPersistsEmptyState(t *testing.T) {
	k := &fakeKernel{running: false}
	s := newStoppedService(k, &model.NodeSpec{Protocol: "shadowsocks"})
	s.updateUserState([]model.UserSpec{{ID: 1, UUID: "uuid-1"}})

	empty := []model.UserSpec{}
	s.applyUserUpdate(context.Background(), empty, computeUserHash(empty))

	if k.IsRunning() || k.startCalls != 0 || k.updateCalls != 0 {
		t.Fatalf("empty push must not start or update a stopped kernel (running=%v start=%d update=%d)", k.IsRunning(), k.startCalls, k.updateCalls)
	}
	if len(s.lastUsers) != 0 {
		t.Fatalf("lastUsers = %#v, want empty", s.lastUsers)
	}
	if h := computeUserHash(empty); s.lastUserHash != h {
		t.Fatalf("lastUserHash = %q, want %q", s.lastUserHash, h)
	}
}

// P1-1: a full user push that removes the last user must stop the running
// kernel instead of calling UpdateUsers(empty), which would restart the
// inbound with no users (SS2022 would silently fall back to server_key).
func TestApplyUserUpdateZeroUsersStopsRunningKernel(t *testing.T) {
	k := &fakeKernel{running: true}
	s := newTestService(k)
	s.lastConfig = &model.NodeSpec{Protocol: "shadowsocks"}
	s.updateUserState([]model.UserSpec{{ID: 1, UUID: "uuid-1"}})

	empty := []model.UserSpec{}
	s.applyUserUpdate(context.Background(), empty, computeUserHash(empty))

	if k.IsRunning() {
		t.Fatal("kernel must be stopped when the user set reaches zero")
	}
	if k.updateCalls != 0 || k.removeCalls != 0 || k.startCalls != 0 {
		t.Fatalf("zero users must not touch UpdateUsers/RemoveUsers/Start (update=%d remove=%d start=%d)",
			k.updateCalls, k.removeCalls, k.startCalls)
	}
	if len(s.lastUsers) != 0 {
		t.Fatalf("lastUsers = %#v, want empty", s.lastUsers)
	}
	if s.lastUserHash != computeUserHash(empty) {
		t.Fatalf("lastUserHash = %q, want empty hash", s.lastUserHash)
	}
	if s.speedTracker.GetLimiter("uuid-1") != nil {
		t.Fatal("removed user's limiter must be cleared")
	}
}

// P1-1: the final revocation leaves a known-empty baseline and stops the kernel.
func TestMailboxDeltaRemoveLastUserStopsKernel(t *testing.T) {
	ctx := context.Background()
	k := &fakeKernel{running: true}
	s := newTestService(k)
	s.lastConfig = &model.NodeSpec{Protocol: "shadowsocks"}
	s.machineMailbox = controlplane.NewNodeMailbox()
	base := []model.UserSpec{{ID: 1, UUID: "uuid-1", SpeedLimit: 4, DeviceLimit: 2}}
	s.updateUserState(base)
	s.markMailboxReadyAndDrain(ctx)

	applyMailboxUserDelta(ctx, s, "remove", base)

	if k.IsRunning() || k.stopCalls != 1 {
		t.Fatalf("last-user removal must stop the kernel once (running=%v stops=%d)", k.IsRunning(), k.stopCalls)
	}
	if k.removeCalls != 0 || k.updateCalls != 0 || k.startCalls != 0 {
		t.Fatalf("last-user removal must not restart the kernel (remove=%d update=%d start=%d)",
			k.removeCalls, k.updateCalls, k.startCalls)
	}
	if users := s.snapshotUsers(); users == nil || len(users) != 0 || !s.hasUserBaseline() {
		t.Fatal("last-user removal must save an explicit empty snapshot and baseline")
	}
	if s.lastUserHash != computeUserHash(nil) {
		t.Fatalf("lastUserHash = %q, want empty hash", s.lastUserHash)
	}
	assertKernelUserLimits(t, k, "uuid-1", 0, 0)
}
