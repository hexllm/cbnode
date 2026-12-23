package limiter

import (
	"runtime"
	"testing"
	"time"

	"github.com/hexllm/cbnode/internal/model"
	"golang.org/x/time/rate"
)

func TestSpeedTracker_UpdateBuckets(t *testing.T) {
	l := New()
	st := NewSpeedTracker(l)

	users := []model.UserSpec{
		{ID: 1, UUID: "u1", SpeedLimit: 3, DeviceLimit: 0},  // 3 Mbps
		{ID: 2, UUID: "u2", SpeedLimit: 0, DeviceLimit: 0},  // unlimited
		{ID: 3, UUID: "u3", SpeedLimit: 10, DeviceLimit: 2}, // 10 Mbps
	}
	l.UpdateUsers(users)
	st.UpdateBuckets()

	// User 1: 3 Mbps = 375000 bytes/sec
	b1 := st.GetLimiter("u1")
	if b1 == nil {
		t.Fatal("expected bucket for user 1")
	}
	expectedRate := float64(3 * 1000000 / 8)
	if float64(b1.Limit()) != expectedRate {
		t.Errorf("user 1 rate: got %v, want %v", float64(b1.Limit()), expectedRate)
	}
	// Burst should be max(bytesPerSec, 64KB) = max(375000, 65536) = 375000
	expectedBurst := 3 * 1000000 / 8
	if b1.Burst() != expectedBurst {
		t.Errorf("user 1 burst: got %v, want %v", b1.Burst(), expectedBurst)
	}

	// User 2: no speed limit, no bucket
	b2 := st.GetLimiter("u2")
	if b2 != nil {
		t.Fatal("expected no bucket for user 2")
	}

	// User 3: 10 Mbps = 1250000 bytes/sec
	b3 := st.GetLimiter("u3")
	if b3 == nil {
		t.Fatal("expected bucket for user 3")
	}
	expectedRate3 := float64(10 * 1000000 / 8)
	if float64(b3.Limit()) != expectedRate3 {
		t.Errorf("user 3 rate: got %v, want %v", float64(b3.Limit()), expectedRate3)
	}
	// Burst should be max(1250000, 64KB) = 1250000
	expectedBurst3 := 10 * 1000000 / 8
	if b3.Burst() != expectedBurst3 {
		t.Errorf("user 3 burst: got %v, want %v", b3.Burst(), expectedBurst3)
	}
}

func TestSpeedTracker_UpdateBuckets_PreservesExisting(t *testing.T) {
	l := New()
	st := NewSpeedTracker(l)

	users := []model.UserSpec{
		{ID: 1, UUID: "u1", SpeedLimit: 3, DeviceLimit: 0},
	}
	l.UpdateUsers(users)
	st.UpdateBuckets()

	b1 := st.GetLimiter("u1")
	if b1 == nil {
		t.Fatal("expected bucket for user 1")
	}

	// Update same user with different speed — should reuse same *rate.Limiter pointer
	users2 := []model.UserSpec{
		{ID: 1, UUID: "u1", SpeedLimit: 5, DeviceLimit: 0},
	}
	l.UpdateUsers(users2)
	st.UpdateBuckets()

	b1After := st.GetLimiter("u1")
	if b1After == nil {
		t.Fatal("expected bucket for user 1 after update")
	}
	if b1 != b1After {
		t.Error("expected same rate.Limiter instance to be reused")
	}

	// Rate should be updated
	expectedRate := float64(5 * 1000000 / 8)
	if float64(b1After.Limit()) != expectedRate {
		t.Errorf("user 1 updated rate: got %v, want %v", float64(b1After.Limit()), expectedRate)
	}
}

func TestSpeedTracker_UpdateBuckets_RemovesUsers(t *testing.T) {
	l := New()
	st := NewSpeedTracker(l)

	users := []model.UserSpec{
		{ID: 1, UUID: "u1", SpeedLimit: 3, DeviceLimit: 0},
		{ID: 2, UUID: "u2", SpeedLimit: 5, DeviceLimit: 0},
	}
	l.UpdateUsers(users)
	st.UpdateBuckets()

	if st.GetLimiter("u1") == nil || st.GetLimiter("u2") == nil {
		t.Fatal("expected buckets for both users")
	}

	// Remove user 2
	users2 := []model.UserSpec{
		{ID: 1, UUID: "u1", SpeedLimit: 3, DeviceLimit: 0},
	}
	l.UpdateUsers(users2)
	st.UpdateBuckets()

	if st.GetLimiter("u1") == nil {
		t.Fatal("expected bucket for user 1")
	}
	if st.GetLimiter("u2") != nil {
		t.Error("expected no bucket for removed user 2")
	}
}

// P2-13: disabling a user's speed limit must lift the limit on already
// established connections that still hold the old bucket pointer.
func TestSpeedTracker_UpdateBuckets_UnlimitedReleasesExistingBuckets(t *testing.T) {
	l := New()
	st := NewSpeedTracker(l)
	l.UpdateUsers([]model.UserSpec{{ID: 1, UUID: "u1", SpeedLimit: 3}})
	st.UpdateBuckets()

	bucket := st.GetLimiter("u1")
	if bucket == nil {
		t.Fatal("expected a bucket for the limited user")
	}
	if bucket.Limit() == rate.Inf {
		t.Fatal("test setup: bucket must start limited")
	}

	l.UpdateUsers([]model.UserSpec{{ID: 1, UUID: "u1", SpeedLimit: 0}})
	st.UpdateBuckets()

	if st.GetLimiter("u1") != nil {
		t.Error("expected the bucket map entry to be removed")
	}
	if bucket.Limit() != rate.Inf {
		t.Errorf("existing bucket limit = %v, want Inf after removing the limit", bucket.Limit())
	}
}

// Regression: log callback must not run while UpdateBuckets holds t.mu.Lock,
// otherwise callbacks that call LimitedUserCount() self-deadlock on RWMutex.
func TestSpeedTracker_UpdateBuckets_LogCallbackMayCallLimitedUserCount(t *testing.T) {
	l := New()
	st := NewSpeedTracker(l)
	l.UpdateUsers([]model.UserSpec{{ID: 1, UUID: "u1", SpeedLimit: 1}})
	st.SetLogCallback(func(msg string) {
		_ = st.LimitedUserCount()
	})

	done := make(chan struct{})
	go func() {
		st.UpdateBuckets()
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("deadlock: UpdateBuckets did not finish (log callback vs RWMutex)")
	}
}

// CN-BUG-008: a stale uuidMap entry with no bucket must not make GetLimiter
// create a bucket after the limit was cancelled or the user was removed.
func TestSpeedTracker_GetLimiterRejectsStaleState(t *testing.T) {
	tests := []struct {
		name  string
		users []model.UserSpec
	}{
		{
			name:  "limit disabled",
			users: []model.UserSpec{{ID: 1, UUID: "u1", SpeedLimit: 0}},
		},
		{
			name:  "user removed",
			users: nil,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			l := New()
			st := NewSpeedTracker(l)
			l.UpdateUsers([]model.UserSpec{{ID: 1, UUID: "u1", SpeedLimit: 3}})
			st.UpdateBuckets()

			// Simulate UpdateUsers changing the limiter state while the
			// uuidMap mapping remains stale and its bucket is already gone.
			st.mu.Lock()
			st.uuidMap = map[string]int{"u1": 1}
			delete(st.buckets, 1)
			st.mu.Unlock()
			l.UpdateUsers(tc.users)

			if lim := st.GetLimiter("u1"); lim != nil {
				t.Fatalf("GetLimiter(u1) = %v, want nil for stale state", lim)
			}
			st.mu.RLock()
			_, exists := st.buckets[1]
			st.mu.RUnlock()
			if exists {
				t.Fatal("stale GetLimiter inserted a bucket for an unlimited or removed user")
			}
		})
	}
}

func TestSpeedTracker_CancelLimitUpdatesMetricsAndBuckets(t *testing.T) {
	l := New()
	st := NewSpeedTracker(l)
	l.UpdateUsers([]model.UserSpec{{ID: 1, UUID: "u1", SpeedLimit: 3}})
	st.UpdateBuckets()

	if !st.HasLimits() || st.LimitedUserCount() != 1 {
		t.Fatalf("before cancel: HasLimits=%v LimitedUserCount=%d, want true/1",
			st.HasLimits(), st.LimitedUserCount())
	}
	if st.GetLimiter("u1") == nil {
		t.Fatal("expected a limiter before cancellation")
	}

	l.UpdateUsers([]model.UserSpec{{ID: 1, UUID: "u1", SpeedLimit: 0}})
	st.UpdateBuckets()

	if st.HasLimits() || st.LimitedUserCount() != 0 {
		t.Fatalf("after cancel: HasLimits=%v LimitedUserCount=%d, want false/0",
			st.HasLimits(), st.LimitedUserCount())
	}
	if lim := st.GetLimiter("u1"); lim != nil {
		t.Fatalf("GetLimiter(u1) after cancel = %v, want nil", lim)
	}
	st.mu.RLock()
	_, exists := st.buckets[1]
	st.mu.RUnlock()
	if exists {
		t.Fatal("bucket remains after limit cancellation")
	}
}

// Deterministically cover the in-flight GetLimiter window: while GetLimiter
// is blocked on the tracker write lock after its initial lookup, the limit is
// cancelled. The recheck under the write lock must return nil without
// inserting a stale bucket.
func TestSpeedTracker_GetLimiterRechecksWhenBlockedAtWriteLock(t *testing.T) {
	l := New()
	st := NewSpeedTracker(l)
	l.UpdateUsers([]model.UserSpec{{ID: 1, UUID: "u1", SpeedLimit: 3}})
	st.UpdateBuckets()

	// Force the on-demand creation path while keeping uuidMap mapped.
	st.mu.Lock()
	delete(st.buckets, 1)
	st.mu.Unlock()

	st.mu.RLock()
	got := make(chan *rate.Limiter, 1)
	go func() {
		got <- st.GetLimiter("u1")
	}()

	// A writer waiting on st.mu makes TryRLock fail even though we still hold
	// the read lock, so this waits until GetLimiter is queued on st.mu.Lock.
	deadline := time.Now().Add(3 * time.Second)
	for st.mu.TryRLock() {
		st.mu.RUnlock()
		if time.Now().After(deadline) {
			st.mu.RUnlock()
			t.Fatal("GetLimiter did not block at the tracker write lock")
		}
		runtime.Gosched()
	}

	l.UpdateUsers([]model.UserSpec{{ID: 1, UUID: "u1", SpeedLimit: 0}})
	st.mu.RUnlock()

	select {
	case lim := <-got:
		if lim != nil {
			t.Fatalf("in-flight GetLimiter returned %v for a cancelled limit, want nil", lim)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("GetLimiter did not return after lock release")
	}
	st.mu.RLock()
	_, exists := st.buckets[1]
	st.mu.RUnlock()
	if exists {
		t.Fatal("in-flight GetLimiter inserted a stale bucket after cancellation")
	}

	st.UpdateBuckets()
	if st.HasLimits() || st.LimitedUserCount() != 0 {
		t.Fatalf("after UpdateBuckets: HasLimits=%v LimitedUserCount=%d, want false/0",
			st.HasLimits(), st.LimitedUserCount())
	}
}
