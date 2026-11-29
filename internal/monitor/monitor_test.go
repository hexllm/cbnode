package monitor

import (
	"testing"
	"time"
)

func withCache(t *testing.T, cache Status, at time.Time) {
	t.Helper()
	collectMu.Lock()
	savedCache, savedAt := collectCache, collectCacheAt
	collectCache, collectCacheAt = cache, at
	collectMu.Unlock()
	t.Cleanup(func() {
		collectMu.Lock()
		collectCache, collectCacheAt = savedCache, savedAt
		collectMu.Unlock()
	})
}

// A burst of Collect() callers (per-node services + machine status) must reuse
// one snapshot so the global network baseline is not reset every few ms.
func TestCollectReusesSnapshotWithinTTL(t *testing.T) {
	withCache(t, Status{Uptime: 12345, NumGC: 7, CPUPerCore: []float64{1, 2}}, time.Now())

	got := Collect()
	if got.Uptime != 12345 || got.NumGC != 7 {
		t.Fatalf("expected cached snapshot, got %#v", got)
	}
	if len(got.CPUPerCore) != 2 || got.CPUPerCore[1] != 2 {
		t.Fatalf("cached per-core values lost: %#v", got.CPUPerCore)
	}

	// Mutating the returned copy must not corrupt the cache.
	got.CPUPerCore[0] = 99
	collectMu.Lock()
	cachedCore := collectCache.CPUPerCore[0]
	collectMu.Unlock()
	if cachedCore != 1 {
		t.Fatalf("caller mutated the cached slice: got %v, want 1", cachedCore)
	}
}

// Once the TTL expires Collect() must take a fresh sample.
func TestCollectRefreshesAfterTTL(t *testing.T) {
	withCache(t, Status{Uptime: 999999}, time.Now().Add(-collectTTL-time.Second))

	got := Collect()
	if got.Uptime == 999999 {
		t.Fatal("expired cache must not be reused")
	}
}
