package limiter

import (
	"sync"
	"sync/atomic"

	"github.com/hexllm/cbnode/internal/model"
	"golang.org/x/time/rate"
)

// SpeedTrackerLogCallback is called when bucket updates occur.
type SpeedTrackerLogCallback func(msg string)

// SpeedTracker manages per-user token-bucket rate limiters.
// It does NOT wrap connections itself — instead, ConnTracker consults it
// via GetLimiter to embed rate limiting in the same tracked connection
// wrapper that does byte counting.
type SpeedTracker struct {
	limiter *Limiter
	mu      sync.RWMutex
	buckets map[int]*rate.Limiter // userID → shared rate limiter
	uuidMap map[string]int        // UUID → userID

	// Metrics: hasLimits is derived from configured limits, not from the
	// number of live buckets, so it is correct before the first connection.
	hasLimits    atomic.Bool
	limitedUsers atomic.Int64

	// Optional callback for logging
	logFunc SpeedTrackerLogCallback
}

// NewSpeedTracker creates a bucket manager for per-user bandwidth throttling.
func NewSpeedTracker(l *Limiter) *SpeedTracker {
	return &SpeedTracker{
		limiter: l,
		buckets: make(map[int]*rate.Limiter),
		uuidMap: make(map[string]int),
	}
}

// SetLogCallback sets the logging callback.
func (t *SpeedTracker) SetLogCallback(f SpeedTrackerLogCallback) {
	t.logFunc = f
}

// UpdateBuckets updates the UUID→userID mapping and syncs existing limiters.
func (t *SpeedTracker) UpdateBuckets() {
	currentUsers := make([]model.UserSpec, 0, 32)
	t.limiter.mu.RLock()
	for _, u := range t.limiter.users {
		currentUsers = append(currentUsers, u)
	}
	t.limiter.mu.RUnlock()

	func() {
		t.mu.Lock()
		defer t.mu.Unlock()

		newUUIDMap := make(map[string]int, len(currentUsers))
		activeIDs := make(map[int]struct{}, len(currentUsers))
		limitedCount := 0

		for _, user := range currentUsers {
			activeIDs[user.ID] = struct{}{}
			if user.UUID != "" {
				newUUIDMap[user.UUID] = user.ID
			}

			// Create or update the bucket for every configured limit. Creating
			// eagerly (instead of only on first connection) ensures a user who
			// already has established connections starts being limited as soon
			// as the panel enables the limit.
			if user.SpeedLimit > 0 {
				if user.UUID != "" {
					limitedCount++
				}
				bytesPerSec := int(user.SpeedLimit) * 1_000_000 / 8
				burst := bytesPerSec
				if lim, ok := t.buckets[user.ID]; ok {
					lim.SetLimit(rate.Limit(bytesPerSec))
					lim.SetBurst(burst)
				} else {
					t.buckets[user.ID] = rate.NewLimiter(rate.Limit(bytesPerSec), burst)
				}
			} else if lim, ok := t.buckets[user.ID]; ok {
				// Release already-established connections immediately:
				// tracked connections resolve the bucket on every I/O, so an
				// infinite limiter would otherwise keep them throttled.
				lim.SetLimit(rate.Inf)
				delete(t.buckets, user.ID)
			}
		}

		// Clean up buckets for removed users
		for id := range t.buckets {
			if _, ok := activeIDs[id]; !ok {
				delete(t.buckets, id)
			}
		}

		t.uuidMap = newUUIDMap
		t.hasLimits.Store(limitedCount > 0)
		t.limitedUsers.Store(int64(limitedCount))
	}()

	if t.logFunc != nil {
		t.logFunc("buckets updated")
	}
}

// GetLimiter returns the rate limiter for the given user UUID, or nil if
// no limit applies. Creates limiter on-demand if not exists.
// Thread-safe.
func (t *SpeedTracker) GetLimiter(user string) *rate.Limiter {
	t.mu.RLock()
	uid, exists := t.uuidMap[user]
	if !exists {
		t.mu.RUnlock()
		return nil
	}
	if lim, ok := t.buckets[uid]; ok {
		t.mu.RUnlock()
		return lim
	}
	t.mu.RUnlock()

	// Lock order: UpdateBuckets releases limiter.mu before taking t.mu, and
	// Limiter never calls back into SpeedTracker while holding limiter.mu, so
	// taking t.mu then limiter.mu here is safe. Re-check both maps under t.mu
	// after acquiring it: UpdateBuckets may have cancelled the limit, changed
	// the UUID mapping, or deleted the bucket since the read above.
	t.mu.Lock()
	defer t.mu.Unlock()
	if cur, ok := t.uuidMap[user]; !ok || cur != uid {
		return nil
	}
	t.limiter.mu.RLock()
	u, ok := t.limiter.users[uid]
	t.limiter.mu.RUnlock()
	if !ok || u.SpeedLimit <= 0 {
		return nil
	}
	// Double-check after acquiring the write lock: another connection may
	// have created the bucket while this call waited.
	if existing, ok := t.buckets[uid]; ok {
		return existing
	}
	bytesPerSec := int(u.SpeedLimit) * 1_000_000 / 8
	lim := rate.NewLimiter(rate.Limit(bytesPerSec), bytesPerSec)
	t.buckets[uid] = lim
	t.hasLimits.Store(true)
	return lim
}

// HasLimits returns true if any user currently has a speed limit configured.
func (t *SpeedTracker) HasLimits() bool {
	return t.hasLimits.Load()
}

// LimitedUserCount returns the number of users with a configured speed limit.
func (t *SpeedTracker) LimitedUserCount() int {
	return int(t.limitedUsers.Load())
}
