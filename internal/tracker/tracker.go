package tracker

import (
	cryptorand "crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"sync"
	"sync/atomic"
	"time"
)

// snapshot is an immutable point-in-time view of tracker state.
// It is swapped atomically so readers never block writers.
type snapshot struct {
	aliveIPs  map[int]map[string]bool // userID → set of source IPs
	online    map[int]int             // userID → distinct IP count
	connCount int
	inSpeed   int64
	outSpeed  int64
	// intervalSec is the sampling window (seconds) the cycle speeds were
	// measured over; never zero.
	intervalSec int64
}

// Tracker computes per-user traffic deltas from cumulative counters
// provided by the kernel, and accumulates totals for panel reporting.
//
// Architecture: the kernel maintains per-user atomic counters and IP sets.
// Each tick, the service calls Process() with cumulative per-user traffic.
// Tracker computes deltas against the previous cycle's values — O(users),
// not O(connections).
//
// Thread safety: Process() acquires mu to update internal state, then
// atomically publishes a new snapshot. All read methods (Flush*,
// CurrentOnline, *Speed) read the snapshot lock-free.
// This eliminates contention between the 10s Process tick and the 60s
// flush/push tick.
type Tracker struct {
	mu sync.Mutex

	// lastSeen stores the cumulative traffic from the previous Process() call.
	// Protected by mu — only written by Process.
	lastSeen map[int][2]int64 // userID → [upload, download] cumulative

	// lastProcess is the wall-clock time of the previous Process() call, used
	// to derive the real sampling interval for speed computation. Protected
	// by mu. Zero until the first Process (default 10s window).
	lastProcess time.Time

	// pending accumulates deltas between flushes.
	// Protected by mu — written by Process, drained by FlushTrafficBatch.
	pendingTraffic map[int][2]int64

	// retryBatch holds an immutable failed traffic batch with its original
	// report_id so retries resend the exact same payload and never merge new
	// traffic under an already-attempted idempotency key.
	retryBatch *ReportBatch

	// live holds the current snapshot, swapped atomically.
	// Readers load this pointer without any lock.
	live atomic.Pointer[snapshot]

	// lastAliveIPsHash detects changes to avoid duplicate reports, keyed
	// by consumer so independent consumers (REST report, WS device batch)
	// never steal each other's updates. Protected by mu.
	lastAliveIPsHash map[string]string
	// aliveIPsSeen distinguishes "consumer never initialized" (skip the
	// initial empty snapshot) from "last report was non-empty and devices
	// just went offline" (must send an explicit empty map to clear them).
	aliveIPsSeen map[string]bool
}

// Alive-IP report consumers with independent dedup state.
const (
	ConsumerReport = "report" // REST panel report (pushReportAsync/Sync)
	ConsumerWS     = "ws"     // WebSocket device batch
)

// aliveIPsHashDirty marks a consumer whose last push failed. It can never
// equal a computed hash ("" or hex sha256), forcing the next flush to
// retransmit even if the alive snapshot is unchanged.
const aliveIPsHashDirty = "dirty"

func New() *Tracker {
	t := &Tracker{
		lastSeen:         make(map[int][2]int64),
		pendingTraffic:   make(map[int][2]int64),
		lastAliveIPsHash: make(map[string]string),
		aliveIPsSeen:     make(map[string]bool),
	}
	// Publish initial empty snapshot.
	t.live.Store(&snapshot{
		aliveIPs:    make(map[int]map[string]bool),
		online:      make(map[int]int),
		intervalSec: 10,
	})
	return t
}

// Process computes per-user traffic deltas from cumulative kernel counters.
// Also stores alive IPs and connection count. O(users).
//
// This is the only writer to lastSeen and pendingTraffic.
// After computing deltas, it publishes a new snapshot for lock-free reads.
func (t *Tracker) Process(
	cumTraffic map[int][2]int64,
	kernelAliveIPs map[int]map[string]bool,
	connCount int,
) {
	t.mu.Lock()
	defer t.mu.Unlock()

	// Derive the real sampling window from the gap between Process calls
	// (default 10s for the first tick) instead of hardcoding the track
	// interval, so speeds stay correct for any configured track_interval.
	now := time.Now()
	intervalSec := int64(10)
	if !t.lastProcess.IsZero() {
		if d := now.Sub(t.lastProcess); d > 0 {
			intervalSec = int64((d + time.Second/2) / time.Second)
		}
	}
	if intervalSec < 1 {
		intervalSec = 1
	}
	t.lastProcess = now

	var cycleIn, cycleOut int64

	for uid, cum := range cumTraffic {
		prev := t.lastSeen[uid]
		deltaUp := cum[0] - prev[0]
		deltaDown := cum[1] - prev[1]

		// Guard against counter reset (kernel restart).
		if deltaUp < 0 {
			deltaUp = cum[0]
		}
		if deltaDown < 0 {
			deltaDown = cum[1]
		}

		t.lastSeen[uid] = cum

		if deltaUp > 0 || deltaDown > 0 {
			cur := t.pendingTraffic[uid]
			cur[0] += deltaUp
			cur[1] += deltaDown
			t.pendingTraffic[uid] = cur

			cycleOut += deltaUp
			cycleIn += deltaDown
		}
	}

	// Prune baselines of users the kernel no longer reports (deleted users or
	// counter resets) so lastSeen cannot grow without bound. Counters are
	// cumulative, so any user still known to the kernel keeps its entry.
	for uid := range t.lastSeen {
		if _, ok := cumTraffic[uid]; !ok {
			delete(t.lastSeen, uid)
		}
	}

	// Compute online from alive IPs.
	online := make(map[int]int, len(kernelAliveIPs))
	for uid, ips := range kernelAliveIPs {
		online[uid] = len(ips)
	}

	// Publish new snapshot (readers will see this atomically).
	t.live.Store(&snapshot{
		aliveIPs:    kernelAliveIPs, // kernel provides fresh copy each tick
		online:      online,
		connCount:   connCount,
		inSpeed:     cycleIn,
		outSpeed:    cycleOut,
		intervalSec: intervalSec,
	})
}

// ResetTrafficBaseline clears the cumulative-counter baseline after the kernel
// switches to a fresh generation whose counters start at zero. Pending traffic,
// the retry batch and alive/online state are preserved: the retiring
// generation's tail is delivered through AddDelta and must not be lost, while
// the next Process call reports the new generation's full cumulative value.
func (t *Tracker) ResetTrafficBaseline() {
	t.mu.Lock()
	t.lastSeen = make(map[int][2]int64)
	t.mu.Unlock()
}

// AddDelta adds traffic that the kernel has already reduced to a delta
// (typically the tail of a retired kernel generation) directly to the pending
// report batch. It deliberately does not touch lastSeen or the speed
// snapshot: the delta belongs to a previous cumulative-counter generation and
// must not become the baseline for Process.
func (t *Tracker) AddDelta(traffic map[int][2]int64) {
	if len(traffic) == 0 {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	for uid, delta := range traffic {
		if delta[0] == 0 && delta[1] == 0 {
			continue
		}
		cur := t.pendingTraffic[uid]
		cur[0] += delta[0]
		cur[1] += delta[1]
		t.pendingTraffic[uid] = cur
	}
}

// ReportBatch is one flushed traffic batch plus its idempotency key. ReportID
// is empty when there was no traffic to report.
type ReportBatch struct {
	Traffic  map[int][2]int64
	ReportID string
}

// FlushTrafficBatch drains pending traffic and binds it to a stable report_id.
// A retry after a failed Report (RestoreTrafficBatch) keeps the same id until
// CompleteTrafficReport is called for the successful attempt.
func (t *Tracker) FlushTrafficBatch() ReportBatch {
	return t.flushTraffic()
}

// flushTraffic is the single batch implementation behind FlushTrafficBatch.
func (t *Tracker) flushTraffic() ReportBatch {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.retryBatch != nil {
		batch := *t.retryBatch
		t.retryBatch = nil
		return batch
	}
	data := t.pendingTraffic
	t.pendingTraffic = make(map[int][2]int64, len(data))
	reportID := ""
	if len(data) > 0 {
		reportID = newTrafficReportID()
	}
	return ReportBatch{Traffic: data, ReportID: reportID}
}

// RestoreTrafficBatch stores a failed immutable batch so the next
// FlushTrafficBatch resends the exact same traffic with its original report_id.
// If another retry batch is already queued, the incoming traffic is merged back
// into pendingTraffic so it will be sent under a fresh report_id.
func (t *Tracker) RestoreTrafficBatch(batch ReportBatch) {
	if len(batch.Traffic) == 0 {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if batch.ReportID != "" && t.retryBatch == nil {
		cp := make(map[int][2]int64, len(batch.Traffic))
		for uid, d := range batch.Traffic {
			cp[uid] = d
		}
		t.retryBatch = &ReportBatch{Traffic: cp, ReportID: batch.ReportID}
		return
	}
	for uid, d := range batch.Traffic {
		cur := t.pendingTraffic[uid]
		cur[0] += d[0]
		cur[1] += d[1]
		t.pendingTraffic[uid] = cur
	}
}

// CompleteTrafficReport clears the retry batch if it matches reportID.
func (t *Tracker) CompleteTrafficReport(reportID string) {
	t.mu.Lock()
	if t.retryBatch != nil && t.retryBatch.ReportID == reportID {
		t.retryBatch = nil
	}
	t.mu.Unlock()
}

// PendingReportID returns the idempotency key of a queued retry batch, if any.
func (t *Tracker) PendingReportID() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.retryBatch != nil {
		return t.retryBatch.ReportID
	}
	return ""
}

// newTrafficReportID produces a unique batch key. crypto/rand keeps concurrent
// nodes/processes distinct; the timestamp keeps ids sortable for debugging.
func newTrafficReportID() string {
	var suffix [8]byte
	if _, err := cryptorand.Read(suffix[:]); err != nil {
		for i := range suffix {
			suffix[i] = 0
		}
	}
	return fmt.Sprintf("%d-%x", time.Now().UnixNano(), suffix)
}

// RestoreTraffic adds traffic back (used when push to panel fails).
func (t *Tracker) RestoreTraffic(data map[int][2]int64) {
	t.mu.Lock()
	for uid, d := range data {
		cur := t.pendingTraffic[uid]
		cur[0] += d[0]
		cur[1] += d[1]
		t.pendingTraffic[uid] = cur
	}
	t.mu.Unlock()
}

// FlushAliveIPs returns per-user alive IPs for the REST report consumer.
// Returns nil if unchanged since that consumer's last flush.
func (t *Tracker) FlushAliveIPs() map[int][]string {
	return t.FlushAliveIPsFor(ConsumerReport)
}

// FlushAliveIPsFor returns an independent deep copy of the per-user alive
// IPs for the given consumer. Each consumer keeps its own dedup hash, so
// the REST report and the WS device batch do not suppress each other.
// The returned map and slices are freshly allocated: callers may serialize
// them asynchronously while later flushes build new copies.
func (t *Tracker) FlushAliveIPsFor(consumer string) map[int][]string {
	s := t.live.Load()

	t.mu.Lock()
	defer t.mu.Unlock()

	// Calculate hash of current aliveIPs
	currentHash := calcAliveIPsHash(s.aliveIPs)

	// If no changes for this consumer, return nil to avoid duplicate reporting.
	// A consumer that has never reported skips the initial empty snapshot, but
	// a previously non-empty consumer must receive an explicit empty map when
	// every device goes offline (so the panel can clear its state).
	if t.aliveIPsSeen[consumer] && currentHash == t.lastAliveIPsHash[consumer] {
		return nil
	}
	if !t.aliveIPsSeen[consumer] && len(s.aliveIPs) == 0 {
		return nil
	}

	t.lastAliveIPsHash[consumer] = currentHash
	t.aliveIPsSeen[consumer] = true

	out := make(map[int][]string, len(s.aliveIPs))
	for uid, ips := range s.aliveIPs {
		list := make([]string, 0, len(ips))
		for ip := range ips {
			list = append(list, ip)
		}
		out[uid] = list
	}
	return out
}

// calcAliveIPsHash computes a deterministic hash for change detection.
func calcAliveIPsHash(aliveIPs map[int]map[string]bool) string {
	if len(aliveIPs) == 0 {
		return ""
	}

	h := sha256.New()

	// Sort user IDs for consistent hashing
	userIDs := make([]int, 0, len(aliveIPs))
	for uid := range aliveIPs {
		userIDs = append(userIDs, uid)
	}
	sort.Ints(userIDs)

	for _, uid := range userIDs {
		ips := aliveIPs[uid]
		// Sort IPs for consistent hashing
		ipList := make([]string, 0, len(ips))
		for ip := range ips {
			ipList = append(ipList, ip)
		}
		sort.Strings(ipList)

		// Write user ID and IPs to hash. NUL separators disambiguate the
		// uid/IP and IP/IP boundaries (IP strings never contain 0x00), so
		// e.g. uid 1 + "2.3.4.5" cannot collide with uid 1 + "2.3.4" + "5".
		h.Write([]byte{byte(uid >> 24), byte(uid >> 16), byte(uid >> 8), byte(uid), 0})
		for _, ip := range ipList {
			h.Write([]byte(ip))
			h.Write([]byte{0})
		}
	}

	return hex.EncodeToString(h.Sum(nil))
}

// CurrentOnline returns a snapshot copy of user_id → device count (distinct IPs).
// Lock-free: reads from live snapshot.
func (t *Tracker) CurrentOnline() map[int]int {
	s := t.live.Load()
	cp := make(map[int]int, len(s.online))
	for k, v := range s.online {
		cp[k] = v
	}
	return cp
}

// RestoreAliveIPs is called when a consumer's push failed. It rolls back
// that consumer's dedup state so the next flush really retransmits instead
// of being suppressed as "unchanged". Retransmission uses the current live
// snapshot (refreshed by Process each tick), which supersedes the failed
// data; data is accepted for API compatibility.
func (t *Tracker) RestoreAliveIPs(consumer string, data map[int][]string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.lastAliveIPsHash[consumer] = aliveIPsHashDirty
	t.aliveIPsSeen[consumer] = true
}

// ResetAliveIPsConsumer clears a consumer's dedup hash so the next flush
// retransmits the current alive snapshot even if it is unchanged. Used after a
// failed WS send or a reconnect, when the previous frame may have been lost.
func (t *Tracker) ResetAliveIPsConsumer(consumer string) {
	t.mu.Lock()
	// Keep the consumer marked as initialized and force a mismatch so the
	// next flush retransmits the current snapshot, including an empty one.
	t.lastAliveIPsHash[consumer] = aliveIPsHashDirty
	t.aliveIPsSeen[consumer] = true
	t.mu.Unlock()
}

// ActiveConnections returns the last observed active connection count.
// Lock-free: reads from live snapshot.
func (t *Tracker) ActiveConnections() int {
	return t.live.Load().connCount
}

// InboundSpeed returns the last observed inbound (download) speed in bytes/second.
// Lock-free: reads from live snapshot.
func (t *Tracker) InboundSpeed() int64 {
	s := t.live.Load()
	return s.inSpeed / speedInterval(s)
}

// OutboundSpeed returns the last observed outbound (upload) speed in bytes/second.
// Lock-free: reads from live snapshot.
func (t *Tracker) OutboundSpeed() int64 {
	s := t.live.Load()
	return s.outSpeed / speedInterval(s)
}

// speedInterval guards against a zero sampling window (defensive; Process
// always publishes >= 1s).
func speedInterval(s *snapshot) int64 {
	if s.intervalSec < 1 {
		return 10
	}
	return s.intervalSec
}
