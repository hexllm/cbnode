package tracker

import (
	"testing"
	"time"
)

func TestProcess_InitialTraffic(t *testing.T) {
	tr := New()
	cumTraffic := map[int][2]int64{
		1: {100, 200},
		2: {50, 80},
	}
	aliveIPs := map[int]map[string]bool{
		1: {"1.1.1.1": true},
		2: {"2.2.2.2": true},
	}
	tr.Process(cumTraffic, aliveIPs, 2)

	flushed := tr.FlushTrafficBatch().Traffic
	if flushed[1] != [2]int64{100, 200} {
		t.Errorf("user 1 traffic: got %v", flushed[1])
	}
	if flushed[2] != [2]int64{50, 80} {
		t.Errorf("user 2 traffic: got %v", flushed[2])
	}
}

func TestProcess_DeltaCalculation(t *testing.T) {
	tr := New()

	// First tick
	tr.Process(map[int][2]int64{1: {100, 200}}, nil, 1)

	// Second tick — counters advanced
	tr.Process(map[int][2]int64{1: {300, 500}}, nil, 1)

	flushed := tr.FlushTrafficBatch().Traffic
	// Total: first tick 100/200 + delta 200/300 = 300/500
	if flushed[1] != [2]int64{300, 500} {
		t.Errorf("accumulated: got %v, want [300,500]", flushed[1])
	}
}

func TestProcess_CounterReset(t *testing.T) {
	tr := New()

	// First tick with high counters
	tr.Process(map[int][2]int64{1: {1000, 2000}}, nil, 1)
	tr.FlushTrafficBatch() // clear accumulator

	// Counter reset (new value < old value) — treat as fresh
	tr.Process(map[int][2]int64{1: {50, 80}}, nil, 1)

	flushed := tr.FlushTrafficBatch().Traffic
	if flushed[1] != [2]int64{50, 80} {
		t.Errorf("counter reset: got %v, want [50,80]", flushed[1])
	}
}

func TestProcess_UserDisappears(t *testing.T) {
	tr := New()

	// Tick 1: user present
	tr.Process(map[int][2]int64{1: {100, 200}}, nil, 1)

	// Tick 2: user gone
	tr.Process(map[int][2]int64{}, nil, 0)

	// Tick 3: user reappears — should count full bytes (treated as new)
	tr.Process(map[int][2]int64{1: {50, 30}}, nil, 1)

	flushed := tr.FlushTrafficBatch().Traffic
	// First tick: 100/200, tick 2: 0, tick 3: 50/30 = total 150/230
	if flushed[1] != [2]int64{150, 230} {
		t.Errorf("after disappear: got %v, want [150,230]", flushed[1])
	}
}

func TestProcess_ZeroTraffic(t *testing.T) {
	tr := New()
	tr.Process(map[int][2]int64{}, nil, 0)

	if flushed := tr.FlushTrafficBatch().Traffic; len(flushed) != 0 {
		t.Errorf("expected no traffic for empty input, got %v", flushed)
	}
}

func TestFlushTraffic(t *testing.T) {
	tr := New()
	tr.Process(map[int][2]int64{
		1: {100, 200},
		2: {50, 80},
	}, nil, 2)

	flushed := tr.FlushTrafficBatch().Traffic
	if flushed[1] != [2]int64{100, 200} {
		t.Errorf("flushed user 1: got %v", flushed[1])
	}
	if flushed[2] != [2]int64{50, 80} {
		t.Errorf("flushed user 2: got %v", flushed[2])
	}

	// After flush, should be empty
	flushed2 := tr.FlushTrafficBatch().Traffic
	if len(flushed2) != 0 {
		t.Errorf("expected empty after second flush, got %v", flushed2)
	}
}

func TestRestoreTraffic(t *testing.T) {
	tr := New()
	tr.Process(map[int][2]int64{1: {100, 200}}, nil, 1)

	flushed := tr.FlushTrafficBatch().Traffic
	tr.RestoreTraffic(flushed)

	restored := tr.FlushTrafficBatch().Traffic
	if len(restored) == 0 {
		t.Error("expected traffic after restore")
	}
	if restored[1] != [2]int64{100, 200} {
		t.Errorf("restored: got %v", restored[1])
	}
}

func TestRestoreTraffic_Additive(t *testing.T) {
	tr := New()

	// Two ticks accumulate
	tr.Process(map[int][2]int64{1: {100, 200}}, nil, 1)
	tr.Process(map[int][2]int64{1: {200, 400}}, nil, 1)

	// Flush and restore
	first := tr.FlushTrafficBatch().Traffic
	tr.RestoreTraffic(first)

	// Generate additional traffic
	tr.Process(map[int][2]int64{1: {250, 500}}, nil, 1)

	final := tr.FlushTrafficBatch().Traffic
	// Restored: 200/400 (initial 100/200 + delta 100/200) + new delta 50/100 = 250/500
	if final[1][0] != 250 || final[1][1] != 500 {
		t.Errorf("additive restore: got %v", final[1])
	}
}

func TestFlushAliveIPs(t *testing.T) {
	tr := New()
	aliveIPs := map[int]map[string]bool{
		1: {"1.1.1.1": true, "2.2.2.2": true},
		2: {"3.3.3.3": true},
	}
	tr.Process(map[int][2]int64{1: {100, 200}, 2: {30, 40}}, aliveIPs, 3)

	flushed := tr.FlushAliveIPs()
	if len(flushed[1]) != 2 {
		t.Errorf("user 1 IPs: got %d, want 2", len(flushed[1]))
	}
	if len(flushed[2]) != 1 {
		t.Errorf("user 2 IPs: got %d, want 1", len(flushed[2]))
	}

	// Without another Process call, hash is same → returns nil (skip duplicate)
	flushed2 := tr.FlushAliveIPs()
	if flushed2 != nil {
		t.Errorf("expected nil on duplicate flush, got %v", flushed2)
	}
}

func TestFlushAliveIPs_DedupSameIP(t *testing.T) {
	tr := New()
	aliveIPs := map[int]map[string]bool{
		1: {"1.1.1.1": true},
	}
	tr.Process(map[int][2]int64{1: {100, 200}}, aliveIPs, 2)

	flushed := tr.FlushAliveIPs()
	if len(flushed[1]) != 1 {
		t.Errorf("expected 1 IP, got %d", len(flushed[1]))
	}
}

func TestFlushAliveIPs_IndependentConsumers(t *testing.T) {
	tr := New()
	tr.Process(map[int][2]int64{1: {100, 200}}, map[int]map[string]bool{
		1: {"1.1.1.1": true},
	}, 1)

	// Both consumers must receive the same snapshot independently.
	report := tr.FlushAliveIPs()
	ws := tr.FlushAliveIPsFor(ConsumerWS)
	if len(report[1]) != 1 || len(ws[1]) != 1 {
		t.Fatalf("both consumers should get data: report=%v ws=%v", report, ws)
	}

	// Each consumer dedups only against its own last flush.
	if tr.FlushAliveIPs() != nil {
		t.Error("report consumer should dedup its own flush")
	}
	if tr.FlushAliveIPsFor(ConsumerWS) != nil {
		t.Error("ws consumer should dedup its own flush")
	}

	// A new snapshot reaches both consumers again.
	tr.Process(map[int][2]int64{1: {150, 250}}, map[int]map[string]bool{
		1: {"1.1.1.1": true, "2.2.2.2": true},
	}, 2)
	if got := tr.FlushAliveIPs(); len(got[1]) != 2 {
		t.Errorf("report consumer should see update, got %v", got)
	}
	if got := tr.FlushAliveIPsFor(ConsumerWS); len(got[1]) != 2 {
		t.Errorf("ws consumer should see update, got %v", got)
	}
}

func TestFlushAliveIPs_DeepCopy(t *testing.T) {
	tr := New()
	tr.Process(map[int][2]int64{1: {100, 200}}, map[int]map[string]bool{
		1: {"1.1.1.1": true},
	}, 1)

	first := tr.FlushAliveIPs()
	// Mutating the returned map/slice must not affect later flushes or
	// internal state (async report serialization safety).
	first[1][0] = "9.9.9.9"
	first[2] = []string{"8.8.8.8"}

	tr.Process(map[int][2]int64{1: {150, 250}}, map[int]map[string]bool{
		1: {"1.1.1.1": true, "2.2.2.2": true},
	}, 2)
	second := tr.FlushAliveIPs()
	if len(second) != 1 || len(second[1]) != 2 {
		t.Fatalf("internal state corrupted by caller mutation: %v", second)
	}
	for _, ip := range second[1] {
		if ip != "1.1.1.1" && ip != "2.2.2.2" {
			t.Fatalf("unexpected ip %q in fresh snapshot", ip)
		}
	}
}

func TestRestoreAliveIPs_ForcesRetransmit(t *testing.T) {
	tr := New()
	tr.Process(map[int][2]int64{1: {100, 200}}, map[int]map[string]bool{
		1: {"1.1.1.1": true},
	}, 1)

	flushed := tr.FlushAliveIPs()
	if flushed == nil {
		t.Fatal("first flush should return data")
	}
	// Unchanged snapshot → deduped.
	if tr.FlushAliveIPs() != nil {
		t.Fatal("second flush should be deduped")
	}

	// Push failed: restore must force the next flush to retransmit even
	// though the snapshot did not change.
	tr.RestoreAliveIPs(ConsumerReport, flushed)
	again := tr.FlushAliveIPs()
	if again == nil || len(again[1]) != 1 {
		t.Fatalf("restore should force retransmit, got %v", again)
	}

	// Restoring one consumer must not affect the other's dedup state.
	tr.RestoreAliveIPs(ConsumerReport, flushed)
	if tr.FlushAliveIPsFor(ConsumerWS) == nil {
		t.Fatal("ws consumer should still get its first snapshot")
	}
}

func TestProcess_NoTrafficDelta(t *testing.T) {
	tr := New()

	tr.Process(map[int][2]int64{1: {100, 200}}, nil, 1)
	tr.FlushTrafficBatch() // clear

	// Same values — no delta
	tr.Process(map[int][2]int64{1: {100, 200}}, nil, 1)
	if flushed := tr.FlushTrafficBatch().Traffic; len(flushed) != 0 {
		t.Errorf("expected no traffic for zero delta, got %v", flushed)
	}
}

func TestTrafficAccumulation(t *testing.T) {
	tr := New()

	// Tick 1
	tr.Process(map[int][2]int64{1: {100, 200}}, nil, 1)
	// Tick 2 (cumulative 300, 500 → delta 200, 300)
	tr.Process(map[int][2]int64{1: {300, 500}}, nil, 1)
	// Tick 3 (cumulative 350, 600 → delta 50, 100)
	tr.Process(map[int][2]int64{1: {350, 600}}, nil, 1)

	flushed := tr.FlushTrafficBatch().Traffic
	// Total: 100+200+50 = 350 upload, 200+300+100 = 600 download
	if flushed[1] != [2]int64{350, 600} {
		t.Errorf("accumulated: got %v, want [350,600]", flushed[1])
	}
}

// TestCalcAliveIPsHash_SeparatorPreventsCollision: without NUL separators the
// concatenated IP strings of {"1.2.3.4","56.7.8.9"} and {"1.2.3.45","6.7.8.9"}
// are byte-identical, hiding device changes from the dedup logic.
func TestCalcAliveIPsHash_SeparatorPreventsCollision(t *testing.T) {
	a := map[int]map[string]bool{7: {"1.2.3.4": true, "56.7.8.9": true}}
	b := map[int]map[string]bool{7: {"1.2.3.45": true, "6.7.8.9": true}}
	ha, hb := calcAliveIPsHash(a), calcAliveIPsHash(b)
	if ha == hb {
		t.Fatalf("IP-boundary collision: both sets hash to %s", ha)
	}
	if ha == "" || hb == "" {
		t.Fatal("non-empty sets must produce a hash")
	}
	// Deterministic for the same set.
	if calcAliveIPsHash(a) != ha {
		t.Error("hash must be deterministic")
	}
	if calcAliveIPsHash(nil) != "" {
		t.Error("empty set must hash to empty string")
	}
}

// TestSpeedUsesActualInterval: speeds must be divided by the real sampling
// window, not a hardcoded 10s.
func TestSpeedUsesActualInterval(t *testing.T) {
	tr := New()

	// First tick has no previous sample: default 10s window.
	tr.Process(map[int][2]int64{1: {1000, 2000}}, nil, 1)
	if got := tr.OutboundSpeed(); got != 100 {
		t.Errorf("first tick outbound = %d, want 100 (1000/10)", got)
	}
	if got := tr.InboundSpeed(); got != 200 {
		t.Errorf("first tick inbound = %d, want 200 (2000/10)", got)
	}

	// Simulate a 5s sampling gap: delta 500/1000 → 100/200 B/s.
	tr.lastProcess = time.Now().Add(-5 * time.Second)
	tr.Process(map[int][2]int64{1: {1500, 3000}}, nil, 1)
	if got := tr.OutboundSpeed(); got != 100 {
		t.Errorf("5s interval outbound = %d, want 100 (500/5)", got)
	}
	if got := tr.InboundSpeed(); got != 200 {
		t.Errorf("5s interval inbound = %d, want 200 (1000/5)", got)
	}

	// Simulate a 20s sampling gap: delta 2000/4000 → 100/200 B/s.
	tr.lastProcess = time.Now().Add(-20 * time.Second)
	tr.Process(map[int][2]int64{1: {3500, 7000}}, nil, 1)
	if got := tr.OutboundSpeed(); got != 100 {
		t.Errorf("20s interval outbound = %d, want 100 (2000/20)", got)
	}
	if got := tr.InboundSpeed(); got != 200 {
		t.Errorf("20s interval inbound = %d, want 200 (4000/20)", got)
	}
}

// TestProcess_PrunesLastSeen: baselines of users no longer reported by the
// kernel must be dropped so the map cannot grow without bound.
func TestProcess_PrunesLastSeen(t *testing.T) {
	tr := New()
	tr.Process(map[int][2]int64{1: {100, 200}, 2: {50, 80}}, nil, 2)
	tr.FlushTrafficBatch()

	// User 2 was deleted from the kernel user set.
	tr.Process(map[int][2]int64{1: {150, 250}}, nil, 1)

	tr.mu.Lock()
	_, stillThere := tr.lastSeen[2]
	n := len(tr.lastSeen)
	tr.mu.Unlock()
	if stillThere {
		t.Error("lastSeen entry for deleted user 2 must be pruned")
	}
	if n != 1 {
		t.Errorf("lastSeen size = %d, want 1", n)
	}
}

// TestResetAliveIPsConsumer verifies the WS retry path: resetting one
// consumer's dedup hash forces a resend without affecting other consumers.
func TestResetAliveIPsConsumer(t *testing.T) {
	tr := New()
	alive := map[int]map[string]bool{1: {"1.2.3.4": true}}
	tr.Process(nil, alive, 1)

	first := tr.FlushAliveIPsFor(ConsumerWS)
	if first == nil {
		t.Fatal("first WS flush must return the snapshot")
	}
	if again := tr.FlushAliveIPsFor(ConsumerWS); again != nil {
		t.Fatal("unchanged WS snapshot must be deduplicated")
	}

	// REST consumer has independent state and must still emit once.
	if got := tr.FlushAliveIPsFor(ConsumerReport); got == nil {
		t.Fatal("report consumer was incorrectly deduplicated")
	}

	tr.ResetAliveIPsConsumer(ConsumerWS)
	if resent := tr.FlushAliveIPsFor(ConsumerWS); resent == nil {
		t.Fatal("reset consumer must retransmit the current snapshot")
	} else if len(resent[1]) != 1 || resent[1][0] != "1.2.3.4" {
		t.Fatalf("unexpected retransmitted snapshot: %+v", resent)
	}
}

// P1-9: a traffic batch keeps the same report_id across a failed attempt and
// the retry, and only clears it after a successful report.
func TestFlushTrafficBatchReusesReportIDAfterRestore(t *testing.T) {
	tr := New()
	tr.Process(map[int][2]int64{1: {10, 20}}, nil, 1)

	first := tr.FlushTrafficBatch()
	if first.ReportID == "" {
		t.Fatal("non-empty traffic batch must get a report_id")
	}
	if len(first.Traffic) == 0 {
		t.Fatal("expected traffic in first batch")
	}

	// Simulate a failed report with new traffic arriving before retry:
	// retry must resend the exact original batch under the original report_id,
	// leaving new traffic for a subsequent batch with a fresh id.
	tr.RestoreTrafficBatch(first)
	tr.Process(map[int][2]int64{1: {15, 25}}, nil, 1)
	second := tr.FlushTrafficBatch()
	if second.ReportID != first.ReportID {
		t.Fatalf("retry report_id = %q, want the original %q", second.ReportID, first.ReportID)
	}
	if second.Traffic[1] != first.Traffic[1] {
		t.Fatalf("retry traffic = %v, want immutable %v (must not merge new traffic)", second.Traffic, first.Traffic)
	}

	// Success clears the retry batch; new traffic gets a fresh id.
	tr.CompleteTrafficReport(second.ReportID)
	if got := tr.PendingReportID(); got != "" {
		t.Fatalf("pending report_id after success = %q, want empty", got)
	}
	third := tr.FlushTrafficBatch()
	if third.ReportID == "" || third.ReportID == first.ReportID {
		t.Fatalf("new batch report_id = %q, want a fresh non-empty id", third.ReportID)
	}
	if third.Traffic[1] != [2]int64{5, 5} {
		t.Fatalf("new batch traffic = %v, want delta [5 5]", third.Traffic)
	}
}

// An empty flush must not mint a report_id.
func TestFlushTrafficBatchEmptyHasNoReportID(t *testing.T) {
	tr := New()
	batch := tr.FlushTrafficBatch()
	if batch.ReportID != "" {
		t.Fatalf("empty batch report_id = %q, want empty", batch.ReportID)
	}
}

// P2-9: once devices have been reported, all-offline must flush an explicit
// empty (non-nil) map so the panel can clear them; a never-initialized
// consumer skips the initial empty snapshot.
func TestFlushAliveIPsClearsWhenAllDevicesGoOffline(t *testing.T) {
	tr := New()
	if initial := tr.FlushAliveIPs(); initial != nil {
		t.Fatalf("uninitialized consumer must not emit an empty snapshot, got %v", initial)
	}

	tr.Process(map[int][2]int64{1: {10, 20}}, map[int]map[string]bool{
		1: {"1.1.1.1": true},
	}, 1)
	if first := tr.FlushAliveIPs(); len(first) != 1 {
		t.Fatalf("first flush = %v, want one online user", first)
	}

	// All devices offline.
	tr.Process(map[int][2]int64{}, map[int]map[string]bool{}, 0)
	cleared := tr.FlushAliveIPs()
	if cleared == nil {
		t.Fatal("all-offline must emit a non-nil empty map to clear panel state")
	}
	if len(cleared) != 0 {
		t.Fatalf("all-offline flush = %v, want empty map", cleared)
	}

	// Repeating the empty snapshot is deduplicated.
	if again := tr.FlushAliveIPs(); again != nil {
		t.Fatalf("unchanged empty snapshot must be deduplicated, got %v", again)
	}
}

func TestTrackerAddDelta(t *testing.T) {
	t.Run("accumulates directly into pending", func(t *testing.T) {
		tr := New()
		tr.AddDelta(map[int][2]int64{1: {10, 20}, 2: {3, 4}})
		tr.AddDelta(map[int][2]int64{1: {5, 6}})

		batch := tr.FlushTrafficBatch()
		if batch.ReportID == "" {
			t.Fatal("non-empty AddDelta batch must get a report id")
		}
		if got := batch.Traffic[1]; got != [2]int64{15, 26} {
			t.Fatalf("user 1 traffic = %v, want [15 26]", got)
		}
		if got := batch.Traffic[2]; got != [2]int64{3, 4} {
			t.Fatalf("user 2 traffic = %v, want [3 4]", got)
		}
	})

	t.Run("does not become a Process baseline", func(t *testing.T) {
		tr := New()
		tr.AddDelta(map[int][2]int64{1: {30, 40}})
		// If AddDelta updated lastSeen, this first cumulative sample would be
		// truncated to 70/160 and the following delta would still match.
		tr.Process(map[int][2]int64{1: {100, 200}}, nil, 1)
		tr.Process(map[int][2]int64{1: {150, 250}}, nil, 1)

		got := tr.FlushTrafficBatch().Traffic[1]
		if want := [2]int64{180, 290}; got != want {
			t.Fatalf("mixed traffic = %v, want %v (AddDelta+100/200+50/50)", got, want)
		}
	})

	t.Run("delta after Process is not recounted", func(t *testing.T) {
		tr := New()
		tr.Process(map[int][2]int64{1: {100, 200}}, nil, 1)
		tr.AddDelta(map[int][2]int64{1: {7, 8}})
		tr.Process(map[int][2]int64{1: {120, 230}}, nil, 1)

		got := tr.FlushTrafficBatch().Traffic[1]
		if want := [2]int64{127, 238}; got != want {
			t.Fatalf("traffic = %v, want %v", got, want)
		}
	})

	t.Run("nil and empty are safe", func(t *testing.T) {
		tr := New()
		tr.AddDelta(nil)
		tr.AddDelta(map[int][2]int64{})
		batch := tr.FlushTrafficBatch()
		if len(batch.Traffic) != 0 || batch.ReportID != "" {
			t.Fatalf("empty AddDelta produced batch %+v, want empty batch without report id", batch)
		}
	})
}

// J3: a new kernel generation starts its cumulative counters at zero. The old
// generation's tail is delivered through AddDelta, so the Process baseline must
// be cleared when the generation switches; otherwise the first sample of the
// new generation is measured relative to the old cumulative value and the
// bytes already accumulated by the new generation are lost.
func TestResetTrafficBaseline(t *testing.T) {
	t.Run("new generation first sample is reported in full", func(t *testing.T) {
		tr := New()
		tr.Process(map[int][2]int64{1: {1000, 2000}}, nil, 1)
		tr.FlushTrafficBatch()

		tr.ResetTrafficBaseline()
		tr.Process(map[int][2]int64{1: {1500, 2500}}, nil, 1)

		got := tr.FlushTrafficBatch().Traffic[1]
		if want := [2]int64{1500, 2500}; got != want {
			t.Fatalf("first post-reset sample = %v, want full cumulative %v", got, want)
		}
	})

	t.Run("AddDelta does not become a Process baseline across reset", func(t *testing.T) {
		tr := New()
		tr.Process(map[int][2]int64{1: {1000, 2000}}, nil, 1)
		tr.FlushTrafficBatch()

		tr.AddDelta(map[int][2]int64{1: {7, 8}})
		tr.ResetTrafficBaseline()
		tr.AddDelta(map[int][2]int64{1: {3, 4}})
		tr.Process(map[int][2]int64{1: {1500, 2500}}, nil, 1)

		got := tr.FlushTrafficBatch().Traffic[1]
		if want := [2]int64{1510, 2512}; got != want {
			t.Fatalf("traffic = %v, want preserved AddDelta [10 12] + full sample [1500 2500]", got)
		}
	})

	t.Run("retry and pending batches survive reset", func(t *testing.T) {
		tr := New()
		tr.Process(map[int][2]int64{1: {100, 200}}, nil, 1)
		failed := tr.FlushTrafficBatch()
		tr.RestoreTrafficBatch(failed)
		tr.Process(map[int][2]int64{1: {150, 250}}, nil, 1)

		tr.ResetTrafficBaseline()

		retry := tr.FlushTrafficBatch()
		if retry.ReportID != failed.ReportID || retry.Traffic[1] != [2]int64{100, 200} {
			t.Fatalf("retry batch = %+v, want original %+v", retry, failed)
		}
		pending := tr.FlushTrafficBatch()
		if pending.Traffic[1] != [2]int64{50, 50} {
			t.Fatalf("pending batch = %+v, want [50 50]", pending)
		}
	})

	t.Run("alive and online state survive reset", func(t *testing.T) {
		tr := New()
		tr.Process(map[int][2]int64{1: {100, 200}}, map[int]map[string]bool{1: {"198.51.100.7": true}}, 1)

		tr.ResetTrafficBaseline()

		if got := tr.CurrentOnline()[1]; got != 1 {
			t.Fatalf("online count = %d, want 1", got)
		}
		alive := tr.FlushAliveIPs()
		if ips := alive[1]; len(ips) != 1 || ips[0] != "198.51.100.7" {
			t.Fatalf("alive = %v, want the pre-reset snapshot", alive)
		}
	})
}
