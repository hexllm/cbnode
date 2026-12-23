package singbox

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/hexllm/cbnode/internal/config"
	"github.com/hexllm/cbnode/internal/kernel"
	"github.com/hexllm/cbnode/internal/model"
	"github.com/sagernet/sing-box/adapter"
	singM "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/service"
	"golang.org/x/time/rate"
)

func TestSetLogLevelUpdatesConfig(t *testing.T) {
	s := New(config.KernelConfig{LogLevel: "warn"})
	s.SetLogLevel("debug")
	s.mu.RLock()
	got := s.cfg.LogLevel
	s.mu.RUnlock()
	if got != "debug" {
		t.Fatalf("log level = %q, want debug", got)
	}
}

func TestSingBoxProtocols(t *testing.T) {
	s := New(config.KernelConfig{Type: "sing-box"})
	want := []string{"shadowsocks", "trojan", "anytls", "snell"}
	got := s.Protocols()
	if len(got) != len(want) {
		t.Fatalf("Protocols() = %v, want %v", got, want)
	}
	for i, protocol := range want {
		if got[i] != protocol {
			t.Fatalf("Protocols() = %v, want %v", got, want)
		}
	}
}

func TestSingBoxReloadNotRunning(t *testing.T) {
	s := New(config.KernelConfig{Type: "sing-box"})
	err := s.Reload(&model.NodeSpec{Protocol: "trojan", ServerPort: 443}, nil, kernel.TLSCert{})
	if err == nil {
		t.Fatal("Reload() on a stopped kernel must fail")
	}
}

func TestConnTrackerRoutedFlowIsNoOp(t *testing.T) {
	// adapter.ConnectionTracker requires RoutedFlow since sing-box v1.14;
	// cbnode has no TUN inbounds, so it must return nil (router ignores it).
	tracker := newConnTracker(nil)
	if got := tracker.RoutedFlow(context.Background(), testInboundContext("uuid-1", "1.1.1.1"), nil, nil); got != nil {
		t.Fatalf("RoutedFlow() = %v, want nil", got)
	}
}

type testConn struct {
	closed bool
	reads  [][]byte
	writes [][]byte
}

func (c *testConn) Read(b []byte) (int, error) {
	if len(c.reads) == 0 {
		return 0, errors.New("eof")
	}
	chunk := c.reads[0]
	c.reads = c.reads[1:]
	n := copy(b, chunk)
	return n, nil
}

func (c *testConn) Write(b []byte) (int, error) {
	cp := append([]byte(nil), b...)
	c.writes = append(c.writes, cp)
	return len(b), nil
}

func (c *testConn) Close() error                     { c.closed = true; return nil }
func (c *testConn) LocalAddr() net.Addr              { return &net.TCPAddr{} }
func (c *testConn) RemoteAddr() net.Addr             { return &net.TCPAddr{} }
func (c *testConn) SetDeadline(time.Time) error      { return nil }
func (c *testConn) SetReadDeadline(time.Time) error  { return nil }
func (c *testConn) SetWriteDeadline(time.Time) error { return nil }

// shortWriteConn deliberately accepts at most limit bytes per Write, like a
// net.Conn that performs a short write without an error.
type shortWriteConn struct {
	testConn
	limit int
}

func (c *shortWriteConn) Write(b []byte) (int, error) {
	n := len(b)
	if c.limit > 0 && n > c.limit {
		n = c.limit
	}
	c.writes = append(c.writes, append([]byte(nil), b[:n]...))
	return n, nil
}

func testInboundContext(uuid, ip string) adapter.InboundContext {
	return adapter.InboundContext{
		User:   uuid,
		Source: singM.Socksaddr{Addr: netip.MustParseAddr(ip)},
	}
}

func TestConnTrackerRoutedConnectionTracksTrafficAndAliveIPs(t *testing.T) {
	tracker := newConnTracker(nil)
	tracker.SetUserMap(map[string]int{"uuid-1": 1})
	base := &testConn{reads: [][]byte{[]byte("hello")}}

	wrapped := tracker.RoutedConnection(context.Background(), base, testInboundContext("uuid-1", "1.1.1.1"), nil, nil)

	buf := make([]byte, 16)
	n, err := wrapped.Read(buf)
	if err != nil {
		t.Fatalf("Read() error = %v", err)
	}
	if n != 5 {
		t.Fatalf("Read() bytes = %d, want 5", n)
	}
	if _, err := wrapped.Write([]byte("bye")); err != nil {
		t.Fatalf("Write() error = %v", err)
	}

	traffic, aliveIPs, connCount := tracker.GetUserTraffic()
	if got := traffic[1]; got != [2]int64{5, 3} {
		t.Fatalf("traffic[1] = %v, want [5 3]", got)
	}
	if !aliveIPs[1]["1.1.1.1"] {
		t.Fatal("expected alive IP to include source address")
	}
	if connCount != 1 {
		t.Fatalf("connCount = %d, want 1", connCount)
	}

	if err := wrapped.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}
	_, aliveIPs, connCount = tracker.GetUserTraffic()
	if aliveIPs[1] != nil {
		t.Fatalf("aliveIPs after close = %v, want nil", aliveIPs[1])
	}
	if connCount != 0 {
		t.Fatalf("connCount after close = %d, want 0", connCount)
	}
}

func TestConnTrackerRoutedConnectionRejectsWhenDeviceLimitExceeded(t *testing.T) {
	tracker := newConnTracker(nil)
	tracker.SetUserMap(map[string]int{"uuid-1": 1})
	tracker.SetDeviceLimitFunc(func(uuid string) (int, bool) {
		if uuid != "uuid-1" {
			return 0, false
		}
		return 1, true
	})

	first := &testConn{}
	wrapped1 := tracker.RoutedConnection(context.Background(), first, testInboundContext("uuid-1", "1.1.1.1"), nil, nil)
	if wrapped1 == first {
		t.Fatal("expected first connection to be wrapped")
	}

	second := &testConn{}
	wrapped2 := tracker.RoutedConnection(context.Background(), second, testInboundContext("uuid-1", "2.2.2.2"), nil, nil)
	if wrapped2 != second {
		t.Fatal("expected rejected connection to be returned unwrapped")
	}
	if !second.closed {
		t.Fatal("expected rejected connection to be closed")
	}
}

// P2-11: the device gate and connection increment happen under one us.mu
// critical section, so a burst of concurrent connections cannot exceed limit.
func TestConnTrackerDeviceGateIsAtomic(t *testing.T) {
	tracker := newConnTracker(nil)
	tracker.SetUserMap(map[string]int{"uuid-1": 1})
	tracker.SetDeviceLimitFunc(func(uuid string) (int, bool) {
		if uuid == "uuid-1" {
			return 2, true
		}
		return 0, false
	})

	const attempts = 32
	accepted := make(chan net.Conn, attempts)
	var wg sync.WaitGroup
	for i := 0; i < attempts; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			base := &testConn{}
			source := fmt.Sprintf("10.0.0.%d", i)
			wrapped := tracker.RoutedConnection(context.Background(), base, testInboundContext("uuid-1", source), nil, nil)
			if wrapped != net.Conn(base) {
				accepted <- wrapped
			}
		}(i)
	}
	wg.Wait()
	close(accepted)
	count := 0
	for conn := range accepted {
		count++
		_ = conn.Close()
	}
	if count != 2 {
		t.Fatalf("accepted %d concurrent connections, want exactly the device limit 2", count)
	}
}

// NODE-014: a fresh global snapshot must participate in the same limit as the
// local IPs, while a missing/expired snapshot must fall back to the strict
// local cap.
func TestConnTrackerDeviceGateMergesGlobalSnapshot(t *testing.T) {
	tracker := newConnTracker(nil)
	tracker.SetUserMap(map[string]int{"uuid-1": 7})
	tracker.SetDeviceLimitFunc(func(uuid string) (int, bool) {
		if uuid == "uuid-1" {
			return 2, true
		}
		return 0, false
	})

	sessionDone := make(chan struct{})
	tracker.UpdateGlobalDevices(map[int][]string{7: {"198.51.100.1"}}, time.Now(), sessionDone)

	// One local device plus one global device already fill the limit of two.
	local := &testConn{}
	localConn := tracker.RoutedConnection(context.Background(), local, testInboundContext("uuid-1", "192.0.2.1"), nil, nil)
	if localConn == net.Conn(local) {
		t.Fatal("expected the first local device to be admitted")
	}
	t.Cleanup(func() { _ = localConn.Close() })

	// The source sorts after both existing IPs, so merging the global snapshot
	// must reject it; a local-only count of one would have admitted it.
	mergedRejected := &testConn{}
	if got := tracker.RoutedConnection(context.Background(), mergedRejected, testInboundContext("uuid-1", "203.0.113.1"), nil, nil); got != net.Conn(mergedRejected) {
		t.Fatal("expected a new device over the merged local+global limit to be rejected")
	}
	if !mergedRejected.closed {
		t.Fatal("expected the merged-limit rejection to close the connection")
	}

	// End the panel session: the snapshot is invalid immediately and the gate
	// must use the strict local cap. The local count is one, so the next device
	// is admitted even though the stale snapshot still lists a second IP.
	close(sessionDone)
	fallback := &testConn{}
	fallbackConn := tracker.RoutedConnection(context.Background(), fallback, testInboundContext("uuid-1", "203.0.113.2"), nil, nil)
	if fallbackConn == net.Conn(fallback) {
		t.Fatal("expected the stale snapshot to fall back to the local device count")
	}
	t.Cleanup(func() { _ = fallbackConn.Close() })

	// Two local devices now fill the local cap; a third must be rejected
	// without consulting any global state.
	localCapped := &testConn{}
	if got := tracker.RoutedConnection(context.Background(), localCapped, testInboundContext("uuid-1", "203.0.113.3"), nil, nil); got != net.Conn(localCapped) {
		t.Fatal("expected a third local device to be rejected once the local cap is full")
	}
	if !localCapped.closed {
		t.Fatal("expected the local-cap rejection to close the connection")
	}
}

func TestConnTrackerLimitEnabledAfterConnect(t *testing.T) {
	tracker := newConnTracker(nil)
	tracker.SetUserMap(map[string]int{"uuid-1": 1})
	var mu sync.Mutex
	var current *rate.Limiter
	tracker.SetSpeedLimitFunc(func(uuid string) *rate.Limiter {
		if uuid != "uuid-1" {
			return nil
		}
		mu.Lock()
		defer mu.Unlock()
		return current
	})

	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	base := &testConn{reads: [][]byte{[]byte("a"), []byte("b"), []byte("c")}}
	conn := tracker.RoutedConnection(ctx, base, testInboundContext("uuid-1", "1.1.1.1"), nil, nil).(*trackedConn)
	buf := make([]byte, 8)
	if n, err := conn.Read(buf); err != nil || n != 1 {
		t.Fatalf("unlimited Read() = (%d, %v), want (1, nil)", n, err)
	}

	// Enable the limit after the connection is already established. The
	// connection must resolve the new limiter on the next I/O instead of
	// keeping the nil limiter captured at connect time.
	lim := rate.NewLimiter(rate.Limit(1), 1)
	mu.Lock()
	current = lim
	mu.Unlock()

	if n, err := conn.Read(buf); err != nil || n != 1 {
		t.Fatalf("first limited Read() = (%d, %v), want (1, nil)", n, err)
	}
	if n, err := conn.Read(buf); !errors.Is(err, context.DeadlineExceeded) || n != 1 {
		t.Fatalf("second limited Read() = (%d, %v), want (1, context deadline exceeded)", n, err)
	}
}

func TestConnTrackerRateLimitHonorsContextCancellation(t *testing.T) {
	tracker := newConnTracker(nil)
	tracker.SetUserMap(map[string]int{"uuid-1": 1})
	readLim := rate.NewLimiter(rate.Limit(1), 1)
	tracker.SetSpeedLimitFunc(func(uuid string) *rate.Limiter {
		if uuid != "uuid-1" {
			return nil
		}
		// Return the shared bucket: real SpeedTracker.GetLimiter returns the
		// same limiter for every I/O, so a fresh limiter per call would
		// defeat rate limiting entirely.
		return readLim
	})

	readCtx, cancelRead := context.WithCancel(context.Background())
	readBase := &testConn{reads: [][]byte{[]byte("a"), []byte("a")}}
	readTracked := tracker.RoutedConnection(readCtx, readBase, testInboundContext("uuid-1", "1.1.1.1"), nil, nil).(*trackedConn)
	buf := make([]byte, 8)
	if n, err := readTracked.Read(buf); err != nil || n != 1 {
		t.Fatalf("first Read() = (%d, %v), want (1, nil)", n, err)
	}
	cancelRead()
	if n, err := readTracked.Read(buf); !errors.Is(err, context.Canceled) || n != 1 {
		t.Fatalf("second Read() = (%d, %v), want (1, context canceled)", n, err)
	}

	writeCtx, cancelWrite := context.WithCancel(context.Background())
	writeLim := rate.NewLimiter(rate.Limit(1), 1)
	tracker.SetSpeedLimitFunc(func(uuid string) *rate.Limiter {
		if uuid != "uuid-1" {
			return nil
		}
		return writeLim
	})
	writeBase := &testConn{}
	writeTracked := tracker.RoutedConnection(writeCtx, writeBase, testInboundContext("uuid-1", "1.1.1.2"), nil, nil).(*trackedConn)
	if n, err := writeTracked.Write([]byte("a")); err != nil || n != 1 {
		t.Fatalf("first Write() = (%d, %v), want (1, nil)", n, err)
	}
	cancelWrite()
	if n, err := writeTracked.Write([]byte("a")); !errors.Is(err, context.Canceled) || n != 0 {
		t.Fatalf("second Write() = (%d, %v), want (0, context canceled)", n, err)
	}
}

// NODE-015/NODE-016: Write reserves for len(b) before the underlying write. A
// short write must refund the reserved-but-unwritten tokens so the same user's
// next write is not delayed by a phantom charge.
func TestConnTrackerShortWriteRefundsReservedTokens(t *testing.T) {
	tracker := newConnTracker(nil)
	tracker.SetUserMap(map[string]int{"uuid-1": 1})
	lim := rate.NewLimiter(rate.Limit(4), 4)
	tracker.SetSpeedLimitFunc(func(uuid string) *rate.Limiter {
		if uuid == "uuid-1" {
			return lim
		}
		return nil
	})

	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	base := &shortWriteConn{limit: 2}
	conn := tracker.RoutedConnection(ctx, base, testInboundContext("uuid-1", "1.1.1.1"), nil, nil).(*trackedConn)

	// The burst covers the full four-byte request, but the conn accepts only
	// two bytes, so two tokens must be returned to the bucket.
	if n, err := conn.Write(make([]byte, 4)); err != nil || n != 2 {
		t.Fatalf("short Write() = (%d, %v), want (2, nil)", n, err)
	}
	if n, err := conn.Write(make([]byte, 2)); err != nil || n != 2 {
		t.Fatalf("Write() after short write = (%d, %v), want (2, nil) without waiting for phantom tokens", n, err)
	}
}

// An oversized write is still written in full and counted by the bytes the
// underlying conn accepted. The limiter may only reserve the burst-clamped
// amount, so no refund is due when the accepted size exceeds it.
func TestConnTrackerOversizedWriteIsCompleteAndCounted(t *testing.T) {
	tracker := newConnTracker(nil)
	tracker.SetUserMap(map[string]int{"uuid-1": 1})
	lim := rate.NewLimiter(rate.Limit(1), 4)
	tracker.SetSpeedLimitFunc(func(uuid string) *rate.Limiter {
		if uuid == "uuid-1" {
			return lim
		}
		return nil
	})

	base := &testConn{}
	conn := tracker.RoutedConnection(context.Background(), base, testInboundContext("uuid-1", "1.1.1.1"), nil, nil).(*trackedConn)
	payload := []byte("0123456789abcdef")
	n, err := conn.Write(payload)
	if err != nil || n != len(payload) {
		t.Fatalf("oversized Write() = (%d, %v), want (%d, nil)", n, err, len(payload))
	}
	if len(base.writes) != 1 || !bytes.Equal(base.writes[0], payload) {
		t.Fatalf("underlying conn received %q, want the complete %q", base.writes, payload)
	}

	traffic, _, _ := tracker.GetUserTraffic()
	if got := traffic[1]; got != [2]int64{0, int64(len(payload))} {
		t.Fatalf("traffic[1] = %v, want [0 %d]", got, len(payload))
	}
}

// Removed users must have their stats reclaimed once idle, otherwise a
// long-running node leaks one entry per user ever seen.
func TestConnTrackerSetUserMapReclaimsRemovedUsers(t *testing.T) {
	tracker := newConnTracker(nil)
	tracker.SetUserMap(map[string]int{"uuid-1": 1, "uuid-2": 2})
	if _, ok := tracker.users[2]; !ok {
		t.Fatal("stats for user 2 must exist after first SetUserMap")
	}

	tracker.SetUserMap(map[string]int{"uuid-1": 1})
	if _, ok := tracker.users[2]; ok {
		t.Fatal("idle removed user must be reclaimed")
	}
	if _, ok := tracker.users[1]; !ok {
		t.Fatal("active user must be kept")
	}

	// An active connection keeps the removed user's stats alive.
	tracker.SetUserMap(map[string]int{"uuid-1": 1, "uuid-2": 2})
	conn := tracker.RoutedConnection(context.Background(), &testConn{}, testInboundContext("uuid-2", "1.1.1.1"), nil, nil)
	tracker.SetUserMap(map[string]int{"uuid-1": 1})
	if _, ok := tracker.users[2]; !ok {
		t.Fatal("removed user with an active connection must keep stats")
	}
	conn.Close()
	tracker.SetUserMap(map[string]int{"uuid-1": 1})
	if _, ok := tracker.users[2]; ok {
		t.Fatal("removed user stats must be reclaimed after the last connection drains")
	}

	// P2-10: traffic counters alone must not pin a removed, idle user in the
	// map forever; only an active connection keeps the entry alive.
	tracker.usersMu.Lock()
	tracker.users[3] = &userStats{ips: make(map[string]int)}
	tracker.users[3].upload.Store(42)
	tracker.usersMu.Unlock()
	tracker.SetUserMap(map[string]int{"uuid-1": 1})
	if _, ok := tracker.users[3]; ok {
		t.Fatal("removed idle user must be reclaimed even with non-zero traffic counters")
	}
}

// P2-12: an oversized packet must be clamped to the limiter burst instead of
// producing an InfDuration reservation that blocks forever.
func TestWaitRateClampsOversizedToBurst(t *testing.T) {
	lim := rate.NewLimiter(rate.Limit(1), 1)
	if !lim.AllowN(time.Now(), 1) {
		t.Fatal("test setup: first token should be available")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	start := time.Now()
	err := waitRate(ctx, lim, 1<<20)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("waitRate error = %v, want context deadline exceeded", err)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("waitRate blocked for %s on an oversized n", elapsed)
	}
}

// P1-1: a user-less start must be rejected before building the inbound. For
// SS2022 sing-box would otherwise turn server_key into a single implicit user.
func TestStartLockedRejectsEmptyUsers(t *testing.T) {
	s := New(config.KernelConfig{})
	err := s.Start(&model.NodeSpec{Protocol: "shadowsocks", ServerPort: 8388, Cipher: "2022-blake3-aes-128-gcm", ServerKey: "server-key"}, nil, kernel.TLSCert{})
	if err == nil {
		t.Fatal("Start with zero users must fail")
	}
	if s.IsRunning() {
		t.Fatal("kernel must not be running after a rejected empty start")
	}
}

// NODE-023: a candidate start failure must not touch the previous generation's
// remote-list download plan. Placeholders for the candidate may be written, but
// no old task may be cancelled and no new task may be launched before the new
// instance has started successfully.
func TestStartFailureKeepsRemoteListPlan(t *testing.T) {
	dir := t.TempDir()
	s := New(config.KernelConfig{LogLevel: "error", ConfigDir: dir})
	t.Cleanup(s.Stop)

	m := newTestRemoteListManager(dir, time.Hour)
	s.remoteLists = m

	oldURL := "https://lists.example.com/old.txt"
	newURL := "https://lists.example.com/new.txt"
	oldCtx, oldCancel := context.WithCancel(context.Background())
	defer oldCancel()
	oldTask := &listTask{id: 1, cancel: oldCancel}
	m.mu.Lock()
	m.active[oldURL] = oldTask
	m.mu.Unlock()

	// Occupy the candidate's listen port so instance.Start() fails after
	// box.New() succeeded.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	port := ln.Addr().(*net.TCPAddr).Port

	users := []model.UserSpec{{ID: 7, UUID: "00000000-0000-0000-0000-000000000007"}}
	nc := &model.NodeSpec{
		Protocol:   "snell",
		Version:    6,
		ListenIP:   "127.0.0.1",
		ServerPort: port,
		Routes: []model.RouteRule{{
			ID:          1,
			Match:       []string{newURL},
			Action:      "dns",
			ActionValue: "1.1.1.1",
		}},
	}
	if err := s.Start(nc, users, kernel.TLSCert{}); err == nil {
		t.Fatal("Start on an occupied port must fail")
	}

	m.mu.Lock()
	gotOld := m.active[oldURL]
	newTask, newActive := m.active[newURL]
	oldCtxErr := oldCtx.Err()
	m.mu.Unlock()
	if gotOld != oldTask {
		t.Fatal("failed start replaced the previous remote-list task")
	}
	if newActive || newTask != nil {
		t.Fatalf("failed start launched a candidate task: %p", newTask)
	}
	if oldCtxErr != nil {
		t.Fatal("failed start cancelled the previous remote-list task")
	}
	if _, err := os.Stat(m.Path(newURL)); err != nil {
		t.Fatalf("candidate placeholder was not created before box.New: %v", err)
	}
}

// recordingRouter captures AppendTracker calls so the per-start registration
// contract can be checked without opening real listeners.
type recordingRouter struct {
	adapter.Router
	trackers []adapter.ConnectionTracker
}

func (r *recordingRouter) AppendTracker(tracker adapter.ConnectionTracker) {
	r.trackers = append(r.trackers, tracker)
}

// NODE-RED-004: every startLocked generation owns a fresh ConnTracker and
// Router, and that tracker is registered exactly once. The removed
// trackerRegistered guard must not suppress the second generation.
func TestConnTrackerRegistrationPerStartGeneration(t *testing.T) {
	s := New(config.KernelConfig{})
	users := []model.UserSpec{{ID: 7, UUID: "00000000-0000-0000-0000-000000000007"}}

	var previous *ConnTracker
	for i := 0; i < 2; i++ {
		router := &recordingRouter{}
		ctx := service.ContextWith[adapter.Router](context.Background(), router)
		s.connTracker = s.initializeConnTracker(users)
		generation := s.connTracker
		s.registerTracker(ctx)

		if len(router.trackers) != 1 {
			t.Fatalf("start %d registered %d trackers, want exactly one", i+1, len(router.trackers))
		}
		if router.trackers[0] != generation {
			t.Fatalf("start %d registered %p, want its own ConnTracker %p", i+1, router.trackers[0], generation)
		}
		if previous != nil && generation == previous {
			t.Fatalf("start %d reused the previous ConnTracker generation", i+1)
		}
		previous = generation
	}
}

type testDeviceClock struct {
	mu  sync.RWMutex
	now time.Time
}

func (c *testDeviceClock) Now() time.Time {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.now
}

func (c *testDeviceClock) Set(now time.Time) {
	c.mu.Lock()
	c.now = now
	c.mu.Unlock()
}

func TestStopWaitsForCurrentAndRetiredBoxes(t *testing.T) {
	s := New(config.KernelConfig{LogLevel: "error"})
	t.Cleanup(s.Stop)
	users := []model.UserSpec{{ID: 7, UUID: "00000000-0000-0000-0000-000000000007"}}
	startWithHeldDrain := func() (<-chan struct{}, func()) {
		t.Helper()
		nc := &model.NodeSpec{Protocol: "snell", Version: 6, ListenIP: "127.0.0.1", ServerPort: freeTCPPort(t)}
		if err := s.Start(nc, users, kernel.TLSCert{}); err != nil {
			t.Fatalf("start test box: %v", err)
		}
		// Wrap this generation's cancel func so the test can observe the
		// post-Box.Close cancellation without retaining a context field.
		s.mu.Lock()
		instanceCancel := s.cancel
		if instanceCancel == nil {
			s.mu.Unlock()
			t.Fatal("started instance has no cancel func")
		}
		closed := make(chan struct{})
		var once sync.Once
		s.cancel = func() {
			once.Do(func() { close(closed) })
			instanceCancel()
		}
		s.mu.Unlock()

		// Hold the drain's ActiveCount read before Box.Close. Releasing the
		// read simulates the last connection ending, without proxy traffic.
		stats := s.connTrackerSafe().users[7]
		stats.mu.Lock()
		release := sync.OnceFunc(stats.mu.Unlock)
		t.Cleanup(release)
		return closed, release
	}
	oldestClosed, releaseOldest := startWithHeldDrain()
	retiredClosed, releaseRetired := startWithHeldDrain()
	currentClosed, releaseCurrent := startWithHeldDrain()

	stop := func() <-chan struct{} {
		done := make(chan struct{})
		go func() {
			s.Stop()
			close(done)
		}()
		return done
	}
	await := func(done <-chan struct{}, label string) {
		t.Helper()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Fatalf("timed out waiting for %s", label)
		}
	}
	assertWaiting := func(done <-chan struct{}, label string) {
		t.Helper()
		select {
		case <-done:
			t.Errorf("%s", label)
		case <-time.After(25 * time.Millisecond):
		}
	}
	firstStop := stop()
	// Wait for Stop to detach the current handle before calling it again.
	// A nil current box must not let the second caller skip pending drains.
	deadline := time.Now().Add(3 * time.Second)
	for s.IsRunning() {
		if time.Now().After(deadline) {
			t.Fatal("Stop did not detach the current box")
		}
		time.Sleep(time.Millisecond)
	}
	secondStop := stop()
	assertWaiting(secondStop, "concurrent Stop returned while current and retired boxes were draining")

	releaseCurrent()
	await(currentClosed, "current box closure")
	assertWaiting(firstStop, "Stop returned after closing only the current box")
	assertWaiting(secondStop, "concurrent Stop returned before any retired box closed")

	releaseRetired()
	await(retiredClosed, "most recently retired box closure")
	assertWaiting(firstStop, "Stop returned with the oldest retired box still draining")
	assertWaiting(secondStop, "concurrent Stop returned with the oldest retired box still draining")

	releaseOldest()
	await(oldestClosed, "oldest retired box closure")
	await(firstStop, "first Stop")
	await(secondStop, "concurrent Stop")
	await(stop(), "repeated Stop after all boxes closed")
}

func TestStartDuringStopDoesNotQueue(t *testing.T) {
	s := New(config.KernelConfig{LogLevel: "error"})
	t.Cleanup(s.Stop)
	users := []model.UserSpec{{ID: 7, UUID: "00000000-0000-0000-0000-000000000007"}}
	nc := &model.NodeSpec{Protocol: "snell", Version: 6, ListenIP: "127.0.0.1", ServerPort: freeTCPPort(t)}
	if err := s.Start(nc, users, kernel.TLSCert{}); err != nil {
		t.Fatalf("start test box: %v", err)
	}

	stats := s.connTrackerSafe().users[7]
	stats.mu.Lock()
	releaseDrain := sync.OnceFunc(stats.mu.Unlock)
	t.Cleanup(releaseDrain)

	stopDone := make(chan struct{})
	go func() {
		s.Stop()
		close(stopDone)
	}()
	deadline := time.Now().Add(3 * time.Second)
	for {
		s.mu.RLock()
		stopping := s.stopping != nil
		s.mu.RUnlock()
		if stopping {
			if s.IsRunning() {
				t.Fatal("Stop published its drain before detaching the current box")
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("Stop did not publish its in-progress drain")
		}
		time.Sleep(time.Millisecond)
	}

	startDone := make(chan error, 1)
	go func() { startDone <- s.Start(nc, users, kernel.TLSCert{}) }()
	var startErr error
	returnedBeforeRelease := false
	select {
	case startErr = <-startDone:
		returnedBeforeRelease = true
	case <-time.After(250 * time.Millisecond):
	}

	// Always release the drain before any assertion can fail or cleanup begins.
	releaseDrain()
	select {
	case <-stopDone:
	case <-time.After(3 * time.Second):
		t.Fatal("Stop did not finish after the drain barrier was released")
	}
	if !returnedBeforeRelease {
		select {
		case startErr = <-startDone:
		case <-time.After(3 * time.Second):
			t.Fatal("overlapping Start did not return after Stop completed")
		}
	}
	if !returnedBeforeRelease || startErr == nil || startErr.Error() != "sing-box: stopping" {
		if startErr == nil {
			s.Stop() // Clean up the queued-start behavior this test detects.
		}
		t.Fatalf("Start during drain returned before release=%v, err=%v; want immediate sing-box: stopping", returnedBeforeRelease, startErr)
	}

	if err := s.Start(nc, users, kernel.TLSCert{}); err != nil {
		t.Fatalf("explicit Start after Stop completed: %v", err)
	}
}

func TestGlobalDevicesSurviveZeroUsersAndKernelReplacement(t *testing.T) {
	clock := &testDeviceClock{now: time.Date(2025, time.January, 2, 3, 4, 5, 0, time.UTC)}
	s := New(config.KernelConfig{})
	s.deviceSnapshot = newGlobalDeviceSnapshot(clock.Now)
	input := map[int][]string{7: {"198.51.100.7"}}
	acceptedAt := clock.Now()
	s.UpdateGlobalDevices(input, acceptedAt, make(chan struct{}))
	input[7][0] = "203.0.113.9"

	clock.Set(acceptedAt.Add(10 * time.Second))
	first := s.initializeConnTracker(nil)
	s.connTracker = first
	ips, firstAcceptedAt, fresh := first.globalDevices.read(7)
	if !fresh || !ips["198.51.100.7"] || firstAcceptedAt != acceptedAt {
		t.Fatalf("first tracker snapshot = (%v, %v, %v), want copied devices at %v", ips, firstAcceptedAt, fresh, acceptedAt)
	}
	ips["192.0.2.7"] = true
	if stored, _, _ := first.globalDevices.read(7); stored["192.0.2.7"] {
		t.Fatal("reading device state must not expose the stored snapshot map")
	}
	// A short Stop ends the tracker generation, not the logical node snapshot.
	s.Stop()
	clock.Set(acceptedAt.Add(20 * time.Second))
	second := s.initializeConnTracker(nil)
	s.connTracker = second
	ips, secondAcceptedAt, fresh := second.globalDevices.read(7)
	if !fresh || !ips["198.51.100.7"] || secondAcceptedAt != acceptedAt {
		t.Fatalf("replacement tracker snapshot = (%v, %v, %v), want unchanged snapshot at %v", ips, secondAcceptedAt, fresh, acceptedAt)
	}
	if first.globalDevices != second.globalDevices {
		t.Fatal("tracker generations must share the logical node device snapshot")
	}
}

func TestGlobalDevicesKeepReceiptTimeAndSession(t *testing.T) {
	receivedAt := time.Now()
	clock := &testDeviceClock{now: receivedAt.Add(59 * time.Second)}
	s := New(config.KernelConfig{})
	s.deviceSnapshot = newGlobalDeviceSnapshot(clock.Now)
	tracker := s.initializeConnTracker([]model.UserSpec{{ID: 7, UUID: "uuid-7"}})
	state := tracker.users[7]
	state.addConn("203.0.113.7")

	const knownIP = "198.51.100.7"
	const candidateIP = "203.0.113.9"
	devices := map[int][]string{7: {"198.51.100.7", "203.0.113.1", "203.0.113.2"}}
	oldDone := make(chan struct{})
	s.UpdateGlobalDevices(devices, receivedAt, oldDone)
	if ips, gotAt, fresh := tracker.globalDevices.read(7); !fresh || gotAt != receivedAt || !ips[knownIP] {
		t.Errorf("delayed snapshot = (%v, %v, %v), want fresh with original receipt time %v", ips, gotAt, fresh, receivedAt)
	}

	// The local state already holds one IP; limit=2 leaves room for one new
	// device, but the fresh global snapshot pushes the merged total over the
	// limit and the candidate falls outside the first-limit lexicographic
	// window, so a fresh snapshot must reject it. Once the snapshot expires,
	// the strict local-only cap (localCount 1 < 2) admits the new IP.
	rejected := func() bool {
		state.mu.RLock()
		defer state.mu.RUnlock()
		return tracker.deviceLimitExceededLocked(state, 7, candidateIP, 2)
	}
	clock.Set(receivedAt.Add(60 * time.Second))
	if !rejected() {
		t.Error("fresh snapshot at exactly 60 seconds must reject a candidate outside the merged limit window")
	}
	clock.Set(receivedAt.Add(60*time.Second + time.Nanosecond))
	if rejected() {
		t.Error("a delayed snapshot must expire after 60 seconds from receipt")
	}

	oldAt := receivedAt.Add(2 * time.Minute)
	clock.Set(oldAt)
	s.UpdateGlobalDevices(devices, oldAt, oldDone)
	if !rejected() {
		t.Fatal("the live session should provide a fresh device view")
	}
	close(oldDone)
	if rejected() {
		t.Error("ending the session must immediately restore the local-only device limit")
	}

	newAt := oldAt.Add(time.Second)
	clock.Set(newAt)
	newDone := make(chan struct{})
	const newIP = "198.51.100.8"
	s.UpdateGlobalDevices(map[int][]string{7: {newIP}}, newAt, newDone)
	assertNewSnapshot := func(reason string) {
		t.Helper()
		ips, gotAt, fresh := tracker.globalDevices.read(7)
		if !fresh || gotAt != newAt || len(ips) != 1 || !ips[newIP] {
			t.Errorf("%s displaced the live session snapshot: (%v, %v, %v)", reason, ips, gotAt, fresh)
		}
	}
	assertNewSnapshot("initial new session update")

	// Simulate a candidate crossing the expiry boundary while waiting for the
	// snapshot lock. An early clock check alone would admit it.
	snapshot := s.deviceSnapshot
	snapshot.now = func() time.Time {
		if snapshot.mu.TryRLock() {
			snapshot.mu.RUnlock()
			return newAt
		}
		return newAt.Add(time.Nanosecond)
	}
	s.UpdateGlobalDevices(devices, newAt.Add(-60*time.Second), newDone)
	snapshot.now = clock.Now
	assertNewSnapshot("a candidate that expired before publication")
	s.UpdateGlobalDevices(devices, time.Time{}, newDone)
	assertNewSnapshot("a candidate without a receipt time")
	s.UpdateGlobalDevices(devices, clock.Now(), nil)
	assertNewSnapshot("a candidate without a session")
	// A previously drained event still carries its old session at apply time.
	s.UpdateGlobalDevices(devices, clock.Now(), oldDone)
	assertNewSnapshot("an event applied after its session ended")
}

func TestGlobalDevicesFreshnessAndClear(t *testing.T) {
	clock := &testDeviceClock{now: time.Date(2025, time.January, 2, 3, 4, 5, 0, time.UTC)}
	s := New(config.KernelConfig{})
	s.deviceSnapshot = newGlobalDeviceSnapshot(clock.Now)
	first := s.initializeConnTracker(nil)
	second := s.initializeConnTracker(nil)
	sessionDone := make(chan struct{})
	acceptedAt := clock.Now()
	s.UpdateGlobalDevices(map[int][]string{7: {"198.51.100.7", "203.0.113.1", "203.0.113.2"}}, acceptedAt, sessionDone)
	_, snapshotAcceptedAt, fresh := first.globalDevices.read(7)
	if !fresh || snapshotAcceptedAt != acceptedAt {
		t.Fatalf("initial device state freshness = (%v, %v), want fresh at %v", snapshotAcceptedAt, fresh, acceptedAt)
	}

	clock.Set(acceptedAt.Add(5 * time.Second))
	second.UpdateGlobalDevices(nil, clock.Now(), sessionDone)
	ips, stillAcceptedAt, fresh := first.globalDevices.read(7)
	if !fresh || !ips["198.51.100.7"] || stillAcceptedAt != acceptedAt {
		t.Fatalf("unknown update changed snapshot: (%v, %v, %v)", ips, stillAcceptedAt, fresh)
	}

	second.SetUserMap(map[string]int{"uuid-7": 7})
	state := second.users[7]
	state.mu.Lock()
	state.ips["203.0.113.7"] = 1
	state.connCount = 1
	state.mu.Unlock()

	clock.Set(acceptedAt.Add(60 * time.Second))
	if _, readAcceptedAt, readFresh := second.globalDevices.read(7); !readFresh || readAcceptedAt != acceptedAt {
		t.Fatalf("snapshot at exactly 60 seconds = (%v, %v), want fresh at %v", readAcceptedAt, readFresh, acceptedAt)
	}
	state.mu.Lock()
	freshRejected := second.deviceLimitExceededLocked(state, 7, "203.0.113.9", 2)
	state.mu.Unlock()
	if !freshRejected {
		t.Fatal("fresh global state at exactly 60 seconds must reject a candidate outside the merged limit window")
	}

	clock.Set(acceptedAt.Add(60*time.Second + time.Nanosecond))
	if _, _, fresh = second.globalDevices.read(7); fresh {
		t.Fatal("device snapshot must be stale after 60 seconds")
	}
	state.mu.Lock()
	staleRejected := second.deviceLimitExceededLocked(state, 7, "203.0.113.9", 2)
	state.mu.Unlock()
	if staleRejected {
		t.Fatal("stale global state must fall back to the strict local device limit below the cap")
	}

	clock.Set(acceptedAt.Add(61 * time.Second))
	emptyUpdateAt := clock.Now()
	s.UpdateGlobalDevices(map[int][]string{}, emptyUpdateAt, sessionDone)
	ips, emptyAcceptedAt, fresh := first.globalDevices.read(7)
	if len(ips) != 0 || !fresh || emptyAcceptedAt != emptyUpdateAt {
		t.Fatalf("explicit empty update = (%v, %v, %v), want empty fresh snapshot at %v", ips, emptyAcceptedAt, fresh, emptyUpdateAt)
	}
	if _, secondAcceptedAt, secondFresh := second.globalDevices.read(7); secondAcceptedAt != emptyUpdateAt || !secondFresh {
		t.Fatalf("second generation did not observe empty snapshot: (%v, %v)", secondAcceptedAt, secondFresh)
	}

	other := New(config.KernelConfig{})
	otherClock := &testDeviceClock{now: clock.Now()}
	other.deviceSnapshot = newGlobalDeviceSnapshot(otherClock.Now)
	other.UpdateGlobalDevices(map[int][]string{8: {"203.0.113.8"}}, otherClock.Now(), make(chan struct{}))
	otherTracker := other.initializeConnTracker(nil)
	s.ClearGlobalDevices()
	if _, clearedAt, fresh := second.globalDevices.read(7); clearedAt != (time.Time{}) || fresh {
		t.Fatalf("clearing one generation did not clear shared state: (%v, %v)", clearedAt, fresh)
	}
	if ips, _, fresh := otherTracker.globalDevices.read(8); !fresh || !ips["203.0.113.8"] {
		t.Fatalf("clearing one node affected another node: (%v, fresh=%v)", ips, fresh)
	}
}

func TestTrafficDelta(t *testing.T) {
	tests := []struct {
		name     string
		cum      map[int][2]int64
		reported map[int][2]int64
		want     map[int][2]int64
	}{
		{
			name:     "normal difference",
			cum:      map[int][2]int64{1: {100, 250}},
			reported: map[int][2]int64{1: {40, 50}},
			want:     map[int][2]int64{1: {60, 200}},
		},
		{
			name:     "counter reset uses cumulative",
			cum:      map[int][2]int64{1: {10, 20}},
			reported: map[int][2]int64{1: {50, 5}},
			want:     map[int][2]int64{1: {10, 15}},
		},
		{
			name:     "missing baseline uses cumulative",
			cum:      map[int][2]int64{1: {10, 20}, 2: {7, 8}},
			reported: map[int][2]int64{1: {4, 5}},
			want:     map[int][2]int64{1: {6, 15}, 2: {7, 8}},
		},
		{
			name:     "all zero omitted",
			cum:      map[int][2]int64{1: {10, 20}, 2: {30, 40}},
			reported: map[int][2]int64{1: {10, 20}, 2: {30, 40}},
		},
		{
			name:     "empty cumulative",
			reported: map[int][2]int64{1: {10, 20}},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := trafficDelta(tc.cum, tc.reported)
			if len(got) != len(tc.want) {
				t.Fatalf("trafficDelta() = %v, want %v", got, tc.want)
			}
			for uid, want := range tc.want {
				if got[uid] != want {
					t.Errorf("user %d delta = %v, want %v", uid, got[uid], want)
				}
			}
		})
	}
}

func TestSingBoxStopPushesFinalDeltas(t *testing.T) {
	s := New(config.KernelConfig{LogLevel: "error"})
	t.Cleanup(s.Stop)
	users := []model.UserSpec{{ID: 7, UUID: "00000000-0000-0000-0000-000000000007"}}
	nc := &model.NodeSpec{Protocol: "snell", Version: 6, ListenIP: "127.0.0.1", ServerPort: freeTCPPort(t)}
	if err := s.Start(nc, users, kernel.TLSCert{}); err != nil {
		t.Fatalf("start test box: %v", err)
	}

	ct := s.connTrackerSafe()
	if ct == nil {
		t.Fatal("started instance has no connection tracker")
	}
	ct.usersMu.RLock()
	stats := ct.users[7]
	ct.usersMu.RUnlock()
	if stats == nil {
		t.Fatal("test user has no stats")
	}

	// Deliver the first sample, then accumulate bytes that GetUserTraffic will
	// never see because Stop retires this generation.
	stats.upload.Add(10)
	stats.download.Add(20)
	if _, _, _, err := s.GetUserTraffic(context.Background()); err != nil {
		t.Fatalf("GetUserTraffic baseline: %v", err)
	}
	stats.upload.Add(5)
	stats.download.Add(7)

	var mu sync.Mutex
	var calls int
	pushed := make(map[int][2]int64)
	s.SetTrafficSink(func(delta map[int][2]int64) {
		mu.Lock()
		defer mu.Unlock()
		calls++
		for uid, d := range delta {
			cur := pushed[uid]
			cur[0] += d[0]
			cur[1] += d[1]
			pushed[uid] = cur
		}
	})

	s.Stop()

	mu.Lock()
	defer mu.Unlock()
	if calls == 0 {
		t.Fatal("Stop did not push the current generation's undelivered traffic")
	}
	if got, want := pushed[7], [2]int64{5, 7}; got != want {
		t.Fatalf("pushed traffic = %v, want %v (baseline must not be recounted)", got, want)
	}
}

// J3: the reset sink may only run after the new generation is fully installed.
// A failed candidate start must leave the previous generation's baseline (and
// therefore the callback) untouched.
func TestTrafficResetSinkOnlyAfterSuccessfulStart(t *testing.T) {
	s := New(config.KernelConfig{LogLevel: "error"})
	t.Cleanup(s.Stop)
	resets := 0
	s.SetTrafficResetSink(func() { resets++ })

	users := []model.UserSpec{{ID: 7, UUID: "00000000-0000-0000-0000-000000000007"}}

	// Occupy the candidate port so instance.Start() fails after box.New().
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	defer ln.Close()

	failedCfg := &model.NodeSpec{Protocol: "snell", Version: 6, ListenIP: "127.0.0.1", ServerPort: port}
	if err := s.Start(failedCfg, users, kernel.TLSCert{}); err == nil {
		t.Fatal("Start on an occupied port must fail")
	}
	if resets != 0 {
		t.Fatalf("reset sink ran on failed start: %d calls", resets)
	}

	okCfg := &model.NodeSpec{Protocol: "snell", Version: 6, ListenIP: "127.0.0.1", ServerPort: freeTCPPort(t)}
	if err := s.Start(okCfg, users, kernel.TLSCert{}); err != nil {
		t.Fatalf("start test box: %v", err)
	}
	if resets != 1 {
		t.Fatalf("reset sink calls after successful start = %d, want 1", resets)
	}
}

// J3: a successful rollback rebuild installs a fresh generation whose counters
// restart at zero, so it must fire the reset notification just like any other
// successful generation switch.
func TestTrafficResetSinkCalledOnSuccessfulRollback(t *testing.T) {
	s := New(config.KernelConfig{LogLevel: "error"})
	t.Cleanup(s.Stop)
	users := []model.UserSpec{{ID: 7, UUID: "00000000-0000-0000-0000-000000000007"}}

	goodCfg := &model.NodeSpec{Protocol: "snell", Version: 6, ListenIP: "127.0.0.1", ServerPort: freeTCPPort(t)}
	if err := s.Start(goodCfg, users, kernel.TLSCert{}); err != nil {
		t.Fatalf("initial start: %v", err)
	}

	resets := 0
	s.SetTrafficResetSink(func() { resets++ })

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	badCfg := &model.NodeSpec{Protocol: "snell", Version: 6, ListenIP: "127.0.0.1", ServerPort: ln.Addr().(*net.TCPAddr).Port}

	err = s.Start(badCfg, users, kernel.TLSCert{})
	if err == nil {
		t.Fatal("start on occupied port must fail")
	}
	if !errors.Is(err, kernel.ErrRolledBack) {
		t.Fatalf("start error = %v, want a successful rollback", err)
	}
	if resets != 1 {
		t.Fatalf("reset sink calls = %d, want 1 after a successful rollback generation", resets)
	}
}
