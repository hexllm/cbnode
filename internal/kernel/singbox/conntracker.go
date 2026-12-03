package singbox

import (
	"context"
	"io"
	"net"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common/buf"
	singM "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"golang.org/x/time/rate"

	"github.com/hexllm/cbnode/internal/nlog"
)

// ─── Per-user statistics ────────────────────────────────────────────────────

// userStats holds per-user traffic counters and alive IP tracking.
// Traffic counters are lock-free atomics (read on every packet).
// IP tracking uses a lightweight mutex (only touched at connect/disconnect).
type userStats struct {
	upload   atomic.Int64
	download atomic.Int64

	mu        sync.RWMutex     // RWMutex for concurrent reads
	ips       map[string]int   // sourceIP → refcount (number of active conns from that IP)
	conns     map[any]struct{} // live *trackedConn/*trackedPacketConn pointers
	connCount int              // total active connections
	revoked   bool             // set by CloseUser; rejects connections admitted after the snapshot
}

// addConn registers a new connection from sourceIP.
func (u *userStats) addConn(sourceIP string) {
	u.mu.Lock()
	u.connCount++
	u.ips[sourceIP]++
	u.mu.Unlock()
}

// trackConn registers a live connection so CloseUser can terminate it later.
// The connection object is used as an identity key; it is only touched under
// us.mu so CloseUser can copy the set without racing registration. It returns
// false when the user was revoked after admission, closing the TOCTOU window
// between admitConn and registration.
func (u *userStats) trackConn(conn any) bool {
	if u == nil || conn == nil {
		return true
	}
	u.mu.Lock()
	if u.revoked {
		u.mu.Unlock()
		return false
	}
	if u.conns == nil {
		u.conns = make(map[any]struct{})
	}
	u.conns[conn] = struct{}{}
	u.mu.Unlock()
	return true
}

// removeConn unregisters a connection from sourceIP and from the live set.
func (u *userStats) removeConn(conn any, sourceIP string) {
	u.mu.Lock()
	delete(u.conns, conn)
	u.connCount--
	u.ips[sourceIP]--
	if u.ips[sourceIP] <= 0 {
		delete(u.ips, sourceIP)
	}
	u.mu.Unlock()
}

// aliveIPList returns the set of alive IPs as a boolean map (for reporting).
func (u *userStats) aliveIPList() map[string]bool {
	u.mu.Lock()
	defer u.mu.Unlock()
	if len(u.ips) == 0 {
		return nil
	}
	result := make(map[string]bool, len(u.ips))
	for ip := range u.ips {
		result[ip] = true
	}
	return result
}

// ─── ConnTracker ────────────────────────────────────────────────────────────

const globalDeviceSnapshotTTL = 60 * time.Second

// globalDeviceSnapshot is shared by tracker generations belonging to one node.
// Replacements are copied and immutable after publication.
type globalDeviceSnapshot struct {
	mu          sync.RWMutex
	devices     map[int]map[string]bool
	receivedAt  time.Time
	sessionDone <-chan struct{}
	now         func() time.Time
}

func newGlobalDeviceSnapshot(now func() time.Time) *globalDeviceSnapshot {
	if now == nil {
		now = time.Now
	}
	return &globalDeviceSnapshot{devices: make(map[int]map[string]bool), now: now}
}

func (s *globalDeviceSnapshot) update(users map[int][]string, receivedAt time.Time, sessionDone <-chan struct{}) {
	if users == nil {
		return
	}
	devices := make(map[int]map[string]bool, len(users))
	for uid, ips := range users {
		ipSet := make(map[string]bool, len(ips))
		for _, ip := range ips {
			ipSet[ip] = true
		}
		devices[uid] = ipSet
	}

	s.mu.Lock()
	// Check at publication time, including any time spent waiting for this lock.
	if !s.freshLocked(receivedAt, sessionDone) {
		s.mu.Unlock()
		return
	}
	s.devices = devices
	s.receivedAt = receivedAt
	s.sessionDone = sessionDone
	s.mu.Unlock()
	nlog.Core().Debug("global device state updated", "users", len(users))
}

func (s *globalDeviceSnapshot) clear() {
	s.mu.Lock()
	s.devices = nil
	s.receivedAt = time.Time{}
	s.sessionDone = nil
	s.mu.Unlock()
	nlog.Core().Debug("global device state cleared")
}

func (s *globalDeviceSnapshot) freshLocked(receivedAt time.Time, sessionDone <-chan struct{}) bool {
	if receivedAt.IsZero() || sessionDone == nil || s.now().Sub(receivedAt) > globalDeviceSnapshotTTL {
		return false
	}
	select {
	case <-sessionDone:
		return false
	default:
		return true
	}
}

func (s *globalDeviceSnapshot) read(userID int) (map[string]bool, time.Time, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	var ips map[string]bool
	if src := s.devices[userID]; src != nil {
		ips = make(map[string]bool, len(src))
		for ip := range src {
			ips[ip] = true
		}
	}
	return ips, s.receivedAt, s.freshLocked(s.receivedAt, s.sessionDone)
}

// ConnTracker provides per-user traffic counting, alive IP tracking, device
// limit gate-keeping, and per-user speed limiting for the sing-box kernel.
//
// Architecture: instead of maintaining a per-connection map (O(connections)),
// it maintains per-user atomic counters and IP refcount sets (O(users)).
// This means:
//   - GetUserTraffic is O(users), not O(connections)
//   - No Snapshot/pending buffer needed
//   - No per-connection map lock contention
//   - Bytes are counted directly into per-user atomics via CountFunc callbacks
//
// The per-connection wrapper (trackedConn) is still needed for:
//   - Hooking into sing's ReadCounter/WriteCounter for zero-copy byte counting
//   - Close callback to decrement IP refcounts
//   - Per-connection rate limit token accumulation (amortized WaitN)
type ConnTracker struct {
	usersMu sync.RWMutex
	users   map[int]*userStats // userID → stats
	uuidMap map[string]int     // UUID → userID (for lookup in RoutedConnection)

	// speedLimitFunc resolves a user UUID to a *rate.Limiter.
	speedLimitFunc atomic.Pointer[func(uuid string) *rate.Limiter]

	// deviceLimitFunc resolves a user UUID to their device limit.
	deviceLimitFunc atomic.Pointer[func(uuid string) (int, bool)]

	// globalDevices is owned by the logical node and shared across tracker generations.
	globalDevices *globalDeviceSnapshot
}

// NewConnTracker creates a tracker with private device state for standalone users.
func NewConnTracker() *ConnTracker {
	return newConnTracker(newGlobalDeviceSnapshot(time.Now))
}

func newConnTracker(devices *globalDeviceSnapshot) *ConnTracker {
	if devices == nil {
		devices = newGlobalDeviceSnapshot(time.Now)
	}
	return &ConnTracker{
		users:         make(map[int]*userStats),
		uuidMap:       make(map[string]int),
		globalDevices: devices,
	}
}

// SetSpeedLimitFunc configures the per-user speed limit lookup.
func (t *ConnTracker) SetSpeedLimitFunc(fn func(uuid string) *rate.Limiter) {
	t.speedLimitFunc.Store(&fn)
}

// SetDeviceLimitFunc configures the per-user device limit lookup for gate-keeping.
func (t *ConnTracker) SetDeviceLimitFunc(fn func(uuid string) (int, bool)) {
	t.deviceLimitFunc.Store(&fn)
}

// SetUserMap replaces the UUID→userID mapping and ensures per-user stats
// structs exist for all users. Removed users keep their stats only while a
// connection is still active; idle entries are reclaimed even when their
// traffic counters are non-zero so a long-running node does not accumulate one
// entry per user ever seen.
func (t *ConnTracker) SetUserMap(m map[string]int) {
	t.usersMu.Lock()
	t.uuidMap = m
	valid := make(map[int]struct{}, len(m))
	for _, uid := range m {
		valid[uid] = struct{}{}
		if _, ok := t.users[uid]; !ok {
			t.users[uid] = &userStats{
				ips:   make(map[string]int),
				conns: make(map[any]struct{}),
			}
		}
	}
	for uid, us := range t.users {
		if _, ok := valid[uid]; ok {
			continue
		}
		us.mu.Lock()
		idle := us.connCount <= 0
		us.mu.Unlock()
		// Reclaim any removed user with no live connection, even if traffic
		// counters are non-zero: keeping those forever leaks one entry per
		// user the node has ever seen.
		if idle {
			delete(t.users, uid)
		}
	}
	t.usersMu.Unlock()
}

// UpdateGlobalDevices applies a device snapshot from a live panel session.
func (t *ConnTracker) UpdateGlobalDevices(users map[int][]string, receivedAt time.Time, sessionDone <-chan struct{}) {
	t.globalDevices.update(users, receivedAt, sessionDone)
}

// ClearGlobalDevices releases the logical node's snapshot.
func (t *ConnTracker) ClearGlobalDevices() {
	t.globalDevices.clear()
}

// ─── adapter.ConnectionTracker ──────────────────────────────────────────────

var _ adapter.ConnectionTracker = (*ConnTracker)(nil)

// RoutedConnection wraps a TCP conn to count bytes per-user, track IPs,
// and optionally rate-limit. Gate-keeps device limits at connection time.
func (t *ConnTracker) RoutedConnection(
	ctx context.Context, conn net.Conn,
	metadata adapter.InboundContext,
	_ adapter.Rule, _ adapter.Outbound,
) net.Conn {
	uuid := metadata.User
	sourceIP := metadata.Source.Addr.String()

	t.usersMu.RLock()
	uid := t.uuidMap[uuid]
	us := t.users[uid]
	t.usersMu.RUnlock()

	// Device limit gate-keeping and connection registration are one atomic
	// step under us.mu so concurrent connections cannot both pass the limit.
	limit, hasLimit := 0, false
	if dlf := t.deviceLimitFunc.Load(); dlf != nil {
		limit, hasLimit = (*dlf)(uuid)
	}
	if t.admitConn(us, uid, sourceIP, limit, hasLimit) {
		nlog.Core().Info("singbox: device limit gate-keep, rejecting connection",
			"user_id", uid, "ip", sourceIP, "limit", limit)
		conn.Close()
		return conn
	}

	var speedLimit func(string) *rate.Limiter
	if slf := t.speedLimitFunc.Load(); slf != nil {
		speedLimit = *slf
	}

	tracked := &trackedConn{
		Conn:       conn,
		us:         us,
		sourceIP:   sourceIP,
		speedLimit: speedLimit,
		uuid:       uuid,
		ctx:        ctx,
	}
	if us != nil && !us.trackConn(tracked) {
		// The user was revoked between admission and registration; close
		// this late connection instead of letting it outlive the snapshot.
		tracked.Close()
	}
	return tracked
}

// RoutedPacketConnection wraps UDP with per-user counting.
func (t *ConnTracker) RoutedPacketConnection(
	ctx context.Context, conn N.PacketConn,
	metadata adapter.InboundContext,
	_ adapter.Rule, _ adapter.Outbound,
) N.PacketConn {
	uuid := metadata.User
	sourceIP := metadata.Source.Addr.String()

	t.usersMu.RLock()
	uid := t.uuidMap[uuid]
	us := t.users[uid]
	t.usersMu.RUnlock()

	// Device limit gate-keeping and connection registration are one atomic
	// step under us.mu so concurrent UDP connections cannot race the limit.
	limit, hasLimit := 0, false
	if dlf := t.deviceLimitFunc.Load(); dlf != nil {
		limit, hasLimit = (*dlf)(uuid)
	}
	if t.admitConn(us, uid, sourceIP, limit, hasLimit) {
		nlog.Core().Info("singbox: device limit gate-keep, rejecting UDP connection",
			"user_id", uid, "ip", sourceIP, "limit", limit)
		conn.Close()
		return conn
	}

	var speedLimit func(string) *rate.Limiter
	if slf := t.speedLimitFunc.Load(); slf != nil {
		speedLimit = *slf
	}

	tracked := &trackedPacketConn{
		PacketConn: conn,
		us:         us,
		sourceIP:   sourceIP,
		speedLimit: speedLimit,
		uuid:       uuid,
		ctx:        ctx,
	}
	if us != nil && !us.trackConn(tracked) {
		// The user was revoked between admission and registration; close
		// this late connection instead of letting it outlive the snapshot.
		tracked.Close()
	}
	return tracked
}

// RoutedFlow is required by adapter.ConnectionTracker since sing-box v1.14.
// It is only consulted for TUN pre-match flow tracking; cbnode never creates
// TUN inbounds, so returning nil (ignored by the router) is correct.
func (t *ConnTracker) RoutedFlow(
	_ context.Context,
	_ adapter.InboundContext,
	_ adapter.Rule, _ adapter.Outbound,
) tun.FlowTracker {
	return nil
}

// admitConn atomically applies the device gate and registers the connection.
// It returns true when the connection must be rejected. Both the check and the
// connCount/ips increment happen under the same us.mu write lock.
func (t *ConnTracker) admitConn(us *userStats, userID int, sourceIP string, limit int, hasLimit bool) bool {
	if us == nil {
		return false
	}
	us.mu.Lock()
	defer us.mu.Unlock()
	if us.revoked {
		return true
	}
	if hasLimit && limit > 0 && t.deviceLimitExceededLocked(us, userID, sourceIP, limit) {
		return true
	}
	us.connCount++
	us.ips[sourceIP]++
	return false
}

// deviceLimitExceededLocked implements the gate. The caller must hold us.mu
// (read or write lock).
func (t *ConnTracker) deviceLimitExceededLocked(us *userStats, userID int, sourceIP string, limit int) bool {
	if us == nil || limit <= 0 {
		return false
	}

	// Already known locally
	if us.ips[sourceIP] > 0 {
		return false
	}
	localCount := len(us.ips)

	// Read an immutable snapshot copy and its receive-side freshness together.
	globalIPs, _, globalFresh := t.globalDevices.read(userID)
	globalStale := !globalFresh

	// Stale or missing global state → local-only check. Local state is the
	// complete truth in this case, so enforce a strict cap (no lexicographic
	// swap-in that could leave more local devices connected than the limit).
	if globalStale || globalIPs == nil {
		if localCount < limit {
			return false
		}
		nlog.Core().Debug("device limit: local over limit, rejecting",
			"userID", userID, "ip", sourceIP, "localIPs", localCount, "limit", limit)
		return true
	}

	// Known globally (from other node)
	if globalIPs[sourceIP] {
		return false
	}

	// Merge local + global
	allIPs := make(map[string]bool)
	for ip := range us.ips {
		allIPs[ip] = true
	}
	for ip := range globalIPs {
		allIPs[ip] = true
	}

	if len(allIPs) < limit {
		return false
	}

	// Over limit → lexicographic selection
	ipList := make([]string, 0, len(allIPs)+1)
	for ip := range allIPs {
		ipList = append(ipList, ip)
	}
	ipList = append(ipList, sourceIP)
	sort.Strings(ipList)

	for i := 0; i < limit && i < len(ipList); i++ {
		if ipList[i] == sourceIP {
			return false
		}
	}
	nlog.Core().Debug("device limit: total over limit, rejecting",
		"userID", userID, "ip", sourceIP, "totalIPs", len(allIPs), "limit", limit)
	return true
}

// ─── Public API ─────────────────────────────────────────────────────────────

// GetUserTraffic returns per-user cumulative traffic and alive IPs.
// This is O(users), not O(connections).
func (t *ConnTracker) GetUserTraffic() (traffic map[int][2]int64, aliveIPs map[int]map[string]bool, connCount int) {
	t.usersMu.RLock()
	traffic = make(map[int][2]int64, len(t.users))
	aliveIPs = make(map[int]map[string]bool, len(t.users))
	for uid, us := range t.users {
		up := us.upload.Load()
		down := us.download.Load()
		if up > 0 || down > 0 {
			traffic[uid] = [2]int64{up, down}
		}

		ips := us.aliveIPList()
		if ips != nil {
			aliveIPs[uid] = ips
		}

		us.mu.Lock()
		connCount += us.connCount
		us.mu.Unlock()
	}
	t.usersMu.RUnlock()
	return
}

// CloseUser closes every live connection registered to userID and returns the
// number closed. The connection list is copied under us.mu and released before
// calling Close because Close re-enters us.mu via removeConn. Unknown users
// and repeated calls return 0.
func (t *ConnTracker) CloseUser(userID int) int {
	t.usersMu.RLock()
	us := t.users[userID]
	t.usersMu.RUnlock()
	if us == nil {
		return 0
	}

	us.mu.Lock()
	us.revoked = true
	if len(us.conns) == 0 {
		us.mu.Unlock()
		return 0
	}
	conns := make([]any, 0, len(us.conns))
	for conn := range us.conns {
		conns = append(conns, conn)
	}
	us.mu.Unlock()

	closed := 0
	for _, conn := range conns {
		switch c := conn.(type) {
		case *trackedConn:
			if err := c.Close(); err != nil {
				nlog.Core().Debug("singbox: close removed user's connection",
					"user_id", userID, "error", err)
			}
		case *trackedPacketConn:
			if err := c.Close(); err != nil {
				nlog.Core().Debug("singbox: close removed user's packet connection",
					"user_id", userID, "error", err)
			}
		default:
			continue
		}
		closed++
	}
	return closed
}

// ActiveCount returns the total number of active connections.
func (t *ConnTracker) ActiveCount() int {
	t.usersMu.RLock()
	total := 0
	for _, us := range t.users {
		us.mu.Lock()
		total += us.connCount
		us.mu.Unlock()
	}
	t.usersMu.RUnlock()
	return total
}

// ─── trackedConn (TCP) ──────────────────────────────────────────────────────

type trackedConn struct {
	net.Conn
	us         *userStats // per-user stats (upload/download atomics + IP tracking)
	sourceIP   string
	speedLimit func(string) *rate.Limiter // resolved per I/O so limit changes apply to live conns
	uuid       string
	ctx        context.Context
	closed     atomic.Bool
}

// currentLimiter resolves the user's current limiter on every I/O. Caching a
// *rate.Limiter at connect time would permanently bypass a limit that is
// enabled (or re-enabled) while the connection is already established.
func (c *trackedConn) currentLimiter() *rate.Limiter {
	if c.speedLimit == nil {
		return nil
	}
	return c.speedLimit(c.uuid)
}

// reservedRate is a completed pre-write reservation. A short write settles it
// against the bytes the underlying conn actually accepted.
type reservedRate struct {
	reservation *rate.Reservation
	reservedAt  time.Time
	tokens      int64
}

// reserveRate is waitRate's reservation-returning form for callers that may
// need to refund an unused part of the charge. Waiting and cancellation are
// identical to waitRate; a nil result means this I/O is not rate-limited.
func reserveRate(ctx context.Context, lim *rate.Limiter, n int64) (*reservedRate, error) {
	if lim == nil || n <= 0 {
		return nil, nil
	}
	burst := int64(lim.Burst())
	if burst > 0 && n > burst {
		n = burst
	}
	if n <= 0 {
		return nil, nil
	}
	now := time.Now()
	resv := lim.ReserveN(now, int(n))
	if !resv.OK() {
		return nil, nil
	}
	delay := resv.Delay()
	if delay >= rate.InfDuration {
		// InfDuration (e.g. a zero rate) must never be waited on and leaves no
		// usable reservation to refund; treat it as allowed instead.
		return nil, nil
	}
	if delay > 0 {
		if ctx == nil {
			ctx = context.Background()
		}
		timer := time.NewTimer(delay)
		defer timer.Stop()
		select {
		case <-timer.C:
		case <-ctx.Done():
			resv.Cancel()
			return nil, ctx.Err()
		}
	}
	return &reservedRate{reservation: resv, reservedAt: now, tokens: n}, nil
}

// settle charges only the bytes that were actually written and returns the
// rest of the reservation to the limiter. CancelAt must use the reservation's
// scheduled time: once that time has passed, Cancel is a no-op because the
// bucket already considers the tokens spent.
func (r *reservedRate) settle(lim *rate.Limiter, written int64) {
	if r == nil || lim == nil || r.reservation == nil {
		return
	}
	if written < 0 {
		written = 0
	}
	if written >= r.tokens {
		return
	}
	due := r.reservedAt.Add(r.reservation.DelayFrom(r.reservedAt))
	r.reservation.CancelAt(due)
	if written > 0 {
		_ = lim.ReserveN(time.Now(), int(written))
	}
}

// waitRate applies a non-blocking rate check and, when tokens are missing,
// waits at most until the reservation delay or ctx cancellation. n is clamped
// to the limiter burst so ReserveN can never return InfDuration; a reservation
// that is not OK is treated as allowed rather than blocking forever. It is for
// callers that never refund; Write uses reserveRate so short writes settle.
func waitRate(ctx context.Context, lim *rate.Limiter, n int64) error {
	_, err := reserveRate(ctx, lim, n)
	return err
}

func (c *trackedConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	if n > 0 {
		if c.us != nil {
			c.us.upload.Add(int64(n)) // 从入站读取 = 用户上传
		}
		if limErr := waitRate(c.ctx, c.currentLimiter(), int64(n)); limErr != nil {
			return n, limErr
		}
	}
	return n, err
}

func (c *trackedConn) Write(b []byte) (int, error) {
	// Apply rate limiting before write. Do not truncate b to the burst: the
	// caller expects all bytes to be written, and reserveRate already clamps
	// the accounting size internally. Keep the reservation so a short write
	// can return the unwritten portion instead of charging bytes never sent.
	lim := c.currentLimiter()
	reserved, err := reserveRate(c.ctx, lim, int64(len(b)))
	if err != nil {
		return 0, err
	}

	n, err := c.Conn.Write(b)
	reserved.settle(lim, int64(n))
	if n > 0 && c.us != nil {
		c.us.download.Add(int64(n)) // 向入站写入 = 用户下载
	}
	return n, err
}

func (c *trackedConn) Close() error {
	if c.closed.CompareAndSwap(false, true) {
		if c.us != nil {
			c.us.removeConn(c, c.sourceIP)
		}
	}
	return c.Conn.Close()
}

// makeCountFunc builds a CountFunc for zero-copy byte counting via sing's
// ReadCounter/WriteCounter unwrap interfaces.
func (c *trackedConn) makeCountFunc(counter *atomic.Int64) N.CountFunc {
	return func(n int64) {
		counter.Add(n)
		_ = waitRate(c.ctx, c.currentLimiter(), n)
	}
}

func (c *trackedConn) UnwrapReader() (io.Reader, []N.CountFunc) {
	if c.us == nil {
		return c.Conn, nil
	}
	return c.Conn, []N.CountFunc{c.makeCountFunc(&c.us.upload)} // 从入站读取 = 用户上传
}

func (c *trackedConn) UnwrapWriter() (io.Writer, []N.CountFunc) {
	if c.us == nil {
		return c.Conn, nil
	}
	return c.Conn, []N.CountFunc{c.makeCountFunc(&c.us.download)} // 向入站写入 = 用户下载
}

func (c *trackedConn) Upstream() any           { return c.Conn }
func (c *trackedConn) ReaderReplaceable() bool { return true }
func (c *trackedConn) WriterReplaceable() bool { return true }

// ─── trackedPacketConn (UDP / QUIC) ─────────────────────────────────────────

type trackedPacketConn struct {
	N.PacketConn
	us         *userStats
	sourceIP   string
	speedLimit func(string) *rate.Limiter // resolved per packet so limit changes apply to live sessions
	uuid       string
	ctx        context.Context
	closed     atomic.Bool
}

func (c *trackedPacketConn) currentLimiter() *rate.Limiter {
	if c.speedLimit == nil {
		return nil
	}
	return c.speedLimit(c.uuid)
}

func (c *trackedPacketConn) ReadPacket(buffer *buf.Buffer) (singM.Socksaddr, error) {
	dest, err := c.PacketConn.ReadPacket(buffer)
	if err == nil {
		n := int64(buffer.Len())
		if c.us != nil {
			c.us.upload.Add(n) // 从入站读取 = 用户上传
		}
		if limErr := waitRate(c.ctx, c.currentLimiter(), n); limErr != nil {
			return dest, limErr
		}
	}
	return dest, err
}

func (c *trackedPacketConn) WritePacket(buffer *buf.Buffer, dest singM.Socksaddr) error {
	n := int64(buffer.Len())

	// Apply rate limiting before write
	if err := waitRate(c.ctx, c.currentLimiter(), n); err != nil {
		return err
	}

	err := c.PacketConn.WritePacket(buffer, dest)
	if err == nil && c.us != nil {
		c.us.download.Add(n) // 向入站写入 = 用户下载
	}
	return err
}

func (c *trackedPacketConn) Close() error {
	if c.closed.CompareAndSwap(false, true) {
		if c.us != nil {
			c.us.removeConn(c, c.sourceIP)
		}
	}
	return c.PacketConn.Close()
}

func (c *trackedPacketConn) makeCountFunc(counter *atomic.Int64) N.CountFunc {
	return func(n int64) {
		counter.Add(n)
		_ = waitRate(c.ctx, c.currentLimiter(), n)
	}
}

func (c *trackedPacketConn) UnwrapPacketReader() (N.PacketReader, []N.CountFunc) {
	if c.us == nil {
		return c.PacketConn, nil
	}
	return c.PacketConn, []N.CountFunc{c.makeCountFunc(&c.us.upload)} // 从入站读取 = 用户上传
}

func (c *trackedPacketConn) UnwrapPacketWriter() (N.PacketWriter, []N.CountFunc) {
	if c.us == nil {
		return c.PacketConn, nil
	}
	return c.PacketConn, []N.CountFunc{c.makeCountFunc(&c.us.download)} // 向入站写入 = 用户下载
}

func (c *trackedPacketConn) Upstream() any           { return c.PacketConn }
func (c *trackedPacketConn) ReaderReplaceable() bool { return true }
func (c *trackedPacketConn) WriterReplaceable() bool { return true }
