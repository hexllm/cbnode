package singbox

import (
	"context"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/inbound"
	"github.com/sagernet/sing-box/common/listener"
	"github.com/sagernet/sing-box/common/uot"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	snell "github.com/sagernet/sing-snell"
	"github.com/sagernet/sing-snell/snellv6"
	E "github.com/sagernet/sing/common/exceptions"
	singMetadata "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"

	"github.com/hexllm/cbnode/internal/nlog"
)

// TypeSnellMulti is the inbound type name of cbnode's multi-PSK Snell v6
// inbound. It is deliberately distinct from the official "snell" type: the
// upstream inbound authenticates users by the request ClientID against a
// shared PSK, while cloudbox's Snell v6 contract gives every user their own
// PSK (the user UUID) on a single port, which requires trial decryption of
// the first record against each user key.
const TypeSnellMulti = "cb-snell-multi"

const (
	// snellMultiHandshakeTimeout bounds the whole trial-decryption phase
	// (all users together) so a silent or slow-drip client cannot pin a
	// goroutine and its recording buffer forever.
	snellMultiHandshakeTimeout = 10 * time.Second

	// snellMultiRecordLimit caps the per-connection replay buffer. It must
	// hold the largest legitimate first record: unshaped mode allows a
	// 0xffff-byte payload plus salt/header/tag (16+23+65535+16 = 65590),
	// so 64 KiB would be too tight; 128 KiB is still a hard memory bound.
	snellMultiRecordLimit = 128 * 1024

	// snellMultiAffinityCap bounds the source-IP -> last-matched-user cache
	// so scanning bots cannot grow it unboundedly.
	snellMultiAffinityCap = 1024

	// snellMultiHandshakeConcurrency bounds simultaneous trial-decryption
	// handshakes. Each one can hold a 128 KiB replay buffer and try every user
	// PSK, so an unbounded flood would exhaust memory/CPU.
	snellMultiHandshakeConcurrency = 64
)

// SnellMultiUser is one enabled panel user. Name is the user UUID (used as
// metadata.User for traffic/device attribution) and PSK is the same UUID.
type SnellMultiUser struct {
	Name string `json:"name"`
	PSK  string `json:"psk"`
}

// SnellMultiInboundOptions configures the multi-PSK Snell v6 inbound.
type SnellMultiInboundOptions struct {
	option.ListenOptions
	Mode  string           `json:"mode,omitempty"` // default / unshaped / unsafe-raw; empty = default
	Users []SnellMultiUser `json:"users,omitempty"`
}

// registerSnellMultiInbound registers the multi-PSK Snell v6 inbound type on
// the registry carried by ctx. Must be called after include.Context(ctx);
// each sing-box instance owns its registry, so this never mutates global
// state and is safe across restarts.
func registerSnellMultiInbound(ctx context.Context) {
	if registry, ok := service.FromContext[adapter.InboundRegistry](ctx).(*inbound.Registry); ok && registry != nil {
		inbound.Register[SnellMultiInboundOptions](registry, TypeSnellMulti, NewSnellMultiInbound)
	}
}

var (
	_ adapter.Inbound              = (*snellMultiInbound)(nil)
	_ adapter.TCPInjectableInbound = (*snellMultiInbound)(nil)
)

type snellMultiInbound struct {
	inbound.Adapter
	router   adapter.ConnectionRouterEx
	logger   log.ContextLogger
	listener *listener.Listener
	users    []snellMultiUser

	affinityMu sync.RWMutex
	ipAffinity map[netip.Addr]int

	// handshakeSem caps concurrent trial decryptions; a slot is held for the
	// whole per-connection handshake and released when NewConnection returns.
	handshakeSem chan struct{}
}

type snellMultiUser struct {
	name    string
	service *snellv6.Service
}

// NewSnellMultiInbound mirrors protocol/snell.NewInbound from sing-box
// v1.14.4, but creates one snellv6.Service per user PSK instead of a single
// shared-PSK MultiService. Users with an invalid PSK length are skipped with
// a warning so one bad user cannot take down the whole node.
func NewSnellMultiInbound(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, options SnellMultiInboundOptions) (adapter.Inbound, error) {
	mode, err := snellv6.ParseMode(options.Mode)
	if err != nil {
		return nil, err
	}
	h := &snellMultiInbound{
		Adapter:      inbound.NewAdapter(TypeSnellMulti, tag),
		router:       uot.NewRouter(router, logger),
		logger:       logger,
		ipAffinity:   make(map[netip.Addr]int),
		handshakeSem: make(chan struct{}, snellMultiHandshakeConcurrency),
	}
	for _, user := range options.Users {
		// snell-server v6 rejects PSKs outside 12..255 bytes; a 36-byte
		// UUID always qualifies. Skip (not fail) invalid users.
		if len(user.PSK) < 12 || len(user.PSK) > 255 {
			nlog.Core().Warn("snell multi: skipping user with invalid PSK length (want 12..255 bytes)",
				"user", redactSnellUserID(user.Name), "psk_len", len(user.PSK))
			continue
		}
		service, err := snellv6.NewService(snellv6.ServerOptions{
			PSK:     []byte(user.PSK),
			Mode:    mode,
			Handler: &snellMultiUserHandler{inbound: h, user: user.Name},
		})
		if err != nil {
			return nil, E.Cause(err, "initialize snell user ", redactSnellUserID(user.Name))
		}
		h.users = append(h.users, snellMultiUser{name: user.Name, service: service})
	}
	// unsafe-raw sends the first record in plaintext (no PSK-derived AEAD),
	// so trial decryption cannot distinguish users: every connection would
	// be committed to the first user and mis-attributed. Reject multi-PSK
	// unsafe-raw outright instead of silently corrupting traffic accounting.
	if mode == snellv6.ModeUnsafeRaw && len(h.users) > 1 {
		return nil, E.New("snell multi: unsafe-raw mode is not supported with multiple PSKs (plaintext handshake cannot distinguish users); use default or unshaped")
	}
	h.listener = listener.New(listener.Options{
		Context:           ctx,
		Logger:            logger,
		Network:           []string{N.NetworkTCP},
		Listen:            options.ListenOptions,
		ConnectionHandler: h,
	})
	return h, nil
}

func (h *snellMultiInbound) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	if stage != adapter.StartStateStart {
		return nil
	}
	err := h.listener.Start()
	if err != nil {
		return err
	}
	scope.Add(h.listener.Close)
	return nil
}

func (h *snellMultiInbound) lookupAffinity(addr netip.Addr) (int, bool) {
	if !addr.IsValid() {
		return -1, false
	}
	h.affinityMu.RLock()
	idx, ok := h.ipAffinity[addr]
	h.affinityMu.RUnlock()
	if !ok || idx < 0 || idx >= len(h.users) {
		return -1, false
	}
	return idx, true
}

func (h *snellMultiInbound) recordAffinity(addr netip.Addr, idx int) {
	if !addr.IsValid() || idx < 0 || idx >= len(h.users) {
		return
	}
	h.affinityMu.Lock()
	if len(h.ipAffinity) >= snellMultiAffinityCap {
		clear(h.ipAffinity)
	}
	h.ipAffinity[addr] = idx
	h.affinityMu.Unlock()
}

// NewConnection runs the multi-PSK trial decryption. Each user's official
// snellv6.Service reads the first record from a per-connection recordingConn;
// a wrong PSK fails AEAD authentication before any write or handler callback,
// so the buffer is rewound and the next user tries the very same bytes.
// When source IP affinity hits, that user is tried first (O(1) steady state).
// Once a service commits (handler reached or a reply written — e.g. the
// CommandPing pong) the connection belongs to that user and iteration stops.
func (h *snellMultiInbound) NewConnection(ctx context.Context, conn net.Conn, metadata adapter.InboundContext, onClose N.CloseHandlerFunc) {
	if len(h.users) == 0 {
		N.CloseOnHandshakeFailure(conn, onClose, snell.ErrNoUsers)
		return
	}
	// Bound concurrent trial decryption. handshakeSem is nil only for
	// hand-built test inbounds; production always initialises it in the
	// constructor. The slot is released at commit (inside the user handler) so
	// a long-lived Snell v6 reuse session does not pin it, or by the deferred
	// fallback when the handshake fails.
	var releaseSlot func()
	if h.handshakeSem != nil {
		select {
		case h.handshakeSem <- struct{}{}:
			var once sync.Once
			releaseSlot = func() { once.Do(func() { <-h.handshakeSem }) }
			defer releaseSlot()
		default:
			h.logger.WarnContext(ctx, "snell multi: handshake concurrency limit reached, rejecting connection")
			N.CloseOnHandshakeFailure(conn, onClose, E.New("snell multi: handshake concurrency limit reached"))
			return
		}
	}
	rec := newRecordingConn(conn)
	ctx = adapter.WithContext(ctx, &metadata)
	ctx = context.WithValue(ctx, snellMultiHandshakeKey{}, rec)
	if releaseSlot != nil {
		ctx = context.WithValue(ctx, snellMultiHandshakeReleaseKey{}, releaseSlot)
	}

	srcIP := metadata.Source.Addr.Unmap()
	hintIdx, hasHint := h.lookupAffinity(srcIP)

	var lastErr error
	// tryUser reports done=true when the connection is settled (success or a
	// committed failure) and ok=true only on a clean success. lastErr must
	// never leak from an earlier failed trial into a later successful one,
	// otherwise the success path would fall through to failed: and kill a
	// legitimate connection.
	tryUser := func(idx int) (done bool, ok bool) {
		user := h.users[idx]
		err := user.service.NewConnection(ctx, rec, metadata.Source, onClose)
		if err == nil {
			lastErr = nil
			h.recordAffinity(srcIP, idx)
			return true, true
		}
		lastErr = err
		if rec.isCommitted() {
			h.recordAffinity(srcIP, idx)
			return true, false
		}
		h.logger.DebugContext(ctx, "snell multi: user ", redactSnellUserID(user.name), " trial failed: ", err)
		rec.rewind()
		return false, false
	}

	if hasHint {
		if done, ok := tryUser(hintIdx); done {
			if ok {
				return
			}
			goto failed
		}
	}
	for i := range h.users {
		if hasHint && i == hintIdx {
			continue
		}
		if done, ok := tryUser(i); done {
			if ok {
				return
			}
			break
		}
	}

failed:
	N.CloseOnHandshakeFailure(rec, onClose, lastErr)
	if E.IsClosedOrCanceled(lastErr) {
		h.logger.DebugContext(ctx, "connection closed: ", lastErr)
	} else {
		h.logger.ErrorContext(ctx, E.Cause(lastErr, "process connection from ", metadata.Source))
	}
}

// snellMultiHandshakeKey carries the per-connection recordingConn through the
// snellv6 service into the user handler, so the handler can switch the
// connection to passthrough before the router touches it.
type snellMultiHandshakeKey struct{}

// snellMultiHandshakeReleaseKey carries the handshake-semaphore release func
// for the same path; commit releases the slot as soon as trial decryption is
// over instead of waiting for a reuse session to end.
type snellMultiHandshakeReleaseKey struct{}

func commitSnellMultiHandshake(ctx context.Context) {
	if rec, ok := ctx.Value(snellMultiHandshakeKey{}).(*recordingConn); ok {
		rec.commit()
	}
	if release, ok := ctx.Value(snellMultiHandshakeReleaseKey{}).(func()); ok {
		release()
	}
}

// snellMultiUserHandler is the per-user snell.Handler. It stamps
// metadata.User with the user UUID before delegating to the shared uot
// router, exactly like the official protocol/snell inbound does via
// auth.UserFromContext — this is what feeds ConnTracker for per-user traffic
// accounting, speed limits, device limits and alive-IP tracking.
type snellMultiUserHandler struct {
	inbound *snellMultiInbound
	user    string
}

var _ snell.Handler = (*snellMultiUserHandler)(nil)

// redactSnellUserID masks a snell multi-user UUID in logs: the UUID doubles as
// the PSK, so only a short prefix is safe to print.
func redactSnellUserID(user string) string {
	const keep = 6
	if len(user) <= keep {
		return "<redacted>"
	}
	return user[:keep] + "..."
}

func (h *snellMultiUserHandler) NewConnectionEx(ctx context.Context, conn net.Conn, source singMetadata.Socksaddr, destination singMetadata.Socksaddr, onClose N.CloseHandlerFunc) {
	ctx, metadata := adapter.ExtendContext(ctx)
	if source.IsValid() {
		metadata.Source = source
	}
	if destination.IsValid() {
		metadata.Destination = destination
	}
	metadata.Inbound = h.inbound.Tag()
	metadata.InboundType = h.inbound.Type()
	metadata.User = h.user
	// Must happen before routing: CommandConnectV2 (reuse) and CommandUDP
	// keep using this connection, so it has to be in passthrough mode now.
	commitSnellMultiHandshake(ctx)
	h.inbound.logger.InfoContext(ctx, "[", redactSnellUserID(h.user), "] inbound connection to ", metadata.Destination)
	h.inbound.router.RouteConnectionEx(ctx, conn, *metadata, onClose)
}

func (h *snellMultiUserHandler) NewPacketConnectionEx(ctx context.Context, conn N.PacketConn, source singMetadata.Socksaddr, destination singMetadata.Socksaddr, onClose N.CloseHandlerFunc) {
	ctx, metadata := adapter.ExtendContext(ctx)
	if source.IsValid() {
		metadata.Source = source
	}
	if destination.IsValid() {
		metadata.Destination = destination
	}
	metadata.Inbound = h.inbound.Tag()
	metadata.InboundType = h.inbound.Type()
	// The snell client in Surge rejects UDP responses with domain addresses.
	metadata.UDPDisableDomainUnmapping = true
	metadata.User = h.user
	commitSnellMultiHandshake(ctx)
	h.inbound.logger.InfoContext(ctx, "[", redactSnellUserID(h.user), "] inbound packet connection from ", metadata.Source)
	h.inbound.router.RoutePacketConnectionEx(ctx, conn, *metadata, onClose)
}

// recordingConn wraps the accepted net.Conn during trial decryption.
//
// recording mode: every byte read from the underlying connection is appended
// to a bounded replay buffer; Read serves from the buffer first. rewind()
// resets the cursor so the next user's service re-reads the identical bytes.
//
// passthrough mode (after commit): the remaining buffered bytes are drained
// first, then reads/writes go straight to the underlying connection and the
// buffer is released. commit() also clears the handshake read deadline.
//
// Each accepted connection owns its own recordingConn; the mutex makes
// Read/Write/Close safe once the router spawns its copy goroutines.
type recordingConn struct {
	net.Conn
	access    sync.Mutex
	buffer    []byte
	offset    int
	committed bool
}

func newRecordingConn(conn net.Conn) *recordingConn {
	_ = conn.SetReadDeadline(time.Now().Add(snellMultiHandshakeTimeout))
	return &recordingConn{Conn: conn}
}

func (c *recordingConn) Read(p []byte) (int, error) {
	c.access.Lock()
	if c.offset < len(c.buffer) {
		n := copy(p, c.buffer[c.offset:])
		c.offset += n
		if c.committed && c.offset == len(c.buffer) {
			c.buffer = nil
			c.offset = 0
		}
		c.access.Unlock()
		return n, nil
	}
	if c.committed {
		c.buffer = nil
		c.offset = 0
		c.access.Unlock()
		// Passthrough: never hold the lock across a blocking read, or a
		// concurrent Write would deadlock behind an idle client.
		return c.Conn.Read(p)
	}
	room := snellMultiRecordLimit - len(c.buffer)
	if room <= 0 {
		c.access.Unlock()
		return 0, E.New("snell multi: handshake record exceeds replay buffer limit")
	}
	if len(p) > room {
		p = p[:room]
	}
	n, err := c.Conn.Read(p)
	if n > 0 {
		c.buffer = append(c.buffer, p[:n]...)
		c.offset += n
	}
	c.access.Unlock()
	return n, err
}

// Write commits before writing: the only writes during trial decryption are
// authenticated replies (CommandPing pong, UDP tunnel reply), so any write
// proves the current user's PSK matched.
func (c *recordingConn) Write(p []byte) (int, error) {
	c.commit()
	return c.Conn.Write(p)
}

func (c *recordingConn) Close() error {
	c.access.Lock()
	c.buffer = nil
	c.offset = 0
	c.access.Unlock()
	return c.Conn.Close()
}

func (c *recordingConn) commit() {
	c.access.Lock()
	defer c.access.Unlock()
	if c.committed {
		return
	}
	c.committed = true
	_ = c.Conn.SetReadDeadline(time.Time{})
}

func (c *recordingConn) isCommitted() bool {
	c.access.Lock()
	defer c.access.Unlock()
	return c.committed
}

func (c *recordingConn) rewind() {
	c.access.Lock()
	c.offset = 0
	c.access.Unlock()
}
