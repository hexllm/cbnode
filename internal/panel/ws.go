package panel

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"net"
	"net/url"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gorilla/websocket"
	"github.com/hexllm/cbnode/internal/nlog"
)

// WSEvent types
const (
	WSEventSyncConfig    = "sync.config"
	WSEventSyncUsers     = "sync.users"
	WSEventSyncUserDelta = "sync.user.delta"
	WSEventSyncDevices   = "sync.devices"   // panel → node: global device state
	WSEventSyncNodes     = "sync.nodes"     // panel → machine: node list changed
	WSEventReportDevices = "report.devices" // node → panel: report device snapshot

	// Remote agent operations (panel → machine) and the acknowledgement
	// (machine → panel). See internal/machine/agent_ops.go for execution.
	WSEventAgentOp      = "agent.op"      // unified whitelisted action request
	WSEventAgentUpgrade = "agent.upgrade" // legacy alias → agent.op action "upgrade"
	WSEventAgentAck     = "agent.ack"
)

// AgentAck is the machine → panel receipt for agent.op actions. Status is one
// of the intermediate states "accepted" / "running" or the terminal states
// "succeeded" / "failed" / "unsupported". Output carries multi-line command or
// probe output (the sender truncates it to the tail 32KB).
type AgentAck struct {
	RequestID      string `json:"request_id"`
	Action         string `json:"action"`
	Status         string `json:"status"`
	Message        string `json:"message"`
	Output         string `json:"output"`
	ExitCode       int    `json:"exit_code"`
	DurationMS     int64  `json:"duration_ms"`
	RebootRequired bool   `json:"reboot_required"`
	CurrentVersion string `json:"current_version"`
	TargetVersion  string `json:"target_version"`
}

// WSEvent is a parsed data event delivered to the service layer.
type WSEvent struct {
	Type        string
	Config      *NodeConfig
	Users       []User
	DeltaAction string // "add" or "remove" (only for sync.user.delta)
	DeltaUsers  []User // users affected by the delta

	// Device sync fields
	DeviceUsers       map[int][]string // userID -> IPs (for sync.devices)
	DeviceReceivedAt  time.Time        `json:"-"`
	DeviceSessionDone <-chan struct{}  `json:"-"`
	NodeID            int

	// Agent operation fields (for agent.op / legacy agent.upgrade)
	AgentRequestID string
	AgentAction    string         // whitelisted action name (e.g. "sysinfo", "upgrade")
	AgentParams    map[string]any // action-specific parameters
}

// WSStatusChange notifies the service when WS connectivity changes.
type WSStatusChange struct {
	Connected bool
}

// wsMessage is the JSON envelope for all WS messages.
type wsMessage struct {
	Event     string          `json:"event"`
	Data      json.RawMessage `json:"data,omitempty"`
	Timestamp int64           `json:"timestamp,omitempty"`

	// done, when non-nil, is closed by the connect loop after the frame is
	// written to the socket. It lets synchronous senders (agent.ack before a
	// process exit) wait until the receipt is actually flushed. Not serialized
	// (json:"-" is required: encoding/json cannot marshal a channel).
	done chan struct{} `json:"-"`
}

// agentOpPayload carries the unified agent.op request from the panel. The
// legacy agent.upgrade event only carries request_id + version; it is mapped
// to action "upgrade" with params {"version": ...}.
type agentOpPayload struct {
	RequestID string         `json:"request_id"`
	Action    string         `json:"action"`
	Params    map[string]any `json:"params"`
	Version   string         `json:"version"` // legacy agent.upgrade only
}

// Payload structures for data events.
type syncConfigPayload struct {
	Config    NodeConfig `json:"config"`
	Timestamp int64      `json:"timestamp"`
	NodeID    int        `json:"node_id"`
}

type syncUsersPayload struct {
	Users     []User `json:"users"`
	Timestamp int64  `json:"timestamp"`
	NodeID    int    `json:"node_id"`
}

type syncUserDeltaPayload struct {
	Action    string `json:"action"`
	Users     []User `json:"users"`
	Timestamp int64  `json:"timestamp"`
	NodeID    int    `json:"node_id"`
}

// syncDevicesPayload carries global device state from panel.
type syncDevicesPayload struct {
	Users     map[int][]string `json:"users"`
	Timestamp int64            `json:"timestamp"`
	NodeID    int              `json:"node_id"`
}

// wsReadTimeout is the read watchdog for the panel connection. The panel
// pings roughly every 55s, so any healthy connection refreshes the deadline
// well within this window; a half-open connection is torn down after it.
const wsReadTimeout = 120 * time.Second

// wsRecvLogData returns a log-safe representation of a received payload.
// sync.config carries cert private keys (cert_config.key_content) and DNS API
// tokens (dns_env), while sync.users / sync.user.delta carry user UUIDs (which
// double as snell PSKs). Only their sizes are logged — never raw bodies.
func wsRecvLogData(event string, data json.RawMessage) string {
	switch event {
	case WSEventSyncConfig, WSEventSyncUsers, WSEventSyncUserDelta, WSEventSyncDevices,
		WSEventAgentOp, WSEventAgentUpgrade:
		return fmt.Sprintf("<redacted %d bytes>", len(data))
	}
	return string(data)
}

// WSClientConfig holds WebSocket client tuning options.
type WSClientConfig struct {
	HandshakeTimeout time.Duration
	BackoffInitial   time.Duration
	BackoffMax       time.Duration
	MachineID        int
}

// WSClient connects to the panel's Workerman WS server using native WebSocket.
// The first application message must confirm machine authentication before the
// session is published.
type WSClient struct {
	wsURL    string // base WS URL, e.g. ws://panel.example.com:8076
	token    string
	onEvent  func(WSEvent)
	onStatus func(WSStatusChange)

	cfg WSClientConfig

	connected atomic.Bool

	// writeCh allows sending messages from outside the connect loop.
	// It is set in connect() and cleared on disconnect; writeMu guards
	// concurrent access so senders never race with (re)connect teardown.
	writeMu sync.RWMutex
	writeCh chan wsMessage
}

// NewWSClient creates a new machine WebSocket client.
// wsURL is the base WebSocket URL (e.g. "ws://panel.example.com:8076").
// The machine ID and token identify the client; authentication is confirmed by
// the panel's first application message.
func NewWSClient(wsURL string, token string, cfg WSClientConfig, onEvent func(WSEvent), onStatus func(WSStatusChange)) *WSClient {
	if cfg.HandshakeTimeout == 0 {
		cfg.HandshakeTimeout = 15 * time.Second
	}
	if cfg.BackoffInitial == 0 {
		cfg.BackoffInitial = time.Second
	}
	if cfg.BackoffMax == 0 {
		cfg.BackoffMax = 60 * time.Second
	}
	return &WSClient{
		wsURL:    wsURL,
		token:    token,
		cfg:      cfg,
		onEvent:  onEvent,
		onStatus: onStatus,
	}
}

func (w *WSClient) IsConnected() bool { return w.connected.Load() }

func (w *WSClient) notifyStatus(connected bool) {
	if w.onStatus != nil {
		w.onStatus(WSStatusChange{Connected: connected})
	}
}

func validateWSAuthReply(messageType int, payload []byte) error {
	if messageType != websocket.TextMessage {
		return errors.New("invalid auth response message type")
	}
	var reply wsMessage
	if err := json.Unmarshal(payload, &reply); err != nil {
		return errors.New("invalid auth response JSON")
	}
	if reply.Event == "error" {
		return errors.New("panel rejected authentication")
	}
	if reply.Event != "auth.success" {
		return errors.New("auth.success event missing")
	}
	return nil
}

const wsReadBufferSize = 4096

type completeMessageReader struct {
	reader io.Reader
}

func (r completeMessageReader) Read(p []byte) (int, error) {
	// Keep reads below the dialer's buffer so Gorilla consumes buffered bytes first.
	return r.reader.Read(p[:min(len(p), wsReadBufferSize-1)])
}

func readCompleteMessage(reader io.Reader) ([]byte, error) {
	return io.ReadAll(completeMessageReader{reader: reader})
}

// Run connects and reconnects until ctx is cancelled.
func (w *WSClient) Run(ctx context.Context) {
	backoff := w.cfg.BackoffInitial
	for {
		start := time.Now()
		err := w.connect(ctx)

		if err != nil {
			nlog.Core().Warn("ws disconnected", "error", err)
		}

		select {
		case <-ctx.Done():
			return
		default:
		}

		// Reset backoff if the connection was up for a meaningful duration.
		if time.Since(start) > 2*time.Minute {
			backoff = w.cfg.BackoffInitial
		}

		// Apply exponential backoff with jitter to prevent thundering herd.
		jitter := time.Duration(rand.Int63n(int64(backoff / 5)))
		wait := backoff + jitter

		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
		if backoff < w.cfg.BackoffMax {
			backoff = min(backoff*2, w.cfg.BackoffMax)
		}
	}
}

// wsSetupConn caps control writes during setup, including close replies sent by Gorilla.
type wsSetupConn struct {
	net.Conn
	setupDeadline time.Time
}

func (c *wsSetupConn) capWriteDeadline(deadline time.Time) time.Time {
	if !c.setupDeadline.IsZero() && (deadline.IsZero() || c.setupDeadline.Before(deadline)) {
		return c.setupDeadline
	}
	return deadline
}

func (c *wsSetupConn) SetWriteDeadline(deadline time.Time) error {
	return c.Conn.SetWriteDeadline(c.capWriteDeadline(deadline))
}

func (c *wsSetupConn) closeOnExit(accepted bool, closeSession func() error) {
	if accepted {
		_ = closeSession()
		return
	}
	// Close the transport directly to avoid TLS close writes during setup cleanup.
	_ = c.Conn.Close()
}

func (w *WSClient) connect(ctx context.Context) error {
	u, err := url.Parse(w.wsURL)
	if err != nil {
		return fmt.Errorf("parse ws url: %w", err)
	}
	if w.cfg.MachineID <= 0 {
		return errors.New("machine id must be positive")
	}
	q := u.Query()
	q.Del("node_id")
	q.Set("token", w.token)
	q.Set("machine_id", strconv.Itoa(w.cfg.MachineID))
	u.RawQuery = q.Encode()

	// Never log the plaintext auth token: mask it in the debug URL.
	logU := *u
	logQ := logU.Query()
	if logQ.Get("token") != "" {
		logQ.Set("token", "***")
		logU.RawQuery = logQ.Encode()
	}
	nlog.Core().Debug("ws connecting", "url", logU.String())

	setupCtx, cancelSetup := context.WithTimeout(ctx, w.cfg.HandshakeTimeout)
	defer cancelSetup()
	setupDeadline, _ := setupCtx.Deadline()
	setupErr := func(err error) error {
		if ctxErr := setupCtx.Err(); ctxErr != nil {
			return ctxErr
		}
		// A socket deadline can fire before the context timer callback runs.
		if !time.Now().Before(setupDeadline) {
			return context.DeadlineExceeded
		}
		return err
	}

	var tcpDialer net.Dialer
	var setupConn *wsSetupConn
	var stopSetupClose func() bool
	dialer := websocket.Dialer{
		ReadBufferSize: wsReadBufferSize,
		NetDialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			conn, err := tcpDialer.DialContext(ctx, network, addr)
			if err != nil {
				return nil, err
			}
			// The HTTP upgrade may still be blocked on this socket after cancellation.
			stopSetupClose = context.AfterFunc(setupCtx, func() { _ = conn.Close() })
			setupConn = &wsSetupConn{Conn: conn, setupDeadline: setupDeadline}
			return setupConn, nil
		},
	}
	conn, resp, err := dialer.DialContext(setupCtx, u.String(), nil)
	if stopSetupClose != nil {
		defer stopSetupClose()
	}
	accepted := false
	if conn != nil {
		defer func() {
			setupConn.closeOnExit(accepted, conn.Close)
			if accepted {
				w.notifyStatus(false)
			}
		}()
	}
	if err != nil {
		err = redactURLError(err)
	}
	if err := setupErr(err); err != nil {
		return fmt.Errorf("dial: %w", err)
	}
	// No extensions were offered, so even an empty extension header is invalid.
	if len(resp.Header.Values("Sec-WebSocket-Extensions")) != 0 {
		return errors.New("unexpected WebSocket extensions in upgrade response")
	}

	conn.SetReadLimit(10 << 20) // 10MB max message size

	// Gorilla clears the socket deadline after the upgrade. Keep the original
	// absolute deadline through the first application reply.
	if err := conn.SetReadDeadline(setupDeadline); err != nil {
		return fmt.Errorf("set auth read deadline: %w", setupErr(err))
	}

	// Gorilla consumes control frames during reads. Reply to pings throughout,
	// refreshing the read watchdog only after the session starts.
	refreshWatchdog := func() error {
		if !setupConn.setupDeadline.IsZero() {
			return nil
		}
		return conn.SetReadDeadline(time.Now().Add(wsReadTimeout))
	}
	conn.SetPingHandler(func(appData string) error {
		if err := refreshWatchdog(); err != nil {
			return err
		}
		deadline := setupConn.capWriteDeadline(time.Now().Add(5 * time.Second))
		return conn.WriteControl(websocket.PongMessage, []byte(appData), deadline)
	})
	conn.SetPongHandler(func(string) error { return refreshWatchdog() })

	// Read the complete first application message under the original setup deadline.
	messageType, messageReader, readErr := conn.NextReader()
	var payload []byte
	if readErr == nil {
		payload, readErr = readCompleteMessage(messageReader)
	}
	if readErr != nil {
		if err := setupErr(readErr); errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return fmt.Errorf("read auth response: %w", err)
		}
		return errors.New("read auth response failed")
	}
	if err := validateWSAuthReply(messageType, payload); err != nil {
		return err
	}
	nlog.Core().Debug("ws recv", "event", "auth.success", "data", "<redacted>")

	// The write cap is removed before the session starts any concurrent I/O.
	setupConn.setupDeadline = time.Time{}
	if err := setupConn.SetWriteDeadline(time.Time{}); err != nil {
		return fmt.Errorf("clear setup write deadline: %w", setupErr(err))
	}
	if err := refreshWatchdog(); err != nil {
		return fmt.Errorf("start read watchdog: %w", setupErr(err))
	}

	// Disarm the setup close before publishing a session. A close callback
	// that has started already owns the socket, even if Close has yet to run.
	if !stopSetupClose() {
		return fmt.Errorf("finish ws setup: %w", setupCtx.Err())
	}

	// writeCh decouples data collection from network I/O. Publish it before
	// marking the client connected so senders never see connected == true
	// with a nil channel. On exit, mark disconnected first, then clear it.
	writeCh := make(chan wsMessage, 16)
	w.writeMu.Lock()
	// The parent's cancellation may not have reached setupCtx at handoff.
	handoffErr := ctx.Err()
	if handoffErr == nil {
		handoffErr = setupErr(nil)
	}
	if handoffErr != nil {
		w.writeMu.Unlock()
		return fmt.Errorf("finish ws setup: %w", handoffErr)
	}
	w.writeCh = writeCh
	w.connected.Store(true)
	accepted = true
	w.writeMu.Unlock()
	defer func() {
		w.connected.Store(false)
		w.writeMu.Lock()
		w.writeCh = nil
		w.writeMu.Unlock()
	}()
	// Device snapshots belong to this authenticated session and must outlive setup.
	sessionCtx, endSession := context.WithCancel(ctx)
	defer endSession()
	sessionDone := sessionCtx.Done()
	cancelSetup()

	w.notifyStatus(true)

	errCh := make(chan error, 1)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			var msg wsMessage
			var receivedAt time.Time
			// A JSON value can end before the final WebSocket continuation.
			_, messageReader, err := conn.NextReader()
			if err == nil {
				var payload []byte
				payload, err = readCompleteMessage(messageReader)
				if err == nil {
					receivedAt = time.Now()
					// Preserve ReadJSON's single-value decode for text and binary messages.
					err = json.NewDecoder(bytes.NewReader(payload)).Decode(&msg)
					if err == io.EOF {
						err = io.ErrUnexpectedEOF
					}
				}
			}
			if err != nil {
				endSession()
				select {
				case errCh <- err:
				default:
				}
				return
			}
			// Any successful data read keeps the peer alive; ping/pong
			// control frames refresh the deadline in the handlers above.
			conn.SetReadDeadline(receivedAt.Add(wsReadTimeout))
			nlog.Core().Debug("ws recv", "event", msg.Event, "data", wsRecvLogData(msg.Event, msg.Data))
			w.handleSessionMessage(msg, receivedAt, sessionDone)
			if msg.Event == "ping" {
				select {
				case writeCh <- wsMessage{Event: "pong"}:
				default:
					nlog.Core().Warn("ws write channel full, skipping pong")
				}
			}
		}
	}()

	for {
		select {
		case <-ctx.Done():
			endSession()
			conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
			conn.WriteMessage(websocket.CloseMessage,
				websocket.FormatCloseMessage(websocket.CloseNormalClosure, ""))
			// Close the socket ourselves so the read goroutine unblocks even
			// when the peer never answers the close handshake (half-open
			// connection). Waiting on <-done alone would leak one goroutine
			// and one TCP connection per reload.
			conn.Close()
			select {
			case <-done:
			case <-time.After(time.Second):
			}
			return nil

		case err := <-errCh:
			return fmt.Errorf("read: %w", err)

		case msg := <-writeCh:
			// Perform the actual network write asynchronously in this loop.
			nlog.Core().Debug("ws send", "event", msg.Event, "data", string(msg.Data))
			conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
			if err := conn.WriteJSON(msg); err != nil {
				return fmt.Errorf("write: %w", err)
			}
			// Signal synchronous senders that the frame hit the socket.
			if msg.done != nil {
				close(msg.done)
			}
		}
	}
}

func (w *WSClient) handleMessage(msg wsMessage) {
	w.handleSessionMessage(msg, time.Time{}, nil)
}

func (w *WSClient) handleSessionMessage(msg wsMessage, receivedAt time.Time, sessionDone <-chan struct{}) {
	switch msg.Event {
	case "ping":
		// Server ping — handled by the pong timer reset above
		nlog.Core().Debug("ws received ping")

	case "auth.success":
		nlog.Core().Debug("ws auth confirmed")

	case WSEventSyncConfig, WSEventSyncUsers, WSEventSyncUserDelta, WSEventSyncDevices, WSEventSyncNodes,
		WSEventAgentOp, WSEventAgentUpgrade:
		w.handleDataEvent(msg, receivedAt, sessionDone)

	default:
		nlog.Core().Debug("ws unknown event", "event", msg.Event)
	}
}

func (w *WSClient) handleDataEvent(msg wsMessage, receivedAt time.Time, sessionDone <-chan struct{}) {
	var event WSEvent
	event.Type = msg.Event

	// Helper to unmarshal and decode with weak Typing
	decodeData := func(data []byte, target interface{}) error {
		var raw map[string]interface{}
		if err := json.Unmarshal(data, &raw); err != nil {
			return err
		}
		return decodeWeakRaw(raw, target)
	}

	switch msg.Event {
	case WSEventSyncConfig:
		nlog.Core().Debug("ws sync config event received")
		var p syncConfigPayload
		if err := decodeData(msg.Data, &p); err != nil {
			nlog.Core().Warn("ws: cannot decode config payload", "error", err)
			return
		}
		if p.Config.Protocol == "" {
			nlog.Core().Warn("ws: config payload missing protocol")
			return
		}
		event.Config = &p.Config
		if p.NodeID > 0 {
			event.NodeID = p.NodeID
		} else if p.Config.NodeID > 0 {
			event.NodeID = p.Config.NodeID
		}

	case WSEventSyncUsers:
		nlog.Core().Debug("ws sync users event received")
		var raw map[string]interface{}
		if err := json.Unmarshal(msg.Data, &raw); err != nil {
			nlog.Core().Warn("ws: cannot decode users payload", "error", err)
			return
		}
		// Distinguish a missing field, JSON null and an explicit empty list:
		// {"users": []} is a valid instruction to clear all users, while
		// {"users": null} is a malformed snapshot that must never clear them.
		usersRaw, ok := raw["users"]
		if !ok {
			nlog.Core().Warn("ws: users payload missing users field")
			return
		}
		if usersRaw == nil {
			nlog.Core().Warn("ws: users payload has null users field, ignoring")
			return
		}
		var p syncUsersPayload
		if err := decodeWeakRaw(raw, &p); err != nil {
			nlog.Core().Warn("ws: cannot decode users payload", "error", err)
			return
		}
		if p.Users == nil {
			p.Users = []User{}
		}
		event.Users = p.Users
		event.NodeID = p.NodeID

	case WSEventSyncUserDelta:
		nlog.Core().Debug("ws sync user delta event received")
		var p syncUserDeltaPayload
		if err := decodeData(msg.Data, &p); err != nil {
			nlog.Core().Warn("ws: cannot decode user delta payload", "error", err)
			return
		}
		if p.Action == "" {
			nlog.Core().Warn("ws: user delta payload missing action")
			return
		}
		if len(p.Users) == 0 {
			nlog.Core().Warn("ws: user delta payload has no users")
			return
		}
		event.DeltaAction = p.Action
		event.DeltaUsers = p.Users
		event.NodeID = p.NodeID

	case WSEventSyncDevices:
		nlog.Core().Debug("ws sync devices event received")
		var raw map[string]interface{}
		if err := json.Unmarshal(msg.Data, &raw); err != nil {
			nlog.Core().Warn("ws: cannot decode devices payload", "error", err)
			return
		}
		if usersRaw, ok := raw["users"]; ok {
			switch users := usersRaw.(type) {
			case nil, map[string]interface{}:
				// Missing and null snapshots retain their existing no-update behavior.
			case []interface{}:
				if len(users) != 0 {
					nlog.Core().Warn("ws: cannot decode devices payload", "error", "users must be an object or empty array")
					return
				}
				// Older PHP senders encode an empty associative array as [].
				raw["users"] = map[string]interface{}{}
			default:
				nlog.Core().Warn("ws: cannot decode devices payload", "error", "users must be an object or empty array")
				return
			}
		}
		var p syncDevicesPayload
		if err := decodeWeakRaw(raw, &p); err != nil {
			nlog.Core().Warn("ws: cannot decode devices payload", "error", err)
			return
		}
		event.DeviceUsers = p.Users
		event.DeviceReceivedAt = receivedAt
		event.DeviceSessionDone = sessionDone
		event.NodeID = p.NodeID

	case WSEventSyncNodes:
		// The node list itself is not needed here: sync.nodes only asks the
		// machine to rediscover its nodes via REST. Decode nothing so a bad
		// payload cannot drop the rediscover trigger.
		nlog.Core().Info("ws sync nodes event received (machine node list changed)")

	case WSEventAgentOp, WSEventAgentUpgrade:
		nlog.Core().Info("ws agent operation received", "event", msg.Event)
		var p agentOpPayload
		if len(msg.Data) > 0 {
			if err := decodeData(msg.Data, &p); err != nil {
				nlog.Core().Warn("ws: cannot decode agent payload", "error", err)
				return
			}
		}
		event.AgentRequestID = p.RequestID
		if msg.Event == WSEventAgentUpgrade {
			// Legacy event name: map onto the unified "upgrade" action.
			event.AgentAction = "upgrade"
			if p.Version != "" {
				event.AgentParams = map[string]any{"version": p.Version}
			}
		} else {
			event.AgentAction = p.Action
			event.AgentParams = p.Params
		}
	}

	w.onEvent(event)
}

// SendRaw sends a raw message to the panel via WebSocket. It reports whether
// the frame was queued on a live connection.
func (w *WSClient) SendRaw(event string, data json.RawMessage) bool {
	if !w.connected.Load() {
		return false
	}

	msg := wsMessage{
		Event:     event,
		Data:      data,
		Timestamp: time.Now().Unix(),
	}

	w.writeMu.RLock()
	ch := w.writeCh
	w.writeMu.RUnlock()
	if ch == nil {
		return false
	}
	select {
	case ch <- msg:
		return true
	default:
		nlog.Core().Warn("ws write channel full, skipping raw message", "event", event)
		return false
	}
}

// SendAgentAck sends an agent.ack receipt and waits (up to timeout) until the
// frame is actually written to the socket. This is used right before an
// interrupting operation (upgrade/reboot/uninstall) exits so the acknowledgement
// is never lost to os.Exit.
func (w *WSClient) SendAgentAck(ack AgentAck, timeout time.Duration) bool {
	data, err := json.Marshal(ack)
	if err != nil {
		return false
	}
	return w.sendSync(WSEventAgentAck, data, timeout)
}

// sendSync enqueues a message and blocks until the connect loop confirms the
// write (or timeout). Returns false when disconnected or the channel is full.
func (w *WSClient) sendSync(event string, data json.RawMessage, timeout time.Duration) bool {
	if !w.connected.Load() {
		return false
	}
	if timeout <= 0 {
		timeout = 2 * time.Second
	}
	done := make(chan struct{})
	msg := wsMessage{
		Event:     event,
		Data:      data,
		Timestamp: time.Now().Unix(),
		done:      done,
	}
	w.writeMu.RLock()
	ch := w.writeCh
	w.writeMu.RUnlock()
	if ch == nil {
		return false
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case ch <- msg:
	case <-timer.C:
		nlog.Core().Warn("ws write channel full, dropping sync message", "event", event)
		return false
	}
	select {
	case <-done:
		return true
	case <-time.After(timeout):
		nlog.Core().Warn("ws sync send timed out", "event", event)
		return false
	}
}
