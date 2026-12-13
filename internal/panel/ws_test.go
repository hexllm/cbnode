package panel

import (
	"bufio"
	"context"
	"crypto/sha1"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

// handleMessage is a test-only shortcut for a synchronous session message.
func (w *WSClient) handleMessage(msg wsMessage) {
	w.handleSessionMessage(msg, time.Time{}, nil)
}

// fakeWSServer simulates a minimal Workerman-style WS server for testing.
// It authenticates via token/machine_id query params, sends auth.success, then
// delivers the provided events and handles pongs until the client disconnects.
func fakeWSServer(t *testing.T, events []wsMessage) *httptest.Server {
	t.Helper()
	upgrader := websocket.Upgrader{CheckOrigin: func(r *http.Request) bool { return true }}

	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Validate query params
		q := r.URL.Query()
		if q.Get("token") == "" || q.Get("machine_id") == "" || q.Has("node_id") {
			http.Error(w, "missing auth params", http.StatusUnauthorized)
			return
		}

		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			t.Logf("upgrade error: %v", err)
			return
		}
		defer conn.Close()

		// Send auth.success
		if err := conn.WriteJSON(wsMessage{Event: "auth.success"}); err != nil {
			return
		}

		// Send test events
		for _, evt := range events {
			time.Sleep(50 * time.Millisecond)
			if err := conn.WriteJSON(evt); err != nil {
				return
			}
		}

		// Handle pongs/messages until connection closes
		for {
			var msg wsMessage
			if err := conn.ReadJSON(&msg); err != nil {
				return
			}
			if msg.Event == "pong" {
				// Client pong — acknowledged
			}
		}
	}))
}

func TestWSClient_ConnectAndReceiveDataEvents(t *testing.T) {
	configPayload := syncConfigPayload{
		Config:    NodeConfig{Protocol: "trojan", ServerPort: 443},
		Timestamp: 1234,
	}
	usersPayload := syncUsersPayload{
		Users:     []User{{ID: 1, UUID: "abc", SpeedLimit: 100, DeviceLimit: 3}},
		Timestamp: 1235,
	}

	configData, _ := json.Marshal(configPayload)
	usersData, _ := json.Marshal(usersPayload)

	events := []wsMessage{
		{Event: WSEventSyncConfig, Data: configData},
		{Event: WSEventSyncUsers, Data: usersData},
	}
	server := fakeWSServer(t, events)
	defer server.Close()

	host := strings.TrimPrefix(server.URL, "http://")

	var mu sync.Mutex
	var received []WSEvent

	ws := NewWSClient("ws://"+host, "test-token", WSClientConfig{MachineID: 7}, func(event WSEvent) {
		mu.Lock()
		received = append(received, event)
		mu.Unlock()
	}, nil)

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	go ws.Run(ctx)

	// Wait for events
	deadline := time.After(1500 * time.Millisecond)
	for {
		mu.Lock()
		n := len(received)
		mu.Unlock()
		if n >= 2 {
			break
		}
		select {
		case <-deadline:
			t.Fatalf("timed out waiting for events, got %d", n)
		case <-time.After(50 * time.Millisecond):
		}
	}

	mu.Lock()
	defer mu.Unlock()

	if len(received) != 2 {
		t.Fatalf("expected 2 events, got %d", len(received))
	}

	// Verify config event
	if received[0].Type != WSEventSyncConfig {
		t.Errorf("event[0].Type = %q, want %q", received[0].Type, WSEventSyncConfig)
	}
	if received[0].Config == nil {
		t.Fatal("event[0].Config is nil")
	}
	if received[0].Config.Protocol != "trojan" {
		t.Errorf("config.Protocol = %q, want %q", received[0].Config.Protocol, "trojan")
	}
	if received[0].Config.ServerPort != 443 {
		t.Errorf("config.ServerPort = %d, want 443", received[0].Config.ServerPort)
	}

	// Verify users event
	if received[1].Type != WSEventSyncUsers {
		t.Errorf("event[1].Type = %q, want %q", received[1].Type, WSEventSyncUsers)
	}
	if len(received[1].Users) != 1 {
		t.Fatalf("expected 1 user, got %d", len(received[1].Users))
	}
	if received[1].Users[0].UUID != "abc" {
		t.Errorf("user.UUID = %q, want %q", received[1].Users[0].UUID, "abc")
	}

	if !ws.IsConnected() {
		t.Error("expected IsConnected() = true while server is running")
	}
}

func TestWSClient_ReconnectOnDisconnect(t *testing.T) {
	upgrader := websocket.Upgrader{CheckOrigin: func(r *http.Request) bool { return true }}

	var mu sync.Mutex
	connectCount := 0

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}

		mu.Lock()
		connectCount++
		count := connectCount
		mu.Unlock()

		// Send auth.success
		conn.WriteJSON(wsMessage{Event: "auth.success"})

		// Close immediately on first connection to trigger reconnect
		if count == 1 {
			conn.Close()
			return
		}

		// Keep second connection alive
		for {
			var msg wsMessage
			if err := conn.ReadJSON(&msg); err != nil {
				return
			}
		}
	}))
	defer server.Close()

	host := strings.TrimPrefix(server.URL, "http://")
	ws := NewWSClient("ws://"+host, "reconnect-token", WSClientConfig{MachineID: 7}, func(WSEvent) {}, nil)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	go ws.Run(ctx)

	// Wait for reconnection
	deadline := time.After(4 * time.Second)
	for {
		mu.Lock()
		n := connectCount
		mu.Unlock()
		if n >= 2 {
			break
		}
		select {
		case <-deadline:
			mu.Lock()
			t.Fatalf("expected at least 2 connections, got %d", connectCount)
			mu.Unlock()
		case <-time.After(100 * time.Millisecond):
		}
	}

	if !ws.IsConnected() {
		t.Error("expected IsConnected() = true after reconnect")
	}
}

func TestWSClient_FallbackWhenNoServer(t *testing.T) {
	ws := NewWSClient("ws://127.0.0.1:19999", "fallback-token", WSClientConfig{MachineID: 7}, func(WSEvent) {}, nil)

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	go ws.Run(ctx)

	time.Sleep(500 * time.Millisecond)
	if ws.IsConnected() {
		t.Error("expected IsConnected() = false when no server")
	}
}

func TestWSClient_SyncUsersEmptyList(t *testing.T) {
	var received []WSEvent
	w := &WSClient{onEvent: func(e WSEvent) { received = append(received, e) }}

	// Explicit empty array must be delivered as a non-nil empty slice.
	emptyData, _ := json.Marshal(syncUsersPayload{Users: []User{}, NodeID: 5})
	w.handleMessage(wsMessage{Event: WSEventSyncUsers, Data: emptyData})
	if len(received) != 1 {
		t.Fatalf("expected empty users event to be delivered, got %d events", len(received))
	}
	if received[0].Users == nil {
		t.Fatal("expected non-nil empty user slice")
	}
	if len(received[0].Users) != 0 || received[0].NodeID != 5 {
		t.Fatalf("unexpected event: %+v", received[0])
	}

	// Missing "users" key must still be dropped.
	w.handleMessage(wsMessage{Event: WSEventSyncUsers, Data: []byte(`{"node_id":5})`)})
	if len(received) != 1 {
		t.Fatalf("payload without users field must be ignored, got %d events", len(received))
	}

	// JSON null must never be treated as "clear all users".
	w.handleMessage(wsMessage{Event: WSEventSyncUsers, Data: []byte(`{"users":null,"node_id":5}`)})
	if len(received) != 1 {
		t.Fatalf("payload with null users must be ignored, got %d events", len(received))
	}

	// Non-empty list keeps working.
	data, _ := json.Marshal(syncUsersPayload{Users: []User{{ID: 1, UUID: "abc"}}})
	w.handleMessage(wsMessage{Event: WSEventSyncUsers, Data: data})
	if len(received) != 2 || len(received[1].Users) != 1 {
		t.Fatalf("expected non-empty users event, got %+v", received)
	}
}

func TestWSClient_SyncDevicesSnapshotPresence(t *testing.T) {
	var received []WSEvent
	w := &WSClient{onEvent: func(e WSEvent) { received = append(received, e) }}
	receivedAt := time.Now().Add(-59 * time.Second)
	sessionDone := make(chan struct{})

	for _, data := range []string{
		`{"users":{"7":["192.0.2.7","2001:db8::7"]},"node_id":42,"timestamp":1}`,
		`{"users":{},"node_id":42}`,
		`{"users":[],"node_id":42}`,
		`{"node_id":42}`,
		`{"users":null,"node_id":42}`,
		`{"users":["not-a-device-map"],"node_id":42}`,
		`{"users":"not-a-device-map","node_id":42}`,
		`{"users":{"7":{"not":"an IP list"}},"node_id":42}`,
	} {
		w.handleSessionMessage(wsMessage{Event: WSEventSyncDevices, Data: []byte(data)}, receivedAt, sessionDone)
	}

	if len(received) != 5 {
		t.Fatalf("expected 5 valid device events, got %d: %+v", len(received), received)
	}

	for i, event := range received {
		if event.Type != WSEventSyncDevices {
			t.Errorf("event[%d].Type = %q, want %q", i, event.Type, WSEventSyncDevices)
		}
		if event.NodeID != 42 {
			t.Errorf("event[%d].NodeID = %d, want logical node ID 42", i, event.NodeID)
		}
		if event.DeviceReceivedAt != receivedAt || event.DeviceSessionDone != sessionDone {
			t.Errorf("event[%d] did not retain the original receipt time and session signal", i)
		}
	}

	wantDevices := []map[int][]string{
		{7: {"192.0.2.7", "2001:db8::7"}},
		{},
		{},
		nil,
		nil,
	}
	for i, want := range wantDevices {
		got := received[i].DeviceUsers
		if want == nil {
			if got != nil {
				t.Errorf("event[%d].DeviceUsers = %v, want nil to preserve the current snapshot", i, got)
			}
			continue
		}
		if got == nil || len(got) != len(want) {
			t.Errorf("event[%d].DeviceUsers = %v, want %v", i, got, want)
			continue
		}
		for userID, wantIPs := range want {
			gotIPs, ok := got[userID]
			if !ok || len(gotIPs) != len(wantIPs) {
				t.Errorf("event[%d].DeviceUsers[%d] = %v, want %v", i, userID, gotIPs, wantIPs)
				continue
			}
			for j, wantIP := range wantIPs {
				if gotIPs[j] != wantIP {
					t.Errorf("event[%d].DeviceUsers[%d][%d] = %q, want %q", i, userID, j, gotIPs[j], wantIP)
				}
			}
		}
	}
}

type dataAndEOFReader struct {
	data []byte
}

func (r *dataAndEOFReader) Read(p []byte) (int, error) {
	if len(r.data) == 0 {
		return 0, io.EOF
	}
	n := copy(p, r.data)
	r.data = r.data[n:]
	return n, io.EOF
}

type fixedErrorReader struct {
	err error
}

func (r fixedErrorReader) Read([]byte) (int, error) { return 0, r.err }

type readRequestRecorder struct {
	reader    io.Reader
	maxLength int
}

func (r *readRequestRecorder) Read(p []byte) (int, error) {
	if len(p) > r.maxLength {
		r.maxLength = len(p)
	}
	return r.reader.Read(p)
}

func TestWSReadCompletion(t *testing.T) {
	const readBufferSize = 4096 // Gorilla's default read buffer size.
	const readLimit = readBufferSize - 1
	content := strings.Repeat("synthetic message ", 3*readBufferSize)
	reader := &readRequestRecorder{reader: strings.NewReader(content)}
	got, err := readCompleteMessage(reader)
	if err != nil || string(got) != content {
		t.Fatalf("message larger than read buffer = (%d bytes, %v), want (%d bytes, nil)", len(got), err, len(content))
	}
	if reader.maxLength == 0 || reader.maxLength > readLimit {
		t.Fatalf("largest read request = %d, want 1..%d", reader.maxLength, readLimit)
	}

	const finalContent = "complete final bytes"
	finalReader := &readRequestRecorder{reader: bufio.NewReaderSize(
		&dataAndEOFReader{data: []byte(finalContent)}, readBufferSize,
	)}
	got, err = readCompleteMessage(finalReader)
	if err != nil || string(got) != finalContent {
		t.Fatalf("message whose final bytes arrive with EOF = (%q, %v), want (%q, nil)", got, err, finalContent)
	}
	if finalReader.maxLength > readLimit {
		t.Fatalf("largest buffered read request = %d, want at most %d", finalReader.maxLength, readLimit)
	}

	readErr := errors.New("synthetic reader failure")
	_, err = readCompleteMessage(fixedErrorReader{err: readErr})
	if !errors.Is(err, readErr) {
		t.Fatalf("reader error = %v, want propagated %v", err, readErr)
	}
}

func TestWSClient_UserDeltaEvent(t *testing.T) {
	deltaPayload := syncUserDeltaPayload{
		Action:    "add",
		Users:     []User{{ID: 42, UUID: "delta-uuid"}},
		Timestamp: 1236,
	}
	deltaData, _ := json.Marshal(deltaPayload)

	events := []wsMessage{
		{Event: WSEventSyncUserDelta, Data: deltaData},
	}
	server := fakeWSServer(t, events)
	defer server.Close()

	host := strings.TrimPrefix(server.URL, "http://")

	var mu sync.Mutex
	var received []WSEvent

	ws := NewWSClient("ws://"+host, "delta-token", WSClientConfig{MachineID: 7}, func(event WSEvent) {
		mu.Lock()
		received = append(received, event)
		mu.Unlock()
	}, nil)

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	go ws.Run(ctx)

	deadline := time.After(1500 * time.Millisecond)
	for {
		mu.Lock()
		n := len(received)
		mu.Unlock()
		if n >= 1 {
			break
		}
		select {
		case <-deadline:
			t.Fatal("timed out waiting for delta event")
		case <-time.After(50 * time.Millisecond):
		}
	}

	mu.Lock()
	defer mu.Unlock()

	if received[0].Type != WSEventSyncUserDelta {
		t.Errorf("event.Type = %q, want %q", received[0].Type, WSEventSyncUserDelta)
	}
	if received[0].DeltaAction != "add" {
		t.Errorf("event.DeltaAction = %q, want %q", received[0].DeltaAction, "add")
	}
	if len(received[0].DeltaUsers) != 1 || received[0].DeltaUsers[0].ID != 42 {
		t.Errorf("unexpected DeltaUsers: %+v", received[0].DeltaUsers)
	}
}

// --- Remote agent operations (agent.op / legacy agent.upgrade / agent.ack) ---

// TestWSClient_AgentOpsParsing verifies the panel → machine contract:
// agent.op carries {"request_id","action","params"}; the legacy agent.upgrade
// event ({"request_id","version"}) is mapped onto action "upgrade". The removed
// agent.restart event and malformed payloads are dropped.
func TestWSClient_AgentOpsParsing(t *testing.T) {
	var received []WSEvent
	w := &WSClient{onEvent: func(e WSEvent) { received = append(received, e) }}

	w.handleMessage(wsMessage{Event: WSEventAgentOp, Data: []byte(`{"request_id":"r-1","action":"sysinfo","params":{}}`)})
	w.handleMessage(wsMessage{Event: WSEventAgentOp, Data: []byte(`{"request_id":"p-1","action":"probe","params":{"target":"example.com:443"}}`)})
	w.handleMessage(wsMessage{Event: WSEventAgentUpgrade, Data: []byte(`{"request_id":"u-1","version":"v1.2.3"}`)})
	w.handleMessage(wsMessage{Event: WSEventAgentUpgrade, Data: []byte(`{"request_id":"u-2","version":""}`)})
	// A payload-less agent.op must still be delivered.
	w.handleMessage(wsMessage{Event: WSEventAgentOp})
	// The removed agent.restart event must be dropped (unknown event).
	w.handleMessage(wsMessage{Event: "agent.restart", Data: []byte(`{"request_id":"x-1"}`)})
	// Malformed JSON must be dropped, never delivered half-decoded.
	w.handleMessage(wsMessage{Event: WSEventAgentOp, Data: []byte(`{"request_id":`)})

	if len(received) != 5 {
		t.Fatalf("expected 5 agent events, got %d: %+v", len(received), received)
	}
	if received[0].Type != WSEventAgentOp || received[0].AgentRequestID != "r-1" || received[0].AgentAction != "sysinfo" {
		t.Errorf("sysinfo event = %+v", received[0])
	}
	if received[1].AgentAction != "probe" || received[1].AgentParams["target"] != "example.com:443" {
		t.Errorf("probe event = %+v", received[1])
	}
	if received[2].Type != WSEventAgentUpgrade || received[2].AgentAction != "upgrade" || received[2].AgentParams["version"] != "v1.2.3" {
		t.Errorf("legacy upgrade event = %+v", received[2])
	}
	if received[3].AgentAction != "upgrade" || len(received[3].AgentParams) != 0 {
		t.Errorf("legacy latest-upgrade event = %+v", received[3])
	}
	if received[4].Type != WSEventAgentOp || received[4].AgentRequestID != "" {
		t.Errorf("payload-less agent.op event = %+v", received[4])
	}
}

// TestWSClient_AgentAckEncodingAndSend verifies the machine → panel contract:
// agent.ack is encoded with exactly the ten receipt fields and is actually
// flushed to the socket before SendAgentAck returns (sync send used right
// before an interrupting operation exits).
func TestWSClient_AgentAckEncodingAndSend(t *testing.T) {
	upgrader := websocket.Upgrader{CheckOrigin: func(r *http.Request) bool { return true }}

	var mu sync.Mutex
	var rawFrames [][]byte
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer conn.Close()
		if err := conn.WriteJSON(wsMessage{Event: "auth.success"}); err != nil {
			return
		}
		for {
			_, data, err := conn.ReadMessage()
			if err != nil {
				return
			}
			mu.Lock()
			rawFrames = append(rawFrames, data)
			mu.Unlock()
		}
	}))
	defer server.Close()

	host := strings.TrimPrefix(server.URL, "http://")
	ws := NewWSClient("ws://"+host, "ack-token", WSClientConfig{MachineID: 7}, func(WSEvent) {}, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	go ws.Run(ctx)

	deadline := time.Now().Add(2 * time.Second)
	for !ws.IsConnected() {
		if time.Now().After(deadline) {
			t.Fatal("timed out waiting for ws connection")
		}
		time.Sleep(10 * time.Millisecond)
	}

	ack := AgentAck{
		RequestID:      "req-9",
		Action:         "upgrade",
		Status:         "succeeded",
		Message:        "upgraded; restarting",
		Output:         "line1\nline2",
		ExitCode:       0,
		DurationMS:     123,
		RebootRequired: false,
		CurrentVersion: "v1.0.0",
		TargetVersion:  "v1.1.0",
	}
	if !ws.SendAgentAck(ack, 2*time.Second) {
		t.Fatal("SendAgentAck must report a successful socket flush")
	}

	// The frame is on the socket once SendAgentAck returns; give the server
	// goroutine a moment to record it.
	var frame map[string]any
	deadline = time.Now().Add(2 * time.Second)
	for {
		mu.Lock()
		for _, raw := range rawFrames {
			var f map[string]any
			if err := json.Unmarshal(raw, &f); err != nil {
				continue
			}
			if f["event"] == WSEventAgentAck {
				frame = f
			}
		}
		mu.Unlock()
		if frame != nil || time.Now().After(deadline) {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if frame == nil {
		t.Fatal("server never received an agent.ack frame")
	}

	// Envelope must carry only event/data/timestamp (the internal done channel
	// must never leak into the JSON).
	for key := range frame {
		switch key {
		case "event", "data", "timestamp":
		default:
			t.Errorf("unexpected envelope key %q in agent.ack frame", key)
		}
	}

	data, ok := frame["data"].(map[string]any)
	if !ok {
		t.Fatalf("agent.ack data is not an object: %v", frame["data"])
	}
	want := map[string]any{
		"request_id":      "req-9",
		"action":          "upgrade",
		"status":          "succeeded",
		"message":         "upgraded; restarting",
		"output":          "line1\nline2",
		"exit_code":       float64(0),
		"duration_ms":     float64(123),
		"reboot_required": false,
		"current_version": "v1.0.0",
		"target_version":  "v1.1.0",
	}
	if len(data) != len(want) {
		t.Errorf("agent.ack data has %d fields, want %d: %v", len(data), len(want), data)
	}
	for key, wantVal := range want {
		if got, ok := data[key]; !ok {
			t.Errorf("agent.ack missing field %q", key)
		} else if got != wantVal {
			t.Errorf("agent.ack %s = %v, want %v", key, got, wantVal)
		}
	}
}

// TestWSClient_AgentAckDisconnected ensures a sync ack never blocks or reports
// success while the client has no live connection.
func TestWSClient_AgentAckDisconnected(t *testing.T) {
	ws := NewWSClient("ws://127.0.0.1:19999", "offline-token", WSClientConfig{MachineID: 7}, func(WSEvent) {}, nil)
	if ws.SendAgentAck(AgentAck{RequestID: "req-x", Action: "reboot", Status: "accepted"}, 100*time.Millisecond) {
		t.Fatal("SendAgentAck must return false while disconnected")
	}
}

func awaitWS[T any](t *testing.T, ch <-chan T, what string) T {
	t.Helper()
	select {
	case v := <-ch:
		return v
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out waiting for %s", what)
		var zero T
		return zero
	}
}

func TestWSClient_RejectsUnsolicitedExtensions(t *testing.T) {
	const extensionHeader = "Sec-WebSocket-Extensions"
	const acceptGUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
	const authReply = `{"event":"auth.success","data":{"token":"fixture-auth-reply"}}`
	for _, tt := range []struct {
		name      string
		extension string
	}{
		{"permessage-deflate", "permessage-deflate; server_no_context_takeover; client_no_context_takeover"},
		{"unknown", "fixture-extension; token=fixture-extension-value"},
		{"empty", ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			peerResult := make(chan error, 1)
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if len(r.Header.Values(extensionHeader)) != 0 {
					peerResult <- errors.New("client sent an extension offer")
					return
				}
				conn, rw, err := http.NewResponseController(w).Hijack()
				if err != nil {
					peerResult <- errors.New("could not hijack the loopback upgrade")
					return
				}
				defer conn.Close()
				if err := conn.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
					peerResult <- errors.New("could not set the fixture socket deadline")
					return
				}
				challenge := sha1.Sum([]byte(r.Header.Get("Sec-WebSocket-Key") + acceptGUID))
				accept := base64.StdEncoding.EncodeToString(challenge[:])
				// A ping before auth.success detects any read of WebSocket frames.
				frames := append([]byte{0x89, 0, 0x81, byte(len(authReply))}, authReply...)
				if _, err := fmt.Fprintf(rw, "HTTP/1.1 101 Switching Protocols\r\n"+
					"Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: %s\r\n"+
					"%s: %s\r\n\r\n%s", accept, extensionHeader, tt.extension, frames); err != nil {
					peerResult <- errors.New("could not buffer the loopback reply")
					return
				}
				if err := rw.Flush(); err != nil {
					peerResult <- errors.New("could not send the loopback reply")
					return
				}
				n, err := io.Copy(io.Discard, rw)
				switch {
				case n != 0:
					peerResult <- fmt.Errorf("client sent %d bytes before disconnect, want none", n)
				case err != nil && !errors.Is(err, syscall.ECONNRESET):
					peerResult <- errors.New("peer did not observe the setup transport close")
				default:
					peerResult <- nil
				}
			}))
			defer server.Close()

			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			var statuses []WSStatusChange
			ws := NewWSClient("ws"+strings.TrimPrefix(server.URL, "http"), "fixture-machine-token",
				WSClientConfig{MachineID: 7}, nil, func(s WSStatusChange) {
					statuses = append(statuses, s)
					if s.Connected {
						cancel() // Release the session promptly if the regression occurs.
					}
				})
			err := ws.connect(ctx)
			for _, status := range statuses {
				if status.Connected {
					t.Fatal("client accepted an unsolicited extension and published Connected=true")
				}
			}
			if len(statuses) != 0 || ws.IsConnected() || ws.writeCh != nil {
				t.Error("extension rejection must leave setup unpublished")
			}
			// Require a fixed error that omits the accept key, extension value,
			// auth reply and machine token.
			if err == nil || err.Error() != "unexpected WebSocket extensions in upgrade response" {
				t.Error("connect did not return the fixed extension rejection error")
			}
			if err := awaitWS(t, peerResult, "the peer to observe setup transport closure"); err != nil {
				t.Error(err)
			}
		})
	}
}

func TestWSClient_ConnectSetupWaitHonorsBudget(t *testing.T) {
	const short = time.Second
	const long = 10 * time.Second
	for _, tt := range []struct {
		name          string
		upgrade       bool
		upgradeDelay  time.Duration
		setupTimeout  time.Duration
		parentTimeout time.Duration
		want          error
	}{
		{"upgrade/cancel", false, 0, long, 0, context.Canceled},
		{"upgrade/parent-deadline", false, 0, long, short, context.DeadlineExceeded},
		{"first-reply/cancel", true, 0, long, 0, context.Canceled},
		{"first-reply/parent-deadline", true, 0, long, short, context.DeadlineExceeded},
		{"first-reply/shared-deadline", true, short, 2 * short, 0, context.DeadlineExceeded},
	} {
		t.Run(tt.name, func(t *testing.T) {
			waiting := make(chan net.Conn, 1)
			peerRead := make(chan error, 1)
			upgrader := websocket.Upgrader{}
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if !tt.upgrade {
					conn, rw, err := http.NewResponseController(w).Hijack()
					if err != nil {
						peerRead <- err
						return
					}
					defer conn.Close()
					_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
					waiting <- conn // HTTP request arrived. Hold the 101 response.
					_, err = rw.ReadByte()
					peerRead <- err
					return
				}

				if tt.upgradeDelay > 0 {
					time.Sleep(tt.upgradeDelay)
				}
				conn, err := upgrader.Upgrade(w, r, nil)
				if err != nil {
					peerRead <- err
					return
				}
				defer conn.Close()
				_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
				// A normal pong confirms the client is already reading frames.
				// Never send the first application reply in these cases.
				conn.SetPongHandler(func(data string) error {
					if data == "setup" {
						waiting <- conn.UnderlyingConn()
					}
					return nil
				})
				writeDeadline := time.Now().Add(time.Second)
				if err := conn.WriteControl(websocket.PongMessage, nil, writeDeadline); err != nil {
					peerRead <- err
					return
				}
				if err := conn.WriteControl(websocket.PingMessage, []byte("setup"), writeDeadline); err != nil {
					peerRead <- err
					return
				}
				_, _, err = conn.ReadMessage()
				peerRead <- err
			}))
			defer server.Close()

			var ctx context.Context
			var cancel context.CancelFunc
			if tt.parentTimeout > 0 {
				ctx, cancel = context.WithTimeout(t.Context(), tt.parentTimeout)
			} else {
				ctx, cancel = context.WithCancel(t.Context())
			}
			defer cancel()
			published := false
			ws := NewWSClient("ws"+strings.TrimPrefix(server.URL, "http"), "test-token",
				WSClientConfig{MachineID: 7, HandshakeTimeout: tt.setupTimeout}, nil,
				func(s WSStatusChange) { published = published || s.Connected })
			done := make(chan error, 1)
			started := time.Now()
			go func() { done <- ws.connect(ctx) }()

			peer := awaitWS(t, waiting, "the client to reach the setup wait")
			defer peer.Close()
			if tt.want == context.Canceled {
				cancel()
			}
			if err := awaitWS(t, done, "connect to exit during setup"); !errors.Is(err, tt.want) {
				t.Errorf("connect returned %v, want %v", err, tt.want)
			}
			// Allow scheduling slack, but catch a full new budget after 101.
			if tt.upgradeDelay > 0 {
				if elapsed := time.Since(started); elapsed >= tt.setupTimeout+tt.upgradeDelay/2 {
					t.Errorf("connect waited %s from dial, want one %s budget", elapsed, tt.setupTimeout)
				}
			}
			if published || ws.IsConnected() || ws.writeCh != nil {
				t.Error("an interrupted setup published a session")
			}
			var netErr net.Error
			if err := awaitWS(t, peerRead, "the peer to observe disconnect"); err == nil ||
				(errors.As(err, &netErr) && netErr.Timeout()) {
				t.Errorf("peer read returned %v, want a closed connection", err)
			}
		})
	}
}

func TestWSClient_SessionOutlivesSetupBudget(t *testing.T) {
	const budget = time.Second
	peers := make(chan *websocket.Conn)
	upgrader := websocket.Upgrader{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		select {
		case peers <- conn:
		case <-t.Context().Done():
			conn.Close()
		}
	}))
	t.Cleanup(server.Close)

	connected := make(chan struct{})
	events := make(chan WSEvent, 1)
	ws := NewWSClient("ws"+strings.TrimPrefix(server.URL, "http"), "test-token",
		WSClientConfig{MachineID: 7, HandshakeTimeout: budget}, func(e WSEvent) { events <- e },
		func(s WSStatusChange) {
			if s.Connected {
				close(connected)
			}
		})
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- ws.connect(ctx) }()

	peer := awaitWS(t, peers, "the loopback upgrade")
	defer peer.Close()
	peer.SetWriteDeadline(time.Now().Add(time.Second))
	if err := peer.WriteJSON(wsMessage{Event: "auth.success"}); err != nil {
		t.Fatal(err)
	}
	awaitWS(t, connected, "the authenticated session")

	// Wait past the original setup deadline, then exercise reads and writes.
	timer := time.NewTimer(budget)
	defer timer.Stop()
	select {
	case err := <-done:
		t.Fatalf("authenticated session exited during handoff: %v", err)
	case <-timer.C:
	}
	peer.SetWriteDeadline(time.Now().Add(time.Second))
	sentAt := time.Now()
	if err := peer.WriteJSON(wsMessage{
		Event: WSEventSyncDevices,
		Data:  []byte(`{"users":{"7":["198.51.100.7"]},"node_id":42,"timestamp":1}`),
	}); err != nil {
		t.Fatal(err)
	}
	e := awaitWS(t, events, "a device event after the setup deadline")
	if e.Type != WSEventSyncDevices || e.NodeID != 42 {
		t.Fatalf("unexpected device event: %+v", e)
	}
	if e.DeviceReceivedAt.Before(sentAt) || e.DeviceReceivedAt.After(time.Now()) || e.DeviceSessionDone == nil {
		t.Fatal("device read did not carry its local receipt time and session signal")
	}
	select {
	case <-e.DeviceSessionDone:
		t.Fatal("setup completion expired the authenticated session's device view")
	default:
	}
	if !ws.SendAgentAck(AgentAck{RequestID: "test-request"}, time.Second) {
		t.Fatal("session could not flush an ACK after the setup deadline")
	}
	peer.SetReadDeadline(time.Now().Add(time.Second))
	var ack wsMessage
	if err := peer.ReadJSON(&ack); err != nil || ack.Event != WSEventAgentAck {
		t.Fatalf("peer read event %q (%v), want %q", ack.Event, err, WSEventAgentAck)
	}
	cancel()
	if err := awaitWS(t, done, "the authenticated session to exit on cancel"); err != nil || ws.IsConnected() {
		t.Fatalf("session did not shut down cleanly: %v", err)
	}
	select {
	case <-e.DeviceSessionDone:
	default:
		t.Error("exiting the authenticated session must invalidate its device view")
	}
}

func TestWSClient_DeviceSnapshotWaitsForFinalContinuation(t *testing.T) {
	for _, tc := range []struct {
		name        string
		messageType int
	}{
		{"text", websocket.TextMessage},
		{"binary", websocket.BinaryMessage},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const envelope = `{"event":"sync.devices","data":{"node_id":42,"timestamp":1,"users":{"7":["198.51.100.7"]}}}`
			upgrader := websocket.Upgrader{WriteBufferSize: len(envelope)}
			peers := make(chan *websocket.Conn)
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				peer, err := upgrader.Upgrade(w, r, nil)
				if err != nil {
					t.Error(err)
					return
				}
				select {
				case peers <- peer:
				case <-t.Context().Done():
					peer.Close()
				}
			}))
			t.Cleanup(server.Close)

			events := make(chan WSEvent, 2)
			statuses := make(chan WSStatusChange, 2)
			ws := NewWSClient("ws"+strings.TrimPrefix(server.URL, "http"), "fixture",
				WSClientConfig{MachineID: 7}, func(e WSEvent) { events <- e },
				func(s WSStatusChange) { statuses <- s })
			done := make(chan error, 1)
			go func() { done <- ws.connect(t.Context()) }()
			peer := awaitWS(t, peers, "the loopback upgrade")
			defer peer.Close()
			deadline := time.Now().Add(5 * time.Second)
			peer.SetReadDeadline(deadline)
			peer.SetWriteDeadline(deadline)
			if err := peer.WriteJSON(wsMessage{Event: "auth.success"}); err != nil {
				t.Fatal(err)
			}
			if !awaitWS(t, statuses, "the authenticated session").Connected {
				t.Fatal("expected a connected session")
			}

			// A write one byte over the buffer sends the entire JSON value in
			// a non-final frame. The trailing space stays in the writer until Close.
			writer, err := peer.NextWriter(tc.messageType)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := writer.Write([]byte(envelope + " ")); err != nil {
				t.Fatal(err)
			}
			// A pong proves the reader passed the first frame while the final
			// continuation was still withheld.
			pong := make(chan struct{})
			peer.SetPongHandler(func(string) error { close(pong); return nil })
			peerDone := make(chan struct{})
			go func() {
				defer close(peerDone)
				_, _, _ = peer.ReadMessage()
			}()
			defer func() {
				peer.Close()
				awaitWS(t, peerDone, "the fixture reader to exit")
			}()
			if err := peer.WriteControl(websocket.PingMessage, nil, deadline); err != nil {
				t.Fatal(err)
			}
			awaitWS(t, pong, "a pong before the final continuation")

			var event WSEvent
			select {
			case event = <-events:
				t.Error("device event delivered before the final continuation")
			default:
			}
			// The reader can finish before Close returns, so sample the lower
			// bound just before releasing the final continuation to the socket.
			finalSentAt := time.Now()
			if err := writer.Close(); err != nil {
				t.Fatal(err)
			}
			if event.Type == "" {
				event = awaitWS(t, events, "the completed device message")
			}
			if ips := event.DeviceUsers[7]; event.Type != WSEventSyncDevices || event.NodeID != 42 || len(ips) != 1 || ips[0] != "198.51.100.7" {
				t.Fatalf("unexpected device event: %+v", event)
			}
			if event.DeviceReceivedAt.Before(finalSentAt) || event.DeviceReceivedAt.After(time.Now()) {
				t.Errorf("receipt time %v does not follow the final continuation sent at %v", event.DeviceReceivedAt, finalSentAt)
			}
			if event.DeviceSessionDone == nil {
				t.Fatal("device event is missing its session signal")
			}
			select {
			case <-event.DeviceSessionDone:
				t.Fatal("device event has an already ended session")
			default:
			}

			if err := peer.WriteMessage(tc.messageType, []byte(`{!`)); err != nil {
				t.Fatal(err)
			}
			var syntaxErr *json.SyntaxError
			if err := awaitWS(t, done, "disconnect on invalid JSON"); !errors.As(err, &syntaxErr) {
				t.Fatalf("connect returned %v, want a JSON syntax error", err)
			}
			if awaitWS(t, statuses, "the disconnected session").Connected {
				t.Error("expected a disconnected session")
			}
			select {
			case <-event.DeviceSessionDone:
			default:
				t.Error("a failed read must end the device session")
			}
		})
	}
}

func TestWSClient_DeviceSessionEndsOnWriteFailure(t *testing.T) {
	server := fakeWSServer(t, []wsMessage{{
		Event: WSEventSyncDevices,
		Data:  []byte(`{"users":{"7":["198.51.100.7"]},"node_id":42}`),
	}})
	defer server.Close()

	pending := make(chan WSEvent, 1)
	releaseReader := make(chan struct{})
	defer close(releaseReader)
	statuses := make(chan WSStatusChange, 2)
	ws := NewWSClient("ws"+strings.TrimPrefix(server.URL, "http"), "test-token",
		WSClientConfig{MachineID: 7}, func(e WSEvent) {
			pending <- e
			<-releaseReader
		}, func(status WSStatusChange) { statuses <- status })
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- ws.connect(ctx) }()

	if status := awaitWS(t, statuses, "the authenticated session"); !status.Connected {
		t.Fatal("expected the connected status first")
	}
	event := awaitWS(t, pending, "a device callback still in flight")
	// Force a local JSON write error while the read callback is still running.
	if !ws.SendRaw(WSEventReportDevices, json.RawMessage(`{`)) {
		t.Fatal("could not queue the test write")
	}
	if status := awaitWS(t, statuses, "the disconnect on write failure"); status.Connected {
		t.Fatal("expected the disconnected status")
	}
	select {
	case <-event.DeviceSessionDone:
	default:
		t.Error("disconnect status was published while the old device session was still live")
	}
	if err := awaitWS(t, done, "the write loop to exit"); err == nil || !strings.HasPrefix(err.Error(), "write: ") {
		t.Fatalf("connect returned %v, want a write error", err)
	}
}

// TestWSClient_CancelExitsWhenPeerIgnoresClose is the P1 regression for the
// shutdown path: a half-open peer that never answers the close handshake must
// not keep Run (and its read goroutine / TCP connection) alive after ctx
// cancellation.
func TestWSClient_CancelExitsWhenPeerIgnoresClose(t *testing.T) {
	upgrader := websocket.Upgrader{CheckOrigin: func(r *http.Request) bool { return true }}

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer conn.Close()
		if err := conn.WriteJSON(wsMessage{Event: "auth.success"}); err != nil {
			return
		}
		// Half-open peer: stop reading entirely and never reply to the
		// client's close frame. Keep the TCP connection open until the
		// client side closes it (request ctx is then cancelled).
		<-r.Context().Done()
	}))
	defer server.Close()

	host := strings.TrimPrefix(server.URL, "http://")
	ws := NewWSClient("ws://"+host, "halfopen-token", WSClientConfig{MachineID: 7}, func(WSEvent) {}, nil)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	exited := make(chan struct{})
	go func() {
		ws.Run(ctx)
		close(exited)
	}()

	deadline := time.Now().Add(2 * time.Second)
	for !ws.IsConnected() {
		if time.Now().After(deadline) {
			t.Fatal("timed out waiting for ws connection")
		}
		time.Sleep(10 * time.Millisecond)
	}

	cancel()
	select {
	case <-exited:
	case <-time.After(3 * time.Second):
		t.Fatal("Run did not exit promptly after cancel while the peer ignores the close handshake")
	}
	if ws.IsConnected() {
		t.Error("expected IsConnected() = false after exit")
	}
}

// TestWSRecvLogDataRedactsSyncConfig ensures the ws recv debug log never
// prints the raw sync.config body (cert private keys / DNS API tokens).
func TestWSRecvLogDataRedactsSyncConfig(t *testing.T) {
	secret := []byte(`{"config":{"cert_config":{"key_content":"PRIVATE-KEY"},"dns_env":{"CF_TOKEN":"SECRET-TOKEN"}}}`)
	got := wsRecvLogData(WSEventSyncConfig, secret)
	if strings.Contains(got, "PRIVATE-KEY") || strings.Contains(got, "SECRET-TOKEN") {
		t.Fatalf("sync.config payload leaked into debug log: %q", got)
	}
	if !strings.Contains(got, "bytes") {
		t.Fatalf("expected redacted size marker, got %q", got)
	}
	// Other events keep their full payload for debugging.
	if other := wsRecvLogData("machine.status", []byte(`{"cpu":1}`)); other != `{"cpu":1}` {
		t.Fatalf("non-sensitive payload must be logged verbatim, got %q", other)
	}
}

// agent.op may carry proxy passwords/PSKs in test_exit settings; device sync
// carries user/IP mappings. Neither may be written to the journal verbatim.
func TestWSRecvLogDataRedactsAgentOpsAndDevices(t *testing.T) {
	for _, event := range []string{WSEventAgentOp, WSEventAgentUpgrade, WSEventSyncDevices} {
		secret := []byte(`{"request_id":"r-1","params":{"settings":{"password":"p@ss-123","psk":"SECRET-PSK"}},"users":[{"ip":"203.0.113.9"}]}`)
		got := wsRecvLogData(event, secret)
		if strings.Contains(got, "p@ss-123") || strings.Contains(got, "SECRET-PSK") || strings.Contains(got, "203.0.113.9") {
			t.Fatalf("%s payload leaked into debug log: %q", event, got)
		}
		if !strings.Contains(got, "bytes") {
			t.Fatalf("%s: expected redacted size marker, got %q", event, got)
		}
	}
}

// User UUIDs double as snell PSKs, so sync.users / sync.user.delta bodies must
// never be written to the journal.
func TestWSRecvLogDataRedactsUserSync(t *testing.T) {
	for _, event := range []string{WSEventSyncUsers, WSEventSyncUserDelta} {
		secret := []byte(`{"users":[{"uuid":"aaaaaaaa-1111-2222-3333-444444444444"}]}`)
		got := wsRecvLogData(event, secret)
		if strings.Contains(got, "aaaaaaaa-1111") {
			t.Fatalf("%s payload leaked into debug log: %q", event, got)
		}
		if !strings.Contains(got, "bytes") {
			t.Fatalf("%s: expected redacted size marker, got %q", event, got)
		}
	}
}

func TestWSClient_MachineAuthPreservesCustomURLQuery(t *testing.T) {
	upgrader := websocket.Upgrader{CheckOrigin: func(r *http.Request) bool { return true }}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if q.Get("tenant") != "blue" || q.Get("token") != "query-token" || q.Get("machine_id") != "7" || q.Has("node_id") {
			t.Errorf("unexpected WebSocket query: %v", q)
		}
		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer conn.Close()
		if err := conn.WriteJSON(wsMessage{Event: "auth.success"}); err != nil {
			return
		}
		for {
			if _, _, err := conn.ReadMessage(); err != nil {
				return
			}
		}
	}))
	defer server.Close()

	ws := NewWSClient("ws"+strings.TrimPrefix(server.URL, "http")+"?tenant=blue&token=stale&machine_id=2&node_id=legacy", "query-token",
		WSClientConfig{MachineID: 7}, nil, nil)
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		defer close(done)
		ws.Run(ctx)
	}()
	deadline := time.Now().Add(2 * time.Second)
	for !ws.IsConnected() && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if !ws.IsConnected() {
		cancel()
		<-done
		t.Fatal("timed out waiting for machine WebSocket connection")
	}
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("WebSocket Run did not stop after cancellation")
	}
}

func TestWSClient_RejectsInvalidMachineID(t *testing.T) {
	ws := NewWSClient("ws://127.0.0.1:1", "test-token", WSClientConfig{}, nil, nil)
	if err := ws.connect(t.Context()); err == nil || err.Error() != "machine id must be positive" {
		t.Fatalf("connect error = %v, want invalid machine ID", err)
	}
}

func TestWSClient_SendRawReportsEnqueueStatus(t *testing.T) {
	w := &WSClient{}
	body := json.RawMessage(`{"node_id":7,"devices":{"1":["1.2.3.4"]}}`)
	if w.SendRaw(WSEventReportDevices, body) {
		t.Fatal("disconnected client must report enqueue failure")
	}

	w.connected.Store(true)
	w.writeCh = make(chan wsMessage, 1)
	if !w.SendRaw(WSEventReportDevices, body) {
		t.Fatal("expected successful enqueue")
	}
	msg := <-w.writeCh
	if msg.Event != WSEventReportDevices {
		t.Fatalf("queued event = %q, want %q", msg.Event, WSEventReportDevices)
	}
	if string(msg.Data) != string(body) {
		t.Fatalf("queued body = %s, want %s", msg.Data, body)
	}
	if !w.SendRaw(WSEventReportDevices, body) {
		t.Fatal("expected successful enqueue before queue-full check")
	}
	if w.SendRaw(WSEventReportDevices, body) {
		t.Fatal("full write channel must report enqueue failure")
	}
}

// A momentarily full write channel must not drop a synchronous message (e.g.
// the terminal agent.ack): sendSync waits up to its timeout for capacity.
func TestSendSyncWaitsForChannelCapacity(t *testing.T) {
	ws := NewWSClient("ws://example.invalid", "tok", WSClientConfig{MachineID: 7}, func(WSEvent) {}, nil)
	ws.connected.Store(true)
	ch := make(chan wsMessage)
	ws.writeMu.Lock()
	ws.writeCh = ch
	ws.writeMu.Unlock()

	go func() {
		time.Sleep(50 * time.Millisecond)
		msg := <-ch
		if msg.done != nil {
			close(msg.done)
		}
	}()

	if !ws.sendSync(WSEventAgentAck, json.RawMessage(`{}`), time.Second) {
		t.Fatal("sendSync must wait for write channel capacity instead of dropping")
	}
}

// Without a consumer the enqueue must still give up after the timeout.
func TestSendSyncTimesOutWhenChannelStuck(t *testing.T) {
	ws := NewWSClient("ws://example.invalid", "tok", WSClientConfig{MachineID: 7}, func(WSEvent) {}, nil)
	ws.connected.Store(true)
	ws.writeMu.Lock()
	ws.writeCh = make(chan wsMessage)
	ws.writeMu.Unlock()

	if ws.sendSync(WSEventAgentAck, json.RawMessage(`{}`), 20*time.Millisecond) {
		t.Fatal("sendSync must fail when the write channel stays full")
	}
}
