package panel

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

// Give the context owner a cancellation signal immediately, but delay
// delivery to the child until cleanup. The fixture controls scheduling,
// not the contents of the successful WebSocket exchange.
type wsDelayedOwner struct {
	context.Context
	deliver <-chan struct{}
}

func (c wsDelayedOwner) Value(key any) any {
	return context.WithoutCancel(c.Context).Value(key)
}

func (c wsDelayedOwner) AfterFunc(f func()) func() bool {
	return context.AfterFunc(c.Context, func() {
		<-c.deliver
		f()
	})
}

func TestWSClient_SetupRejectsCanceledOwnerBeforePropagation(t *testing.T) {
	peers := make(chan *websocket.Conn, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upgrader := websocket.Upgrader{}
		if peer, err := upgrader.Upgrade(w, r, nil); err == nil {
			peers <- peer
		}
	}))
	defer server.Close()
	parent, cancel := context.WithCancel(t.Context())
	deliver := make(chan struct{})
	defer close(deliver)
	defer cancel()
	owner := wsDelayedOwner{Context: parent, deliver: deliver}
	var connected atomic.Bool
	ws := NewWSClient("ws"+strings.TrimPrefix(server.URL, "http"), "fixture", 0,
		WSClientConfig{MachineID: 1, HandshakeTimeout: 10 * time.Second}, nil,
		func(s WSStatusChange) {
			if s.Connected {
				connected.Store(true)
			}
		}, nil)
	done := make(chan error, 1)
	go func() { done <- ws.connect(owner) }()
	peer := awaitWS(t, peers, "ordinary WebSocket upgrade")
	defer peer.Close()
	deadline := time.Now().Add(2 * time.Second)
	if err := peer.SetReadDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	pong := make(chan struct{})
	peer.SetPongHandler(func(string) error { close(pong); return nil })
	peerDone := make(chan struct{})
	go func() {
		defer close(peerDone)
		_, _, _ = peer.ReadMessage()
	}()
	defer func() {
		_ = peer.Close()
		awaitWS(t, peerDone, "fixture reader to exit")
	}()
	if err := peer.WriteControl(websocket.PingMessage, nil, deadline); err != nil {
		t.Fatal(err)
	}
	awaitWS(t, pong, "client to wait for the application reply")

	cancel()
	if !errors.Is(owner.Err(), context.Canceled) {
		t.Fatal("fixture did not cancel the owner")
	}
	if err := peer.SetWriteDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if err := peer.WriteJSON(wsMessage{Event: "auth.success"}); err != nil {
		t.Fatal(err)
	}
	if err := awaitWS(t, done, "canceled setup to return"); !errors.Is(err, context.Canceled) || connected.Load() || ws.IsConnected() {
		t.Fatalf("canceled setup: err=%v, published connected=%t, connected=%t; want context.Canceled and no publication", err, connected.Load(), ws.IsConnected())
	}
}
