package singbox

import (
	"context"
	"io"
	"net"
	"reflect"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hexllm/cbnode/internal/model"
	"github.com/sagernet/sing/common/buf"
	singM "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// closeUserTestPacketConn is the minimal N.PacketConn needed to exercise the
// trackedPacketConn registration and CloseUser bookkeeping paths.
type closeUserTestPacketConn struct {
	closed     atomic.Bool
	closeCalls atomic.Int32
}

func (c *closeUserTestPacketConn) ReadPacket(*buf.Buffer) (singM.Socksaddr, error) {
	return singM.Socksaddr{}, io.EOF
}

func (c *closeUserTestPacketConn) WritePacket(*buf.Buffer, singM.Socksaddr) error {
	return nil
}

func (c *closeUserTestPacketConn) Close() error {
	c.closeCalls.Add(1)
	c.closed.Store(true)
	return nil
}

func (c *closeUserTestPacketConn) LocalAddr() net.Addr              { return &net.UDPAddr{} }
func (c *closeUserTestPacketConn) SetDeadline(time.Time) error      { return nil }
func (c *closeUserTestPacketConn) SetReadDeadline(time.Time) error  { return nil }
func (c *closeUserTestPacketConn) SetWriteDeadline(time.Time) error { return nil }

var _ N.PacketConn = (*closeUserTestPacketConn)(nil)

// TestConnTrackerCloseUser covers NODE-010: closing one user must close all of
// that user's live connections and leave every other user's connections
// running, with per-user alive-IP/count bookkeeping removed exactly once.
func TestConnTrackerCloseUser(t *testing.T) {
	tracker := newConnTracker(nil)
	tracker.SetUserMap(map[string]int{"uuid-a": 1, "uuid-b": 2})

	serverA, clientA := net.Pipe()
	serverB, clientB := net.Pipe()
	defer clientA.Close()
	defer clientB.Close()

	deadline := time.Now().Add(2 * time.Second)
	for _, conn := range []net.Conn{serverA, clientA, serverB, clientB} {
		if err := conn.SetDeadline(deadline); err != nil {
			t.Fatalf("SetDeadline() error = %v", err)
		}
	}

	wrappedA := tracker.RoutedConnection(context.Background(), serverA, testInboundContext("uuid-a", "192.0.2.1"), nil, nil)
	wrappedB := tracker.RoutedConnection(context.Background(), serverB, testInboundContext("uuid-b", "192.0.2.2"), nil, nil)
	if wrappedA == net.Conn(serverA) || wrappedB == net.Conn(serverB) {
		t.Fatal("expected both connections to be tracked")
	}
	if got := tracker.ActiveCount(); got != 2 {
		t.Fatalf("ActiveCount() = %d, want 2", got)
	}

	if got := tracker.CloseUser(1); got != 1 {
		t.Fatalf("CloseUser(1) = %d, want 1", got)
	}
	if _, err := clientA.Write([]byte("x")); err == nil {
		t.Fatal("removed user's connection is still writable")
	}

	// User B must keep working after user A is revoked.
	writeDone := make(chan error, 1)
	go func() {
		_, err := clientB.Write([]byte("ping"))
		writeDone <- err
	}()
	readBuf := make([]byte, 4)
	n, err := wrappedB.Read(readBuf)
	if err != nil {
		t.Fatalf("preserved user's Read() error = %v", err)
	}
	if string(readBuf[:n]) != "ping" {
		t.Fatalf("preserved user's Read() = %q, want %q", readBuf[:n], "ping")
	}
	if err := <-writeDone; err != nil {
		t.Fatalf("preserved user's Write() error = %v", err)
	}

	_, aliveIPs, connCount := tracker.GetUserTraffic()
	if connCount != 1 {
		t.Fatalf("connCount after CloseUser = %d, want 1", connCount)
	}
	if aliveIPs[1] != nil {
		t.Fatalf("aliveIPs for closed user = %v, want none", aliveIPs[1])
	}
	if !aliveIPs[2]["192.0.2.2"] {
		t.Fatalf("preserved user's alive IPs = %v, want 192.0.2.2", aliveIPs[2])
	}
	if got := tracker.ActiveCount(); got != 1 {
		t.Fatalf("ActiveCount() after CloseUser = %d, want 1", got)
	}

	if got := tracker.CloseUser(1); got != 0 {
		t.Fatalf("repeated CloseUser(1) = %d, want 0", got)
	}
	if got := tracker.CloseUser(99); got != 0 {
		t.Fatalf("CloseUser(unknown) = %d, want 0", got)
	}

	if err := wrappedB.Close(); err != nil {
		t.Fatalf("Close() for preserved user error = %v", err)
	}
	if got := tracker.ActiveCount(); got != 0 {
		t.Fatalf("ActiveCount() after closing preserved user = %d, want 0", got)
	}
}

// TestConnTrackerCloseUserPacket covers the UDP registration/close path: the
// packet conn is tracked after RoutedPacketConnection, CloseUser closes it and
// repeated closes do not touch it again.
func TestConnTrackerCloseUserPacket(t *testing.T) {
	tracker := newConnTracker(nil)
	tracker.SetUserMap(map[string]int{"uuid-a": 1, "uuid-b": 2})

	packetA := &closeUserTestPacketConn{}
	packetB := &closeUserTestPacketConn{}
	wrappedA := tracker.RoutedPacketConnection(context.Background(), packetA, testInboundContext("uuid-a", "192.0.2.1"), nil, nil)
	wrappedB := tracker.RoutedPacketConnection(context.Background(), packetB, testInboundContext("uuid-b", "192.0.2.2"), nil, nil)
	if wrappedA == N.PacketConn(packetA) || wrappedB == N.PacketConn(packetB) {
		t.Fatal("expected both packet connections to be tracked")
	}
	if got := tracker.ActiveCount(); got != 2 {
		t.Fatalf("ActiveCount() = %d, want 2", got)
	}

	if got := tracker.CloseUser(1); got != 1 {
		t.Fatalf("CloseUser(1) = %d, want 1", got)
	}
	if !packetA.closed.Load() {
		t.Fatal("removed user's packet connection was not closed")
	}
	if packetB.closed.Load() {
		t.Fatal("preserved user's packet connection was closed")
	}
	if got := packetA.closeCalls.Load(); got != 1 {
		t.Fatalf("packet Close() calls = %d, want 1", got)
	}

	_, aliveIPs, connCount := tracker.GetUserTraffic()
	if connCount != 1 {
		t.Fatalf("connCount after CloseUser = %d, want 1", connCount)
	}
	if aliveIPs[1] != nil {
		t.Fatalf("aliveIPs for closed user = %v, want none", aliveIPs[1])
	}
	if !aliveIPs[2]["192.0.2.2"] {
		t.Fatalf("preserved user's alive IPs = %v, want 192.0.2.2", aliveIPs[2])
	}

	if got := tracker.CloseUser(1); got != 0 {
		t.Fatalf("repeated CloseUser(1) = %d, want 0", got)
	}
	if got := packetA.closeCalls.Load(); got != 1 {
		t.Fatalf("packet Close() calls after repeated CloseUser = %d, want 1", got)
	}

	if err := wrappedB.Close(); err != nil {
		t.Fatalf("Close() for preserved packet connection error = %v", err)
	}
	if got := tracker.ActiveCount(); got != 0 {
		t.Fatalf("ActiveCount() after closing preserved packet connection = %d, want 0", got)
	}
}

// TestConnTrackerRevokedUserRejectsNewConnections covers the admission race:
// after CloseUser marks the user revoked, a connection that passed admission
// but had not registered yet must be closed instead of outliving the snapshot.
func TestConnTrackerRevokedUserRejectsNewConnections(t *testing.T) {
	tracker := newConnTracker(nil)
	tracker.SetUserMap(map[string]int{"uuid-a": 1, "uuid-b": 2})

	serverA, clientA := net.Pipe()
	defer clientA.Close()
	deadline := time.Now().Add(2 * time.Second)
	serverA.SetDeadline(deadline)
	clientA.SetDeadline(deadline)
	tracker.RoutedConnection(context.Background(), serverA, testInboundContext("uuid-a", "192.0.2.10"), nil, nil)
	if got := tracker.CloseUser(1); got != 1 {
		t.Fatalf("CloseUser(1) = %d, want 1", got)
	}

	serverA2, clientA2 := net.Pipe()
	defer clientA2.Close()
	serverA2.SetDeadline(deadline)
	clientA2.SetDeadline(deadline)
	tracker.RoutedConnection(context.Background(), serverA2, testInboundContext("uuid-a", "192.0.2.11"), nil, nil)
	if _, err := clientA2.Write([]byte("x")); err == nil {
		t.Fatal("connection of revoked user is still writable")
	}
	if got := tracker.ActiveCount(); got != 0 {
		t.Fatalf("ActiveCount() after late revoked connection = %d, want 0", got)
	}
	if _, aliveIPs, _ := tracker.GetUserTraffic(); aliveIPs[1] != nil {
		t.Fatalf("revoked user's alive IPs = %v, want none", aliveIPs[1])
	}

	serverB, clientB := net.Pipe()
	defer clientB.Close()
	serverB.SetDeadline(deadline)
	clientB.SetDeadline(deadline)
	wrappedB := tracker.RoutedConnection(context.Background(), serverB, testInboundContext("uuid-b", "192.0.2.12"), nil, nil)
	if got := tracker.ActiveCount(); got != 1 {
		t.Fatalf("ActiveCount() with preserved user = %d, want 1", got)
	}
	if err := wrappedB.Close(); err != nil {
		t.Fatalf("Close() for preserved user error = %v", err)
	}
}

func TestRemovedUserIDs(t *testing.T) {
	users := func(ids ...int) []model.UserSpec {
		out := make([]model.UserSpec, 0, len(ids))
		for _, id := range ids {
			out = append(out, model.UserSpec{ID: id})
		}
		return out
	}

	tests := []struct {
		name     string
		oldUsers []model.UserSpec
		newUsers []model.UserSpec
		want     []int
	}{
		{name: "removed", oldUsers: users(1, 2, 3), newUsers: users(2, 4), want: []int{1, 3}},
		{name: "unchanged", oldUsers: users(1, 2), newUsers: users(1, 2)},
		{name: "empty old", newUsers: users(1)},
		{name: "sorted", oldUsers: users(5, 1, 3), newUsers: users(2), want: []int{1, 3, 5}},
		{name: "all removed", oldUsers: users(2, 1), want: []int{1, 2}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := removedUserIDs(tc.oldUsers, tc.newUsers)
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("removedUserIDs() = %v, want %v", got, tc.want)
			}
		})
	}
}
