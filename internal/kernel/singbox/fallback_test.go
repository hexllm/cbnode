package singbox

import (
	"context"
	"errors"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	metadata "github.com/sagernet/sing/common/metadata"
)

type fallbackTestLookup map[string]adapter.Outbound

func (l fallbackTestLookup) Outbound(tag string) (adapter.Outbound, bool) {
	outbound, ok := l[tag]
	return outbound, ok
}

type fallbackTestOutbound struct {
	tag       string
	dialErr   error
	packetErr error
	dials     atomic.Int32
	packets   atomic.Int32
}

func (f *fallbackTestOutbound) Type() string           { return "test" }
func (f *fallbackTestOutbound) Tag() string            { return f.tag }
func (f *fallbackTestOutbound) Network() []string      { return []string{"tcp", "udp"} }
func (f *fallbackTestOutbound) Dependencies() []string { return nil }

func (f *fallbackTestOutbound) DialContext(_ context.Context, _ string, _ metadata.Socksaddr) (net.Conn, error) {
	f.dials.Add(1)
	if f.dialErr != nil {
		return nil, f.dialErr
	}
	return &fallbackTestConn{label: f.tag}, nil
}

func (f *fallbackTestOutbound) ListenPacket(_ context.Context, _ metadata.Socksaddr) (net.PacketConn, error) {
	f.packets.Add(1)
	if f.packetErr != nil {
		return nil, f.packetErr
	}
	return &fallbackTestPacketConn{}, nil
}

type fallbackTestConn struct{ label string }

func (c *fallbackTestConn) Read([]byte) (int, error)         { return 0, io.EOF }
func (c *fallbackTestConn) Write(p []byte) (int, error)      { return len(p), nil }
func (c *fallbackTestConn) Close() error                     { return nil }
func (c *fallbackTestConn) LocalAddr() net.Addr              { return fallbackTestAddr(c.label) }
func (c *fallbackTestConn) RemoteAddr() net.Addr             { return fallbackTestAddr(c.label) }
func (c *fallbackTestConn) SetDeadline(time.Time) error      { return nil }
func (c *fallbackTestConn) SetReadDeadline(time.Time) error  { return nil }
func (c *fallbackTestConn) SetWriteDeadline(time.Time) error { return nil }

type fallbackTestAddr string

func (a fallbackTestAddr) Network() string { return "test" }
func (a fallbackTestAddr) String() string  { return string(a) }

type fallbackTestPacketConn struct{}

func (c *fallbackTestPacketConn) ReadFrom([]byte) (int, net.Addr, error) { return 0, nil, io.EOF }
func (c *fallbackTestPacketConn) WriteTo(p []byte, _ net.Addr) (int, error) {
	return len(p), nil
}
func (c *fallbackTestPacketConn) Close() error                     { return nil }
func (c *fallbackTestPacketConn) LocalAddr() net.Addr              { return fallbackTestAddr("packet") }
func (c *fallbackTestPacketConn) SetDeadline(time.Time) error      { return nil }
func (c *fallbackTestPacketConn) SetReadDeadline(time.Time) error  { return nil }
func (c *fallbackTestPacketConn) SetWriteDeadline(time.Time) error { return nil }

func newFallbackForTest(t *testing.T, members []string, outbounds ...*fallbackTestOutbound) *fallbackOutbound {
	t.Helper()
	lookup := make(fallbackTestLookup, len(outbounds))
	for _, outbound := range outbounds {
		lookup[outbound.tag] = outbound
	}
	group, err := newFallbackOutbound("group", members, 30*time.Second, lookup)
	if err != nil {
		t.Fatalf("newFallbackOutbound: %v", err)
	}
	return group
}

func TestFallbackMemberOrder(t *testing.T) {
	first := &fallbackTestOutbound{tag: "first"}
	second := &fallbackTestOutbound{tag: "second"}
	group := newFallbackForTest(t, []string{"first", "second"}, first, second)

	conn, err := group.DialContext(context.Background(), "tcp", metadata.ParseSocksaddr("example.com:443"))
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()
	if first.dials.Load() != 1 || second.dials.Load() != 0 {
		t.Fatalf("dial counts = %d/%d, want 1/0", first.dials.Load(), second.dials.Load())
	}
	if got := conn.LocalAddr().String(); got != "first" {
		t.Fatalf("connection from %q, want first member", got)
	}
	if deps := group.Dependencies(); len(deps) != 2 || deps[0] != "first" || deps[1] != "second" {
		t.Fatalf("Dependencies() = %v, want [first second]", deps)
	}
}

func TestFallbackFailoverToNextMember(t *testing.T) {
	first := &fallbackTestOutbound{tag: "first", dialErr: errors.New("dial refused")}
	second := &fallbackTestOutbound{tag: "second"}
	group := newFallbackForTest(t, []string{"first", "second"}, first, second)

	conn, err := group.DialContext(context.Background(), "tcp", metadata.ParseSocksaddr("example.com:443"))
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()
	if first.dials.Load() != 1 || second.dials.Load() != 1 {
		t.Fatalf("dial counts = %d/%d, want 1/1", first.dials.Load(), second.dials.Load())
	}
	if got := conn.LocalAddr().String(); got != "second" {
		t.Fatalf("connection from %q, want second member", got)
	}
}

func TestFallbackCooldownSkipsDownMember(t *testing.T) {
	first := &fallbackTestOutbound{tag: "first", dialErr: errors.New("dial refused")}
	second := &fallbackTestOutbound{tag: "second"}
	group := newFallbackForTest(t, []string{"first", "second"}, first, second)

	now := time.Unix(1000, 0)
	group.now = func() time.Time { return now }

	dial := func() {
		t.Helper()
		conn, err := group.DialContext(context.Background(), "tcp", metadata.ParseSocksaddr("example.com:443"))
		if err != nil {
			t.Fatalf("dial: %v", err)
		}
		conn.Close()
	}

	dial() // first fails, is marked down; second succeeds
	if first.dials.Load() != 1 || second.dials.Load() != 1 {
		t.Fatalf("after first dial counts = %d/%d, want 1/1", first.dials.Load(), second.dials.Load())
	}

	dial() // first is cooling down and must be skipped
	if first.dials.Load() != 1 || second.dials.Load() != 2 {
		t.Fatalf("during cooldown counts = %d/%d, want 1/2", first.dials.Load(), second.dials.Load())
	}

	now = now.Add(30 * time.Second) // cooldown expired
	dial()
	if first.dials.Load() != 2 || second.dials.Load() != 3 {
		t.Fatalf("after cooldown counts = %d/%d, want 2/3", first.dials.Load(), second.dials.Load())
	}

	// A successful first member clears its down state immediately. The failed
	// expiry attempt above re-armed the cooldown, so let it expire once more.
	now = now.Add(30 * time.Second)
	first.dialErr = nil
	dial()
	dial()
	if first.dials.Load() != 4 || second.dials.Load() != 3 {
		t.Fatalf("after recovery counts = %d/%d, want 4/3", first.dials.Load(), second.dials.Load())
	}
}

func TestFallbackAllDownStillTriesInOrder(t *testing.T) {
	first := &fallbackTestOutbound{tag: "first", dialErr: errors.New("first down")}
	second := &fallbackTestOutbound{tag: "second", dialErr: errors.New("second down")}
	group := newFallbackForTest(t, []string{"first", "second"}, first, second)

	now := time.Unix(2000, 0)
	group.now = func() time.Time { return now }

	if _, err := group.DialContext(context.Background(), "tcp", metadata.ParseSocksaddr("example.com:443")); err == nil {
		t.Fatal("expected dial error, got nil")
	}
	if first.dials.Load() != 1 || second.dials.Load() != 1 {
		t.Fatalf("first pass counts = %d/%d, want 1/1", first.dials.Load(), second.dials.Load())
	}

	// All members are cooling down: the group must still retry every member.
	if _, err := group.DialContext(context.Background(), "tcp", metadata.ParseSocksaddr("example.com:443")); err == nil {
		t.Fatal("expected dial error, got nil")
	}
	if first.dials.Load() != 2 || second.dials.Load() != 2 {
		t.Fatalf("all-down retry counts = %d/%d, want 2/2", first.dials.Load(), second.dials.Load())
	}
}

func TestFallbackAllDownRecovery(t *testing.T) {
	first := &fallbackTestOutbound{tag: "first", dialErr: errors.New("first down")}
	second := &fallbackTestOutbound{tag: "second", dialErr: errors.New("second down")}
	group := newFallbackForTest(t, []string{"first", "second"}, first, second)

	now := time.Unix(3000, 0)
	group.now = func() time.Time { return now }

	if _, err := group.DialContext(context.Background(), "tcp", metadata.ParseSocksaddr("example.com:443")); err == nil {
		t.Fatal("expected dial error, got nil")
	}
	second.dialErr = nil
	conn, err := group.DialContext(context.Background(), "tcp", metadata.ParseSocksaddr("example.com:443"))
	if err != nil {
		t.Fatalf("all-down retry: %v", err)
	}
	defer conn.Close()
	if got := conn.LocalAddr().String(); got != "second" {
		t.Fatalf("connection from %q, want second member", got)
	}
	if second.dials.Load() != 2 {
		t.Fatalf("second dials = %d, want 2", second.dials.Load())
	}
}

func TestFallbackPacketFailover(t *testing.T) {
	first := &fallbackTestOutbound{tag: "first", packetErr: errors.New("udp refused")}
	second := &fallbackTestOutbound{tag: "second"}
	group := newFallbackForTest(t, []string{"first", "second"}, first, second)

	conn, err := group.ListenPacket(context.Background(), metadata.ParseSocksaddr("example.com:53"))
	if err != nil {
		t.Fatalf("listen packet: %v", err)
	}
	conn.Close()
	if first.packets.Load() != 1 || second.packets.Load() != 1 {
		t.Fatalf("packet counts = %d/%d, want 1/1", first.packets.Load(), second.packets.Load())
	}
}

func TestFallbackPacketAllDownRetries(t *testing.T) {
	first := &fallbackTestOutbound{tag: "first", packetErr: errors.New("udp first down")}
	second := &fallbackTestOutbound{tag: "second", packetErr: errors.New("udp second down")}
	group := newFallbackForTest(t, []string{"first", "second"}, first, second)

	for i := 0; i < 2; i++ {
		if _, err := group.ListenPacket(context.Background(), metadata.ParseSocksaddr("example.com:53")); err == nil {
			t.Fatal("expected packet error, got nil")
		}
	}
	if first.packets.Load() != 2 || second.packets.Load() != 2 {
		t.Fatalf("packet retry counts = %d/%d, want 2/2", first.packets.Load(), second.packets.Load())
	}
}

func TestNewFallbackOutboundValidation(t *testing.T) {
	if _, err := newFallbackOutbound("group", nil, 0, fallbackTestLookup{}); err == nil {
		t.Fatal("empty members: expected error")
	}
	if _, err := newFallbackOutbound("group", []string{"group"}, 0, fallbackTestLookup{}); err == nil {
		t.Fatal("self reference: expected error")
	}
	group, err := newFallbackOutbound(" Group ", []string{"a", "A", " b "}, 0, fallbackTestLookup{})
	if err != nil {
		t.Fatalf("newFallbackOutbound: %v", err)
	}
	if group.Tag() != "group" {
		t.Fatalf("tag = %q, want group", group.Tag())
	}
	deps := group.Dependencies()
	if len(deps) != 2 || deps[0] != "a" || deps[1] != "b" {
		t.Fatalf("deduplicated members = %v, want [a b]", deps)
	}
	if group.cooldown != 30*time.Second {
		t.Fatalf("default cooldown = %v, want 30s", group.cooldown)
	}
}
