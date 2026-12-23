package singbox

import (
	"context"
	"io"
	"net"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-snell/snellv6"
	singMetadata "github.com/sagernet/sing/common/metadata"

	"github.com/hexllm/cbnode/internal/config"
	"github.com/hexllm/cbnode/internal/kernel"
	"github.com/hexllm/cbnode/internal/model"
)

func startEchoServer(t *testing.T) (singMetadata.Socksaddr, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen echo server: %v", err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	addr := singMetadata.ParseSocksaddr(ln.Addr().String())
	return addr, func() { _ = ln.Close() }
}

func freeTCPPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("allocate free port: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

func TestRedactSnellUserID(t *testing.T) {
	const uuid = "aaaaaaaa-1111-2222-3333-444444444444"
	got := redactSnellUserID(uuid)
	if got != "aaaaaa..." {
		t.Fatalf("redacted user = %q, want %q", got, "aaaaaa...")
	}
	if strings.Contains(got, uuid) {
		t.Fatal("full UUID leaked")
	}
	if short := redactSnellUserID("abc"); short != "<redacted>" {
		t.Fatalf("short user not fully redacted: %q", short)
	}
}

func TestBuildSnellAndProtocols(t *testing.T) {
	sb := New(config.KernelConfig{})
	if !slices.Contains(sb.Protocols(), "snell") {
		t.Fatalf("Protocols() missing snell: %v", sb.Protocols())
	}

	nc := &model.NodeSpec{
		Protocol:   "snell",
		ServerPort: 8443,
		Version:    6,
		SnellMode:  "unshaped",
	}
	users := []model.UserSpec{
		{ID: 1, UUID: "11111111-1111-1111-1111-111111111111"},
		{ID: 2, UUID: "22222222-2222-2222-2222-222222222222"},
	}
	inb := buildInbound(nc, users, kernel.TLSCert{})
	if inb["type"] != TypeSnellMulti {
		t.Fatalf("expected type=%q, got %v", TypeSnellMulti, inb["type"])
	}
	if inb["mode"] != "unshaped" {
		t.Fatalf("expected mode=unshaped, got %v", inb["mode"])
	}
	if inb["reuse_addr"] != true {
		t.Fatalf("expected reuse_addr=true, got %v", inb["reuse_addr"])
	}
	rawUsers, ok := inb["users"].([]M)
	if !ok || len(rawUsers) != 2 {
		t.Fatalf("expected 2 users, got %#v", inb["users"])
	}
	if rawUsers[0]["name"] != users[0].UUID || rawUsers[0]["psk"] != users[0].UUID {
		t.Fatalf("unexpected user[0]: %#v", rawUsers[0])
	}
}

func TestSnellMultiPSK_EndToEndAndAttribution(t *testing.T) {
	cases := []struct {
		name     string
		modeName string
		mode     snellv6.Mode
	}{
		{name: "default", modeName: "default", mode: snellv6.ModeDefault},
		{name: "unshaped", modeName: "unshaped", mode: snellv6.ModeUnshaped},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			echoAddr, stopEcho := startEchoServer(t)
			defer stopEcho()

			port := freeTCPPort(t)
			users := []model.UserSpec{
				{ID: 101, UUID: "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"},
				{ID: 202, UUID: "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb"},
				{ID: 303, UUID: "cccccccc-cccc-cccc-cccc-cccccccccccc"},
				// Invalid short PSK should be skipped without failing startup.
				{ID: 404, UUID: "short"},
			}
			nc := &model.NodeSpec{
				Protocol:   "snell",
				ServerPort: port,
				Version:    6,
				SnellMode:  tc.modeName,
				// The local echo server listens on loopback, which the direct
				// SSRF guard blocks. Use an explicit direct-type outbound tag so
				// the test can reach its loopback fixture without weakening
				// production direct-rule protection.
				CustomOutbounds: []model.OutboundConfig{
					{Tag: "local-test-direct", Protocol: "direct"},
				},
				CustomRoutes: []map[string]any{
					{
						"ip_cidr":  []string{"127.0.0.1/32"},
						"outbound": "local-test-direct",
					},
				},
			}

			sb := New(config.KernelConfig{
				LogLevel: "error",
			})
			if err := sb.Start(nc, users, kernel.TLSCert{}); err != nil {
				t.Fatalf("Start snell node: %v", err)
			}
			defer sb.Stop()

			serverAddr := net.JoinHostPort("127.0.0.1", itoa(port))

			// Verify all 3 valid users (1st, 2nd, 3rd in trial order) succeed and
			// traffic is attributed to each user's exact ID.
			for _, u := range users[:3] {
				client, err := snellv6.NewClient(snellv6.ClientOptions{
					PSK:  []byte(u.UUID),
					Mode: tc.mode,
				})
				if err != nil {
					t.Fatalf("snellv6.NewClient(%d): %v", u.ID, err)
				}
				rawConn, err := net.DialTimeout("tcp", serverAddr, 3*time.Second)
				if err != nil {
					t.Fatalf("dial snell server: %v", err)
				}
				_ = rawConn.SetDeadline(time.Now().Add(5 * time.Second))

				proxyConn, err := client.DialConn(rawConn, echoAddr)
				if err != nil {
					_ = rawConn.Close()
					t.Fatalf("DialConn user %d: %v", u.ID, err)
				}

				payload := []byte("hello-snell-user-" + u.UUID)
				if _, err := proxyConn.Write(payload); err != nil {
					_ = proxyConn.Close()
					t.Fatalf("write user %d: %v", u.ID, err)
				}
				reply := make([]byte, len(payload))
				if _, err := io.ReadFull(proxyConn, reply); err != nil {
					_ = proxyConn.Close()
					t.Fatalf("read user %d: %v", u.ID, err)
				}
				if string(reply) != string(payload) {
					_ = proxyConn.Close()
					t.Fatalf("echo mismatch for user %d: got %q, want %q", u.ID, reply, payload)
				}
				_ = proxyConn.Close()
			}

			// Verify wrong PSK is cleanly rejected without panicking.
			badClient, err := snellv6.NewClient(snellv6.ClientOptions{
				PSK:  []byte("dddddddd-dddd-dddd-dddd-dddddddddddd"),
				Mode: tc.mode,
			})
			if err != nil {
				t.Fatalf("bad client init: %v", err)
			}
			badRaw, err := net.DialTimeout("tcp", serverAddr, 3*time.Second)
			if err != nil {
				t.Fatalf("dial bad client: %v", err)
			}
			_ = badRaw.SetDeadline(time.Now().Add(3 * time.Second))
			if badProxy, err := badClient.DialConn(badRaw, echoAddr); err == nil {
				_, _ = badProxy.Write([]byte("should-fail"))
				buf := make([]byte, 16)
				if n, rerr := badProxy.Read(buf); rerr == nil && n > 0 {
					_ = badProxy.Close()
					t.Fatalf("expected wrong PSK to fail, but got %d bytes", n)
				}
				_ = badProxy.Close()
			} else {
				_ = badRaw.Close()
			}

			// Allow tracker bookkeeping to flush and assert per-user traffic attribution.
			time.Sleep(50 * time.Millisecond)
			traffic, _, _, err := sb.GetUserTraffic(context.Background())
			if err != nil {
				t.Fatalf("GetUserTraffic: %v", err)
			}
			for _, u := range users[:3] {
				tr, ok := traffic[u.ID]
				if !ok || tr[0] <= 0 || tr[1] <= 0 {
					t.Fatalf("expected non-zero up/down traffic for user %d, got %+v (all=%+v)", u.ID, tr, traffic)
				}
			}
		})
	}
}

func TestSnellMultiPSK_IPAffinity(t *testing.T) {
	h := &snellMultiInbound{
		users:      make([]snellMultiUser, 3),
		ipAffinity: make(map[netip.Addr]int),
	}
	ip := netip.MustParseAddr("198.51.100.10")
	if _, ok := h.lookupAffinity(ip); ok {
		t.Fatalf("expected cache miss initially")
	}
	h.recordAffinity(ip, 2)
	if idx, ok := h.lookupAffinity(ip); !ok || idx != 2 {
		t.Fatalf("expected affinity idx=2, got (%d, %v)", idx, ok)
	}
	// Switching user behind the same NAT IP updates the affinity entry.
	h.recordAffinity(ip, 0)
	if idx, ok := h.lookupAffinity(ip); !ok || idx != 0 {
		t.Fatalf("expected updated affinity idx=0, got (%d, %v)", idx, ok)
	}
	// Out-of-bounds or invalid addr is safely ignored.
	h.recordAffinity(ip, 99)
	if idx, ok := h.lookupAffinity(ip); !ok || idx != 0 {
		t.Fatalf("expected invalid idx ignored, got (%d, %v)", idx, ok)
	}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}

// TestSnellMultiPSK_SecondUserFirstConnection regresses the lastErr pollution
// bug: the failed trial against user 1 must not leak its error into the
// successful trial against user 2 (first connection, no IP affinity), which
// previously fell through to failed: and killed the legitimate connection.
func TestSnellMultiPSK_SecondUserFirstConnection(t *testing.T) {
	echoAddr, stopEcho := startEchoServer(t)
	defer stopEcho()

	port := freeTCPPort(t)
	users := []model.UserSpec{
		{ID: 1, UUID: "11111111-1111-1111-1111-111111111111"},
		{ID: 2, UUID: "22222222-2222-2222-2222-222222222222"},
	}
	nc := &model.NodeSpec{
		Protocol:   "snell",
		ServerPort: port,
		Version:    6,
		// Loopback echo fixture: route via a non-"direct" tag so the direct
		// SSRF guard does not block the test server (see the attribution test).
		CustomOutbounds: []model.OutboundConfig{
			{Tag: "local-test-direct", Protocol: "direct"},
		},
		CustomRoutes: []map[string]any{
			{"ip_cidr": []string{"127.0.0.1/32"}, "outbound": "local-test-direct"},
		},
	}
	sb := New(config.KernelConfig{LogLevel: "error"})
	if err := sb.Start(nc, users, kernel.TLSCert{}); err != nil {
		t.Fatalf("Start snell node: %v", err)
	}
	defer sb.Stop()

	// The SECOND user connects first, so user 1's trial fails before user 2
	// matches. The connection must stay open and echo end to end.
	u := users[1]
	client, err := snellv6.NewClient(snellv6.ClientOptions{
		PSK:  []byte(u.UUID),
		Mode: snellv6.ModeDefault,
	})
	if err != nil {
		t.Fatalf("snellv6.NewClient: %v", err)
	}
	rawConn, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", itoa(port)), 3*time.Second)
	if err != nil {
		t.Fatalf("dial snell server: %v", err)
	}
	_ = rawConn.SetDeadline(time.Now().Add(5 * time.Second))
	proxyConn, err := client.DialConn(rawConn, echoAddr)
	if err != nil {
		_ = rawConn.Close()
		t.Fatalf("DialConn second user (no affinity): %v", err)
	}
	payload := []byte("second-user-first-connection")
	if _, err := proxyConn.Write(payload); err != nil {
		_ = proxyConn.Close()
		t.Fatalf("write second user: %v", err)
	}
	reply := make([]byte, len(payload))
	if _, err := io.ReadFull(proxyConn, reply); err != nil {
		_ = proxyConn.Close()
		t.Fatalf("read second user (connection must not be closed): %v", err)
	}
	if string(reply) != string(payload) {
		_ = proxyConn.Close()
		t.Fatalf("echo mismatch: got %q, want %q", reply, payload)
	}
	_ = proxyConn.Close()

	// Traffic must be attributed to user 2 only, never to user 1.
	time.Sleep(50 * time.Millisecond)
	traffic, _, _, err := sb.GetUserTraffic(context.Background())
	if err != nil {
		t.Fatalf("GetUserTraffic: %v", err)
	}
	if tr, ok := traffic[2]; !ok || tr[0] <= 0 || tr[1] <= 0 {
		t.Fatalf("expected non-zero traffic for user 2, got %+v (all=%+v)", tr, traffic)
	}
	if tr, ok := traffic[1]; ok && (tr[0] != 0 || tr[1] != 0) {
		t.Fatalf("user 1 must have no traffic, got %+v", tr)
	}
}

// TestSnellMultiPSK_UnsafeRawRejected verifies unsafe-raw is not supported
// at all: its plaintext first record cannot be attributed per PSK.
func TestSnellMultiPSK_UnsafeRawRejected(t *testing.T) {
	opts := SnellMultiInboundOptions{
		Mode: "unsafe-raw",
		Users: []SnellMultiUser{
			{Name: "u1", PSK: "11111111-1111-1111-1111-111111111111"},
		},
	}
	if _, err := NewSnellMultiInbound(context.Background(), nil, nil, "snell-multi", opts); err == nil {
		t.Fatalf("expected unsafe-raw to be rejected")
	}
	opts.Mode = "default"
	opts.Users = append(opts.Users, SnellMultiUser{Name: "u2", PSK: "22222222-2222-2222-2222-222222222222"})
	if _, err := NewSnellMultiInbound(context.Background(), nil, nil, "snell-multi", opts); err != nil {
		t.Fatalf("multi-user default mode should be accepted: %v", err)
	}
}

// A saturated handshake semaphore must reject new connections immediately
// instead of queueing unbounded trial decryptions.
func TestSnellMultiHandshakeConcurrencyLimit(t *testing.T) {
	h := &snellMultiInbound{
		users:        []snellMultiUser{{name: "u1"}},
		logger:       log.NewNOPFactory().Logger(),
		handshakeSem: make(chan struct{}, 1),
	}
	h.handshakeSem <- struct{}{} // saturate

	client, server := net.Pipe()
	defer client.Close()
	closed := false
	h.NewConnection(context.Background(), server, adapter.InboundContext{}, func(error) { closed = true })
	if !closed {
		t.Fatal("saturated handshake semaphore must close the connection via onClose")
	}
	if len(h.handshakeSem) != 1 {
		t.Fatalf("rejected connection must not consume a slot, len=%d", len(h.handshakeSem))
	}
}
