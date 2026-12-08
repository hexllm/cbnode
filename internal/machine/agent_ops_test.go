package machine

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/gorilla/websocket"

	"github.com/hexllm/cbnode/internal/panel"
)

// ackRecorder collects agent.ack receipts observed by a fake panel WS server.
type ackRecorder struct {
	mu   sync.Mutex
	acks []panel.AgentAck
}

func (r *ackRecorder) add(ack panel.AgentAck) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.acks = append(r.acks, ack)
}

func (r *ackRecorder) snapshot() []panel.AgentAck {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]panel.AgentAck, len(r.acks))
	copy(out, r.acks)
	return out
}

// wait blocks until at least n acks arrived (or fails the test on timeout).
func (r *ackRecorder) wait(t *testing.T, n int) []panel.AgentAck {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for {
		if got := r.snapshot(); len(got) >= n {
			return got
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %d agent.ack receipts, got %d: %+v", n, len(r.snapshot()), r.snapshot())
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// find returns the first ack matching requestID and status.
func (r *ackRecorder) find(requestID, status string) *panel.AgentAck {
	for _, a := range r.snapshot() {
		if a.RequestID == requestID && a.Status == status {
			return &a
		}
	}
	return nil
}

// newConnectedWS starts a fake panel WS server that records agent.ack frames
// and returns a live panel.WSClient connected to it. Everything is torn down
// via t.Cleanup.
func newConnectedWS(t *testing.T, rec *ackRecorder) *panel.WSClient {
	t.Helper()
	upgrader := websocket.Upgrader{CheckOrigin: func(r *http.Request) bool { return true }}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("machine_id") != "7" || r.URL.Query().Has("node_id") {
			t.Errorf("expected machine WebSocket auth query, got %v", r.URL.Query())
		}
		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer conn.Close()
		if err := conn.WriteJSON(map[string]any{"event": "auth.success"}); err != nil {
			return
		}
		for {
			var frame struct {
				Event string          `json:"event"`
				Data  json.RawMessage `json:"data"`
			}
			if err := conn.ReadJSON(&frame); err != nil {
				return
			}
			if frame.Event != panel.WSEventAgentAck {
				continue
			}
			var ack panel.AgentAck
			if err := json.Unmarshal(frame.Data, &ack); err != nil {
				t.Errorf("fake panel: cannot decode agent.ack: %v", err)
				continue
			}
			rec.add(ack)
		}
	}))
	t.Cleanup(server.Close)

	ws := panel.NewWSClient(
		"ws://"+strings.TrimPrefix(server.URL, "http://"),
		"test-token",
		panel.WSClientConfig{MachineID: 7},
		func(panel.WSEvent) {}, nil,
	)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go ws.Run(ctx)

	deadline := time.Now().Add(3 * time.Second)
	for !ws.IsConnected() {
		if time.Now().After(deadline) {
			t.Fatal("timed out waiting for ws connection to fake panel")
		}
		time.Sleep(5 * time.Millisecond)
	}
	return ws
}

// newTestOps builds an AgentOps wired to the fake panel with an exit recorder
// instead of os.Exit, no flush delay, and SAFE injectable defaults: no real
// system command can run and every filesystem path points into a temp dir.
func newTestOps(t *testing.T, ws *panel.WSClient, version string, exits chan int) *AgentOps {
	t.Helper()
	a := NewAgentOps(ws, version)
	a.flushDelay = 0
	a.ackTimeout = 2 * time.Second
	a.requestExit = func(code int) { exits <- code }
	a.stopNodes = func() {}
	a.execCommand = func(ctx context.Context, name string, args ...string) (string, int, error) {
		return "", 0, fmt.Errorf("exec not mocked: %s", name)
	}
	a.lookPath = func(name string) (string, error) { return "", fmt.Errorf("not found: %s", name) }

	dir := t.TempDir()
	a.servicePath = filepath.Join(dir, "cbnode.service")
	a.etcDir = filepath.Join(dir, "etc-cbnode")
	a.executablePath = func() (string, error) { return filepath.Join(dir, "cbnode"), nil }
	a.osReleasePath = filepath.Join(dir, "os-release")
	a.procRoot = filepath.Join(dir, "proc")
	a.rebootRequiredPath = filepath.Join(dir, "reboot-required")
	a.certDirs = func() []string { return []string{filepath.Join(dir, "certs")} }
	a.collectResources = func() (uint64, uint64, uint64, uint64) { return 8 << 30, 2 << 30, 100 << 30, 40 << 30 }
	a.probeEgressURL = "http://127.0.0.1:1/trace"
	a.probeSites = nil
	a.hostLockPath = filepath.Join(dir, "cbnode-maintenance.lock")
	a.pendingUpgradePath = filepath.Join(dir, "upgrade-pending.json")
	return a
}

func assertNoExit(t *testing.T, exits chan int) {
	t.Helper()
	select {
	case code := <-exits:
		t.Fatalf("unexpected process exit (code %d)", code)
	default:
	}
}

func assertExitZero(t *testing.T, exits chan int) {
	t.Helper()
	select {
	case code := <-exits:
		if code != 0 {
			t.Fatalf("exit code = %d, want 0", code)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("expected requestExit(0) to be triggered")
	}
}

func assertNoUpgradeTempFiles(t *testing.T, dir string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read dir: %v", err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".cbnode-upgrade-") {
			t.Errorf("leftover upgrade temp file: %s", e.Name())
		}
	}
}

// selfSignedCertPEM generates a self-signed certificate for domain, used to
// exercise the sysinfo cert scan without touching real cert stores.
func selfSignedCertPEM(t *testing.T, domain string, notAfter time.Time) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: domain},
		DNSNames:     []string{domain},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     notAfter,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

// ─── registry / dispatch ────────────────────────────────────────────────────

func TestAgentOps_UnknownAction(t *testing.T) {
	rec := &ackRecorder{}
	ws := newConnectedWS(t, rec)
	exits := make(chan int, 4)
	a := newTestOps(t, ws, "v1.0.0", exits)

	a.HandleOp(AgentOpRequest{RequestID: "req-1", Action: "bogus"})

	ack := rec.wait(t, 1)[0]
	if ack.RequestID != "req-1" || ack.Action != "bogus" || ack.Status != "unsupported" {
		t.Fatalf("unknown action ack = %+v, want req-1/bogus/unsupported", ack)
	}
	assertNoExit(t, exits)
}

// ─── sysinfo ────────────────────────────────────────────────────────────────

func TestAgentOps_Sysinfo(t *testing.T) {
	rec := &ackRecorder{}
	ws := newConnectedWS(t, rec)
	exits := make(chan int, 4)
	a := newTestOps(t, ws, "v1.0.0", exits)

	if err := os.WriteFile(a.osReleasePath, []byte("PRETTY_NAME=\"Ubuntu 24.04.1 LTS\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	for rel, val := range map[string]string{
		"sys/kernel/osrelease":                "6.8.0-45-generic\n",
		"sys/net/ipv4/tcp_congestion_control": "bbr\n",
		"uptime":                              "1065300.42 987654.10\n",
	} {
		p := filepath.Join(a.procRoot, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(val), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(a.rebootRequiredPath, []byte(""), 0o644); err != nil {
		t.Fatal(err)
	}
	certDir := a.certDirs()[0]
	if err := os.MkdirAll(certDir, 0o755); err != nil {
		t.Fatal(err)
	}
	notAfter := time.Now().Add(90 * 24 * time.Hour).UTC().Truncate(time.Second)
	if err := os.WriteFile(filepath.Join(certDir, "cert.pem"), selfSignedCertPEM(t, "example.com", notAfter), 0o644); err != nil {
		t.Fatal(err)
	}

	a.collectResources = func() (uint64, uint64, uint64, uint64) {
		return 4 * 1024 * 1024 * 1024, 512 * 1024 * 1024, 20 * 1024 * 1024 * 1024, 2 * 1024 * 1024 * 1024
	}
	a.HandleOp(AgentOpRequest{RequestID: "req-1", Action: "sysinfo"})

	ack := rec.wait(t, 1)[0]
	if ack.Status != "succeeded" || ack.Action != "sysinfo" {
		t.Fatalf("sysinfo ack = %+v, want succeeded", ack)
	}
	if !ack.RebootRequired {
		t.Error("reboot_required must be true when the marker file exists")
	}
	for _, want := range []string{
		"os: Ubuntu 24.04.1 LTS",
		"kernel: 6.8.0-45-generic",
		"uptime: 12d 7h 55m",
		"tcp_congestion_control: bbr",
		"reboot_required: true",
		"mem_total: 4.00 GB",
		"mem_used: 512.0 MB",
		"mem_free: 3.50 GB",
		"disk_total: 20.00 GB",
		"disk_used: 2.00 GB",
		"disk_free: 18.00 GB",
		"cert: example.com not_after=" + notAfter.Format(time.RFC3339),
	} {
		if !strings.Contains(ack.Output, want) {
			t.Errorf("sysinfo output missing %q:\n%s", want, ack.Output)
		}
	}
	assertNoExit(t, exits)
}

// TestScanCertDirsSkipsOversizedFile guards the size pre-check: a certificate
// candidate larger than 1MiB must be skipped from its directory entry, while a
// normal certificate in the same directory is still reported.
func TestScanCertDirsSkipsOversizedFile(t *testing.T) {
	dir := t.TempDir()
	notAfter := time.Now().Add(24 * time.Hour).UTC().Truncate(time.Second)
	oversized := selfSignedCertPEM(t, "oversized.example.com", notAfter)
	oversized = append(oversized, make([]byte, 1<<20)...)
	if err := os.WriteFile(filepath.Join(dir, "cert.pem"), oversized, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "normal.crt"),
		selfSignedCertPEM(t, "normal.example.com", notAfter), 0o644); err != nil {
		t.Fatal(err)
	}

	certs := scanCertDirs([]string{dir})
	if len(certs) != 1 || certs[0].domain != "normal.example.com" {
		t.Fatalf("scanCertDirs = %+v, want only normal.example.com", certs)
	}
}

func TestFormatUptime(t *testing.T) {
	cases := []struct {
		seconds int64
		want    string
	}{
		{0, "0s"},
		{45, "45s"},
		{59, "59s"},
		{60, "1m"},
		{45 * 60, "45m"},
		{3*3600 + 45*60, "3h 45m"},
		{3 * 3600, "3h"},
		{12*86400 + 3*3600 + 45*60, "12d 3h 45m"},
		{12 * 86400, "12d"},
		{12*86400 + 45*60, "12d 45m"},
		{-1, "unknown"},
	}
	for _, tc := range cases {
		if got := formatUptime(tc.seconds); got != tc.want {
			t.Errorf("formatUptime(%d) = %q, want %q", tc.seconds, got, tc.want)
		}
	}
}

func TestReadHostUptime(t *testing.T) {
	cases := []struct {
		name    string
		content string
		missing bool
		want    string
	}{
		{"multi-day", "1065300.42 987654.10\n", false, "12d 7h 55m"},
		{"hours", "13500.9 100.0\n", false, "3h 45m"},
		{"minutes", "2700 10\n", false, "45m"},
		{"seconds", "42.9 1.0\n", false, "42s"},
		{"empty", "   \n", false, "unknown"},
		{"non-numeric", "not-a-number 123\n", false, "unknown"},
		{"negative", "-5 0\n", false, "unknown"},
		{"nan", "NaN 0\n", false, "unknown"},
		{"missing", "", true, "unknown"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			if !tc.missing {
				if err := os.WriteFile(filepath.Join(root, "uptime"), []byte(tc.content), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			if got := readHostUptime(root); got != tc.want {
				t.Errorf("readHostUptime() = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestAgentOps_SysinfoMissingUptime(t *testing.T) {
	rec := &ackRecorder{}
	ws := newConnectedWS(t, rec)
	exits := make(chan int, 4)
	a := newTestOps(t, ws, "v1.0.0", exits)

	a.HandleOp(AgentOpRequest{RequestID: "req-1", Action: "sysinfo"})

	ack := rec.wait(t, 1)[0]
	if !strings.Contains(ack.Output, "uptime: unknown\n") {
		t.Errorf("sysinfo output missing unknown uptime:\n%s", ack.Output)
	}
	assertNoExit(t, exits)
}

// ─── request-id dedupe / ack replay ─────────────────────────────────────────

func TestAgentOps_DuplicateRequestIDReplaysAck(t *testing.T) {
	rec := &ackRecorder{}
	ws := newConnectedWS(t, rec)
	exits := make(chan int, 4)
	a := newTestOps(t, ws, "v1.0.0", exits)

	var calls int32
	a.collectResources = func() (uint64, uint64, uint64, uint64) {
		atomic.AddInt32(&calls, 1)
		return 1, 2, 3, 4
	}

	req := AgentOpRequest{RequestID: "req-dedupe", Action: "sysinfo"}
	a.HandleOp(req)
	a.HandleOp(req)

	acks := rec.wait(t, 2)
	if got := atomic.LoadInt32(&calls); got != 1 {
		t.Fatalf("sysinfo handler ran %d times for one request ID, want 1", got)
	}
	if !reflect.DeepEqual(acks[0], acks[1]) {
		t.Fatalf("replayed ack differs from original:\nfirst=%+v\nsecond=%+v", acks[0], acks[1])
	}
	if acks[1].RequestID != req.RequestID || acks[1].Status != "succeeded" {
		t.Fatalf("replayed ack = %+v, want request-id/succeeded", acks[1])
	}
	assertNoExit(t, exits)
}

func TestAgentOps_EmptyRequestIDStillRuns(t *testing.T) {
	rec := &ackRecorder{}
	ws := newConnectedWS(t, rec)
	exits := make(chan int, 4)
	a := newTestOps(t, ws, "v1.0.0", exits)

	var calls int32
	a.collectResources = func() (uint64, uint64, uint64, uint64) {
		atomic.AddInt32(&calls, 1)
		return 1, 2, 3, 4
	}

	a.HandleOp(AgentOpRequest{Action: "sysinfo"})
	a.HandleOp(AgentOpRequest{Action: "sysinfo"})

	acks := rec.wait(t, 2)
	if got := atomic.LoadInt32(&calls); got != 2 {
		t.Fatalf("sysinfo handler ran %d times without a request ID, want 2", got)
	}
	for i, ack := range acks {
		if ack.RequestID != "" {
			t.Fatalf("ack[%d] request ID = %q, want empty", i, ack.RequestID)
		}
	}
	a.ackMu.Lock()
	cached := len(a.opAcks)
	a.ackMu.Unlock()
	if cached != 0 {
		t.Fatalf("empty request IDs cached %d acks, want 0", cached)
	}
	assertNoExit(t, exits)
}

func TestAgentOps_AckCacheBounded(t *testing.T) {
	a := NewAgentOps(nil, "v1.0.0")
	for i := 0; i < maxAgentOpAcks+3; i++ {
		a.sendAck(panel.AgentAck{
			RequestID: fmt.Sprintf("req-%d", i), Action: "sysinfo", Status: "succeeded",
		})
	}

	a.ackMu.Lock()
	defer a.ackMu.Unlock()
	if len(a.opAcks) != maxAgentOpAcks || len(a.opAckOrder) != maxAgentOpAcks {
		t.Fatalf("ack cache size = %d/%d, want %d/%d", len(a.opAcks), len(a.opAckOrder), maxAgentOpAcks, maxAgentOpAcks)
	}
	if _, ok := a.opAcks["req-0"]; ok {
		t.Error("oldest ack was not evicted")
	}
	if _, ok := a.opAcks[fmt.Sprintf("req-%d", maxAgentOpAcks+2)]; !ok {
		t.Error("newest ack is missing")
	}
}

func TestAgentOps_Logs(t *testing.T) {
	rec := &ackRecorder{}
	ws := newConnectedWS(t, rec)
	exits := make(chan int, 4)
	a := newTestOps(t, ws, "v1.0.0", exits)
	a.lookPath = func(name string) (string, error) { return "/usr/bin/" + name, nil }

	var gotArgs []string
	a.execCommand = func(ctx context.Context, name string, args ...string) (string, int, error) {
		gotArgs = append([]string{name}, args...)
		return "level=info msg=connecting token=SUPERSECRET\nMACHINE_TOKEN=abc123\nCLOUDFLARE_DNS_API_TOKEN=cf-secret\n", 0, nil
	}

	a.HandleOp(AgentOpRequest{RequestID: "req-1", Action: "logs", Params: map[string]any{"lines": 10}})

	ack := rec.wait(t, 1)[0]
	if ack.Status != "succeeded" {
		t.Fatalf("logs ack = %+v, want succeeded", ack)
	}
	// lines=10 clamps up to 50.
	if strings.Join(gotArgs, " ") != "journalctl -u cbnode -n 50 --no-pager" {
		t.Errorf("journalctl args = %v, want -n 50", gotArgs)
	}
	for _, secret := range []string{"SUPERSECRET", "abc123", "cf-secret"} {
		if strings.Contains(ack.Output, secret) {
			t.Errorf("logs output leaked secret %q:\n%s", secret, ack.Output)
		}
	}
	if !strings.Contains(ack.Output, "token=***") || !strings.Contains(ack.Output, "MACHINE_TOKEN=***") {
		t.Errorf("logs output must mask secrets:\n%s", ack.Output)
	}
	assertNoExit(t, exits)
}

func TestAgentOps_LogsClampAndDefault(t *testing.T) {
	for _, tc := range []struct {
		name   string
		params map[string]any
		want   string
	}{
		{"default", nil, "100"},
		{"high", map[string]any{"lines": 500}, "300"},
		{"string", map[string]any{"lines": "200"}, "200"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := &ackRecorder{}
			ws := newConnectedWS(t, rec)
			exits := make(chan int, 4)
			a := newTestOps(t, ws, "v1.0.0", exits)
			a.lookPath = func(name string) (string, error) { return "/usr/bin/" + name, nil }
			var gotArgs []string
			a.execCommand = func(ctx context.Context, name string, args ...string) (string, int, error) {
				gotArgs = append([]string{name}, args...)
				return "", 0, nil
			}
			a.HandleOp(AgentOpRequest{RequestID: "req-1", Action: "logs", Params: tc.params})
			rec.wait(t, 1)
			if strings.Join(gotArgs, " ") != "journalctl -u cbnode -n "+tc.want+" --no-pager" {
				t.Errorf("args = %v, want -n %s", gotArgs, tc.want)
			}
		})
	}
}

func TestAgentOps_LogsUnsupported(t *testing.T) {
	rec := &ackRecorder{}
	ws := newConnectedWS(t, rec)
	exits := make(chan int, 4)
	a := newTestOps(t, ws, "v1.0.0", exits)
	// lookPath default returns not-found → journalctl unavailable.
	a.HandleOp(AgentOpRequest{RequestID: "req-1", Action: "logs"})
	ack := rec.wait(t, 1)[0]
	if ack.Status != "unsupported" {
		t.Fatalf("logs ack = %+v, want unsupported when journalctl missing", ack)
	}
	assertNoExit(t, exits)
}

// ─── probe ──────────────────────────────────────────────────────────────────

func TestAgentOps_ProbeCustomTarget(t *testing.T) {
	rec := &ackRecorder{}
	ws := newConnectedWS(t, rec)
	exits := make(chan int, 4)
	a := newTestOps(t, ws, "v1.0.0", exits)
	a.probeResolve = func(ctx context.Context, host string) ([]string, error) {
		if host != "example.com" {
			t.Errorf("resolve host = %q, want example.com", host)
		}
		return []string{"93.184.216.34"}, nil
	}
	var dialAddrs []string
	a.probeDial = func(network, address string, timeout time.Duration) (net.Conn, error) {
		dialAddrs = append(dialAddrs, address)
		if timeout != time.Second {
			t.Errorf("dial timeout = %v, want 1s", timeout)
		}
		c1, c2 := net.Pipe()
		c2.Close()
		return c1, nil
	}

	a.HandleOp(AgentOpRequest{RequestID: "req-1", Action: "probe", Params: map[string]any{"target": "example.com:443"}})

	ack := rec.wait(t, 1)[0]
	if ack.Status != "succeeded" {
		t.Fatalf("probe ack = %+v, want succeeded", ack)
	}
	if len(dialAddrs) != 5 {
		t.Fatalf("dial attempts = %d, want 5", len(dialAddrs))
	}
	for _, addr := range dialAddrs {
		if addr != "93.184.216.34:443" {
			t.Errorf("dial addr = %q, want resolved IP:port", addr)
		}
	}
	for _, want := range []string{"resolved_ip: 93.184.216.34", "success: 5/5", "loss_rate: 0.0%", "latency_ms min/avg/max:"} {
		if !strings.Contains(ack.Output, want) {
			t.Errorf("probe output missing %q:\n%s", want, ack.Output)
		}
	}
	assertNoExit(t, exits)
}

func TestAgentOps_ProbeInvalidTarget(t *testing.T) {
	for _, target := range []string{"example.com:0", "example.com:99999", "bad host:443", "example.com:abc"} {
		rec := &ackRecorder{}
		ws := newConnectedWS(t, rec)
		exits := make(chan int, 4)
		a := newTestOps(t, ws, "v1.0.0", exits)
		a.HandleOp(AgentOpRequest{RequestID: "req-1", Action: "probe", Params: map[string]any{"target": target}})
		ack := rec.wait(t, 1)[0]
		if ack.Status != "failed" {
			t.Errorf("target %q: ack = %+v, want failed", target, ack)
		}
	}
}

func TestAgentOps_ProbeDNSFailure(t *testing.T) {
	rec := &ackRecorder{}
	ws := newConnectedWS(t, rec)
	exits := make(chan int, 4)
	a := newTestOps(t, ws, "v1.0.0", exits)
	a.probeResolve = func(ctx context.Context, host string) ([]string, error) {
		return nil, fmt.Errorf("no such host")
	}
	a.HandleOp(AgentOpRequest{RequestID: "req-1", Action: "probe", Params: map[string]any{"target": "nx.example.com"}})
	ack := rec.wait(t, 1)[0]
	if ack.Status != "failed" || !strings.Contains(ack.Message, "dns lookup failed") {
		t.Fatalf("probe ack = %+v, want failed mentioning dns lookup", ack)
	}
}

func TestAgentOps_ProbeAllFail(t *testing.T) {
	rec := &ackRecorder{}
	ws := newConnectedWS(t, rec)
	exits := make(chan int, 4)
	a := newTestOps(t, ws, "v1.0.0", exits)
	a.probeDial = func(network, address string, timeout time.Duration) (net.Conn, error) {
		return nil, fmt.Errorf("connection refused")
	}
	a.HandleOp(AgentOpRequest{RequestID: "req-1", Action: "probe", Params: map[string]any{"target": "1.2.3.4:443"}})
	ack := rec.wait(t, 1)[0]
	if ack.Status != "failed" {
		t.Fatalf("probe ack = %+v, want failed when all attempts fail", ack)
	}
	if !strings.Contains(ack.Output, "success: 0/5") || !strings.Contains(ack.Output, "loss_rate: 100.0%") {
		t.Errorf("probe output must report 0/5 and 100%% loss:\n%s", ack.Output)
	}
}

func TestAgentOps_ProbeDefault(t *testing.T) {
	egress := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "fl=1\nip=203.0.113.7\n")
	}))
	defer egress.Close()
	site := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer site.Close()

	rec := &ackRecorder{}
	ws := newConnectedWS(t, rec)
	exits := make(chan int, 4)
	a := newTestOps(t, ws, "v1.0.0", exits)
	a.probeEgressURL = egress.URL
	a.probeSites = []string{strings.TrimPrefix(site.URL, "https://")}

	a.HandleOp(AgentOpRequest{RequestID: "req-1", Action: "probe"})

	ack := rec.wait(t, 1)[0]
	if ack.Status != "succeeded" {
		t.Fatalf("default probe ack = %+v, want succeeded", ack)
	}
	if !strings.Contains(ack.Output, "egress_ipv4: 203.0.113.7") {
		t.Errorf("default probe output missing egress_ipv4:\n%s", ack.Output)
	}
	if !strings.Contains(ack.Output, "egress_ipv6: unavailable") {
		t.Errorf("default probe output must report egress_ipv6 unavailable on tcp4-only loopback:\n%s", ack.Output)
	}
	if !strings.Contains(ack.Output, "site "+strings.TrimPrefix(site.URL, "https://")+":") {
		t.Errorf("default probe output missing site latency:\n%s", ack.Output)
	}
	assertNoExit(t, exits)
}

// ─── sys_upgrade ────────────────────────────────────────────────────────────

func TestAgentOps_SysUpgrade(t *testing.T) {
	rec := &ackRecorder{}
	ws := newConnectedWS(t, rec)
	exits := make(chan int, 4)
	a := newTestOps(t, ws, "v1.0.0", exits)
	a.lookPath = func(name string) (string, error) { return "/usr/bin/" + name, nil }
	if err := os.WriteFile(a.rebootRequiredPath, []byte(""), 0o644); err != nil {
		t.Fatal(err)
	}
	var cmds []string
	a.execCommand = func(ctx context.Context, name string, args ...string) (string, int, error) {
		cmds = append(cmds, name+" "+strings.Join(args, " "))
		return "ok\n", 0, nil
	}

	a.HandleOp(AgentOpRequest{RequestID: "req-1", Action: "sys_upgrade"})

	acks := rec.wait(t, 2)
	if acks[0].Status != "running" {
		t.Fatalf("first sys_upgrade ack = %+v, want running", acks[0])
	}
	final := acks[1]
	if final.Status != "succeeded" || !final.RebootRequired || final.ExitCode != 0 {
		t.Fatalf("final sys_upgrade ack = %+v, want succeeded/reboot_required/exit 0", final)
	}
	if len(cmds) != 2 || cmds[0] != "apt-get update" {
		t.Fatalf("commands = %v, want apt-get update then full-upgrade", cmds)
	}
	if !strings.Contains(cmds[1], "full-upgrade") ||
		!strings.Contains(cmds[1], "Dpkg::Options::=--force-confdef") ||
		!strings.Contains(cmds[1], "Dpkg::Options::=--force-confold") {
		t.Errorf("full-upgrade command = %q, missing required Dpkg options", cmds[1])
	}
	assertNoExit(t, exits) // never auto-reboot
}

func TestAgentOps_SysUpgradeUnsupported(t *testing.T) {
	rec := &ackRecorder{}
	ws := newConnectedWS(t, rec)
	exits := make(chan int, 4)
	a := newTestOps(t, ws, "v1.0.0", exits)
	// lookPath default: apt-get not found.
	a.HandleOp(AgentOpRequest{RequestID: "req-1", Action: "sys_upgrade"})
	ack := rec.wait(t, 1)[0]
	if ack.Status != "unsupported" {
		t.Fatalf("sys_upgrade ack = %+v, want unsupported without apt-get", ack)
	}
	assertNoExit(t, exits)
}

func TestAgentOps_SysUpgradeFailure(t *testing.T) {
	rec := &ackRecorder{}
	ws := newConnectedWS(t, rec)
	exits := make(chan int, 4)
	a := newTestOps(t, ws, "v1.0.0", exits)
	a.lookPath = func(name string) (string, error) { return "/usr/bin/" + name, nil }
	a.execCommand = func(ctx context.Context, name string, args ...string) (string, int, error) {
		if len(args) > 0 && args[0] == "update" {
			return "", 0, nil
		}
		return "E: broken\n", 100, fmt.Errorf("exit 100")
	}
	a.HandleOp(AgentOpRequest{RequestID: "req-1", Action: "sys_upgrade"})
	acks := rec.wait(t, 2)
	final := acks[1]
	if final.Status != "failed" || final.ExitCode != 100 {
		t.Fatalf("sys_upgrade ack = %+v, want failed exit 100", final)
	}
	if final.RebootRequired {
		t.Error("reboot_required must be false when marker absent")
	}
	assertNoExit(t, exits)
}

// ─── upgrade (self-upgrade) ─────────────────────────────────────────────────

// fakeReleaseServer simulates the GitHub release API + asset downloads.
func fakeReleaseServer(t *testing.T, newBin []byte, checksumFor []byte, omitChecksums bool, lookupPaths *[]string, pathsMu *sync.Mutex) *httptest.Server {
	t.Helper()
	assetName := releaseAssetName()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if pathsMu != nil {
			pathsMu.Lock()
			*lookupPaths = append(*lookupPaths, r.URL.Path)
			pathsMu.Unlock()
		}
		switch r.URL.Path {
		case "/releases/latest", "/releases/tags/v2.0.0":
			assets := []map[string]any{
				{"name": assetName, "browser_download_url": "http://" + r.Host + "/download/binary"},
			}
			if !omitChecksums {
				assets = append(assets, map[string]any{
					"name": "checksums.txt", "browser_download_url": "http://" + r.Host + "/download/checksums.txt",
				})
			}
			json.NewEncoder(w).Encode(map[string]any{"tag_name": "v2.0.0", "assets": assets})
		case "/download/binary":
			w.Write(newBin)
		case "/download/checksums.txt":
			sum := sha256.Sum256(checksumFor)
			fmt.Fprintf(w, "%s  %s\n", hex.EncodeToString(sum[:]), assetName)
		default:
			http.NotFound(w, r)
		}
	}))
}

func TestAgentOps_UpgradeSuccess(t *testing.T) {
	for _, tc := range []struct {
		name       string
		version    string
		wantLookup string
	}{
		{"latest", "", "/releases/latest"},
		{"pinned_tag", "v2.0.0", "/releases/tags/v2.0.0"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := &ackRecorder{}
			ws := newConnectedWS(t, rec)
			exits := make(chan int, 4)
			a := newTestOps(t, ws, "v1.0.0", exits)
			exePath, _ := a.executablePath()
			newBin := []byte("new-binary-v2")

			var pathsMu sync.Mutex
			var lookupPaths []string
			gh := fakeReleaseServer(t, newBin, newBin, false, &lookupPaths, &pathsMu)
			defer gh.Close()
			a.apiBase = gh.URL

			a.HandleOp(AgentOpRequest{RequestID: "req-1", Action: "upgrade", Params: map[string]any{"version": tc.version}})

			acks := rec.wait(t, 2)
			if acks[0].Status != "running" {
				t.Fatalf("first upgrade ack = %+v, want running", acks[0])
			}
			final := acks[1]
			if final.Status != "accepted" || final.TargetVersion != "v2.0.0" ||
				final.CurrentVersion != "v1.0.0" || final.Message != "binary replaced; restarting to verify" {
				t.Fatalf("upgrade ack = %+v, want accepted v1.0.0 -> v2.0.0", final)
			}
			if rec.find("req-1", "succeeded") != nil {
				t.Fatal("upgrade must not report succeeded before the new version starts")
			}
			pending, err := LoadPendingUpgrade(a.pendingUpgradePath)
			if err != nil || pending == nil || pending.TargetVersion != "v2.0.0" {
				t.Fatalf("pending upgrade = %+v err=%v, want target v2.0.0", pending, err)
			}
			assertExitZero(t, exits)

			got, err := os.ReadFile(exePath)
			if err != nil || string(got) != string(newBin) {
				t.Fatalf("replaced binary = %q err=%v, want %q", got, err, newBin)
			}
			info, err := os.Stat(exePath)
			if err != nil || info.Mode().Perm() != 0o755 {
				t.Errorf("binary mode = %v err=%v, want 0755", info.Mode(), err)
			}
			assertNoUpgradeTempFiles(t, filepath.Dir(exePath))

			pathsMu.Lock()
			defer pathsMu.Unlock()
			found := false
			for _, p := range lookupPaths {
				if p == tc.wantLookup {
					found = true
				}
			}
			if !found {
				t.Errorf("release lookup %s not performed, paths = %v", tc.wantLookup, lookupPaths)
			}
		})
	}
}

func TestAgentOps_UpgradeReportsAcceptedNotSucceeded(t *testing.T) {
	rec := &ackRecorder{}
	ws := newConnectedWS(t, rec)
	exits := make(chan int, 4)
	a := newTestOps(t, ws, "v1.0.0", exits)
	exePath, _ := a.executablePath()
	newBin := []byte("new-binary-v2")

	gh := fakeReleaseServer(t, newBin, newBin, false, nil, nil)
	defer gh.Close()
	a.apiBase = gh.URL

	a.HandleOp(AgentOpRequest{RequestID: "req-accepted", Action: "upgrade"})

	acks := rec.wait(t, 2)
	if acks[0].Status != "running" {
		t.Fatalf("first upgrade ack = %+v, want running", acks[0])
	}
	final := acks[1]
	if final.Status != "accepted" || final.TargetVersion != "v2.0.0" ||
		final.Message != "binary replaced; restarting to verify" {
		t.Fatalf("upgrade ack = %+v, want accepted/v2.0.0", final)
	}
	if rec.find("req-accepted", "succeeded") != nil {
		t.Fatal("replaced binary must not be reported as succeeded before restart verification")
	}
	pending, err := LoadPendingUpgrade(a.pendingUpgradePath)
	if err != nil || pending == nil {
		t.Fatalf("pending upgrade = %+v err=%v, want a marker", pending, err)
	}
	if pending.RequestID != "req-accepted" || pending.TargetVersion != "v2.0.0" || pending.StartedAt.IsZero() {
		t.Fatalf("pending upgrade = %+v, want request-id/accepted/v2.0.0/started-at", pending)
	}
	assertExitZero(t, exits)
	if got, err := os.ReadFile(exePath); err != nil || string(got) != string(newBin) {
		t.Fatalf("replaced binary = %q err=%v, want %q", got, err, newBin)
	}
}

func TestAgentOps_UpgradeChecksumMismatch(t *testing.T) {
	rec := &ackRecorder{}
	ws := newConnectedWS(t, rec)
	exits := make(chan int, 4)
	a := newTestOps(t, ws, "v1.0.0", exits)
	exePath, _ := a.executablePath()
	if err := os.WriteFile(exePath, []byte("old-binary"), 0o755); err != nil {
		t.Fatal(err)
	}
	gh := fakeReleaseServer(t, []byte("new-binary-v2"), []byte("not-the-downloaded-content"), false, nil, nil)
	defer gh.Close()
	a.apiBase = gh.URL

	a.HandleOp(AgentOpRequest{RequestID: "req-1", Action: "upgrade"})

	acks := rec.wait(t, 2)
	final := acks[1]
	if final.Status != "failed" || !strings.Contains(final.Message, "checksum mismatch") {
		t.Fatalf("upgrade ack = %+v, want failed mentioning checksum mismatch", final)
	}
	assertNoExit(t, exits)
	got, _ := os.ReadFile(exePath)
	if string(got) != "old-binary" {
		t.Fatalf("original binary must survive checksum failure: %q", got)
	}
	if pending, err := LoadPendingUpgrade(a.pendingUpgradePath); err != nil || pending != nil {
		t.Fatalf("checksum failure wrote pending upgrade %+v (err=%v)", pending, err)
	}
	assertNoUpgradeTempFiles(t, filepath.Dir(exePath))
}

func TestAgentOps_UpgradeMissingChecksumsAsset(t *testing.T) {
	rec := &ackRecorder{}
	ws := newConnectedWS(t, rec)
	exits := make(chan int, 4)
	a := newTestOps(t, ws, "v1.0.0", exits)
	exePath, _ := a.executablePath()
	if err := os.WriteFile(exePath, []byte("old-binary"), 0o755); err != nil {
		t.Fatal(err)
	}
	gh := fakeReleaseServer(t, []byte("new-binary-v2"), nil, true, nil, nil)
	defer gh.Close()
	a.apiBase = gh.URL

	a.HandleOp(AgentOpRequest{RequestID: "req-1", Action: "upgrade"})

	acks := rec.wait(t, 2)
	final := acks[1]
	if final.Status != "failed" || !strings.Contains(final.Message, "checksums.txt") {
		t.Fatalf("upgrade ack = %+v, want failed mentioning checksums.txt", final)
	}
	assertNoExit(t, exits)
	got, _ := os.ReadFile(exePath)
	if string(got) != "old-binary" {
		t.Fatalf("original binary must survive: %q", got)
	}
	if pending, err := LoadPendingUpgrade(a.pendingUpgradePath); err != nil || pending != nil {
		t.Fatalf("checksum lookup failure wrote pending upgrade %+v (err=%v)", pending, err)
	}
}

// ─── reboot ─────────────────────────────────────────────────────────────────

func TestAgentOps_Reboot(t *testing.T) {
	rec := &ackRecorder{}
	ws := newConnectedWS(t, rec)
	exits := make(chan int, 4)
	a := newTestOps(t, ws, "v1.0.0", exits)
	var cmds []string
	a.execCommand = func(ctx context.Context, name string, args ...string) (string, int, error) {
		cmds = append(cmds, strings.TrimSpace(name+" "+strings.Join(args, " ")))
		return "", 0, nil
	}

	a.HandleOp(AgentOpRequest{RequestID: "req-1", Action: "reboot"})

	ack := rec.wait(t, 1)[0]
	if ack.Status != "accepted" || ack.Message != "rebooting host" {
		t.Fatalf("reboot ack = %+v, want accepted/rebooting host", ack)
	}
	assertExitZero(t, exits)
	if len(cmds) != 2 || cmds[0] != "sync" || cmds[1] != "systemctl reboot" {
		t.Errorf("reboot commands = %v, want sync then systemctl reboot", cmds)
	}
}

func TestAgentOps_RebootFallback(t *testing.T) {
	rec := &ackRecorder{}
	ws := newConnectedWS(t, rec)
	exits := make(chan int, 4)
	a := newTestOps(t, ws, "v1.0.0", exits)
	var cmds []string
	a.execCommand = func(ctx context.Context, name string, args ...string) (string, int, error) {
		cmds = append(cmds, name+" "+strings.Join(args, " "))
		if name == "systemctl" {
			return "", 1, fmt.Errorf("systemctl unavailable")
		}
		return "", 0, nil
	}
	a.HandleOp(AgentOpRequest{RequestID: "req-1", Action: "reboot"})
	rec.wait(t, 1)
	assertExitZero(t, exits)
	if cmds[len(cmds)-1] != "/sbin/reboot " && cmds[len(cmds)-1] != "/sbin/reboot" {
		t.Errorf("reboot commands = %v, want /sbin/reboot fallback", cmds)
	}
}

func TestAgentOps_RebootFailure(t *testing.T) {
	rec := &ackRecorder{}
	ws := newConnectedWS(t, rec)
	exits := make(chan int, 4)
	a := newTestOps(t, ws, "v1.0.0", exits)
	a.execCommand = func(ctx context.Context, name string, args ...string) (string, int, error) {
		if name == "sync" {
			return "", 0, nil
		}
		return "", 1, fmt.Errorf("reboot denied")
	}
	a.HandleOp(AgentOpRequest{RequestID: "req-1", Action: "reboot"})
	acks := rec.wait(t, 2)
	if acks[1].Status != "failed" {
		t.Fatalf("reboot ack = %+v, want failed when both reboot commands fail", acks[1])
	}
	assertNoExit(t, exits)
}

// ─── uninstall ──────────────────────────────────────────────────────────────

func TestAgentOps_Uninstall(t *testing.T) {
	rec := &ackRecorder{}
	ws := newConnectedWS(t, rec)
	exits := make(chan int, 4)
	a := newTestOps(t, ws, "v1.0.0", exits)

	// Create the whitelisted artifacts inside the temp dir.
	exePath, _ := a.executablePath()
	for _, p := range []string{a.servicePath, exePath} {
		if err := os.WriteFile(p, []byte("x"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.MkdirAll(filepath.Join(a.etcDir, "certs"), 0o755); err != nil {
		t.Fatal(err)
	}

	a.lookPath = func(name string) (string, error) {
		if name == "systemd-run" {
			return "/usr/bin/systemd-run", nil
		}
		return "", fmt.Errorf("not found: %s", name)
	}
	var cmds []string
	a.execCommand = func(ctx context.Context, name string, args ...string) (string, int, error) {
		cmds = append(cmds, strings.TrimSpace(name+" "+strings.Join(args, " ")))
		return "", 0, nil
	}

	a.HandleOp(AgentOpRequest{RequestID: "req-1", Action: "uninstall"})

	acks := rec.wait(t, 2)
	if acks[0].Status != "accepted" || acks[0].Message != "uninstalling cbnode" {
		t.Fatalf("first uninstall ack = %+v, want accepted/uninstalling cbnode", acks[0])
	}
	if acks[1].Status != "succeeded" {
		t.Fatalf("final uninstall ack = %+v, want succeeded", acks[1])
	}
	assertExitZero(t, exits)

	for _, p := range []string{a.servicePath, exePath, a.etcDir} {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Errorf("uninstall must remove %s (err=%v)", p, err)
		}
	}
	wantCmds := []string{
		"systemctl disable cbnode.service",
		"systemctl daemon-reload",
		"systemctl reset-failed cbnode.service",
		"systemd-run --no-block --on-active=1 --quiet systemctl stop cbnode.service",
	}
	if len(cmds) != len(wantCmds) {
		t.Fatalf("uninstall commands = %v, want %v", cmds, wantCmds)
	}
	for i := range wantCmds {
		if cmds[i] != wantCmds[i] {
			t.Errorf("uninstall command[%d] = %q, want %q", i, cmds[i], wantCmds[i])
		}
	}
}

// Uninstall must drop the pending-upgrade marker before exiting: otherwise a
// reinstall would see the old request_id and could emit a stale success ack.
// An empty state directory is removed as well, while unrelated state is kept.
func TestAgentOps_UninstallClearsPendingUpgradeMarker(t *testing.T) {
	tests := []struct {
		name        string
		keepState   bool
		wantStateOK bool
	}{
		{name: "empty state dir removed", wantStateOK: false},
		{name: "non-empty state dir preserved", keepState: true, wantStateOK: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			rec := &ackRecorder{}
			ws := newConnectedWS(t, rec)
			exits := make(chan int, 1)
			a := newTestOps(t, ws, "v1.0.0", exits)
			a.execCommand = func(context.Context, string, ...string) (string, int, error) {
				return "", 0, nil
			}

			stateDir := filepath.Join(filepath.Dir(a.pendingUpgradePath), "var-lib-cbnode")
			a.pendingUpgradePath = filepath.Join(stateDir, "upgrade-pending.json")
			if err := SavePendingUpgrade(a.pendingUpgradePath, PendingUpgrade{
				RequestID:     "req-stale",
				TargetVersion: "v1.1.0",
				StartedAt:     time.Now(),
			}); err != nil {
				t.Fatalf("seed pending upgrade: %v", err)
			}
			if tc.keepState {
				if err := os.WriteFile(filepath.Join(stateDir, "keep.txt"), []byte("state"), 0o600); err != nil {
					t.Fatal(err)
				}
			}

			a.HandleOp(AgentOpRequest{RequestID: "req-uninstall", Action: ActionUninstall})
			acks := rec.wait(t, 2)
			if acks[1].Status != "succeeded" {
				t.Fatalf("final uninstall ack = %+v, want succeeded", acks[1])
			}
			assertExitZero(t, exits)

			if _, err := os.Stat(a.pendingUpgradePath); !os.IsNotExist(err) {
				t.Fatalf("uninstall must remove the pending upgrade marker (err=%v)", err)
			}
			_, err := os.Stat(stateDir)
			if tc.wantStateOK {
				if err != nil {
					t.Fatalf("non-empty state dir must be preserved: %v", err)
				}
				if _, err := os.Stat(filepath.Join(stateDir, "keep.txt")); err != nil {
					t.Fatalf("unrelated state file must be preserved: %v", err)
				}
				return
			}
			if !os.IsNotExist(err) {
				t.Fatalf("empty state dir must be removed (err=%v)", err)
			}
		})
	}
}

// ─── maintenance concurrency lock ───────────────────────────────────────────

func TestAgentOps_MaintenanceLock(t *testing.T) {
	rec := &ackRecorder{}
	ws := newConnectedWS(t, rec)
	exits := make(chan int, 4)
	a := newTestOps(t, ws, "v1.0.0", exits)
	a.lookPath = func(name string) (string, error) { return "/usr/bin/" + name, nil }

	gate := make(chan struct{})
	var gateOnce sync.Once
	closeGate := func() { gateOnce.Do(func() { close(gate) }) }
	defer closeGate()
	started := make(chan struct{}, 1)
	a.execCommand = func(ctx context.Context, name string, args ...string) (string, int, error) {
		select {
		case started <- struct{}{}:
		default:
		}
		<-gate
		return "", 0, nil
	}

	go a.HandleOp(AgentOpRequest{RequestID: "req-1", Action: "sys_upgrade"})
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("sys_upgrade never reached exec")
	}

	// While sys_upgrade holds the lock, every other maintenance action is rejected.
	for _, action := range []string{"upgrade", "reboot", "uninstall", "sys_upgrade"} {
		a.HandleOp(AgentOpRequest{RequestID: "dup-" + action, Action: action})
	}
	acks := rec.wait(t, 5) // 1 running + 4 busy failures
	for _, action := range []string{"upgrade", "reboot", "uninstall", "sys_upgrade"} {
		dup := rec.find("dup-"+action, "failed")
		if dup == nil || dup.Message != "another maintenance operation is already running" {
			t.Errorf("duplicate %s ack = %+v, want busy failure", action, dup)
		}
	}
	assertNoExit(t, exits)

	closeGate()
	// The original sys_upgrade finishes (running + succeeded already counted).
	deadline := time.Now().Add(3 * time.Second)
	for rec.find("req-1", "succeeded") == nil {
		if time.Now().After(deadline) {
			t.Fatal("sys_upgrade never completed after gate release")
		}
		time.Sleep(5 * time.Millisecond)
	}
	_ = acks
}

// TestAgentOps_MaintenanceUsesHostLock verifies that the in-process atomic
// alone is not enough: a lock held by another AgentOps instance (e.g. the old
// orchestrator across reload, or a shell installer) must reject the action, and
// a later request must be able to run once the host lock is released.
func TestAgentOps_MaintenanceUsesHostLock(t *testing.T) {
	rec := &ackRecorder{}
	ws := newConnectedWS(t, rec)
	exits := make(chan int, 4)
	a := newTestOps(t, ws, "v1.0.0", exits)
	a.lookPath = func(name string) (string, error) { return "/usr/bin/" + name, nil }

	var cmdsMu sync.Mutex
	var cmds []string
	a.execCommand = func(ctx context.Context, name string, args ...string) (string, int, error) {
		cmdsMu.Lock()
		cmds = append(cmds, name+" "+strings.Join(args, " "))
		cmdsMu.Unlock()
		return "ok\n", 0, nil
	}

	holder := NewHostMaintenanceLock(a.hostLockPath)
	release, ok, err := holder.TryAcquire()
	if err != nil || !ok {
		t.Fatalf("pre-acquire host lock = (%v, %v), want held", ok, err)
	}

	a.HandleOp(AgentOpRequest{RequestID: "req-held", Action: "sys_upgrade"})
	ack := rec.wait(t, 1)[0]
	if ack.Status != "failed" || ack.Message != "another maintenance operation is running on this host" {
		t.Fatalf("sys_upgrade ack = %+v, want failed host-lock message", ack)
	}
	if a.maintenance.Load() {
		t.Fatal("maintenance bit still set after host-lock rejection")
	}
	cmdsMu.Lock()
	ran := len(cmds)
	cmdsMu.Unlock()
	if ran != 0 {
		t.Fatalf("handler executed %d commands while host lock was held", ran)
	}
	assertNoExit(t, exits)

	release()

	a.HandleOp(AgentOpRequest{RequestID: "req-free", Action: "sys_upgrade"})
	rec.wait(t, 3) // failed + running + succeeded
	if rec.find("req-free", "running") == nil || rec.find("req-free", "succeeded") == nil {
		t.Fatalf("sys_upgrade did not run after host lock release: %+v", rec.snapshot())
	}
	cmdsMu.Lock()
	ran = len(cmds)
	cmdsMu.Unlock()
	if ran != 2 {
		t.Fatalf("handler executed %d commands after host lock release, want 2", ran)
	}
	assertNoExit(t, exits)
}

// P2-17: non-maintenance operations are bounded; overflow is rejected instead
// of spawning unbounded sysinfo/logs/probe work.
func TestAgentOps_NonMaintenanceConcurrencyLimit(t *testing.T) {
	rec := &ackRecorder{}
	ws := newConnectedWS(t, rec)
	exits := make(chan int, 4)
	a := newTestOps(t, ws, "v1.0.0", exits)

	gate := make(chan struct{})
	var gateOnce sync.Once
	closeGate := func() { gateOnce.Do(func() { close(gate) }) }
	defer closeGate()
	started := make(chan struct{}, maxConcurrentAgentOps)
	a.collectResources = func() (uint64, uint64, uint64, uint64) {
		started <- struct{}{}
		<-gate
		return 0, 0, 0, 0
	}

	for i := 0; i < maxConcurrentAgentOps; i++ {
		go a.HandleOp(AgentOpRequest{RequestID: fmt.Sprintf("req-%d", i), Action: "sysinfo"})
	}
	for i := 0; i < maxConcurrentAgentOps; i++ {
		select {
		case <-started:
		case <-time.After(3 * time.Second):
			t.Fatal("sysinfo handlers did not start")
		}
	}

	a.HandleOp(AgentOpRequest{RequestID: "req-overflow", Action: "sysinfo"})
	rec.wait(t, 1) // the overflow ack is the only one until the gate opens
	if ack := rec.find("req-overflow", "failed"); ack == nil || ack.Message != "too many concurrent operations" {
		t.Fatalf("overflow ack = %+v, want failed/too many concurrent operations", ack)
	}
	assertNoExit(t, exits)

	closeGate()
	rec.wait(t, maxConcurrentAgentOps+1)
}

// P2-16: getJSON and downloadBytes must carry the caller ctx so the upgrade
// deadline covers release lookup and checksum download as well.
func TestAgentOps_HTTPHelpersHonorContext(t *testing.T) {
	reached := make(chan struct{}, 4)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case reached <- struct{}{}:
		default:
		}
		<-r.Context().Done()
	}))
	defer srv.Close()

	a := NewAgentOps(nil, "")
	a.httpClient = &http.Client{Timeout: 10 * time.Second}

	jsonCtx, cancelJSON := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancelJSON()
	var out map[string]any
	if err := a.getJSON(jsonCtx, srv.URL, &out); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("getJSON error = %v, want context deadline exceeded", err)
	}

	dlCtx, cancelDownload := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancelDownload()
	if _, err := a.downloadBytes(dlCtx, srv.URL+"/checksums.txt"); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("downloadBytes error = %v, want context deadline exceeded", err)
	}
}

// ─── output truncation ──────────────────────────────────────────────────────
func TestTailBufferKeepsLastBytes(t *testing.T) {
	buf := newTailBuffer(8)
	for _, chunk := range []string{"012345", "6789abc"} {
		if n, err := buf.Write([]byte(chunk)); err != nil || n != len(chunk) {
			t.Fatalf("Write(%q) = %d, %v", chunk, n, err)
		}
	}
	if got, want := buf.String(), "56789abc"; got != want {
		t.Fatalf("tail = %q, want %q", got, want)
	}
	if got := len(buf.String()); got != 8 {
		t.Fatalf("tail length = %d, want 8", got)
	}

	// A single write larger than the limit also keeps only its tail.
	buf = newTailBuffer(4)
	if _, err := buf.Write([]byte("abcdefghij")); err != nil {
		t.Fatal(err)
	}
	if got, want := buf.String(), "ghij"; got != want {
		t.Fatalf("single-write tail = %q, want %q", got, want)
	}

	// Writes below the limit are retained verbatim.
	buf = newTailBuffer(16)
	if _, err := buf.Write([]byte("short")); err != nil {
		t.Fatal(err)
	}
	if got, want := buf.String(), "short"; got != want {
		t.Fatalf("short-write tail = %q, want %q", got, want)
	}
}

// TestTailBufferConcurrentWrites exercises the mutex required because stdout
// and stderr may be copied into the same buffer concurrently.
func TestTailBufferConcurrentWrites(t *testing.T) {
	const limit = 1024
	buf := newTailBuffer(limit)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 100; j++ {
				if _, err := buf.Write([]byte("0123456789")); err != nil {
					t.Errorf("concurrent Write: %v", err)
					return
				}
			}
		}()
	}
	wg.Wait()
	if got := len(buf.String()); got != limit {
		t.Fatalf("tail length = %d, want %d", got, limit)
	}
}

func TestTruncateTail(t *testing.T) {
	if got := truncateTail("abc", 10); got != "abc" {
		t.Errorf("short string changed: %q", got)
	}
	long := strings.Repeat("x", 40000) + "TAIL"
	got := truncateTail(long, agentOpOutputLimit)
	if len(got) != agentOpOutputLimit {
		t.Errorf("truncated length = %d, want %d", len(got), agentOpOutputLimit)
	}
	if !strings.HasSuffix(got, "TAIL") {
		t.Error("truncation must keep the tail")
	}
}

// TestDefaultExecCommandCapsOutput guards against buffering a command's whole
// output before truncation: the executor must discard the head while the
// command is still producing output and return at most agentOpOutputLimit bytes.
func TestDefaultExecCommandCapsOutput(t *testing.T) {
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skipf("sh unavailable: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	out, code, err := defaultExecCommand(ctx, "sh", "-c", "yes x | head -c 200000")
	if err != nil {
		t.Fatalf("defaultExecCommand: %v (exit code %d)", err, code)
	}
	if code != 0 {
		t.Fatalf("exit code = %d, want 0", code)
	}
	if len(out) != agentOpOutputLimit {
		t.Fatalf("output length = %d, want %d (head must be discarded)", len(out), agentOpOutputLimit)
	}
}

// P3-1: a cut inside a multi-byte rune must skip UTF-8 continuation bytes so
// the truncated agent output is not invalid UTF-8.
func TestTruncateTailUTF8Boundary(t *testing.T) {
	// "prefix" (6 bytes) + emoji (4 bytes) + "tail" (4 bytes) = 14 bytes.
	// Keeping the last 7 bytes starts at the second byte of the emoji.
	got := truncateTail("prefix😀tail", 7)
	if got != "tail" {
		t.Fatalf("truncateTail = %q, want %q", got, "tail")
	}
	if !utf8.ValidString(got) {
		t.Fatalf("truncated output is not valid UTF-8: %q", got)
	}
}

// ─── P1 regression: terminal ack flushed while the shared WS is alive ───────

// TestAgentOps_UninstallTerminalAckWhileWSAlive guards the shutdown ordering:
// stop nodes (WS kept alive) → uninstall → terminal agent.ack delivered to the
// panel → only then requestExit. Covers both succeeded and failed outcomes.
func TestAgentOps_UninstallTerminalAckWhileWSAlive(t *testing.T) {
	for _, tc := range []struct {
		name       string
		execFail   bool
		wantStatus string
	}{
		{"succeeded", false, "succeeded"},
		{"failed", true, "failed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := &ackRecorder{}
			ws := newConnectedWS(t, rec)
			exits := make(chan int, 4)
			a := newTestOps(t, ws, "v1.0.0", exits)

			var order []string
			a.stopNodes = func() {
				if !ws.IsConnected() {
					t.Error("shared WS must stay alive while nodes are stopped")
				}
				order = append(order, "stopNodes")
			}
			a.requestExit = func(code int) {
				if !ws.IsConnected() {
					t.Error("shared WS must stay alive until requestExit tears it down")
				}
				// The terminal receipt must already have reached the panel
				// before the process exits.
				deadline := time.Now().Add(2 * time.Second)
				for rec.find("req-1", tc.wantStatus) == nil {
					if time.Now().After(deadline) {
						t.Errorf("terminal %s ack not delivered before exit", tc.wantStatus)
						break
					}
					time.Sleep(5 * time.Millisecond)
				}
				order = append(order, "exit")
				exits <- code
			}
			a.execCommand = func(ctx context.Context, name string, args ...string) (string, int, error) {
				if tc.execFail {
					return "", 1, fmt.Errorf("permission denied")
				}
				return "", 0, nil
			}

			a.HandleOp(AgentOpRequest{RequestID: "req-1", Action: "uninstall"})

			acks := rec.wait(t, 2)
			if acks[1].Status != tc.wantStatus {
				t.Fatalf("terminal uninstall ack = %+v, want %s", acks[1], tc.wantStatus)
			}
			assertExitZero(t, exits)
			if len(order) != 2 || order[0] != "stopNodes" || order[1] != "exit" {
				t.Fatalf("shutdown order = %v, want [stopNodes exit]", order)
			}
		})
	}
}

// TestAgentOps_RebootFailureAckWhileWSAlive guards the reboot failure path:
// nodes are stopped but the shared WS stays up, so the terminal "failed" ack
// actually reaches the panel and the process keeps running.
func TestAgentOps_RebootFailureAckWhileWSAlive(t *testing.T) {
	rec := &ackRecorder{}
	ws := newConnectedWS(t, rec)
	exits := make(chan int, 4)
	a := newTestOps(t, ws, "v1.0.0", exits)
	a.stopNodes = func() {
		if !ws.IsConnected() {
			t.Error("shared WS must stay alive while nodes are stopped")
		}
	}
	a.execCommand = func(ctx context.Context, name string, args ...string) (string, int, error) {
		if name == "sync" {
			return "", 0, nil
		}
		return "", 1, fmt.Errorf("reboot denied")
	}

	a.HandleOp(AgentOpRequest{RequestID: "req-1", Action: "reboot"})

	acks := rec.wait(t, 2)
	if acks[1].Status != "failed" {
		t.Fatalf("terminal reboot ack = %+v, want failed", acks[1])
	}
	if !ws.IsConnected() {
		t.Error("shared WS must remain alive after a failed reboot")
	}
	assertNoExit(t, exits)
}

func TestMaskSecretsYAMLAndBearer(t *testing.T) {
	input := "token: yaml-secret\n" +
		"password: hunter2\n" +
		"  api_key: abc123\n" +
		"user=alice uuid=11111111-2222-3333-4444-555555555555\n" +
		`{"user":"bob","uuid":"aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"}` + "\n" +
		"Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.payload.signature\n" +
		"Authorization: Basic dXNlcjpwYXNzd29yZA==\n" +
		"level: info\n"
	out := maskSecrets(input)
	for _, leaked := range []string{
		"yaml-secret", "hunter2", "abc123",
		"alice", "11111111-2222-3333-4444-555555555555",
		"bob", "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
		"eyJhbGciOiJIUzI1NiJ9", "dXNlcjpwYXNzd29yZA==",
	} {
		if strings.Contains(out, leaked) {
			t.Errorf("masked output leaked %q:\n%s", leaked, out)
		}
	}
	for _, want := range []string{
		"token: ***", "password: ***", "api_key: ***",
		"user=***", "uuid=***", `"user":"***"`, `"uuid":"***"`,
		"Authorization: Bearer ***", "Authorization: Basic ***",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("masked output missing %q:\n%s", want, out)
		}
	}
	if !strings.Contains(out, "level: info") {
		t.Errorf("non-secret line must be preserved:\n%s", out)
	}
}

// probe must not be usable as an internal port scanner.
func TestAgentOps_ProbeRejectsNonPublicTargets(t *testing.T) {
	targets := []string{
		"127.0.0.1:443",
		"10.0.0.5",
		"192.168.1.1:22",
		"169.254.169.254:80",
		"[::1]:443",
		"[fc00::1]:443",
		"0.0.0.1:80",
		"[::ffff:127.0.0.1]:443",
		"[::]:443",
	}
	for _, target := range targets {
		rec := &ackRecorder{}
		ws := newConnectedWS(t, rec)
		exits := make(chan int, 4)
		a := newTestOps(t, ws, "v1.0.0", exits)
		a.probeDial = func(network, address string, timeout time.Duration) (net.Conn, error) {
			t.Errorf("target %q: probe dialed non-public %s", target, address)
			return nil, fmt.Errorf("must not dial")
		}
		a.HandleOp(AgentOpRequest{RequestID: "req-1", Action: "probe", Params: map[string]any{"target": target}})
		ack := rec.wait(t, 1)[0]
		if ack.Status != "failed" || !strings.Contains(ack.Message, "non-public") {
			t.Errorf("target %q: ack = %+v, want failed mentioning non-public", target, ack)
		}
	}
}

func TestAgentOps_ProbeRejectsDNSResolvedPrivateIP(t *testing.T) {
	rec := &ackRecorder{}
	ws := newConnectedWS(t, rec)
	exits := make(chan int, 4)
	a := newTestOps(t, ws, "v1.0.0", exits)
	a.probeResolve = func(ctx context.Context, host string) ([]string, error) {
		return []string{"127.0.0.1"}, nil
	}
	a.probeDial = func(network, address string, timeout time.Duration) (net.Conn, error) {
		t.Errorf("probe dialed private DNS result %s", address)
		return nil, fmt.Errorf("must not dial")
	}
	a.HandleOp(AgentOpRequest{RequestID: "req-1", Action: "probe", Params: map[string]any{"target": "internal.example.com:443"}})
	ack := rec.wait(t, 1)[0]
	if ack.Status != "failed" || !strings.Contains(ack.Message, "non-public") {
		t.Fatalf("probe ack = %+v, want failed mentioning non-public", ack)
	}
}

// ─── ack redaction ──────────────────────────────────────────────────────────

// TestSendAckMasksMessageAndOutput is the NODE-027 regression: both fields are
// panel-visible, so sendAck must redact secrets before the 32KB cap and before
// the receipt is cached for replay.
func TestSendAckMasksMessageAndOutput(t *testing.T) {
	rec := &ackRecorder{}
	ws := newConnectedWS(t, rec)
	exits := make(chan int, 4)
	a := newTestOps(t, ws, "v1.0.0", exits)

	const (
		kvSecret   = "kv-secret-value"
		bearer     = "bearer-secret-value"
		jsonSecret = "json-secret-value"
	)
	text := "token=" + kvSecret + "\n" +
		"Authorization: Bearer " + bearer + "\n" +
		`{"password":"` + jsonSecret + `"}` + "\n"
	a.sendAck(panel.AgentAck{
		RequestID: "req-mask", Action: "logs", Status: "succeeded",
		Message: "message: " + text,
		Output:  "output: " + text,
	})

	ack := rec.wait(t, 1)[0]
	for field, got := range map[string]string{"message": ack.Message, "output": ack.Output} {
		for _, leaked := range []string{kvSecret, bearer, jsonSecret} {
			if strings.Contains(got, leaked) {
				t.Errorf("ack %s leaked secret %q: %s", field, leaked, got)
			}
		}
		for _, want := range []string{"token=***", "Authorization: Bearer ***", `"password":"***"`} {
			if !strings.Contains(got, want) {
				t.Errorf("ack %s missing masked form %q: %s", field, want, got)
			}
		}
	}
	assertNoExit(t, exits)
}

// TestSendAckDropsPartialLeadingLineBeforeMasking covers output whose head was
// already cut mid-line (e.g. by the command tail buffer): the incomplete first
// line may contain the tail of a secret key that maskSecrets cannot recognize,
// so it must be discarded before redaction.
func TestSendAckDropsPartialLeadingLineBeforeMasking(t *testing.T) {
	rec := &ackRecorder{}
	ws := newConnectedWS(t, rec)
	exits := make(chan int, 4)
	a := newTestOps(t, ws, "v1.0.0", exits)

	leaked := "value-" + strings.Repeat("z", 64)
	partial := "cret=" + leaked + "\n" // "token=se" was cut off the front
	intact := "token=intact-secret\n"
	filler := strings.Repeat("x", agentOpOutputLimit-len(intact)-64)
	output := partial + intact + filler
	if len(output) < agentOpOutputLimit {
		t.Fatalf("test output length = %d, want >= %d", len(output), agentOpOutputLimit)
	}

	a.sendAck(panel.AgentAck{
		RequestID: "req-partial", Action: "logs", Status: "succeeded", Output: output,
	})

	got := rec.wait(t, 1)[0].Output
	if strings.Contains(got, leaked) {
		t.Errorf("ack output leaked value from a truncated key: %s", got)
	}
	if strings.Contains(got, "intact-secret") {
		t.Errorf("ack output leaked secret on a complete line: %s", got)
	}
	if !strings.Contains(got, "token=***") {
		t.Errorf("ack output lost the complete secret line: %s", got)
	}
	if len(got) > agentOpOutputLimit {
		t.Errorf("ack output length = %d, want <= %d", len(got), agentOpOutputLimit)
	}
	assertNoExit(t, exits)
}

// TestGetJSONErrorMasksBody guards the upgrade HTTP error path: a non-200 body
// must be redacted before it becomes part of an error string (which may later
// reach an ack message or the logs).
func TestGetJSONErrorMasksBody(t *testing.T) {
	const leaked = "leaked-body-token"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		fmt.Fprintf(w, `{"token":%q}`, leaked)
	}))
	defer srv.Close()

	a := NewAgentOps(nil, "")
	var out map[string]any
	err := a.getJSON(context.Background(), srv.URL, &out)
	if err == nil {
		t.Fatal("getJSON succeeded for HTTP 500, want error")
	}
	if strings.Contains(err.Error(), leaked) {
		t.Fatalf("getJSON error leaked response body: %v", err)
	}
	if !strings.Contains(err.Error(), "HTTP 500") || !strings.Contains(err.Error(), `"token":"***"`) {
		t.Fatalf("getJSON error = %v, want status and masked token", err)
	}
}

// TestCachedAckIsAlreadyMasked verifies redaction happens before rememberAck:
// a retried RequestID replays the sanitized receipt, never the raw error text.
func TestCachedAckIsAlreadyMasked(t *testing.T) {
	rec := &ackRecorder{}
	ws := newConnectedWS(t, rec)
	exits := make(chan int, 4)
	a := newTestOps(t, ws, "v1.0.0", exits)

	const leaked = "cached-ack-secret"
	a.probeResolve = func(ctx context.Context, host string) ([]string, error) {
		return nil, fmt.Errorf("resolver token=%s", leaked)
	}
	req := AgentOpRequest{
		RequestID: "req-cache-mask", Action: "probe",
		Params: map[string]any{"target": "nx.example.com"},
	}
	a.HandleOp(req)
	a.HandleOp(req)

	acks := rec.wait(t, 2)
	for i, ack := range acks {
		if strings.Contains(ack.Message, leaked) || strings.Contains(ack.Output, leaked) {
			t.Fatalf("ack[%d] leaked cached secret: %+v", i, ack)
		}
		if !strings.Contains(ack.Message, "token=***") {
			t.Fatalf("ack[%d] message not masked: %+v", i, ack)
		}
	}
	if !reflect.DeepEqual(acks[0], acks[1]) {
		t.Fatalf("replayed ack differs from sanitized original:\nfirst=%+v\nsecond=%+v", acks[0], acks[1])
	}
	assertNoExit(t, exits)
}

// TestCachedAckReplayIsByteIdentical drives the real retry path through
// HandleOp. The first receipt is truncated to the cap after dropping its
// leading line; replaying it through the processing pipeline (the old bug)
// would drop another line and change the receipt.
func TestCachedAckReplayIsByteIdentical(t *testing.T) {
	rec := &ackRecorder{}
	ws := newConnectedWS(t, rec)
	exits := make(chan int, 4)
	a := newTestOps(t, ws, "v1.0.0", exits)

	calls := 0
	a.lookPath = func(name string) (string, error) { return "/bin/true", nil }
	a.execCommand = func(ctx context.Context, name string, args ...string) (string, int, error) {
		calls++
		return "token=secret-value\n" + strings.Repeat("y\n", 40000), 0, nil
	}

	req := AgentOpRequest{RequestID: "req-replay", Action: "logs"}
	a.HandleOp(req)
	a.HandleOp(req)

	if calls != 1 {
		t.Fatalf("handler ran %d times, want 1", calls)
	}
	got := rec.wait(t, 2)
	if got[0].Output != got[1].Output {
		t.Fatalf("replayed ack differs: first=%d bytes second=%d bytes", len(got[0].Output), len(got[1].Output))
	}
	if len(got[1].Output) > agentOpOutputLimit {
		t.Fatalf("replayed ack length = %d, want <= %d", len(got[1].Output), agentOpOutputLimit)
	}
	if strings.Contains(got[1].Output, "secret-value") {
		t.Fatalf("replayed ack leaked secret")
	}
}

// TestRunLogsRedactsTruncatedTail checks that runLogs does not pre-mask the
// payload: masking first would shrink it below the cap and hide the fact that
// the tail starts mid-line, leaving the severed key value in the ack.
func TestRunLogsRedactsTruncatedTail(t *testing.T) {
	rec := &ackRecorder{}
	ws := newConnectedWS(t, rec)
	exits := make(chan int, 4)
	a := newTestOps(t, ws, "v1.0.0", exits)
	secret := "value-" + strings.Repeat("q", 64)
	partial := "ken=" + secret + "\n"
	rest := "token=intact\n"
	// Exactly at the cap: pre-masking would shrink it below the threshold and
	// suppress the leading-line drop, exposing the severed key.
	output := partial + rest + strings.Repeat("x", agentOpOutputLimit-len(partial)-len(rest))
	if len(output) != agentOpOutputLimit {
		t.Fatalf("test output length = %d, want %d", len(output), agentOpOutputLimit)
	}
	a.lookPath = func(name string) (string, error) { return "/bin/true", nil }
	a.execCommand = func(ctx context.Context, name string, args ...string) (string, int, error) {
		return output, 0, nil
	}

	a.runLogs(context.Background(), AgentOpRequest{RequestID: "req-logs", Action: "logs"})

	got := rec.wait(t, 1)[0].Output
	if strings.Contains(got, secret) {
		t.Fatalf("logs ack leaked the severed key value")
	}
	if !strings.Contains(got, "token=***") {
		t.Fatalf("logs ack did not redact the intact secret line")
	}
}
