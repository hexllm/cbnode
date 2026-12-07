package machine

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/hexllm/cbnode/internal/kernel/singbox"
	"github.com/hexllm/cbnode/internal/model"
)

// startFakeSOCKS5 runs a minimal SOCKS5 CONNECT server on loopback. After a
// successful handshake it writes response verbatim instead of dialing anywhere,
// so tests can exercise the full outbound -> SOCKS -> HTTP path without an
// external network.
func startFakeSOCKS5(t *testing.T, response string) int {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen fake socks5: %v", err)
	}
	t.Cleanup(func() { listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go serveFakeSOCKS5(conn, response)
		}
	}()
	return listener.Addr().(*net.TCPAddr).Port
}

func serveFakeSOCKS5(conn net.Conn, response string) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	reader := bufio.NewReader(conn)

	header := make([]byte, 2)
	if _, err := io.ReadFull(reader, header); err != nil || header[0] != 5 {
		return
	}
	methods := make([]byte, int(header[1]))
	if _, err := io.ReadFull(reader, methods); err != nil {
		return
	}
	if _, err := conn.Write([]byte{5, 0}); err != nil {
		return
	}

	request := make([]byte, 4)
	if _, err := io.ReadFull(reader, request); err != nil {
		return
	}
	switch request[3] {
	case 1:
		if _, err := io.ReadFull(reader, make([]byte, 4)); err != nil {
			return
		}
	case 3:
		length, err := reader.ReadByte()
		if err != nil {
			return
		}
		if _, err := io.ReadFull(reader, make([]byte, int(length))); err != nil {
			return
		}
	case 4:
		if _, err := io.ReadFull(reader, make([]byte, 16)); err != nil {
			return
		}
	default:
		return
	}
	if _, err := io.ReadFull(reader, make([]byte, 2)); err != nil {
		return
	}
	if _, err := conn.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0}); err != nil {
		return
	}
	_, _ = conn.Write([]byte(response))
}

func closedLoopbackPort(t *testing.T) int {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	port := listener.Addr().(*net.TCPAddr).Port
	listener.Close()
	return port
}

func TestAgentOpTestExitSocksSuccess(t *testing.T) {
	recorder := &ackRecorder{}
	ws := newConnectedWS(t, recorder)
	ops := newTestOps(t, ws, "test", make(chan int, 1))
	port := startFakeSOCKS5(t, "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")

	ops.HandleOp(AgentOpRequest{
		RequestID: "req-exit-ok",
		Action:    ActionTestExit,
		Params: map[string]any{
			"protocol": "socks",
			"settings": map[string]any{"server": "127.0.0.1", "server_port": port, "version": "5"},
			"target":   "example.com:80",
		},
	})

	acks := recorder.wait(t, 1)
	ack := recorder.find("req-exit-ok", "succeeded")
	if ack == nil {
		t.Fatalf("no succeeded ack, got %+v", acks)
	}
	for _, want := range []string{"ok: true", "status_code: 204", "duration_ms:", "protocol: socks"} {
		if !strings.Contains(ack.Output, want) {
			t.Fatalf("output missing %q:\n%s", want, ack.Output)
		}
	}
}

func TestAgentOpTestExitDialFailure(t *testing.T) {
	recorder := &ackRecorder{}
	ws := newConnectedWS(t, recorder)
	ops := newTestOps(t, ws, "test", make(chan int, 1))
	port := closedLoopbackPort(t)

	ops.HandleOp(AgentOpRequest{
		RequestID: "req-exit-dial",
		Action:    ActionTestExit,
		Params: map[string]any{
			"protocol": "socks",
			"settings": map[string]any{"server": "127.0.0.1", "server_port": port, "version": "5"},
			"target":   "example.com:80",
		},
	})

	recorder.wait(t, 1)
	ack := recorder.find("req-exit-dial", "failed")
	if ack == nil {
		t.Fatalf("no failed ack: %+v", recorder.snapshot())
	}
	for _, want := range []string{"ok: false", "stage: dial", "error:"} {
		if !strings.Contains(ack.Output, want) {
			t.Fatalf("output missing %q:\n%s", want, ack.Output)
		}
	}
}

func TestAgentOpTestExitHTTPFailure(t *testing.T) {
	recorder := &ackRecorder{}
	ws := newConnectedWS(t, recorder)
	ops := newTestOps(t, ws, "test", make(chan int, 1))
	port := startFakeSOCKS5(t, "this is not an HTTP response\r\n\r\n")

	ops.HandleOp(AgentOpRequest{
		RequestID: "req-exit-http",
		Action:    ActionTestExit,
		Params: map[string]any{
			"protocol": "socks",
			"settings": map[string]any{"server": "127.0.0.1", "server_port": port, "version": "5"},
			"target":   "example.com:80",
		},
	})

	recorder.wait(t, 1)
	ack := recorder.find("req-exit-http", "failed")
	if ack == nil {
		t.Fatalf("no failed ack: %+v", recorder.snapshot())
	}
	for _, want := range []string{"ok: false", "stage: http", "error:"} {
		if !strings.Contains(ack.Output, want) {
			t.Fatalf("output missing %q:\n%s", want, ack.Output)
		}
	}
}

func TestAgentOpTestExitRejectsProxyTag(t *testing.T) {
	recorder := &ackRecorder{}
	ws := newConnectedWS(t, recorder)
	ops := newTestOps(t, ws, "test", make(chan int, 1))
	ops.testExit = func(context.Context, model.OutboundConfig, string) singbox.ExitTestResult {
		t.Fatal("testExit must not run when proxy_tag is present")
		return singbox.ExitTestResult{}
	}

	ops.HandleOp(AgentOpRequest{
		RequestID: "req-exit-tag",
		Action:    ActionTestExit,
		Params: map[string]any{
			"protocol":  "socks",
			"settings":  map[string]any{"server": "127.0.0.1", "server_port": 1080},
			"proxy_tag": "upstream",
		},
	})
	recorder.wait(t, 1)
	if ack := recorder.find("req-exit-tag", "unsupported"); ack == nil {
		t.Fatalf("expected unsupported ack, got %+v", recorder.snapshot())
	}
}

func TestAgentOpTestExitRejectsGroupProtocol(t *testing.T) {
	recorder := &ackRecorder{}
	ws := newConnectedWS(t, recorder)
	ops := newTestOps(t, ws, "test", make(chan int, 1))

	ops.HandleOp(AgentOpRequest{
		RequestID: "req-exit-group",
		Action:    ActionTestExit,
		Params: map[string]any{
			"protocol": "fallback",
			"settings": map[string]any{"members": []any{"direct"}},
		},
	})
	recorder.wait(t, 1)
	if ack := recorder.find("req-exit-group", "unsupported"); ack == nil {
		t.Fatalf("expected unsupported ack, got %+v", recorder.snapshot())
	}
}

func TestAgentOpTestExitInvalidSettingsIsBuildFailure(t *testing.T) {
	recorder := &ackRecorder{}
	ws := newConnectedWS(t, recorder)
	ops := newTestOps(t, ws, "test", make(chan int, 1))
	ops.testExit = func(context.Context, model.OutboundConfig, string) singbox.ExitTestResult {
		t.Fatal("testExit must not run when settings are invalid")
		return singbox.ExitTestResult{}
	}

	ops.HandleOp(AgentOpRequest{
		RequestID: "req-exit-build",
		Action:    ActionTestExit,
		Params: map[string]any{
			"protocol": "socks",
			"settings": map[string]any{"server": "127.0.0.1", "server_port": 70000},
		},
	})
	recorder.wait(t, 1)
	ack := recorder.find("req-exit-build", "failed")
	if ack == nil {
		t.Fatalf("expected failed ack, got %+v", recorder.snapshot())
	}
	if !strings.Contains(ack.Output, "stage: build") {
		t.Fatalf("output missing build stage:\n%s", ack.Output)
	}
}

func TestAgentOpTestExitRedactsSecrets(t *testing.T) {
	recorder := &ackRecorder{}
	ws := newConnectedWS(t, recorder)
	ops := newTestOps(t, ws, "test", make(chan int, 1))
	ops.testExit = func(_ context.Context, oc model.OutboundConfig, _ string) singbox.ExitTestResult {
		// The bare values (not key=value pairs) exercise the explicit
		// settings-value scrubber; the key=value forms exercise maskSecrets.
		return singbox.ExitTestResult{
			OK:    false,
			Stage: singbox.ExitTestStageDial,
			Err:   errors.New("dial failed bare hunter2 password=hunter2 uuid=secret-uuid psk=secret-psk"),
		}
	}

	ops.HandleOp(AgentOpRequest{
		RequestID: "req-exit-redact",
		Action:    ActionTestExit,
		Params: map[string]any{
			"protocol": "trojan",
			"settings": map[string]any{"server": "1.2.3.4", "server_port": 443, "password": "hunter2", "uuid": "secret-uuid"},
			"target":   "cp.cloudflare.com:80",
		},
	})
	recorder.wait(t, 1)
	ack := recorder.find("req-exit-redact", "failed")
	if ack == nil {
		t.Fatalf("expected failed ack, got %+v", recorder.snapshot())
	}
	for _, secret := range []string{"hunter2", "secret-uuid", "secret-psk"} {
		if strings.Contains(ack.Output, secret) || strings.Contains(ack.Message, secret) {
			t.Fatalf("secret %q leaked in ack:\nmessage: %s\noutput: %s", secret, ack.Message, ack.Output)
		}
	}
}

func TestAgentOpTestExitDefaultTarget(t *testing.T) {
	recorder := &ackRecorder{}
	ws := newConnectedWS(t, recorder)
	ops := newTestOps(t, ws, "test", make(chan int, 1))
	var gotTarget string
	ops.testExit = func(_ context.Context, _ model.OutboundConfig, target string) singbox.ExitTestResult {
		gotTarget = target
		return singbox.ExitTestResult{OK: true, Stage: singbox.ExitTestStageHTTP, StatusCode: 204}
	}

	ops.HandleOp(AgentOpRequest{
		RequestID: "req-exit-default",
		Action:    ActionTestExit,
		Params: map[string]any{
			"protocol": "socks",
			"settings": map[string]any{"server": "127.0.0.1", "server_port": 1080},
		},
	})
	recorder.wait(t, 1)
	if gotTarget != defaultTestExitTarget {
		t.Fatalf("target = %q, want %q", gotTarget, defaultTestExitTarget)
	}
	if ack := recorder.find("req-exit-default", "succeeded"); ack == nil {
		t.Fatalf("expected succeeded ack, got %+v", recorder.snapshot())
	}
}
