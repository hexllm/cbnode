package singbox

import (
	"bufio"
	"context"
	"io"
	"net"
	"testing"
	"time"

	"github.com/hexllm/cbnode/internal/model"
)

// startExitTestSOCKS5 runs a minimal loopback SOCKS5 CONNECT server that
// completes the handshake and writes response without dialing anywhere. It
// exercises TestExit's real sing-box outbound path without network access.
func startExitTestSOCKS5(t *testing.T, response string) int {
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
			go serveExitTestSOCKS5(conn, response)
		}
	}()
	return listener.Addr().(*net.TCPAddr).Port
}

func serveExitTestSOCKS5(conn net.Conn, response string) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	reader := bufio.NewReader(conn)

	header := make([]byte, 2)
	if _, err := io.ReadFull(reader, header); err != nil || header[0] != 5 {
		return
	}
	if _, err := io.ReadFull(reader, make([]byte, int(header[1]))); err != nil {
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

func closedExitTestPort(t *testing.T) int {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	port := listener.Addr().(*net.TCPAddr).Port
	listener.Close()
	return port
}

func exitTestOutbound(port int) model.OutboundConfig {
	return model.OutboundConfig{
		Protocol: "socks",
		Settings: map[string]any{
			"server":      "127.0.0.1",
			"server_port": port,
			"version":     "5",
		},
	}
}

// TestExit must publish the elapsed time it measures in its deferred cleanup;
// with a non-named return the caller only ever saw the zero value.
func TestExitReportsDuration(t *testing.T) {
	t.Run("success", func(t *testing.T) {
		port := startExitTestSOCKS5(t, "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
		result := TestExit(context.Background(), exitTestOutbound(port), "example.com:80")
		if !result.OK {
			t.Fatalf("TestExit failed: stage=%s err=%v", result.Stage, result.Err)
		}
		if result.StatusCode != 204 {
			t.Fatalf("status code = %d, want 204", result.StatusCode)
		}
		if result.DurationMS <= 0 {
			t.Fatalf("DurationMS = %d, want > 0 on the success path", result.DurationMS)
		}
	})

	t.Run("dial failure", func(t *testing.T) {
		port := closedExitTestPort(t)
		result := TestExit(context.Background(), exitTestOutbound(port), "example.com:80")
		if result.OK {
			t.Fatal("TestExit unexpectedly succeeded against a closed proxy port")
		}
		if result.Stage != ExitTestStageDial {
			t.Fatalf("stage = %q, want %q", result.Stage, ExitTestStageDial)
		}
		if result.Err == nil {
			t.Fatal("expected a dial error")
		}
		if result.DurationMS <= 0 {
			t.Fatalf("DurationMS = %d, want > 0 on the dial failure path", result.DurationMS)
		}
	})
}
