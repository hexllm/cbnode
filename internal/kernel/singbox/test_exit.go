package singbox

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/option"
	singJSON "github.com/sagernet/sing/common/json"
	metadata "github.com/sagernet/sing/common/metadata"

	"github.com/hexllm/cbnode/internal/model"
)

// TestExitTag is the temporary outbound tag used by TestExit.
const TestExitTag = "test-exit"

// ExitTestStage identifies the phase in which a failed exit test stopped.
type ExitTestStage string

const (
	ExitTestStageBuild ExitTestStage = "build"
	ExitTestStageDial  ExitTestStage = "dial"
	ExitTestStageHTTP  ExitTestStage = "http"
)

// ExitTestResult is the outcome of one protocol-level exit connectivity test.
type ExitTestResult struct {
	OK         bool
	Stage      ExitTestStage
	StatusCode int
	DurationMS int64
	Err        error
}

// TestExit builds a throwaway sing-box instance containing exactly one
// outbound (built by the same outboundConfigToSingbox used for node configs),
// dials target through it and issues GET /generate_204. Nothing is written to
// disk and the instance is closed before returning; the node's running kernel
// is never touched.
func TestExit(ctx context.Context, oc model.OutboundConfig, target string) ExitTestResult {
	start := time.Now()
	result := ExitTestResult{Stage: ExitTestStageBuild}
	defer func() {
		result.DurationMS = time.Since(start).Milliseconds()
	}()

	oc.Tag = TestExitTag
	host, port, err := splitExitTarget(target)
	if err != nil {
		result.Err = err
		return result
	}
	target = net.JoinHostPort(host, strconv.Itoa(port))

	cfgMap := M{
		// A throwaway instance must not write test logs into the node log.
		"log":       M{"disabled": true, "level": "error"},
		"outbounds": []M{outboundConfigToSingbox(oc)},
	}
	data, err := json.Marshal(cfgMap)
	if err != nil {
		result.Err = fmt.Errorf("marshal test outbound: %w", err)
		return result
	}

	ctx = include.Context(ctx)
	opts, err := singJSON.UnmarshalExtendedContext[option.Options](ctx, data)
	if err != nil {
		result.Err = fmt.Errorf("parse test outbound options: %w", err)
		return result
	}
	instance, err := box.New(box.Options{Context: ctx, Options: opts})
	if err != nil {
		result.Err = fmt.Errorf("create test instance: %w", err)
		return result
	}
	defer instance.Close()
	if err := instance.Start(); err != nil {
		result.Err = fmt.Errorf("start test instance: %w", err)
		return result
	}

	outbound, loaded := instance.Outbound().Outbound(TestExitTag)
	if !loaded {
		result.Err = fmt.Errorf("test outbound %q was not created", TestExitTag)
		return result
	}

	result.Stage = ExitTestStageDial
	conn, err := outbound.DialContext(ctx, "tcp", metadata.ParseSocksaddr(target))
	if err != nil {
		result.Err = fmt.Errorf("dial %s: %w", target, err)
		return result
	}
	defer conn.Close()

	deadline := time.Now().Add(10 * time.Second)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
		deadline = ctxDeadline
	}
	_ = conn.SetDeadline(deadline)

	requestURL := &url.URL{Scheme: "http", Host: target, Path: "/generate_204"}
	req := &http.Request{
		Method:     http.MethodGet,
		URL:        requestURL,
		Host:       target,
		Proto:      "HTTP/1.1",
		ProtoMajor: 1,
		ProtoMinor: 1,
		Header:     make(http.Header),
		Close:      true,
	}
	req.Header.Set("User-Agent", "cbnode-test-exit")
	req.Header.Set("Accept", "*/*")

	result.Stage = ExitTestStageHTTP
	if err := req.Write(conn); err != nil {
		result.Err = fmt.Errorf("write HTTP request: %w", err)
		return result
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), req)
	if err != nil {
		result.Err = fmt.Errorf("read HTTP response: %w", err)
		return result
	}
	defer resp.Body.Close()
	result.StatusCode = resp.StatusCode
	if resp.StatusCode < 200 || resp.StatusCode >= 400 {
		result.Err = fmt.Errorf("unexpected HTTP status %d", resp.StatusCode)
		return result
	}
	result.OK = true
	return result
}

// splitExitTarget parses host:port and validates the port range. The host is
// intentionally not restricted to public addresses: test_exit is executed by
// the authenticated panel and must be able to probe operator-owned local exits
// (and tests use a loopback SOCKS server).
func splitExitTarget(target string) (string, int, error) {
	target = strings.TrimSpace(target)
	if target == "" {
		return "", 0, fmt.Errorf("target is required")
	}
	host, portText, err := net.SplitHostPort(target)
	if err != nil {
		return "", 0, fmt.Errorf("invalid target %q (want host:port): %w", target, err)
	}
	host = strings.TrimSpace(host)
	if host == "" {
		return "", 0, fmt.Errorf("invalid target %q: empty host", target)
	}
	port, err := strconv.Atoi(portText)
	if err != nil || port < 1 || port > 65535 {
		return "", 0, fmt.Errorf("invalid target port %q", portText)
	}
	return host, port, nil
}
