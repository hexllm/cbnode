package machine

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/hexllm/cbnode/internal/kernel/singbox"
)

func TestRouteTestRegistryEntry(t *testing.T) {
	spec, ok := agentOpRegistry[ActionRouteTest]
	if !ok {
		t.Fatalf("%q is not registered", ActionRouteTest)
	}
	if spec.maintenance {
		t.Error("route_test must not take the maintenance lock")
	}
	if spec.timeout != 20e9 {
		t.Errorf("route_test timeout = %v, want 20s", spec.timeout)
	}
}

func TestAgentOps_RouteTestRejectsInvalidParams(t *testing.T) {
	rec := &ackRecorder{}
	ws := newConnectedWS(t, rec)
	exits := make(chan int, 4)
	a := newTestOps(t, ws, "v1.0.0", exits)
	var calls atomic.Int32
	a.routeTest = func(ctx context.Context, nodeID int, target string) (singbox.RouteTestResult, error) {
		calls.Add(1)
		return singbox.RouteTestResult{}, nil
	}

	cases := []struct {
		name   string
		params map[string]any
	}{
		{"missing node_id", map[string]any{"target": "example.com"}},
		{"zero node_id", map[string]any{"node_id": float64(0), "target": "example.com"}},
		{"negative node_id", map[string]any{"node_id": float64(-3), "target": "example.com"}},
		{"fractional node_id", map[string]any{"node_id": 1.5, "target": "example.com"}},
		{"string node_id", map[string]any{"node_id": "7", "target": "example.com"}},
		{"missing target", map[string]any{"node_id": float64(7)}},
		{"blank target", map[string]any{"node_id": float64(7), "target": "   "}},
		{"long target", map[string]any{"node_id": float64(7), "target": strings.Repeat("a", maxRouteTestTargetLen+1)}},
	}
	for i, tc := range cases {
		reqID := fmt.Sprintf("req-invalid-%d", i)
		a.HandleOp(AgentOpRequest{RequestID: reqID, Action: ActionRouteTest, Params: tc.params})
		rec.wait(t, i+1)
		ack := rec.find(reqID, "failed")
		if ack == nil {
			t.Fatalf("%s: no failed ack, got %+v", tc.name, rec.snapshot())
		}
	}
	if calls.Load() != 0 {
		t.Fatalf("routeTest callback called %d times for invalid params, want 0", calls.Load())
	}
}

func TestAgentOps_RouteTestUnknownNode(t *testing.T) {
	rec := &ackRecorder{}
	ws := newConnectedWS(t, rec)
	exits := make(chan int, 4)
	a := newTestOps(t, ws, "v1.0.0", exits)
	a.routeTest = func(ctx context.Context, nodeID int, target string) (singbox.RouteTestResult, error) {
		return singbox.RouteTestResult{}, fmt.Errorf("unknown node %d", nodeID)
	}

	a.HandleOp(AgentOpRequest{
		RequestID: "req-unknown", Action: ActionRouteTest,
		Params: map[string]any{"node_id": float64(99), "target": "example.com"},
	})
	ack := rec.wait(t, 1)[0]
	if ack.Status != "failed" || !strings.Contains(ack.Message, "unknown node") {
		t.Fatalf("ack = %+v, want failed mentioning unknown node", ack)
	}
}

func TestAgentOps_RouteTestNilCallbackUnsupported(t *testing.T) {
	rec := &ackRecorder{}
	ws := newConnectedWS(t, rec)
	exits := make(chan int, 4)
	a := newTestOps(t, ws, "v1.0.0", exits)
	a.routeTest = nil

	a.HandleOp(AgentOpRequest{
		RequestID: "req-nil", Action: ActionRouteTest,
		Params: map[string]any{"node_id": float64(1), "target": "example.com"},
	})
	ack := rec.wait(t, 1)[0]
	if ack.Status != "unsupported" && ack.Status != "failed" {
		t.Fatalf("ack = %+v, want unsupported or failed", ack)
	}
}

func TestAgentOps_RouteTestSuccessPassesResultThrough(t *testing.T) {
	rec := &ackRecorder{}
	ws := newConnectedWS(t, rec)
	exits := make(chan int, 4)
	a := newTestOps(t, ws, "v1.0.0", exits)

	want := singbox.RouteTestResult{
		Matched:       true,
		Target:        "netflix.com",
		TargetKind:    "domain",
		RuleIndex:     7,
		RuleType:      "default",
		Rule:          "domain_suffix=[netflix.com]",
		ActionType:    "route",
		Action:        "route outbound cb-group-3",
		Outbound:      "cb-group-3",
		FinalOutbound: "direct",
		RuleCount:     12,
	}
	var gotNodeID int
	var gotTarget string
	a.routeTest = func(ctx context.Context, nodeID int, target string) (singbox.RouteTestResult, error) {
		gotNodeID, gotTarget = nodeID, target
		return want, nil
	}

	a.HandleOp(AgentOpRequest{
		RequestID: "req-ok", Action: ActionRouteTest,
		Params: map[string]any{"node_id": float64(7), "target": " netflix.com "},
	})
	ack := rec.wait(t, 1)[0]
	if ack.Status != "succeeded" {
		t.Fatalf("ack = %+v, want succeeded", ack)
	}
	if gotNodeID != 7 || gotTarget != "netflix.com" {
		t.Fatalf("callback args = %d/%q, want 7/netflix.com", gotNodeID, gotTarget)
	}
	var got singbox.RouteTestResult
	if err := json.Unmarshal([]byte(ack.Output), &got); err != nil {
		t.Fatalf("ack output is not JSON: %v\n%s", err, ack.Output)
	}
	if got != want {
		t.Fatalf("result passthrough = %+v, want %+v", got, want)
	}
}

func TestAgentOps_RouteTestErrorFailsWithoutResult(t *testing.T) {
	rec := &ackRecorder{}
	ws := newConnectedWS(t, rec)
	exits := make(chan int, 4)
	a := newTestOps(t, ws, "v1.0.0", exits)
	a.routeTest = func(ctx context.Context, nodeID int, target string) (singbox.RouteTestResult, error) {
		return singbox.RouteTestResult{}, fmt.Errorf("rule_set load failed")
	}

	a.HandleOp(AgentOpRequest{
		RequestID: "req-err", Action: ActionRouteTest,
		Params: map[string]any{"node_id": 3, "target": "example.com"},
	})
	ack := rec.wait(t, 1)[0]
	if ack.Status != "failed" || !strings.Contains(ack.Message, "rule_set load failed") {
		t.Fatalf("ack = %+v, want failed carrying the callback error", ack)
	}
	if ack.Output != "" {
		t.Errorf("failed ack output = %q, want empty", ack.Output)
	}
}

func TestRouteTestNodeID(t *testing.T) {
	valid := []any{1, int64(2), float64(3), json.Number("4"), int(5)}
	for _, value := range valid {
		if _, ok := routeTestNodeID(value); !ok {
			t.Errorf("routeTestNodeID(%v) rejected a valid positive integer", value)
		}
	}
	invalid := []any{0, -1, 1.25, "2", json.Number("x"), float64(1e19), nil, true}
	for _, value := range invalid {
		if _, ok := routeTestNodeID(value); ok {
			t.Errorf("routeTestNodeID(%v) accepted an invalid node id", value)
		}
	}
}

func TestOrchestratorRouteTestUnknownNode(t *testing.T) {
	o := &Orchestrator{nodes: map[int]*nodeHandle{}}
	if _, err := o.routeTestForNode(context.Background(), 42, "example.com"); err == nil || !strings.Contains(err.Error(), "unknown node") {
		t.Fatalf("missing node error = %v, want unknown node", err)
	}

	// A handle published before its service exists (or after a failed start)
	// has no applied config and must also be reported as unknown.
	o.nodes[42] = &nodeHandle{}
	if _, err := o.routeTestForNode(context.Background(), 42, "example.com"); err == nil || !strings.Contains(err.Error(), "unknown node") {
		t.Fatalf("nil service error = %v, want unknown node", err)
	}
}
