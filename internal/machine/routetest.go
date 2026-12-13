package machine

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"time"

	"github.com/hexllm/cbnode/internal/kernel/singbox"
	"github.com/hexllm/cbnode/internal/nlog"
	"github.com/hexllm/cbnode/internal/panel"
	"github.com/hexllm/cbnode/internal/service"
)

// maxRouteTestTargetLen bounds the target accepted by the route_test agent op.
// It is the DNS wire-format limit and keeps a malformed panel request from
// feeding arbitrarily large strings into rule matching.
const maxRouteTestTargetLen = 255

// runRouteTest matches a target against a running node's current route. It is
// read-only: the temporary kernel is owned by singbox.RouteTest and the node's
// production kernel is never touched.
func (a *AgentOps) runRouteTest(ctx context.Context, req AgentOpRequest) {
	start := time.Now()

	rawNodeID, present := req.Params["node_id"]
	nodeID, validNodeID := 0, false
	if present {
		nodeID, validNodeID = routeTestNodeID(rawNodeID)
	}
	if !validNodeID {
		a.sendAck(panel.AgentAck{
			RequestID: req.RequestID, Action: req.Action, Status: "failed",
			Message: "node_id must be a positive integer", DurationMS: time.Since(start).Milliseconds(),
		})
		return
	}

	target := paramString(req.Params, "target")
	if target == "" {
		a.sendAck(panel.AgentAck{
			RequestID: req.RequestID, Action: req.Action, Status: "failed",
			Message: "target is required", DurationMS: time.Since(start).Milliseconds(),
		})
		return
	}
	if len(target) > maxRouteTestTargetLen {
		a.sendAck(panel.AgentAck{
			RequestID: req.RequestID, Action: req.Action, Status: "failed",
			Message:    fmt.Sprintf("target exceeds %d bytes", maxRouteTestTargetLen),
			DurationMS: time.Since(start).Milliseconds(),
		})
		return
	}

	if a.routeTest == nil {
		a.sendAck(panel.AgentAck{
			RequestID: req.RequestID, Action: req.Action, Status: "unsupported",
			Message:    "route_test is not available on this machine",
			DurationMS: time.Since(start).Milliseconds(),
		})
		return
	}
	if err := ctx.Err(); err != nil {
		a.sendAck(panel.AgentAck{
			RequestID: req.RequestID, Action: req.Action, Status: "failed",
			Message: "route test cancelled: " + err.Error(), DurationMS: time.Since(start).Milliseconds(),
		})
		return
	}

	result, err := a.routeTest(ctx, nodeID, target)
	if err != nil {
		message := err.Error()
		if message == "" {
			message = "route test failed"
		}
		a.sendAck(panel.AgentAck{
			RequestID: req.RequestID, Action: req.Action, Status: "failed",
			Message: message, DurationMS: time.Since(start).Milliseconds(),
		})
		return
	}

	output, err := json.Marshal(result)
	if err != nil {
		a.sendAck(panel.AgentAck{
			RequestID: req.RequestID, Action: req.Action, Status: "failed",
			Message:    fmt.Sprintf("encode route test result: %v", err),
			DurationMS: time.Since(start).Milliseconds(),
		})
		return
	}
	message := "route test found no matching rule"
	if result.Matched {
		message = fmt.Sprintf("route test matched rule %d", result.RuleIndex)
	}
	a.sendAck(panel.AgentAck{
		RequestID: req.RequestID, Action: req.Action, Status: "succeeded",
		Message: message, Output: string(output), DurationMS: time.Since(start).Milliseconds(),
	})
}

// routeTestNodeID accepts only integral positive JSON/Go numeric values.
// Strings are rejected so a panel typo cannot silently address a different
// node, and floats must not be truncated.
func routeTestNodeID(value any) (int, bool) {
	const maxInt = int(^uint(0) >> 1)
	valid := func(n int64) (int, bool) {
		if n <= 0 || n > int64(maxInt) {
			return 0, false
		}
		return int(n), true
	}
	switch typed := value.(type) {
	case int:
		return valid(int64(typed))
	case int64:
		return valid(typed)
	case json.Number:
		n, err := typed.Int64()
		if err != nil {
			return 0, false
		}
		return valid(n)
	case float64:
		if math.IsNaN(typed) || math.IsInf(typed, 0) || typed != math.Trunc(typed) {
			return 0, false
		}
		if typed <= 0 || typed >= float64(maxInt) {
			return 0, false
		}
		return int(typed), true
	default:
		return 0, false
	}
}

// routeTestForNode resolves node_id to a running Service and matches target
// against its most recently applied NodeSpec and kernel config. Unknown or not
// yet configured nodes produce an "unknown node" error for the agent ack.
func (o *Orchestrator) routeTestForNode(ctx context.Context, nodeID int, target string) (singbox.RouteTestResult, error) {
	o.mu.RLock()
	var svc *service.Service
	if handle := o.nodes[nodeID]; handle != nil {
		svc = handle.svc
	}
	o.mu.RUnlock()
	if svc == nil {
		return singbox.RouteTestResult{}, fmt.Errorf("unknown node %d", nodeID)
	}
	spec := svc.LastConfig()
	if spec == nil {
		return singbox.RouteTestResult{}, fmt.Errorf("unknown node %d: no applied config", nodeID)
	}
	nlog.Core().Debug("route_test: matching target", "node_id", nodeID, "target", target)
	return singbox.RouteTestContext(ctx, svc.KernelConfig(), spec, target)
}
