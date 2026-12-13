package singbox

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/hexllm/cbnode/internal/config"
	"github.com/hexllm/cbnode/internal/model"
)

func TestRouteTestContextHonorsCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	_, err := RouteTestContext(ctx, config.KernelConfig{}, routeTestSpec(nil), "example.com")
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("RouteTestContext error = %v, want context.Canceled", err)
	}
}

// routeTestSpec returns a node spec with concrete custom outbound tags so the
// production config builder can resolve panel route actions without contacting
// the panel.
func routeTestSpec(routes []model.RouteRule) *model.NodeSpec {
	return &model.NodeSpec{
		Protocol:   "shadowsocks",
		ListenIP:   "127.0.0.1",
		ServerPort: 8457,
		Cipher:     "aes-128-gcm",
		ServerKey:  "test-server-key",
		Routes:     routes,
		CustomOutbounds: []model.OutboundConfig{
			{Tag: "first-tag", Protocol: "direct"},
			{Tag: "later-tag", Protocol: "direct"},
			{Tag: "final-tag", Protocol: "direct"},
			{Tag: "ruleset-tag", Protocol: "direct"},
		},
	}
}

func TestRouteTestDomainMatchAndFinalFallback(t *testing.T) {
	spec := routeTestSpec([]model.RouteRule{
		{Match: []string{"first.example"}, Action: "proxy", ActionValue: "first-tag"},
		{Match: []string{"later.example"}, Action: "proxy", ActionValue: "later-tag"},
	})
	spec.DefaultOutbound = "final-tag"

	result, err := RouteTest(config.KernelConfig{}, spec, "first.example")
	if err != nil {
		t.Fatalf("RouteTest(first.example): %v", err)
	}
	if !result.Matched {
		t.Fatalf("expected a match: %+v", result)
	}
	if result.Target != "first.example" || result.TargetKind != "domain" {
		t.Errorf("target = %q/%q, want first.example/domain", result.Target, result.TargetKind)
	}
	if result.Outbound != "first-tag" {
		t.Errorf("outbound = %q, want first-tag", result.Outbound)
	}
	if result.ActionType != "route" || result.Action != "route outbound first-tag" {
		t.Errorf("action = %q/%q, want route/route outbound first-tag", result.ActionType, result.Action)
	}
	if result.RuleType != "default" {
		t.Errorf("rule_type = %q, want default", result.RuleType)
	}
	if result.Rule == "" {
		t.Error("rule description must not be empty")
	}
	if result.RuleCount == 0 || result.RuleIndex < 0 || result.RuleIndex >= result.RuleCount {
		t.Errorf("rule index/count = %d/%d", result.RuleIndex, result.RuleCount)
	}

	miss, err := RouteTest(config.KernelConfig{}, spec, "unmatched.example")
	if err != nil {
		t.Fatalf("RouteTest(unmatched.example): %v", err)
	}
	if miss.Matched {
		t.Fatalf("expected no match: %+v", miss)
	}
	if miss.RuleIndex != -1 {
		t.Errorf("rule_index = %d, want -1 for a miss", miss.RuleIndex)
	}
	if miss.Outbound != "" || miss.ActionType != "" || miss.Action != "" {
		t.Errorf("miss must not invent an action/outbound: %+v", miss)
	}
	if miss.FinalOutbound != "final-tag" {
		t.Errorf("final_outbound = %q, want final-tag", miss.FinalOutbound)
	}
}

func TestRouteTestIPMatchAndSSRFBlock(t *testing.T) {
	spec := routeTestSpec([]model.RouteRule{
		{Match: []string{"8.8.8.8/32"}, Action: "direct"},
	})

	result, err := RouteTest(config.KernelConfig{}, spec, "8.8.8.8")
	if err != nil {
		t.Fatalf("RouteTest(8.8.8.8): %v", err)
	}
	if !result.Matched || result.TargetKind != "ip" || result.Outbound != "direct" {
		t.Fatalf("IP result = %+v, want matched ip/direct", result)
	}
	if result.ActionType != "route" {
		t.Errorf("action_type = %q, want route", result.ActionType)
	}

	// 10.0.0.1 is covered by the implicit SSRF block emitted ahead of panel
	// routes. It must still be reported as a real match (to the block
	// outbound), not as a fallback to the final outbound.
	blocked, err := RouteTest(config.KernelConfig{}, spec, "10.0.0.1")
	if err != nil {
		t.Fatalf("RouteTest(10.0.0.1): %v", err)
	}
	if !blocked.Matched || blocked.Outbound != "block" {
		t.Fatalf("private IP result = %+v, want matched block outbound", blocked)
	}
	if blocked.ActionType != "route" || blocked.Action != "route outbound block" {
		t.Errorf("blocked action = %q/%q, want route/route outbound block", blocked.ActionType, blocked.Action)
	}
}

func TestRouteTestRejectActionHasNoOutbound(t *testing.T) {
	spec := routeTestSpec(nil)
	spec.CustomRoutes = []map[string]any{
		{"domain": []string{"reject.example"}, "action": "reject"},
	}

	result, err := RouteTest(config.KernelConfig{}, spec, "reject.example")
	if err != nil {
		t.Fatalf("RouteTest(reject.example): %v", err)
	}
	if !result.Matched || result.ActionType != "reject" {
		t.Fatalf("reject result = %+v, want matched reject", result)
	}
	if result.Outbound != "" {
		t.Errorf("reject outbound = %q, want empty", result.Outbound)
	}
	if result.Action == "" {
		t.Error("reject action description must not be empty")
	}
}

func TestRouteTestRuleOrderFirstMatchWins(t *testing.T) {
	spec := routeTestSpec([]model.RouteRule{
		{Match: []string{"ordered.example"}, Action: "proxy", ActionValue: "first-tag"},
		{Match: []string{"ordered.example"}, Action: "proxy", ActionValue: "later-tag"},
		{Match: []string{"later-only.example"}, Action: "proxy", ActionValue: "later-tag"},
	})

	first, err := RouteTest(config.KernelConfig{}, spec, "ordered.example")
	if err != nil {
		t.Fatalf("RouteTest(ordered.example): %v", err)
	}
	if first.Outbound != "first-tag" {
		t.Fatalf("first match outbound = %q, want first-tag", first.Outbound)
	}
	later, err := RouteTest(config.KernelConfig{}, spec, "later-only.example")
	if err != nil {
		t.Fatalf("RouteTest(later-only.example): %v", err)
	}
	if later.Outbound != "later-tag" {
		t.Fatalf("later match outbound = %q, want later-tag", later.Outbound)
	}
	if later.RuleIndex <= first.RuleIndex {
		t.Errorf("rule indexes must follow config order: first=%d later=%d", first.RuleIndex, later.RuleIndex)
	}
}

func TestRouteTestInlineRuleSetExpansion(t *testing.T) {
	dir := t.TempDir()
	customPath := filepath.Join(dir, "custom.json")
	custom := `{
		"route": {
			"rule_set": [{
				"tag": "inline-ruleset",
				"type": "inline",
				"rules": [{"domain_suffix": ["via-ruleset.example"]}]
			}]
		}
	}`
	if err := os.WriteFile(customPath, []byte(custom), 0o600); err != nil {
		t.Fatal(err)
	}

	spec := routeTestSpec(nil)
	spec.CustomRoutes = []map[string]any{
		{"rule_set": []string{"inline-ruleset"}, "outbound": "ruleset-tag"},
	}
	kcfg := config.KernelConfig{CustomConfig: customPath}

	result, err := RouteTest(kcfg, spec, "via-ruleset.example")
	if err != nil {
		t.Fatalf("RouteTest(via-ruleset.example): %v", err)
	}
	if !result.Matched || result.Outbound != "ruleset-tag" {
		t.Fatalf("rule_set result = %+v, want matched ruleset-tag", result)
	}
	if !strings.Contains(result.Rule, "inline-ruleset") && !strings.Contains(result.Rule, "rule_set") {
		t.Errorf("rule description does not show rule_set expansion: %q", result.Rule)
	}

	miss, err := RouteTest(kcfg, spec, "not-in-ruleset.example")
	if err != nil {
		t.Fatalf("RouteTest(not-in-ruleset.example): %v", err)
	}
	if miss.Matched {
		t.Fatalf("target outside the inline rule_set must not match: %+v", miss)
	}
}

func TestRouteTestDoesNotBindInboundPort(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	port := ln.Addr().(*net.TCPAddr).Port

	spec := routeTestSpec([]model.RouteRule{
		{Match: []string{"port.example"}, Action: "direct"},
	})
	spec.ListenIP = "127.0.0.1"
	spec.ServerPort = port

	result, err := RouteTest(config.KernelConfig{}, spec, "port.example")
	if err != nil {
		t.Fatalf("RouteTest with occupied inbound port: %v", err)
	}
	if !result.Matched || result.Outbound != "direct" {
		t.Fatalf("result = %+v, want matched direct", result)
	}
}

func TestRouteTestRuleSetLoadFailureIsError(t *testing.T) {
	dir := t.TempDir()
	customPath := filepath.Join(dir, "custom.json")
	missing := filepath.Join(dir, "missing.srs")
	custom := `{
		"route": {
			"rule_set": [{
				"tag": "broken-ruleset",
				"type": "local",
				"format": "binary",
				"path": ` + strconv.Quote(missing) + `
			}]
		}
	}`
	if err := os.WriteFile(customPath, []byte(custom), 0o600); err != nil {
		t.Fatal(err)
	}

	spec := routeTestSpec(nil)
	spec.CustomRoutes = []map[string]any{
		{"rule_set": []string{"broken-ruleset"}, "outbound": "ruleset-tag"},
	}
	if _, err := RouteTest(config.KernelConfig{CustomConfig: customPath}, spec, "anything.example"); err == nil {
		t.Fatal("RouteTest must return an error when a rule_set cannot be loaded")
	}
}

func TestRouteTestRejectsInvalidTarget(t *testing.T) {
	spec := routeTestSpec(nil)
	for _, target := range []string{"", "   ", strings.Repeat("a", 256)} {
		if _, err := RouteTest(config.KernelConfig{}, spec, target); err == nil {
			t.Errorf("RouteTest(%q) succeeded, want error", target)
		}
	}
	if _, err := RouteTest(config.KernelConfig{}, nil, "example.com"); err == nil {
		t.Error("RouteTest(nil spec) succeeded, want error")
	}
}
