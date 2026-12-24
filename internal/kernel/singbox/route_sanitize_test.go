package singbox

import (
	"bytes"
	"log/slog"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/hexllm/cbnode/internal/config"
	"github.com/hexllm/cbnode/internal/kernel"
	"github.com/hexllm/cbnode/internal/model"
	"github.com/hexllm/cbnode/internal/nlog"
)

func captureRouteTestLogs(t *testing.T) *bytes.Buffer {
	t.Helper()
	var logs bytes.Buffer
	nlog.Init(&logs, slog.LevelDebug, false)
	t.Cleanup(func() { nlog.Init(os.Stdout, slog.LevelInfo, false) })
	return &logs
}

func findRuleByDomainSuffix(rules []M, domain string) (int, M) {
	for i, rule := range rules {
		switch suffixes := rule["domain_suffix"].(type) {
		case []string:
			if slices.Contains(suffixes, domain) {
				return i, rule
			}
		case []any:
			for _, item := range suffixes {
				if text, ok := item.(string); ok && text == domain {
					return i, rule
				}
			}
		}
	}
	return -1, nil
}

// A stale outbound reference from either structured custom_route_rules or raw
// custom_routes must drop only that rule, preserve the remaining rule order,
// and never leak the invalid tag into the final config.
func TestSanitizeRouteRuleReferences_DropsUnknownOutboundReferences(t *testing.T) {
	logs := captureRouteTestLogs(t)
	spec := &model.NodeSpec{
		Protocol:   "shadowsocks",
		ServerPort: 111,
		Cipher:     "aes-128-gcm",
		CustomOutbounds: []model.OutboundConfig{
			{Tag: "good-out", Protocol: "socks", Settings: map[string]any{"server": "1.2.3.4", "server_port": 1080}},
		},
		CustomRouteRules: []model.CustomRouteRule{
			{
				Name:   "good-structured",
				Match:  model.RouteMatch{DomainSuffixes: []string{"good-structured.example"}},
				Action: model.RouteAction{Type: "route", Target: "good-out"},
			},
			{
				Name:   "bad-structured",
				Match:  model.RouteMatch{DomainSuffixes: []string{"bad-structured.example"}},
				Action: model.RouteAction{Type: "route", Target: "ghost-structured"},
			},
		},
		CustomRoutes: []map[string]any{
			{"domain_suffix": []string{"good-raw.example"}, "outbound": "good-out"},
			{"domain_suffix": []string{"bad-raw.example"}, "outbound": "ghost-raw"},
		},
		Routes: []model.RouteRule{
			{ID: 1, Match: []string{"panel.example"}, Action: "proxy", ActionValue: "good-out"},
		},
	}
	cfg := buildConfig(config.KernelConfig{LogLevel: "info"}, spec, testUsers, kernel.TLSCert{})

	route := cfg["route"].(M)
	rules := route["rules"].([]M)
	// sniff + 2 valid custom + front SSRF pair + panel + final direct guard.
	if len(rules) != 9 {
		t.Fatalf("rules count = %d, want 9 after dropping 2 invalid rules: %#v", len(rules), rules)
	}
	assertMapValue(t, rules[0], "action", "sniff")
	assertMapValue(t, rules[1], "domain_suffix", []string{"good-structured.example"})
	assertMapValue(t, rules[1], "outbound", "good-out")
	assertMapValue(t, rules[2], "domain_suffix", []string{"good-raw.example"})
	assertMapValue(t, rules[2], "outbound", "good-out")
	if !isSSRFBlockRule(rules[3], true) || !isSSRFBlockRule(rules[4], false) {
		t.Fatalf("front SSRF guard pair moved or missing: %#v / %#v", rules[3], rules[4])
	}
	assertMapValue(t, rules[5], "domain_suffix", []string{"panel.example"})
	assertMapValue(t, rules[5], "outbound", "good-out")
	assertMapValue(t, route, "final", "direct")
	assertFinalDirectGuard(t, rules)

	for _, dropped := range []string{"bad-structured.example", "bad-raw.example"} {
		if idx, rule := findRuleByDomainSuffix(rules, dropped); idx >= 0 {
			t.Fatalf("invalid outbound rule %q was not dropped: index=%d rule=%#v", dropped, idx, rule)
		}
	}
	for i, rule := range rules {
		if outbound, _ := rule["outbound"].(string); outbound == "ghost-structured" || outbound == "ghost-raw" {
			t.Fatalf("rules[%d] still references an unknown outbound: %#v", i, rule)
		}
	}

	// Sanitizing the generated config must not mutate the model-owned raw rules.
	if len(spec.CustomRoutes) != 2 {
		t.Fatalf("CustomRoutes mutated: %#v", spec.CustomRoutes)
	}
	assertMapValue(t, M(spec.CustomRoutes[1]), "outbound", "ghost-raw")
	if len(spec.CustomRouteRules) != 2 || spec.CustomRouteRules[1].Action.Target != "ghost-structured" {
		t.Fatalf("CustomRouteRules mutated: %#v", spec.CustomRouteRules)
	}

	logText := logs.String()
	if !strings.Contains(logText, "route rule: unknown outbound tag, skipping rule") {
		t.Fatalf("missing unknown-outbound warning: %q", logText)
	}
	for _, want := range []string{"ghost-structured", "ghost-raw", "bad-structured.example", "bad-raw.example"} {
		if !strings.Contains(logText, want) {
			t.Errorf("warning missing %q: %q", want, logText)
		}
	}
}

// resolve rules with an unknown explicit server must be dropped, while rules
// pointing at dns-default, an unlock-generated server, or no server at all are
// kept. route.final and route.default_domain_resolver must stay intact.
func TestSanitizeRouteRuleReferences_ResolveServerReferences(t *testing.T) {
	logs := captureRouteTestLogs(t)
	spec := &model.NodeSpec{
		Protocol:        "shadowsocks",
		ServerPort:      111,
		Cipher:          "aes-128-gcm",
		DefaultOutbound: "keep-out",
		CustomOutbounds: []model.OutboundConfig{
			{Tag: "keep-out", Protocol: "socks", Settings: map[string]any{"server": "1.2.3.4", "server_port": 1080}},
		},
		Routes: []model.RouteRule{
			{ID: 1, Match: []string{"unlock.example"}, Action: "dns", ActionValue: "1.2.3.4"},
		},
		CustomRoutes: []map[string]any{
			{"domain_suffix": []string{"drop-resolve.example"}, "action": "resolve", "server": "missing-dns"},
			{"domain_suffix": []string{"keep-default.example"}, "action": "resolve", "server": "dns-default"},
			{"domain_suffix": []string{"keep-unlock.example"}, "action": "resolve", "server": "dns-unlock-1-2-3-4-53"},
			{"domain_suffix": []string{"keep-noserver.example"}, "action": "resolve"},
		},
	}
	cfg := buildConfig(config.KernelConfig{LogLevel: "info", ConfigDir: t.TempDir()}, spec, testUsers, kernel.TLSCert{})

	dns, ok := cfg["dns"].(M)
	if !ok {
		t.Fatal("expected unlock-generated dns section")
	}
	serverTags := map[string]bool{}
	for _, server := range dns["servers"].([]M) {
		if tag, _ := server["tag"].(string); tag != "" {
			serverTags[tag] = true
		}
	}
	for _, tag := range []string{"dns-default", "dns-unlock-1-2-3-4-53"} {
		if !serverTags[tag] {
			t.Fatalf("dns server %q missing from final dns.servers: %#v", tag, dns)
		}
	}

	route := cfg["route"].(M)
	assertMapValue(t, route, "final", "keep-out")
	resolver, ok := route["default_domain_resolver"].(M)
	if !ok {
		t.Fatalf("default_domain_resolver missing: %#v", route)
	}
	assertMapValue(t, resolver, "server", "dns-default")

	rules := route["rules"].([]M)
	// sniff + 3 valid raw resolve + front SSRF pair + panel unlock (4 rules).
	if len(rules) != 10 {
		t.Fatalf("rules count = %d, want 10 after dropping invalid resolve: %#v", len(rules), rules)
	}
	if idx, rule := findRuleByDomainSuffix(rules, "drop-resolve.example"); idx >= 0 {
		t.Fatalf("resolve rule with unknown server was not dropped: index=%d rule=%#v", idx, rule)
	}
	assertMapValue(t, rules[1], "domain_suffix", []string{"keep-default.example"})
	assertMapValue(t, rules[1], "action", "resolve")
	assertMapValue(t, rules[1], "server", "dns-default")
	assertMapValue(t, rules[2], "domain_suffix", []string{"keep-unlock.example"})
	assertMapValue(t, rules[2], "action", "resolve")
	assertMapValue(t, rules[2], "server", "dns-unlock-1-2-3-4-53")
	assertMapValue(t, rules[3], "domain_suffix", []string{"keep-noserver.example"})
	assertMapValue(t, rules[3], "action", "resolve")
	if _, exists := rules[3]["server"]; exists {
		t.Fatalf("no-server resolve rule gained a server: %#v", rules[3])
	}
	assertSSRFBlockPair(t, rules, 4)
	assertMapValue(t, rules[6], "domain_suffix", []string{"unlock.example"})
	assertMapValue(t, rules[6], "action", "resolve")
	assertMapValue(t, rules[6], "server", "dns-unlock-1-2-3-4-53")
	if rules[9]["outbound"] != "direct" {
		t.Fatalf("panel unlock direct rule missing: %#v", rules[9])
	}

	logText := logs.String()
	if !strings.Contains(logText, "route rule: unknown DNS server, skipping resolve rule") {
		t.Fatalf("missing unknown-server warning: %q", logText)
	}
	if !strings.Contains(logText, "missing-dns") || !strings.Contains(logText, "drop-resolve.example") {
		t.Fatalf("unknown-server warning missing details: %q", logText)
	}

	// Action matching is trim/case-insensitive and does not disturb the
	// surrounding route fields.
	direct := M{
		"outbounds": []M{{"tag": "direct"}, {"tag": "block"}},
		"dns":       M{"servers": []M{{"tag": "dns-default"}}},
		"route": M{
			"final":                   "direct",
			"default_domain_resolver": M{"server": "dns-default"},
			"rules": []M{
				{"domain_suffix": []string{"mixed-drop.example"}, "action": " ReSoLvE ", "server": "missing-mixed"},
				{"domain_suffix": []string{"mixed-keep.example"}, "action": "resolve", "server": "dns-default"},
			},
		},
	}
	sanitizeRouteRuleReferences(direct)
	directRoute := direct["route"].(M)
	directRules := directRoute["rules"].([]M)
	if len(directRules) != 1 {
		t.Fatalf("mixed-case resolve rule was not dropped: %#v", directRules)
	}
	assertMapValue(t, directRules[0], "domain_suffix", []string{"mixed-keep.example"})
	assertMapValue(t, directRoute, "final", "direct")
	assertMapValue(t, directRoute["default_domain_resolver"].(M), "server", "dns-default")
}

// Raw custom_routes rules are validated against sing-box v1.14.11's strict
// action parser before compilation. Invalid rules are skipped with a warning;
// valid ones remain in their original relative order and raw data is untouched.
func TestRawCustomRouteActionStrictValidation(t *testing.T) {
	logs := captureRouteTestLogs(t)
	raw := []map[string]any{
		// route-options: unknown/misplaced fields, empty action, mutual TLS flags.
		{"domain_suffix": []string{"ro-rewrite-ttl.example"}, "action": "route-options", "rewrite_ttl": 60},
		{"domain_suffix": []string{"ro-outbound.example"}, "action": "route-options", "outbound": "direct"},
		{"domain_suffix": []string{"ro-empty.example"}, "action": "route-options"},
		{"domain_suffix": []string{"ro-empty-false.example"}, "action": "route-options", "udp_connect": false},
		{"domain_suffix": []string{"ro-both-frag.example"}, "action": "route-options", "tls_fragment": true, "tls_record_fragment": true},
		// route-options: valid options.
		{"domain_suffix": []string{"ro-valid.example"}, "action": "route-options", "override_address": "1.2.3.4", "override_port": 8443},
		{"domain_suffix": []string{"ro-valid-udp.example"}, "action": "route-options", "udp_connect": true, "tls_fragment": true, "tls_fragment_fallback_delay": "1s"},
		// reject: unknown field, bad method, drop+no_drop conflict.
		{"domain_suffix": []string{"reject-timeout.example"}, "action": "reject", "timeout": "1s"},
		{"domain_suffix": []string{"reject-method.example"}, "action": "reject", "method": "block"},
		{"domain_suffix": []string{"reject-drop-nodrop.example"}, "action": "reject", "method": "drop", "no_drop": true},
		// reject: valid method/no_drop combinations.
		{"domain_suffix": []string{"reject-nodrop.example"}, "action": "reject", "no_drop": true},
		{"domain_suffix": []string{"reject-reply.example"}, "action": "reject", "method": "reply"},
		{"domain_suffix": []string{"reject-drop.example"}, "action": "reject", "method": "drop"},
		// Other actions reject unknown action fields per upstream parser.
		{"domain_suffix": []string{"route-rewrite-ttl.example"}, "action": "route", "outbound": "direct", "rewrite_ttl": 60},
		{"domain_suffix": []string{"sniff-unknown.example"}, "action": "sniff", "sniffer": []string{"tls"}, "bogus": true},
		{"domain_suffix": []string{"resolve-unknown.example"}, "action": "resolve", "server": "dns-default", "bogus": true},
		{"domain_suffix": []string{"hijack-unknown.example"}, "action": "hijack-dns", "timeout": "1s"},
		// Valid actions/fields survive.
		{"domain_suffix": []string{"sniff-valid.example"}, "action": "sniff", "sniffer": []string{"tls"}, "timeout": "100ms"},
		{"domain_suffix": []string{"resolve-valid.example"}, "action": "resolve", "server": "dns-default", "rewrite_ttl": 60},
		{"domain_suffix": []string{"hijack-valid.example"}, "action": "hijack-dns"},
		// Unknown action values are rejected too ("direct" is not a sing-box action).
		{"domain_suffix": []string{"unknown-action.example"}, "action": "direct"},
	}

	route := buildRoutesTest(nil, nil, raw)
	rules := route["rules"].([]M)
	// sniff + 8 kept raw rules + front SSRF pair + final direct guard (3).
	if len(rules) != 14 {
		t.Fatalf("rules count = %d, want 14: %#v", len(rules), rules)
	}

	kept := map[string]func(t *testing.T, rule M){
		"ro-valid.example": func(t *testing.T, rule M) {
			assertMapValue(t, rule, "action", "route-options")
			assertMapValue(t, rule, "override_address", "1.2.3.4")
			assertMapValue(t, rule, "override_port", 8443)
		},
		"ro-valid-udp.example": func(t *testing.T, rule M) {
			assertMapValue(t, rule, "action", "route-options")
			assertMapValue(t, rule, "udp_connect", true)
			assertMapValue(t, rule, "tls_fragment", true)
			assertMapValue(t, rule, "tls_fragment_fallback_delay", "1s")
		},
		"reject-nodrop.example": func(t *testing.T, rule M) {
			assertMapValue(t, rule, "action", "reject")
			assertMapValue(t, rule, "no_drop", true)
		},
		"reject-reply.example": func(t *testing.T, rule M) {
			assertMapValue(t, rule, "action", "reject")
			assertMapValue(t, rule, "method", "reply")
		},
		"reject-drop.example": func(t *testing.T, rule M) {
			assertMapValue(t, rule, "action", "reject")
			assertMapValue(t, rule, "method", "drop")
		},
		"sniff-valid.example": func(t *testing.T, rule M) {
			assertMapValue(t, rule, "action", "sniff")
			assertMapValue(t, rule, "sniffer", []string{"tls"})
			assertMapValue(t, rule, "timeout", "100ms")
		},
		"resolve-valid.example": func(t *testing.T, rule M) {
			assertMapValue(t, rule, "action", "resolve")
			assertMapValue(t, rule, "server", "dns-default")
			assertMapValue(t, rule, "rewrite_ttl", 60)
		},
		"hijack-valid.example": func(t *testing.T, rule M) {
			assertMapValue(t, rule, "action", "hijack-dns")
		},
	}
	for domain, check := range kept {
		idx, rule := findRuleByDomainSuffix(rules, domain)
		if idx < 0 {
			t.Fatalf("valid raw rule %q was dropped: %#v", domain, rules)
		}
		check(t, rule)
	}
	wantOrder := []string{
		"ro-valid.example",
		"ro-valid-udp.example",
		"reject-nodrop.example",
		"reject-reply.example",
		"reject-drop.example",
		"sniff-valid.example",
		"resolve-valid.example",
		"hijack-valid.example",
	}
	for i, domain := range wantOrder {
		assertMapValue(t, rules[1+i], "domain_suffix", []string{domain})
	}
	assertSSRFBlockPair(t, rules, 9)
	assertFinalDirectGuard(t, rules)

	dropped := []string{
		"ro-rewrite-ttl.example",
		"ro-outbound.example",
		"ro-empty.example",
		"ro-empty-false.example",
		"ro-both-frag.example",
		"reject-timeout.example",
		"reject-method.example",
		"reject-drop-nodrop.example",
		"route-rewrite-ttl.example",
		"sniff-unknown.example",
		"resolve-unknown.example",
		"hijack-unknown.example",
		"unknown-action.example",
	}
	for _, domain := range dropped {
		if idx, rule := findRuleByDomainSuffix(rules, domain); idx >= 0 {
			t.Errorf("invalid raw rule %q was kept: index=%d rule=%#v", domain, idx, rule)
		}
	}

	// Validation must not mutate the panel-owned raw rule data.
	if len(raw) != 21 {
		t.Fatalf("raw custom routes length = %d, want 21", len(raw))
	}
	assertMapValue(t, M(raw[0]), "action", "route-options")
	assertMapValue(t, M(raw[0]), "rewrite_ttl", 60)

	logText := logs.String()
	warnNeedle := "raw custom route: invalid rule action, skipping rule"
	if got := strings.Count(logText, warnNeedle); got != len(dropped) {
		t.Fatalf("invalid-action warning count = %d, want %d: %q", got, len(dropped), logText)
	}
	for _, want := range []string{
		"unknown field",
		"empty route option action",
		"mutually exclusive",
		"unknown reject method",
		"no_drop is not available",
		"unknown rule action",
		"ro-rewrite-ttl.example",
	} {
		if !strings.Contains(logText, want) {
			t.Errorf("warnings missing %q: %q", want, logText)
		}
	}
}

// Normal panel routes, guarded direct/block rules and a dns-out rule whose
// outbound is auto-created by ensureDNSOutbound must all survive sanitizing.
func TestSanitizeRouteRuleReferences_PreservesNormalPanelGuardsAndDNSOut(t *testing.T) {
	logs := captureRouteTestLogs(t)
	spec := &model.NodeSpec{
		Protocol:   "shadowsocks",
		ServerPort: 111,
		Cipher:     "aes-128-gcm",
		Routes: []model.RouteRule{
			{ID: 1, Match: []string{"direct.example"}, Action: "direct"},
			{ID: 2, Match: []string{"block.example"}, Action: "block"},
		},
		CustomRoutes: []map[string]any{
			{"domain_suffix": []string{"dns-out.example"}, "outbound": "dns-out"},
		},
	}
	cfg := buildConfig(config.KernelConfig{LogLevel: "info"}, spec, testUsers, kernel.TLSCert{})

	outboundTags := map[string]bool{}
	for _, outbound := range cfg["outbounds"].([]M) {
		if tag, _ := outbound["tag"].(string); tag != "" {
			outboundTags[tag] = true
		}
	}
	if !outboundTags["dns-out"] {
		t.Fatalf("ensureDNSOutbound did not add dns-out: %#v", cfg["outbounds"])
	}

	route := cfg["route"].(M)
	rules := route["rules"].([]M)
	// sniff + raw dns-out + front SSRF pair + guarded direct (4) +
	// panel block (1) + final direct guard (3).
	if len(rules) != 12 {
		t.Fatalf("rules count = %d, want 12: %#v", len(rules), rules)
	}
	assertMapValue(t, rules[0], "action", "sniff")
	if idx, rule := findRuleByDomainSuffix(rules, "dns-out.example"); idx != 1 {
		t.Fatalf("dns-out rule moved/dropped: index=%d rule=%#v", idx, rule)
	}
	assertMapValue(t, rules[1], "outbound", "dns-out")
	assertSSRFBlockPair(t, rules, 2)
	direct := assertDirectGuardAt(t, rules, 4, "direct")
	assertMapValue(t, rules[4], "domain_suffix", []string{"direct.example"})
	assertMapValue(t, direct, "domain_suffix", []string{"direct.example"})
	assertMapValue(t, rules[8], "domain_suffix", []string{"block.example"})
	assertMapValue(t, rules[8], "outbound", "block")
	assertMapValue(t, route, "final", "direct")
	assertFinalDirectGuard(t, rules)

	for i, rule := range rules {
		if outbound, _ := rule["outbound"].(string); outbound != "" && !outboundTags[outbound] {
			t.Errorf("rules[%d] retained invalid outbound %q: %#v", i, outbound, rule)
		}
	}
	if strings.Contains(logs.String(), "route rule: unknown") {
		t.Fatalf("normal config produced sanitizer warnings: %q", logs.String())
	}
}
