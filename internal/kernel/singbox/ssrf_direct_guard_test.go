package singbox

import (
	"reflect"
	"testing"

	"github.com/hexllm/cbnode/internal/model"
	"github.com/hexllm/cbnode/internal/panel"
)

func isSSRFBlockRule(rule M, v4 bool) bool {
	if len(rule) != 2 || rule["outbound"] != "block" {
		return false
	}
	want := ssrfPrivateIPv6CIDRs
	if v4 {
		want = ssrfPrivateIPv4CIDRs
	}
	got, ok := rule["ip_cidr"].([]string)
	if !ok || len(got) != len(want) {
		return false
	}
	for i := range want {
		if got[i] != want[i] {
			return false
		}
	}
	return true
}

func isFinalDirectGuard(rules []M, start int) bool {
	if start < 0 || len(rules)-start != 3 {
		return false
	}
	resolve := rules[start]
	if len(resolve) != 1 || resolve["action"] != "resolve" {
		return false
	}
	return isSSRFBlockRule(rules[start+1], true) && isSSRFBlockRule(rules[start+2], false)
}

func assertFinalDirectGuard(t *testing.T, rules []M) {
	t.Helper()
	start := len(rules) - 3
	if start < 0 || !isFinalDirectGuard(rules, start) {
		t.Fatalf("missing trailing final-direct guard (resolve + IPv4 block + IPv6 block): %#v", rules)
	}
}

func assertSSRFBlockPair(t *testing.T, rules []M, start int) {
	t.Helper()
	if start < 0 || start+1 >= len(rules) {
		t.Fatalf("SSRF block pair at %d out of range (len=%d)", start, len(rules))
	}
	if !isSSRFBlockRule(rules[start], true) {
		t.Fatalf("rules[%d] is not the private IPv4 block: %#v", start, rules[start])
	}
	if !isSSRFBlockRule(rules[start+1], false) {
		t.Fatalf("rules[%d] is not the private IPv6 block: %#v", start+1, rules[start+1])
	}
}

// assertResolveCopyMatches verifies that the resolve copy preserved every match
// field of the original rule and dropped only its outbound reference.
func assertResolveCopyMatches(t *testing.T, resolve, original M) {
	t.Helper()
	if _, exists := resolve["outbound"]; exists {
		t.Fatalf("resolve copy must not carry outbound: %#v", resolve)
	}
	for key, value := range original {
		if key == "outbound" || key == "action" {
			continue
		}
		if !reflect.DeepEqual(resolve[key], value) {
			t.Fatalf("resolve copy key %q = %#v, want %#v", key, resolve[key], value)
		}
	}
}

// assertDirectGuardAt checks rules[start:start+4] is the direct guard sequence
// [resolve copy, private IPv4 block, private IPv6 block, original direct rule]
// and returns the original rule.
func assertDirectGuardAt(t *testing.T, rules []M, start int, wantOutbound string) M {
	t.Helper()
	if start < 0 || start+3 >= len(rules) {
		t.Fatalf("direct guard at %d out of range (len=%d): %#v", start, len(rules), rules)
	}
	resolve := rules[start]
	if resolve["action"] != "resolve" {
		t.Fatalf("rules[%d] action = %v, want resolve: %#v", start, resolve["action"], resolve)
	}
	if _, exists := resolve["outbound"]; exists {
		t.Fatalf("rules[%d] resolve copy must not carry outbound: %#v", start, resolve)
	}
	assertSSRFBlockPair(t, rules, start+1)
	original := rules[start+3]
	if original["outbound"] != wantOutbound {
		t.Fatalf("rules[%d] outbound = %v, want %s: %#v", start+3, original["outbound"], wantOutbound, original)
	}
	return original
}

func TestIsDirectEgressRule(t *testing.T) {
	cases := []struct {
		name string
		rule M
		want bool
	}{
		{"plain direct", M{"outbound": "direct"}, true},
		{"case and space direct", M{"outbound": " DIRECT "}, true},
		{"proxy outbound", M{"outbound": "some-proxy"}, false},
		{"no outbound", M{"domain": []string{"x.example"}}, false},
		{"route action direct outbound", M{"action": "route", "outbound": "direct"}, true},
		{"route action padded", M{"action": " ROUTE ", "outbound": " Direct "}, true},
		{"route action proxy outbound", M{"action": "route", "outbound": "proxy"}, false},
		{"sniff action direct outbound", M{"action": "sniff", "outbound": "direct"}, false},
		{"resolve action direct outbound", M{"action": "resolve", "outbound": "direct"}, false},
		{"reject action direct outbound", M{"action": "reject", "outbound": "direct"}, false},
		{"action direct without outbound", M{"action": "direct"}, true},
		{"action direct padded", M{"action": " Direct "}, true},
		{"route action without outbound", M{"action": "route"}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := isDirectEgressRule(tc.rule); got != tc.want {
				t.Fatalf("isDirectEgressRule(%#v) = %v, want %v", tc.rule, got, tc.want)
			}
		})
	}
}

func TestGuardDirectRulesResolveCopyActionRouteAndMatchPreservation(t *testing.T) {
	rule := M{
		"type":     "logical",
		"mode":     "and",
		"rules":    []M{{"domain": []string{"a.example"}}, {"port": []int{443}}},
		"action":   "route",
		"outbound": "direct",
	}
	guarded := guardDirectEgressRule(rule)
	if len(guarded) != 4 {
		t.Fatalf("guardDirectEgressRule: got %d rules, want 4: %#v", len(guarded), guarded)
	}
	resolve := guarded[0]
	assertMapValue(t, resolve, "type", "logical")
	assertMapValue(t, resolve, "mode", "and")
	assertMapValue(t, resolve, "rules", rule["rules"])
	assertMapValue(t, resolve, "action", "resolve")
	if _, exists := resolve["outbound"]; exists {
		t.Fatalf("resolve copy kept outbound: %#v", resolve)
	}
	assertSSRFBlockPair(t, guarded, 1)
	// The original rule is passed through untouched.
	if guarded[3]["action"] != "route" || guarded[3]["outbound"] != "direct" {
		t.Fatalf("original rule mutated: %#v", guarded[3])
	}
}

// Structured custom route: Action direct + Domains must compile to
// resolve (same match) -> block4 -> block6 -> original direct, and the guard
// must appear in order in buildRoutesWithFinal's output.
func TestSSRFDirectGuardStructuredCustomRule(t *testing.T) {
	rule := model.CustomRouteRule{
		Match:  model.RouteMatch{Domains: []string{"private.example"}},
		Action: model.RouteAction{Type: "direct"},
	}
	compiled := compileCustomRouteRuleUnlock(rule, newDNSUnlockCollector(""))
	if len(compiled) != 4 {
		t.Fatalf("compiled rules: got %d, want 4: %#v", len(compiled), compiled)
	}
	compiledOriginal := assertDirectGuardAt(t, compiled, 0, "direct")
	assertMapValue(t, compiled[0], "action", "resolve")
	assertMapValue(t, compiled[0], "domain", []string{"private.example"})
	assertResolveCopyMatches(t, compiled[0], compiledOriginal)
	assertMapValue(t, compiledOriginal, "domain", []string{"private.example"})

	route := buildRoutesTest(nil, []model.CustomRouteRule{rule}, nil)
	rules := route["rules"].([]M)
	// sniff + guarded structured rule + front SSRF blocks + final-direct guard.
	if len(rules) != 10 {
		t.Fatalf("rules count: got %d, want 10: %#v", len(rules), rules)
	}
	assertMapValue(t, rules[0], "action", "sniff")
	original := assertDirectGuardAt(t, rules, 1, "direct")
	assertMapValue(t, rules[1], "domain", []string{"private.example"})
	assertResolveCopyMatches(t, rules[1], original)
	assertMapValue(t, original, "domain", []string{"private.example"})
	assertSSRFBlockPair(t, rules, 5)
	assertFinalDirectGuard(t, rules)
}

// Panel route: a direct action compiles to domain_suffix direct and gets the
// same four-rule guard after the built-in front SSRF blocks.
func TestSSRFDirectGuardPanelDirectRule(t *testing.T) {
	panelRoutes := testRouteRules([]panel.RouteRule{
		{ID: 1, Match: []string{"private.example"}, Action: "direct"},
	})
	route := buildRoutesTest(panelRoutes, nil, nil)
	rules := route["rules"].([]M)
	// sniff + front SSRF blocks + guarded panel direct rule + final-direct guard.
	if len(rules) != 10 {
		t.Fatalf("rules count: got %d, want 10: %#v", len(rules), rules)
	}
	assertMapValue(t, rules[0], "action", "sniff")
	assertSSRFBlockPair(t, rules, 1)
	original := assertDirectGuardAt(t, rules, 3, "direct")
	assertMapValue(t, rules[3], "action", "resolve")
	assertMapValue(t, rules[3], "domain_suffix", []string{"private.example"})
	assertResolveCopyMatches(t, rules[3], original)
	assertMapValue(t, original, "domain_suffix", []string{"private.example"})
	assertFinalDirectGuard(t, rules)
}

// Raw custom routes: direct rules (with or without destination matchers) are
// guarded, while proxy outbounds and explicit non-route actions pass through
// untouched.
func TestSSRFDirectGuardRawCustomRoutes(t *testing.T) {
	raw := []map[string]any{
		{"domain_suffix": []string{"raw.example"}, "outbound": "direct"},
		{"domain_suffix": []string{"proxy.example"}, "outbound": "some-proxy"},
		{"port": []int{53}, "outbound": "direct"},
		{"action": "sniff", "sniffer": []string{"tls"}},
	}
	route := buildRoutesTest(nil, nil, raw)
	rules := route["rules"].([]M)
	// sniff + guarded raw direct (4) + raw proxy (1) + guarded raw port
	// direct (4) + raw sniff (1) + front SSRF blocks (2) + final guard (3).
	if len(rules) != 16 {
		t.Fatalf("rules count: got %d, want 16: %#v", len(rules), rules)
	}
	assertMapValue(t, rules[0], "action", "sniff")

	rawDirect := assertDirectGuardAt(t, rules, 1, "direct")
	assertMapValue(t, rules[1], "domain_suffix", []string{"raw.example"})
	assertResolveCopyMatches(t, rules[1], rawDirect)
	assertMapValue(t, rawDirect, "domain_suffix", []string{"raw.example"})

	if rules[5]["outbound"] != "some-proxy" {
		t.Fatalf("raw proxy rule changed: %#v", rules[5])
	}
	assertMapValue(t, rules[5], "domain_suffix", []string{"proxy.example"})
	if _, exists := rules[5]["action"]; exists {
		t.Fatalf("raw proxy rule gained an action: %#v", rules[5])
	}

	rawPortDirect := assertDirectGuardAt(t, rules, 6, "direct")
	assertMapValue(t, rules[6], "port", []int{53})
	assertResolveCopyMatches(t, rules[6], rawPortDirect)
	assertMapValue(t, rawPortDirect, "port", []int{53})

	assertMapValue(t, rules[10], "action", "sniff")
	assertMapValue(t, rules[10], "sniffer", []string{"tls"})
	if _, exists := rules[10]["outbound"]; exists {
		t.Fatalf("raw sniff rule gained an outbound: %#v", rules[10])
	}
	assertSSRFBlockPair(t, rules, 11)
	assertFinalDirectGuard(t, rules)
}

// Raw logical direct rules keep type/mode/rules in the resolve copy, drop
// outbound, and are followed by the private blocks and the untouched original.
func TestSSRFDirectGuardRawLogicalRule(t *testing.T) {
	raw := map[string]any{
		"type":     "logical",
		"mode":     "and",
		"rules":    []map[string]any{{"domain": []string{"a.example"}}, {"port": []int{443}}},
		"outbound": "direct",
	}
	route := buildRoutesTest(nil, nil, []map[string]any{raw})
	rules := route["rules"].([]M)
	if len(rules) != 10 {
		t.Fatalf("rules count: got %d, want 10: %#v", len(rules), rules)
	}
	assertMapValue(t, rules[0], "action", "sniff")
	resolve := rules[1]
	assertMapValue(t, resolve, "type", "logical")
	assertMapValue(t, resolve, "mode", "and")
	assertMapValue(t, resolve, "action", "resolve")
	if _, exists := resolve["outbound"]; exists {
		t.Fatalf("logical resolve copy kept outbound: %#v", resolve)
	}
	resolveChildren, ok := resolve["rules"].([]map[string]any)
	if !ok || len(resolveChildren) != 2 {
		t.Fatalf("logical resolve children = %#v, want 2 conditions", resolve["rules"])
	}
	assertMapValue(t, resolveChildren[0], "domain", []string{"a.example"})
	assertMapValue(t, resolveChildren[1], "port", []int{443})

	original := assertDirectGuardAt(t, rules, 1, "direct")
	assertMapValue(t, original, "type", "logical")
	assertMapValue(t, original, "mode", "and")
	originalChildren, ok := original["rules"].([]map[string]any)
	if !ok || len(originalChildren) != 2 {
		t.Fatalf("logical original children = %#v, want 2 conditions", original["rules"])
	}
	assertMapValue(t, originalChildren[0], "domain", []string{"a.example"})
	assertMapValue(t, originalChildren[1], "port", []int{443})
	assertSSRFBlockPair(t, rules, 5)
	assertFinalDirectGuard(t, rules)
}

// A final that resolves to direct appends exactly resolve -> block4 -> block6
// at the very end; an available proxy final keeps the tail free of guards.
func TestSSRFDirectGuardFinalFallback(t *testing.T) {
	t.Run("empty default_outbound ends with direct guard", func(t *testing.T) {
		route := buildRoutesWithFinal(nil, nil, nil, "", nil, newDNSUnlockCollector(""), false, false)
		assertMapValue(t, route, "final", "direct")
		rules := route["rules"].([]M)
		if len(rules) != 6 {
			t.Fatalf("rules count: got %d, want 6 (sniff + front blocks + final guard): %#v", len(rules), rules)
		}
		assertSSRFBlockPair(t, rules, 1)
		assertFinalDirectGuard(t, rules)
		assertMapValue(t, rules[3], "action", "resolve")
	})

	t.Run("missing default_outbound tag falls back to direct guard", func(t *testing.T) {
		tags := map[string]struct{}{"direct": {}, "block": {}, "cb-group": {}}
		route := buildRoutesWithFinal(nil, nil, nil, "missing-tag", tags, newDNSUnlockCollector(""), false, false)
		assertMapValue(t, route, "final", "direct")
		rules := route["rules"].([]M)
		if len(rules) != 6 {
			t.Fatalf("rules count: got %d, want 6: %#v", len(rules), rules)
		}
		assertFinalDirectGuard(t, rules)
	})

	t.Run("available proxy final has no tail guard", func(t *testing.T) {
		tags := map[string]struct{}{"direct": {}, "block": {}, "cb-group": {}}
		route := buildRoutesWithFinal(nil, nil, nil, " CB-GROUP ", tags, newDNSUnlockCollector(""), false, false)
		assertMapValue(t, route, "final", "cb-group")
		rules := route["rules"].([]M)
		if len(rules) != 3 {
			t.Fatalf("rules count: got %d, want 3 (sniff + front blocks only): %#v", len(rules), rules)
		}
		for i, rule := range rules {
			if rule["action"] == "resolve" {
				t.Fatalf("unexpected trailing resolve guard at %d for proxy final: %#v", i, rules)
			}
		}
		assertSSRFBlockPair(t, rules, 1)
	})
}

// IP-only structured direct rules are guarded too: the resolve copy carries
// the configured ip_cidr, followed by block4/block6 and the original rule.
func TestSSRFDirectGuardIPOnlyStructuredRule(t *testing.T) {
	rule := model.CustomRouteRule{
		Match:  model.RouteMatch{IPCIDRs: []string{"10.0.0.0/8"}},
		Action: model.RouteAction{Type: "direct"},
	}
	route := buildRoutesTest(nil, []model.CustomRouteRule{rule}, nil)
	rules := route["rules"].([]M)
	if len(rules) != 10 {
		t.Fatalf("rules count: got %d, want 10: %#v", len(rules), rules)
	}
	original := assertDirectGuardAt(t, rules, 1, "direct")
	assertMapValue(t, rules[1], "action", "resolve")
	assertMapValue(t, rules[1], "ip_cidr", []string{"10.0.0.0/8"})
	assertResolveCopyMatches(t, rules[1], original)
	assertMapValue(t, original, "ip_cidr", []string{"10.0.0.0/8"})
	assertSSRFBlockPair(t, rules, 5)
	assertFinalDirectGuard(t, rules)
}

// Panel and structured dns-action rules already compile their own
// resolve -> block -> direct chain and must not receive an extra direct guard.
func TestSSRFDirectGuardDNSUnlockNotWrapped(t *testing.T) {
	tags := map[string]struct{}{"direct": {}, "block": {}, "cb-group": {}}

	t.Run("panel dns action", func(t *testing.T) {
		route := buildRoutesWithFinal(
			[]model.RouteRule{{ID: 1, Match: []string{"netflix.example"}, Action: "dns", ActionValue: "1.2.3.4"}},
			nil, nil, "cb-group", tags, newDNSUnlockCollector(""), false, false,
		)
		rules := route["rules"].([]M)
		// sniff + front SSRF blocks + one resolve/block/block/direct chain.
		if len(rules) != 7 {
			t.Fatalf("rules count: got %d, want 7: %#v", len(rules), rules)
		}
		assertSSRFBlockPair(t, rules, 1)
		resolve := rules[3]
		assertMapValue(t, resolve, "action", "resolve")
		assertMapValue(t, resolve, "server", "dns-unlock-1-2-3-4-53")
		assertMapValue(t, resolve, "domain_suffix", []string{"netflix.example"})
		if _, exists := resolve["outbound"]; exists {
			t.Fatalf("dns resolve rule must not carry outbound: %#v", resolve)
		}
		original := assertDirectGuardAt(t, rules, 3, "direct")
		assertMapValue(t, original, "domain_suffix", []string{"netflix.example"})
		if got := countResolveRules(rules); got != 1 {
			t.Fatalf("resolve rule count: got %d, want 1 chain resolve: %#v", got, rules)
		}
		assertSSRFBlocksBetweenResolveAndDirect(t, rules)
	})

	t.Run("structured dns action", func(t *testing.T) {
		custom := []model.CustomRouteRule{{
			Match:  model.RouteMatch{DomainSuffixes: []string{"unlock.example"}},
			Action: model.RouteAction{Type: "dns", Target: "1.2.3.4"},
		}}
		route := buildRoutesWithFinal(
			nil, custom, nil, "cb-group", tags, newDNSUnlockCollector(""), false, false,
		)
		rules := route["rules"].([]M)
		if len(rules) != 7 {
			t.Fatalf("rules count: got %d, want 7: %#v", len(rules), rules)
		}
		assertSSRFBlockPair(t, rules, 1)
		resolve := rules[3]
		assertMapValue(t, resolve, "action", "resolve")
		assertMapValue(t, resolve, "server", "dns-unlock-1-2-3-4-53")
		assertMapValue(t, resolve, "domain_suffix", []string{"unlock.example"})
		if _, exists := resolve["outbound"]; exists {
			t.Fatalf("dns resolve rule must not carry outbound: %#v", resolve)
		}
		original := assertDirectGuardAt(t, rules, 3, "direct")
		assertMapValue(t, original, "domain_suffix", []string{"unlock.example"})
		if got := countResolveRules(rules); got != 1 {
			t.Fatalf("resolve rule count: got %d, want 1 chain resolve: %#v", got, rules)
		}
		assertSSRFBlocksBetweenResolveAndDirect(t, rules)
	})
}

func countResolveRules(rules []M) int {
	count := 0
	for _, rule := range rules {
		if rule["action"] == "resolve" {
			count++
		}
	}
	return count
}
