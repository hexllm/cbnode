package singbox

import (
	"testing"

	"github.com/hexllm/cbnode/internal/model"
)

// ruleConditionMaps returns the condition maps of one compiled rule: the rule
// itself for a flat rule, or its nested rules for a logical AND rule.
func ruleConditionMaps(rule M) []M {
	if rule["type"] == "logical" {
		conditions, _ := rule["rules"].([]M)
		return conditions
	}
	return []M{rule}
}

func ruleHasConditionKey(rule M, key string) bool {
	for _, cond := range ruleConditionMaps(rule) {
		if _, ok := cond[key]; ok {
			return true
		}
	}
	return false
}

func TestCompileCustomRouteRule_GeoDomainAndPlainIPStayANDed(t *testing.T) {
	c := newDNSUnlockCollector("")
	rules := compileCustomRouteRuleUnlock(model.CustomRouteRule{
		Match: model.RouteMatch{
			Domains: []string{"geosite:netflix"},
			IPCIDRs: []string{"1.1.1.0/24"},
		},
		Action: model.RouteAction{Type: "direct"},
	}, c)
	if len(rules) != 4 {
		t.Fatalf("rules count: got %d, want 4 (resolve + 2 blocks + original direct): %#v", len(rules), rules)
	}
	resolve := rules[0]
	assertMapValue(t, resolve, "action", "resolve")
	if !ruleHasConditionKey(resolve, "rule_set") || !ruleHasConditionKey(resolve, "ip_cidr") {
		t.Fatalf("resolve copy must AND rule_set with ip_cidr: %#v", resolve)
	}
	rule := assertDirectGuardAt(t, rules, 0, "direct")
	if !ruleHasConditionKey(rule, "rule_set") || !ruleHasConditionKey(rule, "ip_cidr") {
		t.Fatalf("compiled rule must AND rule_set with ip_cidr: %#v", rule)
	}
	assertMapValue(t, rule, "outbound", "direct")
	assertResolveCopyMatches(t, resolve, rule)
}

func TestCompileCustomRouteRule_SameFieldMixedORKeepsAND(t *testing.T) {
	c := newDNSUnlockCollector("")
	rules := compileCustomRouteRuleUnlock(model.CustomRouteRule{
		Match: model.RouteMatch{
			Domains:     []string{"a.example", "geosite:x"},
			IPCIDRs:     []string{"1.1.1.0/24"},
			Ports:       []string{"443"},
			SourceCIDRs: []string{"10.0.0.0/8"},
		},
		Action: model.RouteAction{Type: "direct"},
	}, c)
	if len(rules) != 8 {
		t.Fatalf("rules count: got %d, want 8 (2 direct branches * 4-rule guard): %#v", len(rules), rules)
	}
	plain := assertDirectGuardAt(t, rules, 0, "direct")
	geo := assertDirectGuardAt(t, rules, 4, "direct")
	assertMapValue(t, rules[0], "domain", []string{"a.example"})
	assertMapValue(t, rules[4], "rule_set", []string{"geosite-x"})
	for _, idx := range []int{0, 4} {
		if _, ok := rules[idx]["type"]; ok {
			t.Fatalf("rule[%d] should be flat, got %#v", idx, rules[idx])
		}
		assertMapValue(t, rules[idx], "ip_cidr", []string{"1.1.1.0/24"})
		assertMapValue(t, rules[idx], "port", []int{443})
		assertMapValue(t, rules[idx], "source_ip_cidr", []string{"10.0.0.0/8"})
	}
	for _, original := range []M{plain, geo} {
		if _, ok := original["type"]; ok {
			t.Fatalf("original direct branch should be flat, got %#v", original)
		}
		assertMapValue(t, original, "ip_cidr", []string{"1.1.1.0/24"})
		assertMapValue(t, original, "port", []int{443})
		assertMapValue(t, original, "source_ip_cidr", []string{"10.0.0.0/8"})
		assertMapValue(t, original, "outbound", "direct")
	}
}

func TestCompileCustomRouteRule_PlainMultiFieldFlat(t *testing.T) {
	c := newDNSUnlockCollector("")
	rules := compileCustomRouteRuleUnlock(model.CustomRouteRule{
		Match: model.RouteMatch{
			Domains:        []string{"full.example.com"},
			DomainSuffixes: []string{"example.org"},
			IPCIDRs:        []string{"1.1.1.0/24"},
			Ports:          []string{"53", "1000-1002"},
			Networks:       []string{"TCP"},
			SourceCIDRs:    []string{"10.10.0.0/16"},
			SourcePorts:    []string{"2000-2001"},
		},
		Action: model.RouteAction{Type: "direct"},
	}, c)
	if len(rules) != 4 {
		t.Fatalf("rules count: got %d, want 4 (resolve + 2 blocks + original flat rule): %#v", len(rules), rules)
	}
	resolve := rules[0]
	assertMapValue(t, resolve, "action", "resolve")
	if _, ok := resolve["type"]; ok {
		t.Fatalf("plain multi-field resolve copy must stay flat, got %#v", resolve)
	}
	assertMapValue(t, resolve, "domain", []string{"full.example.com"})
	assertMapValue(t, resolve, "domain_suffix", []string{"example.org"})
	assertMapValue(t, resolve, "ip_cidr", []string{"1.1.1.0/24"})
	assertMapValue(t, resolve, "port", []int{53})
	assertMapValue(t, resolve, "port_range", []string{"1000:1002"})
	assertMapValue(t, resolve, "network", []string{"tcp"})
	assertMapValue(t, resolve, "source_ip_cidr", []string{"10.10.0.0/16"})
	assertMapValue(t, resolve, "source_port_range", []string{"2000:2001"})

	rule := assertDirectGuardAt(t, rules, 0, "direct")
	if _, ok := rule["type"]; ok {
		t.Fatalf("plain multi-field rule must stay flat, got %#v", rule)
	}
	assertMapValue(t, rule, "domain", []string{"full.example.com"})
	assertMapValue(t, rule, "domain_suffix", []string{"example.org"})
	assertMapValue(t, rule, "ip_cidr", []string{"1.1.1.0/24"})
	assertMapValue(t, rule, "port", []int{53})
	assertMapValue(t, rule, "port_range", []string{"1000:1002"})
	assertMapValue(t, rule, "network", []string{"tcp"})
	assertMapValue(t, rule, "source_ip_cidr", []string{"10.10.0.0/16"})
	assertMapValue(t, rule, "source_port_range", []string{"2000:2001"})
	assertMapValue(t, rule, "outbound", "direct")
	assertResolveCopyMatches(t, resolve, rule)
}

func TestCompileCustomRouteRule_IPCIDRsWithPorts(t *testing.T) {
	c := newDNSUnlockCollector("")
	rules := compileCustomRouteRuleUnlock(model.CustomRouteRule{
		Match: model.RouteMatch{
			IPCIDRs: []string{"1.2.3.0/24"},
			Ports:   []string{"443"},
		},
		Action: model.RouteAction{Type: "direct"},
	}, c)
	if len(rules) != 4 {
		t.Fatalf("rules count: got %d, want 4 (resolve + 2 blocks + original): %#v", len(rules), rules)
	}
	resolve := rules[0]
	if _, ok := resolve["type"]; ok {
		t.Fatalf("ip_cidr+port resolve copy must stay flat, got %#v", resolve)
	}
	assertMapValue(t, resolve, "action", "resolve")
	assertMapValue(t, resolve, "ip_cidr", []string{"1.2.3.0/24"})
	assertMapValue(t, resolve, "port", []int{443})

	rule := assertDirectGuardAt(t, rules, 0, "direct")
	if _, ok := rule["type"]; ok {
		t.Fatalf("ip_cidr+port rule must stay flat, got %#v", rule)
	}
	assertMapValue(t, rule, "ip_cidr", []string{"1.2.3.0/24"})
	assertMapValue(t, rule, "port", []int{443})
	assertMapValue(t, rule, "outbound", "direct")
	assertResolveCopyMatches(t, resolve, rule)
}
