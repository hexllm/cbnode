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
	if len(rules) != 1 {
		t.Fatalf("rules count: got %d, want 1: %#v", len(rules), rules)
	}
	rule := rules[0]
	if !ruleHasConditionKey(rule, "rule_set") || !ruleHasConditionKey(rule, "ip_cidr") {
		t.Fatalf("compiled rule must AND rule_set with ip_cidr: %#v", rule)
	}
	assertMapValue(t, rule, "outbound", "direct")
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
	if len(rules) != 2 {
		t.Fatalf("rules count: got %d, want 2 (plain domain branch + rule_set branch): %#v", len(rules), rules)
	}
	assertMapValue(t, rules[0], "domain", []string{"a.example"})
	assertMapValue(t, rules[1], "rule_set", []string{"geosite-x"})
	for i, rule := range rules {
		if _, ok := rule["type"]; ok {
			t.Fatalf("rule[%d] should be flat, got %#v", i, rule)
		}
		assertMapValue(t, rule, "ip_cidr", []string{"1.1.1.0/24"})
		assertMapValue(t, rule, "port", []int{443})
		assertMapValue(t, rule, "source_ip_cidr", []string{"10.0.0.0/8"})
		assertMapValue(t, rule, "outbound", "direct")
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
	if len(rules) != 1 {
		t.Fatalf("rules count: got %d, want 1 flat AND rule: %#v", len(rules), rules)
	}
	rule := rules[0]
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
	if len(rules) != 1 {
		t.Fatalf("rules count: got %d, want 1: %#v", len(rules), rules)
	}
	if _, ok := rules[0]["type"]; ok {
		t.Fatalf("ip_cidr+port rule must stay flat, got %#v", rules[0])
	}
	assertMapValue(t, rules[0], "ip_cidr", []string{"1.2.3.0/24"})
	assertMapValue(t, rules[0], "port", []int{443})
	assertMapValue(t, rules[0], "outbound", "direct")
}
