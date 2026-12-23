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

func conditionWithKey(t *testing.T, rule M, key string) M {
	t.Helper()
	for _, cond := range ruleConditionMaps(rule) {
		if _, ok := cond[key]; ok {
			return cond
		}
	}
	t.Fatalf("condition key %q not found in rule: %#v", key, rule)
	return nil
}

func assertRuleConditionValue(t *testing.T, rule M, key string, expected interface{}) {
	t.Helper()
	assertMapValue(t, conditionWithKey(t, rule, key), key, expected)
}

func assertLogicalAND(t *testing.T, rule M) []M {
	t.Helper()
	assertMapValue(t, rule, "type", "logical")
	assertMapValue(t, rule, "mode", "and")
	conds, ok := rule["rules"].([]M)
	if !ok {
		t.Fatalf("logical rule rules: got %T %#v, want []M", rule["rules"], rule["rules"])
	}
	return conds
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
	// Resolve needs the domain (rule_set) condition to look up the address;
	// the original rule then applies the full AND including ip_cidr.
	if conds := assertLogicalAND(t, resolve); len(conds) != 1 {
		t.Fatalf("resolve logical subrules: got %d, want 1 (rule_set only): %#v", len(conds), conds)
	}
	if !ruleHasConditionKey(resolve, "rule_set") || ruleHasConditionKey(resolve, "ip_cidr") {
		t.Fatalf("resolve copy must resolve using rule_set only: %#v", resolve)
	}
	rule := assertDirectGuardAt(t, rules, 0, "direct")
	if conds := assertLogicalAND(t, rule); len(conds) != 2 {
		t.Fatalf("direct logical subrules: got %d, want 2 (rule_set + ip_cidr): %#v", len(conds), conds)
	}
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
	if len(rules) != 8 {
		t.Fatalf("rules count: got %d, want 8 (2 direct branches * 4-rule guard): %#v", len(rules), rules)
	}
	plain := assertDirectGuardAt(t, rules, 0, "direct")
	geo := assertDirectGuardAt(t, rules, 4, "direct")
	for _, tc := range []struct {
		idx  int
		key  string
		want []string
	}{
		{0, "domain", []string{"a.example"}},
		{4, "rule_set", []string{"geosite-x"}},
	} {
		resolve := rules[tc.idx]
		conds := assertLogicalAND(t, resolve)
		if len(conds) != 2 {
			t.Fatalf("rules[%d] resolve logical subrules: got %d, want 2 (no ip_cidr): %#v", tc.idx, len(conds), resolve)
		}
		assertRuleConditionValue(t, resolve, tc.key, tc.want)
		if ruleHasConditionKey(resolve, "ip_cidr") {
			t.Fatalf("rules[%d] resolve copy must not wait for ip_cidr: %#v", tc.idx, resolve)
		}
		andFields := conditionWithKey(t, resolve, "port")
		assertMapValue(t, andFields, "port", []int{443})
		assertMapValue(t, andFields, "source_ip_cidr", []string{"10.0.0.0/8"})
	}
	for _, original := range []M{plain, geo} {
		conds := assertLogicalAND(t, original)
		if len(conds) != 3 {
			t.Fatalf("original logical subrules: got %d, want 3: %#v", len(conds), original)
		}
		assertRuleConditionValue(t, original, "ip_cidr", []string{"1.1.1.0/24"})
		assertRuleConditionValue(t, original, "port", []int{443})
		assertRuleConditionValue(t, original, "source_ip_cidr", []string{"10.0.0.0/8"})
		assertMapValue(t, original, "outbound", "direct")
	}
}

func TestCompileCustomRouteRule_PlainMultiFieldLogicalAND(t *testing.T) {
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
		t.Fatalf("rules count: got %d, want 4 (resolve + 2 blocks + original logical AND rule): %#v", len(rules), rules)
	}
	resolve := rules[0]
	assertMapValue(t, resolve, "action", "resolve")
	if conds := assertLogicalAND(t, resolve); len(conds) != 3 {
		t.Fatalf("resolve logical subrules: got %d, want 3 (no ip_cidr): %#v", len(conds), conds)
	}
	assertRuleConditionValue(t, resolve, "domain", []string{"full.example.com"})
	assertRuleConditionValue(t, resolve, "domain_suffix", []string{"example.org"})
	if ruleHasConditionKey(resolve, "ip_cidr") {
		t.Fatalf("resolve copy must not wait for ip_cidr: %#v", resolve)
	}
	assertRuleConditionValue(t, resolve, "port", []int{53})
	assertRuleConditionValue(t, resolve, "port_range", []string{"1000:1002"})
	assertRuleConditionValue(t, resolve, "network", []string{"tcp"})
	assertRuleConditionValue(t, resolve, "source_ip_cidr", []string{"10.10.0.0/16"})
	assertRuleConditionValue(t, resolve, "source_port_range", []string{"2000:2001"})

	rule := assertDirectGuardAt(t, rules, 0, "direct")
	if conds := assertLogicalAND(t, rule); len(conds) != 4 {
		t.Fatalf("direct logical subrules: got %d, want 4: %#v", len(conds), conds)
	}
	assertRuleConditionValue(t, rule, "domain", []string{"full.example.com"})
	assertRuleConditionValue(t, rule, "domain_suffix", []string{"example.org"})
	assertRuleConditionValue(t, rule, "ip_cidr", []string{"1.1.1.0/24"})
	assertRuleConditionValue(t, rule, "port", []int{53})
	assertRuleConditionValue(t, rule, "port_range", []string{"1000:1002"})
	assertRuleConditionValue(t, rule, "network", []string{"tcp"})
	assertRuleConditionValue(t, rule, "source_ip_cidr", []string{"10.10.0.0/16"})
	assertRuleConditionValue(t, rule, "source_port_range", []string{"2000:2001"})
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
