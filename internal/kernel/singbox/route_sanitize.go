package singbox

import (
	"encoding/json"
	"fmt"
	"reflect"
	"strings"

	"github.com/sagernet/sing-box/option"

	"github.com/hexllm/cbnode/internal/nlog"
)

// sanitizeRouteRuleReferences drops top-level route rules whose outbound or
// resolve DNS-server reference does not exist in the final config. sing-box
// v1.14.11 validates these references when creating the router and aborts
// startup when one is missing, so a single stale panel/custom rule must not
// be allowed to take the whole kernel down. Rule order and every other rule
// (including SSRF guards and "dns-out" rules whose outbound was just created
// by ensureDNSOutbound) are preserved.
func sanitizeRouteRuleReferences(cfg M) {
	route, ok := cfg["route"].(M)
	if !ok {
		return
	}
	rules, ok := route["rules"].([]M)
	if !ok || len(rules) == 0 {
		return
	}

	outboundTags := collectFinalOutboundTags(cfg["outbounds"])
	dnsServerTags := collectFinalDNSServerTags(cfg["dns"])

	kept := make([]M, 0, len(rules))
	for i, rule := range rules {
		if rule == nil {
			kept = append(kept, rule)
			continue
		}
		if outbound, _ := rule["outbound"].(string); outbound != "" {
			if _, exists := outboundTags[outbound]; !exists {
				nlog.Core().Warn("route rule: unknown outbound tag, skipping rule",
					"index", i, "outbound", outbound, "rule", routeRuleSummary(rule))
				continue
			}
		}
		action, _ := rule["action"].(string)
		if strings.EqualFold(strings.TrimSpace(action), "resolve") {
			if server, _ := rule["server"].(string); server != "" {
				if _, exists := dnsServerTags[server]; !exists {
					nlog.Core().Warn("route rule: unknown DNS server, skipping resolve rule",
						"index", i, "server", server, "rule", routeRuleSummary(rule))
					continue
				}
			}
		}
		kept = append(kept, rule)
	}
	if len(kept) != len(rules) {
		route["rules"] = kept
	}
}

// collectFinalOutboundTags returns the exact tag set declared by the final
// outbound list. Tags are compared case-sensitively (sing-box resolves them
// exactly); normalizeOutboundTagReferences has already mapped matching
// case-insensitive references to these actual spellings.
func collectFinalOutboundTags(raw any) map[string]struct{} {
	tags := make(map[string]struct{})
	add := func(outbound map[string]any) {
		if tag, _ := outbound["tag"].(string); tag != "" {
			tags[tag] = struct{}{}
		}
	}
	switch outbounds := raw.(type) {
	case []M:
		for _, outbound := range outbounds {
			add(outbound)
		}
	case []any:
		for _, item := range outbounds {
			if outbound, ok := item.(map[string]any); ok {
				add(outbound)
			}
		}
	}
	return tags
}

// collectFinalDNSServerTags returns the exact tag set declared by the final
// dns.servers list. An absent dns section yields an empty set, so resolve
// rules with an explicit server are dropped instead of failing startup.
func collectFinalDNSServerTags(raw any) map[string]struct{} {
	tags := make(map[string]struct{})
	dns, _ := raw.(M)
	if dns == nil {
		return tags
	}
	add := func(server map[string]any) {
		if tag, _ := server["tag"].(string); tag != "" {
			tags[tag] = struct{}{}
		}
	}
	switch servers := dns["servers"].(type) {
	case []M:
		for _, server := range servers {
			add(server)
		}
	case []any:
		for _, item := range servers {
			if server, ok := item.(map[string]any); ok {
				add(server)
			}
		}
	}
	return tags
}

// rawDefaultRuleMatchFields / rawLogicalRuleMatchFields list the rule-level
// match keys accepted by sing-box v1.14.11 for default and logical rules. Any
// other key belongs to the rule action (or is an unknown key that sing-box
// rejects while parsing the action), so action validation only sees the
// action layer and never mistakes domain_suffix, port, rule_set, etc. for
// action options.
var (
	rawDefaultRuleMatchFields = rawRuleMatchFieldSet(reflect.TypeOf(option.RawDefaultRule{}))
	rawLogicalRuleMatchFields = rawRuleMatchFieldSet(reflect.TypeOf(option.RawLogicalRule{}))
)

func rawRuleMatchFieldSet(typ reflect.Type) map[string]struct{} {
	fields := map[string]struct{}{"type": {}}
	for i := 0; i < typ.NumField(); i++ {
		field := typ.Field(i)
		name, _, _ := strings.Cut(field.Tag.Get("json"), ",")
		if name == "" {
			name = field.Name
		}
		if name == "" || name == "-" {
			continue
		}
		fields[name] = struct{}{}
	}
	return fields
}

func rawRouteMatchFields(rule map[string]any) map[string]struct{} {
	if ruleType, _ := rule["type"].(string); ruleType == "logical" {
		return rawLogicalRuleMatchFields
	}
	return rawDefaultRuleMatchFields
}

// validateRawRouteAction checks the action layer of one raw custom_routes rule
// with the same strict option parser sing-box v1.14.11 uses
// (option.RuleAction.UnmarshalJSON). This covers route-options/reject's
// DisallowUnknownFields and value checks as well as route/bypass/sniff/resolve
// unknown-field rejection, while ignoring match-only fields.
func validateRawRouteAction(rule map[string]any) error {
	return validateRawRouteActionLayer(rule, false)
}

func validateRawRouteActionLayer(rule map[string]any, nested bool) error {
	matchFields := rawRouteMatchFields(rule)
	actionPayload := make(map[string]any)
	for key, value := range rule {
		if _, isMatch := matchFields[key]; isMatch {
			continue
		}
		actionPayload[key] = value
	}
	if nested && len(actionPayload) > 0 {
		return fmt.Errorf("rule action is not supported in nested rules")
	}
	if len(actionPayload) > 0 {
		data, err := json.Marshal(actionPayload)
		if err != nil {
			return fmt.Errorf("marshal action options: %w", err)
		}
		var action option.RuleAction
		if err := json.Unmarshal(data, &action); err != nil {
			return err
		}
	}
	if ruleType, _ := rule["type"].(string); ruleType == "logical" {
		for i, child := range rawLogicalRuleChildren(rule) {
			if err := validateRawRouteActionLayer(child, true); err != nil {
				return fmt.Errorf("sub rule[%d]: %w", i, err)
			}
		}
	}
	return nil
}

// rawLogicalRuleChildren extracts nested rule maps from both panel JSON
// ([]any) and test/compiled ([]map[string]any) representations.
func rawLogicalRuleChildren(rule map[string]any) []map[string]any {
	switch children := rule["rules"].(type) {
	case []map[string]any:
		return children
	case []any:
		out := make([]map[string]any, 0, len(children))
		for _, item := range children {
			if child, ok := item.(map[string]any); ok {
				out = append(out, child)
			}
		}
		return out
	}
	return nil
}

// cloneRawRouteRule copies a raw rule map so later normalization/sanitizing
// never mutates the panel-owned nc.CustomRoutes data.
func cloneRawRouteRule(rule map[string]any) M {
	clone := make(M, len(rule))
	for key, value := range rule {
		clone[key] = value
	}
	return clone
}

// routeRuleSummary returns a deterministic, bounded JSON summary of a rule for
// warning logs.
func routeRuleSummary(rule M) string {
	data, err := json.Marshal(rule)
	if err != nil {
		return fmt.Sprintf("%v", rule)
	}
	const maxRunes = 240
	text := string(data)
	if runes := []rune(text); len(runes) > maxRunes {
		return string(runes[:maxRunes]) + "..."
	}
	return text
}
