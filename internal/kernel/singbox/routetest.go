package singbox

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"path/filepath"
	"strings"
	"time"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/option"
	R "github.com/sagernet/sing-box/route/rule"
	singJSON "github.com/sagernet/sing/common/json"
	MD "github.com/sagernet/sing/common/metadata"

	"github.com/hexllm/cbnode/internal/config"
	"github.com/hexllm/cbnode/internal/kernel"
	"github.com/hexllm/cbnode/internal/model"
)

// routeTestSlots serializes throwaway instances so two route tests cannot
// share the same rule-set cache file or multiply memory use. A channel instead
// of a mutex lets a request waiting behind a slow peer honor its context.
var routeTestSlots = make(chan struct{}, 1)

// RouteTestResult is the outcome of matching one target against a node's
// effective sing-box route. RuleIndex is the zero-based position in the
// compiled router rule list (including the implicit sniff and SSRF rules); it
// is -1 when no rule matched.
type RouteTestResult struct {
	Matched       bool   `json:"matched"`
	Target        string `json:"target"`
	TargetKind    string `json:"target_kind"`
	RuleIndex     int    `json:"rule_index"`
	RuleType      string `json:"rule_type"`
	Rule          string `json:"rule"`
	ActionType    string `json:"action_type"`
	Action        string `json:"action"`
	Outbound      string `json:"outbound"`
	FinalOutbound string `json:"final_outbound"`
	RuleCount     int    `json:"rule_count"`
}

// RouteTest builds the same sing-box configuration the node would run, strips
// the inbound listeners, starts a throwaway kernel instance and walks its
// compiled route rules in order. It never opens a listening port and never
// modifies the running kernel.
//
// Rule matching mirrors sing-box's own selection loop: non-terminal actions
// (sniff, resolve, route-options, ...) are applied/skipped and matching
// continues, while the first route/reject/hijack-dns/bypass-with-outbound rule
// is the result. A rule-set that fails to load makes Start fail, which is
// returned as an error rather than being reported as a miss.
func RouteTest(kcfg config.KernelConfig, spec *model.NodeSpec, target string) (RouteTestResult, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	return RouteTestContext(ctx, kcfg, spec, target)
}

// RouteTestContext is RouteTest with a caller-owned deadline. The agent.op
// handler's 20s context must reach box.New and the rule-set download; otherwise
// a stuck remote rule set holds the global slot until the network gives up.
func RouteTestContext(ctx context.Context, kcfg config.KernelConfig, spec *model.NodeSpec, target string) (RouteTestResult, error) {
	target = strings.TrimSpace(target)
	if spec == nil {
		return RouteTestResult{}, fmt.Errorf("route test: node spec is nil")
	}
	if target == "" {
		return RouteTestResult{}, fmt.Errorf("route test: target is required")
	}
	if len(target) > 255 {
		return RouteTestResult{}, fmt.Errorf("route test: target exceeds 255 bytes")
	}
	if err := ctx.Err(); err != nil {
		return RouteTestResult{}, fmt.Errorf("route test cancelled: %w", err)
	}

	select {
	case routeTestSlots <- struct{}{}:
		defer func() { <-routeTestSlots }()
	case <-ctx.Done():
		return RouteTestResult{}, fmt.Errorf("route test cancelled: %w", ctx.Err())
	}

	// Use the production config builder so panel routes, raw custom routes,
	// structured custom routes, geosite/geoip expansion and default_outbound
	// behave exactly as they do for the real kernel. The node's user list is
	// irrelevant to routing; an empty list avoids building user material.
	full, _ := buildConfigPlan(kcfg, spec, nil, kernel.TLSCert{})
	cachePath := ""
	if strings.TrimSpace(kcfg.ConfigDir) != "" {
		// Keep the downloaded .srs rule sets between diagnostics without
		// touching the production cache_file (which is exclusively locked by
		// the running kernel).
		cachePath = filepath.Join(kcfg.ConfigDir, "routetest-cache.db")
	}
	routeCfg := routeTestConfig(full, cachePath)

	data, err := json.Marshal(routeCfg)
	if err != nil {
		return RouteTestResult{}, fmt.Errorf("route test: marshal config: %w", err)
	}

	ctx = include.Context(ctx)
	// Register cbnode's custom outbound group and Snell inbound before
	// unmarshalling, exactly like the production start path. The inbound is
	// removed from the config above, but custom outbounds may still be present.
	registerSnellMultiInbound(ctx)
	registerFallbackOutbound(ctx)

	opts, err := singJSON.UnmarshalExtendedContext[option.Options](ctx, data)
	if err != nil {
		return RouteTestResult{}, fmt.Errorf("route test: parse sing-box options: %w", err)
	}
	instance, err := box.New(box.Options{Context: ctx, Options: opts})
	if err != nil {
		return RouteTestResult{}, fmt.Errorf("route test: create sing-box instance: %w", err)
	}
	if err := instance.Start(); err != nil {
		_ = instance.Close()
		return RouteTestResult{}, fmt.Errorf("route test: start sing-box instance: %w", err)
	}
	defer instance.Close()

	finalOutbound := routeFinalOutbound(full)
	result := RouteTestResult{
		Target:        target,
		RuleIndex:     -1,
		FinalOutbound: finalOutbound,
	}

	metadata := adapter.InboundContext{}
	if addr, parseErr := netip.ParseAddr(target); parseErr == nil {
		result.TargetKind = "ip"
		metadata.Destination = MD.SocksaddrFromNetIP(netip.AddrPortFrom(addr, 0))
		metadata.Domain = ""
		if addr.Is4() {
			metadata.IPVersion = 4
		} else {
			metadata.IPVersion = 6
		}
	} else {
		result.TargetKind = "domain"
		metadata.Domain = target
	}

	rules := instance.Router().Rules()
	result.RuleCount = len(rules)
	for index, rule := range rules {
		// Route rules share per-metadata match caches; reset them exactly like
		// sing-box's router does before each rule.
		metadata.ResetRuleCache()
		if !rule.Match(&metadata) {
			continue
		}
		action := rule.Action()
		if action == nil || !routeTestTerminalAction(action) {
			continue
		}
		actionType, actionText, outbound := routeTestAction(action)
		result.Matched = true
		result.RuleIndex = index
		result.RuleType = rule.Type()
		result.Rule = rule.String()
		result.ActionType = actionType
		result.Action = actionText
		result.Outbound = outbound
		return result, nil
	}
	return result, nil
}

// routeTestConfig keeps only the sections a headless kernel needs to resolve
// routes. Inbounds are deliberately dropped so no port is ever bound.
//
// Listener/stateful experimental blocks are dropped as well:
//   - clash_api / v2ray_api open HTTP or gRPC listeners;
//   - experimental.debug can open a pprof listener;
//   - the production cache_file takes an exclusive bbolt lock that the running
//     node already holds, so it is replaced with a dedicated route-test cache
//     path (cachePath) when one is available.
func routeTestConfig(full M, cachePath string) M {
	out := M{}
	for _, key := range []string{"log", "dns", "outbounds", "route"} {
		if value, ok := full[key]; ok {
			out[key] = value
		}
	}
	if experimental, ok := full["experimental"].(map[string]any); ok {
		safe := M{}
		for key, value := range experimental {
			switch key {
			case "clash_api", "v2ray_api", "debug", "cache_file":
				continue
			default:
				safe[key] = value
			}
		}
		if cachePath != "" {
			safe["cache_file"] = M{"enabled": true, "path": cachePath}
		}
		if len(safe) > 0 {
			out["experimental"] = safe
		}
	} else if cachePath != "" {
		out["experimental"] = M{"cache_file": M{"enabled": true, "path": cachePath}}
	}
	return out
}

// routeFinalOutbound returns route.final from the generated config. It reads
// the full config (not the stripped copy) so the answer is independent of how
// much of the runtime config the temporary instance needs.
func routeFinalOutbound(full M) string {
	route, ok := full["route"].(map[string]any)
	if !ok {
		return ""
	}
	final, _ := route["final"].(string)
	return final
}

// routeTestTerminalAction mirrors sing-box's route selection loop: sniff,
// resolve, route-options and similar actions do not select an outbound, so
// matching must continue. A bypass rule without an outbound is also
// non-terminal.
func routeTestTerminalAction(action adapter.RuleAction) bool {
	switch action.Type() {
	case C.RuleActionTypeRoute, C.RuleActionTypeReject, C.RuleActionTypeHijackDNS:
		return true
	case C.RuleActionTypeBypass:
		_, _, outbound := routeTestAction(action)
		return outbound != ""
	default:
		return false
	}
}

// routeTestAction extracts a stable action description and, when available,
// the outbound tag. The tag is only taken from the action's typed Outbound
// field; nothing is inferred from strings, so an unknown action leaves it
// empty.
func routeTestAction(action adapter.RuleAction) (actionType, actionText, outbound string) {
	actionType = action.Type()
	switch typed := action.(type) {
	case *R.RuleActionRoute:
		outbound = typed.Outbound
		actionText = "route"
		if outbound != "" {
			actionText += " outbound " + outbound
		}
	case *R.RuleActionBypass:
		outbound = typed.Outbound
		actionText = "bypass"
		if outbound != "" {
			actionText += " outbound " + outbound
		}
	default:
		actionText = action.String()
	}
	return actionType, actionText, outbound
}
