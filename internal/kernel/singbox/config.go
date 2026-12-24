package singbox

import (
	"encoding/base64"
	"net/netip"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/hexllm/cbnode/internal/config"
	"github.com/hexllm/cbnode/internal/kernel"
	"github.com/hexllm/cbnode/internal/model"
	"github.com/hexllm/cbnode/internal/nlog"
)

// M is a shorthand for building JSON-like maps
type M = map[string]interface{}

func buildConfig(kcfg config.KernelConfig, nc *model.NodeSpec, users []model.UserSpec, tc kernel.TLSCert) M {
	cfg, _ := buildConfigPlan(kcfg, nc, users, tc)
	return cfg
}

// buildConfigPlan is buildConfig plus the DNS unlock plan, which the runtime
// (SingBox.startLocked) uses to drive the remote plain-text domain list manager.
func buildConfigPlan(kcfg config.KernelConfig, nc *model.NodeSpec, users []model.UserSpec, tc kernel.TLSCert) (M, *dnsUnlockCollector) {
	var outbounds []M
	tags := make(map[string]bool)

	// Panel-defined custom outbounds (structured, converted to sing-box native)
	for _, co := range nc.CustomOutbounds {
		outbounds = append(outbounds, outboundConfigToSingbox(co))
		tags[strings.ToLower(strings.TrimSpace(co.Tag))] = true
	}

	// Add default outbounds only if not already defined
	if !tags["direct"] {
		outbounds = append([]M{{"type": "direct", "tag": "direct"}}, outbounds...)
	}
	if !tags["block"] {
		outbounds = append(outbounds, M{"type": "block", "tag": "block"})
	}

	cfg := M{
		"log": M{
			"level":     kcfg.LogLevel,
			"timestamp": true,
		},
		"outbounds": outbounds,
	}

	inbound := buildInbound(nc, users, tc)
	if inbound != nil {
		cfg["inbounds"] = []M{inbound}
	}

	// Build panel routes and structured/raw custom routes, collecting the DNS
	// unlock plan.
	unlock := newDNSUnlockCollector(kcfg.ConfigDir)
	availableTags := outboundTagSet(nc)
	cfg["route"] = buildRoutesWithFinal(nc.Routes, nc.CustomRouteRules, nc.CustomRoutes, nc.DefaultOutbound, availableTags, unlock, nc.BlockBitTorrent, nc.BlockWebRTC)

	// Automatically enable rule_set caching (cache_file) when panel routes
	// reference geoip:/geosite: entries so that the downloaded .srs rule_set
	// files survive across process restarts.
	if kernel.NeedsGeoIP(nc.Routes) || kernel.NeedsGeoSite(nc.Routes) || kernel.NeedsGeoIPRules(nc.CustomRouteRules) || kernel.NeedsGeoSiteRules(nc.CustomRouteRules) {
		cfg["experimental"] = M{
			"cache_file": M{
				"enabled": true,
				"path":    filepath.Join(kcfg.ConfigDir, "cache.db"),
			},
		}
	}

	// Generate the DNS unlock section.
	applyDNSUnlock(cfg, unlock)
	ensureRemoteListRuleSets(cfg, unlock)
	ensureDNSOutbound(cfg)
	normalizeOutboundTagReferences(cfg)
	sanitizeRouteRuleReferences(cfg)
	ensureGeoRuleSets(cfg)
	return cfg, unlock
}

// ensureDNSOutbound appends a {"type":"dns","tag":"dns-out"} outbound when
// compiled route rules reference "dns-out" but no outbound declares that tag.
// Panel routes with action "dns" (and structured dns rules without a target)
// rely on this outbound existing, otherwise sing-box fails to start.
func ensureDNSOutbound(cfg M) {
	route, ok := cfg["route"].(M)
	if !ok || !routeUsesDNSOut(route) {
		return
	}
	outbounds, ok := cfg["outbounds"].([]M)
	if !ok {
		return
	}
	for _, ob := range outbounds {
		if tag, _ := ob["tag"].(string); strings.ToLower(tag) == "dns-out" {
			return
		}
	}
	cfg["outbounds"] = append(outbounds, M{"type": "dns", "tag": "dns-out"})
}

// normalizeOutboundTagReferences rewrites case-insensitive outbound references
// to the actual tag spelling declared by the final outbound list. sing-box
// resolves tags exactly, while the panel validation layer compares them
// case-insensitively. References that do not match any outbound tag are left
// untouched so the validation layer / user can report them.
func normalizeOutboundTagReferences(cfg M) {
	outbounds, ok := cfg["outbounds"].([]M)
	if !ok {
		return
	}
	actual := make(map[string]string, len(outbounds))
	for _, ob := range outbounds {
		tag, _ := ob["tag"].(string)
		key := strings.ToLower(strings.TrimSpace(tag))
		if key == "" {
			continue
		}
		if _, exists := actual[key]; !exists {
			actual[key] = tag
		}
	}
	resolve := func(ref string) (string, bool) {
		tag, ok := actual[strings.ToLower(strings.TrimSpace(ref))]
		return tag, ok
	}

	for _, ob := range outbounds {
		obType, _ := ob["type"].(string)
		switch strings.ToLower(strings.TrimSpace(obType)) {
		case model.GroupProtocolFallback:
			resolveGroupMemberTags(ob, "members", resolve)
		case model.GroupProtocolURLTest:
			resolveGroupMemberTags(ob, "outbounds", resolve)
		}
		detour, _ := ob["detour"].(string)
		if detour == "" {
			continue
		}
		if tag, ok := resolve(detour); ok {
			ob["detour"] = tag
		}
	}

	route, ok := cfg["route"].(M)
	if !ok {
		return
	}
	if final, _ := route["final"].(string); final != "" {
		if tag, ok := resolve(final); ok {
			route["final"] = tag
		}
	}
	rules, _ := route["rules"].([]M)
	for _, rule := range rules {
		if outbound, _ := rule["outbound"].(string); outbound != "" {
			if tag, ok := resolve(outbound); ok {
				rule["outbound"] = tag
			}
		}
		action, _ := rule["action"].(M)
		if outbound, _ := action["outbound"].(string); outbound != "" {
			if tag, ok := resolve(outbound); ok {
				action["outbound"] = tag
			}
		}
	}
}

// resolveGroupMemberTags rewrites a fallback/urltest member list to the actual
// tag spelling declared by the final outbound list. The panel validation layer
// compares tags case-insensitively, while sing-box resolves them exactly.
func resolveGroupMemberTags(ob M, field string, resolve func(string) (string, bool)) {
	switch members := ob[field].(type) {
	case []string:
		for i, member := range members {
			if tag, ok := resolve(member); ok {
				members[i] = tag
			}
		}
	case []any:
		for i, member := range members {
			text, ok := member.(string)
			if !ok {
				continue
			}
			if tag, ok := resolve(text); ok {
				members[i] = tag
			}
		}
	}
}

// routeUsesDNSOut reports whether the final outbound or any compiled route
// rule references the "dns-out" tag.
func routeUsesDNSOut(route M) bool {
	if final, _ := route["final"].(string); final == "dns-out" {
		return true
	}
	rules, _ := route["rules"].([]M)
	for _, r := range rules {
		if ob, _ := r["outbound"].(string); ob == "dns-out" {
			return true
		}
	}
	return false
}

// ensureGeoRuleSets injects remote .srs rule_set definitions for every
// geoip-*/geosite-* tag referenced by route rules. Already declared rule_sets
// are kept as-is; injected definitions are deduplicated and sorted by tag for
// a stable config.
func ensureGeoRuleSets(cfg M) {
	route, ok := cfg["route"].(M)
	if !ok {
		return
	}
	rules, _ := route["rules"].([]M)
	referenced := make(map[string]bool)
	for _, r := range rules {
		for _, tag := range ruleSetTagsOf(r) {
			if strings.HasPrefix(tag, "geoip-") || strings.HasPrefix(tag, "geosite-") {
				referenced[tag] = true
			}
		}
	}
	if len(referenced) == 0 {
		return
	}

	var ruleSets []M
	switch v := route["rule_set"].(type) {
	case []M:
		ruleSets = v
	case []any:
		for _, item := range v {
			if m, ok := item.(map[string]any); ok {
				ruleSets = append(ruleSets, m)
			}
		}
	}
	declared := make(map[string]bool, len(ruleSets))
	for _, rs := range ruleSets {
		if tag, _ := rs["tag"].(string); tag != "" {
			declared[tag] = true
		}
	}

	var missing []string
	for tag := range referenced {
		if !declared[tag] {
			missing = append(missing, tag)
		}
	}
	if len(missing) == 0 {
		return
	}
	sort.Strings(missing)
	for _, tag := range missing {
		ruleSets = append(ruleSets, geoRuleSetDefinition(tag))
	}
	route["rule_set"] = ruleSets
}

// ruleSetTagsOf extracts the rule_set tag list of a route rule, accepting
// both compiled []string and raw JSON/YAML []any representations. Nested
// conditions of logical rules are traversed so geo rule_set definitions are
// registered for every branch of a logical AND combination too.
func ruleSetTagsOf(rule M) []string {
	var tags []string
	switch v := rule["rule_set"].(type) {
	case []string:
		tags = append(tags, v...)
	case []any:
		for _, item := range v {
			if tag, ok := item.(string); ok {
				tags = append(tags, tag)
			}
		}
	}
	switch children := rule["rules"].(type) {
	case []M:
		for _, child := range children {
			tags = append(tags, ruleSetTagsOf(child)...)
		}
	case []any:
		for _, item := range children {
			if child, ok := item.(map[string]any); ok {
				tags = append(tags, ruleSetTagsOf(M(child))...)
			}
		}
	}
	return tags
}

// geoRuleSetDefinition builds the remote binary rule_set definition for a
// geoip-<code> / geosite-<code> tag, downloaded via the "direct" outbound.
func geoRuleSetDefinition(tag string) M {
	repo := "sing-geoip"
	if strings.HasPrefix(tag, "geosite-") {
		repo = "sing-geosite"
	}
	return M{
		"tag":             tag,
		"type":            "remote",
		"format":          "binary",
		"url":             "https://raw.githubusercontent.com/SagerNet/" + repo + "/rule-set/" + tag + ".srs",
		"download_detour": "direct",
	}
}

// outboundConfigToSingbox converts a structured OutboundConfig (from the panel)
// into a sing-box outbound object. sing-box uses a flat layout where all
// protocol-specific fields sit at the top level alongside "type" and "tag".
func outboundConfigToSingbox(oc model.OutboundConfig) M {
	protocol := strings.ToLower(strings.TrimSpace(oc.Protocol))
	tag := strings.ToLower(strings.TrimSpace(oc.Tag))
	proxyTag := strings.ToLower(strings.TrimSpace(oc.ProxyTag))
	if model.IsGroupProtocol(protocol) {
		// Groups are emitted before the concrete-protocol transform: their
		// settings are a fixed, validated schema rather than dialer options.
		return groupOutboundToSingbox(protocol, tag, oc.Settings)
	}
	m := M{
		"type": protocol,
		"tag":  tag,
	}

	// Transform common protocol keys to sing-box native format.
	// wireguard outbounds were removed in sing-box 1.14 (endpoint-only); the
	// validation layer rejects them, so no wireguard transform remains here.
	settings := normalizeOutboundSettings(oc.Settings)
	if protocol == "snell" {
		// sing-box SnellOutboundOptions is flat (server/server_port/psk/version
		// plus v4 obfs_mode/obfs_host or v6 mode). Normalize version to an int so
		// panel JSON numbers (float64) marshal as a clean integer.
		for k, v := range settings {
			if k == "version" {
				m["version"] = normalizeSnellVersion(v)
				continue
			}
			m[k] = v
		}
	} else {
		for k, v := range settings {
			m[k] = v
		}
	}

	if proxyTag != "" {
		// sing-box DialerOptions chains via "detour"; "proxy_tag" is only the
		// panel/model wire key and is rejected by option.Options unmarshal.
		m["detour"] = proxyTag
	}
	return m
}

// outboundTagSet returns every tag that can appear in the final outbound list:
// panel custom outbounds and the built-ins. It is computed before route
// compilation so default_outbound can be resolved without depending on the
// later merge order.
func outboundTagSet(nc *model.NodeSpec) map[string]struct{} {
	tags := map[string]struct{}{"direct": {}, "block": {}}
	add := func(tag string) {
		if tag = strings.ToLower(strings.TrimSpace(tag)); tag != "" {
			tags[tag] = struct{}{}
		}
	}
	if nc != nil {
		for _, outbound := range nc.CustomOutbounds {
			add(outbound.Tag)
		}
	}
	return tags
}

// groupOutboundToSingbox emits the flat sing-box representation of a fallback
// or urltest group. Validation has already checked every field; defaults are
// applied here so an omitted optional setting still yields a valid outbound.
func groupOutboundToSingbox(protocol, tag string, settings map[string]any) M {
	m := M{"type": protocol, "tag": tag}
	switch protocol {
	case model.GroupProtocolFallback:
		members, _ := model.ParseGroupMemberList(settings["members"])
		m["members"] = members
		cooldown := model.DefaultFallbackCooldownSeconds
		if value, ok := settings["cooldown_seconds"]; ok {
			if parsed, err := model.ParseFallbackCooldownSeconds(value); err == nil {
				cooldown = parsed
			}
		}
		m["cooldown_seconds"] = cooldown
	case model.GroupProtocolURLTest:
		members, _ := model.ParseGroupMemberList(settings["outbounds"])
		m["outbounds"] = members
		url := model.DefaultURLTestURL
		if value, ok := settings["url"].(string); ok && strings.TrimSpace(value) != "" {
			url = strings.TrimSpace(value)
		}
		m["url"] = url
		interval := model.DefaultURLTestInterval
		if value, ok := settings["interval"]; ok {
			if text, isString := value.(string); isString && strings.TrimSpace(text) != "" {
				// Pass a validated duration string through unchanged: the
				// panel's "3m" stays "3m" instead of becoming "3m0s".
				interval = strings.TrimSpace(text)
			} else if parsed, err := model.ParseURLTestInterval(value); err == nil {
				interval = parsed.String()
			}
		}
		m["interval"] = interval
		tolerance := model.DefaultURLTestTolerance
		if value, ok := settings["tolerance"]; ok {
			if parsed, err := model.ParseURLTestTolerance(value); err == nil {
				tolerance = parsed
			}
		}
		m["tolerance"] = tolerance
	}
	return m
}

var outboundSettingAliases = []struct {
	alias     string
	canonical string
}{
	{alias: "serverPort", canonical: "server_port"},
	{alias: "privateKey", canonical: "private_key"},
	{alias: "secretKey", canonical: "secret_key"},
}

// normalizeOutboundSettings normalizes panel wire aliases (camelCase) and
// coerces string ports to int so sing-box's typed decoder accepts them. The
// result is independent of Go map iteration order: canonical keys are copied
// first, then each fixed alias is used only when its canonical key is absent.
// The validation layer rejects conflicting pairs before this runs; if one
// bypasses validation, the canonical key still wins deterministically.
func normalizeOutboundSettings(settings map[string]any) M {
	out := make(M, len(settings))

	aliasKeys := make(map[string]struct{}, len(outboundSettingAliases))
	for _, pair := range outboundSettingAliases {
		aliasKeys[pair.alias] = struct{}{}
	}
	for k, v := range settings {
		if _, isAlias := aliasKeys[k]; isAlias {
			continue
		}
		out[k] = normalizeOutboundSettingValue(k, v)
	}
	for _, pair := range outboundSettingAliases {
		v, ok := settings[pair.alias]
		if !ok {
			continue
		}
		if _, exists := settings[pair.canonical]; exists {
			continue
		}
		out[pair.canonical] = normalizeOutboundSettingValue(pair.canonical, v)
	}
	return out
}

func normalizeOutboundSettingValue(key string, value any) any {
	if key == "server_port" {
		if port, ok := coercePort(value); ok {
			return port
		}
	}
	return value
}

func coercePort(v any) (int, bool) {
	switch t := v.(type) {
	case int:
		return t, true
	case int32:
		return int(t), true
	case int64:
		return int(t), true
	case float64:
		if t == float64(int(t)) {
			return int(t), true
		}
	case string:
		if n, err := strconv.Atoi(strings.TrimSpace(t)); err == nil {
			return n, true
		}
	}
	return 0, false
}

// normalizeStrings trims entries and drops empty ones. Used for match lists
// that may arrive from a textarea with blank lines.
func normalizeStrings(src []string) []string {
	out := make([]string, 0, len(src))
	for _, v := range src {
		v = strings.TrimSpace(v)
		if v != "" {
			out = append(out, v)
		}
	}
	return out
}

// normalizeSnellVersion coerces a panel-provided snell version (int/float64/
// string) to an int. Validation already restricts it to 4 or 6; an unparseable
// value is passed through unchanged so sing-box reports a clear error.
func normalizeSnellVersion(v any) any {
	switch t := v.(type) {
	case int:
		return t
	case int64:
		return int(t)
	case float64:
		return int(t)
	case string:
		if n, err := strconv.Atoi(strings.TrimSpace(t)); err == nil {
			return n
		}
	}
	return v
}

// ssrfPrivateIPv4CIDRs / ssrfPrivateIPv6CIDRs are the private/reserved ranges
// blocked to prevent SSRF. They are emitted as front blocks (catching bare
// private IPs), after every direct-rule resolve copy, as a trailing guard when
// final falls back to direct, and after every DNS-unlock resolve action
// (catching private answers from a malicious/hijacked unlock DNS — DNS
// rebinding).
var ssrfPrivateIPv4CIDRs = []string{
	"0.0.0.0/8",
	"10.0.0.0/8",
	"100.64.0.0/10",
	"127.0.0.0/8",
	"169.254.0.0/16",
	"172.16.0.0/12",
	"192.0.0.0/24",
	"192.0.2.0/24", // TEST-NET-1
	"192.168.0.0/16",
	"198.18.0.0/15",
	"198.51.100.0/24", // TEST-NET-2
	"203.0.113.0/24",  // TEST-NET-3
	"224.0.0.0/4",     // multicast
	"240.0.0.0/4",
	"255.255.255.255/32",
}

var ssrfPrivateIPv6CIDRs = []string{
	"::/128",
	"::1/128",
	"::ffff:0:0/96",
	"64:ff9b::/96", // NAT64
	"2002::/16",    // 6to4
	"fc00::/7",
	"fec0::/10", // deprecated site-local
	"fe80::/10",
	"ff00::/8", // multicast
}

// isDirectOutbound reports whether an outbound tag refers to the built-in
// direct outbound (case-insensitive, surrounding whitespace ignored).
func isDirectOutbound(outbound string) bool {
	return strings.EqualFold(strings.TrimSpace(outbound), "direct")
}

// isDirectEgressRule reports whether a compiled sing-box route rule sends
// matching traffic to the built-in direct outbound. Rules with an explicit
// non-route action (resolve/sniff/reject/dns/...) are never direct egress
// rules; a raw rule using action "direct" without an outbound tag is treated
// as direct as a convenience.
func isDirectEgressRule(rule M) bool {
	if rawAction, ok := rule["action"]; ok {
		action, _ := rawAction.(string)
		action = strings.TrimSpace(action)
		if action != "" {
			switch {
			case strings.EqualFold(action, "direct"):
				return true
			case strings.EqualFold(action, "route"):
				// action:"route" still uses outbound to select the egress.
			default:
				return false
			}
		}
	}
	outbound, _ := rule["outbound"].(string)
	return isDirectOutbound(outbound)
}

// isIPOnlyCondition reports whether a logical-AND subrule constrains only the
// destination address (ip_cidr / ip_is_private / geoip rule_set) and can be
// dropped from the resolve copy of a direct rule. Otherwise an AND rule like
// {domain, ip_cidr} could never match a domain before resolve (chicken-and-egg).
func isIPOnlyCondition(condition M) bool {
	if len(condition) == 0 {
		return false
	}
	for key, value := range condition {
		switch key {
		case "ip_cidr", "ip_is_private":
		case "rule_set":
			tags, _ := value.([]string)
			if len(tags) == 0 {
				return false
			}
			for _, tag := range tags {
				if !strings.HasPrefix(tag, "geoip-") {
					return false
				}
			}
		default:
			return false
		}
	}
	return true
}

// resolveMatchForDirect returns the match part of a direct guard resolve copy.
// Logical AND rules that mix domain and IP-address conditions resolve using
// the non-IP conditions first; the original rule still applies the full AND
// against the resolved DestinationAddresses afterwards. All other rules keep
// the original match unchanged.
func resolveMatchForDirect(rule M) M {
	if rule["type"] != "logical" || rule["mode"] != "and" {
		return rule
	}
	conditions, ok := rule["rules"].([]M)
	if !ok || len(conditions) == 0 {
		return rule
	}
	kept := make([]M, 0, len(conditions))
	for _, condition := range conditions {
		if isIPOnlyCondition(condition) {
			continue
		}
		kept = append(kept, condition)
	}
	if len(kept) == 0 || len(kept) == len(conditions) {
		return rule
	}
	out := make(M, len(rule))
	for k, v := range rule {
		out[k] = v
	}
	out["rules"] = kept
	return out
}

// directGuardRules expands one direct egress rule into a resolve copy, the
// private IPv4/IPv6 block pair and the original rule. Resolving first fills
// DestinationAddresses for domain targets so the following ip_cidr blocks can
// stop private/reserved addresses; IP targets treat resolve as a no-op while
// the blocks still catch private literal addresses.
func directGuardRules(rule M) []M {
	resolveSource := resolveMatchForDirect(rule)
	resolve := make(M, len(resolveSource)+1)
	for k, v := range resolveSource {
		resolve[k] = v
	}
	delete(resolve, "outbound")
	if action, ok := resolve["action"].(string); ok && strings.EqualFold(strings.TrimSpace(action), "route") {
		delete(resolve, "action")
	}
	resolve["action"] = "resolve"
	return []M{
		resolve,
		{
			"outbound": "block",
			"ip_cidr":  copyStrings(ssrfPrivateIPv4CIDRs),
		},
		{
			"outbound": "block",
			"ip_cidr":  copyStrings(ssrfPrivateIPv6CIDRs),
		},
		rule,
	}
}

// guardDirectEgressRule wraps a single direct egress rule, leaving all other
// rules untouched.
func guardDirectEgressRule(rule M) []M {
	if !isDirectEgressRule(rule) {
		return []M{rule}
	}
	return directGuardRules(rule)
}

// guardDirectEgressRules wraps every direct egress rule in compiled order.
func guardDirectEgressRules(rules []M) []M {
	if len(rules) == 0 {
		return rules
	}
	guarded := make([]M, 0, len(rules)*4)
	for _, rule := range rules {
		guarded = append(guarded, guardDirectEgressRule(rule)...)
	}
	return guarded
}

// buildRoutesWithFinal compiles the route section. The unconditional sniff rule
// and the optional protocol reject rules are always emitted first, ahead of all
// configured business rules. defaultOutbound is the panel's node-level
// route.final override: it is used only when the tag exists in availableTags
// (the final outbound list). A stale/misspelled tag is ignored with a warning
// and the historical "direct" final is kept, so a bad panel value can never
// stop the kernel from starting. Direct egress rules carry their own
// resolve -> private-IP block -> original rule guard, and a final that falls
// back to direct ends with a trailing resolve -> private-IP block guard.
func buildRoutesWithFinal(panelRoutes []model.RouteRule, customRules []model.CustomRouteRule, custom []map[string]any, defaultOutbound string, availableTags map[string]struct{}, unlock *dnsUnlockCollector, blockBitTorrent, blockWebRTC bool) M {
	sniffers := []string{"tls", "http", "quic"}
	if blockBitTorrent {
		sniffers = append(sniffers, "bittorrent")
	}
	if blockWebRTC {
		sniffers = append(sniffers, "stun", "dtls")
	}

	rules := []M{{
		"action":  "sniff",
		"sniffer": sniffers,
		"timeout": "300ms",
	}}
	if blockBitTorrent {
		rules = append(rules, M{
			"protocol": []string{"bittorrent"},
			"action":   "reject",
		})
	}
	if blockWebRTC {
		rules = append(rules, M{
			"protocol": []string{"stun", "dtls"},
			"action":   "reject",
		})
	}

	var unlockRules []M

	// Structured custom routes take the highest priority among the configured
	// business rules. DNS unlock rules are the exception: their resolve+direct
	// egress is deferred below the private-IP blocks so SSRF protection always
	// wins.
	for _, rule := range customRules {
		if rule.Disabled {
			continue
		}
		compiled := compileCustomRouteRuleUnlock(rule, unlock)
		if isDNSRouteAction(rule.Action.Type) {
			unlockRules = append(unlockRules, compiled...)
		} else {
			rules = append(rules, compiled...)
		}
	}

	// Raw custom routes remain the escape hatch, but no longer outrank structured rules.
	// A malformed action would make sing-box reject the whole config at parse
	// time, so each raw rule is validated against the v1.14.11 action parser
	// first; an invalid rule is skipped with a warning. Accepted rules are
	// cloned so normalization never mutates the panel-owned CustomRoutes data.
	// Direct raw rules get the same resolve -> private-IP block -> original guard.
	for _, cr := range custom {
		if err := validateRawRouteAction(cr); err != nil {
			nlog.Core().Warn("raw custom route: invalid rule action, skipping rule",
				"error", err, "rule", routeRuleSummary(M(cr)))
			continue
		}
		rules = append(rules, guardDirectEgressRule(cloneRawRouteRule(cr))...)
	}

	// Standard blocks for private IPv4 and IPv6 ranges to prevent SSRF.
	rules = append(rules,
		M{
			"outbound": "block",
			"ip_cidr":  copyStrings(ssrfPrivateIPv4CIDRs),
		},
		M{
			"outbound": "block",
			"ip_cidr":  copyStrings(ssrfPrivateIPv6CIDRs),
		},
	)

	// Custom DNS unlock rules sit below the SSRF blocks but still ahead of
	// panel routes, preserving the custom-over-panel override order.
	rules = append(rules, unlockRules...)

	for _, pr := range panelRoutes {
		rules = append(rules, compilePanelRouteRuleUnlock(pr, availableTags, unlock)...)
	}

	final := "direct"
	if defaultTag := strings.ToLower(strings.TrimSpace(defaultOutbound)); defaultTag != "" {
		if _, exists := availableTags[defaultTag]; exists {
			final = defaultTag
		} else {
			nlog.Core().Warn("default_outbound is not in the final outbound list, falling back to direct",
				"default_outbound", defaultOutbound)
		}
	}

	// A final that egresses direct gets the same protection as an explicit
	// direct rule, without an original rule (final is the last fallback).
	if isDirectOutbound(final) {
		rules = append(rules,
			M{"action": "resolve"},
			M{
				"outbound": "block",
				"ip_cidr":  copyStrings(ssrfPrivateIPv4CIDRs),
			},
			M{
				"outbound": "block",
				"ip_cidr":  copyStrings(ssrfPrivateIPv6CIDRs),
			},
		)
	}

	return M{
		"final": final,
		"rules": rules,
	}
}

// isDNSRouteAction reports whether a route action type is the DNS unlock split
// (case-insensitive, surrounding whitespace ignored).
func isDNSRouteAction(action string) bool {
	return strings.EqualFold(strings.TrimSpace(action), "dns")
}

func compilePanelRouteRuleUnlock(pr model.RouteRule, availableTags map[string]struct{}, unlock *dnsUnlockCollector) []M {
	if len(pr.Match) == 0 {
		return nil
	}

	// action "dns" is a real DNS unlock split: action_value is the unlock DNS
	// IP[:port] or DoH URL (https://host[:port][/path]); matched domains resolve
	// through dns.rules via that server and then egress direct. Invalid/empty
	// values are skipped with a warning.
	if isDNSRouteAction(pr.Action) {
		target, ok := parseDNSUnlockValue(pr.ActionValue)
		if !ok {
			warnInvalidDNSUnlock("panel route", pr.ActionValue)
			return nil
		}
		m := classifyDNSMatch(pr.Match, true, unlock)
		return compileDNSUnlockMatch(m, target, unlock)
	}

	var domains, cidrs, ruleSets []string
	for _, item := range pr.Match {
		item = strings.TrimSpace(item)
		// Skip blank lines and full-line "#" comments from pasted sample lists;
		// a comment containing "/" would otherwise become an invalid ip_cidr.
		if item == "" || strings.HasPrefix(item, "#") {
			continue
		}
		if tag, isGeo := geoRuleSetTag(item); isGeo {
			if tag != "" {
				ruleSets = append(ruleSets, tag)
			}
			continue
		}
		if strings.Contains(item, "://") {
			nlog.Core().Warn("panel route: ignoring URL entry in non-DNS route", "url", item)
			continue
		}
		item = strings.TrimPrefix(item, "*.")
		if strings.Contains(item, "/") {
			cidrs = append(cidrs, item)
			continue
		}
		domains = append(domains, item)
	}

	outbound := "block"
	switch strings.ToLower(strings.TrimSpace(pr.Action)) {
	case "direct":
		outbound = "direct"
	case "proxy":
		if v := strings.ToLower(strings.TrimSpace(pr.ActionValue)); v != "" {
			// A stale or misspelled panel tag cannot be resolved by sing-box.
			// Skip only this route (the rest of the config and the final
			// outbound stay intact) instead of emitting an invalid outbound.
			// A nil set means the legacy helper had no outbound context; keep
			// its historical pass-through behaviour.
			if availableTags != nil {
				if _, ok := availableTags[v]; !ok {
					nlog.Core().Warn("panel route: unknown outbound tag, skipping rule", "tag", v)
					return nil
				}
			}
			outbound = v
		}
	}

	var compiled []M
	if len(domains) > 0 {
		compiled = append(compiled, M{
			"domain_suffix": copyStrings(domains),
			"outbound":      outbound,
		})
	}
	if len(cidrs) > 0 {
		compiled = append(compiled, M{
			"ip_cidr":  copyStrings(cidrs),
			"outbound": outbound,
		})
	}
	if len(ruleSets) > 0 {
		compiled = append(compiled, M{
			"rule_set": copyStrings(ruleSets),
			"outbound": outbound,
		})
	}
	return guardDirectEgressRules(compiled)
}

// geoRuleSetTag detects a "geoip:<code>" / "geosite:<code>" match entry
// (case-insensitive) and returns the corresponding sing-box rule_set tag
// ("geoip-<code>" / "geosite-<code>", code trimmed and lowercased). The bool
// result reports whether the entry is a geo entry at all; an empty code
// yields an empty tag so callers can skip the entry entirely.
func geoRuleSetTag(item string) (string, bool) {
	lower := strings.ToLower(strings.TrimSpace(item))
	for _, prefix := range []string{"geoip:", "geosite:"} {
		if strings.HasPrefix(lower, prefix) {
			code := strings.TrimSpace(strings.TrimPrefix(lower, prefix))
			if code == "" {
				return "", true
			}
			return strings.TrimSuffix(prefix, ":") + "-" + code, true
		}
	}
	return "", false
}

// splitGeoAndRemoteLists partitions domain matchers into plain entries,
// geo rule_set tags and downloaded remote-list rule_set tags.
func splitGeoAndRemoteLists(values []string, unlock *dnsUnlockCollector) (plain, tags []string) {
	for _, v := range values {
		v = strings.TrimSpace(v)
		if v == "" {
			continue
		}
		if tag, isGeo := geoRuleSetTag(v); isGeo {
			if tag != "" {
				tags = append(tags, tag)
			}
			continue
		}
		if isRemoteListURL(v) {
			if tag := unlock.addRemoteList(v); tag != "" {
				tags = append(tags, tag)
			}
			continue
		}
		plain = append(plain, v)
	}
	return plain, tags
}

// normalizeNetworks lower-cases network names and drops empty entries.
func normalizeNetworks(values []string) []string {
	out := make([]string, 0, len(values))
	for _, v := range values {
		v = strings.ToLower(strings.TrimSpace(v))
		if v != "" {
			out = append(out, v)
		}
	}
	return out
}

// splitGeoEntries partitions match values into plain entries and rule_set
// tags extracted from geoip:/geosite: entries (empty codes are dropped).
func splitGeoEntries(values []string) (plain, tags []string) {
	for _, v := range values {
		v = strings.TrimSpace(v)
		if v == "" {
			continue
		}
		if tag, isGeo := geoRuleSetTag(v); isGeo {
			if tag != "" {
				tags = append(tags, tag)
			}
			continue
		}
		plain = append(plain, v)
	}
	return plain, tags
}

// routeBranchesFromParts builds the 0..2 OR branches of one structured match
// field: a plain matcher branch and a rule_set branch (geo/remote tags of the
// same field merge into one rule_set branch). Empty parts are omitted.
func routeBranchesFromParts(plainKey string, plain, tags []string) []M {
	var branches []M
	if len(plain) > 0 {
		branches = append(branches, M{plainKey: copyStrings(plain)})
	}
	if len(tags) > 0 {
		branches = append(branches, M{"rule_set": copyStrings(tags)})
	}
	return branches
}

// routeFieldBranches partitions one structured destination field into its OR
// branches. allowRemote enables https:// remote-list entries (domain fields
// only); ip_cidrs keeps splitGeoEntries semantics and recognizes only
// geoip:/geosite: tags.
func routeFieldBranches(values []string, plainKey string, allowRemote bool, unlock *dnsUnlockCollector) []M {
	if len(values) == 0 {
		return nil
	}
	var plain, tags []string
	if allowRemote {
		plain, tags = splitGeoAndRemoteLists(values, unlock)
	} else {
		plain, tags = splitGeoEntries(values)
	}
	return routeBranchesFromParts(plainKey, plain, tags)
}

// cartesianBranches takes one branch list per match field and returns every
// cross-field AND combination (OR within the branch list of each field). Empty
// branch lists contribute no constraint; nil is returned when every field is
// empty. Order follows the caller's field order, then branch order, so output
// is deterministic.
func cartesianBranches(groups [][]M) [][]M {
	combos := [][]M{{}}
	hasField := false
	for _, branches := range groups {
		if len(branches) == 0 {
			continue
		}
		hasField = true
		next := make([][]M, 0, len(combos)*len(branches))
		for _, combo := range combos {
			for _, branch := range branches {
				cp := make([]M, len(combo)+1)
				copy(cp, combo)
				cp[len(combo)] = branch
				next = append(next, cp)
			}
		}
		combos = next
	}
	if !hasField {
		return nil
	}
	return combos
}

// buildMatchRule merges one cross-field combination into a flat sing-box rule
// only when there is at most one destination branch. sing-box's default rule
// evaluates all destination fields (domain, domain_suffix, rule_set, ip_cidr,
// ...) as one OR group, so two distinct destination keys in a flat rule are
// NOT an AND. Every multi-branch combination therefore becomes a logical AND
// rule {"type":"logical","mode":"and","rules":[...]} with each condition (and
// andFields) inside rules. The bool reports logical form.
func buildMatchRule(branches []M, andFields M) (M, bool) {
	if len(branches) <= 1 {
		rule := M{}
		for _, branch := range branches {
			for k, v := range branch {
				rule[k] = v
			}
		}
		for k, v := range andFields {
			rule[k] = v
		}
		return rule, false
	}

	conditions := make([]M, 0, len(branches)+1)
	for _, branch := range branches {
		cp := M{}
		for k, v := range branch {
			cp[k] = v
		}
		conditions = append(conditions, cp)
	}
	if len(andFields) > 0 {
		cp := M{}
		for k, v := range andFields {
			cp[k] = v
		}
		conditions = append(conditions, cp)
	}
	return M{
		"type":  "logical",
		"mode":  "and",
		"rules": conditions,
	}, true
}

// structuredRouteAndFields builds the cross-field AND constraints shared by
// every compiled sub-rule of a structured route (ports, networks, source_*).
func structuredRouteAndFields(match model.RouteMatch) M {
	andFields := M{}
	if len(match.Ports) > 0 {
		ports, portRanges := splitPorts(match.Ports)
		if len(ports) > 0 {
			andFields["port"] = ports
		}
		if len(portRanges) > 0 {
			andFields["port_range"] = portRanges
		}
	}
	if len(match.Networks) > 0 {
		networks := normalizeNetworks(match.Networks)
		if len(networks) > 0 {
			andFields["network"] = networks
		}
	}
	if len(match.SourceCIDRs) > 0 {
		sourceCIDRs := normalizeStrings(match.SourceCIDRs)
		if len(sourceCIDRs) > 0 {
			andFields["source_ip_cidr"] = sourceCIDRs
		}
	}
	if len(match.SourcePorts) > 0 {
		ports, portRanges := splitPorts(match.SourcePorts)
		if len(ports) > 0 {
			andFields["source_port"] = ports
		}
		if len(portRanges) > 0 {
			andFields["source_port_range"] = portRanges
		}
	}
	return andFields
}

func compileCustomRouteRuleUnlock(rule model.CustomRouteRule, unlock *dnsUnlockCollector) []M {
	if rule.Disabled {
		return nil
	}

	// Structured dns action: action.target is the unlock DNS IP[:port] or DoH
	// URL (https://host[:port][/path]).
	if isDNSRouteAction(rule.Action.Type) {
		target, ok := parseDNSUnlockValue(rule.Action.Target)
		if !ok {
			warnInvalidDNSUnlock("custom route "+rule.Name, rule.Action.Target)
			return nil
		}
		return compileCustomRouteRuleDNSUnlock(rule, target, unlock)
	}

	outbound := singboxOutboundForAction(rule.Action)

	// All non-empty match fields of one structured rule compile with AND
	// semantics: field values are OR alternatives (each field yields a plain
	// branch and/or a rule_set branch), while fields combine via cartesian
	// product. A combination with colliding keys (two rule_set branches) is
	// emitted as a logical AND rule instead of silently turning AND into OR.
	andFields := structuredRouteAndFields(rule.Match)
	domainBranches := routeFieldBranches(rule.Match.Domains, "domain", true, unlock)
	suffixBranches := routeFieldBranches(rule.Match.DomainSuffixes, "domain_suffix", true, unlock)
	cidrBranches := routeFieldBranches(rule.Match.IPCIDRs, "ip_cidr", false, unlock)
	combos := cartesianBranches([][]M{domainBranches, suffixBranches, cidrBranches})

	var compiled []M
	if len(combos) == 0 {
		// Constraints without any destination matcher (e.g. only ports) stay
		// one rule carrying just the AND fields.
		if len(andFields) > 0 {
			entry, _ := buildMatchRule(nil, andFields)
			entry["outbound"] = outbound
			compiled = append(compiled, entry)
		}
		return guardDirectEgressRules(compiled)
	}
	for _, combo := range combos {
		entry, _ := buildMatchRule(combo, andFields)
		entry["outbound"] = outbound
		compiled = append(compiled, entry)
	}
	return guardDirectEgressRules(compiled)
}

func singboxOutboundForAction(action model.RouteAction) string {
	switch strings.ToLower(strings.TrimSpace(action.Type)) {
	case "direct":
		return "direct"
	case "route":
		if target := strings.TrimSpace(action.Target); target != "" {
			return target
		}
		return "block"
	default:
		return "block"
	}
}

func splitPorts(values []string) ([]int, []string) {
	var ports []int
	var ranges []string
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value == "" {
			continue
		}
		if strings.ContainsAny(value, ":-") {
			parts := strings.FieldsFunc(value, func(r rune) bool { return r == ':' || r == '-' })
			if len(parts) == 2 {
				start := strings.TrimSpace(parts[0])
				end := strings.TrimSpace(parts[1])
				if start != "" && end != "" {
					ranges = append(ranges, start+":"+end)
					continue
				}
			}
			ranges = append(ranges, value)
			continue
		}
		if port, err := strconv.Atoi(value); err == nil {
			ports = append(ports, port)
		}
	}
	return ports, ranges
}

func copyStrings(src []string) []string {
	if len(src) == 0 {
		return nil
	}
	out := make([]string, len(src))
	copy(out, src)
	return out
}

func buildInbound(nc *model.NodeSpec, users []model.UserSpec, tc kernel.TLSCert) M {
	base := M{
		"tag":         nc.Protocol + "-in",
		"listen":      inboundListenIP(nc.ListenIP),
		"listen_port": nc.ServerPort,
		// Smooth restarts overlap the old and new instances; reuse_addr
		// (SO_REUSEADDR+SO_REUSEPORT on unix) lets both listeners share the
		// port during the drain window. Upstream sing-box has no other way
		// to overlap instances on the same port.
		"reuse_addr": true,
	}

	switch nc.Protocol {
	case "shadowsocks":
		return buildShadowsocks(base, nc, users)
	case "trojan":
		return buildTrojan(base, nc, users, tc)
	case "anytls":
		return buildAnyTLS(base, nc, users, tc)
	case "snell":
		return buildSnell(base, nc, users)
	default:
		return nil
	}
}

// inboundListenIP keeps dual-stack compatibility for the panel default
// ("" / "0.0.0.0" -> "::") while honouring an explicitly configured, valid IP
// such as 127.0.0.1 or a specific interface address.
func inboundListenIP(listenIP string) string {
	ip := strings.TrimSpace(listenIP)
	if ip == "" || ip == "0.0.0.0" {
		return "::"
	}
	if _, err := netip.ParseAddr(ip); err != nil {
		return "::"
	}
	return ip
}

type ss2022Config struct {
	size int
}

// ss2022Methods lists the SS2022 ciphers supported by sing-box v1.14.11
// multi-user shadowsocks inbounds. 2022-blake3-chacha20-poly1305 is rejected:
// upstream multi-user service support only covers the AES-GCM variants, so
// accepting it would build an inbound the kernel cannot serve correctly.
var ss2022Methods = map[string]ss2022Config{
	"2022-blake3-aes-128-gcm": {16},
	"2022-blake3-aes-256-gcm": {32},
}

func buildShadowsocks(base M, nc *model.NodeSpec, users []model.UserSpec) M {
	base["type"] = "shadowsocks"
	base["method"] = nc.Cipher

	ss2022, isSS2022 := ss2022Methods[nc.Cipher]
	if isSS2022 {
		base["password"] = nc.ServerKey
	}

	userList := make([]M, len(users))
	var rawBuf []byte
	if isSS2022 {
		rawBuf = make([]byte, ss2022.size)
	}

	for i := range users {
		u := &users[i]
		user := M{
			"name":     u.UUID,
			"password": u.UUID,
		}

		if isSS2022 {
			// Reuse buffer and clear it to maintain SS2022 key integrity
			for j := range rawBuf {
				rawBuf[j] = 0
			}
			copy(rawBuf, u.UUID)
			user["password"] = base64.StdEncoding.EncodeToString(rawBuf)
		}
		userList[i] = user
	}
	base["users"] = userList

	applyMultiplex(base, nc)

	return base
}

func buildTrojan(base M, nc *model.NodeSpec, users []model.UserSpec, tc kernel.TLSCert) M {
	base["type"] = "trojan"

	userList := make([]M, len(users))
	for i := range users {
		u := &users[i]
		userList[i] = M{
			"name":     u.UUID,
			"password": u.UUID,
		}
	}
	base["users"] = userList

	applyTransport(base, nc)
	applyProxyProtocol(base, nc)
	applyMultiplex(base, nc)

	if nc.TLS == 1 {
		if tls := buildTLSConfig(nc, tc); tls != nil {
			base["tls"] = tls
		}
	}

	// If still no TLS but cert paths exist, enable TLS (panel may omit tls=1).
	if _, ok := base["tls"]; !ok {
		if tls := buildTLSConfig(nc, tc); tls != nil {
			base["tls"] = tls
		}
	}

	if base["tls"] == nil {
		nlog.Core().Warn("trojan inbound has no TLS (no certificate paths); sing-box may refuse to start until cert_mode provides cert/key")
	}

	return base
}

func buildAnyTLS(base M, nc *model.NodeSpec, users []model.UserSpec, tc kernel.TLSCert) M {
	base["type"] = "anytls"

	userList := make([]M, 0, len(users))
	for _, u := range users {
		userList = append(userList, M{
			"name":     u.UUID,
			"password": u.UUID,
		})
	}
	base["users"] = userList

	if nc.PaddingScheme != "" {
		base["padding_scheme"] = nc.PaddingScheme
	}

	if tls := buildTLSConfig(nc, tc); tls != nil {
		base["tls"] = tls
	} else {
		nlog.Core().Warn("anytls requires TLS certificate files on disk; configure cert_mode (self, file, http, dns, or content). Sing-box will not start this inbound without tls.")
	}
	return base
}

// buildSnell emits cbnode's multi-PSK Snell v6 inbound (TypeSnellMulti).
// cloudbox contract: version fixed 6 (0 = unset → 6), mode default/unshaped
// (empty → default), and every enabled user's UUID is both the
// inbound user name and that user's PSK — clients connect natively without
// any userkey. The inbound trial-decrypts the first record per user PSK.
func buildSnell(base M, nc *model.NodeSpec, users []model.UserSpec) M {
	base["type"] = TypeSnellMulti
	if nc.Version != 0 && nc.Version != 6 {
		nlog.Core().Warn("snell: only version 6 is supported, using 6", "version", nc.Version)
	}
	mode := strings.ToLower(strings.TrimSpace(nc.SnellMode))
	if mode == "" {
		mode = "default"
	}
	base["mode"] = mode

	userList := make([]M, 0, len(users))
	for _, u := range users {
		userList = append(userList, M{
			"name": u.UUID,
			"psk":  u.UUID,
		})
	}
	base["users"] = userList
	return base
}

func applyTransport(base M, nc *model.NodeSpec) {
	network := strings.ToLower(strings.TrimSpace(nc.Network))
	if network == "" || network == "tcp" {
		return
	}

	transport := M{"type": network}

	if nc.NetworkSettings != nil {
		switch network {
		case "ws":
			if v, ok := nc.NetworkSettings["path"]; ok {
				transport["path"] = v
			}
			if v, ok := nc.NetworkSettings["headers"]; ok {
				transport["headers"] = v
			}
			if v, ok := nc.NetworkSettings["host"]; ok {
				if transport["headers"] == nil {
					transport["headers"] = M{"Host": v}
				}
			}
			if v, ok := nc.NetworkSettings["max_early_data"]; ok {
				transport["max_early_data"] = v
			}
			if v, ok := nc.NetworkSettings["early_data_header_name"]; ok {
				transport["early_data_header_name"] = v
			}
		case "grpc":
			if v, ok := nc.NetworkSettings["serviceName"]; ok {
				transport["service_name"] = v
			} else if v, ok := nc.NetworkSettings["service_name"]; ok {
				transport["service_name"] = v
			}
		case "httpupgrade":
			if v, ok := nc.NetworkSettings["path"]; ok {
				transport["path"] = v
			}
			if v, ok := nc.NetworkSettings["host"]; ok {
				transport["host"] = v
			}
		case "h2", "http":
			transport["type"] = "http"
			if v, ok := nc.NetworkSettings["path"]; ok {
				transport["path"] = v
			}
			if v, ok := nc.NetworkSettings["host"]; ok {
				transport["host"] = v
			}
		}
	}

	base["transport"] = transport
}

// buildTLSConfig returns sing-box inbound TLS options when certificate material
// is available. Returns nil if no TLS material is provided.
func buildTLSConfig(nc *model.NodeSpec, tc kernel.TLSCert) M {
	if !tc.HasCert() {
		return nil
	}

	t := M{"enabled": true}

	serverName := nc.ServerName
	if serverName == "" && nc.Host != "" {
		serverName = nc.Host
	}
	if serverName != "" {
		t["server_name"] = serverName
	}

	if nc.TLSSettings != nil {
		if sn, ok := nc.TLSSettings["server_name"]; ok && sn != "" {
			t["server_name"] = sn
		}
		if alpn, ok := nc.TLSSettings["alpn"]; ok {
			t["alpn"] = alpn
		}
		// ECH server-side: only key/key_path needed for inbound
		if ech := extractECHInbound(nc.TLSSettings); ech != nil {
			t["ech"] = ech
		}
	}

	t["certificate"] = []string{string(tc.CertPEM)}
	t["key"] = []string{string(tc.KeyPEM)}

	return t
}

func applyMultiplex(base M, nc *model.NodeSpec) {
	if nc.Multiplex == nil || !nc.Multiplex.Enabled {
		return
	}

	mux := M{
		"enabled": true,
	}
	if nc.Multiplex.Padding {
		mux["padding"] = true
	}

	if nc.Multiplex.Brutal != nil && nc.Multiplex.Brutal.Enabled {
		brutal := M{
			"enabled": true,
		}
		if nc.Multiplex.Brutal.UpMbps > 0 {
			brutal["up_mbps"] = nc.Multiplex.Brutal.UpMbps
		}
		if nc.Multiplex.Brutal.DownMbps > 0 {
			brutal["down_mbps"] = nc.Multiplex.Brutal.DownMbps
		}
		mux["brutal"] = brutal
	}

	base["multiplex"] = mux
}

// applyProxyProtocol is a no-op on official sing-box: inbound PROXY protocol
// support was removed upstream (sing-box 1.6.0) and setting proxy_protocol
// makes the listener fail to start. Emit a warning instead so operators know
// to terminate PROXY protocol in front of the node (e.g. nginx/CDN).
func applyProxyProtocol(base M, nc *model.NodeSpec) {
	if !nc.GetProxyProtocol() {
		return
	}
	nlog.Core().Warn("sing-box inbound does not support proxy_protocol (removed upstream), ignoring; strip PROXY protocol in front of the node")
}

// extractECHInbound extracts ECH config for sing-box server (inbound).
// sing-box InboundECHOptions needs: enabled, key (PEM array), key_path.
func extractECHInbound(tlsSettings map[string]interface{}) M {
	echRaw, ok := tlsSettings["ech"]
	if !ok {
		return nil
	}
	echMap, ok := echRaw.(map[string]interface{})
	if !ok {
		return nil
	}
	enabled, _ := echMap["enabled"].(bool)
	if !enabled {
		return nil
	}
	ech := M{"enabled": true}
	hasSource := false
	if key, _ := echMap["key"].(string); key != "" {
		ech["key"] = []string{key} // sing-box expects PEM as-is
		hasSource = true
	}
	if keyPath, _ := echMap["key_path"].(string); keyPath != "" {
		ech["key_path"] = keyPath
		hasSource = true
	}
	if !hasSource {
		nlog.Core().Warn("ECH enabled but no key or key_path provided")
	}
	return ech // let sing-box report a clear error if key is missing
}
