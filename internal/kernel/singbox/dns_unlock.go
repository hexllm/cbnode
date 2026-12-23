package singbox

import (
	"crypto/sha256"
	"encoding/hex"
	"net"
	"net/netip"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/hexllm/cbnode/internal/model"
	"github.com/hexllm/cbnode/internal/nlog"
)

// DNS unlock tags. dns-default is the system/local resolver used as dns.final
// and route.default_domain_resolver; every distinct unlock IP gets its own UDP
// server tagged dns-unlock-<sanitized-ip>-<port>, and every distinct DoH
// endpoint gets an HTTPS server tagged dns-unlock-<hash>.
const (
	dnsDefaultTag    = "dns-default"
	dnsUnlockPrefix  = "dns-unlock-"
	remoteListPrefix = "remote-list-"
	// maxRemoteListURLs caps the number of remote plain-text lists a single
	// node may reference, bounding fetch goroutines and cache files.
	maxRemoteListURLs = 32
)

// dnsMatch is the classified matcher set of a single action=="dns" rule.
// domains are exact matches, suffixes are domain_suffix matches, cidrs are
// ip_cidr matches and ruleSets carries geosite-* / remote-list-* tags.
type dnsMatch struct {
	domains  []string
	suffixes []string
	cidrs    []string
	ruleSets []string

	ports            []int
	portRanges       []string
	networks         []string
	sourceCIDRs      []string
	sourcePorts      []int
	sourcePortRanges []string
}

func mergeDNSMatch(a, b dnsMatch) dnsMatch {
	a.domains = append(a.domains, b.domains...)
	a.suffixes = append(a.suffixes, b.suffixes...)
	a.cidrs = append(a.cidrs, b.cidrs...)
	a.ruleSets = append(a.ruleSets, b.ruleSets...)
	a.ports = append(a.ports, b.ports...)
	a.portRanges = append(a.portRanges, b.portRanges...)
	a.networks = append(a.networks, b.networks...)
	a.sourceCIDRs = append(a.sourceCIDRs, b.sourceCIDRs...)
	a.sourcePorts = append(a.sourcePorts, b.sourcePorts...)
	a.sourcePortRanges = append(a.sourcePortRanges, b.sourcePortRanges...)
	return a
}

// dnsUnlockCollector accumulates the DNS unlock plan derived from panel routes
// and structured custom route rules whose action is "dns". buildConfig turns it
// into the sing-box dns section, route.default_domain_resolver and the local
// source rule_set definitions for remote plain-text domain lists.
type dnsUnlockCollector struct {
	configDir  string
	servers    map[string]M // key "ip:port" (UDP) or "https://host:port/path" (DoH) -> server definition
	serverKeys []string     // insertion order for a stable config
	dnsRules   []M
	lists      map[string]string // url -> rule_set tag
	listURLs   []string          // insertion order
}

func newDNSUnlockCollector(configDir string) *dnsUnlockCollector {
	return &dnsUnlockCollector{
		configDir: configDir,
		servers:   make(map[string]M),
		lists:     make(map[string]string),
	}
}

func (c *dnsUnlockCollector) empty() bool { return len(c.serverKeys) == 0 }

// dnsUnlockTarget is a parsed unlock DNS endpoint: either plain UDP
// (IP / IP:port / [IPv6]:port, default port 53) or DoH
// (https://host[:port][/path], default port 443, default path /dns-query).
type dnsUnlockTarget struct {
	host string // canonical IP (UDP) or hostname / IP (DoH)
	port uint16
	path string // DoH query path; empty for UDP
	doh  bool
}

// parseDNSUnlockValue parses an unlock DNS address. Accepted forms:
//   - plain UDP: "1.2.3.4", "1.2.3.4:5353", "[2001:db8::1]:53", "2001:db8::1"
//     (default port 53)
//   - DoH URL: "https://host[:port][/path]" (default port 443, default path
//     /dns-query); host may be a domain or an IP literal
//
// Invalid/empty values return ok=false so callers can skip the rule with a
// warning instead of crashing the node.
func parseDNSUnlockValue(value string) (dnsUnlockTarget, bool) {
	value = strings.TrimSpace(value)
	if value == "" {
		return dnsUnlockTarget{}, false
	}
	if strings.HasPrefix(strings.ToLower(value), "https://") {
		return parseDoHUnlockURL(value)
	}
	// Bare IPv4 or IPv6 address (no port).
	if addr, err := netip.ParseAddr(value); err == nil {
		return dnsUnlockTarget{host: addr.String(), port: 53}, true
	}
	// host:port or [ipv6]:port.
	host, portStr, err := net.SplitHostPort(value)
	if err != nil {
		return dnsUnlockTarget{}, false
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return dnsUnlockTarget{}, false
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return dnsUnlockTarget{}, false
	}
	return dnsUnlockTarget{host: addr.String(), port: uint16(port)}, true
}

// parseDoHUnlockURL strictly validates a DoH endpoint URL: https scheme only,
// non-empty host (domain or IP literal), port 1..65535 (default 443), path
// defaulting to /dns-query. Userinfo, query and fragment are rejected.
func parseDoHUnlockURL(value string) (dnsUnlockTarget, bool) {
	u, err := url.Parse(value)
	if err != nil || !strings.EqualFold(u.Scheme, "https") || u.Host == "" || u.Opaque != "" {
		return dnsUnlockTarget{}, false
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return dnsUnlockTarget{}, false
	}
	host := strings.TrimSuffix(u.Hostname(), ".")
	if host == "" {
		return dnsUnlockTarget{}, false
	}
	port := 443
	if p := u.Port(); p != "" {
		n, err := strconv.Atoi(p)
		if err != nil || n < 1 || n > 65535 {
			return dnsUnlockTarget{}, false
		}
		port = n
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		host = addr.String()
	} else if !isValidDNSHost(host) {
		return dnsUnlockTarget{}, false
	}
	path := u.Path
	if path == "" || path == "/" {
		path = "/dns-query"
	}
	if !strings.HasPrefix(path, "/") {
		return dnsUnlockTarget{}, false
	}
	return dnsUnlockTarget{host: host, port: uint16(port), path: path, doh: true}, true
}

// isValidDNSHost reports whether host is a syntactically valid domain name
// (letters/digits/hyphen labels, no underscores or spaces).
func isValidDNSHost(host string) bool {
	if len(host) == 0 || len(host) > 253 {
		return false
	}
	for _, label := range strings.Split(host, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, r := range label {
			if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-') {
				return false
			}
		}
	}
	return true
}

// dnsUnlockTag builds a deterministic, DNS-tag-safe server tag for an IP/port.
func dnsUnlockTag(ip string, port uint16) string {
	sanitized := strings.Map(func(r rune) rune {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' {
			return r
		}
		return '-'
	}, strings.ToLower(ip))
	return dnsUnlockPrefix + sanitized + "-" + strconv.Itoa(int(port))
}

func (c *dnsUnlockCollector) addServer(target dnsUnlockTarget) string {
	if !target.doh {
		key := net.JoinHostPort(target.host, strconv.Itoa(int(target.port)))
		tag := dnsUnlockTag(target.host, target.port)
		if _, ok := c.servers[key]; !ok {
			// sing-box v1.14 new DNS server format: type "udp" + server/server_port.
			c.servers[key] = M{
				"type":        "udp",
				"tag":         tag,
				"server":      target.host,
				"server_port": int(target.port),
			}
			c.serverKeys = append(c.serverKeys, key)
		}
		return tag
	}

	// DoH: dedup by full endpoint; the tag is a content hash so domain-based
	// servers stay DNS-tag-safe. sing-box v1.14 type "https" forces TLS.
	key := "https://" + net.JoinHostPort(target.host, strconv.Itoa(int(target.port))) + target.path
	tag := dnsUnlockPrefix + remoteListHash(key)
	if _, ok := c.servers[key]; !ok {
		server := M{
			"type":        "https",
			"tag":         tag,
			"server":      target.host,
			"server_port": int(target.port),
			"path":        target.path,
		}
		if _, err := netip.ParseAddr(target.host); err != nil {
			// Domain-based DoH server: resolve its own hostname through the
			// system resolver so dns.rules cannot create a circular dependency.
			server["domain_resolver"] = dnsDefaultTag
		}
		c.servers[key] = server
		c.serverKeys = append(c.serverKeys, key)
	}
	return tag
}

// isRemoteListURL reports whether a match entry is a remote plain-text domain
// list URL. Only https:// is accepted; the production client enforces the same
// policy and rejects plain text HTTP.
func isRemoteListURL(item string) bool {
	return strings.HasPrefix(strings.ToLower(strings.TrimSpace(item)), "https://")
}

// remoteListHash returns the first 16 hex chars of sha256(url); it names both
// the rule_set tag suffix and the on-disk cache file.
func remoteListHash(url string) string {
	sum := sha256.Sum256([]byte(url))
	return hex.EncodeToString(sum[:])[:16]
}

func remoteListTag(url string) string { return remoteListPrefix + remoteListHash(url) }

func (c *dnsUnlockCollector) remoteListPath(url string) string {
	return filepath.Join(c.configDir, "rulesets", remoteListHash(url)+".json")
}

func (c *dnsUnlockCollector) addRemoteList(url string) string {
	url = strings.TrimSpace(url)
	if tag, ok := c.lists[url]; ok {
		return tag
	}
	if len(c.listURLs) >= maxRemoteListURLs {
		nlog.Core().Warn("remote list: too many URLs for one node, ignoring extra list",
			"url", url, "limit", maxRemoteListURLs)
		return ""
	}
	tag := remoteListTag(url)
	c.lists[url] = tag
	c.listURLs = append(c.listURLs, url)
	return tag
}

// classifyDNSMatch partitions match entries into the dnsMatch buckets. Blank
// lines and full-line "#" comments (pasted sample headers such as "# > DAZN")
// are ignored: a comment containing "/" would otherwise classify as ip_cidr
// and fail sing-box config parsing. Plain domains land in suffixes when
// asSuffix is true (panel route semantics) or in domains otherwise (structured
// custom route "domains" matcher). geoip:/geosite: entries become rule_set
// tags and http(s) URLs become remote-list rule_sets.
func classifyDNSMatch(items []string, asSuffix bool, c *dnsUnlockCollector) dnsMatch {
	var m dnsMatch
	for _, item := range items {
		item = strings.TrimSpace(item)
		if item == "" || strings.HasPrefix(item, "#") {
			continue
		}
		if tag, isGeo := geoRuleSetTag(item); isGeo {
			if tag != "" {
				m.ruleSets = append(m.ruleSets, tag)
			}
			continue
		}
		if isRemoteListURL(item) {
			if tag := c.addRemoteList(item); tag != "" {
				m.ruleSets = append(m.ruleSets, tag)
			}
			continue
		}
		if strings.Contains(item, "://") {
			nlog.Core().Warn("dns unlock: ignoring unsupported remote list URL (only https:// is allowed)", "url", item)
			continue
		}
		item = strings.TrimPrefix(item, "*.")
		item = strings.TrimPrefix(item, ".")
		if strings.Contains(item, "/") {
			m.cidrs = append(m.cidrs, item)
			continue
		}
		if asSuffix {
			m.suffixes = append(m.suffixes, item)
		} else {
			m.domains = append(m.domains, item)
		}
	}
	return m
}

// compileDNSUnlockMatch emits the route rules (resolve via dns.rules, then
// direct) and registers the dns.rules / unlock server for one dns rule.
//
// Mechanism (sing-box v1.14): a route rule with action "resolve" and an
// explicit server tag resolves the domain through that unlock DNS server
// (mirroring the dns.rules selection), then the following "direct" rule dials
// the resolved address. This keeps the unlock DNS selection in dns.rules while
// route.default_domain_resolver points at the system resolver for everything
// else.
func compileDNSUnlockMatch(m dnsMatch, target dnsUnlockTarget, c *dnsUnlockCollector) []M {
	// Cross-field AND constraints (ports/networks/source) must be attached to
	// every emitted rule, otherwise a dns action with e.g. source_cidrs would
	// silently widen to all clients.
	and := M{}
	if len(m.ports) > 0 {
		and["port"] = m.ports
	}
	if len(m.portRanges) > 0 {
		and["port_range"] = m.portRanges
	}
	if len(m.networks) > 0 {
		and["network"] = m.networks
	}
	if len(m.sourceCIDRs) > 0 {
		and["source_ip_cidr"] = m.sourceCIDRs
	}
	if len(m.sourcePorts) > 0 {
		and["source_port"] = m.sourcePorts
	}
	if len(m.sourcePortRanges) > 0 {
		and["source_port_range"] = m.sourcePortRanges
	}

	// IP-only matches need no DNS server; route them direct directly.
	if len(m.domains) == 0 && len(m.suffixes) == 0 && len(m.ruleSets) == 0 {
		if len(m.cidrs) > 0 {
			return []M{withAndFields(M{"ip_cidr": copyStrings(m.cidrs), "outbound": "direct"}, and)}
		}
		// Defensive guard: validation rejects destination-less DNS rules, so
		// this path should not be reachable from accepted config. Keep the
		// rule out of the config and make the cause visible if a caller
		// bypasses validation.
		nlog.Core().Warn("dns unlock: dropping rule without destination match; source, port and network constraints alone cannot be expressed in DNS rules")
		return nil
	}

	tag := c.addServer(target)
	var compiled []M
	add := func(key string, values []string) {
		if len(values) == 0 {
			return
		}
		c.dnsRules = append(c.dnsRules, withAndFields(M{key: copyStrings(values), "server": tag}, and))
		// sing-box matches route rules forward-only: the front SSRF blocks
		// ran before this domain was resolved, so the resolved address must
		// be re-checked here (resolve -> SSRF block -> direct). Without this,
		// a malicious/hijacked unlock DNS answering with a private IP would
		// bypass SSRF protection and egress direct (DNS rebinding).
		compiled = append(compiled,
			withAndFields(M{key: copyStrings(values), "action": "resolve", "server": tag}, and),
			M{"outbound": "block", "ip_cidr": copyStrings(ssrfPrivateIPv4CIDRs)},
			M{"outbound": "block", "ip_cidr": copyStrings(ssrfPrivateIPv6CIDRs)},
			withAndFields(M{key: copyStrings(values), "outbound": "direct"}, and),
		)
	}
	add("domain", m.domains)
	add("domain_suffix", m.suffixes)
	add("rule_set", m.ruleSets)
	if len(m.cidrs) > 0 {
		compiled = append(compiled, withAndFields(M{"ip_cidr": copyStrings(m.cidrs), "outbound": "direct"}, and))
	}
	return compiled
}

// compileCustomRouteRuleDNSUnlock compiles the structured (model.RouteMatch)
// dns action with cross-field AND semantics. Each destination field is
// classified separately so its plain/rule_set branches stay OR alternatives
// within that field while domains, domain_suffixes and ip_cidrs are combined
// by AND. The IP field is only applied to the post-resolve direct rule, so a
// domain resolves through the unlock server first and then egresses direct
// only when the resolved address also matches the configured ip_cidrs.
func compileCustomRouteRuleDNSUnlock(rule model.CustomRouteRule, target dnsUnlockTarget, c *dnsUnlockCollector) []M {
	andFields := structuredRouteAndFields(rule.Match)

	domainMatch := classifyDNSMatch(rule.Match.Domains, false, c)
	suffixMatch := classifyDNSMatch(rule.Match.DomainSuffixes, true, c)
	cidrMatch := classifyDNSMatch(rule.Match.IPCIDRs, true, c)

	domainBranches := routeBranchesFromParts("domain", domainMatch.domains, domainMatch.ruleSets)
	suffixBranches := routeBranchesFromParts("domain_suffix", suffixMatch.suffixes, suffixMatch.ruleSets)
	ipBranches := routeBranchesFromParts("ip_cidr", cidrMatch.cidrs, cidrMatch.ruleSets)
	domainCombos := cartesianBranches([][]M{domainBranches, suffixBranches})

	// IP-only destination: no unlock DNS server or resolve chain is needed;
	// each ip branch becomes a direct rule with the AND constraints attached.
	if len(domainCombos) == 0 {
		if len(ipBranches) == 0 {
			nlog.Core().Warn("dns unlock: dropping rule without destination match; source, port and network constraints alone cannot be expressed in DNS rules")
			return nil
		}
		compiled := make([]M, 0, len(ipBranches))
		for _, ipBranch := range ipBranches {
			entry, _ := buildMatchRule([]M{ipBranch}, andFields)
			entry["outbound"] = "direct"
			compiled = append(compiled, entry)
		}
		return compiled
	}

	tag := c.addServer(target)
	var compiled []M
	for _, combo := range domainCombos {
		dnsRule, _ := buildMatchRule(combo, andFields)
		dnsRule["server"] = tag
		c.dnsRules = append(c.dnsRules, dnsRule)

		resolve, _ := buildMatchRule(combo, andFields)
		resolve["action"] = "resolve"
		resolve["server"] = tag
		compiled = append(compiled,
			resolve,
			// sing-box matches route rules forward-only: the front SSRF blocks
			// ran before this domain was resolved, so the resolved address must
			// be re-checked here (resolve -> SSRF block -> direct).
			M{"outbound": "block", "ip_cidr": copyStrings(ssrfPrivateIPv4CIDRs)},
			M{"outbound": "block", "ip_cidr": copyStrings(ssrfPrivateIPv6CIDRs)},
		)

		if len(ipBranches) == 0 {
			direct, _ := buildMatchRule(combo, andFields)
			direct["outbound"] = "direct"
			compiled = append(compiled, direct)
			continue
		}
		for _, ipBranch := range ipBranches {
			branches := make([]M, 0, len(combo)+1)
			branches = append(branches, combo...)
			branches = append(branches, ipBranch)
			direct, _ := buildMatchRule(branches, andFields)
			direct["outbound"] = "direct"
			compiled = append(compiled, direct)
		}
	}
	return compiled
}

// withAndFields copies the cross-field AND matchers onto one rule.
func withAndFields(rule M, and M) M {
	for k, v := range and {
		rule[k] = v
	}
	return rule
}

// applyDNSUnlock writes the generated dns section and route.default_domain_resolver.
// When the user supplied a custom dns section it is never replaced; the
// generated unlock servers/rules are merged into it instead so route actions
// that reference dns-unlock-* tags keep working.
func applyDNSUnlock(cfg M, c *dnsUnlockCollector) {
	if c.empty() {
		return
	}
	customDNS := false
	if v, exists := cfg["dns"]; exists && v != nil {
		dns, ok := v.(M)
		if !ok {
			// A non-object custom dns section is invalid; leave it untouched
			// so sing-box reports the configuration error instead of us
			// masking it.
			nlog.Core().Warn("dns unlock: custom dns is not an object, skipping unlock merge")
			return
		}
		mergeDNSUnlock(dns, c)
		customDNS = true
	} else {
		servers := []M{{"type": "local", "tag": dnsDefaultTag}}
		for _, key := range c.serverKeys {
			servers = append(servers, c.servers[key])
		}
		cfg["dns"] = M{
			"servers": servers,
			"rules":   c.dnsRules,
			"final":   dnsDefaultTag,
		}
	}
	// A custom dns.final already selects the default resolver; do not override
	// it with the generated dns-default server.
	if !customDNS {
		if route, ok := cfg["route"].(M); ok {
			if _, exists := route["default_domain_resolver"]; !exists {
				route["default_domain_resolver"] = M{"server": dnsDefaultTag}
			}
		}
	}
}

// mergeDNSUnlock merges auto-generated unlock servers and dns.rules into a
// custom dns object. Existing tags are preserved (custom definitions win), the
// shared dns-default resolver is added only when missing, and the custom final
// resolver is never overridden.
func mergeDNSUnlock(dns M, c *dnsUnlockCollector) {
	servers, serversOK := mergeDNSList(dns["servers"])
	if !serversOK {
		nlog.Core().Warn("dns unlock: custom dns.servers has an unsupported shape, skipping unlock server merge")
	} else {
		declared := make(map[string]bool, len(servers))
		for _, srv := range servers {
			if tag, _ := srv["tag"].(string); tag != "" {
				declared[tag] = true
			}
		}
		if !declared[dnsDefaultTag] {
			servers = append(servers, M{"type": "local", "tag": dnsDefaultTag})
			declared[dnsDefaultTag] = true
		}
		for _, key := range c.serverKeys {
			srv := c.servers[key]
			tag, _ := srv["tag"].(string)
			if tag == "" || declared[tag] {
				continue
			}
			servers = append(servers, srv)
			declared[tag] = true
		}
		dns["servers"] = servers
	}

	if len(c.dnsRules) > 0 {
		rules, ok := mergeDNSList(dns["rules"])
		if !ok {
			// Keep the original rules untouched rather than corrupting them.
			nlog.Core().Warn("dns unlock: custom dns.rules has an unsupported shape, skipping unlock rule merge")
		} else {
			dns["rules"] = append(rules, c.dnsRules...)
		}
	}
	if _, exists := dns["final"]; !exists {
		dns["final"] = dnsDefaultTag
	}
}

// mergeDNSList normalises a dns.servers / dns.rules value into []M. The second
// return value is false when the value exists but is not a list of objects.
func mergeDNSList(v any) ([]M, bool) {
	switch list := v.(type) {
	case nil:
		return nil, true
	case []M:
		return append([]M(nil), list...), true
	case []any:
		out := make([]M, 0, len(list))
		for _, item := range list {
			m, ok := item.(map[string]any)
			if !ok {
				return nil, false
			}
			out = append(out, m)
		}
		return out, true
	default:
		return nil, false
	}
}

// ensureRemoteListRuleSets injects local source rule_set definitions for every
// remote plain-text list referenced by the plan. It runs after mergeCustomSingboxConfig
// so rule_sets already declared via custom_config are neither overridden nor
// duplicated. The on-disk files are managed by RemoteListManager and hot-reloaded
// by sing-box's native fswatch (type local, format source).
func ensureRemoteListRuleSets(cfg M, c *dnsUnlockCollector) {
	if len(c.listURLs) == 0 {
		return
	}
	route, ok := cfg["route"].(M)
	if !ok {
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
	for _, url := range c.listURLs {
		tag := c.lists[url]
		if declared[tag] {
			continue
		}
		ruleSets = append(ruleSets, M{
			"tag":    tag,
			"type":   "local",
			"format": "source",
			"path":   c.remoteListPath(url),
		})
		declared[tag] = true
	}
	route["rule_set"] = ruleSets
}

// warnInvalidDNSUnlock logs and reports an invalid unlock address so the rule
// can be skipped without taking down the whole node.
func warnInvalidDNSUnlock(scope, value string) {
	nlog.Core().Warn("dns unlock: invalid action_value DNS address, skipping rule", "scope", scope, "value", value)
}
