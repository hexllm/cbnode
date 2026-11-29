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
)

// dnsMatch is the classified matcher set of a single action=="dns" rule.
// domains are exact matches, suffixes are domain_suffix matches, cidrs are
// ip_cidr matches and ruleSets carries geosite-* / remote-list-* tags.
type dnsMatch struct {
	domains  []string
	suffixes []string
	cidrs    []string
	ruleSets []string
}

func mergeDNSMatch(a, b dnsMatch) dnsMatch {
	a.domains = append(a.domains, b.domains...)
	a.suffixes = append(a.suffixes, b.suffixes...)
	a.cidrs = append(a.cidrs, b.cidrs...)
	a.ruleSets = append(a.ruleSets, b.ruleSets...)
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
// list URL (http:// or https:// prefix).
func isRemoteListURL(item string) bool {
	lower := strings.ToLower(item)
	return strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://")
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
	tag := remoteListTag(url)
	if _, ok := c.lists[url]; !ok {
		c.lists[url] = tag
		c.listURLs = append(c.listURLs, url)
	}
	return tag
}

// classifyDNSMatch partitions match entries into the dnsMatch buckets. Plain
// domains land in suffixes when asSuffix is true (panel route semantics) or in
// domains otherwise (structured custom route "domains" matcher). geoip:/geosite:
// entries become rule_set tags and http(s) URLs become remote-list rule_sets.
func classifyDNSMatch(items []string, asSuffix bool, c *dnsUnlockCollector) dnsMatch {
	var m dnsMatch
	for _, item := range items {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		if tag, isGeo := geoRuleSetTag(item); isGeo {
			if tag != "" {
				m.ruleSets = append(m.ruleSets, tag)
			}
			continue
		}
		if isRemoteListURL(item) {
			m.ruleSets = append(m.ruleSets, c.addRemoteList(item))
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
	// IP-only matches need no DNS server; route them direct directly.
	if len(m.domains) == 0 && len(m.suffixes) == 0 && len(m.ruleSets) == 0 {
		if len(m.cidrs) > 0 {
			return []M{{"ip_cidr": copyStrings(m.cidrs), "outbound": "direct"}}
		}
		return nil
	}

	tag := c.addServer(target)
	var compiled []M
	add := func(key string, values []string) {
		if len(values) == 0 {
			return
		}
		c.dnsRules = append(c.dnsRules, M{key: copyStrings(values), "server": tag})
		// sing-box matches route rules forward-only: the front SSRF blocks
		// ran before this domain was resolved, so the resolved address must
		// be re-checked here (resolve -> SSRF block -> direct). Without this,
		// a malicious/hijacked unlock DNS answering with a private IP would
		// bypass SSRF protection and egress direct (DNS rebinding).
		compiled = append(compiled,
			M{key: copyStrings(values), "action": "resolve", "server": tag},
			M{"outbound": "block", "ip_cidr": copyStrings(ssrfPrivateIPv4CIDRs)},
			M{"outbound": "block", "ip_cidr": copyStrings(ssrfPrivateIPv6CIDRs)},
			M{key: copyStrings(values), "outbound": "direct"},
		)
	}
	add("domain", m.domains)
	add("domain_suffix", m.suffixes)
	add("rule_set", m.ruleSets)
	if len(m.cidrs) > 0 {
		compiled = append(compiled, M{"ip_cidr": copyStrings(m.cidrs), "outbound": "direct"})
	}
	return compiled
}

// applyDNSUnlock writes the generated dns section and route.default_domain_resolver.
// It is only called when the user has not supplied a custom dns section.
func applyDNSUnlock(cfg M, c *dnsUnlockCollector) {
	if c.empty() {
		return
	}
	servers := []M{{"type": "local", "tag": dnsDefaultTag}}
	for _, key := range c.serverKeys {
		servers = append(servers, c.servers[key])
	}
	cfg["dns"] = M{
		"servers": servers,
		"rules":   c.dnsRules,
		"final":   dnsDefaultTag,
	}
	if route, ok := cfg["route"].(M); ok {
		if _, exists := route["default_domain_resolver"]; !exists {
			route["default_domain_resolver"] = M{"server": dnsDefaultTag}
		}
	}
}

// ensureRemoteListRuleSets injects local source rule_set definitions for every
// remote plain-text list referenced by the plan. It runs after mergeCustomSingbox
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
