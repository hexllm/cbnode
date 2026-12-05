package singbox

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/option"
	singJSON "github.com/sagernet/sing/common/json"

	"github.com/hexllm/cbnode/internal/config"
	"github.com/hexllm/cbnode/internal/kernel"
	"github.com/hexllm/cbnode/internal/panel"
)

func TestParseDNSUnlockValue(t *testing.T) {
	tests := []struct {
		in   string
		host string
		port uint16
		path string
		doh  bool
		ok   bool
	}{
		{"1.2.3.4", "1.2.3.4", 53, "", false, true},
		{"1.2.3.4:53", "1.2.3.4", 53, "", false, true},
		{"1.2.3.4:5353", "1.2.3.4", 5353, "", false, true},
		{"[2001:db8::1]:53", "2001:db8::1", 53, "", false, true},
		{"[2001:db8::1]:5353", "2001:db8::1", 5353, "", false, true},
		{"2001:db8::1", "2001:db8::1", 53, "", false, true},
		{"  8.8.8.8  ", "8.8.8.8", 53, "", false, true},
		{"", "", 0, "", false, false},
		{"   ", "", 0, "", false, false},
		{"not-an-ip", "", 0, "", false, false},
		{"my-dns", "", 0, "", false, false},
		{"1.2.3.4:abc", "", 0, "", false, false},
		{"1.2.3.4:0", "", 0, "", false, false},
		{"1.2.3.4:70000", "", 0, "", false, false},
		{"999.1.1.1", "", 0, "", false, false},
		// DoH URLs: default port 443 and default path /dns-query.
		{"https://dns.example.com/dns-query", "dns.example.com", 443, "/dns-query", true, true},
		{"https://dns.example.com", "dns.example.com", 443, "/dns-query", true, true},
		{"https://dns.example.com/", "dns.example.com", 443, "/dns-query", true, true},
		{"https://dns.example.com:8443/custom-query", "dns.example.com", 8443, "/custom-query", true, true},
		{"https://1.1.1.1/dns-query", "1.1.1.1", 443, "/dns-query", true, true},
		{"https://[2001:db8::1]:443/dns-query", "2001:db8::1", 443, "/dns-query", true, true},
		{"  https://dns.example.com/dns-query  ", "dns.example.com", 443, "/dns-query", true, true},
		// Invalid DoH URLs are skipped (ok=false), never crash the node.
		{"http://dns.example.com/dns-query", "", 0, "", false, false},
		{"https://", "", 0, "", false, false},
		{"https:///dns-query", "", 0, "", false, false},
		{"https://dns.example.com:0/dns-query", "", 0, "", false, false},
		{"https://dns.example.com:70000/dns-query", "", 0, "", false, false},
		{"https://dns.example.com:abc/dns-query", "", 0, "", false, false},
		{"https://bad host/dns-query", "", 0, "", false, false},
		{"https://bad_host/dns-query", "", 0, "", false, false},
		{"https://user:pass@dns.example.com/dns-query", "", 0, "", false, false},
		{"https://dns.example.com/dns-query?x=1", "", 0, "", false, false},
		{"https://dns.example.com/dns-query#frag", "", 0, "", false, false},
	}
	for _, tc := range tests {
		target, ok := parseDNSUnlockValue(tc.in)
		if ok != tc.ok || target.host != tc.host || target.port != tc.port || target.path != tc.path || target.doh != tc.doh {
			t.Errorf("parseDNSUnlockValue(%q) = (%q,%d,%q,%v,%v), want (%q,%d,%q,%v,%v)",
				tc.in, target.host, target.port, target.path, target.doh, ok, tc.host, tc.port, tc.path, tc.doh, tc.ok)
		}
	}
}

func TestDNSUnlockTag(t *testing.T) {
	if got := dnsUnlockTag("1.2.3.4", 53); got != "dns-unlock-1-2-3-4-53" {
		t.Errorf("ipv4 tag = %q", got)
	}
	if got := dnsUnlockTag("2001:db8::1", 5353); got != "dns-unlock-2001-db8--1-5353" {
		t.Errorf("ipv6 tag = %q", got)
	}
}

// compileDNSUnlockMatch keeps returning nil for a destination-less match as a
// defensive guard (validation rejects such rules first), while a real domain
// destination still expands to resolve -> SSRF block -> direct.
func TestCompileDNSUnlockMatchRequiresDestination(t *testing.T) {
	target := dnsUnlockTarget{host: "1.2.3.4", port: 53}

	t.Run("ports and source only returns nil", func(t *testing.T) {
		c := newDNSUnlockCollector("")
		got := compileDNSUnlockMatch(dnsMatch{
			ports:       []int{53},
			portRanges:  []string{"1024:65535"},
			networks:    []string{"udp"},
			sourceCIDRs: []string{"192.0.2.0/24"},
			sourcePorts: []int{5353},
		}, target, c)
		if got != nil {
			t.Fatalf("expected nil for destination-less match, got %#v", got)
		}
		if len(c.dnsRules) != 0 {
			t.Fatalf("destination-less match must not emit dns rules: %#v", c.dnsRules)
		}
		if !c.empty() {
			t.Fatalf("destination-less match must not register an unlock server: %v", c.serverKeys)
		}
	})

	t.Run("domain emits resolve block direct chain", func(t *testing.T) {
		c := newDNSUnlockCollector("")
		rules := compileDNSUnlockMatch(dnsMatch{domains: []string{"example.com"}}, target, c)
		if len(rules) != 4 {
			t.Fatalf("domain match: got %d rules, want resolve+2 blocks+direct: %#v", len(rules), rules)
		}
		if rules[0]["action"] != "resolve" {
			t.Fatalf("rule[0] is not resolve: %#v", rules[0])
		}
		if rules[0]["server"] != "dns-unlock-1-2-3-4-53" {
			t.Fatalf("resolve does not target unlock server: %#v", rules[0])
		}
		if domains, _ := rules[0]["domain"].([]string); len(domains) != 1 || domains[0] != "example.com" {
			t.Fatalf("resolve lost domain match: %#v", rules[0])
		}
		for i := 1; i <= 2; i++ {
			if rules[i]["outbound"] != "block" {
				t.Fatalf("rule[%d] is not an SSRF block: %#v", i, rules[i])
			}
			if cidrs, _ := rules[i]["ip_cidr"].([]string); len(cidrs) == 0 {
				t.Fatalf("rule[%d] SSRF block has no cidrs: %#v", i, rules[i])
			}
		}
		if rules[3]["outbound"] != "direct" {
			t.Fatalf("rule[3] is not direct: %#v", rules[3])
		}
		if domains, _ := rules[3]["domain"].([]string); len(domains) != 1 || domains[0] != "example.com" {
			t.Fatalf("direct lost domain match: %#v", rules[3])
		}
		if len(c.dnsRules) != 1 {
			t.Fatalf("domain match: got %d dns rules, want 1: %#v", len(c.dnsRules), c.dnsRules)
		}
		if c.dnsRules[0]["server"] != "dns-unlock-1-2-3-4-53" {
			t.Fatalf("dns.rules does not target unlock server: %#v", c.dnsRules[0])
		}
	})

	t.Run("cross field constraints stay ANDed", func(t *testing.T) {
		c := newDNSUnlockCollector("")
		rules := compileDNSUnlockMatch(dnsMatch{
			suffixes:    []string{"example.com"},
			ports:       []int{443},
			networks:    []string{"tcp"},
			sourceCIDRs: []string{"192.0.2.0/24"},
			sourcePorts: []int{5353},
		}, target, c)
		if len(rules) != 4 {
			t.Fatalf("suffix match: got %d rules, want 4: %#v", len(rules), rules)
		}
		for _, i := range []int{0, 3} {
			if ports, _ := rules[i]["port"].([]int); len(ports) != 1 || ports[0] != 443 {
				t.Fatalf("rule[%d] lost AND port: %#v", i, rules[i])
			}
			if networks, _ := rules[i]["network"].([]string); len(networks) != 1 || networks[0] != "tcp" {
				t.Fatalf("rule[%d] lost AND network: %#v", i, rules[i])
			}
			if cidrs, _ := rules[i]["source_ip_cidr"].([]string); len(cidrs) != 1 || cidrs[0] != "192.0.2.0/24" {
				t.Fatalf("rule[%d] lost AND source cidr: %#v", i, rules[i])
			}
			if ports, _ := rules[i]["source_port"].([]int); len(ports) != 1 || ports[0] != 5353 {
				t.Fatalf("rule[%d] lost AND source port: %#v", i, rules[i])
			}
		}
		if len(c.dnsRules) != 1 {
			t.Fatalf("suffix match: got %d dns rules, want 1", len(c.dnsRules))
		}
		if ports, _ := c.dnsRules[0]["port"].([]int); len(ports) != 1 || ports[0] != 443 {
			t.Fatalf("dns rule lost AND port: %#v", c.dnsRules[0])
		}
	})

	t.Run("ip cidr only stays direct", func(t *testing.T) {
		c := newDNSUnlockCollector("")
		rules := compileDNSUnlockMatch(dnsMatch{cidrs: []string{"203.0.113.0/24"}}, target, c)
		if len(rules) != 1 {
			t.Fatalf("cidr-only match: got %d rules, want 1: %#v", len(rules), rules)
		}
		if rules[0]["outbound"] != "direct" {
			t.Fatalf("cidr-only match is not direct: %#v", rules[0])
		}
		if len(c.dnsRules) != 0 || !c.empty() {
			t.Fatalf("cidr-only match must not register DNS: rules=%#v servers=%v", c.dnsRules, c.serverKeys)
		}
	})
}

// unmarshalOptions validates that a generated config deserializes against the
// real sing-box v1.14 option.Options (registry-backed extended unmarshal).
func unmarshalOptions(t *testing.T, cfg M) option.Options {
	t.Helper()
	data, err := json.Marshal(cfg)
	if err != nil {
		t.Fatalf("marshal config: %v", err)
	}
	ctx := include.Context(t.Context())
	opts, err := singJSON.UnmarshalExtendedContext[option.Options](ctx, data)
	if err != nil {
		t.Fatalf("sing-box option.Options rejected generated config: %v\nconfig: %s", err, data)
	}
	return opts
}

func TestBuildConfig_DNSUnlockMixed(t *testing.T) {
	dir := t.TempDir()
	listURL := "https://lists.example.com/stream.text.list"
	nc := &panel.NodeConfig{
		Protocol:   "shadowsocks",
		ServerPort: 111,
		Cipher:     "aes-128-gcm",
		Routes: []panel.RouteRule{
			{ID: 1, Match: []string{"netflix.com", "*.netflix.com", "geosite:netflix", listURL}, Action: "dns", ActionValue: "1.2.3.4"},
			{ID: 2, Match: []string{"hulu.com", "geosite:hulu"}, Action: "dns", ActionValue: "5.6.7.8:5353"},
		},
	}
	cfg := buildConfig(config.KernelConfig{LogLevel: "info", ConfigDir: dir}, testNodeSpec(nc), testUsers, kernel.TLSCert{})

	// DNS servers: local default + two distinct unlock UDP servers.
	dns := cfg["dns"].(M)
	assertMapValue(t, dns, "final", "dns-default")
	servers := dns["servers"].([]M)
	if len(servers) != 3 {
		t.Fatalf("dns servers: got %d, want 3", len(servers))
	}
	assertMapValue(t, servers[0], "type", "local")
	assertMapValue(t, servers[1], "type", "udp")
	assertMapValue(t, servers[1], "tag", "dns-unlock-1-2-3-4-53")
	assertMapValue(t, servers[1], "server", "1.2.3.4")
	assertMapValue(t, servers[1], "server_port", 53)
	assertMapValue(t, servers[2], "tag", "dns-unlock-5-6-7-8-5353")
	assertMapValue(t, servers[2], "server_port", 5353)

	// DNS rules: domain_suffix (dedup *.netflix.com -> netflix.com) + rule_set per IP.
	dnsRules := dns["rules"].([]M)
	if len(dnsRules) != 4 {
		t.Fatalf("dns rules: got %d, want 4", len(dnsRules))
	}
	assertMapValue(t, dnsRules[0], "domain_suffix", []string{"netflix.com", "netflix.com"})
	assertMapValue(t, dnsRules[0], "server", "dns-unlock-1-2-3-4-53")
	assertMapValue(t, dnsRules[1], "server", "dns-unlock-1-2-3-4-53")
	rs1 := dnsRules[1]["rule_set"].([]string)
	if len(rs1) != 2 || rs1[0] != "geosite-netflix" || rs1[1] != remoteListTag(listURL) {
		t.Fatalf("dns rule[1] rule_set = %v", rs1)
	}
	assertMapValue(t, dnsRules[2], "domain_suffix", []string{"hulu.com"})
	assertMapValue(t, dnsRules[2], "server", "dns-unlock-5-6-7-8-5353")
	assertMapValue(t, dnsRules[3], "rule_set", []string{"geosite-hulu"})

	// Route: default_domain_resolver + resolve/direct pairs + rule_set definitions.
	route := cfg["route"].(M)
	assertMapValue(t, route["default_domain_resolver"].(M), "server", "dns-default")
	// Every resolve must be followed by private IPv4/IPv6 SSRF blocks before
	// direct (DNS rebinding protection for panel unlock routes).
	assertSSRFBlocksBetweenResolveAndDirect(t, route["rules"].([]M))
	// The resolve action must name the same unlock server dns.rules selects
	// instead of relying on implicit selection through dns.rules.
	assertResolveServerBindings(t, dnsRules, route["rules"].([]M))

	var ruleSets []M
	for _, rs := range route["rule_set"].([]M) {
		ruleSets = append(ruleSets, rs)
	}
	byTag := make(map[string]M)
	for _, rs := range ruleSets {
		byTag[rs["tag"].(string)] = rs
	}
	// geosite remote .srs
	assertMapValue(t, byTag["geosite-netflix"], "type", "remote")
	assertMapValue(t, byTag["geosite-netflix"], "format", "binary")
	// remote plain-text list -> local source rule_set
	listRS := byTag[remoteListTag(listURL)]
	assertMapValue(t, listRS, "type", "local")
	assertMapValue(t, listRS, "format", "source")
	assertMapValue(t, listRS, "path", filepath.Join(dir, "rulesets", remoteListHash(listURL)+".json"))

	// No dns-out outbound anywhere.
	for _, ob := range cfg["outbounds"].([]M) {
		if ob["tag"] == "dns-out" {
			t.Fatalf("unexpected dns-out outbound: %v", ob)
		}
	}

	// The whole config must be accepted by sing-box option.Options.
	unmarshalOptions(t, cfg)
}

// Panel route match entries pasted from sample lists often carry full-line
// "#" section headers. They must never reach sing-box as domain entries, and
// a comment containing "/" must not be classified as ip_cidr (which would
// fail sing-box config parsing and keep the kernel from starting).
func TestBuildConfig_PanelRouteIgnoresCommentLines(t *testing.T) {
	nc := &panel.NodeConfig{
		Protocol:   "shadowsocks",
		ServerPort: 111,
		Cipher:     "aes-128-gcm",
		Routes: []panel.RouteRule{
			{ID: 1, Match: []string{
				"# ----------- > Global Platform",
				"# > DAZN",
				"# 通用 / 流媒体",
				"dazn.com",
				"*.dazn.com",
			}, Action: "dns", ActionValue: "154.83.83.83"},
			{ID: 2, Match: []string{"# > Ads", "ads.example.com"}, Action: "block"},
		},
	}
	dir := t.TempDir()
	cfg := buildConfig(config.KernelConfig{LogLevel: "info", ConfigDir: dir}, testNodeSpec(nc), testUsers, kernel.TLSCert{})

	data, err := json.Marshal(cfg)
	if err != nil {
		t.Fatalf("marshal config: %v", err)
	}
	if strings.Contains(string(data), "#") {
		t.Fatalf("comment line leaked into compiled config: %s", data)
	}

	dnsRules := cfg["dns"].(M)["rules"].([]M)
	if len(dnsRules) != 1 {
		t.Fatalf("dns rules: got %#v, want one domain_suffix rule", dnsRules)
	}
	assertMapValue(t, dnsRules[0], "domain_suffix", []string{"dazn.com", "dazn.com"})

	foundBlock := false
	for _, rule := range cfg["route"].(M)["rules"].([]M) {
		suffixes, _ := rule["domain_suffix"].([]string)
		if rule["outbound"] == "block" && len(suffixes) == 1 && suffixes[0] == "ads.example.com" {
			foundBlock = true
		}
	}
	if !foundBlock {
		t.Fatalf("block route for ads.example.com missing: %#v", cfg["route"].(M)["rules"])
	}

	// Proves the surviving entries produce a config sing-box accepts.
	unmarshalOptions(t, cfg)
}

func TestBuildConfig_DNSUnlockIPv6(t *testing.T) {
	nc := &panel.NodeConfig{
		Protocol:   "shadowsocks",
		ServerPort: 111,
		Cipher:     "aes-128-gcm",
		Routes: []panel.RouteRule{
			{ID: 1, Match: []string{"example.com"}, Action: "dns", ActionValue: "[2001:db8::1]:5353"},
		},
	}
	cfg := buildConfig(config.KernelConfig{LogLevel: "info"}, testNodeSpec(nc), testUsers, kernel.TLSCert{})
	servers := cfg["dns"].(M)["servers"].([]M)
	assertMapValue(t, servers[1], "server", "2001:db8::1")
	assertMapValue(t, servers[1], "server_port", 5353)
	assertMapValue(t, servers[1], "tag", "dns-unlock-2001-db8--1-5353")
	unmarshalOptions(t, cfg)
}

func TestBuildConfig_DNSUnlockDedupServer(t *testing.T) {
	nc := &panel.NodeConfig{
		Protocol:   "shadowsocks",
		ServerPort: 111,
		Cipher:     "aes-128-gcm",
		Routes: []panel.RouteRule{
			{ID: 1, Match: []string{"a.com"}, Action: "dns", ActionValue: "1.2.3.4"},
			{ID: 2, Match: []string{"b.com"}, Action: "dns", ActionValue: "1.2.3.4:53"},
		},
	}
	cfg := buildConfig(config.KernelConfig{LogLevel: "info"}, testNodeSpec(nc), testUsers, kernel.TLSCert{})
	servers := cfg["dns"].(M)["servers"].([]M)
	if len(servers) != 2 {
		t.Fatalf("same IP:port must dedup to one unlock server, got %d", len(servers))
	}
	unmarshalOptions(t, cfg)
}

func TestBuildConfig_DNSUnlockMergesCustomDNS(t *testing.T) {
	dir := t.TempDir()
	customPath := filepath.Join(dir, "custom.json")
	customJSON := `{"dns":{"servers":[{"type":"udp","tag":"my-dns","server":"9.9.9.9"}],"final":"my-dns"}}`
	if err := os.WriteFile(customPath, []byte(customJSON), 0o600); err != nil {
		t.Fatalf("write custom: %v", err)
	}
	listURL := "https://lists.example.com/x.list"
	nc := &panel.NodeConfig{
		Protocol:   "shadowsocks",
		ServerPort: 111,
		Cipher:     "aes-128-gcm",
		Routes: []panel.RouteRule{
			{ID: 1, Match: []string{"netflix.com", listURL}, Action: "dns", ActionValue: "1.2.3.4"},
		},
	}
	cfg := buildConfig(config.KernelConfig{LogLevel: "info", ConfigDir: dir, CustomConfig: customPath}, testNodeSpec(nc), testUsers, kernel.TLSCert{})

	// Custom dns is preserved (final stays my-dns) but the generated unlock
	// servers/rules are merged in so route resolve actions can find them.
	dns := cfg["dns"].(M)
	assertMapValue(t, dns, "final", "my-dns")
	if _, ok := cfg["route"].(M)["default_domain_resolver"]; ok {
		t.Fatal("must not inject default_domain_resolver when custom dns is present")
	}
	unlockTag := dnsUnlockTag("1.2.3.4", 53)
	serverTags := make(map[string]bool)
	serverList, _ := dns["servers"].([]M)
	for _, srv := range serverList {
		tag, _ := srv["tag"].(string)
		serverTags[tag] = true
	}
	for _, want := range []string{"my-dns", dnsDefaultTag, unlockTag} {
		if !serverTags[want] {
			t.Errorf("custom dns missing merged server %q, got %v", want, serverTags)
		}
	}
	foundUnlockRule := false
	ruleList, _ := dns["rules"].([]M)
	for _, rule := range ruleList {
		if server, _ := rule["server"].(string); server == unlockTag {
			foundUnlockRule = true
		}
	}
	if !foundUnlockRule {
		t.Errorf("custom dns missing unlock rules for %q", unlockTag)
	}
	// Remote list rule_set is still injected and resolve/direct rules remain.
	byTag := make(map[string]M)
	for _, rs := range cfg["route"].(M)["rule_set"].([]M) {
		byTag[rs["tag"].(string)] = rs
	}
	if _, ok := byTag[remoteListTag(listURL)]; !ok {
		t.Fatal("remote list rule_set must still be injected under custom dns")
	}
	unmarshalOptions(t, cfg)
}

// box.New must accept the generated unlock config (full structural validation).
func TestBuildConfig_DNSUnlockBoxNew(t *testing.T) {
	dir := t.TempDir()
	nc := &panel.NodeConfig{
		Protocol:   "shadowsocks",
		ServerPort: 111,
		Cipher:     "aes-128-gcm",
		Routes: []panel.RouteRule{
			{ID: 1, Match: []string{"netflix.com"}, Action: "dns", ActionValue: "1.2.3.4"},
		},
	}
	cfg := buildConfig(config.KernelConfig{LogLevel: "info", ConfigDir: dir}, testNodeSpec(nc), testUsers, kernel.TLSCert{})
	opts := unmarshalOptions(t, cfg)
	ctx := include.Context(t.Context())
	instance, err := box.New(box.Options{Context: ctx, Options: opts})
	if err != nil {
		t.Fatalf("box.New rejected unlock config: %v", err)
	}
	instance.Close()
}

// dohUnlockServer returns the single https unlock server from a generated
// config (servers[0] is always the local dns-default).
func dohUnlockServer(t *testing.T, cfg M) M {
	t.Helper()
	servers := cfg["dns"].(M)["servers"].([]M)
	if len(servers) != 2 {
		t.Fatalf("dns servers: got %d, want 2 (local + one DoH)", len(servers))
	}
	assertMapValue(t, servers[1], "type", "https")
	return servers[1]
}

// TestBuildConfig_DNSUnlockDoHDomain: a domain-based DoH endpoint generates a
// sing-box v1.14 "https" server with domain_resolver=dns-default so resolving
// the DoH hostname itself cannot loop through dns.rules.
func TestBuildConfig_DNSUnlockDoHDomain(t *testing.T) {
	dir := t.TempDir()
	nc := &panel.NodeConfig{
		Protocol:   "shadowsocks",
		ServerPort: 111,
		Cipher:     "aes-128-gcm",
		Routes: []panel.RouteRule{
			{ID: 1, Match: []string{"netflix.com"}, Action: "dns", ActionValue: "https://dns.example.com/dns-query"},
		},
	}
	cfg := buildConfig(config.KernelConfig{LogLevel: "info", ConfigDir: dir}, testNodeSpec(nc), testUsers, kernel.TLSCert{})
	server := dohUnlockServer(t, cfg)
	assertMapValue(t, server, "server", "dns.example.com")
	assertMapValue(t, server, "server_port", 443)
	assertMapValue(t, server, "path", "/dns-query")
	assertMapValue(t, server, "domain_resolver", "dns-default")
	tag := server["tag"].(string)
	if !strings.HasPrefix(tag, "dns-unlock-") {
		t.Errorf("DoH tag = %q, want dns-unlock-<hash>", tag)
	}

	// dns.rules point at the DoH server; route keeps resolve/direct pairs.
	dnsRules := cfg["dns"].(M)["rules"].([]M)
	if len(dnsRules) != 1 {
		t.Fatalf("dns rules: got %d, want 1", len(dnsRules))
	}
	assertMapValue(t, dnsRules[0], "server", tag)
	unmarshalOptions(t, cfg)

	// box.New must accept the DoH config end to end.
	opts := unmarshalOptions(t, cfg)
	ctx := include.Context(t.Context())
	instance, err := box.New(box.Options{Context: ctx, Options: opts})
	if err != nil {
		t.Fatalf("box.New rejected DoH unlock config: %v", err)
	}
	instance.Close()
}

// TestBuildConfig_DNSUnlockDoHIP: an IP-literal DoH endpoint needs no
// domain_resolver (nothing to resolve).
func TestBuildConfig_DNSUnlockDoHIP(t *testing.T) {
	nc := &panel.NodeConfig{
		Protocol:   "shadowsocks",
		ServerPort: 111,
		Cipher:     "aes-128-gcm",
		Routes: []panel.RouteRule{
			{ID: 1, Match: []string{"netflix.com"}, Action: "dns", ActionValue: "https://1.1.1.1/dns-query"},
		},
	}
	cfg := buildConfig(config.KernelConfig{LogLevel: "info"}, testNodeSpec(nc), testUsers, kernel.TLSCert{})
	server := dohUnlockServer(t, cfg)
	assertMapValue(t, server, "server", "1.1.1.1")
	assertMapValue(t, server, "server_port", 443)
	assertMapValue(t, server, "path", "/dns-query")
	if _, ok := server["domain_resolver"]; ok {
		t.Errorf("IP-based DoH server must not carry domain_resolver: %v", server)
	}
	unmarshalOptions(t, cfg)
}

// TestBuildConfig_DNSUnlockDoHCustomPortPath: custom port and path are kept,
// and the default path applies when the URL has none.
func TestBuildConfig_DNSUnlockDoHCustomPortPath(t *testing.T) {
	nc := &panel.NodeConfig{
		Protocol:   "shadowsocks",
		ServerPort: 111,
		Cipher:     "aes-128-gcm",
		Routes: []panel.RouteRule{
			{ID: 1, Match: []string{"netflix.com"}, Action: "dns", ActionValue: "https://dns.example.com:8443/custom-query"},
			{ID: 2, Match: []string{"hulu.com"}, Action: "dns", ActionValue: "https://other.example.com"},
		},
	}
	cfg := buildConfig(config.KernelConfig{LogLevel: "info"}, testNodeSpec(nc), testUsers, kernel.TLSCert{})
	servers := cfg["dns"].(M)["servers"].([]M)
	if len(servers) != 3 {
		t.Fatalf("dns servers: got %d, want 3", len(servers))
	}
	assertMapValue(t, servers[1], "server", "dns.example.com")
	assertMapValue(t, servers[1], "server_port", 8443)
	assertMapValue(t, servers[1], "path", "/custom-query")
	assertMapValue(t, servers[2], "server", "other.example.com")
	assertMapValue(t, servers[2], "server_port", 443)
	assertMapValue(t, servers[2], "path", "/dns-query")
	unmarshalOptions(t, cfg)
}

// TestBuildConfig_DNSUnlockDoHWithRemoteList: a DoH unlock target combines
// with a remote plain-text domain list match entry.
func TestBuildConfig_DNSUnlockDoHWithRemoteList(t *testing.T) {
	dir := t.TempDir()
	listURL := "https://lists.example.com/stream.text.list"
	nc := &panel.NodeConfig{
		Protocol:   "shadowsocks",
		ServerPort: 111,
		Cipher:     "aes-128-gcm",
		Routes: []panel.RouteRule{
			{ID: 1, Match: []string{"netflix.com", listURL}, Action: "dns", ActionValue: "https://dns.example.com/dns-query"},
		},
	}
	cfg := buildConfig(config.KernelConfig{LogLevel: "info", ConfigDir: dir}, testNodeSpec(nc), testUsers, kernel.TLSCert{})
	server := dohUnlockServer(t, cfg)
	tag := server["tag"].(string)

	dnsRules := cfg["dns"].(M)["rules"].([]M)
	if len(dnsRules) != 2 {
		t.Fatalf("dns rules: got %d, want 2 (domain_suffix + rule_set)", len(dnsRules))
	}
	assertMapValue(t, dnsRules[0], "server", tag)
	assertMapValue(t, dnsRules[1], "rule_set", []string{remoteListTag(listURL)})
	assertMapValue(t, dnsRules[1], "server", tag)

	byTag := make(map[string]M)
	for _, rs := range cfg["route"].(M)["rule_set"].([]M) {
		byTag[rs["tag"].(string)] = rs
	}
	listRS := byTag[remoteListTag(listURL)]
	assertMapValue(t, listRS, "type", "local")
	assertMapValue(t, listRS, "format", "source")
	assertMapValue(t, listRS, "path", filepath.Join(dir, "rulesets", remoteListHash(listURL)+".json"))
	unmarshalOptions(t, cfg)
}

// TestBuildConfig_DNSUnlockDoHDedup: the same DoH endpoint used by two rules
// dedups to one server; different paths stay distinct.
func TestBuildConfig_DNSUnlockDoHDedup(t *testing.T) {
	nc := &panel.NodeConfig{
		Protocol:   "shadowsocks",
		ServerPort: 111,
		Cipher:     "aes-128-gcm",
		Routes: []panel.RouteRule{
			{ID: 1, Match: []string{"a.com"}, Action: "dns", ActionValue: "https://dns.example.com/dns-query"},
			{ID: 2, Match: []string{"b.com"}, Action: "dns", ActionValue: "https://dns.example.com:443/dns-query"},
			{ID: 3, Match: []string{"c.com"}, Action: "dns", ActionValue: "https://dns.example.com/other-query"},
		},
	}
	cfg := buildConfig(config.KernelConfig{LogLevel: "info"}, testNodeSpec(nc), testUsers, kernel.TLSCert{})
	servers := cfg["dns"].(M)["servers"].([]M)
	if len(servers) != 3 {
		t.Fatalf("same DoH endpoint must dedup, different path must not: got %d servers, want 3", len(servers))
	}
	unmarshalOptions(t, cfg)
}

// TestBuildConfig_DNSUnlockInvalidDoHSkipped: invalid DoH URLs skip the rule
// with a warning; the rest of the node config stays valid.
func TestBuildConfig_DNSUnlockInvalidDoHSkipped(t *testing.T) {
	for _, bad := range []string{
		"http://dns.example.com/dns-query",
		"https://",
		"https://dns.example.com:0/dns-query",
		"https://dns.example.com:99999/dns-query",
		"https://bad_host/dns-query",
	} {
		nc := &panel.NodeConfig{
			Protocol:   "shadowsocks",
			ServerPort: 111,
			Cipher:     "aes-128-gcm",
			Routes: []panel.RouteRule{
				{ID: 1, Match: []string{"netflix.com"}, Action: "dns", ActionValue: bad},
			},
		}
		cfg := buildConfig(config.KernelConfig{LogLevel: "info"}, testNodeSpec(nc), testUsers, kernel.TLSCert{})
		if _, ok := cfg["dns"]; ok {
			t.Errorf("invalid DoH target %q must skip the dns rule entirely, got dns section: %v", bad, cfg["dns"])
		}
		unmarshalOptions(t, cfg)
	}
}

// assertResolveServerBindings verifies every route action=="resolve" rule
// explicitly names one of the unlock DNS servers selected by dns.rules.
func assertResolveServerBindings(t *testing.T, dnsRules, routeRules []M) {
	t.Helper()
	unlockServers := make(map[string]bool, len(dnsRules))
	for _, rule := range dnsRules {
		if tag, ok := rule["server"].(string); ok && tag != "" {
			unlockServers[tag] = true
		}
	}
	resolved := 0
	for i, rule := range routeRules {
		if rule["action"] != "resolve" {
			continue
		}
		tag, _ := rule["server"].(string)
		if tag == "" {
			t.Fatalf("resolve rule at %d missing explicit server tag: %#v", i, rule)
		}
		if !unlockServers[tag] {
			t.Fatalf("resolve rule at %d server %q is not an unlock dns.rules server", i, tag)
		}
		resolved++
	}
	if resolved == 0 {
		t.Fatal("expected at least one resolve rule")
	}
}

// TestBuildConfig_DNSUnlockDoHCustomRoute: structured custom_route_rules accept
// DoH targets too.
func TestBuildConfig_DNSUnlockDoHCustomRoute(t *testing.T) {
	nc := &panel.NodeConfig{
		Protocol:   "shadowsocks",
		ServerPort: 111,
		Cipher:     "aes-128-gcm",
		CustomRouteRules: []panel.CustomRouteRule{
			{
				Name:   "doh-unlock",
				Match:  panel.RouteMatch{DomainSuffixes: []string{"netflix.com"}},
				Action: panel.RouteAction{Type: "dns", Target: "https://dns.example.com:8443/dns-query"},
			},
		},
	}
	cfg := buildConfig(config.KernelConfig{LogLevel: "info"}, testNodeSpec(nc), testUsers, kernel.TLSCert{})
	server := dohUnlockServer(t, cfg)
	assertMapValue(t, server, "server", "dns.example.com")
	assertMapValue(t, server, "server_port", 8443)
	assertMapValue(t, server, "domain_resolver", "dns-default")
	unmarshalOptions(t, cfg)
}

// P2-14: remote lists are production HTTPS-only.
func TestIsRemoteListURLHTTPSOnly(t *testing.T) {
	for _, tc := range []struct {
		url  string
		want bool
	}{
		{"https://example.com/list.txt", true},
		{"HTTPS://example.com/list.txt", true},
		{"  https://example.com/list.txt  ", true},
		{"http://example.com/list.txt", false},
		{"ftp://example.com/list.txt", false},
		{"example.com", false},
	} {
		if got := isRemoteListURL(tc.url); got != tc.want {
			t.Errorf("isRemoteListURL(%q) = %v, want %v", tc.url, got, tc.want)
		}
	}
}

// P2-14: a single node may reference at most maxRemoteListURLs distinct lists;
// duplicates do not consume additional slots.
func TestAddRemoteListCapsAndDeduplicates(t *testing.T) {
	c := newDNSUnlockCollector(t.TempDir())
	first := c.addRemoteList("https://example.com/list-0.txt")
	if first == "" {
		t.Fatal("first remote list must be accepted")
	}
	if again := c.addRemoteList("https://example.com/list-0.txt"); again != first {
		t.Fatalf("duplicate URL tag = %q, want %q", again, first)
	}
	if len(c.listURLs) != 1 {
		t.Fatalf("duplicate URL appended, listURLs = %d", len(c.listURLs))
	}
	for i := 1; i < maxRemoteListURLs+8; i++ {
		c.addRemoteList(fmt.Sprintf("https://example.com/list-%d.txt", i))
	}
	if len(c.listURLs) != maxRemoteListURLs {
		t.Fatalf("listURLs = %d, want capped at %d", len(c.listURLs), maxRemoteListURLs)
	}
	if tag := c.addRemoteList("https://example.com/overflow.txt"); tag != "" {
		t.Fatalf("URL over the cap must be ignored, got tag %q", tag)
	}
}
