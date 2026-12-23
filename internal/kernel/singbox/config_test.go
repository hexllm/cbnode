package singbox

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/hexllm/cbnode/internal/config"
	"github.com/hexllm/cbnode/internal/kernel"
	"github.com/hexllm/cbnode/internal/model"
	"github.com/hexllm/cbnode/internal/nlog"
	"github.com/hexllm/cbnode/internal/panel"
)

var testUsersPanel = []panel.User{
	{ID: 1, UUID: "aaaaaaaa-1111-2222-3333-444444444444", SpeedLimit: 0, DeviceLimit: 0},
	{ID: 2, UUID: "bbbbbbbb-5555-6666-7777-888888888888", SpeedLimit: 3, DeviceLimit: 2},
}

// --- Shadowsocks ---

var testUsers = model.UserSpecsFromPanel(testUsersPanel)

func buildRoutesTest(panelRoutes []model.RouteRule, customRules []model.CustomRouteRule, custom []map[string]any) M {
	return buildRoutesWithFinal(panelRoutes, customRules, custom, "", nil, newDNSUnlockCollector(""), false, false)
}

func testNodeSpec(nc *panel.NodeConfig) *model.NodeSpec { return model.NodeSpecFromPanel(nc) }

func testRouteRules(r []panel.RouteRule) []model.RouteRule {
	if r == nil {
		return nil
	}
	return model.NodeSpecFromPanel(&panel.NodeConfig{Routes: r}).Routes
}

// The SSRF block list must cover the unspecified address and broadcast/
// reserved ranges (0.0.0.0, 240/4, 255.255.255.255, ::, IPv4-mapped IPv6).
func TestSSRFPrivateCIDRsCoverUnspecified(t *testing.T) {
	for _, want := range []string{
		"0.0.0.0/8", "240.0.0.0/4", "255.255.255.255/32",
		"192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4",
	} {
		if !slices.Contains(ssrfPrivateIPv4CIDRs, want) {
			t.Errorf("ssrfPrivateIPv4CIDRs missing %q", want)
		}
	}
	for _, want := range []string{
		"::/128", "::ffff:0:0/96",
		"64:ff9b::/96", "2002::/16", "fec0::/10", "ff00::/8",
	} {
		if !slices.Contains(ssrfPrivateIPv6CIDRs, want) {
			t.Errorf("ssrfPrivateIPv6CIDRs missing %q", want)
		}
	}
}

// TestInboundListenIP guards the dual-stack contract: the panel default
// 0.0.0.0 (and empty) must become "::", while an explicit valid IP is honoured
// and invalid input falls back to "::".
func TestInboundListenIP(t *testing.T) {
	cases := map[string]string{
		"":            "::",
		"0.0.0.0":     "::",
		"::":          "::",
		"127.0.0.1":   "127.0.0.1",
		"192.0.2.10":  "192.0.2.10",
		"2001:db8::1": "2001:db8::1",
		" 10.0.0.1 ":  "10.0.0.1",
		"not-an-ip":   "::",
		"0.0.0.0:443": "::",
	}
	for in, want := range cases {
		if got := inboundListenIP(in); got != want {
			t.Errorf("inboundListenIP(%q) = %q, want %q", in, got, want)
		}
	}

	nc := &panel.NodeConfig{Protocol: "shadowsocks", ServerPort: 111, Cipher: "aes-128-gcm", ListenIP: "127.0.0.1"}
	inbound := buildInbound(testNodeSpec(nc), testUsers, kernel.TLSCert{})
	assertMapValue(t, inbound, "listen", "127.0.0.1")
}

func TestBuildInbound_Shadowsocks(t *testing.T) {
	nc := &panel.NodeConfig{
		Protocol:   "shadowsocks",
		ServerPort: 111,
		Cipher:     "aes-128-gcm",
	}
	inbound := buildInbound(testNodeSpec(nc), testUsers, kernel.TLSCert{})
	assertMapValue(t, inbound, "type", "shadowsocks")
	assertMapValue(t, inbound, "method", "aes-128-gcm")
	assertMapValue(t, inbound, "listen_port", 111)

	users := inbound["users"].([]M)
	if len(users) != 2 {
		t.Fatalf("users: got %d, want 2", len(users))
	}
	assertMapValue(t, users[0], "name", "aaaaaaaa-1111-2222-3333-444444444444")
	assertMapValue(t, users[0], "password", "aaaaaaaa-1111-2222-3333-444444444444")
}

// Shadowsocks inbounds must carry the panel multiplex block just like Trojan;
// sing-box's ShadowsocksInboundOptions supports it, so silently dropping it
// would make a configured mux/padding setup behave differently from the panel.
func TestBuildInbound_ShadowsocksMultiplex(t *testing.T) {
	nc := &panel.NodeConfig{
		Protocol:   "shadowsocks",
		ServerPort: 111,
		Cipher:     "aes-128-gcm",
		Multiplex:  &panel.MultiplexConfig{Enabled: true, Padding: true},
	}
	inbound := buildInbound(testNodeSpec(nc), testUsers, kernel.TLSCert{})
	mux, ok := inbound["multiplex"].(M)
	if !ok {
		t.Fatalf("multiplex = %#v, want a configured multiplex block", inbound["multiplex"])
	}
	assertMapValue(t, mux, "enabled", true)
	assertMapValue(t, mux, "padding", true)

	nc.Multiplex = &panel.MultiplexConfig{Enabled: false, Padding: true}
	inbound = buildInbound(testNodeSpec(nc), testUsers, kernel.TLSCert{})
	if _, exists := inbound["multiplex"]; exists {
		t.Fatalf("disabled multiplex must not be emitted, got %#v", inbound["multiplex"])
	}
}

func TestBuildInbound_Shadowsocks2022(t *testing.T) {
	nc := &panel.NodeConfig{
		Protocol:   "shadowsocks",
		ServerPort: 222,
		Cipher:     "2022-blake3-aes-128-gcm",
		ServerKey:  "base64serverkey==",
	}
	inbound := buildInbound(testNodeSpec(nc), testUsers, kernel.TLSCert{})
	assertMapValue(t, inbound, "method", "2022-blake3-aes-128-gcm")
	assertMapValue(t, inbound, "password", "base64serverkey==")
}

// --- Trojan transports ---

// Panel tls=1 with cert_mode none (no paths): inbound must be plain — TLS terminated at nginx/CDN.
func TestBuildInbound_Trojan_TLS_PanelOn_NoCertFiles(t *testing.T) {
	nc := &panel.NodeConfig{
		Protocol:   "trojan",
		ServerPort: 8888,
		Network:    "ws",
		TLS:        1,
		ServerName: "example.com",
	}
	inbound := buildInbound(testNodeSpec(nc), testUsers, kernel.TLSCert{})
	if _, exists := inbound["tls"]; exists {
		t.Fatal("expected no tls block when cert/key paths are empty (nginx offload)")
	}
}

func TestBuildInbound_Trojan_WithWebSocket(t *testing.T) {
	nc := &panel.NodeConfig{
		Protocol:   "trojan",
		ServerPort: 80,
		Network:    "ws",
		NetworkSettings: map[string]interface{}{
			"path": "/ws",
			"headers": map[string]interface{}{
				"Host": "example.com",
			},
		},
	}
	inbound := buildInbound(testNodeSpec(nc), testUsers, kernel.TLSCert{})
	transport := inbound["transport"].(M)
	assertMapValue(t, transport, "type", "ws")
	assertMapValue(t, transport, "path", "/ws")
}

func TestBuildInbound_Trojan_WithGRPC(t *testing.T) {
	nc := &panel.NodeConfig{
		Protocol:   "trojan",
		ServerPort: 443,
		Network:    "grpc",
		NetworkSettings: map[string]interface{}{
			"serviceName": "mygrpc",
		},
	}
	inbound := buildInbound(testNodeSpec(nc), testUsers, kernel.TLSCert{})
	transport := inbound["transport"].(M)
	assertMapValue(t, transport, "type", "grpc")
	assertMapValue(t, transport, "service_name", "mygrpc")
}

func TestBuildInbound_Trojan_WithGRPCSnakeCaseServiceName(t *testing.T) {
	nc := &panel.NodeConfig{
		Protocol:   "trojan",
		ServerPort: 443,
		Network:    "grpc",
		NetworkSettings: map[string]interface{}{
			"service_name": "mygrpc-snake",
		},
	}
	inbound := buildInbound(testNodeSpec(nc), testUsers, kernel.TLSCert{})
	transport := inbound["transport"].(M)
	assertMapValue(t, transport, "type", "grpc")
	assertMapValue(t, transport, "service_name", "mygrpc-snake")
}

func TestBuildInbound_Trojan_WithH2(t *testing.T) {
	nc := &panel.NodeConfig{
		Protocol:   "trojan",
		ServerPort: 443,
		Network:    "h2",
		NetworkSettings: map[string]interface{}{
			"path": "/h2path",
			"host": "example.com",
		},
	}
	inbound := buildInbound(testNodeSpec(nc), testUsers, kernel.TLSCert{})
	transport := inbound["transport"].(M)
	assertMapValue(t, transport, "type", "http")
	assertMapValue(t, transport, "path", "/h2path")
}

func TestBuildInbound_Trojan_WithHTTPUpgrade(t *testing.T) {
	nc := &panel.NodeConfig{
		Protocol:   "trojan",
		ServerPort: 443,
		Network:    "httpupgrade",
		NetworkSettings: map[string]interface{}{
			"path": "/upgrade",
			"host": "example.com",
		},
	}
	inbound := buildInbound(testNodeSpec(nc), testUsers, kernel.TLSCert{})
	transport := inbound["transport"].(M)
	assertMapValue(t, transport, "type", "httpupgrade")
	assertMapValue(t, transport, "path", "/upgrade")
	assertMapValue(t, transport, "host", "example.com")
}

// --- Trojan ---

func TestBuildInbound_Trojan_NoTLS(t *testing.T) {
	nc := &panel.NodeConfig{
		Protocol:   "trojan",
		ServerPort: 80,
		TLS:        0,
	}
	inbound := buildInbound(testNodeSpec(nc), testUsers, kernel.TLSCert{})
	// Without certificate paths there is no TLS layer; sing-box trojan needs certs.
	if _, exists := inbound["tls"]; exists {
		t.Fatal("expected no tls when cert paths are empty and tls=0")
	}
}

func TestBuildInbound_Trojan_WithTLS(t *testing.T) {
	nc := &panel.NodeConfig{
		Protocol:   "trojan",
		ServerPort: 443,
		TLS:        1,
		ServerName: "example.com",
	}
	inbound := buildInbound(testNodeSpec(nc), testUsers, kernel.TLSCert{CertPEM: []byte("CERT"), KeyPEM: []byte("KEY")})
	tls := inbound["tls"].(M)
	assertMapValue(t, tls, "enabled", true)
}

// --- AnyTLS ---

func TestBuildInbound_AnyTLS(t *testing.T) {
	nc := &panel.NodeConfig{
		Protocol:      "anytls",
		ServerPort:    443,
		PaddingScheme: "stop=8\n0=30-30",
	}
	inbound := buildInbound(testNodeSpec(nc), testUsers, kernel.TLSCert{CertPEM: []byte("CERT"), KeyPEM: []byte("KEY")})
	assertMapValue(t, inbound, "type", "anytls")
	assertMapValue(t, inbound, "padding_scheme", "stop=8\n0=30-30")

	users := inbound["users"].([]M)
	assertMapValue(t, users[0], "password", "aaaaaaaa-1111-2222-3333-444444444444")
}

func TestBuildInbound_AnyTLS_NoPaddingScheme(t *testing.T) {
	nc := &panel.NodeConfig{
		Protocol:   "anytls",
		ServerPort: 443,
	}
	inbound := buildInbound(testNodeSpec(nc), testUsers, kernel.TLSCert{CertPEM: []byte("CERT"), KeyPEM: []byte("KEY")})
	if _, exists := inbound["padding_scheme"]; exists {
		t.Error("should not have padding_scheme when empty")
	}
}

// --- Unknown protocol ---

func TestBuildInbound_Unknown(t *testing.T) {
	nc := &panel.NodeConfig{
		Protocol:   "unknown-proto",
		ServerPort: 999,
	}
	inbound := buildInbound(testNodeSpec(nc), testUsers, kernel.TLSCert{})
	if inbound != nil {
		t.Errorf("unknown protocol should return nil, got %v", inbound)
	}
}

// --- buildConfig ---

func TestBuildConfig(t *testing.T) {
	kcfg := config.KernelConfig{LogLevel: "info"}
	nc := &panel.NodeConfig{
		Protocol:   "shadowsocks",
		ServerPort: 111,
		Cipher:     "aes-128-gcm",
	}
	cfg := buildConfig(kcfg, testNodeSpec(nc), testUsers, kernel.TLSCert{})

	data, err := json.Marshal(cfg)
	if err != nil {
		t.Fatalf("marshal config: %v", err)
	}
	if len(data) == 0 {
		t.Error("empty JSON output")
	}

	logCfg := cfg["log"].(M)
	assertMapValue(t, logCfg, "level", "info")
	assertMapValue(t, logCfg, "timestamp", true)

	outbounds := cfg["outbounds"].([]M)
	if len(outbounds) != 2 {
		t.Errorf("outbounds: got %d, want 2", len(outbounds))
	}
	assertMapValue(t, outbounds[0], "type", "direct")
	assertMapValue(t, outbounds[1], "type", "block")

	inbounds := cfg["inbounds"].([]M)
	if len(inbounds) != 1 {
		t.Fatalf("inbounds: got %d, want 1", len(inbounds))
	}
	assertMapValue(t, inbounds[0], "type", "shadowsocks")
}

func TestBuildConfig_OutboundPriority(t *testing.T) {
	nc := &panel.NodeConfig{
		Protocol:   "shadowsocks",
		ServerPort: 111,
		Cipher:     "aes-128-gcm",
		CustomOutbounds: []panel.OutboundConfig{
			{Tag: "direct", Protocol: "socks", Settings: map[string]any{"server": "1.2.3.4", "server_port": 1080}}, // Panel override
			{Tag: "Proxy", Protocol: "socks", Settings: map[string]any{"server": "2.2.2.2", "server_port": 1080}},
		},
	}

	cfg := buildConfig(config.KernelConfig{LogLevel: "info"}, testNodeSpec(nc), testUsers, kernel.TLSCert{})
	outbounds := cfg["outbounds"].([]M)

	// Panel outbounds keep their order; a panel "direct" replaces the
	// auto-generated default direct, while the missing default block is
	// appended last.
	if len(outbounds) != 3 {
		t.Fatalf("outbounds: got %d, want 3: %#v", len(outbounds), outbounds)
	}
	assertMapValue(t, outbounds[0], "tag", "direct")
	assertMapValue(t, outbounds[0], "type", "socks")
	assertMapValue(t, outbounds[1], "tag", "proxy")
	assertMapValue(t, outbounds[1], "type", "socks")
	assertMapValue(t, outbounds[2], "tag", "block")
	assertMapValue(t, outbounds[2], "type", "block")
}

func TestBuildConfig_AllProtocols_ValidJSON(t *testing.T) {
	protocols := []struct {
		name string
		nc   *panel.NodeConfig
	}{
		{"shadowsocks", &panel.NodeConfig{Protocol: "shadowsocks", ServerPort: 111, Cipher: "aes-128-gcm"}},
		{"trojan", &panel.NodeConfig{Protocol: "trojan", ServerPort: 443}},
		{"anytls", &panel.NodeConfig{Protocol: "anytls", ServerPort: 443}},
		{"snell", &panel.NodeConfig{Protocol: "snell", ServerPort: 443}},
	}

	for _, tc := range protocols {
		t.Run(tc.name, func(t *testing.T) {
			cfg := buildConfig(config.KernelConfig{LogLevel: "warn"}, testNodeSpec(tc.nc), testUsers, kernel.TLSCert{CertPEM: []byte("CERT"), KeyPEM: []byte("KEY")})
			data, err := json.Marshal(cfg)
			if err != nil {
				t.Fatalf("marshal %s: %v", tc.name, err)
			}
			var parsed map[string]interface{}
			if err := json.Unmarshal(data, &parsed); err != nil {
				t.Fatalf("round-trip %s: %v", tc.name, err)
			}
		})
	}
}

// --- Routes ---

func TestBuildRoutes_Default(t *testing.T) {
	route := buildRoutesTest(nil, nil, nil)
	assertMapValue(t, route, "final", "direct")

	rules := route["rules"].([]M)
	// sniff + 2 front private-IP blocks + final-direct guard (resolve + 2 blocks).
	if len(rules) != 6 {
		t.Fatalf("rules count: got %d, want 6: %#v", len(rules), rules)
	}
	assertMapValue(t, rules[0], "action", "sniff")
	assertMapValue(t, rules[1], "outbound", "block")
	assertMapValue(t, rules[2], "outbound", "block")
	assertFinalDirectGuard(t, rules)
}

// Sniffing is unconditional: with both protocol blocks disabled the route table
// still starts with the sniff rule and carries no protocol reject rules.
func TestBuildRoutes_DefaultSniffOnly(t *testing.T) {
	route := buildRoutesWithFinal(nil, nil, nil, "", nil, newDNSUnlockCollector(""), false, false)
	rules := route["rules"].([]M)

	assertSniffRule(t, rules[0], []string{"tls", "http", "quic"})
	for _, rule := range rules[1:] {
		if _, ok := rule["protocol"]; ok {
			t.Fatalf("unexpected protocol rule with both blocks disabled: %#v", rule)
		}
	}
}

func TestBuildRoutes_BlockBitTorrent(t *testing.T) {
	route := buildRoutesWithFinal(nil, nil, nil, "", nil, newDNSUnlockCollector(""), true, false)
	rules := route["rules"].([]M)

	assertSniffRule(t, rules[0], []string{"tls", "http", "quic", "bittorrent"})
	assertProtocolRejectRule(t, rules[1], []string{"bittorrent"})
	for _, rule := range rules[2:] {
		protocols, _ := rule["protocol"].([]string)
		if slices.Contains(protocols, "stun") || slices.Contains(protocols, "dtls") {
			t.Fatalf("unexpected WebRTC reject rule with block_webrtc disabled: %#v", rule)
		}
	}
}

func TestBuildRoutes_BlockWebRTC(t *testing.T) {
	route := buildRoutesWithFinal(nil, nil, nil, "", nil, newDNSUnlockCollector(""), false, true)
	rules := route["rules"].([]M)

	assertSniffRule(t, rules[0], []string{"tls", "http", "quic", "stun", "dtls"})
	assertProtocolRejectRule(t, rules[1], []string{"stun", "dtls"})
	for _, rule := range rules[2:] {
		protocols, _ := rule["protocol"].([]string)
		if slices.Contains(protocols, "bittorrent") {
			t.Fatalf("unexpected BitTorrent reject rule with block_bittorrent disabled: %#v", rule)
		}
	}
}

func TestBuildRoutes_BothProtocolBlocksOrder(t *testing.T) {
	nc := &panel.NodeConfig{
		Protocol:        "shadowsocks",
		ServerPort:      111,
		Cipher:          "aes-128-gcm",
		BlockBitTorrent: true,
		BlockWebRTC:     true,
		Routes: []panel.RouteRule{
			{ID: 1, Match: []string{"business.example"}, Action: "direct"},
		},
	}
	cfg := buildConfig(config.KernelConfig{LogLevel: "info"}, testNodeSpec(nc), testUsers, kernel.TLSCert{})
	rules := cfg["route"].(M)["rules"].([]M)

	assertSniffRule(t, rules[0], []string{"tls", "http", "quic", "bittorrent", "stun", "dtls"})
	assertProtocolRejectRule(t, rules[1], []string{"bittorrent"})
	assertProtocolRejectRule(t, rules[2], []string{"stun", "dtls"})

	// Business rules follow the two reject rules and the front SSRF blocks.
	// The panel direct rule is guarded, so locate its original direct rule (the
	// resolve copy has the same matcher but no outbound).
	var business M
	for _, rule := range rules[3:] {
		suffixes, ok := rule["domain_suffix"].([]string)
		if ok && slices.Contains(suffixes, "business.example") && rule["outbound"] == "direct" {
			business = rule
			break
		}
	}
	if business == nil {
		t.Fatalf("panel business direct rule not found after protocol reject rules: %#v", rules)
	}
	assertMapValue(t, business, "outbound", "direct")
}

// No panel/custom routes still yields sniff plus the enabled protocol blocks.
func TestBuildRoutes_ProtocolBlocksWithoutRoutes(t *testing.T) {
	route := buildRoutesWithFinal(nil, nil, nil, "", nil, newDNSUnlockCollector(""), true, true)
	rules := route["rules"].([]M)

	// sniff + BitTorrent reject + WebRTC reject + two front SSRF blocks +
	// final-direct guard (resolve + two blocks).
	if len(rules) != 8 {
		t.Fatalf("rules count: got %d, want 8: %#v", len(rules), rules)
	}
	assertSniffRule(t, rules[0], []string{"tls", "http", "quic", "bittorrent", "stun", "dtls"})
	assertProtocolRejectRule(t, rules[1], []string{"bittorrent"})
	assertProtocolRejectRule(t, rules[2], []string{"stun", "dtls"})
	assertSSRFBlockPair(t, rules, 3)
	assertFinalDirectGuard(t, rules)
}

func assertSniffRule(t *testing.T, rule M, wantSniffers []string) {
	t.Helper()
	assertMapValue(t, rule, "action", "sniff")
	assertMapValue(t, rule, "sniffer", wantSniffers)
	assertMapValue(t, rule, "timeout", "300ms")
}

func assertProtocolRejectRule(t *testing.T, rule M, wantProtocols []string) {
	t.Helper()
	assertMapValue(t, rule, "action", "reject")
	assertMapValue(t, rule, "protocol", wantProtocols)
}

func TestBuildRoutes_WithCustomRules(t *testing.T) {
	rules := []panel.RouteRule{
		{ID: 1, Match: []string{"blocked.com"}, Action: "block"},
		{ID: 2, Match: []string{"10.0.0.0/8"}, Action: "block"},
		{ID: 3, Match: []string{"allowed.com"}, Action: "direct"},
	}
	route := buildRoutesTest(testRouteRules(rules), nil, nil)
	allRules := route["rules"].([]M)

	// sniff + 2 front SSRF blocks + 2 panel block rules + guarded panel direct
	// rule (4) + final-direct guard (3).
	if len(allRules) != 12 {
		t.Fatalf("rules count: got %d, want 12: %#v", len(allRules), allRules)
	}

	assertMapValue(t, allRules[3], "outbound", "block")
	if _, ok := allRules[3]["domain_suffix"]; !ok {
		t.Error("domain rule should use domain_suffix")
	}

	assertMapValue(t, allRules[4], "outbound", "block")
	if _, ok := allRules[4]["ip_cidr"]; !ok {
		t.Error("IP rule should use ip_cidr")
	}

	direct := assertDirectGuardAt(t, allRules, 5, "direct")
	assertMapValue(t, allRules[5], "action", "resolve")
	assertMapValue(t, direct, "domain_suffix", []string{"allowed.com"})
	assertFinalDirectGuard(t, allRules)
}

func TestBuildRoutes_MultiMatch(t *testing.T) {
	// A single route with mixed domain + CIDR matches should produce separate rules
	// Wildcard *.evil.com should become evil.com for domain_suffix
	rules := []panel.RouteRule{
		{ID: 1, Match: []string{"*.evil.com", "bad.org", "192.168.1.0/24"}, Action: "block"},
		{ID: 2, Match: []string{"*.bypass.com"}, Action: "direct"},
	}
	route := buildRoutesTest(testRouteRules(rules), nil, nil)
	allRules := route["rules"].([]M)

	// sniff + 2 front private-IP rules + 1 domain block + 1 CIDR block +
	// guarded direct rule (4) + final-direct guard (3) = 12.
	if len(allRules) != 12 {
		t.Fatalf("rules count: got %d, want 12: %#v", len(allRules), allRules)
	}

	// Rule #3 (index 3): domains from first route (wildcards stripped)
	domains := allRules[3]["domain_suffix"].([]string)
	if len(domains) != 2 || domains[0] != "evil.com" || domains[1] != "bad.org" {
		t.Errorf("domain_suffix: got %v, want [evil.com bad.org]", domains)
	}
	assertMapValue(t, allRules[3], "outbound", "block")

	// Rule #4 (index 4): CIDRs from first route
	cidrs := allRules[4]["ip_cidr"].([]string)
	if len(cidrs) != 1 || cidrs[0] != "192.168.1.0/24" {
		t.Errorf("ip_cidr: got %v, want [192.168.1.0/24]", cidrs)
	}
	assertMapValue(t, allRules[4], "outbound", "block")

	// Index 5..8: guarded direct rule (wildcard stripped).
	directRule := assertDirectGuardAt(t, allRules, 5, "direct")
	directDomains := directRule["domain_suffix"].([]string)
	if len(directDomains) != 1 || directDomains[0] != "bypass.com" {
		t.Errorf("direct domain_suffix: got %v, want [bypass.com]", directDomains)
	}
	assertMapValue(t, allRules[5], "domain_suffix", []string{"bypass.com"})
	assertFinalDirectGuard(t, allRules)
}

func TestBuildRoutes_WithCustomRouteRules(t *testing.T) {
	customRules := []model.CustomRouteRule{
		{
			Name: "direct-mixed",
			Match: model.RouteMatch{
				Domains:        []string{"full.example.com"},
				DomainSuffixes: []string{"example.org"},
				IPCIDRs:        []string{"1.1.1.0/24"},
				Ports:          []string{"53", "1000-1002"},
				Networks:       []string{"tcp"},
				SourceCIDRs:    []string{"10.10.0.0/16"},
				SourcePorts:    []string{"2000-2001"},
			},
			Action: model.RouteAction{Type: "direct"},
		},
	}
	route := buildRoutesTest(nil, customRules, nil)
	allRules := route["rules"].([]M)
	// sniff + one guarded combined AND rule (resolve + 2 blocks + original) +
	// 2 front SSRF blocks + final-direct guard (3).
	if len(allRules) != 10 {
		t.Fatalf("rules count: got %d, want 10: %#v", len(allRules), allRules)
	}
	combined := assertDirectGuardAt(t, allRules, 1, "direct")
	assertMapValue(t, allRules[1], "action", "resolve")
	if combined["domain"].([]string)[0] != "full.example.com" {
		t.Fatalf("unexpected exact domain matcher: %v", combined)
	}
	if combined["domain_suffix"].([]string)[0] != "example.org" {
		t.Fatalf("unexpected domain suffix matcher: %v", combined)
	}
	if combined["ip_cidr"].([]string)[0] != "1.1.1.0/24" {
		t.Fatalf("unexpected ip cidr matcher: %v", combined)
	}
	if combined["port"].([]int)[0] != 53 {
		t.Fatalf("unexpected port matcher: %v", combined)
	}
	if combined["port_range"].([]string)[0] != "1000:1002" {
		t.Fatalf("unexpected port range matcher: %v", combined)
	}
	if combined["network"].([]string)[0] != "tcp" {
		t.Fatalf("unexpected network matcher: %v", combined)
	}
	if combined["source_ip_cidr"].([]string)[0] != "10.10.0.0/16" {
		t.Fatalf("unexpected source cidr matcher: %v", combined)
	}
	if combined["source_port_range"].([]string)[0] != "2000:2001" {
		t.Fatalf("unexpected source port matcher: %v", combined)
	}
	assertMapValue(t, combined, "outbound", "direct")
	assertFinalDirectGuard(t, allRules)
}

// Combined match fields must compile to AND semantics inside a single rule,
// never OR across separate rules (e.g. ip_cidrs + ports must not match all
// port-443 traffic).
func TestBuildRoutes_CustomRuleFieldsAreAND(t *testing.T) {
	cases := []struct {
		name  string
		match model.RouteMatch
		keys  []string
	}{
		{
			name:  "ip_cidrs+ports",
			match: model.RouteMatch{IPCIDRs: []string{"1.2.3.0/24"}, Ports: []string{"443"}},
			keys:  []string{"ip_cidr", "port"},
		},
		{
			name:  "domains+networks",
			match: model.RouteMatch{Domains: []string{"a.example"}, Networks: []string{"udp"}},
			keys:  []string{"domain", "network"},
		},
		{
			name: "suffixes+source",
			match: model.RouteMatch{
				DomainSuffixes: []string{"b.example"},
				SourceCIDRs:    []string{"192.168.0.0/16"},
				SourcePorts:    []string{"1024-2048"},
			},
			keys: []string{"domain_suffix", "source_ip_cidr", "source_port_range"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			route := buildRoutesTest(nil, []model.CustomRouteRule{{
				Match:  tc.match,
				Action: model.RouteAction{Type: "route", Target: "proxy-out"},
			}}, nil)
			allRules := route["rules"].([]M)
			// sniff + one proxy rule + 2 front SSRF blocks + final-direct guard (3).
			if len(allRules) != 7 {
				t.Fatalf("expected exactly one compiled proxy rule besides sniff, front SSRF blocks and final guard, got %d rules: %#v", len(allRules), allRules)
			}
			combined := allRules[1]
			for _, key := range tc.keys {
				if _, ok := combined[key]; !ok {
					t.Fatalf("combined rule missing AND key %q: %#v", key, combined)
				}
			}
			assertMapValue(t, combined, "outbound", "proxy-out")
			assertFinalDirectGuard(t, allRules)
		})
	}
}

// Plain entries mixed with geosite:/geoip: keep same-kind lists merged, and
// every emitted sub-rule still carries the cross-field AND conditions.
func TestBuildRoutes_CustomRuleGeoMixKeepsANDFields(t *testing.T) {
	route := buildRoutesTest(nil, []model.CustomRouteRule{{
		Match: model.RouteMatch{
			Domains: []string{"a.example", "geosite:netflix"},
			Ports:   []string{"443"},
		},
		Action: model.RouteAction{Type: "direct"},
	}}, nil)
	allRules := route["rules"].([]M)
	// sniff + guarded plain branch (4) + guarded geo branch (4) +
	// 2 front SSRF blocks + final-direct guard (3).
	if len(allRules) != 14 {
		t.Fatalf("rules count: got %d, want 14: %#v", len(allRules), allRules)
	}
	plain := assertDirectGuardAt(t, allRules, 1, "direct")
	geo := assertDirectGuardAt(t, allRules, 5, "direct")
	if allRules[1]["action"] != "resolve" || allRules[5]["action"] != "resolve" {
		t.Fatalf("branches must start with resolve copies: %#v / %#v", allRules[1], allRules[5])
	}
	assertMapValue(t, allRules[1], "domain", []string{"a.example"})
	assertMapValue(t, allRules[1], "port", []int{443})
	assertMapValue(t, allRules[5], "rule_set", []string{"geosite-netflix"})
	assertMapValue(t, allRules[5], "port", []int{443})
	if plain["domain"].([]string)[0] != "a.example" {
		t.Fatalf("plain branch lost domain: %#v", plain)
	}
	if plain["port"].([]int)[0] != 443 {
		t.Fatalf("plain branch lost AND port: %#v", plain)
	}
	if geo["rule_set"].([]string)[0] != "geosite-netflix" {
		t.Fatalf("geo branch lost rule_set: %#v", geo)
	}
	if geo["port"].([]int)[0] != 443 {
		t.Fatalf("geo branch lost AND port: %#v", geo)
	}
	assertSSRFBlockPair(t, allRules, 9)
	assertFinalDirectGuard(t, allRules)
}

func TestBuildRoutes_StructuredCustomRulesRemainFirst(t *testing.T) {
	raw := []map[string]any{{"domain": []string{"raw.example.com"}, "outbound": "raw-tag"}}
	custom := []model.CustomRouteRule{{
		Match:  model.RouteMatch{DomainSuffixes: []string{"structured.example"}},
		Action: model.RouteAction{Type: "direct"},
	}}
	route := buildRoutesTest(nil, custom, raw)
	allRules := route["rules"].([]M)
	// sniff + guarded structured direct rule (indices 1..4) + raw rule (index 5).
	if allRules[1]["action"] != "resolve" {
		t.Fatalf("expected structured direct guard first after sniff, got %#v", allRules[1])
	}
	assertMapValue(t, allRules[1], "domain_suffix", []string{"structured.example"})
	assertDirectGuardAt(t, allRules, 1, "direct")
	if allRules[5]["outbound"] != "raw-tag" {
		t.Fatalf("expected raw custom route after the guarded structured route, got %v", allRules[5]["outbound"])
	}
}

// action "dns" with an empty action_value is invalid and must be skipped (no
// dns-out outbound, no dns section), never crash the node.
func TestBuildConfig_DNSRouteEmptyValueSkipped(t *testing.T) {
	nc := &panel.NodeConfig{
		Protocol:   "shadowsocks",
		ServerPort: 111,
		Cipher:     "aes-128-gcm",
		Routes: []panel.RouteRule{
			{ID: 1, Match: []string{"dns.example.com"}, Action: "dns"},
		},
	}
	cfg := buildConfig(config.KernelConfig{LogLevel: "info"}, testNodeSpec(nc), testUsers, kernel.TLSCert{})

	for _, r := range cfg["route"].(M)["rules"].([]M) {
		if ob, _ := r["outbound"].(string); ob == "dns-out" {
			t.Fatalf("dns action must not route to dns-out: %v", r)
		}
	}
	for _, ob := range cfg["outbounds"].([]M) {
		if ob["tag"] == "dns-out" {
			t.Fatalf("dns-out must not be auto-added: %v", ob)
		}
	}
	if _, ok := cfg["dns"]; ok {
		t.Fatal("no dns section expected when the only dns rule was skipped")
	}
}

// A non-IP action_value (e.g. an outbound tag) is invalid for the new DNS unlock
// semantics and is skipped with a warning.
func TestBuildConfig_DNSRouteNonIPValueSkipped(t *testing.T) {
	nc := &panel.NodeConfig{
		Protocol:   "shadowsocks",
		ServerPort: 111,
		Cipher:     "aes-128-gcm",
		Routes: []panel.RouteRule{
			{ID: 1, Match: []string{"dns.example.com"}, Action: "dns", ActionValue: "my-dns"},
		},
	}
	cfg := buildConfig(config.KernelConfig{LogLevel: "info"}, testNodeSpec(nc), testUsers, kernel.TLSCert{})
	if _, ok := cfg["dns"]; ok {
		t.Fatal("non-IP unlock value must be skipped, no dns section generated")
	}
	for _, r := range cfg["route"].(M)["rules"].([]M) {
		if ob, _ := r["outbound"].(string); ob == "my-dns" || ob == "dns-out" {
			t.Fatalf("invalid dns rule must be skipped: %v", r)
		}
	}
}

// A valid unlock IP generates the dns section and resolve+direct route rules,
// and never references the legacy dns-out outbound.
func TestBuildConfig_DNSRouteUnlockGeneratesDNS(t *testing.T) {
	nc := &panel.NodeConfig{
		Protocol:   "shadowsocks",
		ServerPort: 111,
		Cipher:     "aes-128-gcm",
		Routes: []panel.RouteRule{
			{ID: 1, Match: []string{"netflix.com"}, Action: "dns", ActionValue: "1.2.3.4"},
		},
	}
	cfg := buildConfig(config.KernelConfig{LogLevel: "info"}, testNodeSpec(nc), testUsers, kernel.TLSCert{})

	dns, ok := cfg["dns"].(M)
	if !ok {
		t.Fatal("expected auto-generated dns section")
	}
	assertMapValue(t, dns, "final", "dns-default")
	servers := dns["servers"].([]M)
	if len(servers) != 2 {
		t.Fatalf("dns servers: got %d, want 2 (local default + unlock)", len(servers))
	}
	assertMapValue(t, servers[0], "type", "local")
	assertMapValue(t, servers[0], "tag", "dns-default")
	assertMapValue(t, servers[1], "type", "udp")
	assertMapValue(t, servers[1], "server", "1.2.3.4")
	assertMapValue(t, servers[1], "server_port", 53)

	route := cfg["route"].(M)
	resolver := route["default_domain_resolver"].(M)
	assertMapValue(t, resolver, "server", "dns-default")

	for _, ob := range cfg["outbounds"].([]M) {
		if ob["tag"] == "dns-out" {
			t.Fatalf("dns-out must not be auto-added for unlock rules: %v", ob)
		}
	}
}

func TestBuildRoutes_CustomDNSAction(t *testing.T) {
	custom := []model.CustomRouteRule{
		{
			Match:  model.RouteMatch{DomainSuffixes: []string{"a.example"}},
			Action: model.RouteAction{Type: "dns", Target: "1.2.3.4"},
		},
		{
			Match:  model.RouteMatch{DomainSuffixes: []string{"b.example"}},
			Action: model.RouteAction{Type: "dns", Target: "5.6.7.8:5353"},
		},
		{
			Match:  model.RouteMatch{DomainSuffixes: []string{"bad.example"}},
			Action: model.RouteAction{Type: "dns"}, // missing IP -> skipped
		},
	}
	route := buildRoutesTest(nil, custom, nil)
	allRules := route["rules"].([]M)
	// sniff + 2 front private-IP blocks + per domain: resolve + 2 SSRF blocks +
	// direct + final-direct guard (resolve + 2 blocks).
	if len(allRules) != 14 {
		t.Fatalf("rules count: got %d, want 14: %#v", len(allRules), allRules)
	}
	assertMapValue(t, allRules[3], "action", "resolve")
	assertMapValue(t, allRules[3], "domain_suffix", []string{"a.example"})
	assertMapValue(t, allRules[6], "outbound", "direct")
	assertMapValue(t, allRules[7], "action", "resolve")
	assertMapValue(t, allRules[10], "outbound", "direct")
	assertFinalDirectGuard(t, allRules)
	// DNS rebinding guard: private IPv4/IPv6 blocks must sit AFTER resolve and
	// BEFORE direct for every unlock match (resolve -> SSRF block -> direct).
	assertSSRFBlocksBetweenResolveAndDirect(t, allRules)
}

// assertSSRFBlocksBetweenResolveAndDirect verifies that every resolve rule is
// immediately followed by private IPv4 + IPv6 block rules before any direct
// egress rule, so resolved private addresses cannot bypass SSRF protection.
func assertSSRFBlocksBetweenResolveAndDirect(t *testing.T, rules []M) {
	t.Helper()
	for i, r := range rules {
		if r["action"] != "resolve" {
			continue
		}
		// The trailing final-direct guard is resolve -> block4 -> block6 with
		// no original direct rule after it; validate it separately.
		if isFinalDirectGuard(rules, i) {
			continue
		}
		if i+3 >= len(rules) {
			t.Fatalf("resolve rule at %d lacks trailing SSRF blocks/direct (len=%d)", i, len(rules))
		}
		v4, ok4 := rules[i+1]["ip_cidr"].([]string)
		v6, ok6 := rules[i+2]["ip_cidr"].([]string)
		if !ok4 || !ok6 || rules[i+1]["outbound"] != "block" || rules[i+2]["outbound"] != "block" {
			t.Fatalf("resolve at %d not followed by IPv4/IPv6 SSRF blocks: %#v / %#v", i, rules[i+1], rules[i+2])
		}
		if !slices.Contains(v4, "10.0.0.0/8") || !slices.Contains(v4, "192.168.0.0/16") {
			t.Fatalf("post-resolve IPv4 block missing private ranges: %v", v4)
		}
		if !slices.Contains(v6, "fc00::/7") || !slices.Contains(v6, "::1/128") {
			t.Fatalf("post-resolve IPv6 block missing private ranges: %v", v6)
		}
		if rules[i+3]["outbound"] != "direct" {
			t.Fatalf("resolve at %d: rule after SSRF blocks is not direct: %#v", i, rules[i+3])
		}
	}
}

// Panel DNS unlock rules must carry the same resolve -> SSRF block -> direct
// ordering as structured custom routes.
func TestBuildRoutes_PanelDNSActionSSRFAfterResolve(t *testing.T) {
	panelRoutes := []model.RouteRule{
		{ID: 1, Match: []string{"netflix.com"}, Action: "dns", ActionValue: "1.2.3.4"},
	}
	route := buildRoutesTest(panelRoutes, nil, nil)
	allRules := route["rules"].([]M)
	// sniff + 2 front SSRF blocks + resolve/block/block/direct + final guard (3).
	if len(allRules) != 10 {
		t.Fatalf("rules count: got %d, want 10: %#v", len(allRules), allRules)
	}
	foundResolve := false
	for _, r := range allRules {
		if r["action"] == "resolve" {
			foundResolve = true
		}
	}
	if !foundResolve {
		t.Fatalf("expected a resolve rule for panel dns action: %#v", allRules)
	}
	assertFinalDirectGuard(t, allRules)
	assertSSRFBlocksBetweenResolveAndDirect(t, allRules)
}

// --- Geo routes (geoip:/geosite: → remote .srs rule_set) ---

// assertNoGeoMatchEntries fails if any geoip:/geosite: entry leaked into the
// plain domain/domain_suffix/ip_cidr match fields of compiled rules.
func assertNoGeoMatchEntries(t *testing.T, rules []M) {
	t.Helper()
	for _, r := range rules {
		for _, key := range []string{"domain", "domain_suffix", "ip_cidr"} {
			vals, _ := r[key].([]string)
			for _, v := range vals {
				lower := strings.ToLower(v)
				if strings.HasPrefix(lower, "geoip:") || strings.HasPrefix(lower, "geosite:") {
					t.Errorf("geo entry %q leaked into %s", v, key)
				}
			}
		}
	}
}

func TestBuildConfig_GeoPanelRoutes(t *testing.T) {
	nc := &panel.NodeConfig{
		Protocol:   "shadowsocks",
		ServerPort: 111,
		Cipher:     "aes-128-gcm",
		Routes: []panel.RouteRule{
			{ID: 1, Match: []string{"geoip:cn", "geosite:category-ads-all", "ads.example.com", "203.0.113.0/24"}, Action: "block"},
		},
	}
	cfg := buildConfig(config.KernelConfig{LogLevel: "info", ConfigDir: t.TempDir()}, testNodeSpec(nc), testUsers, kernel.TLSCert{})
	route := cfg["route"].(M)
	rules := route["rules"].([]M)

	// sniff + 2 front private-IP blocks + domain_suffix + ip_cidr + rule_set +
	// final-direct guard (3).
	if len(rules) != 9 {
		t.Fatalf("rules count: got %d, want 9: %#v", len(rules), rules)
	}
	assertNoGeoMatchEntries(t, rules)
	assertMapValue(t, rules[3], "domain_suffix", []string{"ads.example.com"})
	assertMapValue(t, rules[4], "ip_cidr", []string{"203.0.113.0/24"})
	assertMapValue(t, rules[5], "rule_set", []string{"geoip-cn", "geosite-category-ads-all"})
	assertMapValue(t, rules[5], "outbound", "block")
	assertFinalDirectGuard(t, rules)

	// Definitions are sorted by tag: geoip-cn before geosite-category-ads-all.
	ruleSets := route["rule_set"].([]M)
	if len(ruleSets) != 2 {
		t.Fatalf("rule_set count: got %d, want 2", len(ruleSets))
	}
	assertMapValue(t, ruleSets[0], "tag", "geoip-cn")
	assertMapValue(t, ruleSets[0], "type", "remote")
	assertMapValue(t, ruleSets[0], "format", "binary")
	assertMapValue(t, ruleSets[0], "url", "https://raw.githubusercontent.com/SagerNet/sing-geoip/rule-set/geoip-cn.srs")
	assertMapValue(t, ruleSets[0], "download_detour", "direct")
	assertMapValue(t, ruleSets[1], "tag", "geosite-category-ads-all")
	assertMapValue(t, ruleSets[1], "type", "remote")
	assertMapValue(t, ruleSets[1], "format", "binary")
	assertMapValue(t, ruleSets[1], "url", "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-category-ads-all.srs")
	assertMapValue(t, ruleSets[1], "download_detour", "direct")

	cacheFile := cfg["experimental"].(M)["cache_file"].(M)
	assertMapValue(t, cacheFile, "enabled", true)
}

func TestBuildConfig_GeoCustomRouteRules(t *testing.T) {
	nc := &panel.NodeConfig{
		Protocol:   "shadowsocks",
		ServerPort: 111,
		Cipher:     "aes-128-gcm",
		CustomRouteRules: []panel.CustomRouteRule{
			{
				Name: "geo-mixed",
				Match: panel.RouteMatch{
					Domains:        []string{"geosite:netflix", "full.example.com"},
					DomainSuffixes: []string{"example.org"},
					IPCIDRs:        []string{"geoip:us", "1.1.1.0/24"},
				},
				Action: panel.RouteAction{Type: "direct"},
			},
		},
	}
	cfg := buildConfig(config.KernelConfig{LogLevel: "info", ConfigDir: t.TempDir()}, testNodeSpec(nc), testUsers, kernel.TLSCert{})
	route := cfg["route"].(M)
	rules := route["rules"].([]M)

	// Cross-field AND, same-field OR: domains (plain | geosite) x suffixes
	// (plain) x ip_cidrs (plain | geoip) yields 4 combination rules, each
	// guarded as resolve + block4 + block6 + original direct (4 rules).
	// sniff + 4*4 guarded rules + 2 front private-IP blocks + final guard (3) = 22.
	if len(rules) != 22 {
		t.Fatalf("rules count: got %d, want 22: %#v", len(rules), rules)
	}
	assertNoGeoMatchEntries(t, rules)
	// 1 (indices 1..4): plain domain + plain suffix + plain ip_cidr.
	assertMapValue(t, rules[1], "action", "resolve")
	assertMapValue(t, rules[1], "domain", []string{"full.example.com"})
	assertMapValue(t, rules[1], "domain_suffix", []string{"example.org"})
	assertMapValue(t, rules[1], "ip_cidr", []string{"1.1.1.0/24"})
	rule1 := assertDirectGuardAt(t, rules, 1, "direct")
	assertMapValue(t, rule1, "domain", []string{"full.example.com"})
	assertMapValue(t, rule1, "domain_suffix", []string{"example.org"})
	assertMapValue(t, rule1, "ip_cidr", []string{"1.1.1.0/24"})
	// 2 (indices 5..8): plain domain + plain suffix + geoip rule_set.
	assertMapValue(t, rules[5], "action", "resolve")
	assertMapValue(t, rules[5], "domain", []string{"full.example.com"})
	assertMapValue(t, rules[5], "domain_suffix", []string{"example.org"})
	assertMapValue(t, rules[5], "rule_set", []string{"geoip-us"})
	rule2 := assertDirectGuardAt(t, rules, 5, "direct")
	assertMapValue(t, rule2, "domain", []string{"full.example.com"})
	assertMapValue(t, rule2, "domain_suffix", []string{"example.org"})
	assertMapValue(t, rule2, "rule_set", []string{"geoip-us"})
	// 3 (indices 9..12): geosite rule_set + plain suffix + plain ip_cidr.
	assertMapValue(t, rules[9], "action", "resolve")
	assertMapValue(t, rules[9], "rule_set", []string{"geosite-netflix"})
	assertMapValue(t, rules[9], "domain_suffix", []string{"example.org"})
	assertMapValue(t, rules[9], "ip_cidr", []string{"1.1.1.0/24"})
	rule3 := assertDirectGuardAt(t, rules, 9, "direct")
	assertMapValue(t, rule3, "rule_set", []string{"geosite-netflix"})
	assertMapValue(t, rule3, "domain_suffix", []string{"example.org"})
	assertMapValue(t, rule3, "ip_cidr", []string{"1.1.1.0/24"})
	// 4 (indices 13..16): geosite rule_set AND geoip rule_set collide on
	// "rule_set", so this combination (and its resolve copy) is a logical AND
	// rule carrying all three field conditions.
	assertMapValue(t, rules[13], "type", "logical")
	assertMapValue(t, rules[13], "mode", "and")
	assertMapValue(t, rules[13], "action", "resolve")
	if _, ok := rules[13]["outbound"]; ok {
		t.Fatalf("logical resolve copy must not carry outbound: %#v", rules[13])
	}
	if _, ok := rules[13]["rule_set"]; ok {
		t.Fatalf("logical resolve copy must not carry rule_set at top level: %#v", rules[13])
	}
	resolveLogicalRules, ok := rules[13]["rules"].([]M)
	if !ok || len(resolveLogicalRules) != 3 {
		t.Fatalf("logical resolve subrules: got %T %#v, want 3 (geosite + suffix + geoip)", rules[13]["rules"], rules[13]["rules"])
	}
	assertMapValue(t, resolveLogicalRules[0], "rule_set", []string{"geosite-netflix"})
	assertMapValue(t, resolveLogicalRules[1], "domain_suffix", []string{"example.org"})
	assertMapValue(t, resolveLogicalRules[2], "rule_set", []string{"geoip-us"})

	rule4 := assertDirectGuardAt(t, rules, 13, "direct")
	assertMapValue(t, rule4, "type", "logical")
	assertMapValue(t, rule4, "mode", "and")
	assertMapValue(t, rule4, "outbound", "direct")
	if _, ok := rule4["rule_set"]; ok {
		t.Fatalf("logical rule must not carry rule_set at top level: %#v", rule4)
	}
	logicalRules, ok := rule4["rules"].([]M)
	if !ok {
		t.Fatalf("logical rules: got %T %#v, want []M", rule4["rules"], rule4["rules"])
	}
	if len(logicalRules) != 3 {
		t.Fatalf("logical subrules: got %d, want 3 (geosite + suffix + geoip): %#v", len(logicalRules), logicalRules)
	}
	assertMapValue(t, logicalRules[0], "rule_set", []string{"geosite-netflix"})
	assertMapValue(t, logicalRules[1], "domain_suffix", []string{"example.org"})
	assertMapValue(t, logicalRules[2], "rule_set", []string{"geoip-us"})
	// Front private-IP blocks follow the structured custom rules.
	assertSSRFBlockPair(t, rules, 17)
	assertFinalDirectGuard(t, rules)

	ruleSets := route["rule_set"].([]M)
	if len(ruleSets) != 2 {
		t.Fatalf("rule_set count: got %d, want 2", len(ruleSets))
	}
	assertMapValue(t, ruleSets[0], "tag", "geoip-us")
	assertMapValue(t, ruleSets[0], "url", "https://raw.githubusercontent.com/SagerNet/sing-geoip/rule-set/geoip-us.srs")
	assertMapValue(t, ruleSets[1], "tag", "geosite-netflix")
	assertMapValue(t, ruleSets[1], "url", "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-netflix.srs")
}

func TestBuildConfig_GeoRuleSetDedupSorted(t *testing.T) {
	nc := &panel.NodeConfig{
		Protocol:   "shadowsocks",
		ServerPort: 111,
		Cipher:     "aes-128-gcm",
		Routes: []panel.RouteRule{
			{ID: 1, Match: []string{"geosite:netflix", "geoip:us"}, Action: "direct"},
			{ID: 2, Match: []string{"geoip:us", "geoip:cn"}, Action: "block"},
		},
	}
	cfg := buildConfig(config.KernelConfig{LogLevel: "info"}, testNodeSpec(nc), testUsers, kernel.TLSCert{})
	ruleSets := cfg["route"].(M)["rule_set"].([]M)
	wantTags := []string{"geoip-cn", "geoip-us", "geosite-netflix"}
	if len(ruleSets) != len(wantTags) {
		t.Fatalf("rule_set count: got %d, want %d (deduplicated)", len(ruleSets), len(wantTags))
	}
	for i, tag := range wantTags {
		assertMapValue(t, ruleSets[i], "tag", tag)
	}
}

func TestBuildRoutes_GeoCaseInsensitiveAndEmptyCode(t *testing.T) {
	route := buildRoutesTest([]model.RouteRule{
		{ID: 1, Match: []string{" GEOIP:CN ", "Geosite:Category-Ads-All", "geoip:", "geosite:  ", "plain.example.com"}, Action: "direct"},
	}, nil, nil)
	rules := route["rules"].([]M)

	// sniff + 2 front private-IP blocks + guarded domain_suffix branch (4) +
	// guarded rule_set branch (4) + final-direct guard (3).
	if len(rules) != 14 {
		t.Fatalf("rules count: got %d, want 14: %#v", len(rules), rules)
	}
	assertNoGeoMatchEntries(t, rules)
	assertSSRFBlockPair(t, rules, 1)
	assertMapValue(t, rules[3], "action", "resolve")
	assertMapValue(t, rules[3], "domain_suffix", []string{"plain.example.com"})
	domainRule := assertDirectGuardAt(t, rules, 3, "direct")
	assertMapValue(t, domainRule, "domain_suffix", []string{"plain.example.com"})
	assertMapValue(t, rules[7], "action", "resolve")
	assertMapValue(t, rules[7], "rule_set", []string{"geoip-cn", "geosite-category-ads-all"})
	ruleSetRule := assertDirectGuardAt(t, rules, 7, "direct")
	assertMapValue(t, ruleSetRule, "rule_set", []string{"geoip-cn", "geosite-category-ads-all"})
	assertFinalDirectGuard(t, rules)
}

func TestBuildConfig_NoGeoRoutesNoRuleSet(t *testing.T) {
	nc := &panel.NodeConfig{
		Protocol:   "shadowsocks",
		ServerPort: 111,
		Cipher:     "aes-128-gcm",
		Routes: []panel.RouteRule{
			{ID: 1, Match: []string{"example.com", "203.0.113.0/24"}, Action: "block"},
		},
	}
	cfg := buildConfig(config.KernelConfig{LogLevel: "info"}, testNodeSpec(nc), testUsers, kernel.TLSCert{})
	route := cfg["route"].(M)
	if _, ok := route["rule_set"]; ok {
		t.Error("route.rule_set must be absent without geo rules")
	}
	for _, r := range route["rules"].([]M) {
		if _, ok := r["rule_set"]; ok {
			t.Errorf("rule must not carry rule_set without geo entries: %v", r)
		}
	}
	if _, ok := cfg["experimental"]; ok {
		t.Error("experimental must stay absent without geo rules")
	}
}

func TestCustomFingerprintIncludesRuleSet(t *testing.T) {
	s := New(config.KernelConfig{LogLevel: "info"})
	plain := &panel.NodeConfig{Protocol: "shadowsocks", ServerPort: 111, Cipher: "aes-128-gcm"}
	geo := &panel.NodeConfig{
		Protocol:   "shadowsocks",
		ServerPort: 111,
		Cipher:     "aes-128-gcm",
		Routes: []panel.RouteRule{
			{ID: 1, Match: []string{"geoip:cn"}, Action: "block"},
		},
	}
	baseCfg := buildConfig(s.cfg, testNodeSpec(plain), testUsers, kernel.TLSCert{})
	geoCfg := buildConfig(s.cfg, testNodeSpec(geo), testUsers, kernel.TLSCert{})
	if s.customFingerprint(baseCfg) == s.customFingerprint(geoCfg) {
		t.Fatal("fingerprint must change when geo rule_sets are introduced (forces full rebuild)")
	}
	if s.customFingerprint(baseCfg) != s.customFingerprint(buildConfig(s.cfg, testNodeSpec(plain), testUsers, kernel.TLSCert{})) {
		t.Fatal("fingerprint must be stable for identical configs")
	}
}

// --- TLS Config ---

func TestBuildTLSConfig_WithCert(t *testing.T) {
	nc := &panel.NodeConfig{ServerName: "example.com"}
	tls := buildTLSConfig(testNodeSpec(nc), kernel.TLSCert{CertPEM: []byte("CERT"), KeyPEM: []byte("KEY")})
	assertMapValue(t, tls, "enabled", true)
	assertMapValue(t, tls, "server_name", "example.com")
	assertMapValue(t, tls, "certificate", []string{"CERT"})
	assertMapValue(t, tls, "key", []string{"KEY"})
}

func TestBuildTLSConfig_NoCert(t *testing.T) {
	nc := &panel.NodeConfig{ServerName: "example.com"}
	tls := buildTLSConfig(testNodeSpec(nc), kernel.TLSCert{})
	if tls != nil {
		t.Fatalf("expected nil tls config when cert paths are empty, got %+v", tls)
	}
}

func TestBuildTLSConfig_FallbackToHost(t *testing.T) {
	nc := &panel.NodeConfig{Host: "fallback.com"}
	tls := buildTLSConfig(testNodeSpec(nc), kernel.TLSCert{CertPEM: []byte("CERT"), KeyPEM: []byte("KEY")})
	assertMapValue(t, tls, "server_name", "fallback.com")
}

func TestBuildTLSConfig_TLSSettingsOverride(t *testing.T) {
	nc := &panel.NodeConfig{
		ServerName: "original.com",
		TLSSettings: map[string]interface{}{
			"server_name": "override.com",
		},
	}
	tls := buildTLSConfig(testNodeSpec(nc), kernel.TLSCert{CertPEM: []byte("CERT"), KeyPEM: []byte("KEY")})
	assertMapValue(t, tls, "server_name", "override.com")
}

// --- Transport ---

func TestApplyTransport_TCP(t *testing.T) {
	base := M{}
	nc := &panel.NodeConfig{Network: "tcp"}
	applyTransport(base, testNodeSpec(nc))
	if _, exists := base["transport"]; exists {
		t.Error("tcp should not add transport")
	}
}

func TestApplyTransport_Empty(t *testing.T) {
	base := M{}
	nc := &panel.NodeConfig{Network: ""}
	applyTransport(base, testNodeSpec(nc))
	if _, exists := base["transport"]; exists {
		t.Error("empty network should not add transport")
	}
}

func TestApplyTransport_WS_MaxEarlyData(t *testing.T) {
	base := M{}
	nc := &panel.NodeConfig{
		Network: "ws",
		NetworkSettings: map[string]interface{}{
			"path":                   "/ws",
			"max_early_data":         2048,
			"early_data_header_name": "Sec-WebSocket-Protocol",
		},
	}
	applyTransport(base, testNodeSpec(nc))
	transport := base["transport"].(M)
	assertMapValue(t, transport, "max_early_data", 2048)
	assertMapValue(t, transport, "early_data_header_name", "Sec-WebSocket-Protocol")
}

// --- helpers ---

func assertMapValue(t *testing.T, m M, key string, expected interface{}) {
	t.Helper()
	val, ok := m[key]
	if !ok {
		t.Errorf("key %q not found in map", key)
		return
	}
	switch e := expected.(type) {
	case int:
		switch v := val.(type) {
		case int:
			if v != e {
				t.Errorf("%s: got %d, want %d", key, v, e)
			}
		case float64:
			if int(v) != e {
				t.Errorf("%s: got %v, want %d", key, v, e)
			}
		default:
			t.Errorf("%s: got %v (type %T), want %d", key, val, val, e)
		}
	default:
		if !reflect.DeepEqual(val, expected) {
			t.Errorf("%s: got %v, want %v", key, val, expected)
		}
	}
}

func TestExtractECHInbound(t *testing.T) {
	tests := []struct {
		name      string
		tls       map[string]interface{}
		expectNil bool
		expectKey []string
	}{
		{"no ech", map[string]interface{}{}, true, nil},
		{"disabled", map[string]interface{}{"ech": map[string]interface{}{"enabled": false}}, true, nil},
		{"enabled with key", map[string]interface{}{"ech": map[string]interface{}{
			"enabled": true,
			"key":     "-----BEGIN ECH KEYS-----\nABCD\n-----END ECH KEYS-----\n",
		}}, false, []string{"-----BEGIN ECH KEYS-----\nABCD\n-----END ECH KEYS-----\n"}},
		{"enabled with key_path", map[string]interface{}{"ech": map[string]interface{}{
			"enabled":  true,
			"key_path": "/etc/ech/keys.pem",
		}}, false, nil},
		{"enabled no key", map[string]interface{}{"ech": map[string]interface{}{"enabled": true}}, false, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := extractECHInbound(tt.tls)
			if tt.expectNil {
				if result != nil {
					t.Errorf("expected nil, got %v", result)
				}
				return
			}
			if result == nil {
				t.Fatal("expected non-nil result")
			}
			if result["enabled"] != true {
				t.Errorf("expected enabled=true, got %v", result["enabled"])
			}
			if tt.expectKey != nil {
				if !reflect.DeepEqual(result["key"], tt.expectKey) {
					t.Errorf("key: got %v, want %v", result["key"], tt.expectKey)
				}
			}
		})
	}
}

func TestApplyProxyProtocol(t *testing.T) {
	// Official sing-box removed inbound PROXY protocol support; the field must
	// never be emitted (it would make the listener fail to start).
	base := M{}
	applyProxyProtocol(base, &model.NodeSpec{AcceptProxyProtocol: true})
	if _, ok := base["proxy_protocol"]; ok {
		t.Error("proxy_protocol must not be set on official sing-box (removed upstream)")
	}

	base = M{}
	applyProxyProtocol(base, &model.NodeSpec{})
	if _, ok := base["proxy_protocol"]; ok {
		t.Error("proxy_protocol must not be set when disabled")
	}
}

func TestBuildInbound_ReuseAddrForSmoothRestart(t *testing.T) {
	nc := &panel.NodeConfig{Protocol: "trojan", ServerPort: 443}
	inbound := buildInbound(testNodeSpec(nc), testUsers, kernel.TLSCert{})
	// Smooth restarts overlap old/new instances on the same port; reuse_addr
	// (SO_REUSEADDR+SO_REUSEPORT) is what makes that possible upstream.
	assertMapValue(t, inbound, "reuse_addr", true)
}

// Inbound protocols retired from the panel (and mieru before them) must no
// longer produce an inbound config.
func TestBuildInbound_RemovedProtocols(t *testing.T) {
	for _, proto := range []string{"vmess", "hysteria", "naive", "socks", "http", "mieru"} {
		nc := &panel.NodeConfig{Protocol: proto, ServerPort: 999}
		if inbound := buildInbound(testNodeSpec(nc), testUsers, kernel.TLSCert{}); inbound != nil {
			t.Errorf("%s is no longer supported, want nil inbound, got %v", proto, inbound)
		}
	}
}

// P2-6: action.type comparisons must be case/whitespace insensitive so
// "Route"/"Direct" do not silently compile to block.
func TestSingboxOutboundForActionCaseInsensitive(t *testing.T) {
	cases := []struct {
		action model.RouteAction
		want   string
	}{
		{model.RouteAction{Type: "Route", Target: "proxy"}, "proxy"},
		{model.RouteAction{Type: " Route ", Target: " proxy "}, "proxy"},
		{model.RouteAction{Type: "Direct"}, "direct"},
		{model.RouteAction{Type: "route"}, "block"},
		{model.RouteAction{Type: "unknown"}, "block"},
	}
	for _, tc := range cases {
		if got := singboxOutboundForAction(tc.action); got != tc.want {
			t.Errorf("singboxOutboundForAction(%+v) = %q, want %q", tc.action, got, tc.want)
		}
	}
}

// P2-6: structured match.networks is normalised to lowercase in the compiled
// sing-box rule.
func TestBuildRoutes_CustomRuleNetworksLowercased(t *testing.T) {
	rules := buildRoutesTest(nil, []model.CustomRouteRule{{
		Match:  model.RouteMatch{Networks: []string{"TCP", " udp "}},
		Action: model.RouteAction{Type: "direct"},
	}}, nil)
	compiled, ok := rules["rules"].([]M)
	if !ok || len(compiled) != 10 {
		t.Fatalf("compiled rules = %#v, want 10 rules (sniff + guarded direct + front blocks + final guard)", rules["rules"])
	}
	if compiled[1]["action"] != "resolve" {
		t.Fatalf("rules[1] = %#v, want the direct rule resolve copy", compiled[1])
	}
	networks, ok := compiled[1]["network"].([]string)
	if !ok {
		t.Fatalf("network = %#v, want []string", compiled[1]["network"])
	}
	if len(networks) != 2 || networks[0] != "tcp" || networks[1] != "udp" {
		t.Fatalf("network = %v, want [tcp udp]", networks)
	}
	original := assertDirectGuardAt(t, compiled, 1, "direct")
	originalNetworks, ok := original["network"].([]string)
	if !ok || len(originalNetworks) != 2 || originalNetworks[0] != "tcp" || originalNetworks[1] != "udp" {
		t.Fatalf("original rule network = %#v, want [tcp udp]", original["network"])
	}
	assertFinalDirectGuard(t, compiled)
}

func TestOutboundSettingsNormalized(t *testing.T) {
	m := outboundConfigToSingbox(model.OutboundConfig{
		Tag:      "  Exit  ",
		Protocol: " SOCKS ",
		Settings: map[string]any{
			"server":     "1.2.3.4",
			"serverPort": "1080",
			"privateKey": "pk",
		},
	})
	assertMapValue(t, m, "tag", "exit")
	assertMapValue(t, m, "server_port", 1080)
	assertMapValue(t, m, "private_key", "pk")
	if _, ok := m["serverPort"]; ok {
		t.Fatal("camelCase serverPort leaked into sing-box config")
	}
}

func TestSplitGeoEntriesTrimsAndDropsEmpty(t *testing.T) {
	plain, tags := splitGeoEntries([]string{"", "  ", " example.com ", "GEOIP:CN"})
	if len(plain) != 1 || plain[0] != "example.com" {
		t.Fatalf("plain = %#v, want [example.com]", plain)
	}
	if len(tags) != 1 || tags[0] != "geoip-cn" {
		t.Fatalf("tags = %#v, want [geoip-cn]", tags)
	}
}

func TestSplitPortsFormatsRanges(t *testing.T) {
	ports, ranges := splitPorts([]string{"443", "8000 - 9000", " ", "1000-2000"})
	if len(ports) != 1 || ports[0] != 443 {
		t.Fatalf("ports = %#v, want [443]", ports)
	}
	if len(ranges) != 2 || ranges[0] != "8000:9000" || ranges[1] != "1000:2000" {
		t.Fatalf("ranges = %#v, want [8000:9000 1000:2000]", ranges)
	}
}

func TestBuildRoutes_DNSActionKeepsAndMatchers(t *testing.T) {
	rules := buildRoutesTest(nil, []model.CustomRouteRule{{
		Match: model.RouteMatch{
			DomainSuffixes: []string{"x.example"},
			SourceCIDRs:    []string{"10.0.0.0/8"},
			Ports:          []string{"443"},
		},
		Action: model.RouteAction{Type: "dns", Target: "1.2.3.4"},
	}}, nil)
	compiled, ok := rules["rules"].([]M)
	if !ok {
		t.Fatalf("rules = %#v", rules["rules"])
	}
	found := false
	for _, r := range compiled {
		if r["outbound"] == "direct" && r["domain_suffix"] != nil {
			found = true
			if r["source_ip_cidr"] == nil || r["port"] == nil {
				t.Fatalf("dns direct rule lost AND matchers: %#v", r)
			}
		}
	}
	if !found {
		t.Fatal("dns direct rule with domain_suffix not found")
	}
}

func TestBuildRoutes_StructuredRemoteListURL(t *testing.T) {
	rules := buildRoutesTest(nil, []model.CustomRouteRule{{
		Match:  model.RouteMatch{DomainSuffixes: []string{"https://example.com/list.txt"}},
		Action: model.RouteAction{Type: "direct"},
	}}, nil)
	compiled, ok := rules["rules"].([]M)
	if !ok {
		t.Fatalf("rules = %#v", rules["rules"])
	}
	found := false
	for _, r := range compiled {
		if rs, ok := r["rule_set"].([]string); ok {
			for _, tag := range rs {
				if strings.HasPrefix(tag, "remote-list-") {
					found = true
				}
			}
		}
	}
	if !found {
		t.Fatal("remote list URL was not compiled to a rule_set")
	}
}

func TestBuildConfig_NormalizesOutboundTagReferences(t *testing.T) {
	nc := &panel.NodeConfig{
		Protocol:        "shadowsocks",
		ServerPort:      111,
		Cipher:          "aes-128-gcm",
		DefaultOutbound: "MYTAG",
		CustomOutbounds: []panel.OutboundConfig{
			{Tag: "MyTag", Protocol: "socks", Settings: map[string]any{"server": "1.2.3.4", "server_port": 1080}},
			{Tag: "MyChain", Protocol: "socks", ProxyTag: "MYTAG", Settings: map[string]any{"server": "1.2.3.5", "server_port": 1080}},
			{Tag: "MyProxy", Protocol: "socks", Settings: map[string]any{"server": "1.2.3.6", "server_port": 1080}},
		},
	}
	spec := testNodeSpec(nc)
	spec.CustomRouteRules = []model.CustomRouteRule{
		{Name: "panel-case", Match: model.RouteMatch{DomainSuffixes: []string{"proxied.example"}}, Action: model.RouteAction{Type: "route", Target: "MyProxy"}},
		{Name: "panel-case-padded", Match: model.RouteMatch{DomainSuffixes: []string{"proxied-padded.example"}}, Action: model.RouteAction{Type: "route", Target: " MYPROXY "}},
		{Name: "custom-case", Match: model.RouteMatch{DomainSuffixes: []string{"custom.example"}}, Action: model.RouteAction{Type: "route", Target: "MYTAG"}},
		{Name: "unmatched", Match: model.RouteMatch{DomainSuffixes: []string{"missing.example"}}, Action: model.RouteAction{Type: "route", Target: "NoSuchTag"}},
	}
	spec.CustomRoutes = []map[string]any{
		{"domain_suffix": []string{"raw.example"}, "outbound": "MYTAG"},
	}
	cfg := buildConfig(config.KernelConfig{LogLevel: "info"}, spec, testUsers, kernel.TLSCert{})

	actualTags := map[string]string{}
	outbounds := cfg["outbounds"].([]M)
	for _, ob := range outbounds {
		tag, _ := ob["tag"].(string)
		actualTags[strings.ToLower(strings.TrimSpace(tag))] = tag
	}
	for _, want := range []string{"mytag", "mychain", "myproxy"} {
		if actualTags[want] != want {
			t.Fatalf("outbound tag %q = %q, want %q", want, actualTags[want], want)
		}
	}

	route := cfg["route"].(M)
	if route["final"] != "mytag" {
		t.Errorf("route.final = %v, want mytag", route["final"])
	}

	byDomain := map[string]M{}
	for _, rule := range route["rules"].([]M) {
		if domains, ok := rule["domain_suffix"].([]string); ok {
			for _, domain := range domains {
				byDomain[domain] = rule
			}
		}
	}
	for _, domain := range []string{"proxied.example", "proxied-padded.example", "custom.example", "raw.example", "missing.example"} {
		if _, ok := byDomain[domain]; !ok {
			t.Fatalf("rule for %s not found", domain)
		}
	}
	if byDomain["proxied.example"]["outbound"] != "myproxy" {
		t.Errorf("proxied.example outbound = %v, want myproxy", byDomain["proxied.example"]["outbound"])
	}
	if byDomain["proxied-padded.example"]["outbound"] != "myproxy" {
		t.Errorf("proxied-padded.example outbound = %v, want myproxy", byDomain["proxied-padded.example"]["outbound"])
	}
	if byDomain["custom.example"]["outbound"] != "mytag" {
		t.Errorf("custom.example outbound = %v, want mytag", byDomain["custom.example"]["outbound"])
	}
	if byDomain["raw.example"]["outbound"] != "mytag" {
		t.Errorf("raw.example outbound = %v, want mytag", byDomain["raw.example"]["outbound"])
	}
	if byDomain["missing.example"]["outbound"] != "NoSuchTag" {
		t.Errorf("unmatched outbound = %v, want NoSuchTag", byDomain["missing.example"]["outbound"])
	}

	chainFound := false
	for _, ob := range outbounds {
		if ob["tag"] == "mychain" {
			chainFound = true
			if ob["detour"] != "mytag" {
				t.Errorf("chain detour = %v, want mytag", ob["detour"])
			}
		}
	}
	if !chainFound {
		t.Error("chain outbound not found")
	}
}

func TestOutboundConfigToSingbox_SnellServerPortAlias(t *testing.T) {
	ob := outboundConfigToSingbox(model.OutboundConfig{
		Tag:      "snell",
		Protocol: "snell",
		Settings: map[string]any{"server": "1.1.1.1", "serverPort": "9100", "psk": "k", "version": 6},
	})
	if _, exists := ob["serverPort"]; exists {
		t.Fatal("serverPort alias must be normalized away")
	}
	port, ok := ob["server_port"].(int)
	if !ok {
		t.Fatalf("server_port = %#v, want int", ob["server_port"])
	}
	if port != 9100 {
		t.Fatalf("server_port = %d, want 9100", port)
	}
}

func TestNormalizeOutboundSettingsDeterministic(t *testing.T) {
	settings := map[string]any{
		"server":      "example.com",
		"server_port": 1080,
		"serverPort":  "1080",
		"private_key": "private",
		"privateKey":  "private",
		"secret_key":  "secret",
		"secretKey":   "secret",
		"cipher":      "aes-128-gcm",
	}

	var want M
	for i := 0; i < 100; i++ {
		got := normalizeOutboundSettings(settings)
		if want == nil {
			want = got
		} else if !reflect.DeepEqual(got, want) {
			t.Fatalf("iteration %d produced unstable settings: got %#v, want %#v", i, got, want)
		}
		for _, alias := range []string{"serverPort", "privateKey", "secretKey"} {
			if _, exists := got[alias]; exists {
				t.Fatalf("iteration %d kept alias key %q: %#v", i, alias, got)
			}
		}
		if port, ok := got["server_port"].(int); !ok || port != 1080 {
			t.Fatalf("server_port = %#v, want int 1080", got["server_port"])
		}
		if got["private_key"] != "private" || got["secret_key"] != "secret" {
			t.Fatalf("canonical key values not preserved: %#v", got)
		}
	}

	// When an invalid conflict bypasses validation, the canonical key must win
	// deterministically instead of depending on Go map iteration order.
	conflicting := map[string]any{"server_port": 1080, "serverPort": 1081}
	for i := 0; i < 100; i++ {
		got := normalizeOutboundSettings(conflicting)
		if port, ok := got["server_port"].(int); !ok || port != 1080 {
			t.Fatalf("iteration %d server_port = %#v, want canonical value 1080", i, got["server_port"])
		}
	}
}

// J2b: an unknown action_value for action=proxy is a stale panel reference. It
// must skip only that rule (with a warning) rather than emit an outbound tag
// that does not exist in the final outbound list. Known tags, including group
// tags and the built-ins, must survive case/whitespace normalisation.
func TestBuildRoutesWithFinalSkipsUnknownProxyTag(t *testing.T) {
	var logs bytes.Buffer
	nlog.Init(&logs, slog.LevelDebug, false)
	t.Cleanup(func() { nlog.Init(os.Stdout, slog.LevelInfo, false) })

	tags := map[string]struct{}{
		"direct":     {},
		"block":      {},
		"custom-up":  {},
		"cb-group-1": {},
	}
	routes := []model.RouteRule{
		{ID: 1, Match: []string{"unknown.example"}, Action: "proxy", ActionValue: "missing-tag"},
		{ID: 2, Match: []string{"custom.example"}, Action: "proxy", ActionValue: "  CUSTOM-UP  "},
		{ID: 3, Match: []string{"group.example"}, Action: "proxy", ActionValue: "cb-group-1"},
		{ID: 4, Match: []string{"direct.example"}, Action: "direct"},
		{ID: 5, Match: []string{"block.example"}, Action: "block"},
		{ID: 6, Match: []string{"proxy-direct.example"}, Action: "proxy", ActionValue: "direct"},
		{ID: 7, Match: []string{"proxy-block.example"}, Action: "proxy", ActionValue: "block"},
		{ID: 8, Match: []string{"empty-value.example"}, Action: "proxy"},
	}

	route := buildRoutesWithFinal(routes, nil, nil, "custom-up", tags, newDNSUnlockCollector(""), false, false)
	assertMapValue(t, route, "final", "custom-up")

	rules := route["rules"].([]M)
	// Sniff + 2 front SSRF blocks + 5 passthrough rules + 2 direct rules
	// expanded to guarded 4-rule sequences. final is custom-up (not direct), so
	// no trailing final guard is appended.
	if len(rules) != 16 {
		t.Fatalf("rules count = %d, want 16 (sniff + 2 front SSRF + 5 + 2*4 guarded): %#v", len(rules), rules)
	}

	byDomain := make(map[string]string, len(rules))
	for _, rule := range rules {
		domains, _ := rule["domain_suffix"].([]string)
		outbound, _ := rule["outbound"].(string)
		for _, domain := range domains {
			byDomain[domain] = outbound
		}
	}
	if got, ok := byDomain["unknown.example"]; ok {
		t.Fatalf("unknown proxy tag rule was not skipped: outbound=%q", got)
	}
	for domain, want := range map[string]string{
		"custom.example":       "custom-up",
		"group.example":        "cb-group-1",
		"direct.example":       "direct",
		"block.example":        "block",
		"proxy-direct.example": "direct",
		"proxy-block.example":  "block",
		"empty-value.example":  "block",
	} {
		if got := byDomain[domain]; got != want {
			t.Errorf("outbound for %s = %q, want %q", domain, got, want)
		}
	}

	if got := logs.String(); !strings.Contains(got, "panel route: unknown outbound tag") || !strings.Contains(got, "missing-tag") {
		t.Fatalf("missing unknown-tag warning: %q", got)
	}
}
