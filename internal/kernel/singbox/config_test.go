package singbox

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"os"
	"path/filepath"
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

func TestBuildInbound_Trojan_Reality(t *testing.T) {
	nc := &panel.NodeConfig{
		Protocol:   "trojan",
		ServerPort: 443,
		TLS:        2,
		TLSSettings: map[string]interface{}{
			"private_key": "test-private-key",
			"dest":        "gateway.example.com:8443",
			"server_name": "cdn.example.com",
		},
	}
	inbound := buildInbound(testNodeSpec(nc), testUsers, kernel.TLSCert{})
	tls := inbound["tls"].(M)
	assertMapValue(t, tls, "enabled", true)
	assertMapValue(t, tls, "server_name", "cdn.example.com")

	reality := tls["reality"].(M)
	assertMapValue(t, reality, "enabled", true)
	assertMapValue(t, reality, "private_key", "test-private-key")

	handshake := reality["handshake"].(M)
	assertMapValue(t, handshake, "server", "gateway.example.com")
	assertMapValue(t, handshake, "server_port", 8443)
}

func TestBuildInbound_Trojan_NoTLS(t *testing.T) {
	nc := &panel.NodeConfig{
		Protocol:   "trojan",
		ServerPort: 80,
		TLS:        0,
	}
	inbound := buildInbound(testNodeSpec(nc), testUsers, kernel.TLSCert{})
	// Without certificate paths there is no TLS layer; sing-box trojan needs certs or Reality.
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

func TestBuildInbound_Trojan_Reality_ShortIDArray(t *testing.T) {
	nc := &panel.NodeConfig{
		Protocol:   "trojan",
		ServerPort: 443,
		TLS:        2,
		TLSSettings: map[string]interface{}{
			"private_key": "pk",
			"short_id":    []interface{}{"id1", "id2"},
			"dest":        "example.com",
		},
	}
	inbound := buildInbound(testNodeSpec(nc), testUsers, kernel.TLSCert{})
	reality := inbound["tls"].(M)["reality"].(M)
	ids := reality["short_id"].([]string)
	if len(ids) != 2 {
		t.Errorf("short_id: got %d entries, want 2", len(ids))
	}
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
	kcfg := config.KernelConfig{
		LogLevel: "info",
		CustomOutbound: []map[string]any{
			{"tag": "block", "type": "dns"}, // Local static override
		},
	}
	nc := &panel.NodeConfig{
		Protocol:   "shadowsocks",
		ServerPort: 111,
		Cipher:     "aes-128-gcm",
		CustomOutbounds: []panel.OutboundConfig{
			{Tag: "direct", Protocol: "socks", Settings: map[string]any{"address": "1.2.3.4"}}, // Panel override
		},
	}

	cfg := buildConfig(kcfg, testNodeSpec(nc), testUsers, kernel.TLSCert{})
	outbounds := cfg["outbounds"].([]M)

	// We have 2 overrides in input, so we should have exactly 2 outbounds total
	// (no auto-generated defaults for these tags)
	if len(outbounds) != 2 {
		t.Errorf("outbounds: got %d, want 2", len(outbounds))
	}

	foundDirect := false
	foundBlock := false

	for _, o := range outbounds {
		tag := o["tag"].(string)
		if tag == "direct" {
			foundDirect = true
			if o["type"] != "socks" {
				t.Errorf("expected 'direct' outbound to be type 'socks' (panel priority), got %v", o["type"])
			}
		}
		if tag == "block" {
			foundBlock = true
			if o["type"] != "dns" {
				t.Errorf("expected 'block' outbound to be type 'dns' (static config priority), got %v", o["type"])
			}
		}
	}

	if !foundDirect || !foundBlock {
		t.Errorf("missing outbounds: direct=%v, block=%v", foundDirect, foundBlock)
	}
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
	route := buildRoutes(nil, nil, nil)
	assertMapValue(t, route, "final", "direct")

	rules := route["rules"].([]M)
	if len(rules) < 3 {
		t.Fatalf("expected sniff + at least 2 default rules, got %d", len(rules))
	}
	assertMapValue(t, rules[0], "action", "sniff")
	assertMapValue(t, rules[1], "outbound", "block")
	assertMapValue(t, rules[2], "outbound", "block")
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

	// Business rules follow the two reject rules. The built-in SSRF blocks sit
	// between them and panel routes, so locate the panel rule by content.
	var business M
	for _, rule := range rules[3:] {
		suffixes, ok := rule["domain_suffix"].([]string)
		if ok && slices.Contains(suffixes, "business.example") {
			business = rule
			break
		}
	}
	if business == nil {
		t.Fatalf("panel business rule not found after protocol reject rules: %#v", rules)
	}
	assertMapValue(t, business, "outbound", "direct")
}

// No panel/custom routes still yields sniff plus the enabled protocol blocks.
func TestBuildRoutes_ProtocolBlocksWithoutRoutes(t *testing.T) {
	route := buildRoutesWithFinal(nil, nil, nil, "", nil, newDNSUnlockCollector(""), true, true)
	rules := route["rules"].([]M)

	// sniff + BitTorrent reject + WebRTC reject + two SSRF blocks.
	if len(rules) != 5 {
		t.Fatalf("rules count: got %d, want 5: %#v", len(rules), rules)
	}
	assertSniffRule(t, rules[0], []string{"tls", "http", "quic", "bittorrent", "stun", "dtls"})
	assertProtocolRejectRule(t, rules[1], []string{"bittorrent"})
	assertProtocolRejectRule(t, rules[2], []string{"stun", "dtls"})
	assertMapValue(t, rules[3], "outbound", "block")
	assertMapValue(t, rules[4], "outbound", "block")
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
	route := buildRoutes(testRouteRules(rules), nil, nil)
	allRules := route["rules"].([]M)

	if len(allRules) != 6 {
		t.Fatalf("rules count: got %d, want 6", len(allRules))
	}

	assertMapValue(t, allRules[3], "outbound", "block")
	if _, ok := allRules[3]["domain_suffix"]; !ok {
		t.Error("domain rule should use domain_suffix")
	}

	assertMapValue(t, allRules[4], "outbound", "block")
	if _, ok := allRules[4]["ip_cidr"]; !ok {
		t.Error("IP rule should use ip_cidr")
	}
}

func TestBuildRoutes_MultiMatch(t *testing.T) {
	// A single route with mixed domain + CIDR matches should produce separate rules
	// Wildcard *.evil.com should become evil.com for domain_suffix
	rules := []panel.RouteRule{
		{ID: 1, Match: []string{"*.evil.com", "bad.org", "192.168.1.0/24"}, Action: "block"},
		{ID: 2, Match: []string{"*.bypass.com"}, Action: "direct"},
	}
	route := buildRoutes(testRouteRules(rules), nil, nil)
	allRules := route["rules"].([]M)

	// sniff + 2 default private-IP rules + 1 domain rule + 1 CIDR rule + 1 domain rule = 6
	if len(allRules) != 6 {
		t.Fatalf("rules count: got %d, want 6", len(allRules))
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

	// Rule #5 (index 5): direct rule (wildcard stripped)
	directDomains := allRules[5]["domain_suffix"].([]string)
	if len(directDomains) != 1 || directDomains[0] != "bypass.com" {
		t.Errorf("direct domain_suffix: got %v, want [bypass.com]", directDomains)
	}
	assertMapValue(t, allRules[5], "outbound", "direct")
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
	route := buildRoutes(nil, customRules, nil)
	allRules := route["rules"].([]M)
	// ONE combined AND rule (all match fields merged) + sniff + 2 front SSRF blocks.
	if len(allRules) != 4 {
		t.Fatalf("rules count: got %d, want 4", len(allRules))
	}
	combined := allRules[1]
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
			route := buildRoutes(nil, []model.CustomRouteRule{{
				Match:  tc.match,
				Action: model.RouteAction{Type: "route", Target: "proxy-out"},
			}}, nil)
			allRules := route["rules"].([]M)
			if len(allRules) != 4 {
				t.Fatalf("expected exactly one compiled rule besides sniff and SSRF blocks, got %d: %#v", len(allRules)-3, allRules)
			}
			combined := allRules[1]
			for _, key := range tc.keys {
				if _, ok := combined[key]; !ok {
					t.Fatalf("combined rule missing AND key %q: %#v", key, combined)
				}
			}
			assertMapValue(t, combined, "outbound", "proxy-out")
		})
	}
}

// Plain entries mixed with geosite:/geoip: keep same-kind lists merged, and
// every emitted sub-rule still carries the cross-field AND conditions.
func TestBuildRoutes_CustomRuleGeoMixKeepsANDFields(t *testing.T) {
	route := buildRoutes(nil, []model.CustomRouteRule{{
		Match: model.RouteMatch{
			Domains: []string{"a.example", "geosite:netflix"},
			Ports:   []string{"443"},
		},
		Action: model.RouteAction{Type: "direct"},
	}}, nil)
	allRules := route["rules"].([]M)
	// sniff + plain branch + geo branch + 2 SSRF blocks.
	if len(allRules) != 5 {
		t.Fatalf("rules count: got %d, want 5: %#v", len(allRules), allRules)
	}
	plain, geo := allRules[1], allRules[2]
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
}

func TestBuildRoutes_StructuredCustomRulesRemainFirst(t *testing.T) {
	raw := []map[string]any{{"domain": []string{"raw.example.com"}, "outbound": "raw-tag"}}
	custom := []model.CustomRouteRule{{
		Match:  model.RouteMatch{DomainSuffixes: []string{"structured.example"}},
		Action: model.RouteAction{Type: "direct"},
	}}
	route := buildRoutes(nil, custom, raw)
	allRules := route["rules"].([]M)
	if allRules[1]["outbound"] != "direct" {
		t.Fatalf("expected structured route first after sniff, got %v", allRules[1]["outbound"])
	}
	if allRules[2]["outbound"] != "raw-tag" {
		t.Fatalf("expected raw custom route second after sniff, got %v", allRules[2]["outbound"])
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
	route := buildRoutes(nil, custom, nil)
	allRules := route["rules"].([]M)
	// sniff + 2 front private-IP blocks + per domain: resolve + 2 SSRF blocks + direct.
	if len(allRules) != 11 {
		t.Fatalf("rules count: got %d, want 11", len(allRules))
	}
	assertMapValue(t, allRules[3], "action", "resolve")
	assertMapValue(t, allRules[3], "domain_suffix", []string{"a.example"})
	assertMapValue(t, allRules[6], "outbound", "direct")
	assertMapValue(t, allRules[7], "action", "resolve")
	assertMapValue(t, allRules[10], "outbound", "direct")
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
	route := buildRoutes(panelRoutes, nil, nil)
	allRules := route["rules"].([]M)
	foundResolve := false
	for _, r := range allRules {
		if r["action"] == "resolve" {
			foundResolve = true
		}
	}
	if !foundResolve {
		t.Fatalf("expected a resolve rule for panel dns action: %#v", allRules)
	}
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

	// sniff + 2 private-IP blocks + domain_suffix + ip_cidr + rule_set
	if len(rules) != 6 {
		t.Fatalf("rules count: got %d, want 6", len(rules))
	}
	assertNoGeoMatchEntries(t, rules)
	assertMapValue(t, rules[3], "domain_suffix", []string{"ads.example.com"})
	assertMapValue(t, rules[4], "ip_cidr", []string{"203.0.113.0/24"})
	assertMapValue(t, rules[5], "rule_set", []string{"geoip-cn", "geosite-category-ads-all"})
	assertMapValue(t, rules[5], "outbound", "block")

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

	// AND semantics: sniff + one plain branch (domain + domain_suffix + ip_cidr) +
	// one merged rule_set branch + 2 private-IP blocks.
	if len(rules) != 5 {
		t.Fatalf("rules count: got %d, want 5", len(rules))
	}
	assertNoGeoMatchEntries(t, rules)
	assertMapValue(t, rules[1], "domain", []string{"full.example.com"})
	assertMapValue(t, rules[1], "domain_suffix", []string{"example.org"})
	assertMapValue(t, rules[1], "ip_cidr", []string{"1.1.1.0/24"})
	assertMapValue(t, rules[2], "rule_set", []string{"geosite-netflix", "geoip-us"})
	assertMapValue(t, rules[2], "outbound", "direct")

	ruleSets := route["rule_set"].([]M)
	if len(ruleSets) != 2 {
		t.Fatalf("rule_set count: got %d, want 2", len(ruleSets))
	}
	assertMapValue(t, ruleSets[0], "tag", "geoip-us")
	assertMapValue(t, ruleSets[0], "url", "https://raw.githubusercontent.com/SagerNet/sing-geoip/rule-set/geoip-us.srs")
	assertMapValue(t, ruleSets[1], "tag", "geosite-netflix")
	assertMapValue(t, ruleSets[1], "url", "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-netflix.srs")
}

func TestBuildConfig_GeoRuleSetNotDuplicatedWhenDeclared(t *testing.T) {
	dir := t.TempDir()
	customPath := filepath.Join(dir, "custom.json")
	customJSON := `{
		"route": {
			"rule_set": [
				{"tag": "geoip-cn", "type": "local", "format": "binary", "path": "/data/geoip-cn.srs"}
			]
		}
	}`
	if err := os.WriteFile(customPath, []byte(customJSON), 0o600); err != nil {
		t.Fatalf("write custom config: %v", err)
	}
	nc := &panel.NodeConfig{
		Protocol:   "shadowsocks",
		ServerPort: 111,
		Cipher:     "aes-128-gcm",
		Routes: []panel.RouteRule{
			{ID: 1, Match: []string{"geoip:cn", "geoip:us"}, Action: "direct"},
		},
	}
	kcfg := config.KernelConfig{LogLevel: "info", ConfigDir: dir, CustomConfig: customPath}
	cfg := buildConfig(kcfg, testNodeSpec(nc), testUsers, kernel.TLSCert{})
	route := cfg["route"].(M)

	ruleSets := route["rule_set"].([]M)
	if len(ruleSets) != 2 {
		t.Fatalf("rule_set count: got %d, want 2 (declared geoip-cn + auto geoip-us)", len(ruleSets))
	}
	// The user declaration is kept as-is (not overridden, not duplicated).
	assertMapValue(t, ruleSets[0], "tag", "geoip-cn")
	assertMapValue(t, ruleSets[0], "type", "local")
	assertMapValue(t, ruleSets[0], "path", "/data/geoip-cn.srs")
	assertMapValue(t, ruleSets[1], "tag", "geoip-us")
	assertMapValue(t, ruleSets[1], "type", "remote")
	assertMapValue(t, ruleSets[1], "url", "https://raw.githubusercontent.com/SagerNet/sing-geoip/rule-set/geoip-us.srs")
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
	route := buildRoutes([]model.RouteRule{
		{ID: 1, Match: []string{" GEOIP:CN ", "Geosite:Category-Ads-All", "geoip:", "geosite:  ", "plain.example.com"}, Action: "direct"},
	}, nil, nil)
	rules := route["rules"].([]M)

	// sniff + 2 private-IP blocks + domain_suffix + rule_set (empty codes skipped)
	if len(rules) != 5 {
		t.Fatalf("rules count: got %d, want 5", len(rules))
	}
	assertNoGeoMatchEntries(t, rules)
	assertMapValue(t, rules[3], "domain_suffix", []string{"plain.example.com"})
	assertMapValue(t, rules[4], "rule_set", []string{"geoip-cn", "geosite-category-ads-all"})
	assertMapValue(t, rules[4], "outbound", "direct")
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
	for _, proto := range []string{"vmess", "vless", "hysteria", "tuic", "naive", "socks", "http", "mieru"} {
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
	rules := buildRoutes(nil, []model.CustomRouteRule{{
		Match:  model.RouteMatch{Networks: []string{"TCP", " udp "}},
		Action: model.RouteAction{Type: "direct"},
	}}, nil)
	compiled, ok := rules["rules"].([]M)
	if !ok || len(compiled) < 2 {
		t.Fatalf("compiled rules = %#v, want at least two rules", rules["rules"])
	}
	networks, ok := compiled[1]["network"].([]string)
	if !ok {
		t.Fatalf("network = %#v, want []string", compiled[1]["network"])
	}
	if len(networks) != 2 || networks[0] != "tcp" || networks[1] != "udp" {
		t.Fatalf("network = %v, want [tcp udp]", networks)
	}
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
	rules := buildRoutes(nil, []model.CustomRouteRule{{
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
	rules := buildRoutes(nil, []model.CustomRouteRule{{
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
	dir := t.TempDir()
	customPath := filepath.Join(dir, "custom.json")
	customJSON := `{
		"outbounds": [
			{"type": "socks", "tag": "MyTag", "server": "1.2.3.4", "server_port": 1080},
			{"type": "socks", "tag": "chain", "server": "1.2.3.5", "server_port": 1080, "detour": "mytag"}
		],
		"route": {"final": "MYTAG"}
	}`
	if err := os.WriteFile(customPath, []byte(customJSON), 0o600); err != nil {
		t.Fatalf("write custom config: %v", err)
	}

	nc := &panel.NodeConfig{
		Protocol:   "shadowsocks",
		ServerPort: 111,
		Cipher:     "aes-128-gcm",
		CustomOutbounds: []panel.OutboundConfig{
			{Tag: "MyProxy", Protocol: "socks", Settings: map[string]any{"server": "1.2.3.6", "serverPort": 1080}},
		},
	}
	spec := testNodeSpec(nc)
	spec.CustomRouteRules = []model.CustomRouteRule{
		{Name: "panel-case", Match: model.RouteMatch{DomainSuffixes: []string{"proxied.example"}}, Action: model.RouteAction{Type: "route", Target: "MyProxy"}},
		{Name: "panel-case-padded", Match: model.RouteMatch{DomainSuffixes: []string{"proxied-padded.example"}}, Action: model.RouteAction{Type: "route", Target: " MYPROXY "}},
		{Name: "custom-case", Match: model.RouteMatch{DomainSuffixes: []string{"custom.example"}}, Action: model.RouteAction{Type: "route", Target: "MyTag"}},
		{Name: "unmatched", Match: model.RouteMatch{DomainSuffixes: []string{"missing.example"}}, Action: model.RouteAction{Type: "route", Target: "NoSuchTag"}},
	}
	kcfg := config.KernelConfig{LogLevel: "info", ConfigDir: dir, CustomConfig: customPath}
	cfg := buildConfig(kcfg, spec, testUsers, kernel.TLSCert{})

	actualTags := map[string]string{}
	outbounds := cfg["outbounds"].([]M)
	for _, ob := range outbounds {
		tag, _ := ob["tag"].(string)
		actualTags[strings.ToLower(strings.TrimSpace(tag))] = tag
	}
	if actualTags["myproxy"] != "myproxy" {
		t.Fatalf("panel outbound tag = %q, want myproxy", actualTags["myproxy"])
	}
	if actualTags["mytag"] != "MyTag" {
		t.Fatalf("custom_config outbound tag = %q, want MyTag", actualTags["mytag"])
	}

	route := cfg["route"].(M)
	if route["final"] != "MyTag" {
		t.Errorf("route.final = %v, want MyTag", route["final"])
	}

	byDomain := map[string]M{}
	for _, rule := range route["rules"].([]M) {
		if domains, ok := rule["domain_suffix"].([]string); ok {
			for _, domain := range domains {
				byDomain[domain] = rule
			}
		}
	}
	for _, domain := range []string{"proxied.example", "proxied-padded.example", "custom.example", "missing.example"} {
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
	if byDomain["custom.example"]["outbound"] != "MyTag" {
		t.Errorf("custom.example outbound = %v, want MyTag", byDomain["custom.example"]["outbound"])
	}
	if byDomain["missing.example"]["outbound"] != "NoSuchTag" {
		t.Errorf("unmatched outbound = %v, want NoSuchTag", byDomain["missing.example"]["outbound"])
	}

	chainFound := false
	for _, ob := range outbounds {
		if ob["tag"] == "chain" {
			chainFound = true
			if ob["detour"] != "MyTag" {
				t.Errorf("chain detour = %v, want MyTag", ob["detour"])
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

func TestBuildRealityConfig_IPv6Dest(t *testing.T) {
	tests := []struct {
		name       string
		dest       string
		serverPort int
		wantServer string
		wantPort   int
		wantNoHS   bool
	}{
		{name: "bare IPv6 default port", dest: "2001:db8::1", wantServer: "2001:db8::1", wantPort: 443},
		{name: "bare IPv6 settings port", dest: "2001:db8::1", serverPort: 8443, wantServer: "2001:db8::1", wantPort: 8443},
		{name: "bracketed IPv6 with port", dest: "[2001:db8::1]:8443", wantServer: "2001:db8::1", wantPort: 8443},
		{name: "bracketed IPv6 without port", dest: "[2001:db8::1]", wantServer: "2001:db8::1", wantPort: 443},
		{name: "invalid multi colon", dest: "bad::dest::x", wantNoHS: true},
		{name: "invalid port", dest: "example.com:70000", wantNoHS: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			settings := map[string]any{
				"private_key": "test-private-key",
				"dest":        tc.dest,
			}
			if tc.serverPort != 0 {
				settings["server_port"] = tc.serverPort
			}
			tls := buildRealityConfig(&model.NodeSpec{TLSSettings: settings})
			reality, ok := tls["reality"].(M)
			if !ok {
				t.Fatalf("reality missing from tls: %#v", tls)
			}
			handshake, exists := reality["handshake"]
			if tc.wantNoHS {
				if exists {
					t.Fatalf("invalid dest %q produced handshake: %#v", tc.dest, handshake)
				}
				return
			}
			hs, ok := handshake.(M)
			if !ok {
				t.Fatalf("handshake = %#v, want map", handshake)
			}
			assertMapValue(t, hs, "server", tc.wantServer)
			assertMapValue(t, hs, "server_port", tc.wantPort)
		})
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
	// Sniff plus two SSRF blocks plus the seven rules that were not skipped.
	if len(rules) != 10 {
		t.Fatalf("rules count = %d, want 10 (sniff + 2 SSRF + 7 compiled): %v", len(rules), rules)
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
