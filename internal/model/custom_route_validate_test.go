package model

import (
	"strings"
	"testing"

	"github.com/hexllm/cbnode/internal/config"
)

func TestValidateCustomRouteRules(t *testing.T) {
	available := map[string]struct{}{"direct": {}, "block": {}, "warp": {}, "proxy": {}}
	tests := []struct {
		name    string
		rules   []CustomRouteRule
		kernel  string
		wantErr string
	}{
		{
			name: "valid route target",
			rules: []CustomRouteRule{{
				Match:  RouteMatch{DomainSuffixes: []string{"example.com"}, Ports: []string{"443"}, Networks: []string{"tcp"}},
				Action: RouteAction{Type: "route", Target: "warp"},
			}},
			kernel: "singbox",
		},
		{
			name:    "missing match",
			rules:   []CustomRouteRule{{Action: RouteAction{Type: "direct"}}},
			kernel:  "singbox",
			wantErr: "custom_route_rules[0].match is required",
		},
		{
			name:    "unknown target",
			rules:   []CustomRouteRule{{Match: RouteMatch{DomainSuffixes: []string{"example.com"}}, Action: RouteAction{Type: "route", Target: "missing"}}},
			kernel:  "singbox",
			wantErr: `custom_route_rules[0].action.target references unknown outbound "missing"`,
		},
		{
			name:    "route target required",
			rules:   []CustomRouteRule{{Match: RouteMatch{DomainSuffixes: []string{"example.com"}}, Action: RouteAction{Type: "route"}}},
			kernel:  "singbox",
			wantErr: "custom_route_rules[0].action.target is required when action.type is route",
		},
		{
			name:    "direct target forbidden",
			rules:   []CustomRouteRule{{Match: RouteMatch{DomainSuffixes: []string{"example.com"}}, Action: RouteAction{Type: "direct", Target: "warp"}}},
			kernel:  "singbox",
			wantErr: "custom_route_rules[0].action.target is only allowed when action.type is route",
		},
		{
			name:    "unsupported action",
			rules:   []CustomRouteRule{{Match: RouteMatch{DomainSuffixes: []string{"example.com"}}, Action: RouteAction{Type: "bogus"}}},
			kernel:  "singbox",
			wantErr: `custom_route_rules[0].action.type "bogus" is not supported by kernel "singbox"`,
		},
		{
			name:   "valid dns unlock",
			rules:  []CustomRouteRule{{Match: RouteMatch{DomainSuffixes: []string{"netflix.com"}}, Action: RouteAction{Type: "dns", Target: "1.2.3.4"}}},
			kernel: "singbox",
		},
		{
			name:   "valid dns unlock ipv6 port",
			rules:  []CustomRouteRule{{Match: RouteMatch{DomainSuffixes: []string{"netflix.com"}}, Action: RouteAction{Type: "dns", Target: "[2001:db8::1]:5353"}}},
			kernel: "singbox",
		},
		{
			name:    "dns target required",
			rules:   []CustomRouteRule{{Match: RouteMatch{DomainSuffixes: []string{"netflix.com"}}, Action: RouteAction{Type: "dns"}}},
			kernel:  "singbox",
			wantErr: "custom_route_rules[0].action.target is required when action.type is dns",
		},
		{
			name:    "dns target invalid IP",
			rules:   []CustomRouteRule{{Match: RouteMatch{DomainSuffixes: []string{"netflix.com"}}, Action: RouteAction{Type: "dns", Target: "not-an-ip"}}},
			kernel:  "singbox",
			wantErr: "is not a valid unlock DNS address",
		},
		{
			name:   "valid dns unlock DoH URL",
			rules:  []CustomRouteRule{{Match: RouteMatch{DomainSuffixes: []string{"netflix.com"}}, Action: RouteAction{Type: "dns", Target: "https://dns.example.com/dns-query"}}},
			kernel: "singbox",
		},
		{
			name:   "valid dns unlock DoH IP with port",
			rules:  []CustomRouteRule{{Match: RouteMatch{DomainSuffixes: []string{"netflix.com"}}, Action: RouteAction{Type: "dns", Target: "https://1.1.1.1:8443/custom"}}},
			kernel: "singbox",
		},
		{
			name:    "dns DoH rejects http scheme",
			rules:   []CustomRouteRule{{Match: RouteMatch{DomainSuffixes: []string{"netflix.com"}}, Action: RouteAction{Type: "dns", Target: "http://dns.example.com/dns-query"}}},
			kernel:  "singbox",
			wantErr: "is not a valid unlock DNS address",
		},
		{
			name:    "dns DoH rejects missing host",
			rules:   []CustomRouteRule{{Match: RouteMatch{DomainSuffixes: []string{"netflix.com"}}, Action: RouteAction{Type: "dns", Target: "https:///dns-query"}}},
			kernel:  "singbox",
			wantErr: "is not a valid unlock DNS address",
		},
		{
			name:    "dns DoH rejects invalid port",
			rules:   []CustomRouteRule{{Match: RouteMatch{DomainSuffixes: []string{"netflix.com"}}, Action: RouteAction{Type: "dns", Target: "https://dns.example.com:70000/dns-query"}}},
			kernel:  "singbox",
			wantErr: "is not a valid unlock DNS address",
		},
		{
			name: "valid cidrs including geoip",
			rules: []CustomRouteRule{{
				Match:  RouteMatch{IPCIDRs: []string{"10.0.0.0/8", "geoip:cn"}, SourceCIDRs: []string{"192.168.1.0/24"}, Networks: []string{"TCP"}},
				Action: RouteAction{Type: "direct"},
			}},
			kernel: "singbox",
		},
		{
			name:    "invalid ip cidr",
			rules:   []CustomRouteRule{{Match: RouteMatch{IPCIDRs: []string{"10.0.0.1"}}, Action: RouteAction{Type: "direct"}}},
			kernel:  "singbox",
			wantErr: `custom_route_rules[0].match.ip_cidrs contains invalid CIDR "10.0.0.1"`,
		},
		{
			name:    "invalid source cidr",
			rules:   []CustomRouteRule{{Match: RouteMatch{SourceCIDRs: []string{"not-a-cidr"}}, Action: RouteAction{Type: "direct"}}},
			kernel:  "singbox",
			wantErr: `custom_route_rules[0].match.source_cidrs contains invalid CIDR "not-a-cidr"`,
		},
		{
			name:    "geoip source cidr rejected",
			rules:   []CustomRouteRule{{Match: RouteMatch{SourceCIDRs: []string{"geoip:cn"}}, Action: RouteAction{Type: "direct"}}},
			kernel:  "singbox",
			wantErr: `custom_route_rules[0].match.source_cidrs does not support geoip: entries`,
		},
		{
			name:    "invalid port range",
			rules:   []CustomRouteRule{{Match: RouteMatch{Ports: []string{"2000-1000"}}, Action: RouteAction{Type: "direct"}}},
			kernel:  "singbox",
			wantErr: `custom_route_rules[0].match.ports contains invalid port range "2000-1000"`,
		},
		{
			name:    "invalid network",
			rules:   []CustomRouteRule{{Match: RouteMatch{Networks: []string{"icmp"}}, Action: RouteAction{Type: "direct"}}},
			kernel:  "singbox",
			wantErr: `custom_route_rules[0].match.networks contains unsupported network "icmp"`,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateCustomRouteRules(tc.rules, tc.kernel, available)
			if tc.wantErr == "" && err != nil {
				t.Fatalf("expected no error, got %v", err)
			}
			if tc.wantErr != "" {
				if err == nil {
					t.Fatal("expected error, got nil")
				}
				if !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("unexpected error: %v", err)
				}
			}
		})
	}
}

// A DNS unlock rule must carry at least one destination matcher that the DNS
// stage can evaluate. Source/port/network-only rules cannot be represented in
// sing-box DNS rules and must fail validation instead of compiling to nothing.
func TestValidateCustomRouteRulesRejectsDNSSourceOnly(t *testing.T) {
	available := map[string]struct{}{"direct": {}, "block": {}, "warp": {}, "proxy": {}}
	dnsAction := RouteAction{Type: "dns", Target: "1.2.3.4"}

	rejected := []struct {
		name  string
		match RouteMatch
	}{
		{name: "source cidrs only", match: RouteMatch{SourceCIDRs: []string{"192.0.2.0/24"}}},
		{name: "ports only", match: RouteMatch{Ports: []string{"443"}}},
		{name: "networks only", match: RouteMatch{Networks: []string{"tcp"}}},
		{name: "source ports only", match: RouteMatch{SourcePorts: []string{"1024-65535"}}},
		{name: "blank destination entries", match: RouteMatch{
			Domains:        []string{" "},
			DomainSuffixes: []string{""},
			IPCIDRs:        []string{"  "},
			Ports:          []string{"443"},
		}},
	}
	for _, tc := range rejected {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateCustomRouteRules([]CustomRouteRule{{
				Match:  tc.match,
				Action: dnsAction,
			}}, "singbox", available)
			if err == nil {
				t.Fatal("expected a validation error, got nil")
			}
			want := "custom_route_rules[0]: dns action requires domains, domain_suffixes, or ip_cidrs; source, port, and network constraints alone cannot be expressed in DNS rules"
			if tc.name == "source cidrs only" {
				if err.Error() != want {
					t.Fatalf("unexpected error:\n got: %v\nwant: %s", err, want)
				}
				return
			}
			if !strings.Contains(err.Error(), "dns action requires") {
				t.Fatalf("unexpected error: %v", err)
			}
		})
	}

	accepted := []struct {
		name  string
		match RouteMatch
	}{
		{name: "domains", match: RouteMatch{Domains: []string{"api.example.com"}}},
		{name: "domain suffixes", match: RouteMatch{DomainSuffixes: []string{"example.com"}}},
		{name: "ip cidrs", match: RouteMatch{IPCIDRs: []string{"192.0.2.0/24"}}},
		{name: "geosite counts as domain destination", match: RouteMatch{Domains: []string{"geosite:netflix"}}},
		{name: "geoip counts as cidr destination", match: RouteMatch{IPCIDRs: []string{"geoip:cn"}}},
		{name: "destination plus source and port constraints", match: RouteMatch{
			DomainSuffixes: []string{"example.com"},
			Ports:          []string{"443"},
			Networks:       []string{"tcp"},
			SourceCIDRs:    []string{"192.0.2.0/24"},
			SourcePorts:    []string{"1024-65535"},
		}},
	}
	for _, tc := range accepted {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateCustomRouteRules([]CustomRouteRule{{
				Match:  tc.match,
				Action: dnsAction,
			}}, "singbox", available)
			if err != nil {
				t.Fatalf("expected no error, got %v", err)
			}
		})
	}

	// The production node-spec validation path (used by the panel entry point)
	// must surface the same error rather than accepting and silently dropping
	// the rule at compile time.
	t.Run("production ValidateNodeSpec entry", func(t *testing.T) {
		err := ValidateNodeSpec(&NodeSpec{
			CustomRouteRules: []CustomRouteRule{{
				Match:  RouteMatch{SourceCIDRs: []string{"192.0.2.0/24"}},
				Action: dnsAction,
			}},
		}, config.KernelConfig{})
		if err == nil {
			t.Fatal("expected ValidateNodeSpec to reject a source-only DNS rule")
		}
		if !strings.Contains(err.Error(), "dns action requires") {
			t.Fatalf("unexpected error: %v", err)
		}
	})
}

// ValidUnlockDNSAddress must accept the same DoH URL forms as the kernel's
// parseDNSUnlockValue (https only, host required, port 1..65535, no
// userinfo/query/fragment) while keeping plain IP / IP:port support.
func TestValidUnlockDNSAddress(t *testing.T) {
	valid := []string{
		"1.2.3.4",
		"1.2.3.4:5353",
		"2001:db8::1",
		"[2001:db8::1]:53",
		"https://dns.example.com/dns-query",
		"https://dns.example.com",
		"https://dns.example.com:8443/custom/path",
		"https://1.1.1.1/dns-query",
		"https://[2001:db8::1]:443/dns-query",
		"HTTPS://dns.example.com/dns-query",
		"https://dns.example.com./dns-query",
	}
	for _, s := range valid {
		if !ValidUnlockDNSAddress(s) {
			t.Errorf("expected %q to be valid", s)
		}
	}
	invalid := []string{
		"",
		"not-an-ip",
		"1.2.3.4:0",
		"1.2.3.4:70000",
		"dns.example.com:53", // UDP form requires an IP literal
		"http://dns.example.com/dns-query",
		"https://",
		"https:///dns-query",
		"https://dns.example.com:0/dns-query",
		"https://dns.example.com:70000/dns-query",
		"https://dns.example.com:notaport/dns-query",
		"https://user:pass@dns.example.com/dns-query",
		"https://dns.example.com/dns-query?x=1",
		"https://dns.example.com/dns-query#frag",
		"https://bad_host.example/dns-query",
		"https://-bad.example/dns-query",
	}
	for _, s := range invalid {
		if ValidUnlockDNSAddress(s) {
			t.Errorf("expected %q to be invalid", s)
		}
	}
}
