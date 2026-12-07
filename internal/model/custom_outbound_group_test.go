package model

import (
	"strings"
	"testing"
)

func TestValidateCustomOutboundGroups(t *testing.T) {
	exit := func(tag string) OutboundConfig {
		return OutboundConfig{Tag: tag, Protocol: "socks", Settings: map[string]any{"server": "1.1.1.1", "server_port": 1080}}
	}

	tests := []struct {
		name      string
		outbounds []OutboundConfig
		wantErr   string
	}{
		{
			name: "valid fallback with concrete member and direct",
			outbounds: []OutboundConfig{
				exit("exit1"),
				{Tag: "cb-group", Protocol: "fallback", Settings: map[string]any{"members": []any{"EXIT1", "direct"}, "cooldown_seconds": 30}},
			},
		},
		{
			name: "valid urltest with defaults",
			outbounds: []OutboundConfig{
				exit("exit1"),
				{Tag: "cb-url", Protocol: "urltest", Settings: map[string]any{"outbounds": []string{"exit1"}}},
			},
		},
		{
			name: "valid urltest full settings",
			outbounds: []OutboundConfig{
				exit("exit1"),
				exit("exit2"),
				{Tag: "cb-url", Protocol: "urltest", Settings: map[string]any{
					"outbounds": []any{"exit1", "exit2"},
					"url":       "https://example.com/generate_204",
					"interval":  "3m",
					"tolerance": 50,
				}},
			},
		},
		{
			name: "group may reference a later group without a cycle",
			outbounds: []OutboundConfig{
				{Tag: "group-a", Protocol: "fallback", Settings: map[string]any{"members": []any{"group-b"}}},
				{Tag: "group-b", Protocol: "urltest", Settings: map[string]any{"outbounds": []any{"direct"}}},
			},
		},
		{
			name: "fallback empty members",
			outbounds: []OutboundConfig{
				{Tag: "group", Protocol: "fallback", Settings: map[string]any{"members": []any{}}},
			},
			wantErr: "must not be empty",
		},
		{
			name: "urltest missing outbounds",
			outbounds: []OutboundConfig{
				{Tag: "group", Protocol: "urltest", Settings: map[string]any{"url": "http://example.com/generate_204"}},
			},
			wantErr: "settings.outbounds is required",
		},
		{
			name: "fallback duplicate members case-insensitive",
			outbounds: []OutboundConfig{
				exit("exit1"),
				{Tag: "group", Protocol: "fallback", Settings: map[string]any{"members": []any{"exit1", "EXIT1"}}},
			},
			wantErr: `duplicate outbound "exit1"`,
		},
		{
			name: "urltest duplicate members",
			outbounds: []OutboundConfig{
				exit("exit1"),
				{Tag: "group", Protocol: "urltest", Settings: map[string]any{"outbounds": []any{"exit1", "exit1"}}},
			},
			wantErr: `duplicate outbound "exit1"`,
		},
		{
			name: "fallback self reference",
			outbounds: []OutboundConfig{
				{Tag: "group", Protocol: "fallback", Settings: map[string]any{"members": []any{"group"}}},
			},
			wantErr: "must not reference the group itself",
		},
		{
			name: "urltest self reference",
			outbounds: []OutboundConfig{
				{Tag: "group", Protocol: "urltest", Settings: map[string]any{"outbounds": []any{"GROUP"}}},
			},
			wantErr: "must not reference the group itself",
		},
		{
			name: "fallback unknown member",
			outbounds: []OutboundConfig{
				{Tag: "group", Protocol: "fallback", Settings: map[string]any{"members": []any{"missing"}}},
			},
			wantErr: `references unknown outbound "missing"`,
		},
		{
			name: "urltest unknown member",
			outbounds: []OutboundConfig{
				{Tag: "group", Protocol: "urltest", Settings: map[string]any{"outbounds": []any{"missing"}}},
			},
			wantErr: `references unknown outbound "missing"`,
		},
		{
			name: "fallback cycle",
			outbounds: []OutboundConfig{
				{Tag: "a", Protocol: "fallback", Settings: map[string]any{"members": []any{"b"}}},
				{Tag: "b", Protocol: "fallback", Settings: map[string]any{"members": []any{"a"}}},
			},
			wantErr: "group cycle detected",
		},
		{
			name: "urltest cycle",
			outbounds: []OutboundConfig{
				{Tag: "a", Protocol: "urltest", Settings: map[string]any{"outbounds": []any{"b"}}},
				{Tag: "b", Protocol: "urltest", Settings: map[string]any{"outbounds": []any{"a"}}},
			},
			wantErr: "group cycle detected",
		},
		{
			name: "mixed fallback/urltest cycle",
			outbounds: []OutboundConfig{
				{Tag: "a", Protocol: "fallback", Settings: map[string]any{"members": []any{"b"}}},
				{Tag: "b", Protocol: "urltest", Settings: map[string]any{"outbounds": []any{"c"}}},
				{Tag: "c", Protocol: "fallback", Settings: map[string]any{"members": []any{"a"}}},
			},
			wantErr: "group cycle detected",
		},
		{
			name: "urltest ftp url rejected",
			outbounds: []OutboundConfig{
				{Tag: "group", Protocol: "urltest", Settings: map[string]any{"outbounds": []any{"direct"}, "url": "ftp://example.com/generate_204"}},
			},
			wantErr: "must use http or https",
		},
		{
			name: "urltest url without host rejected",
			outbounds: []OutboundConfig{
				{Tag: "group", Protocol: "urltest", Settings: map[string]any{"outbounds": []any{"direct"}, "url": "http:///generate_204"}},
			},
			wantErr: "is not a valid URL",
		},
		{
			name: "urltest interval too small",
			outbounds: []OutboundConfig{
				{Tag: "group", Protocol: "urltest", Settings: map[string]any{"outbounds": []any{"direct"}, "interval": "1s"}},
			},
			wantErr: "settings.interval must be between",
		},
		{
			name: "urltest interval too large",
			outbounds: []OutboundConfig{
				{Tag: "group", Protocol: "urltest", Settings: map[string]any{"outbounds": []any{"direct"}, "interval": "1h"}},
			},
			wantErr: "settings.interval must be between",
		},
		{
			name: "urltest interval garbage",
			outbounds: []OutboundConfig{
				{Tag: "group", Protocol: "urltest", Settings: map[string]any{"outbounds": []any{"direct"}, "interval": "soon"}},
			},
			wantErr: "settings.interval must be a duration",
		},
		{
			name: "urltest tolerance zero",
			outbounds: []OutboundConfig{
				{Tag: "group", Protocol: "urltest", Settings: map[string]any{"outbounds": []any{"direct"}, "tolerance": 0}},
			},
			wantErr: "settings.tolerance must be between",
		},
		{
			name: "urltest tolerance too large",
			outbounds: []OutboundConfig{
				{Tag: "group", Protocol: "urltest", Settings: map[string]any{"outbounds": []any{"direct"}, "tolerance": 70000}},
			},
			wantErr: "settings.tolerance must be between",
		},
		{
			name: "urltest tolerance fractional",
			outbounds: []OutboundConfig{
				{Tag: "group", Protocol: "urltest", Settings: map[string]any{"outbounds": []any{"direct"}, "tolerance": 1.5}},
			},
			wantErr: "settings.tolerance must be an integer",
		},
		{
			name: "fallback negative cooldown",
			outbounds: []OutboundConfig{
				{Tag: "group", Protocol: "fallback", Settings: map[string]any{"members": []any{"direct"}, "cooldown_seconds": -1}},
			},
			wantErr: "settings.cooldown_seconds must be between",
		},
		{
			name: "fallback excessive cooldown",
			outbounds: []OutboundConfig{
				{Tag: "group", Protocol: "fallback", Settings: map[string]any{"members": []any{"direct"}, "cooldown_seconds": 3601}},
			},
			wantErr: "settings.cooldown_seconds must be between",
		},
		{
			name: "group proxy_tag rejected",
			outbounds: []OutboundConfig{
				exit("exit1"),
				{Tag: "group", Protocol: "fallback", ProxyTag: "exit1", Settings: map[string]any{"members": []any{"exit1"}}},
			},
			wantErr: "proxy_tag is not supported for fallback groups",
		},
		{
			name: "urltest unknown setting rejected",
			outbounds: []OutboundConfig{
				{Tag: "group", Protocol: "urltest", Settings: map[string]any{"outbounds": []any{"direct"}, "idle_timeout": "3m"}},
			},
			wantErr: "settings.idle_timeout is not supported",
		},
		{
			name: "fallback non-string member rejected",
			outbounds: []OutboundConfig{
				{Tag: "group", Protocol: "fallback", Settings: map[string]any{"members": []any{123}}},
			},
			wantErr: "only outbound tag strings",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateCustomOutboundsForKernel(tc.outbounds, "singbox", nil)
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("expected no error, got %v", err)
				}
				return
			}
			if err == nil {
				t.Fatal("expected error, got nil")
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("unexpected error: %v (want substring %q)", err, tc.wantErr)
			}
		})
	}
}

func TestGroupMemberResolvesAdditionalTags(t *testing.T) {
	outbounds := []OutboundConfig{{
		Tag: "group", Protocol: "fallback",
		Settings: map[string]any{"members": []any{"static-exit"}},
	}}
	if err := ValidateCustomOutboundsForKernel(outbounds, "singbox", []string{"static-exit"}); err != nil {
		t.Fatalf("expected local custom outbound member to resolve, got %v", err)
	}
}

func TestParseFallbackCooldownSecondsDefault(t *testing.T) {
	for _, value := range []any{0, "0", float64(0)} {
		got, err := ParseFallbackCooldownSeconds(value)
		if err != nil {
			t.Fatalf("cooldown %v: %v", value, err)
		}
		if got != DefaultFallbackCooldownSeconds {
			t.Fatalf("cooldown %v = %d, want default %d", value, got, DefaultFallbackCooldownSeconds)
		}
	}
}
