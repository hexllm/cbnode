package model

import (
	"strings"
	"testing"
)

func TestValidateCustomOutboundsForKernel(t *testing.T) {
	tests := []struct {
		name      string
		outbounds []OutboundConfig
		kernel    string
		wantErr   string
	}{
		{
			name: "valid chain",
			outbounds: []OutboundConfig{
				{Tag: "exit", Protocol: "socks", Settings: map[string]any{"server": "1.1.1.1", "server_port": 2408}},
				{Tag: "proxy", Protocol: "socks", ProxyTag: "exit", Settings: map[string]any{"server": "2.2.2.2", "server_port": 1080}},
			},
			kernel: "singbox",
		},
		{
			name:      "wireguard outbound rejected (sing-box 1.14 endpoint-only)",
			outbounds: []OutboundConfig{{Tag: "warp", Protocol: "wireguard", Settings: map[string]any{"server": "1.1.1.1", "server_port": 2408, "private_key": "pk"}}},
			kernel:    "singbox",
			wantErr:   "no longer supported",
		},
		{
			name:      "wireguard rejected even without kernel matrix",
			outbounds: []OutboundConfig{{Tag: "warp", Protocol: "wireguard", Settings: map[string]any{"server": "1.1.1.1", "server_port": 2408, "private_key": "pk"}}},
			wantErr:   "custom_config endpoints",
		},
		{
			name:      "obsolete vless outbound rejected",
			outbounds: []OutboundConfig{{Tag: "old", Protocol: "vless", Settings: map[string]any{"server": "1.1.1.1", "server_port": 443}}},
			kernel:    "singbox",
			wantErr:   "obsolete and no longer supported",
		},
		{
			name: "proxy tag cycle A->B->A",
			outbounds: []OutboundConfig{
				{Tag: "a", Protocol: "socks", ProxyTag: "b", Settings: map[string]any{"server": "1.1.1.1", "server_port": 1080}},
				{Tag: "b", Protocol: "socks", ProxyTag: "a", Settings: map[string]any{"server": "2.2.2.2", "server_port": 1080}},
			},
			kernel:  "singbox",
			wantErr: "proxy_tag cycle detected",
		},
		{
			name: "proxy tag cycle A->B->C->A",
			outbounds: []OutboundConfig{
				{Tag: "a", Protocol: "socks", ProxyTag: "b", Settings: map[string]any{"server": "1.1.1.1", "server_port": 1080}},
				{Tag: "b", Protocol: "socks", ProxyTag: "c", Settings: map[string]any{"server": "2.2.2.2", "server_port": 1080}},
				{Tag: "c", Protocol: "socks", ProxyTag: "a", Settings: map[string]any{"server": "3.3.3.3", "server_port": 1080}},
			},
			kernel:  "singbox",
			wantErr: "proxy_tag cycle detected",
		},
		{
			name: "valid chain into built-in direct",
			outbounds: []OutboundConfig{
				{Tag: "a", Protocol: "socks", ProxyTag: "b", Settings: map[string]any{"server": "1.1.1.1", "server_port": 1080}},
				{Tag: "b", Protocol: "socks", ProxyTag: "direct", Settings: map[string]any{"server": "2.2.2.2", "server_port": 1080}},
			},
			kernel: "singbox",
		},
		{
			name:      "valid native vmess settings preserved",
			outbounds: []OutboundConfig{{Tag: "vmess-native", Protocol: "vmess", Settings: map[string]any{"vnext": []any{map[string]any{"address": "1.1.1.1", "port": 443}}}}},
			kernel:    "singbox",
		},
		{
			name:      "missing tag",
			outbounds: []OutboundConfig{{Protocol: "socks", Settings: map[string]any{"server": "2.2.2.2", "server_port": 1080}}},
			wantErr:   "custom_outbounds[0].tag is required",
		},
		{
			name:      "missing protocol",
			outbounds: []OutboundConfig{{Tag: "proxy", Settings: map[string]any{"server": "2.2.2.2", "server_port": 1080}}},
			wantErr:   "custom_outbounds[0].protocol is required",
		},
		{
			name: "duplicate tag",
			outbounds: []OutboundConfig{
				{Tag: "proxy", Protocol: "socks", Settings: map[string]any{"server": "2.2.2.2", "server_port": 1080}},
				{Tag: "proxy", Protocol: "http", Settings: map[string]any{"server": "3.3.3.3", "server_port": 8080}},
			},
			wantErr: `custom_outbounds[1].tag duplicates "proxy"`,
		},
		{
			name:      "built-in direct tag override rejected case-insensitively",
			outbounds: []OutboundConfig{{Tag: "Direct", Protocol: "socks", Settings: map[string]any{"server": "2.2.2.2", "server_port": 1080}}},
			wantErr:   `must not override the built-in direct outbound`,
		},
		{
			name:      "built-in block tag override rejected",
			outbounds: []OutboundConfig{{Tag: "BLOCK", Protocol: "socks", Settings: map[string]any{"server": "2.2.2.2", "server_port": 1080}}},
			wantErr:   `must not override the built-in block outbound`,
		},
		{
			name:      "detour settings key is reserved",
			outbounds: []OutboundConfig{{Tag: "proxy", Protocol: "socks", Settings: map[string]any{"detour": "direct", "server": "2.2.2.2", "server_port": 1080}}},
			wantErr:   "custom_outbounds[0].settings.detour is reserved",
		},
		{
			name:      "self proxy tag",
			outbounds: []OutboundConfig{{Tag: "proxy", Protocol: "socks", ProxyTag: "proxy", Settings: map[string]any{"server": "2.2.2.2", "server_port": 1080}}},
			wantErr:   "custom_outbounds[0].proxy_tag must not reference itself",
		},
		{
			name:      "unknown proxy tag",
			outbounds: []OutboundConfig{{Tag: "proxy", Protocol: "socks", ProxyTag: "missing", Settings: map[string]any{"server": "2.2.2.2", "server_port": 1080}}},
			wantErr:   `custom_outbounds[0].proxy_tag references unknown outbound "missing"`,
		},
		{
			name:      "built-in proxy tag allowed",
			outbounds: []OutboundConfig{{Tag: "proxy", Protocol: "socks", ProxyTag: "direct", Settings: map[string]any{"server": "2.2.2.2", "server_port": 1080}}},
		},
		{
			name:      "unsupported protocol for kernel",
			outbounds: []OutboundConfig{{Tag: "hy1", Protocol: "hysteria", Settings: map[string]any{"server": "2.2.2.2", "server_port": 8443}}},
			kernel:    "singbox",
			wantErr:   `custom_outbounds[0].protocol "hysteria" is not supported by kernel "singbox"`,
		},
		{
			name:      "missing settings",
			outbounds: []OutboundConfig{{Tag: "proxy", Protocol: "socks"}},
			wantErr:   "custom_outbounds[0].settings is required",
		},
		{
			name:      "reserved snake case key in settings",
			outbounds: []OutboundConfig{{Tag: "proxy", Protocol: "socks", Settings: map[string]any{"proxy_tag": "bad", "server": "2.2.2.2", "server_port": 1080}}},
			wantErr:   "custom_outbounds[0].settings.proxy_tag is reserved",
		},
		{
			name:      "reserved camel case key in settings",
			outbounds: []OutboundConfig{{Tag: "proxy", Protocol: "socks", Settings: map[string]any{"proxyTag": "bad", "server": "2.2.2.2", "server_port": 1080}}},
			wantErr:   "custom_outbounds[0].settings.proxyTag is reserved",
		},
		{
			name:      "settings type cannot override protocol",
			outbounds: []OutboundConfig{{Tag: "proxy", Protocol: "socks", Settings: map[string]any{"type": "http", "server": "2.2.2.2", "server_port": 1080}}},
			wantErr:   "custom_outbounds[0].settings.type is reserved",
		},
		{
			name:      "invalid server_port",
			outbounds: []OutboundConfig{{Tag: "proxy", Protocol: "socks", Settings: map[string]any{"server": "2.2.2.2", "server_port": 70000}}},
			wantErr:   "custom_outbounds[0].settings.server_port must be between 1 and 65535",
		},
		{
			name:      "invalid camel case serverPort",
			outbounds: []OutboundConfig{{Tag: "proxy", Protocol: "socks", Settings: map[string]any{"server": "2.2.2.2", "serverPort": 70000}}},
			wantErr:   "custom_outbounds[0].settings.serverPort must be between 1 and 65535",
		},
		{
			name:      "valid snell v4",
			outbounds: []OutboundConfig{{Tag: "snell", Protocol: "snell", Settings: map[string]any{"server": "1.1.1.1", "server_port": 9100, "psk": "k", "version": 4, "obfs_mode": "http", "obfs_host": "example.com"}}},
			kernel:    "singbox",
		},
		{
			name:      "valid snell v6",
			outbounds: []OutboundConfig{{Tag: "snell", Protocol: "snell", Settings: map[string]any{"server": "1.1.1.1", "server_port": 9100, "psk": "k", "version": 6, "mode": "unshaped"}}},
			kernel:    "singbox",
		},
		{
			name:      "valid snell v6 camelCase serverPort",
			outbounds: []OutboundConfig{{Tag: "snell", Protocol: "snell", Settings: map[string]any{"server": "1.1.1.1", "serverPort": 9100, "psk": "k", "version": 6}}},
			kernel:    "singbox",
		},
		{
			name:      "snell missing server port",
			outbounds: []OutboundConfig{{Tag: "snell", Protocol: "snell", Settings: map[string]any{"server": "1.1.1.1", "psk": "k", "version": 6}}},
			kernel:    "singbox",
			wantErr:   "custom_outbounds[0].settings.server_port is required for snell",
		},
		{
			name:      "snell invalid camelCase serverPort",
			outbounds: []OutboundConfig{{Tag: "snell", Protocol: "snell", Settings: map[string]any{"server": "1.1.1.1", "serverPort": 0, "psk": "k", "version": 6}}},
			kernel:    "singbox",
			wantErr:   "must be between 1 and 65535",
		},
		{
			name:      "snell missing psk",
			outbounds: []OutboundConfig{{Tag: "snell", Protocol: "snell", Settings: map[string]any{"server": "1.1.1.1", "server_port": 9100, "version": 6}}},
			kernel:    "singbox",
			wantErr:   "custom_outbounds[0].settings.psk is required for snell",
		},
		{
			name:      "snell missing version",
			outbounds: []OutboundConfig{{Tag: "snell", Protocol: "snell", Settings: map[string]any{"server": "1.1.1.1", "server_port": 9100, "psk": "k"}}},
			kernel:    "singbox",
			wantErr:   "custom_outbounds[0].settings.version is required for snell",
		},
		{
			name:      "snell version 5 unsupported",
			outbounds: []OutboundConfig{{Tag: "snell", Protocol: "snell", Settings: map[string]any{"server": "1.1.1.1", "server_port": 9100, "psk": "k", "version": 5}}},
			kernel:    "singbox",
			wantErr:   "must be 4 or 6",
		},
		{
			name:      "snell v6 rejects obfs_mode",
			outbounds: []OutboundConfig{{Tag: "snell", Protocol: "snell", Settings: map[string]any{"server": "1.1.1.1", "server_port": 9100, "psk": "k", "version": 6, "obfs_mode": "http"}}},
			kernel:    "singbox",
			wantErr:   "obfs_mode is only valid for snell version 4",
		},
		{
			name:      "snell v4 rejects mode",
			outbounds: []OutboundConfig{{Tag: "snell", Protocol: "snell", Settings: map[string]any{"server": "1.1.1.1", "server_port": 9100, "psk": "k", "version": 4, "mode": "default"}}},
			kernel:    "singbox",
			wantErr:   "mode is only valid for snell version 6",
		},
		{
			name:      "snell invalid obfs_mode",
			outbounds: []OutboundConfig{{Tag: "snell", Protocol: "snell", Settings: map[string]any{"server": "1.1.1.1", "server_port": 9100, "psk": "k", "version": 4, "obfs_mode": "bogus"}}},
			kernel:    "singbox",
			wantErr:   "obfs_mode \"bogus\" is invalid",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateCustomOutboundsForKernel(tc.outbounds, tc.kernel, nil)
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

func TestValidateOutboundSettingsRejectsConflictingAliases(t *testing.T) {
	tests := []struct {
		name     string
		settings map[string]any
		wantErr  string
	}{
		{
			name:     "different server port alias values",
			settings: map[string]any{"serverPort": 1080, "server_port": 1081},
			wantErr:  "custom_outbounds[0].settings.serverPort conflicts with server_port",
		},
		{
			name:     "equivalent server port alias values",
			settings: map[string]any{"serverPort": 1080, "server_port": "1080"},
		},
		{
			name:     "different private key alias values",
			settings: map[string]any{"privateKey": "key-a", "private_key": "key-b"},
			wantErr:  "custom_outbounds[0].settings.privateKey conflicts with private_key",
		},
		{
			name:     "equivalent private key alias values",
			settings: map[string]any{"privateKey": "key-a", "private_key": "key-a"},
		},
		{
			name:     "different secret key alias values",
			settings: map[string]any{"secretKey": "key-a", "secret_key": "key-b"},
			wantErr:  "custom_outbounds[0].settings.secretKey conflicts with secret_key",
		},
		{
			name:     "equivalent secret key alias values",
			settings: map[string]any{"secretKey": "key-a", "secret_key": "key-a"},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := validateOutboundSettings(0, tc.settings)
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("expected no error, got %v", err)
				}
				return
			}
			if err == nil {
				t.Fatal("expected conflict error, got nil")
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("unexpected error: %v", err)
			}
		})
	}
}
