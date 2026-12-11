package model

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/hexllm/cbnode/internal/config"
	"github.com/hexllm/cbnode/internal/panel"
)

func TestNodeSpecFromPanelValidated(t *testing.T) {
	t.Run("valid custom outbounds and route targets", func(t *testing.T) {
		node, err := NodeSpecFromPanelValidated(&panel.NodeConfig{
			Protocol:   "shadowsocks",
			ServerPort: 8388,
			CustomOutbounds: []panel.OutboundConfig{
				{Tag: "exit", Protocol: "socks", Settings: map[string]any{"server": "1.1.1.1", "server_port": 2408}},
				{Tag: "proxy", Protocol: "socks", ProxyTag: "exit", Settings: map[string]any{"server": "2.2.2.2", "server_port": 1080}},
			},
			CustomRouteRules: []panel.CustomRouteRule{{
				Action: panel.RouteAction{Type: "route", Target: "proxy"},
				Match:  panel.RouteMatch{DomainSuffixes: []string{"example.com"}},
			}},
		}, config.KernelConfig{Type: "singbox"})
		if err != nil {
			t.Fatalf("NodeSpecFromPanelValidated: %v", err)
		}
		if node == nil || len(node.CustomOutbounds) != 2 {
			t.Fatalf("unexpected node spec: %#v", node)
		}
	})

	t.Run("default outbound is copied", func(t *testing.T) {
		node, err := NodeSpecFromPanelValidated(&panel.NodeConfig{
			Protocol:        "shadowsocks",
			ServerPort:      8388,
			DefaultOutbound: "  cb-group  ",
			CustomOutbounds: []panel.OutboundConfig{{
				Tag: "cb-group", Protocol: "fallback", Settings: map[string]any{"members": []any{"direct"}},
			}},
		}, config.KernelConfig{Type: "singbox"})
		if err != nil {
			t.Fatalf("NodeSpecFromPanelValidated: %v", err)
		}
		if node.DefaultOutbound != "cb-group" {
			t.Fatalf("DefaultOutbound = %q, want cb-group", node.DefaultOutbound)
		}
	})

	t.Run("invalid custom outbounds", func(t *testing.T) {
		_, err := NodeSpecFromPanelValidated(&panel.NodeConfig{
			Protocol:   "shadowsocks",
			ServerPort: 8388,
			CustomOutbounds: []panel.OutboundConfig{{
				Tag: "proxy", Protocol: "socks", ProxyTag: "missing", Settings: map[string]any{"server": "2.2.2.2", "server_port": 1080},
			}},
		}, config.KernelConfig{Type: "singbox"})
		if err == nil {
			t.Fatal("expected error, got nil")
		}
		if !strings.Contains(err.Error(), `custom_outbounds[0].proxy_tag references unknown outbound "missing"`) {
			t.Fatalf("unexpected error: %v", err)
		}
	})

	t.Run("reject unsupported protocol for kernel", func(t *testing.T) {
		_, err := NodeSpecFromPanelValidated(&panel.NodeConfig{
			Protocol:   "shadowsocks",
			ServerPort: 8388,
			CustomOutbounds: []panel.OutboundConfig{{
				Tag: "hy1", Protocol: "hysteria", Settings: map[string]any{"server": "2.2.2.2", "server_port": 8443},
			}},
		}, config.KernelConfig{Type: "singbox"})
		if err == nil {
			t.Fatal("expected error, got nil")
		}
		if !strings.Contains(err.Error(), `protocol "hysteria" is not supported by kernel "singbox"`) {
			t.Fatalf("unexpected error: %v", err)
		}
	})

	t.Run("reject unknown route target", func(t *testing.T) {
		_, err := NodeSpecFromPanelValidated(&panel.NodeConfig{
			Protocol:   "shadowsocks",
			ServerPort: 8388,
			CustomOutbounds: []panel.OutboundConfig{{
				Tag: "exit", Protocol: "socks", Settings: map[string]any{"server": "1.1.1.1", "server_port": 2408},
			}},
			CustomRouteRules: []panel.CustomRouteRule{{
				Action: panel.RouteAction{Type: "route", Target: "missing"},
				Match:  panel.RouteMatch{DomainSuffixes: []string{"example.com"}},
			}},
		}, config.KernelConfig{Type: "singbox"})
		if err == nil {
			t.Fatal("expected error, got nil")
		}
		if !strings.Contains(err.Error(), `custom_route_rules[0].action.target references unknown outbound "missing"`) {
			t.Fatalf("unexpected error: %v", err)
		}
	})
}

// TestNodeSpecFromPanel_SniffBlockToggles verifies the panel JSON fields that
// drive always-on sniffing and the BitTorrent/WebRTC blocks reach NodeSpec,
// including the false defaults when the panel omits them.
func TestNodeSpecFromPanel_SniffBlockToggles(t *testing.T) {
	t.Run("enabled", func(t *testing.T) {
		const payload = `{"protocol":"trojan","server_port":443,"kernel_log_level":"debug","block_bittorrent":true,"block_webrtc":true}`
		var nc panel.NodeConfig
		if err := json.Unmarshal([]byte(payload), &nc); err != nil {
			t.Fatalf("unmarshal node config: %v", err)
		}
		node := NodeSpecFromPanel(&nc)
		if node == nil {
			t.Fatal("NodeSpecFromPanel returned nil")
		}
		if node.KernelLogLevel != "debug" {
			t.Errorf("KernelLogLevel = %q, want debug", node.KernelLogLevel)
		}
		if !node.BlockBitTorrent {
			t.Error("BlockBitTorrent = false, want true")
		}
		if !node.BlockWebRTC {
			t.Error("BlockWebRTC = false, want true")
		}
	})

	t.Run("defaults", func(t *testing.T) {
		var nc panel.NodeConfig
		if err := json.Unmarshal([]byte(`{"protocol":"trojan","server_port":443}`), &nc); err != nil {
			t.Fatalf("unmarshal node config: %v", err)
		}
		node := NodeSpecFromPanel(&nc)
		if node == nil {
			t.Fatal("NodeSpecFromPanel returned nil")
		}
		if node.BlockBitTorrent || node.BlockWebRTC {
			t.Errorf("block toggles = (%v, %v), want (false, false)", node.BlockBitTorrent, node.BlockWebRTC)
		}
	})
}
