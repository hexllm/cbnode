package singbox

import (
	"testing"

	"github.com/hexllm/cbnode/internal/config"
	"github.com/hexllm/cbnode/internal/kernel"
	"github.com/hexllm/cbnode/internal/model"
)

// outboundByTag finds a generated outbound map by tag.
func outboundByTag(t *testing.T, cfg M, tag string) M {
	t.Helper()
	for _, ob := range cfg["outbounds"].([]M) {
		if ob["tag"] == tag {
			return ob
		}
	}
	t.Fatalf("outbound %q not found", tag)
	return nil
}

func buildWithOutbounds(t *testing.T, obs []model.OutboundConfig) M {
	t.Helper()
	nc := &model.NodeSpec{
		Protocol:        "shadowsocks",
		ServerPort:      111,
		Cipher:          "aes-128-gcm",
		CustomOutbounds: obs,
	}
	return buildConfig(config.KernelConfig{LogLevel: "info"}, nc, testUsers, kernel.TLSCert{})
}

func TestCustomOutbound_NormalizesProtocolAndTags(t *testing.T) {
	cfg := buildWithOutbounds(t, []model.OutboundConfig{{
		Tag:      "  MyProxy  ",
		Protocol: " SOCKS ",
		ProxyTag: " direct ",
		Settings: map[string]any{"server": "2.2.2.2", "server_port": 1080},
	}})
	ob := outboundByTag(t, cfg, "myproxy")
	if ob["type"] != "socks" {
		t.Errorf("protocol = %v, want lowercase socks", ob["type"])
	}
	if ob["detour"] != "direct" {
		t.Errorf("detour = %v, want trimmed direct", ob["detour"])
	}
}

func TestCustomOutbound_Shadowsocks(t *testing.T) {
	oc := model.OutboundConfig{
		Tag:      "ss-out",
		Protocol: "shadowsocks",
		Settings: map[string]any{
			"server":      "1.2.3.4",
			"server_port": 8388,
			"method":      "2022-blake3-aes-128-gcm",
			"password":    "base64password==",
		},
	}
	m := outboundConfigToSingbox(oc)
	assertMapValue(t, m, "type", "shadowsocks")
	assertMapValue(t, m, "tag", "ss-out")
	assertMapValue(t, m, "method", "2022-blake3-aes-128-gcm")
	assertMapValue(t, m, "server_port", 8388)

	cfg := buildWithOutbounds(t, []model.OutboundConfig{oc})
	unmarshalOptions(t, cfg)
}

func TestCustomOutbound_Trojan(t *testing.T) {
	oc := model.OutboundConfig{
		Tag:      "trojan-out",
		Protocol: "trojan",
		Settings: map[string]any{
			"server":      "trojan.example.com",
			"server_port": 443,
			"password":    "secret",
			"tls":         map[string]any{"enabled": true, "server_name": "trojan.example.com"},
		},
	}
	m := outboundConfigToSingbox(oc)
	assertMapValue(t, m, "type", "trojan")
	assertMapValue(t, m, "password", "secret")

	cfg := buildWithOutbounds(t, []model.OutboundConfig{oc})
	unmarshalOptions(t, cfg)
}

func TestCustomOutbound_AnyTLS(t *testing.T) {
	oc := model.OutboundConfig{
		Tag:      "anytls-out",
		Protocol: "anytls",
		Settings: map[string]any{
			"server":      "anytls.example.com",
			"server_port": 8443,
			"password":    "secret",
			"tls":         map[string]any{"enabled": true, "server_name": "anytls.example.com"},
		},
	}
	m := outboundConfigToSingbox(oc)
	assertMapValue(t, m, "type", "anytls")
	assertMapValue(t, m, "password", "secret")

	cfg := buildWithOutbounds(t, []model.OutboundConfig{oc})
	unmarshalOptions(t, cfg)
}

func TestCustomOutbound_SnellV4(t *testing.T) {
	oc := model.OutboundConfig{
		Tag:      "snell-v4",
		Protocol: "snell",
		Settings: map[string]any{
			"server":      "snell.example.com",
			"server_port": 9100,
			"psk":         "pre-shared-key",
			"version":     float64(4), // panel JSON numbers arrive as float64
			"obfs_mode":   "http",
			"obfs_host":   "example.com",
		},
	}
	m := outboundConfigToSingbox(oc)
	assertMapValue(t, m, "type", "snell")
	assertMapValue(t, m, "psk", "pre-shared-key")
	assertMapValue(t, m, "version", 4)
	assertMapValue(t, m, "obfs_mode", "http")

	cfg := buildWithOutbounds(t, []model.OutboundConfig{oc})
	unmarshalOptions(t, cfg)
}

func TestCustomOutbound_SnellV6(t *testing.T) {
	oc := model.OutboundConfig{
		Tag:      "snell-v6",
		Protocol: "snell",
		Settings: map[string]any{
			"server":      "snell.example.com",
			"server_port": 9101,
			"psk":         "pre-shared-key",
			"version":     6,
			"mode":        "unshaped",
		},
	}
	m := outboundConfigToSingbox(oc)
	assertMapValue(t, m, "type", "snell")
	assertMapValue(t, m, "version", 6)
	assertMapValue(t, m, "mode", "unshaped")

	cfg := buildWithOutbounds(t, []model.OutboundConfig{oc})
	unmarshalOptions(t, cfg)
}

// All four protocols together, chained via detour (sing-box DialerOptions),
// must deserialize.
func TestCustomOutbound_FourProtocolsChain(t *testing.T) {
	obs := []model.OutboundConfig{
		{Tag: "ss", Protocol: "shadowsocks", Settings: map[string]any{"server": "1.1.1.1", "server_port": 8388, "method": "aes-128-gcm", "password": "p"}},
		{Tag: "trojan", Protocol: "trojan", ProxyTag: "ss", Settings: map[string]any{"server": "2.2.2.2", "server_port": 443, "password": "p", "tls": map[string]any{"enabled": true}}},
		{Tag: "anytls", Protocol: "anytls", Settings: map[string]any{"server": "3.3.3.3", "server_port": 8443, "password": "p", "tls": map[string]any{"enabled": true}}},
		{Tag: "snell", Protocol: "snell", Settings: map[string]any{"server": "4.4.4.4", "server_port": 9100, "psk": "k", "version": 6}},
	}
	cfg := buildWithOutbounds(t, obs)
	for _, tag := range []string{"ss", "trojan", "anytls", "snell"} {
		outboundByTag(t, cfg, tag)
	}
	trojan := outboundByTag(t, cfg, "trojan")
	assertMapValue(t, trojan, "detour", "ss")
	unmarshalOptions(t, cfg)
}
