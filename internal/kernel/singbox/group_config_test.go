package singbox

import (
	"context"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/option"
	singJSON "github.com/sagernet/sing/common/json"
	metadata "github.com/sagernet/sing/common/metadata"

	"github.com/hexllm/cbnode/internal/config"
	"github.com/hexllm/cbnode/internal/kernel"
	"github.com/hexllm/cbnode/internal/model"
	"github.com/hexllm/cbnode/internal/panel"
)

func groupTestNode(defaultOutbound string) *model.NodeSpec {
	return testNodeSpec(&panel.NodeConfig{
		Protocol:        "shadowsocks",
		ServerPort:      111,
		Cipher:          "aes-128-gcm",
		DefaultOutbound: defaultOutbound,
		CustomOutbounds: []panel.OutboundConfig{
			{Tag: "cb-exit-1", Protocol: "socks", Settings: map[string]any{"server": "1.1.1.1", "server_port": 1080}},
			{Tag: "cb-exit-2", Protocol: "socks", Settings: map[string]any{"server": "2.2.2.2", "server_port": 1080}},
			{Tag: "cb-group", Protocol: "fallback", Settings: map[string]any{"members": []any{"cb-exit-1", "cb-exit-2"}, "cooldown_seconds": 30}},
			{Tag: "cb-url", Protocol: "urltest", Settings: map[string]any{"outbounds": []any{"cb-exit-1", "cb-exit-2"}, "url": "http://cp.cloudflare.com/generate_204", "interval": "3m", "tolerance": 50}},
		},
	})
}

func TestBuildConfig_DefaultOutbound(t *testing.T) {
	t.Run("existing tag becomes route.final", func(t *testing.T) {
		cfg := buildConfig(config.KernelConfig{LogLevel: "warn"}, groupTestNode("CB-GROUP"), testUsers, kernel.TLSCert{})
		route := cfg["route"].(M)
		assertMapValue(t, route, "final", "cb-group")
	})

	t.Run("missing tag falls back to direct", func(t *testing.T) {
		cfg := buildConfig(config.KernelConfig{LogLevel: "warn"}, groupTestNode("does-not-exist"), testUsers, kernel.TLSCert{})
		route := cfg["route"].(M)
		assertMapValue(t, route, "final", "direct")
	})

	t.Run("empty field keeps direct", func(t *testing.T) {
		cfg := buildConfig(config.KernelConfig{LogLevel: "warn"}, groupTestNode(""), testUsers, kernel.TLSCert{})
		route := cfg["route"].(M)
		assertMapValue(t, route, "final", "direct")
	})

	t.Run("local custom outbound tag resolves", func(t *testing.T) {
		cfg := buildConfig(config.KernelConfig{
			LogLevel:       "warn",
			CustomOutbound: []map[string]any{{"tag": "static-exit", "type": "socks", "server": "3.3.3.3", "server_port": 1080}},
		}, groupTestNode("static-exit"), testUsers, kernel.TLSCert{})
		route := cfg["route"].(M)
		assertMapValue(t, route, "final", "static-exit")
	})

	t.Run("custom_config outbound tag resolves with real casing", func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, "custom.json")
		data := `{"outbounds":[{"type":"socks","tag":"Local-Exit","server":"4.4.4.4","server_port":1080}]}`
		if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
		cfg := buildConfig(config.KernelConfig{LogLevel: "warn", CustomConfig: path}, groupTestNode("local-exit"), testUsers, kernel.TLSCert{})
		route := cfg["route"].(M)
		assertMapValue(t, route, "final", "Local-Exit")
	})
}

func TestBuildConfig_GroupOutbounds(t *testing.T) {
	cfg := buildConfig(config.KernelConfig{LogLevel: "warn"}, groupTestNode(""), testUsers, kernel.TLSCert{})
	outbounds := cfg["outbounds"].([]M)

	var fallback, urlTest M
	for _, outbound := range outbounds {
		switch outbound["tag"] {
		case "cb-group":
			fallback = outbound
		case "cb-url":
			urlTest = outbound
		}
	}
	if fallback == nil {
		t.Fatal("fallback group outbound missing")
	}
	assertMapValue(t, fallback, "type", "fallback")
	assertMapValue(t, fallback, "cooldown_seconds", 30)
	members, ok := fallback["members"].([]string)
	if !ok || len(members) != 2 || members[0] != "cb-exit-1" || members[1] != "cb-exit-2" {
		t.Fatalf("fallback members = %#v, want [cb-exit-1 cb-exit-2]", fallback["members"])
	}

	if urlTest == nil {
		t.Fatal("urltest group outbound missing")
	}
	assertMapValue(t, urlTest, "type", "urltest")
	assertMapValue(t, urlTest, "url", "http://cp.cloudflare.com/generate_204")
	assertMapValue(t, urlTest, "interval", "3m")
	assertMapValue(t, urlTest, "tolerance", 50)
}

func TestOutboundConfigToSingbox_GroupDefaults(t *testing.T) {
	fallback := outboundConfigToSingbox(model.OutboundConfig{
		Tag: " Group ", Protocol: "fallback",
		Settings: map[string]any{"members": []any{"EXIT-A", "exit-b"}},
	})
	if fallback["tag"] != "group" || fallback["type"] != "fallback" {
		t.Fatalf("fallback group = %#v", fallback)
	}
	if members := fallback["members"].([]string); len(members) != 2 || members[0] != "exit-a" || members[1] != "exit-b" {
		t.Fatalf("fallback members = %#v", fallback["members"])
	}
	assertMapValue(t, fallback, "cooldown_seconds", model.DefaultFallbackCooldownSeconds)

	urlTest := outboundConfigToSingbox(model.OutboundConfig{
		Tag: "url", Protocol: "urltest",
		Settings: map[string]any{"outbounds": []any{"EXIT-A"}},
	})
	assertMapValue(t, urlTest, "url", model.DefaultURLTestURL)
	assertMapValue(t, urlTest, "interval", model.DefaultURLTestInterval)
	assertMapValue(t, urlTest, "tolerance", model.DefaultURLTestTolerance)

	urlTest = outboundConfigToSingbox(model.OutboundConfig{
		Tag: "url", Protocol: "urltest",
		Settings: map[string]any{"outbounds": []any{"exit-a"}, "url": "https://example.com/generate_204", "interval": "180s", "tolerance": 100},
	})
	assertMapValue(t, urlTest, "interval", "180s")
	assertMapValue(t, urlTest, "tolerance", 100)
}

func TestGroupConfigParsesWithSingboxOptions(t *testing.T) {
	cfg := buildConfig(config.KernelConfig{LogLevel: "warn"}, groupTestNode("cb-url"), testUsers, kernel.TLSCert{})
	data, err := json.Marshal(cfg)
	if err != nil {
		t.Fatalf("marshal config: %v", err)
	}

	ctx := include.Context(context.Background())
	registerFallbackOutbound(ctx)
	opts, err := singJSON.UnmarshalExtendedContext[option.Options](ctx, data)
	if err != nil {
		t.Fatalf("sing-box option parse: %v", err)
	}
	if opts.Route == nil {
		t.Fatal("route options missing")
	}
	if opts.Route.Final != "cb-url" {
		t.Fatalf("route.final = %q, want cb-url", opts.Route.Final)
	}

	var foundURLTest, foundFallback bool
	for _, outbound := range opts.Outbounds {
		switch outbound.Tag {
		case "cb-url":
			foundURLTest = true
			urlTestOptions, ok := outbound.Options.(*option.URLTestOutboundOptions)
			if !ok {
				t.Fatalf("urltest options type = %T", outbound.Options)
			}
			if len(urlTestOptions.Outbounds) != 2 || urlTestOptions.Outbounds[0] != "cb-exit-1" {
				t.Fatalf("urltest outbounds = %#v", urlTestOptions.Outbounds)
			}
			if urlTestOptions.URL != "http://cp.cloudflare.com/generate_204" {
				t.Fatalf("urltest url = %q", urlTestOptions.URL)
			}
			if urlTestOptions.Tolerance != 50 {
				t.Fatalf("urltest tolerance = %d", urlTestOptions.Tolerance)
			}
		case "cb-group":
			foundFallback = true
			fallbackOptions, ok := outbound.Options.(*FallbackOutboundOptions)
			if !ok {
				t.Fatalf("fallback options type = %T", outbound.Options)
			}
			if len(fallbackOptions.Members) != 2 || fallbackOptions.CooldownSeconds != 30 {
				t.Fatalf("fallback options = %#v", fallbackOptions)
			}
		}
	}
	if !foundURLTest || !foundFallback {
		t.Fatalf("group outbounds parsed: fallback=%v urltest=%v", foundFallback, foundURLTest)
	}
}

func TestFallbackGroupStartsInSingbox(t *testing.T) {
	node := testNodeSpec(&panel.NodeConfig{
		Protocol:        "shadowsocks",
		ListenIP:        "127.0.0.1",
		ServerPort:      0,
		Cipher:          "aes-128-gcm",
		DefaultOutbound: "cb-group",
		CustomOutbounds: []panel.OutboundConfig{
			{Tag: "cb-exit-1", Protocol: "socks", Settings: map[string]any{"server": "127.0.0.1", "server_port": 1}},
			{Tag: "cb-group", Protocol: "fallback", Settings: map[string]any{"members": []any{"cb-exit-1", "direct"}, "cooldown_seconds": 30}},
		},
	})
	cfg := buildConfig(config.KernelConfig{LogLevel: "warn"}, node, testUsers, kernel.TLSCert{})
	data, err := json.Marshal(cfg)
	if err != nil {
		t.Fatalf("marshal config: %v", err)
	}

	ctx := include.Context(context.Background())
	registerFallbackOutbound(ctx)
	opts, err := singJSON.UnmarshalExtendedContext[option.Options](ctx, data)
	if err != nil {
		t.Fatalf("sing-box option parse: %v", err)
	}
	instance, err := box.New(box.Options{Context: ctx, Options: opts})
	if err != nil {
		t.Fatalf("box.New: %v", err)
	}
	if err := instance.Start(); err != nil {
		instance.Close()
		t.Fatalf("box.Start: %v", err)
	}
	defer instance.Close()

	group, loaded := instance.Outbound().Outbound("cb-group")
	if !loaded {
		t.Fatal("fallback group was not registered with the outbound manager")
	}
	deps := group.Dependencies()
	if len(deps) != 2 || deps[0] != "cb-exit-1" || deps[1] != "direct" {
		t.Fatalf("fallback dependencies = %v", deps)
	}
	if instance.Outbound().Default() == nil {
		t.Fatal("default outbound missing")
	}

	// End-to-end failover: the first member (SOCKS on a closed port) fails and
	// the group must dial through the next member (built-in direct) at runtime.
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer listener.Close()
	accepted := make(chan struct{})
	go func() {
		conn, err := listener.Accept()
		if err == nil {
			close(accepted)
			conn.Close()
		}
	}()
	conn, err := group.DialContext(context.Background(), "tcp", metadata.ParseSocksaddr(listener.Addr().String()))
	if err != nil {
		t.Fatalf("fallback dial through group: %v", err)
	}
	conn.Close()
	select {
	case <-accepted:
	case <-time.After(3 * time.Second):
		t.Fatal("fallback did not reach the second (direct) member")
	}
}

func TestBuildConfig_GroupMemberTagCasing(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "custom.json")
	data := `{"outbounds":[{"type":"socks","tag":"Local-Exit","server":"4.4.4.4","server_port":1080}]}`
	if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
	node := testNodeSpec(&panel.NodeConfig{
		Protocol:        "shadowsocks",
		ServerPort:      111,
		Cipher:          "aes-128-gcm",
		DefaultOutbound: "local-group",
		CustomOutbounds: []panel.OutboundConfig{
			{Tag: "local-group", Protocol: "fallback", Settings: map[string]any{"members": []any{"local-exit"}}},
		},
	})
	cfg := buildConfig(config.KernelConfig{LogLevel: "warn", CustomConfig: path}, node, testUsers, kernel.TLSCert{})
	for _, outbound := range cfg["outbounds"].([]M) {
		if outbound["tag"] != "local-group" {
			continue
		}
		members, ok := outbound["members"].([]string)
		if !ok || len(members) != 1 || members[0] != "Local-Exit" {
			t.Fatalf("members = %#v, want [Local-Exit]", outbound["members"])
		}
		return
	}
	t.Fatal("local-group outbound missing")
}
