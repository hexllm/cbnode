package controlplane

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/hexllm/cbnode/internal/config"
	panelapi "github.com/hexllm/cbnode/internal/panel"
)

func TestTranslateWSEventMailboxKeepsLatestConfigIntervals(t *testing.T) {
	mb := NewNodeMailbox()
	mb.MarkReady()
	for _, cfg := range []panelapi.NodeConfig{
		{Protocol: "shadowsocks", ServerPort: 8388, BaseConfig: panelapi.BaseConfig{PushInterval: 20, PullInterval: 30}},
		{Protocol: "shadowsocks", ServerPort: 8389, BaseConfig: panelapi.BaseConfig{PullInterval: 40}},
	} {
		event, err := TranslateWSEvent(panelapi.WSEvent{Type: panelapi.WSEventSyncConfig, Config: &cfg}, config.KernelConfig{})
		if err != nil {
			t.Fatal(err)
		}
		mb.Apply(event)
	}
	state := mb.DrainIfReady()
	if !state.HasConfig || state.Config.ServerPort != 8389 || state.Version.Config != 2 {
		t.Fatal("expected the latest WS config at version 2")
	}
	if got, want := state.Intervals, (SyncIntervals{PullInterval: 40}); got != want {
		t.Errorf("coalesced intervals = %+v, want %+v from the same snapshot", got, want)
	}
}

func TestMachinePollConfigCarriesIntervals(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v2/server/config" {
			t.Errorf("unexpected path: %s", r.URL.Path)
		}
		w.Header().Set("ETag", `"config"`)
		_, _ = w.Write([]byte(`{"protocol":"shadowsocks","server_port":8388,"base_config":{"push_interval":25,"pull_interval":30}}`))
	}))
	defer server.Close()
	client := panelapi.NewClient(panelapi.ClientConfig{URL: server.URL, MachineID: 7, NodeID: 1})
	cp := NewMachinePanelControlPlane(client, config.KernelConfig{}, nil, nil, nil)
	snapshot, err := cp.PollConfig(context.Background())
	if err != nil || snapshot.Spec == nil || snapshot.Accept == nil {
		t.Fatalf("expected a config candidate and accept callback: %v", err)
	}
	if got, want := snapshot.Intervals, (SyncIntervals{PushInterval: 25, PullInterval: 30}); got != want {
		t.Errorf("REST intervals = %+v, want %+v", got, want)
	}
}

func TestTranslateWSEventRejectsInvalidCustomOutbounds(t *testing.T) {
	_, err := TranslateWSEvent(panelapi.WSEvent{
		Type: panelapi.WSEventSyncConfig,
		Config: &panelapi.NodeConfig{
			Protocol:   "shadowsocks",
			ServerPort: 8388,
			CustomOutbounds: []panelapi.OutboundConfig{
				{Tag: "proxy", Protocol: "socks", ProxyTag: "missing", Settings: map[string]any{"server": "2.2.2.2", "server_port": 1080}},
			},
		},
	}, config.KernelConfig{Type: "singbox"})
	if err == nil {
		t.Fatal("expected error, got nil")
	}
	if !strings.Contains(err.Error(), `translate node config: validate custom outbounds: custom_outbounds[0].proxy_tag references unknown outbound "missing"`) {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestTranslateWSEventRejectsUnsupportedProtocolForKernel(t *testing.T) {
	_, err := TranslateWSEvent(panelapi.WSEvent{
		Type: panelapi.WSEventSyncConfig,
		Config: &panelapi.NodeConfig{
			Protocol:   "shadowsocks",
			ServerPort: 8388,
			CustomOutbounds: []panelapi.OutboundConfig{
				{Tag: "hy1", Protocol: "hysteria", Settings: map[string]any{"server": "2.2.2.2", "server_port": 8443}},
			},
		},
	}, config.KernelConfig{Type: "singbox"})
	if err == nil {
		t.Fatal("expected error, got nil")
	}
	if !strings.Contains(err.Error(), `translate node config: validate custom outbounds: custom_outbounds[0].protocol "hysteria" is not supported by kernel "singbox"`) {
		t.Fatalf("unexpected error: %v", err)
	}
}
