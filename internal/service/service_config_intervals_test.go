package service

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hexllm/cbnode/internal/config"
	"github.com/hexllm/cbnode/internal/controlplane"
	"github.com/hexllm/cbnode/internal/kernel"
	"github.com/hexllm/cbnode/internal/model"
	"github.com/hexllm/cbnode/internal/panel"
)

func TestRESTConfigIntervalsFollowAppliedSnapshot(t *testing.T) {
	// Exercise the production REST decoder, conditional fetch, and poll completion.
	type response struct{ match, etag, body string }
	steps := []response{
		{"", `"initial"`, `{"protocol":"shadowsocks","server_port":8388,"base_config":{"push_interval":80,"pull_interval":36}}`},
		{`"initial"`, "", ""}, // 304 must keep the startup interval precedence.
		{`"initial"`, `"push"`, `{"protocol":"shadowsocks","server_port":8388,"base_config":{"push_interval":90}}`},
		{`"push"`, `"omitted"`, `{"protocol":"shadowsocks","server_port":8388}`},
		{`"omitted"`, `"pull"`, `{"protocol":"shadowsocks","server_port":8388,"base_config":{"push_interval":-1,"pull_interval":15}}`},
		{`"pull"`, `"invalid"`, `{"protocol":"shadowsocks","listen_ip":"invalid-ip","server_port":8388,"base_config":{"push_interval":55}}`},
		{`"pull"`, `"changed"`, `{"protocol":"shadowsocks","server_port":8389,"base_config":{"push_interval":30,"pull_interval":45}}`},
		{`"pull"`, `"changed"`, `{"protocol":"shadowsocks","server_port":8389,"base_config":{"push_interval":30,"pull_interval":45}}`},
		{`"changed"`, `"stale"`, `{"protocol":"shadowsocks","server_port":8390,"base_config":{"push_interval":50,"pull_interval":75}}`},
		{"", `"fresh"`, `{"protocol":"shadowsocks","server_port":8389,"base_config":{"push_interval":60}}`},
		{`"fresh"`, "", ""},
		{`"fresh"`, `"late"`, `{"protocol":"shadowsocks","server_port":8390,"base_config":{"push_interval":75,"pull_interval":50}}`},
		{"", `"current"`, `{"protocol":"shadowsocks","server_port":8389}`},
	}
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v2/server/handshake":
			_, _ = w.Write([]byte(`{"settings":{"push_interval":24}}`))
		case "/api/v2/server/user":
			_, _ = w.Write([]byte(`{"users":[{"id":1,"uuid":"u1"}]}`))
		case "/api/v2/server/config":
			i := int(calls.Add(1)) - 1
			if i >= len(steps) {
				t.Errorf("unexpected config request %d", i)
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			step := steps[i]
			if got := r.Header.Get("If-None-Match"); got != step.match {
				t.Errorf("config request %d validator=%q, want %q", i, got, step.match)
			}
			if step.body == "" && r.Header.Get("If-None-Match") == step.match {
				w.WriteHeader(http.StatusNotModified)
				return
			}
			w.Header().Set("ETag", step.etag)
			_, _ = w.Write([]byte(step.body))
		default:
			t.Errorf("unexpected path %s", r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()

	ctx := context.Background()
	k := &fakeKernel{}
	s := newTestService(k)
	s.cfg = &config.Config{}
	s.pullResults = make(chan pullResult, 1)
	mb := controlplane.NewNodeMailbox()
	client := panel.NewClient(panel.ClientConfig{URL: server.URL, MachineID: 7, NodeID: 1, Token: "test-token"})
	s.source = controlplane.NewMachinePanelControlPlane(client, s.cfg.Kernel, nil, mb, nil)
	if err := s.initialSetup(ctx); err != nil {
		t.Fatal(err)
	}
	assertState := func(push, pull, port, reloads int, blocked bool) {
		t.Helper()
		if s.pushInterval != push || s.pullInterval != pull || s.lastConfig.ServerPort != port || k.reloadCalls != reloads || s.configBlocked != blocked {
			t.Errorf("push/pull=%d/%d port=%d reloads=%d blocked=%v, want %d/%d port=%d reloads=%d blocked=%v",
				s.pushInterval, s.pullInterval, s.lastConfig.ServerPort, k.reloadCalls, s.configBlocked, push, pull, port, reloads, blocked)
		}
	}
	poll := func(beforeCompletion func()) {
		t.Helper()
		s.fetchConfig(ctx, testConfigPoll(s, nil))
		if beforeCompletion != nil {
			beforeCompletion()
		}
		s.handlePollCompletion(ctx, time.Now(), <-s.pullResults)
	}

	assertState(24, 36, 8388, 0, false)
	poll(nil) // 304
	assertState(24, 36, 8388, 0, false)
	poll(nil) // push only
	assertState(90, 36, 8388, 0, false)
	poll(nil) // omission
	assertState(90, 36, 8388, 0, false)
	poll(nil) // pull only; negative push is ignored
	assertState(90, 15, 8388, 0, false)
	poll(nil) // fails validation
	assertState(90, 15, 8388, 0, true)
	k.reloadErr = kernel.ErrRolledBack
	poll(nil) // valid snapshot, failed reload
	assertState(90, 15, 8388, 1, true)
	k.reloadErr = nil
	poll(nil) // successful retry
	assertState(30, 45, 8389, 2, false)
	poll(func() {
		// This is a newer config version even though only an interval differs
		// from the applied runtime config. It has not been drained yet.
		mb.Apply(nodeConfigEvent(t, panel.NodeConfig{Protocol: "shadowsocks", ServerPort: 8389,
			BaseConfig: panel.BaseConfig{PullInterval: 25}}))
	})
	assertState(30, 45, 8389, 2, false)
	s.drainMachineMailbox(ctx)
	assertState(30, 25, 8389, 2, false)
	poll(nil) // fresh REST candidate after the WS event
	assertState(60, 25, 8389, 2, false)
	poll(nil) // accepted interval-only config allows 304 again
	assertState(60, 25, 8389, 2, false)

	// An event during kernel work wins the interval ordering too. In
	// particular, the WS event's omitted pull must not inherit the stale 50s.
	k.onReload = func() {
		mb.Apply(nodeConfigEvent(t, panel.NodeConfig{Protocol: "shadowsocks", ServerPort: 8389,
			BaseConfig: panel.BaseConfig{PushInterval: 40}}))
	}
	poll(nil)
	k.onReload = nil
	if s.pushInterval != 60 || s.pullInterval != 25 {
		t.Errorf("WS superseded a REST reload; intervals=%d/%d, want 60/25", s.pushInterval, s.pullInterval)
	}
	s.drainMachineMailbox(ctx)
	assertState(40, 25, 8389, 4, false)
	poll(nil)
	assertState(40, 25, 8389, 4, false)
}

func TestWSMailboxIntervalsStayWithTheirConfig(t *testing.T) {
	ctx := context.Background()
	k := &fakeKernel{running: true}
	s := newTestService(k)
	s.cfg = &config.Config{}
	s.machineMailbox = controlplane.NewNodeMailbox()
	s.pushInterval, s.pullInterval = 60, 60
	old := nodeConfigEvent(t, panel.NodeConfig{Protocol: "shadowsocks", ServerPort: 8388})
	s.lastConfig, s.lastConfigHash = old.Config, computeConfigHash(old.Config)
	s.updateUserState([]model.UserSpec{{ID: 1, UUID: "u1"}})
	s.markMailboxReadyAndDrain(ctx)

	invalid := nodeConfigEvent(t, panel.NodeConfig{Protocol: "unsupported", ServerPort: 8389,
		BaseConfig: panel.BaseConfig{PushInterval: 10, PullInterval: 20}})
	s.machineMailbox.Apply(invalid)
	s.drainMachineMailbox(ctx)
	if !s.configBlocked || s.lastConfig != old.Config || s.pushInterval != 60 || s.pullInterval != 60 || k.reloadCalls != 0 {
		t.Fatal("a runtime-rejected WS config must not change the applied config or intervals")
	}

	s.machineMailbox.Apply(invalid)
	s.machineMailbox.Apply(nodeConfigEvent(t, panel.NodeConfig{Protocol: "shadowsocks", ServerPort: 8390,
		BaseConfig: panel.BaseConfig{PullInterval: 25}}))
	s.drainMachineMailbox(ctx)
	if s.configBlocked || s.lastConfig.ServerPort != 8390 || s.pushInterval != 60 || s.pullInterval != 25 || k.reloadCalls != 1 {
		t.Errorf("coalesced WS snapshots: push/pull=%d/%d port=%d reloads=%d blocked=%v, want 60/25 port=8390 reloads=1 blocked=false",
			s.pushInterval, s.pullInterval, s.lastConfig.ServerPort, k.reloadCalls, s.configBlocked)
	}
}
