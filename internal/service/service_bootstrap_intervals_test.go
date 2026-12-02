package service

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/hexllm/cbnode/internal/config"
	"github.com/hexllm/cbnode/internal/controlplane"
	"github.com/hexllm/cbnode/internal/model"
	"github.com/hexllm/cbnode/internal/panel"
)

func TestMachineBootstrapConfigOrdering(t *testing.T) {
	const configETag = `"initial"`
	const configBody = `{"protocol":"shadowsocks","server_port":8388,"base_config":{"push_interval":80,"pull_interval":37}}`
	for _, tc := range []struct {
		name               string
		wsDuringRequest    int32
		wsIntervals        panel.BaseConfig
		wantPush, wantPull int
		wantETag           string
		noETag, noMailbox  bool
		invalidConfig      bool
		startErr           error
		wantErr            string
	}{
		{name: "queued before config GET", wantPush: 24, wantPull: 37, wantETag: configETag},
		{name: "arrives during config GET", wsDuringRequest: 2, wsIntervals: panel.BaseConfig{PushInterval: 43}, wantPush: 43, wantPull: 37},
		{name: "arrives during user GET", wsDuringRequest: 3, wsIntervals: panel.BaseConfig{PullInterval: 49}, wantPush: 24, wantPull: 49},
		{name: "config without ETag", noETag: true, wantPush: 24, wantPull: 37},
		{name: "without mailbox", noMailbox: true, wantPush: 24, wantPull: 37, wantETag: configETag},
		{name: "invalid REST config", invalidConfig: true, wantErr: "machine initial config normalize"},
		{name: "kernel start fails", startErr: errors.New("test start failure"), wantErr: "start kernel"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			k := &fakeKernel{startErr: tc.startErr}
			s := newTestService(k)
			s.cfg = &config.Config{}
			s.wsStatusCh = make(chan controlplane.StatusChange, 1)

			var mb *controlplane.NodeMailbox
			var registerStatus func(chan<- controlplane.StatusChange)
			var requests atomic.Int32
			statusRegistrations := 0
			if !tc.noMailbox {
				mb = controlplane.NewNodeMailbox()
				registerStatus = func(statuses chan<- controlplane.StatusChange) {
					statusRegistrations++
					if statuses != s.wsStatusCh || requests.Load() != 3 || k.startCalls != 0 {
						t.Error("expected node status registration between the initial REST requests and kernel start")
					}
				}
			}
			wsConfig := func(intervals panel.BaseConfig) controlplane.Event {
				return nodeConfigEvent(t, panel.NodeConfig{Protocol: "shadowsocks", ServerPort: 8388, BaseConfig: intervals})
			}
			queued := wsConfig(panel.BaseConfig{PushInterval: 10, PullInterval: 12})
			newer := wsConfig(tc.wsIntervals)
			paths := [...]string{"POST /api/v2/server/handshake", "GET /api/v2/server/config", "GET /api/v2/server/user", "GET /api/v2/server/config"}
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				i := requests.Add(1)
				if got := r.Method + " " + r.URL.Path; i > int32(len(paths)) || got != paths[i-1] {
					t.Errorf("unexpected request %d: %s", i, got)
					w.WriteHeader(http.StatusNotFound)
					return
				}
				// Inject events before sending each response to define the ordering
				// without sleeps or racing the startup goroutine.
				if mb != nil {
					if i == 1 {
						mb.Apply(queued)
					} else if i == tc.wsDuringRequest {
						mb.Apply(newer)
					}
				}
				switch i {
				case 1:
					_, _ = w.Write([]byte(`{"settings":{"push_interval":24}}`))
				case 2:
					if got := r.Header.Get("If-None-Match"); got != "" {
						t.Errorf("initial config GET validator=%q, want empty", got)
					}
					if !tc.noETag {
						w.Header().Set("ETag", configETag)
					}
					if tc.invalidConfig {
						_, _ = w.Write([]byte(`{"protocol":"shadowsocks","server_port":8388,"listen_ip":"invalid-ip"}`))
						return
					}
					_, _ = w.Write([]byte(configBody))
				case 3:
					_, _ = w.Write([]byte(`{"users":[{"id":1,"uuid":"u1"}]}`))
				case 4:
					if got := r.Header.Get("If-None-Match"); got != tc.wantETag {
						t.Errorf("next config GET validator=%q, want %q", got, tc.wantETag)
					}
					if r.Header.Get("If-None-Match") == configETag {
						w.WriteHeader(http.StatusNotModified)
						return
					}
					_, _ = w.Write([]byte(configBody))
				}
			}))
			defer server.Close()

			client := panel.NewClient(panel.ClientConfig{URL: server.URL, MachineID: 7, NodeID: 1})
			s.source = controlplane.NewMachinePanelControlPlane(client, s.cfg.Kernel, nil, mb, registerStatus)
			err := s.initialSetup(ctx)
			wantRegistrations := 0
			if mb != nil && !tc.invalidConfig {
				wantRegistrations = 1
			}
			if statusRegistrations != wantRegistrations {
				t.Errorf("status registrations=%d, want %d", statusRegistrations, wantRegistrations)
			}
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("startup error=%v, want %q", err, tc.wantErr)
				}
				mb.MarkReady()
				state := mb.DrainIfReady()
				if !state.HasConfig || state.Intervals != queued.Intervals {
					t.Errorf("failed bootstrap lost queued config: has config=%v, intervals=%+v", state.HasConfig, state.Intervals)
				}
			} else {
				if err != nil {
					t.Fatal(err)
				}
				if s.pushInterval != tc.wantPush || s.pullInterval != tc.wantPull {
					t.Errorf("startup push/pull=%d/%d, want %d/%d", s.pushInterval, s.pullInterval, tc.wantPush, tc.wantPull)
				}
				if !k.running || k.startCalls != 1 || k.reloadCalls != 0 || k.stopCalls != 0 {
					t.Errorf("intervals changed kernel lifecycle: running=%v starts=%d reloads=%d stops=%d", k.running, k.startCalls, k.reloadCalls, k.stopCalls)
				}
				initialUsers := []model.UserSpec{{ID: 1, UUID: "u1"}}
				if !slices.Equal(s.snapshotUsers(), initialUsers) || !slices.Equal(k.startUsers, initialUsers) {
					t.Error("bootstrap did not install the REST user baseline")
				}
				if mb != nil {
					added := model.UserSpec{ID: 2, UUID: "u2"}
					mb.Apply(controlplane.Event{Type: controlplane.EventSyncUserDelta, DeltaAction: "add", DeltaUsers: []model.UserSpec{added}})
					s.drainMachineMailbox(ctx)
					if !slices.Equal(s.snapshotUsers(), append(initialUsers, added)) {
						t.Error("mailbox delta did not merge with the bootstrap users")
					}
				}
			}
			if _, err := s.source.PollConfig(ctx); err != nil {
				t.Fatal(err)
			}
		})
	}
}
