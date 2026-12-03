package service

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/hexllm/cbnode/internal/cert"
	"github.com/hexllm/cbnode/internal/config"
	"github.com/hexllm/cbnode/internal/controlplane"
	"github.com/hexllm/cbnode/internal/kernel"
	"github.com/hexllm/cbnode/internal/model"
	"github.com/hexllm/cbnode/internal/nlog"
	"github.com/hexllm/cbnode/internal/panel"
	"github.com/hexllm/cbnode/internal/tracker"
)

// fakeSource is an inert control plane used to drive initialSetup / Run in
// tests without any network access.
type fakeSource struct {
	bootstrap controlplane.Bootstrap
}

func (f *fakeSource) Initial(context.Context, chan<- controlplane.StatusChange) (controlplane.Bootstrap, error) {
	return f.bootstrap, nil
}
func (f *fakeSource) PollConfig(context.Context) (controlplane.ConfigSnapshot, error) {
	return controlplane.ConfigSnapshot{}, nil
}
func (f *fakeSource) PollUsers(context.Context, bool) (controlplane.UserSnapshot, error) {
	return controlplane.UserSnapshot{}, nil
}
func (f *fakeSource) Metrics() controlplane.APIMetrics { return controlplane.APIMetrics{} }
func (f *fakeSource) SupportsPolling() bool            { return false }
func (f *fakeSource) Report(payload controlplane.ReportPayload) error {
	return nil
}
func (f *fakeSource) ReportDevices(push controlplane.PushClient, devices map[int][]string) bool {
	if push != nil {
		return push.SendDeviceReport(devices)
	}
	return false
}
func (f *fakeSource) SupportsReporting() bool { return false }

// 3.6: bootstrapping with zero users must still apply panel overrides (kernel
// log level, cert_config) so the first user batch starts with correct settings.
func TestInitialSetupZeroUsersAppliesRemoteOverrides(t *testing.T) {
	k := &fakeKernel{}
	s := newTestService(k)
	s.cfg = &config.Config{}
	s.cfg.Kernel.LogLevel = "info"
	nc := &model.NodeSpec{
		Protocol:       "trojan",
		ServerPort:     443,
		KernelLogLevel: "debug",
		CertConfig:     &config.CertConfig{CertMode: "self"},
	}
	s.source = &fakeSource{bootstrap: controlplane.Bootstrap{Config: nc}}

	if err := s.initialSetup(context.Background()); err != nil {
		t.Fatalf("initialSetup: %v", err)
	}
	if k.startCalls != 0 {
		t.Fatalf("kernel must not start with 0 users, startCalls=%d", k.startCalls)
	}
	if s.cfg.Kernel.LogLevel != "debug" {
		t.Fatalf("kernel log level override lost: got %q, want debug", s.cfg.Kernel.LogLevel)
	}
	if k.logLevel != "debug" {
		t.Fatalf("kernel SetLogLevel not called: got %q, want debug", k.logLevel)
	}
	if s.cfg.Cert.CertMode != "self" {
		t.Fatalf("cert_config override lost: got %q, want self", s.cfg.Cert.CertMode)
	}
	if !s.cert.HasCert() {
		t.Fatal("self-signed cert must be materialized during 0-user bootstrap")
	}
}

func TestWSCompatibilityHintsDoNotReload(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*panel.NodeConfig)
	}{
		{"kernel_type", func(cfg *panel.NodeConfig) { cfg.KernelType = "xray" }},
		{"top-level auto_tls", func(cfg *panel.NodeConfig) { cfg.AutoTLS = true }},
		{"top-level domain", func(cfg *panel.NodeConfig) { cfg.Domain = "legacy.example" }},
		{"unsupported SS plugin", func(cfg *panel.NodeConfig) { cfg.Plugin = "legacy-plugin" }},
		{"panel route ID", func(cfg *panel.NodeConfig) { cfg.Routes[0].ID = 2 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			k := &fakeKernel{running: true}
			s := newTestService(k)
			s.cfg = &config.Config{}
			cfg := panel.NodeConfig{Protocol: "shadowsocks", ServerPort: 8388, Cipher: "aes-128-gcm",
				Routes: []panel.RouteRule{{ID: 1, Action: "block", Match: []string{"example.test"}}}}
			s.lastConfig = model.NodeSpecFromPanel(&cfg)
			s.lastConfigHash = computeConfigHash(s.lastConfig)
			s.updateUserState([]model.UserSpec{{ID: 1, UUID: "u1"}})

			tc.change(&cfg)
			event, err := controlplane.TranslateWSEvent(panel.WSEvent{Type: panel.WSEventSyncConfig, Config: &cfg}, s.cfg.Kernel)
			if err != nil {
				t.Fatal(err)
			}
			s.handleWSEvent(ctx, event)
			if k.reloadCalls != 0 || s.configBlocked {
				t.Fatalf("compatibility-only change: reloads=%d blocked=%v, want 0/false", k.reloadCalls, s.configBlocked)
			}
			if s.lastConfig.Routes[0].ID != 1 {
				t.Fatal("config comparison must not mutate the applied route")
			}
		})
	}
}

func TestWSConfigStillReloadsRuntimeFields(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*panel.NodeConfig)
	}{
		{"port", func(cfg *panel.NodeConfig) { cfg.ServerPort++ }},
		{"protocol", func(cfg *panel.NodeConfig) { cfg.Protocol = "anytls" }},
		{"proxy protocol", func(cfg *panel.NodeConfig) { cfg.AcceptProxyProtocol = true }},
		{"listen", func(cfg *panel.NodeConfig) { cfg.ListenIP = "127.0.0.1" }},
		{"transport", func(cfg *panel.NodeConfig) { cfg.Network = "ws" }},
		{"route action", func(cfg *panel.NodeConfig) { cfg.Routes[0].Action = "direct" }},
		{"TLS Host fallback", func(cfg *panel.NodeConfig) { cfg.Host = "fallback.example" }},
		{"TLS ServerName", func(cfg *panel.NodeConfig) { cfg.ServerName = "sni.example" }},
		{"kernel log level", func(cfg *panel.NodeConfig) { cfg.KernelLogLevel = "debug" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			k := &fakeKernel{running: true}
			s := newTestService(k)
			s.cfg = &config.Config{}
			if _, err := s.cert.Reconfigure(ctx, config.CertConfig{CertMode: "self"}); err != nil {
				t.Fatal(err)
			}
			cfg := panel.NodeConfig{Protocol: "trojan", ServerPort: 443, TLS: 1,
				Routes: []panel.RouteRule{{ID: 1, Action: "block", Match: []string{"example.test"}}}}
			s.lastConfig = model.NodeSpecFromPanel(&cfg)
			s.lastConfigHash = computeConfigHash(s.lastConfig)
			s.updateUserState([]model.UserSpec{{ID: 1, UUID: "u1"}})

			tc.change(&cfg)
			event, err := controlplane.TranslateWSEvent(panel.WSEvent{Type: panel.WSEventSyncConfig, Config: &cfg}, s.cfg.Kernel)
			if err != nil {
				t.Fatal(err)
			}
			s.handleWSEvent(ctx, event)
			if k.reloadCalls != 1 || k.reloadConfig != event.Config || s.configBlocked {
				t.Fatalf("runtime change: reloads=%d blocked=%v, want 1/false and new config", k.reloadCalls, s.configBlocked)
			}
			if k.logLevel != cfg.KernelLogLevel {
				t.Errorf("kernel log level=%q, want %q", k.logLevel, cfg.KernelLogLevel)
			}
		})
	}
}

func TestWSConfigEmptyCertIsNoOpButNoneClears(t *testing.T) {
	ctx := context.Background()
	k := &fakeKernel{running: true}
	s := newTestService(k)
	s.cfg = &config.Config{Cert: config.CertConfig{CertMode: "self"}}
	if _, err := s.cert.Reconfigure(ctx, s.cfg.Cert); err != nil {
		t.Fatal(err)
	}
	cfg := panel.NodeConfig{Protocol: "trojan", ServerPort: 443, TLS: 1}
	s.lastConfig = model.NodeSpecFromPanel(&cfg)
	s.lastConfigHash = computeConfigHash(s.lastConfig)
	s.updateUserState([]model.UserSpec{{ID: 1, UUID: "u1"}})

	push := func(certCfg *panel.CertConfig) {
		t.Helper()
		cfg.CertConfig = certCfg
		event, err := controlplane.TranslateWSEvent(panel.WSEvent{Type: panel.WSEventSyncConfig, Config: &cfg}, s.cfg.Kernel)
		if err != nil {
			t.Fatal(err)
		}
		s.handleWSEvent(ctx, event)
	}
	push(&panel.CertConfig{})
	if k.reloadCalls != 0 || !s.cert.HasCert() {
		t.Errorf("empty cert override: reloads=%d has cert=%v, want 0/true", k.reloadCalls, s.cert.HasCert())
	}
	reloads := k.reloadCalls
	push(&panel.CertConfig{CertMode: "none"})
	if k.reloadCalls != reloads+1 || s.cert.HasCert() || s.cfg.Cert.CertMode != "none" {
		t.Error("explicit none must clear the cert and reload the kernel")
	}
}

// 3.7: when applying a pushed config fails (Reload and restart both fail),
// lastConfig/lastConfigHash must roll back so the same push can be retried.
func TestHandleWSEventConfigApplyFailureRollsBackHash(t *testing.T) {
	k := &fakeKernel{running: true, reloadErr: errors.New("reload failed"), startErr: errors.New("start failed")}
	s := newTestService(k)
	s.cfg = &config.Config{}
	oldCfg := &model.NodeSpec{Protocol: "shadowsocks", ServerPort: 1}
	s.lastConfig = oldCfg
	s.lastConfigHash = computeConfigHash(oldCfg)
	s.updateUserState([]model.UserSpec{{ID: 1, UUID: "u1"}})

	newCfg := &model.NodeSpec{Protocol: "shadowsocks", ServerPort: 2}
	event := controlplane.Event{Type: controlplane.EventSyncConfig, Config: newCfg}
	s.handleWSEvent(context.Background(), event)

	if s.lastConfig != oldCfg {
		t.Fatalf("lastConfig must roll back to the previous config, got %#v", s.lastConfig)
	}
	if s.lastConfigHash != computeConfigHash(oldCfg) {
		t.Fatalf("lastConfigHash must roll back, got %q", s.lastConfigHash)
	}

	// Same push again after the failure is fixed must be applied, not skipped.
	k.reloadErr = nil
	s.handleWSEvent(context.Background(), event)
	if s.lastConfig != newCfg || s.lastConfigHash != computeConfigHash(newCfg) {
		t.Fatalf("retry after rollback must apply the config: cfg=%#v hash=%q", s.lastConfig, s.lastConfigHash)
	}
	if k.reloadCalls != 2 {
		t.Fatalf("reloadCalls=%d, want 2 (failed attempt + retry)", k.reloadCalls)
	}
}

// 3.7: same rollback guarantee for the REST pull path.
func TestRESTConfigApplyFailureRollsBackHashAndETag(t *testing.T) {
	k := &fakeKernel{running: true, reloadErr: errors.New("reload failed"), startErr: errors.New("start failed")}
	s := newTestService(k)
	s.cfg = &config.Config{}
	oldCfg := &model.NodeSpec{Protocol: "shadowsocks", ServerPort: 1}
	s.lastConfig = oldCfg
	s.lastConfigHash = computeConfigHash(oldCfg)
	s.updateUserState([]model.UserSpec{{ID: 1, UUID: "u1"}})

	newCfg := &model.NodeSpec{Protocol: "shadowsocks", ServerPort: 2}
	ctx, now := context.Background(), time.Now()
	accepts := 0
	apply := func() {
		r := testConfigPoll(s, newCfg)
		r.acceptConfig = func() { accepts++ }
		s.handlePollCompletion(ctx, now, r)
	}
	apply()

	if s.lastConfig != oldCfg {
		t.Fatalf("lastConfig must roll back, got %#v", s.lastConfig)
	}
	if s.lastConfigHash != computeConfigHash(oldCfg) || accepts != 0 {
		t.Fatalf("failed config advanced hash or ETag: hash=%q accepts=%d", s.lastConfigHash, accepts)
	}

	k.reloadErr = nil
	apply()
	if s.lastConfigHash != computeConfigHash(newCfg) || accepts != 1 {
		t.Fatalf("retry must apply and accept the config: hash=%q accepts=%d", s.lastConfigHash, accepts)
	}
}

// A kernel.ErrRolledBack reload failure means the kernel already restored the
// previous good config. applyChanges must not startKernel with the bad config
// again; it returns false so the caller rolls back its hash.
func TestApplyChangesRolledBackDoesNotRetryBadConfig(t *testing.T) {
	reloadErr := errors.Join(errors.New("bad config start failed"), kernel.ErrRolledBack)
	k := &fakeKernel{running: true, reloadErr: reloadErr}
	s := newTestService(k)
	s.cfg = &config.Config{}
	s.lastConfig = &model.NodeSpec{Protocol: "trojan", ServerPort: 443}
	s.updateUserState([]model.UserSpec{{ID: 1, UUID: "u1"}})

	if ok := s.applyChanges(context.Background(), true); ok {
		t.Fatal("applyChanges must report failure after a rolled-back reload")
	}
	if k.startCalls != 0 {
		t.Fatalf("startKernel must not retry the bad config, startCalls=%d", k.startCalls)
	}
	if k.reloadCalls != 1 {
		t.Fatalf("reloadCalls=%d, want 1", k.reloadCalls)
	}
}

func TestWSReconcileNotScheduledWhenPollingUnsupported(t *testing.T) {
	s := newTestService(&fakeKernel{})
	s.source = &fakeSource{}
	s.requestWSResync(context.Background(), "no REST")
	if s.userReconcile.pending() || s.userPullActive {
		t.Fatal("polling unsupported: must not retain unreachable work")
	}
}

type pollingSource struct{ fakeSource }

func (pollingSource) SupportsPolling() bool { return true }

func TestWSReconcileKeepsRequestWhilePullActive(t *testing.T) {
	s := newTestService(&fakeKernel{})
	s.source = &pollingSource{}
	testUserPoll(s, nil)
	s.requestWSResync(context.Background(), "while busy")
	if !s.userReconcile.pending() || !s.userPullActive {
		t.Fatal("skipping a busy slot must preserve both the request and active pull")
	}
	if _, ok := s.nextReconcile(time.Now()); ok {
		t.Fatal("a busy slot must wait for a result, not a retry timer")
	}
}

func TestWSReconcileKeepsRequestDuringBackoff(t *testing.T) {
	s := newTestService(&fakeKernel{})
	s.source = &pollingSource{}
	now := time.Now()
	s.userReconcile.request()
	s.userReconcile.finish(now, s.userReconcile.requested, false)
	s.requestWSResync(context.Background(), "during backoff")
	if !s.userReconcile.pending() || s.userPullActive {
		t.Fatal("backoff must preserve the request without starting a pull")
	}
	if d, ok := s.nextReconcile(now); !ok || d != time.Second {
		t.Fatalf("retry deadline = %v, %v; want 1s, true", d, ok)
	}
}

// Explicit reconciliation must not be cleared by an older in-flight result,
// even while WS is connected and the regular config poll is paused.
func TestNewerWSReconcileSurvivesOldPull(t *testing.T) {
	ctx := context.Background()
	s := newTestService(&fakeKernel{})
	s.source = &pollingSource{}
	s.wsClient = &fakePushClient{connected: true}
	s.updateUserState([]model.UserSpec{})
	old := testUserPoll(s, nil)
	s.requestWSResync(ctx, "first")
	s.requestWSResync(ctx, "second")
	s.handlePollCompletion(ctx, time.Now(), old)
	if !s.userReconcile.pending() || s.userReconcile.completed != old.request {
		t.Fatal("old result cleared a newer reconciliation request")
	}
}

func TestPollConfigFailureAllowsOnlyRevocations(t *testing.T) {
	for _, usersFirst := range []bool{false, true} {
		name := "config first"
		if usersFirst {
			name = "users first"
		}
		t.Run(name, func(t *testing.T) {
			ctx, now := context.Background(), time.Now()
			k := &fakeKernel{running: true}
			s := newTestService(k)
			s.cfg = &config.Config{}
			old := &model.NodeSpec{Protocol: "shadowsocks", ServerPort: 1}
			valid := &model.NodeSpec{Protocol: "shadowsocks", ServerPort: 2}
			s.lastConfig, s.lastConfigHash = old, computeConfigHash(old)
			keep := model.UserSpec{ID: 1, UUID: "keep", DeviceLimit: 2}
			s.updateUserState([]model.UserSpec{keep, {ID: 2, UUID: "revoked"}, {ID: 3, UUID: "old credential"}})
			wanted := []model.UserSpec{{ID: 1, UUID: "keep", DeviceLimit: 9}, {ID: 3, UUID: "rotated"}, {ID: 4, UUID: "new"}}
			userAccepts, configAccepts := 0, 0
			cfg := testConfigPoll(s, nil)
			cfg.configErr = errors.New("config handler failed")
			users := testUserPoll(s, wanted)
			users.acceptUsers = func() { userAccepts++ }
			assertRevocations := func() {
				t.Helper()
				if !equalUserSets(s.snapshotUsers(), []model.UserSpec{keep}) || s.lastConfig != old || userAccepts != 0 {
					t.Fatalf("old config must only retain still-valid authorization data: %+v", s.snapshotUsers())
				}
				for _, uuid := range []string{"revoked", "old credential", "rotated", "new"} {
					if _, ok := s.limiter.GetDeviceLimitByUUID(uuid); ok {
						t.Fatalf("unexpected credential on old config: %q", uuid)
					}
				}
			}
			if usersFirst {
				s.handlePollCompletion(ctx, now, users)
				assertRevocations()
				if _, ok := s.nextReconcile(now); ok {
					t.Fatal("staged users must wait for config, not cause a zero-delay retry")
				}
				s.handlePollCompletion(ctx, now, cfg)
			} else {
				s.handlePollCompletion(ctx, now, cfg)
				s.handlePollCompletion(ctx, now, users)
			}
			assertRevocations()

			cfg = testConfigPoll(s, valid)
			cfg.acceptConfig = func() { configAccepts++ }
			users = testUserPoll(s, wanted)
			users.acceptUsers = func() { userAccepts++ }
			if usersFirst {
				s.handlePollCompletion(ctx, now, users)
				s.handlePollCompletion(ctx, now, cfg)
			} else {
				s.handlePollCompletion(ctx, now, cfg)
				s.handlePollCompletion(ctx, now, users)
			}
			if !equalUserSets(s.snapshotUsers(), wanted) || s.lastConfig != valid || userAccepts != 1 || configAccepts != 1 {
				t.Fatalf("recovery did not install both resources: users=%+v config=%+v accepts=%d/%d", s.snapshotUsers(), s.lastConfig, userAccepts, configAccepts)
			}
		})
	}
}

type userETagSource struct {
	fakeSource
	invalidations int
}

func (s *userETagSource) InvalidateUsersETag() { s.invalidations++ }

func TestRESTRevocationApplyFailureStopsKernel(t *testing.T) {
	keep := model.UserSpec{ID: 1, UUID: "keep", SpeedLimit: 4, DeviceLimit: 2}
	before := []model.UserSpec{keep, {ID: 2, UUID: "revoked", DeviceLimit: 1}, {ID: 3, UUID: "old", DeviceLimit: 1}}
	mixed := []model.UserSpec{{ID: 1, UUID: "keep", SpeedLimit: 8, DeviceLimit: 9}, {ID: 3, UUID: "rotated", DeviceLimit: 3}, {ID: 4, UUID: "new", DeviceLimit: 2}}
	for _, tc := range []struct {
		name        string
		users       []model.UserSpec
		configFirst bool
		configOK    bool
	}{
		{"pure", before[:1], false, true},
		{"mixed_subset", mixed, false, true},
		{"mixed_full", mixed, true, true},
		{"config_rejected", mixed, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, now := context.Background(), time.Now()
			k := &fakeKernel{running: true, updateErr: errors.New("update rejected"), startErr: errors.New("restart rejected")}
			s := newTestService(k)
			source := &userETagSource{}
			s.source = source
			s.cfg = &config.Config{}
			s.tracker = tracker.New()
			s.tracker.Process(nil, map[int]map[string]bool{2: {"192.0.2.2": true}}, 1)
			s.machineMailbox = controlplane.NewNodeMailbox()
			oldCfg := &model.NodeSpec{Protocol: "shadowsocks", ServerPort: 1}
			newCfg := &model.NodeSpec{Protocol: "shadowsocks", ServerPort: 2}
			s.lastConfig, s.lastConfigHash = oldCfg, computeConfigHash(oldCfg)
			s.updateUserState(before)
			s.markMailboxReadyAndDrain(ctx)

			configAccepts, userAccepts := 0, 0
			cfg := testConfigPoll(s, newCfg)
			cfg.acceptConfig = func() { configAccepts++ }
			if !tc.configOK {
				cfg.configErr = errors.New("config rejected")
			}
			users := testUserPoll(s, tc.users)
			users.acceptUsers = func() { userAccepts++ }
			if tc.configFirst {
				s.handlePollCompletion(ctx, now, cfg)
			}
			s.handlePollCompletion(ctx, now, users)

			if k.IsRunning() || k.stopCalls != 1 || k.updateCalls != 1 || k.startCalls != 1 {
				t.Fatalf("failed revocation: running=%v stops=%d updates=%d starts=%d", k.IsRunning(), k.stopCalls, k.updateCalls, k.startCalls)
			}
			if got := s.snapshotUsers(); !slices.Equal(got, before[:1]) || s.lastUserHash != computeUserHash(before[:1]) {
				t.Fatalf("retained users = %+v, want only the old kept record %+v", got, keep)
			}
			if limit, ok := s.limiter.GetDeviceLimitByUUID(keep.UUID); !ok || limit != keep.DeviceLimit {
				t.Fatalf("retained device limit = %d, %v; want %d", limit, ok, keep.DeviceLimit)
			}
			for _, uuid := range []string{"revoked", "old", "rotated", "new"} {
				if _, ok := s.limiter.GetDeviceLimitByUUID(uuid); ok {
					t.Fatalf("ineligible identity %q remains in the limiter", uuid)
				}
			}
			if len(s.tracker.CurrentOnline()) != 0 || s.tracker.ActiveConnections() != 0 {
				t.Fatal("stopped kernel left stale online users or connections")
			}
			if userAccepts != 0 || source.invalidations != 1 || !s.userReconcile.pending() || s.hasUserBaseline() {
				t.Fatalf("failed users must retry without an ETag or delta baseline: accepts=%d invalidations=%d pending=%v baseline=%v", userAccepts, source.invalidations, s.userReconcile.pending(), s.hasUserBaseline())
			}

			k.startErr = nil
			if !tc.configFirst {
				// Config completes independently while the failed user fetch is pending.
				s.handlePollCompletion(ctx, now, cfg)
			} else {
				// Even a certificate-triggered restart must not restore old grants.
				s.cert.MarkRenewed()
				s.onTrackTick(ctx)
			}
			if !k.IsRunning() || !slices.Equal(k.startUsers, before[:1]) || userAccepts != 0 || !s.userReconcile.pending() {
				t.Fatalf("restart did not use only verified users: running=%v users=%+v accepts=%d", k.IsRunning(), k.startUsers, userAccepts)
			}
			if tc.configOK {
				if s.lastConfig != newCfg || configAccepts != 1 || s.configReconcile.pending() {
					t.Fatal("user failure must not block a successful config candidate")
				}
			} else if s.lastConfig != oldCfg || configAccepts != 0 || !s.configReconcile.pending() {
				t.Fatal("failed config must also remain pending without advancing its ETag")
			}

			if !tc.configOK {
				s.handlePollCompletion(ctx, now, testConfigPoll(s, newCfg))
			}
			k.updateErr = nil
			retry := testUserPoll(s, tc.users)
			retry.acceptUsers = users.acceptUsers
			s.handlePollCompletion(ctx, now, retry)
			if got := s.snapshotUsers(); !slices.Equal(got, tc.users) || userAccepts != 1 || s.userReconcile.pending() || !s.hasUserBaseline() {
				t.Fatalf("fresh users did not recover: users=%+v accepts=%d", got, userAccepts)
			}
		})
	}
}

func TestMailboxConfigRejectionAllowsOnlyRevocations(t *testing.T) {
	ctx, now := context.Background(), time.Now()
	k := &fakeKernel{running: true, reloadErr: kernel.ErrRolledBack}
	s := newTestService(k)
	s.cfg = &config.Config{}
	s.source = &pollingSource{}
	// Drive synthetic poll completions below instead of starting fetch goroutines.
	s.configReconcile.next, s.userReconcile.next = now.Add(time.Hour), now.Add(time.Hour)
	s.machineMailbox = controlplane.NewNodeMailbox()
	oldCfg := &model.NodeSpec{Protocol: "shadowsocks", ServerPort: 1}
	newCfg := &model.NodeSpec{Protocol: "shadowsocks", ServerPort: 2}
	s.lastConfig, s.lastConfigHash = oldCfg, computeConfigHash(oldCfg)
	keep := model.UserSpec{ID: 1, UUID: "keep", SpeedLimit: 4, DeviceLimit: 2}
	s.updateUserState([]model.UserSpec{keep, {ID: 2, UUID: "revoked"}, {ID: 3, UUID: "old"}})
	s.markMailboxReadyAndDrain(ctx)

	wanted := []model.UserSpec{{ID: 1, UUID: "keep", SpeedLimit: 8, DeviceLimit: 9}, {ID: 3, UUID: "rotated"}, {ID: 4, UUID: "new"}}
	k.onUpdateUsers = func(users []model.UserSpec) {
		if !slices.Equal(users, []model.UserSpec{keep}) {
			t.Fatalf("kernel received more than the verified intersection: %+v", users)
		}
	}
	s.machineMailbox.Apply(controlplane.Event{Type: controlplane.EventSyncConfig, Config: newCfg})
	s.machineMailbox.Apply(controlplane.Event{Type: controlplane.EventSyncUsers, Users: wanted})
	s.drainMachineMailbox(ctx)
	if !s.configBlocked || s.lastConfig != oldCfg || !s.configReconcile.pending() || k.reloadCalls != 1 {
		t.Fatal("mailbox config was not rejected and queued for reconciliation")
	}
	if got := s.snapshotUsers(); !slices.Equal(got, []model.UserSpec{keep}) || k.updateCalls != 1 || s.hasUserBaseline() {
		t.Fatalf("after rejection: users=%+v updates=%d baseline=%v", got, k.updateCalls, s.hasUserBaseline())
	}
	// RejectUsers wakes the mailbox to request reconciliation.
	s.drainMachineMailbox(ctx)
	if !s.userReconcile.pending() {
		t.Fatal("rejected WS user candidate did not request reconciliation")
	}

	k.reloadErr = nil
	s.handlePollCompletion(ctx, now, testConfigPoll(s, newCfg))
	if s.configBlocked || s.lastConfig != newCfg {
		t.Fatal("valid config did not recover")
	}
	// Even with usable config, a delta cannot build on rejected full users.
	s.machineMailbox.Apply(controlplane.Event{Type: controlplane.EventSyncUserDelta,
		DeltaAction: "add", DeltaUsers: []model.UserSpec{{ID: 5, UUID: "delta"}}})
	s.drainMachineMailbox(ctx)
	if k.updateCalls != 1 || s.hasUserBaseline() {
		t.Fatal("delta used the rejected baseline after config recovery")
	}

	k.onUpdateUsers = nil
	users := testUserPoll(s, wanted)
	accepted := false
	users.acceptUsers = func() { accepted = true }
	s.handlePollCompletion(ctx, now, users)
	if got := s.snapshotUsers(); !slices.Equal(got, wanted) || k.updateCalls != 2 || !s.hasUserBaseline() || !accepted || s.userReconcile.pending() {
		t.Fatalf("full snapshot did not restore normal grants: users=%+v updates=%d accepted=%v", got, k.updateCalls, accepted)
	}
}

// A failed config apply must not commit candidate grants or a new node logger.
func TestApplyPullResultConfigApplyFailureRollsBackUsersAndNodeLog(t *testing.T) {
	k := &fakeKernel{running: true, reloadErr: errors.New("reload failed"), startErr: errors.New("start failed")}
	s := newTestService(k)
	s.cfg = &config.Config{}
	oldCfg := &model.NodeSpec{Protocol: "shadowsocks", ServerPort: 1}
	oldUsers := []model.UserSpec{{ID: 1, UUID: "u1"}}
	s.lastConfig = oldCfg
	s.lastConfigHash = computeConfigHash(oldCfg)
	s.updateUserState(oldUsers)
	oldUserHash := s.lastUserHash
	oldNodeLog := nlog.ForNode("shadowsocks", 1)
	s.nodeLog = oldNodeLog

	newCfg := &model.NodeSpec{Protocol: "shadowsocks", ServerPort: 2}
	newUsers := []model.UserSpec{oldUsers[0], {ID: 2, UUID: "u2"}}
	cfg := testConfigPoll(s, newCfg)
	users := testUserPoll(s, newUsers)
	ctx, now := context.Background(), time.Now()
	s.handlePollCompletion(ctx, now, users)
	s.handlePollCompletion(ctx, now, cfg)

	if s.lastConfig != oldCfg || s.lastConfigHash != computeConfigHash(oldCfg) {
		t.Fatalf("config state must roll back: cfg=%#v hash=%q", s.lastConfig, s.lastConfigHash)
	}
	if len(s.lastUsers) != 1 || s.lastUsers[0].ID != 1 {
		t.Fatalf("lastUsers must roll back to the previous snapshot, got %#v", s.lastUsers)
	}
	if s.lastUserHash != oldUserHash {
		t.Fatalf("lastUserHash must roll back, got %q want %q", s.lastUserHash, oldUserHash)
	}
	if s.nodeLog != oldNodeLog {
		t.Fatal("nodeLog must roll back to the previous logger")
	}
}

// A failed cert-triggered apply must re-arm CertRenewed for a later track tick.
func TestTrackTickRearmsCertOnApplyFailure(t *testing.T) {
	k := &fakeKernel{running: true, reloadErr: errors.New("reload failed"), startErr: errors.New("start failed")}
	s := newTestService(k)
	s.cfg = &config.Config{}
	s.lastConfig = &model.NodeSpec{Protocol: "trojan", ServerPort: 443}
	s.updateUserState([]model.UserSpec{{ID: 1, UUID: "u1"}})

	s.cert.MarkRenewed()
	if !s.cert.CertRenewed() {
		t.Fatal("test setup: renewed flag should be set")
	}
	s.cert.MarkRenewed()
	ctx := context.Background()
	s.onTrackTick(ctx)
	if !s.cert.CertRenewed() {
		t.Fatal("failed cert apply must re-arm CertRenewed")
	}
	k.reloadErr = nil
	s.cert.MarkRenewed()
	s.onTrackTick(ctx)
	if k.reloadCalls != 2 || s.cert.CertRenewed() {
		t.Fatalf("later track tick must successfully retry renewal, reload calls=%d", k.reloadCalls)
	}
}

// 3.7: with WS online the track ticker must
// consume CertRenewed and reload the kernel with the new certificate.
func TestTrackTickerConsumesCertRenewed(t *testing.T) {
	k := &fakeKernel{}
	s := newTestService(k)
	s.cfg = &config.Config{}
	s.cfg.Node.TrackInterval = 1
	s.cfg.Node.DeviceReportInterval = 3600
	s.tracker = tracker.New()
	nc := &model.NodeSpec{Protocol: "trojan", ServerPort: 443, CertConfig: &config.CertConfig{CertMode: "self"}}
	users := []model.UserSpec{{ID: 1, UUID: "u1"}}
	fs := &fakeSource{bootstrap: controlplane.Bootstrap{Config: nc, Users: users}}
	s.source = fs
	s.sink = fs

	reloaded := make(chan struct{}, 1)
	k.onReload = func() {
		select {
		case reloaded <- struct{}{}:
		default:
		}
	}
	s.cert.MarkRenewed()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- s.Run(ctx) }()

	select {
	case <-reloaded:
	case <-time.After(5 * time.Second):
		t.Fatal("cert renewal was not consumed by the track ticker")
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not stop after cancel")
	}
	if k.reloadCalls != 1 {
		t.Fatalf("reloadCalls=%d, want 1", k.reloadCalls)
	}
	if s.cert.CertRenewed() {
		t.Fatal("renewed flag must be consumed exactly once")
	}
}

func TestMailboxDeltaWithoutBaselineRequestsReconcile(t *testing.T) {
	ctx := context.Background()
	k := &fakeKernel{}
	s := newTestService(k)
	s.lastConfig = &model.NodeSpec{Protocol: "shadowsocks", ServerPort: 8388}
	s.machineMailbox = controlplane.NewNodeMailbox()
	s.source = &pollingSource{}
	s.userReconcile.next = time.Now().Add(time.Hour)
	s.markMailboxReadyAndDrain(ctx)

	applyMailboxUserDelta(ctx, s, "add", []model.UserSpec{{ID: 1, UUID: "new-user"}})

	if s.hasUserBaseline() || s.snapshotUsers() != nil || k.startCalls != 0 || k.updateCalls != 0 {
		t.Fatal("a delta with no baseline must leave the service and kernel without users")
	}
	if !s.userReconcile.pending() {
		t.Fatal("a delta with no baseline must queue REST reconciliation")
	}
}

func TestMailboxDeltaUUIDChange(t *testing.T) {
	updateErr := errors.New("update failed")
	for _, tc := range []struct {
		name                string
		updateErr, startErr error
		wantStarts          int
	}{
		{name: "full update"},
		{name: "restart fallback", updateErr: updateErr, wantStarts: 1},
		{name: "rollback and reconcile", updateErr: updateErr, startErr: errors.New("restart failed"), wantStarts: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			k := &fakeKernel{running: true, updateErr: tc.updateErr, startErr: tc.startErr}
			s := newTestService(k)
			s.lastConfig = &model.NodeSpec{Protocol: "trojan"}
			s.machineMailbox = controlplane.NewNodeMailbox()
			s.source = &pollingSource{}
			s.userReconcile.next = time.Now().Add(time.Hour) // Inspect the queued request without starting a fetch.
			old := model.UserSpec{ID: 1, UUID: "old-uuid", SpeedLimit: 4, DeviceLimit: 2}
			rotated := model.UserSpec{ID: 1, UUID: "new-uuid", SpeedLimit: 8, DeviceLimit: 3}
			other := model.UserSpec{ID: 2, UUID: "keep"}
			base := []model.UserSpec{old, other}
			s.updateUserState(base)
			s.markMailboxReadyAndDrain(ctx)

			want := []model.UserSpec{rotated, other}
			k.onUpdateUsers = func(users []model.UserSpec) {
				if !slices.Equal(users, want) {
					t.Fatal("kernel update must replace the old credential and keep the other user")
				}
			}
			applyMailboxUserDelta(ctx, s, "add", []model.UserSpec{rotated})

			if k.updateCalls != 1 || k.startCalls != tc.wantStarts {
				t.Fatalf("kernel updates=%d starts=%d, want 1/%d", k.updateCalls, k.startCalls, tc.wantStarts)
			}
			if tc.wantStarts != 0 && (k.startConfig != s.lastConfig || !slices.Equal(k.startUsers, want)) {
				t.Fatal("restart fallback must use the current config and merged snapshot")
			}
			if tc.startErr != nil {
				if !slices.Equal(s.snapshotUsers(), base) || s.lastUserHash != computeUserHash(base) {
					t.Fatal("failed update and restart must restore the previous service snapshot and hash")
				}
				assertKernelUserLimits(t, k, old.UUID, old.SpeedLimit, old.DeviceLimit)
				assertKernelUserLimits(t, k, rotated.UUID, 0, 0)
				if s.hasUserBaseline() {
					t.Fatal("failed update must discard the mailbox candidate baseline")
				}
				s.drainMachineMailbox(ctx)
				if !s.userReconcile.pending() {
					t.Fatal("failed update must queue REST reconciliation")
				}
				return
			}
			if !k.IsRunning() || !slices.Equal(s.snapshotUsers(), want) || s.lastUserHash != computeUserHash(want) || !s.hasUserBaseline() {
				t.Fatal("successful apply must leave the kernel running with the rotated user snapshot")
			}
			assertKernelUserLimits(t, k, old.UUID, 0, 0)
			assertKernelUserLimits(t, k, rotated.UUID, rotated.SpeedLimit, rotated.DeviceLimit)
		})
	}
}

// An all-empty cert_config (`cert_config: {}`) from the panel must be treated
// as "no override": the already-loaded certificate survives. Only an explicit
// cert_mode: "none" may clear it.
func TestApplyNodeCertEmptyConfigKeepsLoadedCert(t *testing.T) {
	k := &fakeKernel{}
	s := newTestService(k)
	s.cfg = &config.Config{Cert: config.CertConfig{CertMode: "self"}}
	if _, err := s.cert.Reconfigure(context.Background(), s.cfg.Cert); err != nil {
		t.Fatalf("Reconfigure(self): %v", err)
	}
	if !s.cert.HasCert() {
		t.Fatal("self-signed cert must be loaded before the empty override")
	}

	if changed, err := s.applyNodeCert(context.Background(), &config.CertConfig{}); err != nil || changed {
		t.Fatalf("empty cert_config must not report a cert change: changed=%v err=%v", changed, err)
	}
	if !s.cert.HasCert() {
		t.Fatal("empty cert_config must not clear the loaded certificate")
	}
	if s.cfg.Cert.CertMode != "self" {
		t.Fatalf("empty cert_config must not overwrite local cert config, got %q", s.cfg.Cert.CertMode)
	}

	// Explicit none is still honored.
	if changed, err := s.applyNodeCert(context.Background(), &config.CertConfig{CertMode: "none"}); err != nil || !changed {
		t.Fatalf("explicit cert_mode none must report the cert change: changed=%v err=%v", changed, err)
	}
	if s.cert.HasCert() {
		t.Fatal("explicit cert_mode none must clear the certificate")
	}
}

// P1-2: a failed cert reconfigure is propagated instead of being swallowed,
// and the previous service cert config is kept.
func TestApplyNodeCertReturnsErrorAndKeepsOldConfig(t *testing.T) {
	k := &fakeKernel{}
	s := newTestService(k)
	s.cfg = &config.Config{Cert: config.CertConfig{CertMode: "self"}}
	if _, err := s.cert.Reconfigure(context.Background(), s.cfg.Cert); err != nil {
		t.Fatalf("Reconfigure(self): %v", err)
	}
	oldTLS := s.cert.TLSCert()

	changed, err := s.applyNodeCert(context.Background(), &config.CertConfig{
		CertMode: "file",
		CertFile: "/definitely/not/a/cert.pem",
		KeyFile:  "/definitely/not/a/key.pem",
	})
	if err == nil {
		t.Fatal("a failed cert reconfigure must return an error")
	}
	if changed {
		t.Fatal("failed cert reconfigure must not report a change")
	}
	if s.cfg.Cert.CertMode != "self" {
		t.Fatalf("service cert config must stay self, got %q", s.cfg.Cert.CertMode)
	}
	if !s.cert.HasCert() || string(s.cert.TLSCert().CertPEM) != string(oldTLS.CertPEM) {
		t.Fatal("previously loaded certificate must survive a failed reconfigure")
	}
}

// P1-2: applyRemoteOverrides must surface cert errors so the caller aborts the
// whole config apply.
func TestApplyRemoteOverridesPropagatesCertError(t *testing.T) {
	s := newTestService(&fakeKernel{})
	s.cfg = &config.Config{}
	_, err := s.applyRemoteOverrides(context.Background(), &model.NodeSpec{
		Protocol: "anytls",
		CertConfig: &config.CertConfig{
			CertMode: "file",
			CertFile: "/nope/cert.pem",
			KeyFile:  "/nope/key.pem",
		},
	})
	if err == nil {
		t.Fatal("applyRemoteOverrides must propagate cert reconfigure errors")
	}
}

// P1-2: startKernel is fail-closed for locally-terminated TLS protocols.
func TestStartKernelRejectsMissingTLSCert(t *testing.T) {
	k := &fakeKernel{}
	s := newTestService(k)
	users := []model.UserSpec{{ID: 1, UUID: "uuid-1"}}

	if s.startKernel(&model.NodeSpec{Protocol: "anytls"}, users) {
		t.Fatal("anytls must not start without a TLS certificate")
	}
	if s.startKernel(&model.NodeSpec{Protocol: "trojan", TLS: 1, CertConfig: &config.CertConfig{CertMode: "dns", Domain: "a.example", DNSProvider: "cloudflare"}}, users) {
		t.Fatal("trojan with local cert_mode must not start without a TLS certificate")
	}
	if k.startCalls != 0 {
		t.Fatalf("kernel.Start must not be called, startCalls=%d", k.startCalls)
	}

	// Omitted/empty cert_config or explicit cert_mode none allows upstream CDN/Nginx TLS.
	if !s.startKernel(&model.NodeSpec{Protocol: "trojan", TLS: 1}, users) {
		t.Fatal("trojan without cert_config must be allowed for upstream TLS")
	}
	if !s.startKernel(&model.NodeSpec{Protocol: "trojan", TLS: 1, CertConfig: &config.CertConfig{CertMode: "none"}}, users) {
		t.Fatal("trojan with explicit cert_mode none must be allowed to start")
	}
	// Reality does not use the local cert material.
	if !s.startKernel(&model.NodeSpec{Protocol: "trojan", TLS: 2}, users) {
		t.Fatal("trojan Reality must not require a local certificate")
	}
}

func TestRequiresLocalTLS(t *testing.T) {
	cases := []struct {
		spec *model.NodeSpec
		want bool
	}{
		{&model.NodeSpec{Protocol: "shadowsocks"}, false},
		{&model.NodeSpec{Protocol: "anytls"}, true},
		{&model.NodeSpec{Protocol: "trojan"}, false},
		{&model.NodeSpec{Protocol: "trojan", CertConfig: &config.CertConfig{}}, false},
		{&model.NodeSpec{Protocol: "trojan", CertConfig: &config.CertConfig{CertMode: "none"}}, false},
		{&model.NodeSpec{Protocol: "trojan", CertConfig: &config.CertConfig{CertMode: "dns"}}, true},
		{&model.NodeSpec{Protocol: "trojan", TLS: 2}, false},
	}
	for _, tc := range cases {
		if got := requiresLocalTLS(tc.spec); got != tc.want {
			t.Errorf("requiresLocalTLS(%+v) = %v, want %v", tc.spec, got, tc.want)
		}
	}
}

// writeFileCertForTest writes a self-signed certificate/key pair for domain
// under dir. The serial makes the two test images distinguishable even when
// callers only compare PEM material.
func writeFileCertForTest(t *testing.T, dir, domain string, serial int64) (certFile, keyFile string, certPEM []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject:      pkix.Name{CommonName: domain},
		DNSNames:     []string{domain},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}
	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	certFile = filepath.Join(dir, "cert.pem")
	keyFile = filepath.Join(dir, "key.pem")
	if err := os.WriteFile(certFile, certPEM, 0o600); err != nil {
		t.Fatalf("write cert: %v", err)
	}
	if err := os.WriteFile(keyFile, keyPEM, 0o600); err != nil {
		t.Fatalf("write key: %v", err)
	}
	return certFile, keyFile, certPEM
}

// A successful cert override followed by a kernel apply failure must restore
// both the manager's material and the service config, not only lastConfig.
func TestConfigApplyRollsBackCertOverrideWhenKernelFails(t *testing.T) {
	ctx := context.Background()
	certA, keyA, pemA := writeFileCertForTest(t, t.TempDir(), "a.example", 1)
	certB, keyB, _ := writeFileCertForTest(t, t.TempDir(), "b.example", 2)
	certCfgA := config.CertConfig{CertMode: "file", CertFile: certA, KeyFile: keyA, CertDir: t.TempDir()}

	certMgr := cert.NewManager(certCfgA)
	if err := certMgr.Start(ctx); err != nil {
		t.Fatalf("start cert manager: %v", err)
	}
	if got := certMgr.TLSCert().CertPEM; string(got) != string(pemA) {
		t.Fatal("test setup: cert manager did not load certificate A")
	}

	k := &fakeKernel{running: true, reloadErr: kernel.ErrRolledBack}
	s := newTestService(k)
	s.cert = certMgr
	s.cfg = &config.Config{Cert: certCfgA}
	s.cfg.Kernel.LogLevel = "info"
	oldCfg := &model.NodeSpec{Protocol: "shadowsocks", ServerPort: 1}
	s.lastConfig = oldCfg
	s.lastConfigHash = computeConfigHash(oldCfg)
	s.updateUserState([]model.UserSpec{{ID: 1, UUID: "u1"}})

	newCfg := &model.NodeSpec{
		Protocol:       "shadowsocks",
		ServerPort:     1,
		KernelLogLevel: "debug",
		CertConfig:     &config.CertConfig{CertMode: "file", CertFile: certB, KeyFile: keyB},
	}
	if s.applyConfigSnapshot(ctx, newCfg, computeConfigHash(newCfg)) {
		t.Fatal("kernel reload failure must fail the config snapshot")
	}
	if k.reloadCalls != 1 {
		t.Fatalf("test setup: expected one Reload call, got %d", k.reloadCalls)
	}
	if s.cfg.Cert.CertMode != "file" || s.cfg.Cert.CertFile != certA ||
		s.cfg.Cert.KeyFile != keyA || s.cfg.Cert.CertDir != certCfgA.CertDir {
		t.Fatalf("service cert config was not rolled back: %+v", s.cfg.Cert)
	}
	if got := s.cert.TLSCert().CertPEM; string(got) != string(pemA) {
		t.Fatal("cert manager still serves certificate B after rollback")
	}
	if s.cfg.Kernel.LogLevel != "info" || k.logLevel != "info" {
		t.Fatalf("kernel log level not rolled back: service=%q kernel=%q", s.cfg.Kernel.LogLevel, k.logLevel)
	}
	if s.lastConfig != oldCfg || s.lastConfigHash != computeConfigHash(oldCfg) {
		t.Fatal("lastConfig/lastConfigHash were not rolled back")
	}
}

// The rollback must not run on the success path: certificate B stays active.
func TestConfigApplyKeepsCertOverrideOnSuccess(t *testing.T) {
	ctx := context.Background()
	certA, keyA, _ := writeFileCertForTest(t, t.TempDir(), "a.example", 1)
	certB, keyB, pemB := writeFileCertForTest(t, t.TempDir(), "b.example", 2)
	certCfgA := config.CertConfig{CertMode: "file", CertFile: certA, KeyFile: keyA, CertDir: t.TempDir()}

	certMgr := cert.NewManager(certCfgA)
	if err := certMgr.Start(ctx); err != nil {
		t.Fatalf("start cert manager: %v", err)
	}

	k := &fakeKernel{running: true}
	s := newTestService(k)
	s.cert = certMgr
	s.cfg = &config.Config{Cert: certCfgA}
	s.cfg.Kernel.LogLevel = "info"
	oldCfg := &model.NodeSpec{Protocol: "shadowsocks", ServerPort: 1}
	s.lastConfig = oldCfg
	s.lastConfigHash = computeConfigHash(oldCfg)
	s.updateUserState([]model.UserSpec{{ID: 1, UUID: "u1"}})

	newCfg := &model.NodeSpec{
		Protocol:       "shadowsocks",
		ServerPort:     1,
		KernelLogLevel: "debug",
		CertConfig:     &config.CertConfig{CertMode: "file", CertFile: certB, KeyFile: keyB},
	}
	if !s.applyConfigSnapshot(ctx, newCfg, computeConfigHash(newCfg)) {
		t.Fatal("successful kernel reload must keep the config snapshot")
	}
	if s.cfg.Cert.CertFile != certB || s.cfg.Cert.KeyFile != keyB {
		t.Fatalf("cert override was not kept on success: %+v", s.cfg.Cert)
	}
	if got := s.cert.TLSCert().CertPEM; string(got) != string(pemB) {
		t.Fatal("cert manager did not keep certificate B on success")
	}
	if s.cfg.Kernel.LogLevel != "debug" || k.logLevel != "debug" {
		t.Fatalf("kernel log level not applied: service=%q kernel=%q", s.cfg.Kernel.LogLevel, k.logLevel)
	}
	if s.lastConfig != newCfg || s.lastConfigHash != computeConfigHash(newCfg) {
		t.Fatal("successful apply did not commit lastConfig/lastConfigHash")
	}
}

// If restoring the previous certificate itself fails, the service must not
// pretend the old config is active, and the log level rollback must still run.
func TestConfigApplyCertRollbackFailureStillRestoresLogLevel(t *testing.T) {
	ctx := context.Background()
	certA, keyA, _ := writeFileCertForTest(t, t.TempDir(), "a.example", 1)
	certB, keyB, pemB := writeFileCertForTest(t, t.TempDir(), "b.example", 2)
	certCfgA := config.CertConfig{CertMode: "file", CertFile: certA, KeyFile: keyA, CertDir: t.TempDir()}

	certMgr := cert.NewManager(certCfgA)
	if err := certMgr.Start(ctx); err != nil {
		t.Fatalf("start cert manager: %v", err)
	}
	// The manager already holds A in memory; a later rollback must fail while
	// trying to reload A from disk.
	if err := os.Remove(certA); err != nil {
		t.Fatalf("remove certificate A: %v", err)
	}

	k := &fakeKernel{running: true, reloadErr: kernel.ErrRolledBack}
	s := newTestService(k)
	s.cert = certMgr
	s.cfg = &config.Config{Cert: certCfgA}
	s.cfg.Kernel.LogLevel = "info"
	oldCfg := &model.NodeSpec{Protocol: "shadowsocks", ServerPort: 1}
	s.lastConfig = oldCfg
	s.lastConfigHash = computeConfigHash(oldCfg)
	s.updateUserState([]model.UserSpec{{ID: 1, UUID: "u1"}})

	newCfg := &model.NodeSpec{
		Protocol:       "shadowsocks",
		ServerPort:     1,
		KernelLogLevel: "debug",
		CertConfig:     &config.CertConfig{CertMode: "file", CertFile: certB, KeyFile: keyB},
	}
	if s.applyConfigSnapshot(ctx, newCfg, computeConfigHash(newCfg)) {
		t.Fatal("kernel reload failure must fail the config snapshot")
	}
	if s.cfg.Cert.CertFile != certB || s.cfg.Cert.KeyFile != keyB {
		t.Fatalf("failed cert restore must keep the new config, not claim the old one: %+v", s.cfg.Cert)
	}
	if got := s.cert.TLSCert().CertPEM; string(got) != string(pemB) {
		t.Fatal("cert manager state and service config diverged after a failed restore")
	}
	if s.cfg.Kernel.LogLevel != "info" || k.logLevel != "info" {
		t.Fatalf("log level rollback was skipped after cert restore failure: service=%q kernel=%q", s.cfg.Kernel.LogLevel, k.logLevel)
	}
	if s.lastConfig != oldCfg || s.lastConfigHash != computeConfigHash(oldCfg) {
		t.Fatal("lastConfig/lastConfigHash were not rolled back")
	}
}
