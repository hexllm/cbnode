package service

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/hexllm/cbnode/internal/config"
	"github.com/hexllm/cbnode/internal/controlplane"
	"github.com/hexllm/cbnode/internal/kernel"
	"github.com/hexllm/cbnode/internal/model"
	"github.com/hexllm/cbnode/internal/tracker"
)

// fakeSource is an inert control plane used to drive initialSetup / Run in
// tests without any network access.
type fakeSource struct {
	bootstrap controlplane.Bootstrap
}

func (f *fakeSource) Initial(ctx context.Context, metricsFn func() map[string]interface{}, events chan<- controlplane.Event, statuses chan<- controlplane.StatusChange) (controlplane.Bootstrap, error) {
	return f.bootstrap, nil
}
func (f *fakeSource) Poll(ctx context.Context) (controlplane.Snapshot, error) {
	return controlplane.Snapshot{}, nil
}
func (f *fakeSource) Discover(ctx context.Context, metricsFn func() map[string]interface{}, events chan<- controlplane.Event, statuses chan<- controlplane.StatusChange) (controlplane.PushClient, error) {
	return nil, nil
}
func (f *fakeSource) Metrics() controlplane.APIMetrics { return controlplane.APIMetrics{} }
func (f *fakeSource) SupportsPolling() bool            { return false }
func (f *fakeSource) SupportsDiscovery() bool          { return false }
func (f *fakeSource) Report(payload controlplane.ReportPayload) error {
	return nil
}
func (f *fakeSource) ReportDevices(push controlplane.PushClient, devices map[int][]string) bool {
	if push != nil {
		return push.SendDeviceReport(devices)
	}
	return false
}
func (f *fakeSource) SupportsReporting() bool     { return false }
func (f *fakeSource) SupportsDeviceReports() bool { return false }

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
func TestApplyPullResultConfigApplyFailureRollsBackHash(t *testing.T) {
	k := &fakeKernel{running: true, reloadErr: errors.New("reload failed"), startErr: errors.New("start failed")}
	s := newTestService(k)
	s.cfg = &config.Config{}
	oldCfg := &model.NodeSpec{Protocol: "shadowsocks", ServerPort: 1}
	s.lastConfig = oldCfg
	s.lastConfigHash = computeConfigHash(oldCfg)
	s.updateUserState([]model.UserSpec{{ID: 1, UUID: "u1"}})

	newCfg := &model.NodeSpec{Protocol: "shadowsocks", ServerPort: 2}
	s.applyPullResult(context.Background(), pullResult{config: newCfg, configHash: computeConfigHash(newCfg)})

	if s.lastConfig != oldCfg {
		t.Fatalf("lastConfig must roll back, got %#v", s.lastConfig)
	}
	if s.lastConfigHash != computeConfigHash(oldCfg) {
		t.Fatalf("lastConfigHash must roll back, got %q", s.lastConfigHash)
	}

	k.reloadErr = nil
	s.applyPullResult(context.Background(), pullResult{config: newCfg, configHash: computeConfigHash(newCfg)})
	if s.lastConfigHash != computeConfigHash(newCfg) {
		t.Fatalf("retry after rollback must apply the config, hash=%q", s.lastConfigHash)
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

// A resync request must not stay pending forever when the control plane has
// no polling support (pullViaAPIAsync returns before spawning a poll).
func TestPullViaAPIAsyncClearsResyncWhenPollingUnsupported(t *testing.T) {
	s := newTestService(&fakeKernel{})
	s.cfg = &config.Config{}
	s.source = &fakeSource{}
	s.wsResyncPending.Store(true)

	s.pullViaAPIAsync(context.Background())
	if s.wsResyncPending.Load() {
		t.Fatal("wsResyncPending must be cleared on early pull return")
	}
}

// A failed cert-triggered apply must re-arm CertRenewed for a later retry.
func TestApplyPullResultRearmsCertOnApplyFailure(t *testing.T) {
	k := &fakeKernel{running: true, reloadErr: errors.New("reload failed"), startErr: errors.New("start failed")}
	s := newTestService(k)
	s.cfg = &config.Config{}
	s.lastConfig = &model.NodeSpec{Protocol: "trojan", ServerPort: 443}
	s.updateUserState([]model.UserSpec{{ID: 1, UUID: "u1"}})

	s.cert.MarkRenewed()
	if !s.cert.CertRenewed() {
		t.Fatal("test setup: renewed flag should be set")
	}
	s.applyPullResult(context.Background(), pullResult{certChanged: true})
	if !s.cert.CertRenewed() {
		t.Fatal("failed cert apply must re-arm CertRenewed")
	}
}

// 3.7: with WS online the REST pull is skipped, so the track ticker must
// consume CertRenewed and reload the kernel with the new certificate.
func TestTrackTickerConsumesCertRenewed(t *testing.T) {
	k := &fakeKernel{}
	s := newTestService(k)
	s.cfg = &config.Config{}
	s.cfg.Node.TrackInterval = 1
	s.cfg.Node.PushInterval = 3600
	s.cfg.Node.PullInterval = 3600
	s.cfg.Node.DeviceReportInterval = 3600
	s.cfg.WS.DiscoveryInterval = 3600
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

// 3.7 (P2-6): a UUID change whose RemoveUsers fails must fall back to a full
// UpdateUsers(merged) instead of silently keeping the stale identity.
func TestApplyUserDeltaUUIDChangeRemoveFailureFallsBack(t *testing.T) {
	k := &fakeKernel{running: true, removeErr: errors.New("remove failed")}
	s := newTestService(k)
	s.cfg = &config.Config{}
	s.lastConfig = &model.NodeSpec{Protocol: "trojan"}
	s.updateUserState([]model.UserSpec{{ID: 1, UUID: "old-uuid"}})

	delta := []model.UserSpec{{ID: 1, UUID: "new-uuid"}}
	s.applyUserDelta(context.Background(), "add", delta)

	if k.removeCalls != 1 {
		t.Fatalf("removeCalls=%d, want 1", k.removeCalls)
	}
	if k.updateCalls != 1 {
		t.Fatalf("UpdateUsers fallback must run once, updateCalls=%d", k.updateCalls)
	}
	if k.addCalls != 0 {
		t.Fatalf("AddUsers must be skipped after full-update fallback, addCalls=%d", k.addCalls)
	}
	if len(s.lastUsers) != 1 || s.lastUsers[0].UUID != "new-uuid" {
		t.Fatalf("lastUsers must hold the merged set, got %#v", s.lastUsers)
	}
}

// When both RemoveUsers and the UpdateUsers fallback fail, the persisted user
// state must stay unchanged (no half-applied delta).
func TestApplyUserDeltaUUIDChangeFallbackFailureKeepsState(t *testing.T) {
	k := &fakeKernel{running: true, removeErr: errors.New("remove failed"), updateErr: errors.New("update failed")}
	s := newTestService(k)
	s.cfg = &config.Config{}
	s.lastConfig = &model.NodeSpec{Protocol: "trojan"}
	old := []model.UserSpec{{ID: 1, UUID: "old-uuid"}}
	s.updateUserState(old)

	s.applyUserDelta(context.Background(), "add", []model.UserSpec{{ID: 1, UUID: "new-uuid"}})

	if k.addCalls != 0 {
		t.Fatalf("AddUsers must not run after failed fallback, addCalls=%d", k.addCalls)
	}
	if len(s.lastUsers) != 1 || s.lastUsers[0].UUID != "old-uuid" {
		t.Fatalf("user state must stay unchanged, got %#v", s.lastUsers)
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
	if s.startKernel(&model.NodeSpec{Protocol: "trojan", TLS: 1}, users) {
		t.Fatal("non-Reality trojan must not start without a TLS certificate")
	}
	if k.startCalls != 0 {
		t.Fatalf("kernel.Start must not be called, startCalls=%d", k.startCalls)
	}

	// Explicit cert_mode none is the documented plaintext/CDN opt-out.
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
		{&model.NodeSpec{Protocol: "trojan"}, true},
		{&model.NodeSpec{Protocol: "trojan", CertConfig: &config.CertConfig{CertMode: "none"}}, false},
		{&model.NodeSpec{Protocol: "trojan", TLS: 2}, false},
	}
	for _, tc := range cases {
		if got := requiresLocalTLS(tc.spec); got != tc.want {
			t.Errorf("requiresLocalTLS(%+v) = %v, want %v", tc.spec, got, tc.want)
		}
	}
}
