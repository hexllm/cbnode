package service

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/hexllm/cbnode/internal/cert"
	"github.com/hexllm/cbnode/internal/config"
	"github.com/hexllm/cbnode/internal/controlplane"
	"github.com/hexllm/cbnode/internal/kernel"
	"github.com/hexllm/cbnode/internal/limiter"
	"github.com/hexllm/cbnode/internal/model"
	"github.com/hexllm/cbnode/internal/tracker"
	"golang.org/x/time/rate"
)

type fakeKernel struct {
	running bool

	startErr  error
	reloadErr error
	updateErr error
	addErr    error
	removeErr error

	startCalls  int
	reloadCalls int
	updateCalls int
	addCalls    int
	removeCalls int

	// startConfig/startUsers capture the arguments of the last Start call.
	startConfig *model.NodeSpec
	startUsers  []model.UserSpec
	// reloadConfig captures the argument of the last Reload call.
	reloadConfig *model.NodeSpec

	onUpdateUsers func([]model.UserSpec)
	onAddUsers    func([]model.UserSpec)
	onRemoveUsers func([]model.UserSpec)
	onReload      func()

	speedLimitFunc  func(string) *rate.Limiter
	deviceLimitFunc func(string) (int, bool)
	logLevel        string
}

func (f *fakeKernel) Protocols() []string {
	return []string{"shadowsocks", "trojan", "anytls", "snell"}
}
func (f *fakeKernel) Start(nodeConfig *model.NodeSpec, users []model.UserSpec, tls kernel.TLSCert) error {
	_ = tls
	f.startCalls++
	f.startConfig = nodeConfig
	f.startUsers = append([]model.UserSpec(nil), users...)
	if f.startErr != nil {
		return f.startErr
	}
	f.running = true
	return nil
}
func (f *fakeKernel) Stop()           { f.running = false }
func (f *fakeKernel) IsRunning() bool { return f.running }
func (f *fakeKernel) Reload(nodeConfig *model.NodeSpec, users []model.UserSpec, tls kernel.TLSCert) error {
	_, _ = users, tls
	f.reloadCalls++
	f.reloadConfig = nodeConfig
	if f.onReload != nil {
		f.onReload()
	}
	return f.reloadErr
}
func (f *fakeKernel) AddUsers(users []model.UserSpec) (int, error) {
	f.addCalls++
	if f.onAddUsers != nil {
		f.onAddUsers(users)
	}
	if f.addErr != nil {
		return 0, f.addErr
	}
	return len(users), nil
}
func (f *fakeKernel) RemoveUsers(users []model.UserSpec) (int, error) {
	f.removeCalls++
	if f.onRemoveUsers != nil {
		f.onRemoveUsers(users)
	}
	if f.removeErr != nil {
		return 0, f.removeErr
	}
	return len(users), nil
}
func (f *fakeKernel) UpdateUsers(users []model.UserSpec) (int, int, error) {
	f.updateCalls++
	if f.onUpdateUsers != nil {
		f.onUpdateUsers(users)
	}
	if f.updateErr != nil {
		return 0, 0, f.updateErr
	}
	return len(users), 0, nil
}
func (f *fakeKernel) GetUserTraffic(ctx context.Context) (map[int][2]int64, map[int]map[string]bool, int, error) {
	_ = ctx
	return nil, nil, 0, nil
}
func (f *fakeKernel) SetSpeedLimitFunc(fn func(uuid string) *rate.Limiter) { f.speedLimitFunc = fn }
func (f *fakeKernel) SetDeviceLimitFunc(fn func(uuid string) (int, bool))  { f.deviceLimitFunc = fn }
func (f *fakeKernel) SetLogLevel(level string)                             { f.logLevel = level }
func (f *fakeKernel) UpdateGlobalDevices(users map[int][]string)           { _ = users }
func (f *fakeKernel) ClearGlobalDevices()                                  {}

func newTestService(k *fakeKernel) *Service {
	sharedLimiter := limiter.New()
	s := &Service{
		kernel:       k,
		limiter:      sharedLimiter,
		speedTracker: limiter.NewSpeedTracker(sharedLimiter),
		cert:         cert.NewManager(config.CertConfig{}),
	}
	k.SetSpeedLimitFunc(s.speedTracker.GetLimiter)
	k.SetDeviceLimitFunc(s.limiter.GetDeviceLimitByUUID)
	return s
}

func TestApplyUserUpdatePreparesLimiterBeforeKernelUpdate(t *testing.T) {
	k := &fakeKernel{running: true}
	s := newTestService(k)
	s.lastConfig = &model.NodeSpec{Protocol: "trojan"}
	oldUsers := []model.UserSpec{{ID: 1, UUID: "uuid-old", SpeedLimit: 4}}
	s.updateUserState(oldUsers)

	newUsers := []model.UserSpec{{ID: 2, UUID: "uuid-new", SpeedLimit: 8}}
	k.onUpdateUsers = func(users []model.UserSpec) {
		if len(users) != 1 || users[0].UUID != "uuid-new" {
			t.Fatalf("unexpected users passed to UpdateUsers: %#v", users)
		}
		if got := k.speedLimitFunc("uuid-new"); got == nil {
			t.Fatal("expected new user's limiter to be visible before kernel UpdateUsers")
		}
	}

	s.applyUserUpdate(context.Background(), newUsers, computeUserHash(newUsers))

	if got := k.updateCalls; got != 1 {
		t.Fatalf("UpdateUsers call count = %d, want 1", got)
	}
	if len(s.lastUsers) != 1 || s.lastUsers[0].UUID != "uuid-new" {
		t.Fatalf("lastUsers = %#v, want new users", s.lastUsers)
	}
	if s.speedTracker.GetLimiter("uuid-new") == nil {
		t.Fatal("expected limiter for new user after successful update")
	}
}

func TestApplyUserUpdateRestoresStateWhenKernelAndRestartFail(t *testing.T) {
	k := &fakeKernel{
		running:   true,
		updateErr: errors.New("update failed"),
		startErr:  errors.New("restart failed"),
	}
	s := newTestService(k)
	s.lastConfig = &model.NodeSpec{Protocol: "shadowsocks"}
	oldUsers := []model.UserSpec{{ID: 1, UUID: "uuid-old", SpeedLimit: 4}}
	s.updateUserState(oldUsers)
	oldHash := s.lastUserHash

	newUsers := []model.UserSpec{{ID: 2, UUID: "uuid-new", SpeedLimit: 8}}
	s.applyUserUpdate(context.Background(), newUsers, computeUserHash(newUsers))

	if got := k.startCalls; got != 1 {
		t.Fatalf("Start call count = %d, want 1", got)
	}
	if len(s.lastUsers) != 1 || s.lastUsers[0].UUID != "uuid-old" {
		t.Fatalf("lastUsers = %#v, want restored old users", s.lastUsers)
	}
	if s.lastUserHash != oldHash {
		t.Fatalf("lastUserHash = %q, want %q", s.lastUserHash, oldHash)
	}
	if s.speedTracker.GetLimiter("uuid-old") == nil {
		t.Fatal("expected old limiter to be restored after rollback")
	}
	if s.speedTracker.GetLimiter("uuid-new") != nil {
		t.Fatal("expected new limiter to be removed after rollback")
	}
}

func TestApplyUserDeltaAddPreparesLimiterBeforeKernelUpdate(t *testing.T) {
	k := &fakeKernel{running: true}
	s := newTestService(k)
	s.lastConfig = &model.NodeSpec{Protocol: "trojan"}
	oldUsers := []model.UserSpec{{ID: 1, UUID: "uuid-old", SpeedLimit: 4}}
	s.updateUserState(oldUsers)

	delta := []model.UserSpec{{ID: 2, UUID: "uuid-new", SpeedLimit: 8}}
	k.onAddUsers = func(users []model.UserSpec) {
		if len(users) != 1 || users[0].UUID != "uuid-new" {
			t.Fatalf("unexpected users passed to AddUsers: %#v", users)
		}
		if got := k.speedLimitFunc("uuid-new"); got == nil {
			t.Fatal("expected delta user's limiter to be visible before kernel AddUsers")
		}
	}

	s.applyUserDelta(context.Background(), "add", delta)

	if got := k.addCalls; got != 1 {
		t.Fatalf("AddUsers call count = %d, want 1", got)
	}
	if s.speedTracker.GetLimiter("uuid-new") == nil {
		t.Fatal("expected limiter for delta-added user after successful update")
	}
}

// P2-21: snell unsafe-raw with multiple users cannot attribute connections per
// PSK, so it must be rejected before the kernel starts.
func TestValidateNodeRuntimeRejectsSnellUnsafeRawMultiUser(t *testing.T) {
	cfg := &config.Config{Kernel: config.KernelConfig{Type: "singbox"}}
	spec := &model.NodeSpec{Protocol: "snell", SnellMode: "unsafe-raw"}
	users := []model.UserSpec{{ID: 1, UUID: "u1"}, {ID: 2, UUID: "u2"}}
	err := validateNodeRuntime(cfg, []string{"snell"}, spec, kernel.TLSCert{}, users)
	if err == nil {
		t.Fatal("expected snell unsafe-raw multi-user to be rejected")
	}
	if !strings.Contains(err.Error(), "unsafe-raw") || !strings.Contains(err.Error(), "single user") {
		t.Fatalf("unexpected error: %v", err)
	}
	if err := validateNodeRuntime(cfg, []string{"snell"}, spec, kernel.TLSCert{}, users[:1]); err != nil {
		t.Fatalf("single-user snell unsafe-raw must be accepted: %v", err)
	}
	if err := validateNodeRuntime(cfg, []string{"snell"}, &model.NodeSpec{Protocol: "snell", SnellMode: "default"}, kernel.TLSCert{}, users); err != nil {
		t.Fatalf("multi-user snell default mode must be accepted: %v", err)
	}
}

func TestValidateNodeRuntimeRejectsUnsupportedDNSProvider(t *testing.T) {
	cfg := &config.Config{Kernel: config.KernelConfig{Type: "singbox"}}
	err := validateNodeRuntime(cfg, []string{"shadowsocks"}, &model.NodeSpec{
		Protocol: "shadowsocks",
		CertConfig: &config.CertConfig{
			CertMode:    "dns",
			DNSProvider: "3123123",
			Domain:      "example.com",
		},
	}, kernel.TLSCert{CertPEM: []byte("CERT"), KeyPEM: []byte("KEY")}, nil)
	if err == nil {
		t.Fatal("expected error, got nil")
	}
	if err.Error() == "" {
		t.Fatal("expected non-empty error")
	}
	if got := err.Error(); !strings.HasPrefix(got, `unsupported cert_config.dns_provider "3123123" (supported: `) {
		t.Fatalf("unexpected error: %v", got)
	}
}

func TestValidateNodeRuntimeAllowsSelfManagedTLSBeforeFilesExist(t *testing.T) {
	cfg := &config.Config{Kernel: config.KernelConfig{Type: "singbox"}}
	err := validateNodeRuntime(cfg, []string{"anytls", "trojan"}, &model.NodeSpec{
		Protocol: "anytls",
		CertConfig: &config.CertConfig{
			CertMode: "self",
			Domain:   "example.com",
		},
	}, kernel.TLSCert{}, nil)
	if err != nil {
		t.Fatalf("expected self-managed TLS config to pass validation, got %v", err)
	}
}

func TestValidateNodeRuntimeAllowsSingboxRealityWithRequiredFields(t *testing.T) {
	cfg := &config.Config{Kernel: config.KernelConfig{Type: "singbox"}}
	err := validateNodeRuntime(cfg, []string{"trojan"}, &model.NodeSpec{
		Protocol: "trojan",
		TLS:      2,
		TLSSettings: map[string]any{
			"private_key": "test-key",
			"server_name": "example.com",
		},
	}, kernel.TLSCert{CertPEM: []byte("CERT"), KeyPEM: []byte("KEY")}, nil)
	if err != nil {
		t.Fatalf("expected sing-box reality validation to pass, got %v", err)
	}
}

func TestValidateNodeRuntimeRejectsRealityWithoutTLSSettings(t *testing.T) {
	cfg := &config.Config{Kernel: config.KernelConfig{Type: "singbox"}}
	err := validateNodeRuntime(cfg, []string{"trojan"}, &model.NodeSpec{
		Protocol: "trojan",
		TLS:      2,
	}, kernel.TLSCert{CertPEM: []byte("CERT"), KeyPEM: []byte("KEY")}, nil)
	if err == nil {
		t.Fatal("expected error, got nil")
	}
	if got := err.Error(); got != "reality tls requires tls_settings" {
		t.Fatalf("unexpected error: %v", got)
	}
}

func TestValidateNodeRuntimeRejectsRealityWithoutPrivateKey(t *testing.T) {
	cfg := &config.Config{Kernel: config.KernelConfig{Type: "singbox"}}
	err := validateNodeRuntime(cfg, []string{"trojan"}, &model.NodeSpec{
		Protocol: "trojan",
		TLS:      2,
		TLSSettings: map[string]any{
			"server_name": "example.com",
		},
	}, kernel.TLSCert{CertPEM: []byte("CERT"), KeyPEM: []byte("KEY")}, nil)
	if err == nil {
		t.Fatal("expected error, got nil")
	}
	if got := err.Error(); got != "reality tls requires tls_settings.private_key" {
		t.Fatalf("unexpected error: %v", got)
	}
}

func TestValidateNodeRuntimeRejectsRealityWithoutServerNameOrDest(t *testing.T) {
	cfg := &config.Config{Kernel: config.KernelConfig{Type: "singbox"}}
	err := validateNodeRuntime(cfg, []string{"trojan"}, &model.NodeSpec{
		Protocol: "trojan",
		TLS:      2,
		TLSSettings: map[string]any{
			"private_key": "test-key",
		},
	}, kernel.TLSCert{CertPEM: []byte("CERT"), KeyPEM: []byte("KEY")}, nil)
	if err == nil {
		t.Fatal("expected error, got nil")
	}
	if got := err.Error(); got != "reality tls requires tls_settings.server_name or tls_settings.dest" {
		t.Fatalf("unexpected error: %v", got)
	}
}

func TestResolveReportInterval(t *testing.T) {
	for _, tc := range []struct {
		local, bootstrap, base, want int
	}{
		{30, 60, 120, 30},
		{0, 60, 120, 60},
		{0, 0, 120, 120},
		{0, 0, 0, 60},
		{-5, 0, 0, 60},
		{0, -1, 15, 15},
		{-1, -1, -1, 60},
	} {
		if got := resolveReportInterval(tc.local, tc.bootstrap, tc.base); got != tc.want {
			t.Errorf("resolveReportInterval(%d,%d,%d) = %d, want %d",
				tc.local, tc.bootstrap, tc.base, got, tc.want)
		}
	}
}

// TestValidateTLSRequirementsTrojanUpstreamTLS covers CDN/Nginx-terminated
// Trojan: no local cert is required unless cert_config explicitly asks for one.
func TestValidateTLSRequirementsTrojanUpstreamTLS(t *testing.T) {
	cases := []struct {
		name    string
		spec    *model.NodeSpec
		wantErr bool
	}{
		{"no cert config", &model.NodeSpec{Protocol: "trojan", TLS: 1}, false},
		{"empty cert mode", &model.NodeSpec{Protocol: "trojan", TLS: 1, CertConfig: &config.CertConfig{}}, false},
		{"none cert mode", &model.NodeSpec{Protocol: "trojan", TLS: 1, CertConfig: &config.CertConfig{CertMode: "none"}}, false},
		{"self cert mode", &model.NodeSpec{Protocol: "trojan", TLS: 1, CertConfig: &config.CertConfig{CertMode: "self"}}, false},
		{"file mode without paths", &model.NodeSpec{Protocol: "trojan", TLS: 1, CertConfig: &config.CertConfig{CertMode: "file"}}, true},
		{"content mode without content", &model.NodeSpec{Protocol: "trojan", TLS: 1, CertConfig: &config.CertConfig{CertMode: "content"}}, true},
		{"anytls still requires local cert", &model.NodeSpec{Protocol: "anytls", TLS: 1}, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := validateTLSRequirements(tc.spec, kernel.TLSCert{})
			if (err != nil) != tc.wantErr {
				t.Fatalf("validateTLSRequirements() = %v, wantErr=%v", err, tc.wantErr)
			}
		})
	}
}

// TestApplyPullResultDropsStaleUsers simulates a REST poll that started before
// a newer WS user update: the older snapshot must not overwrite WS state.
func TestApplyPullResultDropsStaleUsers(t *testing.T) {
	k := &fakeKernel{running: true}
	s := newTestService(k)
	ctx := context.Background()

	oldUsers := []model.UserSpec{{ID: 1, UUID: "old"}}
	s.updateUserState(oldUsers)
	startVersion := s.userVersion

	wsUsers := []model.UserSpec{{ID: 2, UUID: "ws-new"}}
	s.updateUserState(wsUsers) // newer WS/REST state lands while poll is in flight

	staleUsers := []model.UserSpec{{ID: 3, UUID: "stale-rest"}}
	k.updateCalls = 0
	s.applyPullResult(ctx, pullResult{
		users:        staleUsers,
		userHash:     computeUserHash(staleUsers),
		startUserVer: startVersion,
	})

	if !reflect.DeepEqual(s.lastUsers, wsUsers) {
		t.Fatalf("stale REST users overwrote newer WS users: got %+v, want %+v", s.lastUsers, wsUsers)
	}
	if k.updateCalls != 0 {
		t.Fatalf("stale REST users must not reach the kernel, updateCalls=%d", k.updateCalls)
	}

	// A fresh pull (version captured after the WS update) is still applied.
	freshUsers := []model.UserSpec{{ID: 4, UUID: "fresh-rest"}}
	s.applyPullResult(ctx, pullResult{
		users:        freshUsers,
		userHash:     computeUserHash(freshUsers),
		startUserVer: s.userVersion,
	})
	if !reflect.DeepEqual(s.lastUsers, freshUsers) {
		t.Fatalf("fresh REST users were not applied: got %+v", s.lastUsers)
	}
}

type fakePushClient struct {
	connected bool
	sendCalls int
}

func (f *fakePushClient) Run(ctx context.Context)                { <-ctx.Done() }
func (f *fakePushClient) IsConnected() bool                      { return f.connected }
func (f *fakePushClient) SendDeviceReport(map[int][]string) bool { f.sendCalls++; return false }

// TestSendDeviceBatchResetsHashOnFailure ensures a failed WS enqueue does not
// silently suppress the unchanged device snapshot forever.
func TestSendDeviceBatchResetsHashOnFailure(t *testing.T) {
	tr := tracker.New()
	tr.Process(nil, map[int]map[string]bool{1: {"1.2.3.4": true}}, 1)

	push := &fakePushClient{connected: true}
	s := &Service{
		tracker:  tr,
		wsClient: push,
		sink:     &fakeSource{},
	}
	s.sendDeviceBatch()

	if push.sendCalls != 1 {
		t.Fatalf("send calls = %d, want 1", push.sendCalls)
	}
	if resent := tr.FlushAliveIPsFor(tracker.ConsumerWS); resent == nil {
		t.Fatal("failed device report must reset the WS dedup hash for retransmission")
	}
}

// P1-4: an older REST config snapshot must not overwrite a newer WS config.
func TestApplyPullResultDropsStaleConfig(t *testing.T) {
	k := &fakeKernel{running: true}
	s := newTestService(k)
	s.cfg = &config.Config{}
	oldCfg := &model.NodeSpec{Protocol: "shadowsocks", ServerPort: 443}
	s.lastConfig = oldCfg
	s.lastConfigHash = computeConfigHash(oldCfg)
	s.updateUserState([]model.UserSpec{{ID: 1, UUID: "u1"}})
	startVersion := s.configVersion

	// A newer WS config lands while the REST poll is in flight.
	wsCfg := &model.NodeSpec{Protocol: "shadowsocks", ServerPort: 8443}
	s.handleWSEvent(context.Background(), controlplane.Event{Type: controlplane.EventSyncConfig, Config: wsCfg})
	if s.configVersion == startVersion {
		t.Fatal("WS config update must bump configVersion")
	}

	staleCfg := &model.NodeSpec{Protocol: "shadowsocks", ServerPort: 9443}
	s.applyPullResult(context.Background(), pullResult{
		config:         staleCfg,
		configHash:     computeConfigHash(staleCfg),
		startConfigVer: startVersion,
	})
	if s.lastConfig != wsCfg {
		t.Fatalf("stale REST config overwrote newer WS config: got %+v, want %+v", s.lastConfig, wsCfg)
	}

	// A fresh pull (captured after the WS update) is still applied.
	freshCfg := &model.NodeSpec{Protocol: "shadowsocks", ServerPort: 10443}
	s.applyPullResult(context.Background(), pullResult{
		config:         freshCfg,
		configHash:     computeConfigHash(freshCfg),
		startConfigVer: s.configVersion,
	})
	if s.lastConfig != freshCfg {
		t.Fatalf("fresh REST config was not applied: got %+v", s.lastConfig)
	}
}

// P2-7: empty and nil slices describe the same config and must hash the same.
func TestComputeConfigHashNormalizesEmptySlices(t *testing.T) {
	nilSlices := &model.NodeSpec{Protocol: "trojan", Routes: nil}
	emptySlices := &model.NodeSpec{
		Protocol:         "trojan",
		Routes:           []model.RouteRule{},
		CustomOutbounds:  []model.OutboundConfig{},
		CustomRoutes:     []map[string]any{},
		CustomRouteRules: []model.CustomRouteRule{},
	}
	if got, want := computeConfigHash(emptySlices), computeConfigHash(nilSlices); got != want {
		t.Fatalf("empty vs nil hash mismatch: %q != %q", got, want)
	}
}

type recordingSink struct {
	*fakeSource
	payload     controlplane.ReportPayload
	payloads    []controlplane.ReportPayload
	contextSeen bool
}

func (r *recordingSink) ReportWithContext(ctx context.Context, payload controlplane.ReportPayload) error {
	_, r.contextSeen = ctx.Deadline()
	r.payload = payload
	r.payloads = append(r.payloads, payload)
	return nil
}
func (r *recordingSink) SupportsReporting() bool { return true }

// P1-6/P1-9: shutdown reporting uses a bounded context and carries the
// tracker's stable report_id for the batch.
func TestPushReportSyncUsesTimeoutAndReportID(t *testing.T) {
	sink := &recordingSink{fakeSource: &fakeSource{}}
	tr := tracker.New()
	tr.Process(map[int][2]int64{1: {10, 20}}, nil, 1)
	s := &Service{
		kernel:       &fakeKernel{},
		tracker:      tr,
		speedTracker: limiter.NewSpeedTracker(limiter.New()),
		source:       sink.fakeSource,
		sink:         sink,
	}

	s.pushReportSync()

	if !sink.contextSeen {
		t.Fatal("pushReportSync must pass a deadline-bound context")
	}
	if sink.payload.ReportID == "" {
		t.Fatal("shutdown report must carry the batch report_id")
	}
	if sink.payload.Traffic[1] != [2]int64{10, 20} {
		t.Fatalf("traffic = %v, want the flushed batch", sink.payload.Traffic)
	}
	if got := tr.PendingReportID(); got != "" {
		t.Fatalf("successful report must clear the pending report_id, got %q", got)
	}
}

func TestPushReportSyncFlushesRetryAndPendingBatches(t *testing.T) {
	sink := &recordingSink{fakeSource: &fakeSource{}}
	tr := tracker.New()
	tr.Process(map[int][2]int64{1: {10, 20}}, nil, 1)
	failed := tr.FlushTrafficBatch()
	tr.RestoreTrafficBatch(failed)
	tr.Process(map[int][2]int64{1: {15, 25}}, nil, 1)

	s := &Service{
		kernel:       &fakeKernel{},
		tracker:      tr,
		speedTracker: limiter.NewSpeedTracker(limiter.New()),
		source:       sink.fakeSource,
		sink:         sink,
	}

	s.pushReportSync()

	if len(sink.payloads) != 2 {
		t.Fatalf("payload count = %d, want 2 (retry batch + pending batch)", len(sink.payloads))
	}
	if sink.payloads[0].ReportID != failed.ReportID || sink.payloads[0].Traffic[1] != [2]int64{10, 20} {
		t.Fatalf("first payload = %+v, want retry batch %+v", sink.payloads[0], failed)
	}
	if sink.payloads[1].ReportID == "" || sink.payloads[1].ReportID == failed.ReportID || sink.payloads[1].Traffic[1] != [2]int64{5, 5} {
		t.Fatalf("second payload = %+v, want fresh report_id with delta [5 5]", sink.payloads[1])
	}
}

type slowFlushSink struct {
	*fakeSource
	calls           int
	firstDelay      time.Duration
	payloads        []controlplane.ReportPayload
	secondCtxErr    error
	secondRemaining time.Duration
}

func (s *slowFlushSink) SupportsReporting() bool { return true }

func (s *slowFlushSink) ReportWithContext(ctx context.Context, payload controlplane.ReportPayload) error {
	s.calls++
	if s.calls == 1 {
		// Consume most of the first flush's deadline, then succeed just in time.
		time.Sleep(s.firstDelay)
	} else {
		s.secondCtxErr = ctx.Err()
		if deadline, ok := ctx.Deadline(); ok {
			s.secondRemaining = time.Until(deadline)
		}
	}
	s.payloads = append(s.payloads, payload)
	return nil
}

func TestPushReportSyncSecondBatchUsesFreshContext(t *testing.T) {
	oldFirst, oldSecond := finalReportTimeout, finalReportBatchTimeout
	finalReportTimeout = 200 * time.Millisecond
	finalReportBatchTimeout = 300 * time.Millisecond
	t.Cleanup(func() {
		finalReportTimeout = oldFirst
		finalReportBatchTimeout = oldSecond
	})

	sink := &slowFlushSink{fakeSource: &fakeSource{}, firstDelay: 170 * time.Millisecond}
	tr := tracker.New()
	tr.Process(map[int][2]int64{1: {10, 20}}, nil, 1)
	failed := tr.FlushTrafficBatch()
	tr.RestoreTrafficBatch(failed)
	tr.Process(map[int][2]int64{1: {15, 25}}, nil, 1)

	s := &Service{
		kernel:       &fakeKernel{},
		tracker:      tr,
		speedTracker: limiter.NewSpeedTracker(limiter.New()),
		source:       sink.fakeSource,
		sink:         sink,
	}

	s.pushReportSync()

	if sink.calls != 2 {
		t.Fatalf("report calls = %d, want 2", sink.calls)
	}
	if sink.secondCtxErr != nil {
		t.Fatalf("second flush got an expired context: %v", sink.secondCtxErr)
	}
	if sink.secondRemaining < 150*time.Millisecond {
		t.Fatalf("second flush deadline remaining = %v, want a fresh independent timeout", sink.secondRemaining)
	}
	if len(sink.payloads) != 2 {
		t.Fatalf("payload count = %d, want 2", len(sink.payloads))
	}
	if sink.payloads[1].Traffic[1] != [2]int64{5, 5} {
		t.Fatalf("second payload = %+v, want pending delta [5 5]", sink.payloads[1])
	}
	if got := tr.PendingReportID(); got != "" {
		t.Fatalf("successful second flush must clear pending report_id, got %q", got)
	}
}

func TestStoppedKernelEmptyUsersResetsTracker(t *testing.T) {
	apply := []struct {
		name string
		run  func(s *Service)
	}{
		{
			name: "push empty user list",
			run: func(s *Service) {
				s.applyUserUpdate(context.Background(), nil, "")
			},
		},
		{
			name: "remove last user",
			run: func(s *Service) {
				s.applyUserDelta(context.Background(), "remove", []model.UserSpec{{ID: 1, UUID: "u1"}})
			},
		},
	}

	for _, tc := range apply {
		t.Run(tc.name, func(t *testing.T) {
			k := &fakeKernel{running: false}
			s := newTestService(k)
			s.lastUsers = []model.UserSpec{{ID: 1, UUID: "u1"}}
			tr := tracker.New()
			tr.Process(
				map[int][2]int64{1: {10, 20}},
				map[int]map[string]bool{1: {"1.2.3.4": true}},
				5,
			)
			s.tracker = tr
			if len(tr.CurrentOnline()) == 0 || tr.ActiveConnections() == 0 {
				t.Fatal("test setup must populate tracker before reset")
			}

			tc.run(s)

			if got := tr.CurrentOnline(); len(got) != 0 {
				t.Fatalf("CurrentOnline = %v, want empty after stopped kernel + zero users", got)
			}
			if got := tr.ActiveConnections(); got != 0 {
				t.Fatalf("ActiveConnections = %d, want 0", got)
			}
			if k.running {
				t.Fatal("kernel must stay stopped")
			}
		})
	}
}
