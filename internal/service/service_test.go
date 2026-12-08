package service

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/hexllm/cbnode/internal/cert"
	"github.com/hexllm/cbnode/internal/config"
	"github.com/hexllm/cbnode/internal/controlplane"
	"github.com/hexllm/cbnode/internal/kernel"
	"github.com/hexllm/cbnode/internal/limiter"
	"github.com/hexllm/cbnode/internal/model"
	"github.com/hexllm/cbnode/internal/panel"
	"github.com/hexllm/cbnode/internal/tracker"
	"golang.org/x/time/rate"
)

type fakeKernel struct {
	running bool

	startErr  error
	reloadErr error
	updateErr error

	startCalls  int
	stopCalls   int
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
	onReload      func()

	trafficSink func(map[int][2]int64)
	// stopTraffic is injected through trafficSink by the first Stop call.
	stopTraffic map[int][2]int64

	trafficResetSink func()
	resetCalls       int
	// users mirrors the generation's installed identity set so UpdateUsers can
	// distinguish a restart-worthy identity change from a limit-only refresh.
	users []model.UserSpec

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
	f.users = append([]model.UserSpec(nil), users...)
	f.running = true
	return nil
}
func (f *fakeKernel) Stop() {
	f.stopCalls++
	f.running = false
	if f.trafficSink != nil && len(f.stopTraffic) > 0 {
		traffic := f.stopTraffic
		f.stopTraffic = nil
		f.trafficSink(traffic)
	}
}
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
	return len(users), nil
}
func (f *fakeKernel) RemoveUsers(users []model.UserSpec) (int, error) {
	f.removeCalls++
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
	toAdd, toRemove := kernel.UserDiff(f.users, users)
	f.users = append([]model.UserSpec(nil), users...)
	if len(toAdd) == 0 && len(toRemove) == 0 {
		return 0, 0, nil
	}
	// A real kernel applies an identity change through a generation switch.
	if f.trafficResetSink != nil {
		f.trafficResetSink()
	}
	f.resetCalls++
	return len(toAdd), len(toRemove), nil
}
func (f *fakeKernel) GetUserTraffic(ctx context.Context) (map[int][2]int64, map[int]map[string]bool, int, error) {
	_ = ctx
	return nil, nil, 0, nil
}
func (f *fakeKernel) SetTrafficSink(fn func(map[int][2]int64))             { f.trafficSink = fn }
func (f *fakeKernel) SetTrafficResetSink(fn func())                        { f.trafficResetSink = fn }
func (f *fakeKernel) SetSpeedLimitFunc(fn func(uuid string) *rate.Limiter) { f.speedLimitFunc = fn }
func (f *fakeKernel) SetDeviceLimitFunc(fn func(uuid string) (int, bool))  { f.deviceLimitFunc = fn }
func (f *fakeKernel) SetLogLevel(level string)                             { f.logLevel = level }

func (f *fakeKernel) UpdateGlobalDevices(map[int][]string, time.Time, <-chan struct{}) {}
func (f *fakeKernel) ClearGlobalDevices()                                              {}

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

func assertKernelUserLimits(t *testing.T, k *fakeKernel, uuid string, speedMbps, deviceLimit int) {
	t.Helper()
	bucket := k.speedLimitFunc(uuid)
	if speedMbps == 0 {
		if bucket != nil {
			t.Errorf("unexpected speed limit for %s", uuid)
		}
	} else {
		want := rate.Limit(speedMbps * 1_000_000 / 8)
		if bucket == nil || bucket.Limit() != want {
			t.Errorf("expected speed limit of %v bytes/s for %s", want, uuid)
		}
	}
	if limit, ok := k.deviceLimitFunc(uuid); limit != deviceLimit || ok != (deviceLimit > 0) {
		t.Errorf("device limit for %s = %d, %v; want %d, %v", uuid, limit, ok, deviceLimit, deviceLimit > 0)
	}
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

func TestMailboxDeltaAddPreparesLimitsBeforeKernelUpdate(t *testing.T) {
	ctx := context.Background()
	k := &fakeKernel{running: true}
	s := newTestService(k)
	s.lastConfig = &model.NodeSpec{Protocol: "trojan"}
	s.machineMailbox = controlplane.NewNodeMailbox()
	oldUser := model.UserSpec{ID: 1, UUID: "uuid-old", SpeedLimit: 4, DeviceLimit: 2}
	s.updateUserState([]model.UserSpec{oldUser})
	s.markMailboxReadyAndDrain(ctx)

	newUser := model.UserSpec{ID: 2, UUID: "uuid-new", SpeedLimit: 8, DeviceLimit: 3}
	want := []model.UserSpec{oldUser, newUser}
	k.onUpdateUsers = func(users []model.UserSpec) {
		if !reflect.DeepEqual(users, want) {
			t.Fatal("kernel UpdateUsers must receive the complete merged snapshot")
		}
		assertKernelUserLimits(t, k, "uuid-new", 8, 3)
	}

	applyMailboxUserDelta(ctx, s, "add", []model.UserSpec{newUser})

	if k.updateCalls != 1 || !reflect.DeepEqual(s.snapshotUsers(), want) {
		t.Fatal("running kernel and service must apply the merged snapshot once")
	}
	assertKernelUserLimits(t, k, "uuid-old", 4, 2)
	assertKernelUserLimits(t, k, "uuid-new", 8, 3)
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

// Start synthetic fetches at the same ordering boundary as the service loop.
func testConfigPoll(s *Service, cfg *model.NodeSpec) pullResult {
	s.configReconcile.request()
	s.fullPoll = &pollRound{}
	r := pullResult{
		round: s.fullPoll, request: s.configReconcile.requested,
		startConfigVer: s.configVersion, config: cfg, configHash: computeConfigHash(cfg),
	}
	if s.machineMailbox != nil {
		r.mailboxVersion = s.machineMailbox.Version()
	}
	return r
}

func testUserPoll(s *Service, users []model.UserSpec) pullResult {
	s.userReconcile.request()
	s.userPullActive = true
	r := pullResult{
		round: s.fullPoll, request: s.userReconcile.requested, usersResult: true,
		startUserVer: s.userVersion, users: users, userHash: computeUserHash(users),
	}
	if s.machineMailbox != nil {
		r.mailboxVersion = s.machineMailbox.Version()
	}
	return r
}

func TestRESTUsersBecomeMailboxDeltaBaseline(t *testing.T) {
	for _, tc := range []struct {
		name string
		rest []model.UserSpec
	}{
		{"replaced", []model.UserSpec{{ID: 2, UUID: "rest"}}},
		{"empty", []model.UserSpec{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			s := newTestService(&fakeKernel{running: true})
			s.lastConfig = &model.NodeSpec{Protocol: "shadowsocks"}
			s.machineMailbox = controlplane.NewNodeMailbox()
			s.updateUserState([]model.UserSpec{{ID: 1, UUID: "revoked"}})
			s.markMailboxReadyAndDrain(ctx)

			accepts := 0
			result := testUserPoll(s, tc.rest)
			result.acceptUsers = func() { accepts++ }
			s.handlePollCompletion(ctx, time.Now(), result)
			if accepts != 1 {
				t.Fatalf("applied snapshot ETag accepts = %d, want 1", accepts)
			}
			if got := s.snapshotUsers(); got == nil || !reflect.DeepEqual(got, tc.rest) {
				t.Errorf("REST snapshot not preserved: got %+v want %+v", got, tc.rest)
			}
			delta := []model.UserSpec{{ID: 3, UUID: "ws"}}
			s.machineMailbox.Apply(controlplane.Event{Type: controlplane.EventSyncUserDelta, DeltaAction: "add", DeltaUsers: delta})
			s.drainMachineMailbox(ctx)
			want := append(append([]model.UserSpec{}, tc.rest...), delta...)
			if got := s.snapshotUsers(); !reflect.DeepEqual(got, want) {
				t.Fatalf("delta used an obsolete baseline: got %+v want %+v", got, want)
			}
		})
	}
}

// An older user snapshot must not overwrite a newer WS update or advance its ETag.
func TestPollCompletionDropsStaleUsers(t *testing.T) {
	k := &fakeKernel{running: true}
	s := newTestService(k)
	s.lastConfig = &model.NodeSpec{Protocol: "shadowsocks"}
	ctx, now := context.Background(), time.Now()

	s.updateUserState([]model.UserSpec{{ID: 1, UUID: "old"}})
	stale := testUserPoll(s, []model.UserSpec{{ID: 3, UUID: "stale-rest"}})
	accepts := 0
	stale.acceptUsers = func() { accepts++ }
	wsUsers := []model.UserSpec{{ID: 2, UUID: "ws-new"}}
	s.applyWSUsers(ctx, wsUsers)
	k.updateCalls = 0
	s.handlePollCompletion(ctx, now, stale)

	if !reflect.DeepEqual(s.lastUsers, wsUsers) {
		t.Fatalf("stale REST users overwrote newer WS users: got %+v, want %+v", s.lastUsers, wsUsers)
	}
	if k.updateCalls != 0 || accepts != 0 {
		t.Fatalf("stale users reached the kernel or ETag: calls=%d accepts=%d", k.updateCalls, accepts)
	}

	freshUsers := []model.UserSpec{{ID: 4, UUID: "fresh-rest"}}
	fresh := testUserPoll(s, freshUsers)
	fresh.acceptUsers = func() { accepts++ }
	s.handlePollCompletion(ctx, now, fresh)
	if !reflect.DeepEqual(s.lastUsers, freshUsers) || accepts != 1 {
		t.Fatalf("fresh REST users not applied and accepted: users=%+v accepts=%d", s.lastUsers, accepts)
	}
}

func TestRESTUsersCannotOvertakeUndrainedMailboxDelta(t *testing.T) {
	ctx := context.Background()
	k := &fakeKernel{running: true}
	s := newTestService(k)
	s.lastConfig = &model.NodeSpec{Protocol: "shadowsocks"}
	s.machineMailbox = controlplane.NewNodeMailbox()
	base := []model.UserSpec{{ID: 1, UUID: "keep"}, {ID: 2, UUID: "revoke"}}
	s.updateUserState(base)
	s.markMailboxReadyAndDrain(ctx)
	result := testUserPoll(s, []model.UserSpec{{ID: 3, UUID: "stale"}})
	result.acceptUsers = func() { t.Fatal("stale REST users advanced the ETag") }
	// No intervening service drain: select may receive the REST result first.
	s.machineMailbox.Apply(controlplane.Event{
		Type: controlplane.EventSyncUserDelta, DeltaAction: "remove", DeltaUsers: base[1:],
	})
	k.onUpdateUsers = func(users []model.UserSpec) {
		if !reflect.DeepEqual(users, base[:1]) {
			t.Fatalf("stale REST users reached the kernel: %+v", users)
		}
	}
	s.handlePollCompletion(ctx, time.Now(), result)
	s.drainMachineMailbox(ctx)
	if got := s.snapshotUsers(); !reflect.DeepEqual(got, base[:1]) {
		t.Fatalf("queued delta was lost: %+v", got)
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

// An older REST response must not change the config or its user grant gate.
func TestPollCompletionDropsStaleConfig(t *testing.T) {
	readErr := errors.New("config read failed")
	for _, tc := range []struct {
		name, wsWhen       string
		readErr, reloadErr error
	}{
		{name: "applied WS", wsWhen: "applied"},
		{name: "undrained WS", wsWhen: "queued"},
		{name: "stale read error", wsWhen: "applied", readErr: readErr},
		{name: "current read failure", readErr: readErr},
		{name: "WS queued during reload", wsWhen: "reload"},
		{name: "WS queued during failed reload", wsWhen: "reload", reloadErr: kernel.ErrRolledBack},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, now := context.Background(), time.Now()
			k := &fakeKernel{running: true, reloadErr: tc.reloadErr}
			s := newTestService(k)
			s.cfg = &config.Config{}
			oldCfg := &model.NodeSpec{Protocol: "shadowsocks", ServerPort: 443}
			s.lastConfig, s.lastConfigHash = oldCfg, computeConfigHash(oldCfg)
			base := []model.UserSpec{{ID: 1, UUID: "u1"}}
			s.updateUserState(base)
			if tc.wsWhen == "queued" || tc.wsWhen == "reload" {
				s.machineMailbox = controlplane.NewNodeMailbox()
				s.markMailboxReadyAndDrain(ctx)
			}
			var restCfg *model.NodeSpec
			if tc.readErr == nil {
				restCfg = &model.NodeSpec{Protocol: "shadowsocks", ServerPort: 9443}
			}
			result := testConfigPoll(s, restCfg)
			result.configErr = tc.readErr
			result.acceptConfig = func() { t.Fatal("stale or failed config advanced ETag") }

			staged := testUserPoll(s, []model.UserSpec{base[0], {ID: 3, UUID: "rest-grant"}})
			staged.acceptUsers = func() { t.Fatal("staged grant advanced ETag without a current config result") }
			s.handlePollCompletion(ctx, now, staged)
			if result.round.users == nil {
				t.Fatal("REST grant must wait for the config result")
			}

			wsCfg := &model.NodeSpec{Protocol: "shadowsocks", ServerPort: 8443}
			event := controlplane.Event{Type: controlplane.EventSyncConfig, Config: wsCfg}
			switch tc.wsWhen {
			case "applied":
				s.handleWSEvent(ctx, event)
				if s.configVersion == result.startConfigVer {
					t.Fatal("WS config update must bump configVersion")
				}
			case "queued":
				s.machineMailbox.Apply(event)
			case "reload":
				k.onReload = func() { s.machineMailbox.Apply(event) }
			}
			installed, reloads := s.lastConfig, k.reloadCalls
			s.configReconcile.request() // The in-flight result did not observe this request.
			s.handlePollCompletion(ctx, now, result)
			k.onReload, k.reloadErr = nil, nil
			if tc.wsWhen == "reload" {
				if k.reloadCalls != reloads+1 {
					t.Fatal("expected the WS config to be queued during REST reload")
				}
			} else if s.lastConfig != installed || k.reloadCalls != reloads {
				t.Fatal("stale or failed config reached the kernel or displaced the installed config")
			}
			wantBlocked := tc.wsWhen == ""
			if s.configBlocked != wantBlocked {
				t.Errorf("configBlocked = %v, want %v", s.configBlocked, wantBlocked)
			}
			if r := s.configReconcile; r.completed != 0 || !r.pending() ||
				!r.next.After(now) || r.next.After(now.Add(maxReconcileBackoff)) {
				t.Errorf("stale or failed config must leave requests pending with bounded backoff: %+v", r)
			}
			if got := s.snapshotUsers(); !reflect.DeepEqual(got, base) || k.updateCalls != 0 || !s.userReconcile.pending() {
				t.Fatalf("staged grant must be retried, not applied: users=%+v updates=%d", got, k.updateCalls)
			}
			if s.machineMailbox != nil {
				s.drainMachineMailbox(ctx)
			}
			if tc.wsWhen != "" && s.lastConfig.ServerPort != wsCfg.ServerPort {
				t.Fatalf("stale REST config displaced newer WS config: %+v", s.lastConfig)
			}

			wsUsers := []model.UserSpec{base[0], {ID: 2, UUID: "ws-grant"}}
			syncUsers := controlplane.Event{Type: controlplane.EventSyncUsers, Users: wsUsers}
			s.handleWSEvent(ctx, syncUsers)
			wantUsers := wsUsers
			if wantBlocked {
				wantUsers = base
			}
			if got := s.snapshotUsers(); !reflect.DeepEqual(got, wantUsers) {
				t.Errorf("WS sync installed users %+v, want %+v", got, wantUsers)
			}

			freshCfg := &model.NodeSpec{Protocol: "shadowsocks", ServerPort: 10443}
			fresh := testConfigPoll(s, freshCfg)
			accepted := false
			fresh.acceptConfig = func() { accepted = true }
			s.handlePollCompletion(ctx, s.configReconcile.next, fresh)
			if s.lastConfig != freshCfg || !accepted || s.configBlocked {
				t.Fatalf("fresh REST config did not apply and clear the gate: %+v", s.lastConfig)
			}
			s.handleWSEvent(ctx, syncUsers)
			if got := s.snapshotUsers(); !reflect.DeepEqual(got, wsUsers) {
				t.Fatalf("WS sync did not grant users after config recovery: %+v", got)
			}
		})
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

// The orchestrator allows 15s for one node stop. Kernel drain (5s) runs first,
// then shutdown reporting may spend waitPushIdle + first flush + second flush.
// Production timeouts must fit in the remaining 10s or the last batch can be
// truncated when the orchestrator kills the process.
func TestShutdownReportBudgetFitsNodeStopTimeout(t *testing.T) {
	const (
		// Mirrors internal/kernel/singbox.drainTimeout.
		kernelDrainBudget = 5 * time.Second
		// Mirrors internal/machine.defaultNodeStopTimeout.
		nodeStopBudget = 15 * time.Second
	)
	total := kernelDrainBudget + 2*finalReportTimeout + finalReportBatchTimeout
	if total > nodeStopBudget {
		t.Fatalf("shutdown report worst case = %v (drain %v + wait %v + first %v + second %v), want <= %v",
			total, kernelDrainBudget, finalReportTimeout, finalReportTimeout, finalReportBatchTimeout, nodeStopBudget)
	}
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

// gatedReportSink records report payloads and holds the first call open until
// the test releases it, letting shutdown reporting race an in-flight async
// attempt deterministically.
type gatedReportSink struct {
	*fakeSource
	mu       sync.Mutex
	calls    int
	payloads []controlplane.ReportPayload

	firstStarted chan struct{}
	firstRelease chan struct{}
	releaseOnce  sync.Once
	firstErr     error
}

func newGatedReportSink(firstErr error) *gatedReportSink {
	return &gatedReportSink{
		fakeSource:   &fakeSource{},
		firstStarted: make(chan struct{}, 1),
		firstRelease: make(chan struct{}),
		firstErr:     firstErr,
	}
}

func (g *gatedReportSink) SupportsReporting() bool { return true }

func (g *gatedReportSink) ReportWithContext(_ context.Context, payload controlplane.ReportPayload) error {
	g.mu.Lock()
	g.calls++
	call := g.calls
	g.payloads = append(g.payloads, payload)
	g.mu.Unlock()

	if call == 1 {
		g.firstStarted <- struct{}{}
		<-g.firstRelease
		return g.firstErr
	}
	return nil
}

func (g *gatedReportSink) releaseFirst() {
	g.releaseOnce.Do(func() { close(g.firstRelease) })
}

func (g *gatedReportSink) snapshot() (int, []controlplane.ReportPayload) {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.calls, append([]controlplane.ReportPayload(nil), g.payloads...)
}

func waitForFirstReport(t *testing.T, sink *gatedReportSink) {
	t.Helper()
	select {
	case <-sink.firstStarted:
	case <-time.After(5 * time.Second):
		t.Fatal("async report did not reach the sink")
	}
}

func TestPushReportSyncResendsInflightFailedBatchWithSameID(t *testing.T) {
	old := finalReportTimeout
	finalReportTimeout = 2 * time.Second
	t.Cleanup(func() { finalReportTimeout = old })

	sink := newGatedReportSink(errors.New("panel unavailable"))
	t.Cleanup(sink.releaseFirst)
	tr := tracker.New()
	tr.Process(map[int][2]int64{1: {10, 20}}, nil, 1)
	s := &Service{
		kernel:       &fakeKernel{},
		tracker:      tr,
		speedTracker: limiter.NewSpeedTracker(limiter.New()),
		source:       sink.fakeSource,
		sink:         sink,
	}

	s.pushReportAsync()
	waitForFirstReport(t, sink)

	syncDone := make(chan struct{})
	go func() {
		s.pushReportSync()
		close(syncDone)
	}()

	// Let the final commit start waiting on the in-flight handle before the
	// async attempt fails and restores its batch to the tracker.
	time.Sleep(20 * time.Millisecond)
	sink.releaseFirst()

	select {
	case <-syncDone:
	case <-time.After(5 * time.Second):
		t.Fatal("pushReportSync did not finish after the async failure was restored")
	}

	calls, payloads := sink.snapshot()
	if calls != 2 {
		t.Fatalf("report calls = %d, want 2 (async attempt + final resend)", calls)
	}
	first, final := payloads[0], payloads[1]
	if first.ReportID == "" {
		t.Fatal("async report must carry a report_id")
	}
	if final.ReportID != first.ReportID {
		t.Fatalf("final report_id = %q, want original async id %q", final.ReportID, first.ReportID)
	}
	if !reflect.DeepEqual(final.Traffic, first.Traffic) {
		t.Fatalf("final traffic = %v, want immutable async batch %v", final.Traffic, first.Traffic)
	}
	if got := tr.PendingReportID(); got != "" {
		t.Fatalf("successful resend must clear the retry batch, got %q", got)
	}
}

func TestPushReportSyncSkipsWhenAsyncStuck(t *testing.T) {
	const timeout = 100 * time.Millisecond
	old := finalReportTimeout
	finalReportTimeout = timeout
	t.Cleanup(func() { finalReportTimeout = old })

	sink := newGatedReportSink(errors.New("still stuck"))
	tr := tracker.New()
	tr.Process(map[int][2]int64{1: {10, 20}}, nil, 1)
	s := &Service{
		kernel:       &fakeKernel{},
		tracker:      tr,
		speedTracker: limiter.NewSpeedTracker(limiter.New()),
		source:       sink.fakeSource,
		sink:         sink,
	}
	t.Cleanup(func() {
		sink.releaseFirst()
		deadline := time.Now().Add(2 * time.Second)
		for s.pushActive.Load() {
			if !time.Now().Before(deadline) {
				t.Error("async push did not finish after being unblocked")
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
	})

	s.pushReportAsync()
	waitForFirstReport(t, sink)

	start := time.Now()
	s.pushReportSync()
	elapsed := time.Since(start)

	if elapsed < timeout/2 {
		t.Fatalf("pushReportSync returned in %v before the in-flight bound", elapsed)
	}
	if elapsed > 2*time.Second {
		t.Fatalf("pushReportSync took %v, want a bounded skip near %v", elapsed, timeout)
	}
	calls, _ := sink.snapshot()
	if calls != 1 {
		t.Fatalf("final report must be skipped while the async push is stuck; sink calls = %d", calls)
	}
}

func TestPushReportSyncWaitsForSuccessfulAsync(t *testing.T) {
	old := finalReportTimeout
	finalReportTimeout = 2 * time.Second
	t.Cleanup(func() { finalReportTimeout = old })

	sink := newGatedReportSink(nil)
	t.Cleanup(sink.releaseFirst)
	tr := tracker.New()
	tr.Process(map[int][2]int64{1: {10, 20}}, nil, 1)
	s := &Service{
		kernel:       &fakeKernel{},
		tracker:      tr,
		speedTracker: limiter.NewSpeedTracker(limiter.New()),
		source:       sink.fakeSource,
		sink:         sink,
	}

	s.pushReportAsync()
	waitForFirstReport(t, sink)
	// Deltas accumulated after the async flush form a fresh pending batch.
	tr.Process(map[int][2]int64{1: {15, 25}}, nil, 1)

	syncDone := make(chan struct{})
	go func() {
		s.pushReportSync()
		close(syncDone)
	}()
	time.Sleep(20 * time.Millisecond)
	sink.releaseFirst()

	select {
	case <-syncDone:
	case <-time.After(5 * time.Second):
		t.Fatal("pushReportSync did not finish after the async success")
	}

	calls, payloads := sink.snapshot()
	if calls != 2 {
		t.Fatalf("report calls = %d, want 2 (async + final pending)", calls)
	}
	first, final := payloads[0], payloads[1]
	if first.ReportID == "" || first.Traffic[1] != [2]int64{10, 20} {
		t.Fatalf("async payload = %+v, want the original batch", first)
	}
	if final.ReportID == "" || final.ReportID == first.ReportID {
		t.Fatalf("final report_id = %q, want a fresh id distinct from %q", final.ReportID, first.ReportID)
	}
	if final.Traffic[1] != [2]int64{5, 5} {
		t.Fatalf("final traffic = %v, want only the post-async delta [5 5]", final.Traffic)
	}
	if got := tr.PendingReportID(); got != "" {
		t.Fatalf("successful final flush must clear pending report_id, got %q", got)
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
			name: "mailbox removes last user",
			run: func(s *Service) {
				ctx := context.Background()
				s.machineMailbox = controlplane.NewNodeMailbox()
				s.markMailboxReadyAndDrain(ctx)
				applyMailboxUserDelta(ctx, s, "remove", []model.UserSpec{{ID: 1, UUID: "u1"}})
			},
		},
	}

	for _, tc := range apply {
		t.Run(tc.name, func(t *testing.T) {
			k := &fakeKernel{running: false}
			s := newTestService(k)
			s.updateUserState([]model.UserSpec{{ID: 1, UUID: "u1"}})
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

// orderedReportSink records the sequence of kernel-stop pushes and final
// reports so tests can assert that shutdown sampled the kernel first.
type orderedReportSink struct {
	*fakeSource
	mu       sync.Mutex
	events   []string
	payloads []controlplane.ReportPayload
}

func (r *orderedReportSink) SupportsReporting() bool { return true }

func (r *orderedReportSink) ReportWithContext(_ context.Context, payload controlplane.ReportPayload) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.events = append(r.events, "report")
	r.payloads = append(r.payloads, payload)
	return nil
}

func (r *orderedReportSink) record(event string) {
	r.mu.Lock()
	r.events = append(r.events, event)
	r.mu.Unlock()
}

func (r *orderedReportSink) snapshot() (events []string, payloads []controlplane.ReportPayload) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.events...), append([]controlplane.ReportPayload(nil), r.payloads...)
}

func TestServiceStopsKernelBeforeFinalReport(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		sink := &orderedReportSink{fakeSource: &fakeSource{bootstrap: controlplane.Bootstrap{
			Config: &model.NodeSpec{Protocol: "shadowsocks", ServerPort: 8388},
			Users:  []model.UserSpec{{ID: 7, UUID: "user-7"}},
		}}}
		k := &fakeKernel{stopTraffic: map[int][2]int64{7: {11, 22}}}
		s := newTestService(k)
		s.cfg = &config.Config{}
		s.source = sink.fakeSource
		s.sink = sink
		s.tracker = tracker.New()
		k.SetTrafficSink(func(delta map[int][2]int64) {
			sink.record("kernel-stop")
			s.tracker.AddDelta(delta)
		})

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		done := make(chan error, 1)
		go func() { done <- s.Run(ctx) }()
		synctest.Wait()
		if !k.IsRunning() {
			t.Fatal("kernel did not start from the bootstrap snapshot")
		}

		cancel()
		synctest.Wait()
		if err := <-done; err != nil {
			t.Fatalf("Run: %v", err)
		}

		events, payloads := sink.snapshot()
		stopAt, reportAt := -1, -1
		for i, event := range events {
			if event == "kernel-stop" && stopAt < 0 {
				stopAt = i
			}
			if event == "report" && reportAt < 0 {
				reportAt = i
			}
		}
		if stopAt < 0 {
			t.Fatalf("kernel.Stop never pushed through the traffic sink: %v", events)
		}
		if reportAt < 0 {
			t.Fatalf("shutdown did not send a final report: %v", events)
		}
		if stopAt > reportAt {
			t.Fatalf("final report preceded kernel traffic push: events=%v", events)
		}

		var finalTraffic map[int][2]int64
		for _, payload := range payloads {
			if payload.Traffic[7] == [2]int64{11, 22} {
				finalTraffic = payload.Traffic
				break
			}
		}
		if finalTraffic == nil {
			t.Fatalf("final report did not contain the Stop-delivered delta: %+v", payloads)
		}
	})
}

// newInvalidFileCertService returns a service whose local cert manager points at
// non-existent file-mode material, so cert.Manager.Start always fails without
// touching the network. The returned path is the missing certificate file used
// to recognise that failure in error text.
func newInvalidFileCertService(t *testing.T, k *fakeKernel) (*Service, string) {
	t.Helper()
	dir := t.TempDir()
	missingCert := filepath.Join(dir, "missing-cert.pem")
	cfg := config.CertConfig{
		CertMode: "file",
		CertFile: missingCert,
		KeyFile:  filepath.Join(dir, "missing-key.pem"),
		CertDir:  dir,
	}
	s := newTestService(k)
	s.cfg = &config.Config{Cert: cfg}
	s.cert = cert.NewManager(cfg)
	return s, missingCert
}

// A failing local cert start must not abort startup before the panel bootstrap
// is read: a valid panel cert_config replaces the broken local material and the
// TLS-requiring kernel starts with the panel certificate.
func TestRunAppliesRemoteCertOverrideAfterLocalCertStartFailure(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		panelCert, panelKey, panelPEM := writeFileCertForTest(t, t.TempDir(), "panel.example", 2)
		k := &fakeKernel{}
		s, _ := newInvalidFileCertService(t, k)
		nc := &model.NodeSpec{
			Protocol:   "anytls",
			ServerPort: 443,
			CertConfig: &config.CertConfig{
				CertMode: "file",
				CertFile: panelCert,
				KeyFile:  panelKey,
			},
		}
		fs := &fakeSource{bootstrap: controlplane.Bootstrap{
			Config: nc,
			Users:  []model.UserSpec{{ID: 1, UUID: "u1"}},
		}}
		s.source = fs
		s.sink = fs

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		done := make(chan error, 1)
		go func() { done <- s.Run(ctx) }()
		synctest.Wait()

		if s.certStartErr == nil {
			t.Fatal("test setup: local cert start unexpectedly succeeded")
		}
		if k.startCalls != 1 || !k.IsRunning() {
			t.Fatalf("Run did not reach kernel start after remote cert override: starts=%d running=%v",
				k.startCalls, k.IsRunning())
		}
		if got := s.cert.TLSCert(); string(got.CertPEM) != string(panelPEM) {
			t.Fatal("cert manager is not serving the panel certificate after startup")
		}

		cancel()
		synctest.Wait()
		if err := <-done; err != nil {
			t.Fatalf("Run: %v", err)
		}
	})
}

// Without a panel cert override the deferred local cert failure must fail
// closed when the bootstrap config needs local TLS, before the kernel starts.
func TestRunFailsWhenLocalCertInvalidAndNoRemoteOverride(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		k := &fakeKernel{}
		s, missingCert := newInvalidFileCertService(t, k)
		s.source = &fakeSource{bootstrap: controlplane.Bootstrap{
			Config: &model.NodeSpec{Protocol: "anytls", ServerPort: 443},
			Users:  []model.UserSpec{{ID: 1, UUID: "u1"}},
		}}

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		done := make(chan error, 1)
		go func() { done <- s.Run(ctx) }()
		synctest.Wait()

		var err error
		select {
		case err = <-done:
		default:
			t.Fatal("Run did not return after startup validation failed")
		}
		if err == nil {
			t.Fatal("Run must fail when the local certificate is invalid and the panel sent no override")
		}
		if k.startCalls != 0 || k.IsRunning() {
			t.Fatalf("kernel must not start without a certificate: starts=%d running=%v", k.startCalls, k.IsRunning())
		}
		for _, want := range []string{"cert file", missingCert, "requires TLS certificate files"} {
			if !strings.Contains(err.Error(), want) {
				t.Fatalf("startup error %q does not contain %q", err, want)
			}
		}
	})
}

// A failing panel override must not hide the deferred local cert failure: the
// startup error reports both causes and the kernel never starts.
func TestRunReportsBothRemoteOverrideAndCertStartErrors(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		k := &fakeKernel{}
		s, missingLocalCert := newInvalidFileCertService(t, k)
		panelDir := t.TempDir()
		missingPanelCert := filepath.Join(panelDir, "missing-panel-cert.pem")
		s.source = &fakeSource{bootstrap: controlplane.Bootstrap{
			Config: &model.NodeSpec{
				Protocol:   "anytls",
				ServerPort: 443,
				CertConfig: &config.CertConfig{
					CertMode: "file",
					CertFile: missingPanelCert,
					KeyFile:  filepath.Join(panelDir, "missing-panel-key.pem"),
				},
			},
			Users: []model.UserSpec{{ID: 1, UUID: "u1"}},
		}}

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		done := make(chan error, 1)
		go func() { done <- s.Run(ctx) }()
		synctest.Wait()

		var err error
		select {
		case err = <-done:
		default:
			t.Fatal("Run did not return after the panel override failed")
		}
		if err == nil {
			t.Fatal("Run must fail when both the local cert start and the panel override fail")
		}
		if k.startCalls != 0 || k.IsRunning() {
			t.Fatalf("kernel must not start after both cert paths failed: starts=%d running=%v",
				k.startCalls, k.IsRunning())
		}
		for _, want := range []string{"apply panel overrides", missingLocalCert, missingPanelCert} {
			if !strings.Contains(err.Error(), want) {
				t.Fatalf("startup error %q does not contain %q", err, want)
			}
		}
	})
}

// A nil bootstrap config has no panel cert_config that could repair the local
// failure, so Run must return instead of waiting for a snapshot without TLS.
func TestRunFailsWithoutConfigWhenCertInvalid(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		k := &fakeKernel{}
		s, missingCert := newInvalidFileCertService(t, k)
		// A push client is what makes the zero-config path wait for a snapshot;
		// with a deferred cert failure it must not be reached.
		s.source = &fakeSource{bootstrap: controlplane.Bootstrap{Push: &fakePushClient{}}}

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		done := make(chan error, 1)
		go func() { done <- s.Run(ctx) }()
		synctest.Wait()

		select {
		case err := <-done:
			if err == nil {
				t.Fatal("Run must fail without a bootstrap config when the local certificate is invalid")
			}
			for _, want := range []string{"cert file", missingCert} {
				if !strings.Contains(err.Error(), want) {
					t.Fatalf("startup error %q does not contain %q", err, want)
				}
			}
		default:
			t.Fatal("Run entered the no-config snapshot wait despite the cert start failure")
		}
	})
}

func TestValidateRealityRequirementsRejectsInvalidDest(t *testing.T) {
	cfg := &config.Config{Kernel: config.KernelConfig{Type: "singbox"}}
	err := validateNodeRuntime(cfg, []string{"trojan"}, &model.NodeSpec{
		Protocol: "trojan",
		TLS:      2,
		TLSSettings: map[string]any{
			"private_key": "test-key",
			"server_name": "example.com",
			"dest":        "bad::dest::x",
		},
	}, kernel.TLSCert{CertPEM: []byte("CERT"), KeyPEM: []byte("KEY")}, nil)
	if err == nil {
		t.Fatal("expected invalid reality dest to be rejected")
	}
	if !strings.Contains(err.Error(), "tls_settings.dest") {
		t.Fatalf("error %q does not identify tls_settings.dest", err)
	}
}

func TestValidateRealityRequirementsAcceptsIPv6Dest(t *testing.T) {
	cfg := &config.Config{Kernel: config.KernelConfig{Type: "singbox"}}
	err := validateNodeRuntime(cfg, []string{"trojan"}, &model.NodeSpec{
		Protocol: "trojan",
		TLS:      2,
		TLSSettings: map[string]any{
			"private_key": "test-key",
			"server_name": "example.com",
			"dest":        "[2001:db8::1]:8443",
		},
	}, kernel.TLSCert{CertPEM: []byte("CERT"), KeyPEM: []byte("KEY")}, nil)
	if err != nil {
		t.Fatalf("expected IPv6 reality dest to pass validation, got %v", err)
	}
}

// scriptedReportSink returns errors in call order and records every payload.
// It lets the report-retry tests distinguish terminal 4xx handling from the
// existing restore-and-retry path without real network timing.
type scriptedReportSink struct {
	*fakeSource
	mu       sync.Mutex
	errs     []error
	payloads []controlplane.ReportPayload
}

func (s *scriptedReportSink) SupportsReporting() bool { return true }

func (s *scriptedReportSink) ReportWithContext(_ context.Context, payload controlplane.ReportPayload) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	call := len(s.payloads)
	s.payloads = append(s.payloads, payload)
	if call < len(s.errs) {
		return s.errs[call]
	}
	return nil
}

func (s *scriptedReportSink) snapshot() []controlplane.ReportPayload {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]controlplane.ReportPayload(nil), s.payloads...)
}

func newScriptedReportService(sink *scriptedReportSink, tr *tracker.Tracker) *Service {
	return &Service{
		kernel:       &fakeKernel{},
		tracker:      tr,
		speedTracker: limiter.NewSpeedTracker(limiter.New()),
		source:       sink.fakeSource,
		sink:         sink,
	}
}

func waitAsyncReport(t *testing.T, s *Service) {
	t.Helper()
	if !s.waitPushIdle(5 * time.Second) {
		t.Fatal("async report did not finish")
	}
}

// J1b: a terminal 4xx must drop the rejected batch instead of restoring it.
// Otherwise FlushTrafficBatch keeps returning the same old batch forever and
// newly accumulated traffic is never sent.
func TestPushReportAsyncTerminal4xxDropsBatchAndSendsNewTraffic(t *testing.T) {
	const ip = "198.51.100.7"
	sink := &scriptedReportSink{
		fakeSource: &fakeSource{},
		errs: []error{&panel.HTTPStatusError{
			StatusCode: 400,
			Body:       "node disabled",
			Prefix:     "status",
		}},
	}
	tr := tracker.New()
	alive := map[int]map[string]bool{1: {ip: true}}
	tr.Process(map[int][2]int64{1: {10, 20}}, alive, 1)
	s := newScriptedReportService(sink, tr)

	s.pushReportAsync()
	waitAsyncReport(t, s)

	if got := tr.PendingReportID(); got != "" {
		t.Fatalf("terminal 400 batch was restored as retry_id %q, want it cleared", got)
	}

	tr.Process(map[int][2]int64{1: {15, 25}}, alive, 1)
	s.pushReportAsync()
	waitAsyncReport(t, s)

	payloads := sink.snapshot()
	if len(payloads) != 2 {
		t.Fatalf("report calls = %d, want 2 (rejected batch + new traffic)", len(payloads))
	}
	first, second := payloads[0], payloads[1]
	if first.Traffic[1] != [2]int64{10, 20} || first.ReportID == "" {
		t.Fatalf("first payload = %+v, want the rejected batch", first)
	}
	if second.Traffic[1] != [2]int64{5, 5} {
		t.Fatalf("second payload traffic = %v, want the fresh delta [5 5]", second.Traffic)
	}
	if second.ReportID == "" || second.ReportID == first.ReportID {
		t.Fatalf("second report_id = %q, want a fresh id", second.ReportID)
	}
	if got := second.Alive[1]; len(got) != 1 || got[0] != ip {
		t.Fatalf("second alive = %v, want the failed report's alive IP restored", second.Alive)
	}
	if got := tr.PendingReportID(); got != "" {
		t.Fatalf("successful second batch left retry_id %q", got)
	}
}

// J1b: 5xx/408/429/network errors keep the original batch and report_id for a
// later retry.
func TestPushReportAsyncRestoresRetryableFailures(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
	}{
		{name: "500", err: &panel.HTTPStatusError{StatusCode: 500, Body: "panel error", Prefix: "status"}},
		{name: "408", err: &panel.HTTPStatusError{StatusCode: 408, Body: "timeout", Prefix: "status"}},
		{name: "429", err: &panel.HTTPStatusError{StatusCode: 429, Body: "rate limited", Prefix: "status"}},
		{name: "network", err: errors.New("connection reset")},
		{name: "context deadline", err: context.DeadlineExceeded},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sink := &scriptedReportSink{fakeSource: &fakeSource{}, errs: []error{tc.err}}
			tr := tracker.New()
			tr.Process(map[int][2]int64{1: {10, 20}}, nil, 1)
			s := newScriptedReportService(sink, tr)

			s.pushReportAsync()
			waitAsyncReport(t, s)

			payloads := sink.snapshot()
			if len(payloads) != 1 {
				t.Fatalf("report calls = %d, want 1", len(payloads))
			}
			retry := tr.FlushTrafficBatch()
			if retry.ReportID == "" || retry.ReportID != payloads[0].ReportID {
				t.Fatalf("retry report_id = %q, want original %q", retry.ReportID, payloads[0].ReportID)
			}
			if !reflect.DeepEqual(retry.Traffic, payloads[0].Traffic) {
				t.Fatalf("retry traffic = %v, want original %v", retry.Traffic, payloads[0].Traffic)
			}
		})
	}
}

func TestReportTerminalStatus(t *testing.T) {
	for _, tc := range []struct {
		name     string
		err      error
		status   int
		terminal bool
	}{
		{name: "400", err: &panel.HTTPStatusError{StatusCode: 400}, status: 400, terminal: true},
		{name: "403", err: &panel.HTTPStatusError{StatusCode: 403}, status: 403, terminal: true},
		{name: "404", err: &panel.HTTPStatusError{StatusCode: 404}, status: 404, terminal: true},
		{name: "408", err: &panel.HTTPStatusError{StatusCode: 408}, status: 408},
		{name: "429", err: &panel.HTTPStatusError{StatusCode: 429}, status: 429},
		{name: "500", err: &panel.HTTPStatusError{StatusCode: 500}, status: 500},
		{name: "wrapped 400", err: fmt.Errorf("post report: %w", &panel.HTTPStatusError{StatusCode: 400}), status: 400, terminal: true},
		{name: "plain error", err: errors.New("network down")},
		{name: "nil", err: nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			status, terminal := reportTerminalStatus(tc.err)
			if status != tc.status || terminal != tc.terminal {
				t.Fatalf("reportTerminalStatus(%v) = (%d, %v), want (%d, %v)",
					tc.err, status, terminal, tc.status, tc.terminal)
			}
		})
	}
}

// J1b: the shutdown path must also discard a terminal 4xx batch and continue
// with the already-queued pending traffic under a fresh report_id.
func TestPushReportSyncTerminal4xxDropsBatchAndFlushesPending(t *testing.T) {
	sink := &scriptedReportSink{
		fakeSource: &fakeSource{},
		errs:       []error{&panel.HTTPStatusError{StatusCode: 400, Body: "disabled", Prefix: "status"}},
	}
	tr := tracker.New()
	tr.Process(map[int][2]int64{1: {10, 20}}, nil, 1)
	failed := tr.FlushTrafficBatch()
	tr.RestoreTrafficBatch(failed)
	tr.Process(map[int][2]int64{1: {15, 25}}, nil, 1)
	s := newScriptedReportService(sink, tr)

	s.pushReportSync()

	payloads := sink.snapshot()
	if len(payloads) != 2 {
		t.Fatalf("report calls = %d, want 2 (dropped retry + pending flush)", len(payloads))
	}
	if payloads[0].ReportID != failed.ReportID || payloads[0].Traffic[1] != [2]int64{10, 20} {
		t.Fatalf("first payload = %+v, want rejected retry batch %+v", payloads[0], failed)
	}
	if payloads[1].ReportID == "" || payloads[1].ReportID == failed.ReportID {
		t.Fatalf("second report_id = %q, want a fresh id", payloads[1].ReportID)
	}
	if payloads[1].Traffic[1] != [2]int64{5, 5} {
		t.Fatalf("second payload traffic = %v, want pending delta [5 5]", payloads[1].Traffic)
	}
	if got := tr.PendingReportID(); got != "" {
		t.Fatalf("terminal retry batch left pending id %q", got)
	}
}

func TestPushReportSyncDropsTerminalSecondBatch(t *testing.T) {
	sink := &scriptedReportSink{
		fakeSource: &fakeSource{},
		errs: []error{
			nil,
			&panel.HTTPStatusError{StatusCode: 403, Body: "forbidden", Prefix: "status"},
		},
	}
	tr := tracker.New()
	tr.Process(map[int][2]int64{1: {10, 20}}, nil, 1)
	failed := tr.FlushTrafficBatch()
	tr.RestoreTrafficBatch(failed)
	tr.Process(map[int][2]int64{1: {15, 25}}, nil, 1)
	s := newScriptedReportService(sink, tr)

	s.pushReportSync()

	payloads := sink.snapshot()
	if len(payloads) != 2 {
		t.Fatalf("report calls = %d, want 2", len(payloads))
	}
	if got := tr.PendingReportID(); got != "" {
		t.Fatalf("terminal second batch was restored as retry_id %q, want it cleared", got)
	}
}

// J3: a kernel identity change restarts the generation, so the tracker baseline
// registered through the kernel reset sink must be cleared. A limit-only update
// does not restart and must keep the baseline.
func TestApplyUserUpdateResetsTrafficBaselineOnlyOnIdentityChange(t *testing.T) {
	k := &fakeKernel{running: true}
	s := newTestService(k)
	tr := tracker.New()
	s.tracker = tr
	s.lastConfig = &model.NodeSpec{Protocol: "trojan"}
	s.registerTrackerSinks()

	oldUsers := []model.UserSpec{{ID: 1, UUID: "uuid-old", SpeedLimit: 4}}
	s.updateUserState(oldUsers)
	k.users = append([]model.UserSpec(nil), oldUsers...)

	tr.Process(map[int][2]int64{1: {1000, 2000}}, nil, 1)
	tr.FlushTrafficBatch()

	newIdentity := []model.UserSpec{{ID: 1, UUID: "uuid-new", SpeedLimit: 4}}
	if !s.applyUserUpdate(context.Background(), newIdentity, computeUserHash(newIdentity)) {
		t.Fatal("identity update failed")
	}
	if k.resetCalls != 1 {
		t.Fatalf("reset calls after identity change = %d, want 1", k.resetCalls)
	}
	tr.Process(map[int][2]int64{1: {1500, 2500}}, nil, 1)
	if got := tr.FlushTrafficBatch().Traffic[1]; got != [2]int64{1500, 2500} {
		t.Fatalf("first sample after restart = %v, want full cumulative [1500 2500]", got)
	}

	// Same identity, only the speed limit changes: UpdateUsers must not restart
	// or reset the baseline.
	limitOnly := []model.UserSpec{{ID: 1, UUID: "uuid-new", SpeedLimit: 9}}
	if !s.applyUserUpdate(context.Background(), limitOnly, computeUserHash(limitOnly)) {
		t.Fatal("limit-only update failed")
	}
	if k.resetCalls != 1 {
		t.Fatalf("reset calls after limit-only change = %d, want 1", k.resetCalls)
	}
	tr.Process(map[int][2]int64{1: {1800, 2800}}, nil, 1)
	if got := tr.FlushTrafficBatch().Traffic[1]; got != [2]int64{300, 300} {
		t.Fatalf("limit-only delta = %v, want baseline-preserving [300 300]", got)
	}
}
