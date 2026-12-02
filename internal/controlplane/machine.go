package controlplane

import (
	"context"
	"fmt"

	"github.com/hexllm/cbnode/internal/config"
	"github.com/hexllm/cbnode/internal/model"
	"github.com/hexllm/cbnode/internal/nlog"
	"github.com/hexllm/cbnode/internal/panel"
)

// MachinePanelControlPlane implements ControlPlane for a single node running
// under the machine orchestrator. REST calls go through a per-node panel.Client
// with machine-level auth; WS events are delivered via an externally-managed
// PushClient supplied by the machine WS mux.
type MachinePanelControlPlane struct {
	client *panel.Client
	kcfg   config.KernelConfig
	push   PushClient // virtual push client from WS mux (may be nil)

	registerFn func(statuses chan<- StatusChange) *NodeMailbox
}

// NewMachinePanelControlPlane creates a per-node control plane for machine mode.
// push may be nil if WS is unavailable.
// registerFn is called during Initial() to wire machine mailbox access and status
// updates into the service loop. It may be nil when WS is not used.
func NewMachinePanelControlPlane(
	client *panel.Client,
	kcfg config.KernelConfig,
	push PushClient,
	registerFn func(statuses chan<- StatusChange) *NodeMailbox,
) *MachinePanelControlPlane {
	return &MachinePanelControlPlane{
		client:     client,
		kcfg:       kcfg,
		push:       push,
		registerFn: registerFn,
	}
}

func (p *MachinePanelControlPlane) SupportsPolling() bool   { return true }
func (p *MachinePanelControlPlane) SupportsReporting() bool { return true }

func (p *MachinePanelControlPlane) Initial(
	ctx context.Context,
	metricsFn func() map[string]interface{},
	events chan<- Event,
	statuses chan<- StatusChange,
) (Bootstrap, error) {
	// In machine mode the orchestrator handles the shared WS handshake, but each
	// node service still needs one initial REST snapshot so newly discovered nodes
	// can start immediately instead of waiting for a subsequent WS full-sync.
	hs, err := p.client.HandshakeContext(ctx)
	if err != nil {
		nlog.Core().Debug("machine node handshake skipped, using REST", "error", err)
	}
	if ctx.Err() != nil {
		return Bootstrap{}, ctx.Err()
	}

	bootstrap := Bootstrap{}
	if hs != nil {
		bootstrap.PushInterval = hs.Settings.PushInterval
		bootstrap.PullInterval = hs.Settings.PullInterval
	}

	configSnapshot, acceptConfig, err := p.client.FetchConfig(ctx, true)
	if err != nil {
		return Bootstrap{}, fmt.Errorf("machine initial config: %w", err)
	}
	if configSnapshot == nil {
		return Bootstrap{}, fmt.Errorf("machine initial config is nil")
	}
	users, acceptUsers, err := p.client.FetchUsers(ctx, true)
	if err != nil {
		return Bootstrap{}, fmt.Errorf("machine initial users: %w", err)
	}
	bootstrap.Config, err = model.NodeSpecFromPanelValidated(configSnapshot, p.kcfg)
	if err != nil {
		return Bootstrap{}, fmt.Errorf("machine initial config normalize: %w", err)
	}
	bootstrap.ConfigPushInterval = configSnapshot.BaseConfig.PushInterval
	bootstrap.ConfigPullInterval = configSnapshot.BaseConfig.PullInterval
	bootstrap.Users = model.UserSpecsFromPanel(users)
	bootstrap.AcceptConfig = acceptConfig
	bootstrap.AcceptUsers = acceptUsers

	// Register mailbox access after the initial snapshot is prepared, so the
	// Service can start the kernel immediately and only then drain coalesced WS
	// state from the machine mailbox. Registration must not depend on the WS
	// client being connected yet: the machine orchestrator may establish the
	// shared connection after this node started.
	if p.registerFn != nil {
		bootstrap.Mailbox = p.registerFn(statuses)
	}
	if p.push != nil {
		bootstrap.Push = p.push
	}

	return bootstrap, nil
}

func (p *MachinePanelControlPlane) PollConfig(ctx context.Context) (ConfigSnapshot, error) {
	cfg, accept, err := p.client.FetchConfig(ctx, false)
	if err != nil || cfg == nil {
		return ConfigSnapshot{}, err
	}
	spec, err := model.NodeSpecFromPanelValidated(cfg, p.kcfg)
	if err != nil {
		return ConfigSnapshot{}, fmt.Errorf("machine poll normalize: %w", err)
	}
	return ConfigSnapshot{Spec: spec, Accept: accept}, nil
}

func (p *MachinePanelControlPlane) PollUsers(ctx context.Context, full bool) (UserSnapshot, error) {
	users, accept, err := p.client.FetchUsers(ctx, full)
	if err != nil {
		return UserSnapshot{}, err
	}
	return UserSnapshot{Users: model.UserSpecsFromPanel(users), Accept: accept}, nil
}

func (p *MachinePanelControlPlane) InvalidateConfigETag() { p.client.InvalidateConfigETag() }
func (p *MachinePanelControlPlane) InvalidateUsersETag()  { p.client.InvalidateUsersETag() }

func (p *MachinePanelControlPlane) Report(payload ReportPayload) error {
	return p.ReportWithContext(context.Background(), payload)
}

// ReportWithContext sends a report bounded by ctx so shutdown can guarantee a
// short, deterministic final flush instead of waiting for the HTTP timeout.
func (p *MachinePanelControlPlane) ReportWithContext(ctx context.Context, payload ReportPayload) error {
	return p.client.ReportWithContext(
		ctx, payload.ReportID,
		payload.Traffic, payload.Alive, payload.Online,
		payload.CPU, payload.Mem, payload.Swap, payload.Disk,
		payload.Metrics,
	)
}

func (p *MachinePanelControlPlane) ReportDevices(push PushClient, devices map[int][]string) bool {
	if push != nil {
		return push.SendDeviceReport(devices)
	}
	return false
}

func (p *MachinePanelControlPlane) Metrics() APIMetrics {
	api := p.client.SnapshotMetrics()
	return APIMetrics{Success: api.Success, Failure: api.Failure}
}
