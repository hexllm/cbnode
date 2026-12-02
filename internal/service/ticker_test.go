package service

import (
	"context"
	"math"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/hexllm/cbnode/internal/config"
	"github.com/hexllm/cbnode/internal/controlplane"
	"github.com/hexllm/cbnode/internal/model"
	"github.com/hexllm/cbnode/internal/panel"
	"github.com/hexllm/cbnode/internal/tracker"
)

func TestTickerIntervalClampsNonPositive(t *testing.T) {
	tests := []struct {
		name     string
		seconds  int
		minimum  int
		expected time.Duration
	}{
		{"zero", 0, 1, time.Second},
		{"negative", -30, 1, time.Second},
		{"below push minimum", 3, 5, 5 * time.Second},
		{"valid", 10, 1, 10 * time.Second},
		{"max clamp", 86401, 1, 86400 * time.Second},
		{"int overflow clamp", math.MaxInt, 1, 86400 * time.Second},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := tickerInterval(tc.seconds, tc.minimum); got != tc.expected {
				t.Fatalf("tickerInterval(%d, %d) = %v, want %v",
					tc.seconds, tc.minimum, got, tc.expected)
			}
		})
	}
}

type cadenceSource struct {
	pollingSource
	configPolls atomic.Int32
	userPolls   atomic.Int32
	reports     atomic.Int32
}

func (f *cadenceSource) SupportsReporting() bool { return true }

func (f *cadenceSource) Report(controlplane.ReportPayload) error {
	f.reports.Add(1)
	return nil
}

func (f *cadenceSource) PollConfig(context.Context) (controlplane.ConfigSnapshot, error) {
	f.configPolls.Add(1)
	return controlplane.ConfigSnapshot{}, nil
}

func (f *cadenceSource) PollUsers(context.Context, bool) (controlplane.UserSnapshot, error) {
	f.userPolls.Add(1)
	return controlplane.UserSnapshot{}, nil
}

func nodeConfigEvent(t *testing.T, cfg panel.NodeConfig) controlplane.Event {
	t.Helper()
	event, err := controlplane.TranslateWSEvent(panel.WSEvent{Type: panel.WSEventSyncConfig, Config: &cfg}, config.KernelConfig{})
	if err != nil {
		t.Fatal(err)
	}
	return event
}

func TestRunUsesAcceptedWSIntervalsWithoutMovingUnchangedTickers(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		cfg := panel.NodeConfig{Protocol: "shadowsocks", ServerPort: 8388}
		mb := controlplane.NewNodeMailbox()
		source := &cadenceSource{}
		source.bootstrap = controlplane.Bootstrap{
			PushInterval: 20, PullInterval: 20,
			ConfigPushInterval: 99, ConfigPullInterval: 99,
			Config: model.NodeSpecFromPanel(&cfg), Users: []model.UserSpec{{ID: 1, UUID: "u1"}}, Mailbox: mb,
		}
		k := &fakeKernel{}
		s := newTestService(k)
		s.cfg, s.source, s.sink = &config.Config{}, source, source
		s.tracker = tracker.New()
		s.pullResults = make(chan pullResult, 1)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		done := make(chan error, 1)
		started := time.Now()
		go func() { done <- s.Run(ctx) }()
		synctest.Wait()

		assertCalls := func(wantPolls, wantReports int32) {
			t.Helper()
			synctest.Wait()
			if configs, users := source.configPolls.Load(), source.userPolls.Load(); configs != wantPolls || users != wantPolls {
				t.Errorf("fallback polls at %v: config=%d users=%d, want %d each", time.Since(started), configs, users, wantPolls)
			}
			if reports := source.reports.Load(); reports != wantReports {
				t.Errorf("reports at %v: got %d, want %d", time.Since(started), reports, wantReports)
			}
		}
		advanceTo := func(at time.Duration) { time.Sleep(at - time.Since(started)) }
		push := func(pushSeconds, pullSeconds int) {
			cfg.BaseConfig = panel.BaseConfig{PushInterval: pushSeconds, PullInterval: pullSeconds}
			mb.Apply(nodeConfigEvent(t, cfg))
			synctest.Wait()
		}
		assertCalls(0, 0)
		advanceTo(20*time.Second - time.Nanosecond)
		assertCalls(0, 0)
		advanceTo(20*time.Second + time.Nanosecond)
		assertCalls(1, 1) // Handshake wins at startup.

		advanceTo(22 * time.Second)
		push(15, 10)
		advanceTo(25 * time.Second)
		push(15, 10) // Same value keeps the pull deadline at 32s.
		advanceTo(28 * time.Second)
		push(25, 0) // Push only: schedules a report at 53s.
		advanceTo(29 * time.Second)
		push(0, 0) // Omitted fields keep the accepted cadence.
		advanceTo(32*time.Second - time.Nanosecond)
		assertCalls(1, 1)
		advanceTo(32*time.Second + time.Nanosecond)
		assertCalls(2, 1)
		advanceTo(42*time.Second + time.Nanosecond)
		assertCalls(3, 1)
		advanceTo(43 * time.Second)
		push(0, 12) // Pull only: schedules a poll at 55s, leaving the report at 53s.
		advanceTo(53*time.Second - time.Nanosecond)
		assertCalls(3, 1)
		advanceTo(53*time.Second + time.Nanosecond)
		assertCalls(3, 2)
		advanceTo(55*time.Second - time.Nanosecond)
		assertCalls(3, 2)
		advanceTo(55*time.Second + time.Nanosecond)
		assertCalls(4, 2)

		advanceTo(56 * time.Second)
		push(1, 0) // The push minimum schedules the next report at 61s.
		advanceTo(58 * time.Second)
		push(3, 0) // Same effective duration: keep the 61s deadline.
		advanceTo(61*time.Second - time.Nanosecond)
		assertCalls(4, 2)
		advanceTo(61*time.Second + time.Nanosecond)
		assertCalls(4, 3)

		cancel()
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		if k.startCalls != 1 || k.reloadCalls != 0 {
			t.Errorf("interval-only changes touched the kernel: starts=%d reloads=%d", k.startCalls, k.reloadCalls)
		}
	})
}

func TestRunOnlineUserReconciliationIsIndependentOfConfigIntervals(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		cfg := panel.NodeConfig{Protocol: "shadowsocks", ServerPort: 8388}
		mb := controlplane.NewNodeMailbox()
		source := &cadenceSource{}
		source.bootstrap = controlplane.Bootstrap{
			PullInterval: 10, Push: &fakePushClient{connected: true},
			Config: model.NodeSpecFromPanel(&cfg), Users: []model.UserSpec{}, Mailbox: mb,
		}
		s := newTestService(&fakeKernel{})
		s.cfg, s.source, s.sink = &config.Config{}, source, &source.fakeSource
		s.tracker = tracker.New()
		s.pullResults = make(chan pullResult, 1)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		done := make(chan error, 1)
		go func() { done <- s.Run(ctx) }()
		synctest.Wait()

		time.Sleep(30*time.Second + time.Nanosecond)
		cfg.BaseConfig.PullInterval = 3600
		mb.Apply(nodeConfigEvent(t, cfg))
		synctest.Wait()
		time.Sleep(30*time.Second - 2*time.Nanosecond)
		synctest.Wait()
		if configs, users := source.configPolls.Load(), source.userPolls.Load(); configs != 0 || users != 0 {
			t.Errorf("WS connected before 60s: config=%d users=%d, want 0/0", configs, users)
		}
		time.Sleep(2 * time.Nanosecond)
		synctest.Wait()
		if configs, users := source.configPolls.Load(), source.userPolls.Load(); configs != 0 || users != 1 {
			t.Errorf("WS connected after 60s: config=%d users=%d, want 0/1", configs, users)
		}
		cancel()
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	})
}
