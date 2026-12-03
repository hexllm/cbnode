package service

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"
	"time"

	"github.com/hexllm/cbnode/internal/config"
	"github.com/hexllm/cbnode/internal/controlplane"
	"github.com/hexllm/cbnode/internal/model"
)

type deviceSnapshotTestKernel struct {
	fakeKernel
	devices     map[int][]string
	receivedAt  time.Time
	sessionDone <-chan struct{}
}

func (k *deviceSnapshotTestKernel) UpdateGlobalDevices(users map[int][]string, receivedAt time.Time, sessionDone <-chan struct{}) {
	k.devices = users
	k.receivedAt = receivedAt
	k.sessionDone = sessionDone
}

func (k *deviceSnapshotTestKernel) ClearGlobalDevices() {
	k.devices = nil
	k.receivedAt = time.Time{}
	k.sessionDone = nil
}

func TestLateWSDisconnectKeepsNewDeviceSnapshot(t *testing.T) {
	// Check that reconciliation is scheduled without starting REST workers.
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	k := &deviceSnapshotTestKernel{}
	mb := controlplane.NewNodeMailbox()
	s := &Service{kernel: k, source: &pollingSource{}, machineMailbox: mb}
	mb.MarkReady()
	const ip = "198.51.100.7"
	receivedAt := time.Now().Add(-time.Second)
	sessionDone := make(chan struct{})
	mb.Apply(controlplane.Event{
		Type:              controlplane.EventSyncDevices,
		DeviceUsers:       map[int][]string{7: {ip}},
		DeviceReceivedAt:  receivedAt,
		DeviceSessionDone: sessionDone,
	})
	s.drainMachineMailbox(ctx)
	if ips := k.devices[7]; len(ips) != 1 || ips[0] != ip {
		t.Fatalf("new session did not install its device snapshot: %v", k.devices)
	}
	if k.receivedAt != receivedAt || k.sessionDone != sessionDone {
		t.Error("service did not forward the receipt time and session signal to the kernel")
	}

	s.handleWSStatus(ctx, controlplane.StatusChange{Connected: false})
	if ips := k.devices[7]; len(ips) != 1 || ips[0] != ip {
		t.Error("late disconnect status cleared the new session's snapshot")
	}
	if !s.configReconcile.pending() || !s.userReconcile.pending() {
		t.Error("disconnect must still schedule REST reconciliation for config and users")
	}
}

type drainingDeviceSnapshotKernel struct {
	deviceSnapshotTestKernel
	stopStarted chan struct{}
	releaseStop chan struct{}
}

func (k *drainingDeviceSnapshotKernel) Stop() {
	close(k.stopStarted)
	<-k.releaseStop
	k.fakeKernel.Stop()
}

func TestRunClearsDeviceSnapshotAfterStop(t *testing.T) {
	for _, tc := range []struct {
		name     string
		users    []model.UserSpec
		startErr error
	}{
		{name: "normal exit", users: []model.UserSpec{{ID: 7, UUID: "user-7"}}},
		{name: "no users"},
		{name: "initial start fails", users: []model.UserSpec{{ID: 7, UUID: "user-7"}}, startErr: errors.New("test start failure")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				k := &drainingDeviceSnapshotKernel{stopStarted: make(chan struct{}), releaseStop: make(chan struct{})}
				k.startErr = tc.startErr
				const ip = "198.51.100.7"
				k.UpdateGlobalDevices(map[int][]string{7: {ip}}, time.Now(), make(chan struct{}))
				source := &fakeSource{bootstrap: controlplane.Bootstrap{
					Config: &model.NodeSpec{Protocol: "shadowsocks", ServerPort: 8388},
					Users:  tc.users,
				}}
				s := newTestService(&k.fakeKernel)
				s.kernel, s.cfg, s.source, s.sink = k, &config.Config{}, source, source

				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				done := make(chan error, 1)
				go func() { done <- s.Run(ctx) }()
				synctest.Wait()
				cancel()
				synctest.Wait()
				select {
				case <-k.stopStarted:
					if ips := k.devices[7]; len(ips) != 1 || ips[0] != ip {
						t.Error("device snapshot was cleared while kernel Stop was still draining")
					}
				default:
					t.Error("Run did not call Stop on exit")
				}
				close(k.releaseStop)
				if err := <-done; (err != nil) != (tc.startErr != nil) {
					t.Errorf("Run returned %v, want initial start error: %v", err, tc.startErr != nil)
				}
				if k.devices != nil || !k.receivedAt.IsZero() || k.sessionDone != nil {
					t.Error("Run returned with the device snapshot still set")
				}
			})
		})
	}
}
