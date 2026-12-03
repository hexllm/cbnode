package machine

import (
	"testing"
	"time"

	"github.com/hexllm/cbnode/internal/config"
	"github.com/hexllm/cbnode/internal/controlplane"
	"github.com/hexllm/cbnode/internal/panel"
)

func TestMachineDeviceSnapshotSessionOrder(t *testing.T) {
	for _, tc := range []struct {
		name       string
		registered bool
	}{
		{name: "starting without a status channel"},
		{name: "ready with a full status channel", registered: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			o := New(&config.Config{})
			const id = 7
			mb := controlplane.NewNodeMailbox()
			h := &nodeHandle{mailbox: mb}
			if !o.publishNode(t.Context(), id, h) {
				t.Fatal("could not publish node mailbox")
			}
			if tc.registered {
				statuses := make(chan controlplane.StatusChange, 1)
				o.registerStatus(t.Context(), id, h, statuses)
				o.onWSStatus(panel.WSStatusChange{Connected: true})
				if len(statuses) != cap(statuses) {
					t.Fatal("expected the registered status channel to be full")
				}
				mb.MarkReady()
			}

			oldDone := make(chan struct{})
			receivedAt := time.Now()
			old := panel.WSEvent{
				Type:              panel.WSEventSyncDevices,
				NodeID:            id,
				DeviceUsers:       map[int][]string{7: {"192.0.2.7"}},
				DeviceReceivedAt:  receivedAt,
				DeviceSessionDone: oldDone,
			}
			o.onWSEvent(old)
			close(oldDone)
			o.onWSStatus(panel.WSStatusChange{Connected: false})
			if !tc.registered {
				mb.MarkReady()
			}
			if state := mb.DrainIfReady(); state.HasDevices {
				t.Fatal("disconnected session's device snapshot reached the node")
			}

			newSession := old
			newSession.DeviceUsers = map[int][]string{7: {"198.51.100.7"}}
			newSession.DeviceReceivedAt = receivedAt.Add(time.Second)
			newSession.DeviceSessionDone = make(chan struct{})
			o.onWSEvent(newSession)
			old.DeviceReceivedAt = receivedAt.Add(2 * time.Second)
			o.onWSEvent(old)

			state := mb.DrainIfReady()
			if ips := state.DeviceUsers[7]; !state.HasDevices || len(ips) != 1 || ips[0] != "198.51.100.7" ||
				state.DeviceReceivedAt != newSession.DeviceReceivedAt || state.DeviceSessionDone != newSession.DeviceSessionDone {
				t.Fatalf("late callback displaced the new session snapshot: %+v", state)
			}
		})
	}
}
