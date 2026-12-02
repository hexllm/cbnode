package panel

import (
	"context"
	"testing"
	"testing/synctest"
	"time"
)

func TestWSClient_RunSkipsStatusForUnacceptedSetup(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		statuses := make(chan WSStatusChange, 4)
		ws := NewWSClient("://invalid", "test-token", WSClientConfig{
			MachineID:      7,
			BackoffInitial: time.Second,
			BackoffMax:     time.Second,
		}, nil, func(status WSStatusChange) {
			statuses <- status
		})
		ctx, cancel := context.WithCancel(t.Context())
		runDone := make(chan struct{})
		go func() {
			defer close(runDone)
			ws.Run(ctx)
		}()

		// URL parsing fails before dialing. Wait until Run reaches its backoff,
		// then cancel it and let the goroutine return.
		synctest.Wait()
		cancel()
		<-runDone
		synctest.Wait()

		if ws.IsConnected() || ws.writeCh != nil {
			t.Fatal("unaccepted setup published a session")
		}
		if len(statuses) != 0 {
			t.Fatalf("unaccepted setup emitted %d status notifications, want none", len(statuses))
		}
	})
}
