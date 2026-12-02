package panel

import (
	"net"
	"testing"
)

type wsSetupCloseRecorder struct {
	net.Conn
	closes int
}

func (c *wsSetupCloseRecorder) Close() error {
	c.closes++
	return nil
}

func TestWSClient_SetupCleanupUsesOwnedLayer(t *testing.T) {
	for _, tt := range []struct {
		name          string
		accepted      bool
		wantTransport int
		wantSession   int
	}{
		{name: "rejected", wantTransport: 1},
		{name: "accepted", accepted: true, wantSession: 1},
	} {
		t.Run(tt.name, func(t *testing.T) {
			transport, session := &wsSetupCloseRecorder{}, &wsSetupCloseRecorder{}
			// The write cap may already have been cleared on rejection.
			setup := &wsSetupConn{Conn: transport}
			setup.closeOnExit(tt.accepted, session.Close)
			if transport.closes != tt.wantTransport || session.closes != tt.wantSession {
				t.Errorf("close calls (transport, session) = (%d, %d), want (%d, %d)",
					transport.closes, session.closes, tt.wantTransport, tt.wantSession)
			}
		})
	}
}
