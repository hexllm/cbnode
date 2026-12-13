package machine

import "testing"

func TestValidateWSURL(t *testing.T) {
	tests := []struct {
		name     string
		panelURL string
		wsURL    string
		wantErr  bool
	}{
		{name: "https with wss", panelURL: "https://panel.example.com", wsURL: "wss://panel.example.com/ws"},
		{name: "http with ws", panelURL: "http://panel.example.com", wsURL: "ws://panel.example.com/ws"},
		{name: "https with ws", panelURL: "https://panel.example.com", wsURL: "ws://panel.example.com/ws", wantErr: true},
		{name: "bad scheme", panelURL: "https://panel.example.com", wsURL: "ftp://panel.example.com/ws", wantErr: true},
		{name: "relative", panelURL: "https://panel.example.com", wsURL: "/ws", wantErr: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := validateWSURL(tc.panelURL, tc.wsURL)
			if (err != nil) != tc.wantErr {
				t.Fatalf("validateWSURL() error = %v, wantErr %v", err, tc.wantErr)
			}
		})
	}
}
