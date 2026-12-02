package panel

import (
	"strings"
	"testing"

	"github.com/gorilla/websocket"
)

func TestWSClient_ValidatesApplicationAuthReply(t *testing.T) {
	const privateBody = "private panel response"
	tests := []struct {
		name      string
		message   string
		wantError string
		wantHide  string
	}{
		{
			name:    "success",
			message: `{"event":"auth.success"}`,
		},
		{
			name:    "success with zero nodes",
			message: `{"event":"auth.success","data":{"machine_id":12,"node_ids":[]}}`,
		},
		{
			name:      "rejected",
			message:   `{"event":"error","data":{"message":"` + privateBody + `"}}`,
			wantError: "panel rejected authentication",
			wantHide:  privateBody,
		},
		{
			name:      "success marker missing",
			message:   `{"event":"sync.config","data":{"secret":"` + privateBody + `"}}`,
			wantError: "auth.success event missing",
			wantHide:  "sync.config",
		},
		{
			name:      "invalid JSON",
			message:   `{"event":"auth.success","data":"` + privateBody,
			wantError: "invalid auth response JSON",
			wantHide:  privateBody,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := validateWSAuthReply(websocket.TextMessage, []byte(tt.message))
			if tt.wantError == "" {
				if err != nil {
					t.Fatalf("validateWSAuthReply() error = %v, want nil", err)
				}
				return
			}
			if err == nil || err.Error() != tt.wantError {
				t.Fatalf("validateWSAuthReply() error = %v, want %q", err, tt.wantError)
			}
			if strings.Contains(err.Error(), tt.wantHide) {
				t.Errorf("validation error echoed peer-controlled value %q", tt.wantHide)
			}
		})
	}
}
