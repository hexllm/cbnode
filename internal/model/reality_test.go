package model

import "testing"

func TestParseRealityDest(t *testing.T) {
	tests := []struct {
		name     string
		dest     string
		fallback int
		wantHost string
		wantPort int
		wantErr  bool
	}{
		{name: "hostname", dest: "example.com", fallback: 443, wantHost: "example.com", wantPort: 443},
		{name: "hostname with port", dest: "example.com:8443", fallback: 443, wantHost: "example.com", wantPort: 8443},
		{name: "bare IPv4", dest: "1.2.3.4", fallback: 443, wantHost: "1.2.3.4", wantPort: 443},
		{name: "bare IPv6", dest: "2001:db8::1", fallback: 443, wantHost: "2001:db8::1", wantPort: 443},
		{name: "bracketed IPv6 with port", dest: "[2001:db8::1]:8443", fallback: 443, wantHost: "2001:db8::1", wantPort: 8443},
		{name: "bracketed IPv6 without port", dest: "[2001:db8::1]", fallback: 8443, wantHost: "2001:db8::1", wantPort: 8443},
		{name: "zero port", dest: "example.com:0", fallback: 443, wantErr: true},
		{name: "port out of range", dest: "example.com:70000", fallback: 443, wantErr: true},
		{name: "invalid multi colon", dest: "bad::dest::x", fallback: 443, wantErr: true},
		{name: "empty", dest: "", fallback: 443},
		{name: "empty host", dest: ":443", fallback: 443, wantErr: true},
		{name: "non numeric port", dest: "example.com:https", fallback: 443, wantErr: true},
		{name: "bracketed hostname", dest: "[example.com]", fallback: 443, wantErr: true},
		{name: "fallback zero", dest: "example.com", fallback: 0, wantErr: true},
		{name: "fallback out of range", dest: "example.com", fallback: 70000, wantErr: true},
		{name: "bare IPv6 fallback out of range", dest: "2001:db8::1", fallback: 70000, wantErr: true},
		{name: "explicit port ignores bad fallback", dest: "example.com:8443", fallback: 70000, wantHost: "example.com", wantPort: 8443},
		{name: "bracketed port ignores bad fallback", dest: "[2001:db8::1]:8443", fallback: 0, wantHost: "2001:db8::1", wantPort: 8443},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			host, port, err := ParseRealityDest(tc.dest, tc.fallback)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("ParseRealityDest(%q) = (%q, %d, nil), want error", tc.dest, host, port)
				}
				return
			}
			if err != nil {
				t.Fatalf("ParseRealityDest(%q) error: %v", tc.dest, err)
			}
			if host != tc.wantHost || port != tc.wantPort {
				t.Fatalf("ParseRealityDest(%q) = (%q, %d), want (%q, %d)", tc.dest, host, port, tc.wantHost, tc.wantPort)
			}
		})
	}
}
