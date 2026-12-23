package model

import (
	"strings"
	"testing"
)

func TestValidateNodeSpecRejectsUnsupportedTLSMode(t *testing.T) {
	for _, protocol := range []string{"shadowsocks", "snell", "anytls", "trojan"} {
		t.Run(protocol, func(t *testing.T) {
			err := ValidateNodeSpec(&NodeSpec{Protocol: protocol, TLS: 2})
			if err == nil {
				t.Fatal("expected tls=2 to be rejected")
			}
			if err.Error() != "unsupported tls mode 2" {
				t.Fatalf("unexpected error for %s: %v", protocol, err)
			}
		})
	}
}

func TestValidateNodeSpecAcceptsSupportedTLSModes(t *testing.T) {
	base := map[string]NodeSpec{
		"shadowsocks": {Protocol: "shadowsocks", Cipher: "2022-blake3-aes-128-gcm"},
		"snell":       {Protocol: "snell", Version: 6, SnellMode: "default"},
		"anytls":      {Protocol: "anytls"},
		"trojan":      {Protocol: "trojan"},
	}
	for protocol, spec := range base {
		for _, tls := range []int{0, 1} {
			spec := spec
			spec.TLS = tls
			if err := ValidateNodeSpec(&spec); err != nil {
				t.Errorf("%s tls=%d must not be rejected: %v", protocol, tls, err)
			}
		}
	}
}

// Ensure the TLS error is still returned even when protocol-specific checks
// would pass (e.g. no cert checks occur in model validation).
func TestValidateNodeSpecTLSModeErrorIsStable(t *testing.T) {
	err := ValidateNodeSpec(&NodeSpec{
		Protocol: "trojan",
		TLS:      -1,
	})
	if err == nil || !strings.Contains(err.Error(), "unsupported tls mode -1") {
		t.Fatalf("unexpected error for negative tls mode: %v", err)
	}
}
