package model

import (
	"strings"
	"testing"

	"github.com/hexllm/cbnode/internal/config"
)

// P1-8: sing-box v1.14.4 multi-user shadowsocks does not support
// 2022-blake3-chacha20-poly1305; only the AES-GCM SS2022 ciphers are valid.
func TestValidateNodeSpecRejectsSS2022Chacha(t *testing.T) {
	kcfg := config.KernelConfig{}
	err := ValidateNodeSpec(&NodeSpec{
		Protocol: "shadowsocks",
		Cipher:   "2022-blake3-chacha20-poly1305",
	}, kcfg)
	if err == nil {
		t.Fatal("expected 2022-blake3-chacha20-poly1305 to be rejected")
	}
	if !strings.Contains(err.Error(), "2022-blake3-chacha20-poly1305") {
		t.Fatalf("error must name the rejected cipher, got %v", err)
	}

	for _, cipher := range []string{"2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm", "aes-128-gcm"} {
		if err := ValidateNodeSpec(&NodeSpec{Protocol: "shadowsocks", Cipher: cipher}, kcfg); err != nil {
			t.Errorf("cipher %q must be accepted: %v", cipher, err)
		}
	}
}

// P2-20: an invalid listen_ip must be rejected during spec validation instead
// of silently falling back to the "::" wildcard in the kernel config.
func TestValidateNodeSpecRejectsSnellUnsafeRaw(t *testing.T) {
	err := ValidateNodeSpec(&NodeSpec{Protocol: "snell", SnellMode: "unsafe-raw"}, config.KernelConfig{Type: "singbox"})
	if err == nil {
		t.Fatal("expected snell unsafe-raw to be rejected")
	}
	if !strings.Contains(err.Error(), "unknown mode") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestValidateUserSpecs(t *testing.T) {
	valid := []UserSpec{{ID: 1, UUID: "u1"}, {ID: 2, UUID: "u2"}}
	if err := ValidateUserSpecs(valid); err != nil {
		t.Fatalf("valid users rejected: %v", err)
	}
	for name, users := range map[string][]UserSpec{
		"zero id":        {{ID: 0, UUID: "u"}},
		"empty uuid":     {{ID: 1, UUID: ""}},
		"duplicate id":   {{ID: 1, UUID: "u1"}, {ID: 1, UUID: "u2"}},
		"duplicate uuid": {{ID: 1, UUID: "u"}, {ID: 2, UUID: "u"}},
	} {
		t.Run(name, func(t *testing.T) {
			if err := ValidateUserSpecs(users); err == nil {
				t.Fatal("expected validation error")
			}
		})
	}
}

func TestValidateNodeSpecListenIP(t *testing.T) {
	kcfg := config.KernelConfig{}
	for _, ip := range []string{"", "0.0.0.0", "127.0.0.1", "::1", "2001:db8::1"} {
		if err := ValidateNodeSpec(&NodeSpec{Protocol: "shadowsocks", ListenIP: ip}, kcfg); err != nil {
			t.Errorf("listen_ip %q must be accepted: %v", ip, err)
		}
	}
	for _, ip := range []string{"localhost", "1.2.3.999", "127.0.0.1:443", "not an ip"} {
		err := ValidateNodeSpec(&NodeSpec{Protocol: "shadowsocks", ListenIP: ip}, kcfg)
		if err == nil {
			t.Errorf("listen_ip %q must be rejected", ip)
		} else if !strings.Contains(err.Error(), "listen_ip") {
			t.Errorf("listen_ip %q error must name the field, got %v", ip, err)
		}
	}
}
