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
