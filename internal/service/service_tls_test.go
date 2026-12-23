package service

import (
	"context"
	"testing"

	"github.com/hexllm/cbnode/internal/config"
	"github.com/hexllm/cbnode/internal/controlplane"
	"github.com/hexllm/cbnode/internal/model"
)

// CN-BUG-005: a live hot-update must reject tls=2 for every protocol before
// overrides or a kernel Reload/Start can touch the running node. The initial
// bootstrap uses a legal TLS mode (0/1) and must succeed first.
func TestApplyConfigSnapshotRejectsUnsupportedTLSModeForAllProtocols(t *testing.T) {
	ctx := context.Background()
	users := []model.UserSpec{{ID: 1, UUID: "u1"}}
	legalModes := []struct {
		name string
		tls  int
	}{
		{"tls0", 0},
		{"tls1", 1},
	}

	for _, protocol := range []string{"shadowsocks", "snell", "anytls", "trojan"} {
		for _, legal := range legalModes {
			t.Run(protocol+"/"+legal.name, func(t *testing.T) {
				k := &fakeKernel{}
				s := newTestService(k)
				s.cfg = &config.Config{}

				legalCfg := &model.NodeSpec{
					Protocol:   protocol,
					ServerPort: 443,
					TLS:        legal.tls,
				}
				if protocol == "anytls" || protocol == "trojan" {
					legalCfg.CertConfig = &config.CertConfig{
						CertMode: "self",
						Domain:   "example.com",
					}
				}
				s.source = &fakeSource{bootstrap: controlplane.Bootstrap{
					Config: legalCfg,
					Users:  users,
				}}
				if err := s.initialSetup(ctx); err != nil {
					t.Fatalf("initialSetup with legal %s tls=%d: %v", protocol, legal.tls, err)
				}
				if k.startCalls != 1 || !k.IsRunning() {
					t.Fatalf("bootstrap startCalls=%d running=%v, want 1/true", k.startCalls, k.IsRunning())
				}
				oldHash := computeConfigHash(legalCfg)
				if s.lastConfig != legalCfg || s.lastConfigHash != oldHash || k.startConfig != legalCfg {
					t.Fatal("test setup: bootstrap config was not installed as the applied config")
				}

				badCfg := *legalCfg
				badCfg.TLS = 2
				badCfg.ServerPort++
				if s.applyConfigSnapshot(ctx, &badCfg, computeConfigHash(&badCfg)) {
					t.Fatal("applyConfigSnapshot accepted tls=2")
				}
				if k.reloadCalls != 0 || k.startCalls != 1 {
					t.Fatalf("tls=2 triggered kernel work: reloads=%d starts=%d, want 0/1",
						k.reloadCalls, k.startCalls)
				}
				if k.reloadConfig != nil || k.startConfig != legalCfg {
					t.Fatalf("kernel config was replaced: reloadConfig=%+v startConfig=%+v",
						k.reloadConfig, k.startConfig)
				}
				if s.lastConfig != legalCfg || s.lastConfigHash != oldHash {
					t.Fatal("applied config state was replaced despite rejected tls=2")
				}
				if !k.IsRunning() {
					t.Fatal("kernel state changed despite rejected tls=2")
				}
			})
		}
	}
}
