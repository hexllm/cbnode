package cert

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/caddyserver/certmagic"

	"github.com/hexllm/cbnode/internal/config"
)

// generateSelfSignedPair returns a fresh self-signed certificate and matching
// private key in PEM form, suitable for storing as a libdns/certmagic site
// resource in tests.
func generateSelfSignedPair(t *testing.T, domain string) (certPEM, keyPEM []byte) {
	t.Helper()
	return generateSelfSignedPairWithValidity(t, domain, time.Now().Add(-time.Hour), time.Now().Add(24*time.Hour))
}

func generateSelfSignedPairWithValidity(t *testing.T, domain string, notBefore, notAfter time.Time) (certPEM, keyPEM []byte) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: domain},
		DNSNames:     []string{domain},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	return
}

// P3-11: a persisted certificate that is already expired must be rejected so
// self-signed/ACME flows regenerate instead of serving an expired cert.
func TestValidateKeyPairRejectsExpiredCertificate(t *testing.T) {
	certPEM, keyPEM := generateSelfSignedPairWithValidity(t, "expired.test",
		time.Now().Add(-48*time.Hour), time.Now().Add(-24*time.Hour))
	if err := validateKeyPair(certPEM, keyPEM); err == nil {
		t.Fatal("expired certificate must be rejected")
	} else if !strings.Contains(err.Error(), "expired") {
		t.Fatalf("error must mention expiry, got %v", err)
	}

	validCert, validKey := generateSelfSignedPair(t, "valid.test")
	if err := validateKeyPair(validCert, validKey); err != nil {
		t.Fatalf("valid certificate must be accepted: %v", err)
	}
}

// writePersistedPair stores cert.pem/key.pem in dir, matching the layout used
// by loadPersistedPEM for restart fallback.
func writePersistedPair(t *testing.T, dir string, certPEM, keyPEM []byte) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, "cert.pem"), certPEM, 0o644); err != nil {
		t.Fatalf("write cert.pem: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "key.pem"), keyPEM, 0o600); err != nil {
		t.Fatalf("write key.pem: %v", err)
	}
}

// TestFileCertRejectsWrongDomain ensures file-mode material for another
// cert.domain is rejected before it is served or persisted.
func TestFileCertRejectsWrongDomain(t *testing.T) {
	dir := t.TempDir()
	certPEM, keyPEM := generateSelfSignedPair(t, "other.example")
	certPath := filepath.Join(dir, "cert.pem")
	keyPath := filepath.Join(dir, "key.pem")
	if err := os.WriteFile(certPath, certPEM, 0o644); err != nil {
		t.Fatalf("write cert: %v", err)
	}
	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		t.Fatalf("write key: %v", err)
	}

	certDir := t.TempDir()
	m := NewManager(config.CertConfig{
		CertMode: "file",
		Domain:   "expected.example",
		CertFile: certPath,
		KeyFile:  keyPath,
		CertDir:  certDir,
	})
	err := m.startFile()
	if err == nil {
		t.Fatal("certificate for another domain must be rejected")
	}
	if !strings.Contains(err.Error(), "expected.example") {
		t.Fatalf("error must mention the configured domain, got %v", err)
	}
	if m.HasCert() {
		t.Fatal("rejected file certificate must not be stored")
	}
	if _, statErr := os.Stat(filepath.Join(certDir, "cert.pem")); !os.IsNotExist(statErr) {
		t.Fatalf("rejected file certificate must not be persisted, stat err = %v", statErr)
	}
}

// TestFileCertRejectsNotYetValid ensures file-mode material whose NotBefore is
// in the future is rejected instead of being served early.
func TestFileCertRejectsNotYetValid(t *testing.T) {
	dir := t.TempDir()
	certPEM, keyPEM := generateSelfSignedPairWithValidity(t, "expected.example",
		time.Now().Add(time.Hour), time.Now().Add(24*time.Hour))
	certPath := filepath.Join(dir, "cert.pem")
	keyPath := filepath.Join(dir, "key.pem")
	if err := os.WriteFile(certPath, certPEM, 0o644); err != nil {
		t.Fatalf("write cert: %v", err)
	}
	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		t.Fatalf("write key: %v", err)
	}

	m := NewManager(config.CertConfig{
		CertMode: "file",
		Domain:   "expected.example",
		CertFile: certPath,
		KeyFile:  keyPath,
		CertDir:  t.TempDir(),
	})
	err := m.startFile()
	if err == nil {
		t.Fatal("not-yet-valid certificate must be rejected")
	}
	if !strings.Contains(err.Error(), "not valid before") {
		t.Fatalf("error must mention NotBefore, got %v", err)
	}
	if m.HasCert() {
		t.Fatal("rejected not-yet-valid certificate must not be stored")
	}
}

// TestContentCertRejectsWrongDomain ensures panel-supplied content is checked
// against cert.domain, not just key pairing and expiry.
func TestContentCertRejectsWrongDomain(t *testing.T) {
	certPEM, keyPEM := generateSelfSignedPair(t, "other.example")
	m := NewManager(config.CertConfig{
		CertMode:    "content",
		Domain:      "expected.example",
		CertContent: string(certPEM),
		KeyContent:  string(keyPEM),
		CertDir:     t.TempDir(),
	})
	err := m.startContent()
	if err == nil {
		t.Fatal("content certificate for another domain must be rejected")
	}
	if !strings.Contains(err.Error(), "expected.example") {
		t.Fatalf("error must mention the configured domain, got %v", err)
	}
	if m.HasCert() {
		t.Fatal("rejected content certificate must not be stored")
	}
}

// TestContentEmptyFallbackRejectsStaleIdentity ensures empty panel content
// cannot resurrect persisted material covering a previous cert.domain.
func TestContentEmptyFallbackRejectsStaleIdentity(t *testing.T) {
	dir := t.TempDir()
	oldCert, oldKey := generateSelfSignedPair(t, "old.example")
	writePersistedPair(t, dir, oldCert, oldKey)

	m := NewManager(config.CertConfig{
		CertMode: "content",
		Domain:   "new.example",
		CertDir:  dir,
	})
	err := m.startContent()
	if err == nil {
		t.Fatal("persisted certificate for an old domain must not be reused")
	}
	if m.HasCert() {
		t.Fatal("stale persisted certificate must not be loaded")
	}
}

// TestContentEmptyFallbackAcceptsMatchingIdentity ensures the fallback still
// works when persisted material covers the current domain and is valid now.
func TestContentEmptyFallbackAcceptsMatchingIdentity(t *testing.T) {
	dir := t.TempDir()
	certPEM, keyPEM := generateSelfSignedPair(t, "match.example")
	writePersistedPair(t, dir, certPEM, keyPEM)

	m := NewManager(config.CertConfig{
		CertMode: "content",
		Domain:   "match.example",
		CertDir:  dir,
	})
	if err := m.startContent(); err != nil {
		t.Fatalf("matching persisted certificate must be reused: %v", err)
	}
	got := m.TLSCert()
	if !bytes.Equal(got.CertPEM, certPEM) {
		t.Error("loaded cert PEM differs from persisted cert.pem")
	}
	if !bytes.Equal(got.KeyPEM, keyPEM) {
		t.Error("loaded key PEM differs from persisted key.pem")
	}
}

// TestLoadPEMFromStorage_RestartScenario simulates the warm-restart bug fix:
// certmagic.ObtainCertSync returns nil without firing cert_obtained when a
// valid cert already exists in storage. The manager must still populate its
// in-memory PEM cache by reading storage explicitly.
func TestLoadPEMFromStorage_RestartScenario(t *testing.T) {
	dir := t.TempDir()
	storage := &certmagic.FileStorage{Path: dir}
	const domain = "example.test"
	const issuerKey = "test-issuer"

	certPEM, keyPEM := generateSelfSignedPair(t, domain)

	ctx := context.Background()
	if err := storage.Store(ctx, certmagic.StorageKeys.SiteCert(issuerKey, domain), certPEM); err != nil {
		t.Fatalf("seed cert: %v", err)
	}
	if err := storage.Store(ctx, certmagic.StorageKeys.SitePrivateKey(issuerKey, domain), keyPEM); err != nil {
		t.Fatalf("seed key: %v", err)
	}

	m := NewManager(config.CertConfig{})
	if m.HasCert() {
		t.Fatal("manager should start with no cert in memory")
	}

	if err := m.loadPEMFromStorage(ctx, storage, issuerKey, domain, dir); err != nil {
		t.Fatalf("loadPEMFromStorage: %v", err)
	}
	if !m.HasCert() {
		t.Fatal("expected HasCert() == true after explicit load")
	}
	got := m.TLSCert()
	if string(got.CertPEM) != string(certPEM) {
		t.Errorf("certPEM mismatch")
	}
	if string(got.KeyPEM) != string(keyPEM) {
		t.Errorf("keyPEM mismatch")
	}
}

// TestLoadPEMFromStorage_RenewalRefresh confirms that calling load a second
// time with newer bytes on disk swaps the in-memory cache atomically — this
// is the renewal hot-reload path triggered from the cert_obtained event.
func TestLoadPEMFromStorage_RenewalRefresh(t *testing.T) {
	dir := t.TempDir()
	storage := &certmagic.FileStorage{Path: dir}
	const domain = "example.test"
	const issuerKey = "test-issuer"
	ctx := context.Background()

	certV1, keyV1 := generateSelfSignedPair(t, domain)
	if err := storage.Store(ctx, certmagic.StorageKeys.SiteCert(issuerKey, domain), certV1); err != nil {
		t.Fatalf("seed v1 cert: %v", err)
	}
	if err := storage.Store(ctx, certmagic.StorageKeys.SitePrivateKey(issuerKey, domain), keyV1); err != nil {
		t.Fatalf("seed v1 key: %v", err)
	}

	m := NewManager(config.CertConfig{})
	if err := m.loadPEMFromStorage(ctx, storage, issuerKey, domain, dir); err != nil {
		t.Fatalf("initial load: %v", err)
	}

	certV2, keyV2 := generateSelfSignedPair(t, domain)
	if err := storage.Store(ctx, certmagic.StorageKeys.SiteCert(issuerKey, domain), certV2); err != nil {
		t.Fatalf("seed v2 cert: %v", err)
	}
	if err := storage.Store(ctx, certmagic.StorageKeys.SitePrivateKey(issuerKey, domain), keyV2); err != nil {
		t.Fatalf("seed v2 key: %v", err)
	}

	if err := m.loadPEMFromStorage(ctx, storage, issuerKey, domain, dir); err != nil {
		t.Fatalf("refresh load: %v", err)
	}
	got := m.TLSCert()
	if string(got.CertPEM) != string(certV2) {
		t.Error("expected v2 cert after refresh")
	}
	if string(got.KeyPEM) != string(keyV2) {
		t.Error("expected v2 key after refresh")
	}
}

// TestLoadPEMFromStorage_MissingFiles ensures we surface a clear error when
// storage doesn't have the expected keys (defensive — should not happen in
// practice because ObtainCertSync guarantees presence on success).
func TestLoadPEMFromStorage_MissingFiles(t *testing.T) {
	dir := t.TempDir()
	storage := &certmagic.FileStorage{Path: dir}
	m := NewManager(config.CertConfig{})
	err := m.loadPEMFromStorage(context.Background(), storage, "test-issuer", "example.test", dir)
	if err == nil {
		t.Fatal("expected error when storage is empty")
	}
}

// TestLoadPEMFromStorage_RejectsMismatchedPair guards against silently loading
// a cert and key that do not pair (e.g. partial write or external tampering).
func TestLoadPEMFromStorage_RejectsMismatchedPair(t *testing.T) {
	dir := t.TempDir()
	storage := &certmagic.FileStorage{Path: dir}
	const domain = "example.test"
	const issuerKey = "test-issuer"
	ctx := context.Background()

	certA, _ := generateSelfSignedPair(t, domain)
	_, keyB := generateSelfSignedPair(t, domain)
	if err := storage.Store(ctx, certmagic.StorageKeys.SiteCert(issuerKey, domain), certA); err != nil {
		t.Fatalf("seed cert: %v", err)
	}
	if err := storage.Store(ctx, certmagic.StorageKeys.SitePrivateKey(issuerKey, domain), keyB); err != nil {
		t.Fatalf("seed key: %v", err)
	}

	m := NewManager(config.CertConfig{})
	err := m.loadPEMFromStorage(ctx, storage, issuerKey, domain, dir)
	if err == nil {
		t.Fatal("expected error for mismatched cert/key pair")
	}
	if m.HasCert() {
		t.Error("manager should not store invalid pair")
	}
	_ = filepath.Join(dir, "stub")
}

// TestACMEFingerprint covers the config-equality logic that decides whether
// Reconfigure must tear down a running certmagic instance.
func TestACMEFingerprint(t *testing.T) {
	base := config.CertConfig{
		CertMode:    "dns",
		Domain:      "a.example.com",
		Email:       "ops@example.com",
		DNSProvider: "cloudflare",
		DNSEnv:      map[string]string{"CLOUDFLARE_API_TOKEN": "tok"},
	}

	cases := []struct {
		name    string
		mutate  func(*config.CertConfig)
		differs bool
	}{
		{"same", func(*config.CertConfig) {}, false},
		{"domain", func(c *config.CertConfig) { c.Domain = "b.example.com" }, true},
		{"mode", func(c *config.CertConfig) { c.CertMode = "http" }, true},
		{"email", func(c *config.CertConfig) { c.Email = "other@example.com" }, true},
		{"provider", func(c *config.CertConfig) { c.DNSProvider = "other-provider" }, true},
		{"http_port", func(c *config.CertConfig) { c.HTTPPort = 8080 }, true},
		{"env_value", func(c *config.CertConfig) { c.DNSEnv = map[string]string{"CLOUDFLARE_API_TOKEN": "other"} }, true},
		{"env_key_only", func(c *config.CertConfig) { c.DNSEnv = map[string]string{"OTHER": "tok"} }, true},
	}

	baseFp := acmeFingerprint(base)
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := base
			if tc.mutate != nil {
				// deep-copy DNSEnv before mutation to avoid sharing
				cfg.DNSEnv = map[string]string{}
				for k, v := range base.DNSEnv {
					cfg.DNSEnv[k] = v
				}
				tc.mutate(&cfg)
			}
			got := acmeFingerprint(cfg)
			if (got != baseFp) != tc.differs {
				t.Errorf("differs=%v but got==base=%v", tc.differs, got == baseFp)
			}
		})
	}
}

// TestACMEFingerprintEnvOrderStable ensures map iteration order does not
// affect the fingerprint (must be sorted internally).
func TestACMEFingerprintEnvOrderStable(t *testing.T) {
	a := config.CertConfig{
		CertMode: "dns", Domain: "x", DNSProvider: "p",
		DNSEnv: map[string]string{"A": "1", "B": "2", "C": "3"},
	}
	b := config.CertConfig{
		CertMode: "dns", Domain: "x", DNSProvider: "p",
		DNSEnv: map[string]string{"C": "3", "A": "1", "B": "2"},
	}
	if acmeFingerprint(a) != acmeFingerprint(b) {
		t.Fatal("fingerprint not order-independent")
	}
}

// TestReconfigureTearDownKeepsCertUntilReady verifies that switching away
// from ACME does not blank the in-memory cert before the new one is ready,
// while switching to a no-TLS mode does clear it.
func TestReconfigureTearDownKeepsCertUntilReady(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	m := NewManager(config.CertConfig{CertMode: "self", Domain: "x.test", CertDir: dir})
	if err := m.Start(ctx); err != nil {
		t.Fatalf("start: %v", err)
	}

	// Simulate a running ACME instance without touching the network.
	m.mu.Lock()
	m.acmeStarted = true
	m.acmeFingerprint = acmeFingerprint(m.cfg)
	m.mu.Unlock()

	certPEM, keyPEM := generateSelfSignedPair(t, "x.test")
	changed, err := m.Reconfigure(ctx, config.CertConfig{
		CertMode:    "content",
		CertContent: string(certPEM),
		KeyContent:  string(keyPEM),
		CertDir:     dir,
	})
	if err != nil {
		t.Fatalf("reconfigure to content: %v", err)
	}
	if !changed {
		t.Fatal("expected material change")
	}
	if string(m.TLSCert().CertPEM) != string(certPEM) {
		t.Fatal("expected new content cert after reconfigure")
	}
	m.mu.Lock()
	started := m.acmeStarted
	m.mu.Unlock()
	if started {
		t.Fatal("ACME state must be cleared after switching mode")
	}

	// Switching to none must clear the material.
	if _, err := m.Reconfigure(ctx, config.CertConfig{CertMode: "none", CertDir: dir}); err != nil {
		t.Fatalf("reconfigure to none: %v", err)
	}
	if m.HasCert() {
		t.Fatal("none mode must clear cert material")
	}
}

// TestAtomicWriteFileConcurrent ensures concurrent writers (renewal callback
// and Reconfigure) use unique temp files and never fail or leave torn bytes.
func TestAtomicWriteFileConcurrent(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cert.pem")
	payloads := [][]byte{
		[]byte("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"),
		[]byte("-----BEGIN CERTIFICATE-----\nBBBBBBBB\n-----END CERTIFICATE-----\n"),
		[]byte("-----BEGIN CERTIFICATE-----\nCCCCCCCCCCCC\n-----END CERTIFICATE-----\n"),
	}
	var wg sync.WaitGroup
	errCh := make(chan error, 64)
	for i := 0; i < 64; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			if err := atomicWriteFile(path, payloads[i%len(payloads)], 0o600); err != nil {
				errCh <- err
			}
		}(i)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Errorf("atomicWriteFile: %v", err)
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range payloads {
		if bytes.Equal(got, want) {
			return
		}
	}
	t.Fatalf("file contains torn content: %q", got)
}

// TestManagerConcurrentReconfigureAndRenewal exercises Reconfigure against
// the lock-free renewal load path and TLSCert readers (run with -race).
func TestManagerConcurrentReconfigureAndRenewal(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	m := NewManager(config.CertConfig{CertMode: "self", Domain: "example.test", CertDir: dir})
	if err := m.Start(ctx); err != nil {
		t.Fatalf("start: %v", err)
	}

	// Renewal-style loads persist into a separate dir to avoid file
	// contention with Reconfigure's self-signed persistence.
	renewDir := t.TempDir()
	storage := &certmagic.FileStorage{Path: renewDir}
	const domain = "example.test"
	const issuerKey = "test-issuer"
	certPEM, keyPEM := generateSelfSignedPair(t, domain)
	if err := storage.Store(ctx, certmagic.StorageKeys.SiteCert(issuerKey, domain), certPEM); err != nil {
		t.Fatalf("seed cert: %v", err)
	}
	if err := storage.Store(ctx, certmagic.StorageKeys.SitePrivateKey(issuerKey, domain), keyPEM); err != nil {
		t.Fatalf("seed key: %v", err)
	}

	var wg sync.WaitGroup
	wg.Add(3)
	go func() {
		defer wg.Done()
		for i := 0; i < 50; i++ {
			if err := m.loadPEMFromStorage(ctx, storage, issuerKey, domain, renewDir); err != nil {
				t.Errorf("renewal load: %v", err)
				return
			}
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 200; i++ {
			_ = m.TLSCert()
			_ = m.HasCert()
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 20; i++ {
			if _, err := m.Reconfigure(ctx, config.CertConfig{CertMode: "self", Domain: "example.test", CertDir: dir}); err != nil {
				t.Errorf("reconfigure: %v", err)
				return
			}
		}
	}()
	wg.Wait()

	if !m.HasCert() {
		t.Fatal("expected valid cert after concurrent operations")
	}
}

// TestHandleRenewalEventValidatesGenerationAndDomain is the P1 regression for
// old ACME callbacks overwriting a newer configuration's certificate.
func TestHandleRenewalEventValidatesGenerationAndDomain(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	storage := &certmagic.FileStorage{Path: dir}
	const domain = "new.example.test"
	const issuerKey = "test-issuer"

	certV1, keyV1 := generateSelfSignedPair(t, domain)
	if err := storage.Store(ctx, certmagic.StorageKeys.SiteCert(issuerKey, domain), certV1); err != nil {
		t.Fatalf("seed cert: %v", err)
	}
	if err := storage.Store(ctx, certmagic.StorageKeys.SitePrivateKey(issuerKey, domain), keyV1); err != nil {
		t.Fatalf("seed key: %v", err)
	}

	m := NewManager(config.CertConfig{Domain: domain, CertDir: dir})
	m.mu.Lock()
	m.acmeGen = 2
	m.mu.Unlock()

	// Stale generation and mismatched domain must both be ignored.
	m.handleRenewalEvent(ctx, storage, issuerKey, domain, dir, 1)
	if m.HasCert() {
		t.Fatal("stale generation renewal must be ignored")
	}
	m.handleRenewalEvent(ctx, storage, issuerKey, "old.example.test", dir, 2)
	if m.HasCert() {
		t.Fatal("domain-mismatched renewal must be ignored")
	}

	// Current generation/domain is accepted.
	m.handleRenewalEvent(ctx, storage, issuerKey, domain, dir, 2)
	if got := string(m.TLSCert().CertPEM); got != string(certV1) {
		t.Fatal("current renewal was not loaded")
	}
	if !m.CertRenewed() {
		t.Fatal("accepted renewal must mark the certificate renewed")
	}

	// A stale event after a newer cert is installed must not roll it back.
	certV2, keyV2 := generateSelfSignedPair(t, domain)
	if err := storage.Store(ctx, certmagic.StorageKeys.SiteCert(issuerKey, domain), certV2); err != nil {
		t.Fatalf("seed v2 cert: %v", err)
	}
	if err := storage.Store(ctx, certmagic.StorageKeys.SitePrivateKey(issuerKey, domain), keyV2); err != nil {
		t.Fatalf("seed v2 key: %v", err)
	}
	m.handleRenewalEvent(ctx, storage, issuerKey, "old.example.test", dir, 2)
	if got := string(m.TLSCert().CertPEM); got != string(certV1) {
		t.Fatal("stale domain event overwrote current certificate")
	}
	m.handleRenewalEvent(ctx, storage, issuerKey, domain, dir, 2)
	if got := string(m.TLSCert().CertPEM); got != string(certV2) {
		t.Fatal("current generation renewal did not refresh certificate")
	}
}

// TestReconfigureBumpsACMEGeneration ensures tearing down an ACME instance
// invalidates in-flight callbacks.
func TestReconfigureBumpsACMEGeneration(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	m := NewManager(config.CertConfig{CertMode: "self", Domain: "x.test", CertDir: dir})
	if err := m.Start(ctx); err != nil {
		t.Fatalf("start: %v", err)
	}

	m.mu.Lock()
	m.acmeStarted = true
	m.acmeGen = 7
	m.mu.Unlock()

	certPEM, keyPEM := generateSelfSignedPair(t, "x.test")
	if _, err := m.Reconfigure(ctx, config.CertConfig{
		CertMode:    "content",
		CertContent: string(certPEM),
		KeyContent:  string(keyPEM),
		CertDir:     dir,
	}); err != nil {
		t.Fatalf("reconfigure: %v", err)
	}

	m.mu.Lock()
	gen := m.acmeGen
	m.mu.Unlock()
	if gen <= 7 {
		t.Fatalf("ACME generation not bumped on teardown: got %d", gen)
	}
}

// tearDownACME / Stop must cancel the ACME context and stop certmagic's cache
// maintenance goroutine instead of leaking it.
func TestTearDownACMECancelsContextAndStopsCache(t *testing.T) {
	m := NewManager(config.CertConfig{})
	cache := certmagic.NewCache(certmagic.CacheOptions{
		GetConfigForCert: func(certmagic.Certificate) (*certmagic.Config, error) {
			return nil, nil
		},
	})
	canceled := false
	m.acmeCancel = func() { canceled = true }
	m.acmeCache = cache
	m.acmeStarted = true
	m.magic = certmagic.New(cache, certmagic.Config{})

	m.tearDownACME("none")

	if !canceled {
		t.Fatal("tearDownACME must cancel acmeCancel")
	}
	if m.acmeCancel != nil {
		t.Fatal("acmeCancel must be cleared")
	}
	if m.acmeCache != nil {
		t.Fatal("acmeCache must be stopped and cleared")
	}
	if m.acmeStarted || m.magic != nil {
		t.Fatal("ACME state must be reset")
	}
	if m.HasCert() {
		t.Fatal("mode none must clear certificate material")
	}
}

func TestStopCancelsACME(t *testing.T) {
	m := NewManager(config.CertConfig{})
	cache := certmagic.NewCache(certmagic.CacheOptions{
		GetConfigForCert: func(certmagic.Certificate) (*certmagic.Config, error) {
			return nil, nil
		},
	})
	canceled := false
	m.acmeCancel = func() { canceled = true }
	m.acmeCache = cache
	m.acmeStarted = true

	m.Stop()

	if !canceled {
		t.Fatal("Stop must cancel acmeCancel")
	}
	if m.acmeCache != nil || m.acmeCancel != nil || m.acmeStarted {
		t.Fatal("Stop must clear all ACME state")
	}
}

// TestStopAdvancesACMEGeneration is the NODE-036 regression: Stop must move
// the ACME generation forward so callbacks and in-flight commits captured
// before Stop are rejected afterwards.
func TestStopAdvancesACMEGeneration(t *testing.T) {
	m := NewManager(config.CertConfig{Domain: "example.com"})
	m.mu.Lock()
	m.acmeGen = 41
	m.mu.Unlock()

	m.Stop()

	m.mu.Lock()
	gen := m.acmeGen
	m.mu.Unlock()
	if gen <= 41 {
		t.Fatalf("Stop did not advance ACME generation: got %d, want > 41", gen)
	}
}

// TestStopRejectsLateRenewalCallback covers a callback queued before Stop and
// delivered afterwards: the recorded generation must be stale, so the handler
// must not touch storage (nil here) or the current certificate material.
func TestStopRejectsLateRenewalCallback(t *testing.T) {
	ctx := context.Background()
	const domain = "example.com"
	m := NewManager(config.CertConfig{Domain: domain})

	sentinel := &certMaterial{certPEM: []byte("sentinel-cert"), keyPEM: []byte("sentinel-key")}
	m.mat.Store(sentinel)

	m.mu.Lock()
	gen := m.acmeGen
	m.mu.Unlock()

	m.Stop()

	// Must be ignored by the generation check before loadPEMFromStorage runs.
	m.handleRenewalEvent(ctx, nil, "", domain, "", gen)

	if got := m.mat.Load(); got != sentinel {
		t.Fatalf("late renewal callback replaced cert material: %#v", got)
	}
	if m.CertRenewed() {
		t.Fatal("late renewal callback must not mark the certificate renewed")
	}

	m.mu.Lock()
	current := m.acmeGen
	m.mu.Unlock()
	if current <= gen {
		t.Fatalf("Stop did not make the callback generation stale: recorded %d, current %d", gen, current)
	}
}

// blockingLoadStorage blocks the first Load until release is closed. It embeds
// FileStorage so the remaining certmagic.Storage methods stay real.
type blockingLoadStorage struct {
	*certmagic.FileStorage
	started chan struct{}
	release chan struct{}
	once    sync.Once
}

func (s *blockingLoadStorage) Load(ctx context.Context, key string) ([]byte, error) {
	s.once.Do(func() { close(s.started) })
	<-s.release
	return s.FileStorage.Load(ctx, key)
}

// TestStopWaitsForRunningRenewalCallback ensures Stop and the renewal handler
// are serialized by m.mu: Stop must not return while the handler is in flight,
// and once it does return the generation must have advanced.
func TestStopWaitsForRunningRenewalCallback(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	const domain = "example.com"
	const issuerKey = "test-issuer"

	certPEM, keyPEM := generateSelfSignedPair(t, domain)
	fs := &certmagic.FileStorage{Path: dir}
	if err := fs.Store(ctx, certmagic.StorageKeys.SiteCert(issuerKey, domain), certPEM); err != nil {
		t.Fatalf("seed cert: %v", err)
	}
	if err := fs.Store(ctx, certmagic.StorageKeys.SitePrivateKey(issuerKey, domain), keyPEM); err != nil {
		t.Fatalf("seed key: %v", err)
	}
	storage := &blockingLoadStorage{
		FileStorage: fs,
		started:     make(chan struct{}),
		release:     make(chan struct{}),
	}

	m := NewManager(config.CertConfig{Domain: domain, CertDir: dir})
	m.mu.Lock()
	m.acmeGen = 13
	gen := m.acmeGen
	m.mu.Unlock()

	renewalDone := make(chan struct{})
	go func() {
		defer close(renewalDone)
		m.handleRenewalEvent(ctx, storage, issuerKey, domain, dir, gen)
	}()

	select {
	case <-storage.started:
	case <-time.After(5 * time.Second):
		t.Fatal("renewal callback did not reach storage")
	}

	stopDone := make(chan struct{})
	go func() {
		defer close(stopDone)
		m.Stop()
	}()

	select {
	case <-stopDone:
		t.Fatal("Stop returned while the renewal callback still held m.mu")
	case <-time.After(100 * time.Millisecond):
	}

	close(storage.release)

	select {
	case <-renewalDone:
	case <-time.After(5 * time.Second):
		t.Fatal("renewal callback did not finish after release")
	}
	select {
	case <-stopDone:
	case <-time.After(5 * time.Second):
		t.Fatal("Stop did not return after the renewal callback released m.mu")
	}

	m.mu.Lock()
	current := m.acmeGen
	m.mu.Unlock()
	if current <= gen {
		t.Fatalf("Stop did not advance ACME generation: got %d, want > %d", current, gen)
	}
}

func TestReconfigureRejectsUnknownModeBeforeTeardown(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	oldCfg := config.CertConfig{CertMode: "self", Domain: "unknown.test", CertDir: dir}
	m := NewManager(oldCfg)
	if err := m.Start(ctx); err != nil {
		t.Fatalf("start: %v", err)
	}
	oldTLS := m.TLSCert()

	m.mu.Lock()
	m.acmeStarted = true
	m.acmeFingerprint = "old-fingerprint"
	m.acmeGen = 11
	m.mu.Unlock()

	_, err := m.Reconfigure(ctx, config.CertConfig{CertMode: "bogus", CertDir: dir})
	if err == nil {
		t.Fatal("unknown cert_mode must be rejected")
	}
	if !strings.Contains(err.Error(), "unknown cert_mode") || !strings.Contains(err.Error(), "self") {
		t.Fatalf("error must list supported modes, got %v", err)
	}

	m.mu.Lock()
	cfg := m.cfg
	gen := m.acmeGen
	started := m.acmeStarted
	m.mu.Unlock()
	if cfg.CertMode != oldCfg.CertMode || cfg.Domain != oldCfg.Domain || cfg.CertDir != oldCfg.CertDir {
		t.Fatalf("cfg changed after preflight rejection: %#v", cfg)
	}
	if gen != 11 {
		t.Fatalf("acmeGen changed after preflight rejection: got %d, want 11", gen)
	}
	if !started {
		t.Fatal("ACME state was torn down before preflight rejection")
	}
	if !m.HasCert() || string(m.TLSCert().CertPEM) != string(oldTLS.CertPEM) {
		t.Fatal("previous certificate material was lost")
	}
}

func TestReconfigureRollbackKeepsPreviousNonACMEMode(t *testing.T) {
	ctx := context.Background()

	t.Run("self", func(t *testing.T) {
		dir := t.TempDir()
		oldCfg := config.CertConfig{CertMode: "self", Domain: "old-self.test", CertDir: dir}
		m := NewManager(oldCfg)
		if err := m.Start(ctx); err != nil {
			t.Fatalf("start: %v", err)
		}
		oldTLS := m.TLSCert()

		_, err := m.Reconfigure(ctx, config.CertConfig{CertMode: "content", CertDir: t.TempDir()})
		if err == nil {
			t.Fatal("empty content with no persisted material must fail")
		}

		m.mu.Lock()
		cfg := m.cfg
		started := m.acmeStarted
		m.mu.Unlock()
		if cfg.CertMode != oldCfg.CertMode || cfg.Domain != oldCfg.Domain || cfg.CertDir != oldCfg.CertDir {
			t.Fatalf("cfg left on failed config: %#v", cfg)
		}
		if started {
			t.Fatal("non-ACME rollback must not leave ACME started")
		}
		if !m.HasCert() || string(m.TLSCert().CertPEM) != string(oldTLS.CertPEM) {
			t.Fatal("previous self-signed material was lost")
		}
		if err := m.Start(ctx); err != nil {
			t.Fatalf("previous self mode no longer usable: %v", err)
		}
	})

	t.Run("none", func(t *testing.T) {
		dir := t.TempDir()
		oldCfg := config.CertConfig{CertMode: "none", CertDir: dir}
		m := NewManager(oldCfg)
		if err := m.Start(ctx); err != nil {
			t.Fatalf("start: %v", err)
		}

		_, err := m.Reconfigure(ctx, config.CertConfig{CertMode: "content", CertDir: t.TempDir()})
		if err == nil {
			t.Fatal("empty content with no persisted material must fail")
		}

		m.mu.Lock()
		cfg := m.cfg
		m.mu.Unlock()
		if cfg.CertMode != oldCfg.CertMode || cfg.CertDir != oldCfg.CertDir {
			t.Fatalf("cfg left on failed config: %#v", cfg)
		}
		if m.HasCert() {
			t.Fatal("none rollback must not load a certificate")
		}
	})
}

func TestReconfigureRollbackRestoresACMEState(t *testing.T) {
	ctx := context.Background()
	dir, err := os.MkdirTemp("", "cert-reconfigure-")
	if err != nil {
		t.Fatalf("temp dir: %v", err)
	}
	// certmagic's file storage can still write a lock file while the manager
	// stops; retry RemoveAll so a transient late write does not fail the test
	// (t.TempDir cleanup is strict and races with that write on CI).
	t.Cleanup(func() {
		for i := 0; i < 100; i++ {
			if err := os.RemoveAll(dir); err == nil {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Logf("cleanup: %v", os.RemoveAll(dir))
	})
	domain := "acme-restore.test"
	oldCfg := config.CertConfig{CertMode: "http", Domain: domain, CertDir: dir}
	m := NewManager(oldCfg)
	t.Cleanup(m.Stop)

	// Build a real certmagic instance, seed its storage with a long-lived
	// certificate, and finish the run so no network is needed at any point.
	m.mu.Lock()
	run, err := m.prepareACME(ctx)
	m.mu.Unlock()
	if err != nil {
		t.Fatalf("prepare acme: %v", err)
	}
	certPEM, keyPEM := generateSelfSignedPairWithValidity(t, domain,
		time.Now().Add(-time.Hour), time.Now().Add(10*365*24*time.Hour))
	issuerKey := run.magic.Issuers[0].IssuerKey()
	for key, value := range map[string][]byte{
		certmagic.StorageKeys.SiteCert(issuerKey, domain):       certPEM,
		certmagic.StorageKeys.SitePrivateKey(issuerKey, domain): keyPEM,
		certmagic.StorageKeys.SiteMeta(issuerKey, domain):       []byte("{}"),
	} {
		if err := run.storage.Store(ctx, key, value); err != nil {
			t.Fatalf("store %s: %v", key, err)
		}
	}
	if applied, err := m.finishACME(ctx, run); err != nil || !applied {
		t.Fatalf("finish acme: applied=%v err=%v", applied, err)
	}
	oldTLS := m.TLSCert()
	if !m.HasCert() {
		t.Fatal("ACME run did not load certificate")
	}

	_, err = m.Reconfigure(ctx, config.CertConfig{CertMode: "content", CertDir: t.TempDir()})
	if err == nil {
		t.Fatal("empty content with no persisted material must fail")
	}

	m.mu.Lock()
	cfg := m.cfg
	started := m.acmeStarted
	magic := m.magic
	cancel := m.acmeCancel
	m.mu.Unlock()
	if cfg.CertMode != oldCfg.CertMode || cfg.Domain != oldCfg.Domain || cfg.CertDir != oldCfg.CertDir {
		t.Fatalf("cfg left on failed config: %#v", cfg)
	}
	if !started || magic == nil || cancel == nil {
		t.Fatal("previous ACME lifecycle was not restored")
	}
	if !m.HasCert() || string(m.TLSCert().CertPEM) != string(oldTLS.CertPEM) {
		t.Fatal("previous ACME certificate material was lost")
	}

	// Pushing the previous config again must succeed without relying on any
	// service-level hash bookkeeping.
	if _, err := m.Reconfigure(ctx, oldCfg); err != nil {
		t.Fatalf("re-push old ACME config: %v", err)
	}
}
