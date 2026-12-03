package cert

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/caddyserver/certmagic"

	"github.com/hexllm/cbnode/internal/cert/dnsproviders"
	"github.com/hexllm/cbnode/internal/config"
	"github.com/hexllm/cbnode/internal/kernel"
	"github.com/hexllm/cbnode/internal/nlog"
)

// Manager handles TLS certificate lifecycle.
//
// Supported modes (CertConfig.CertMode):
//   - "http"    — ACME HTTP-01 challenge via certmagic (needs port 80).
//   - "dns"     — ACME DNS-01 challenge via certmagic + libdns provider.
//   - "self"    — Self-signed certificate generated in memory.
//   - "file"    — User-provided certificate and key file paths (CertFile/KeyFile).
//   - "content" — Certificate and key PEM content pushed from the panel.
//   - "none"    — No TLS. The node will handle plain connections.
//
// All modes normalise to in-memory PEM. Kernels never see file paths —
// they always receive PEM bytes via TLSCert().
//
// Priority Logic (when CertMode is empty):
//
//  1. "http" (if auto_tls is true)
//  2. "content" (if both CertContent and KeyContent are provided)
//  3. "file" (if both CertFile and KeyFile paths are provided)
//  4. "none" (default)
type Manager struct {
	// mu protects cfg and the ACME lifecycle state below against
	// concurrent Reconfigure/Start calls. mat and renewed are atomic and
	// may be read without mu (TLSCert/HasCert hot path).
	mu  sync.Mutex
	cfg config.CertConfig

	// Atomic so the ACME renewal goroutine can swap without racing readers.
	mat atomic.Pointer[certMaterial]

	magic           *certmagic.Config
	acmeCache       *certmagic.Cache
	renewed         atomic.Bool
	acmeGen         uint64
	acmeStarted     bool
	acmeFingerprint string
	acmeCancel      context.CancelFunc
}

// acmeRun captures one ACME setup attempt so ObtainCertSync (slow network I/O)
// can run outside m.mu, then be validated against the current generation before
// its result is committed.
type acmeRun struct {
	ctx         context.Context
	cancel      context.CancelFunc
	magic       *certmagic.Config
	storage     certmagic.Storage
	domain      string
	certDir     string
	fingerprint string
	gen         uint64
}

// certMaterial is an immutable snapshot of PEM-encoded cert + key.
type certMaterial struct {
	certPEM []byte
	keyPEM  []byte
}

// NewManager creates a certificate manager.
func NewManager(cfg config.CertConfig) *Manager {
	return &Manager{cfg: cfg}
}

// storePEM atomically swaps the in-memory cert material and persists to disk
// so that restarts can reload without re-generating or re-requesting.
// Callers must hold m.mu (it reads m.cfg.CertDir).
func (m *Manager) storePEM(cert, key []byte) {
	m.storePEMTo(cert, key, m.cfg.CertDir)
}

// storePEMTo swaps the in-memory material and persists to dir. It touches no
// mutable manager state besides the atomic mat pointer, so the ACME renewal
// callback can call it without holding m.mu.
func (m *Manager) storePEMTo(cert, key []byte, dir string) {
	m.mat.Store(&certMaterial{certPEM: cert, keyPEM: key})
	m.persistPEM(cert, key, dir)
}

// persistPEM writes cert/key to dir for restart recovery.
// Errors are logged but not returned — persistence is best-effort.
func (m *Manager) persistPEM(cert, key []byte, dir string) {
	if dir == "" {
		return
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		nlog.Core().Warn("cert: failed to create cert_dir", "dir", dir, "error", err)
		return
	}
	certPath := filepath.Join(dir, "cert.pem")
	keyPath := filepath.Join(dir, "key.pem")
	if err := atomicWriteFile(certPath, cert, 0o644); err != nil {
		nlog.Core().Warn("cert: failed to persist cert", "path", certPath, "error", err)
	}
	if err := atomicWriteFile(keyPath, key, 0o600); err != nil {
		nlog.Core().Warn("cert: failed to persist key", "path", keyPath, "error", err)
	}
	// Freshly persisted material invalidates any previous self-signed marker;
	// startSelfSigned re-writes the marker right after its own storePEM. This
	// keeps a later switch to self mode from reusing an ACME/file/content cert.
	os.Remove(filepath.Join(dir, selfSignedFlag))
}

// atomicWriteFile writes data to a unique temp file and renames, preventing
// partial reads and concurrent writers (renewal vs Reconfigure) from stepping
// on the same temp path.
func atomicWriteFile(path string, data []byte, perm os.FileMode) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".cert-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	renamed := false
	defer func() {
		if !renamed {
			os.Remove(tmp)
		}
	}()
	if err := f.Chmod(perm); err != nil {
		f.Close()
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	renamed = true
	return nil
}

// loadPersistedPEM loads previously persisted cert material from cert_dir.
// Returns true if valid material was loaded.
func (m *Manager) loadPersistedPEM() bool {
	dir := m.cfg.CertDir
	if dir == "" {
		return false
	}
	certPEM, err := os.ReadFile(filepath.Join(dir, "cert.pem"))
	if err != nil {
		return false
	}
	keyPEM, err := os.ReadFile(filepath.Join(dir, "key.pem"))
	if err != nil {
		return false
	}
	if err := validateCertForDomain(certPEM, keyPEM, m.cfg.Domain, time.Now()); err != nil {
		nlog.Core().Warn("cert: persisted cert invalid, will regenerate", "error", err)
		return false
	}
	// Store in memory only (don't re-persist what we just read).
	m.mat.Store(&certMaterial{certPEM: certPEM, keyPEM: keyPEM})
	nlog.Core().Info("cert: loaded persisted certificate from disk", "dir", dir)
	return true
}

// Reconfigure applies a new cert configuration at runtime (e.g. from panel push).
// Returns true when the PEM material changed (caller should restart kernel).
func (m *Manager) Reconfigure(ctx context.Context, newCfg config.CertConfig) (bool, error) {
	m.mu.Lock()

	if newCfg.CertDir == "" {
		newCfg.CertDir = m.cfg.CertDir
	}

	// Snapshot the active configuration (and its material) so any failure
	// after preflight can be rolled back instead of leaving the manager on a
	// half-applied config with no renewal loop.
	oldCfg := m.cfg
	oldStarted := m.acmeStarted
	oldFp := m.acmeFingerprint
	oldMat := m.mat.Load()

	mode := resolveModeFor(newCfg)

	// Validate the incoming configuration before touching a running ACME
	// instance. Tearing it down first would permanently stop renewals when the
	// new config is rejected (and the panel's later "revert" push can be
	// skipped by the service-level config hash check).
	if err := preflightCertConfig(newCfg, mode); err != nil {
		m.mu.Unlock()
		return false, fmt.Errorf("cert reconfigure: %w", err)
	}

	// If ACME is running and the new config materially differs (or switches
	// away from ACME), tear down the old certmagic instance first. This bumps
	// acmeGen so an in-flight renewal from the old config is ignored.
	if m.acmeStarted {
		newFp := acmeFingerprint(newCfg)
		if (mode != "http" && mode != "dns") || newFp != m.acmeFingerprint {
			m.tearDownACME(mode)
		}
	}

	oldTLS := m.TLSCert()
	m.cfg = newCfg

	if mode == "http" || mode == "dns" {
		if m.acmeStarted {
			// Unchanged ACME config; the existing instance already owns it.
			m.mu.Unlock()
			return false, nil
		}
		// Complete the state/config/generation switch under the lock, then run
		// the blocking ACME obtain outside it so renewal callbacks/readers are
		// never stalled behind network I/O.
		run, err := m.prepareACME(ctx)
		if err != nil {
			m.mu.Unlock()
			m.restoreAfterReconfigureFailure(ctx, oldCfg, oldStarted, oldFp, oldMat)
			return false, fmt.Errorf("cert reconfigure: %w", err)
		}
		m.mu.Unlock()

		applied, err := m.finishACME(ctx, run)
		if err != nil {
			m.restoreAfterReconfigureFailure(ctx, oldCfg, oldStarted, oldFp, oldMat)
			return false, fmt.Errorf("cert reconfigure: %w", err)
		}
		if !applied {
			return false, nil
		}
		return !pemEqual(oldTLS, m.TLSCert()), nil
	}

	if err := m.startLocked(ctx); err != nil {
		m.mu.Unlock()
		m.restoreAfterReconfigureFailure(ctx, oldCfg, oldStarted, oldFp, oldMat)
		return false, fmt.Errorf("cert reconfigure: %w", err)
	}
	newTLS := m.TLSCert()
	m.mu.Unlock()
	return !pemEqual(oldTLS, newTLS), nil
}

// restoreAfterReconfigureFailure rolls the manager back to the configuration
// that was active before a failed Reconfigure. It must be called without m.mu:
// restoring an ACME config re-enters Start (which takes the lock) to rebuild
// certmagic and its renewal loop. Rollback errors are logged only; the caller
// still returns the original reconfigure error.
func (m *Manager) restoreAfterReconfigureFailure(ctx context.Context, oldCfg config.CertConfig, oldStarted bool, oldFp string, oldMat *certMaterial) {
	m.mu.Lock()
	m.cfg = oldCfg
	m.mat.Store(oldMat)
	if oldStarted {
		m.acmeFingerprint = oldFp
		m.mu.Unlock()
		if err := m.Start(ctx); err != nil {
			nlog.Core().Warn("cert: failed to restore previous ACME configuration", "error", err)
		}
		return
	}
	if err := m.startLocked(ctx); err != nil {
		// startLocked may have already cleared/overwritten material before
		// failing; keep the previous cert usable.
		m.mat.Store(oldMat)
		nlog.Core().Warn("cert: failed to restore previous certificate mode", "mode", m.resolveMode(), "error", err)
	}
	m.mu.Unlock()
}

// tearDownACME cancels the running certmagic background goroutines and clears
// related state so a fresh ACME init can run. Called with m.mu held.
// The in-memory cert is only dropped when the incoming mode has no TLS at
// all; otherwise the old material stays valid until the new cert is ready,
// avoiding a window with no certificate.
func (m *Manager) tearDownACME(newMode string) {
	m.acmeGen++
	if m.acmeCancel != nil {
		m.acmeCancel()
		m.acmeCancel = nil
	}
	if m.acmeCache != nil {
		m.acmeCache.Stop()
		m.acmeCache = nil
	}
	m.magic = nil
	m.acmeStarted = false
	m.acmeFingerprint = ""
	if newMode == "none" || newMode == "" {
		m.mat.Store(nil)
	}
}

// preflightCertConfig validates an incoming certificate configuration without
// mutating the manager. Reconfigure calls it before tearDownACME so a bad panel
// push cannot stop a healthy ACME renewal loop.
func preflightCertConfig(cfg config.CertConfig, mode string) error {
	switch mode {
	case "http", "dns":
		if strings.TrimSpace(cfg.Domain) == "" {
			return fmt.Errorf("cert.domain is required for ACME modes (http/dns)")
		}
		if mode == "dns" {
			// newDNSProvider only reads cfg; a throwaway Manager is enough to
			// verify provider name and required env before teardown.
			probe := &Manager{cfg: cfg}
			if _, err := probe.newDNSProvider(); err != nil {
				return fmt.Errorf("build dns solver: %w", err)
			}
		}
		if err := os.MkdirAll(cfg.CertDir, 0o755); err != nil {
			return fmt.Errorf("create cert dir: %w", err)
		}
	case "file":
		certPEM, err := os.ReadFile(cfg.CertFile)
		if err != nil {
			return fmt.Errorf("cert file: %w", err)
		}
		keyPEM, err := os.ReadFile(cfg.KeyFile)
		if err != nil {
			return fmt.Errorf("key file: %w", err)
		}
		if err := validateKeyPair(certPEM, keyPEM); err != nil {
			return fmt.Errorf("invalid certificate pair: %w", err)
		}
	case "content":
		hasCert := strings.TrimSpace(cfg.CertContent) != ""
		hasKey := strings.TrimSpace(cfg.KeyContent) != ""
		if !hasCert && !hasKey {
			return nil // empty content falls back to persisted material
		}
		if !hasCert || !hasKey {
			return fmt.Errorf("cert_mode 'content' requires both cert_content and key_content")
		}
		if err := validateKeyPair([]byte(cfg.CertContent), []byte(cfg.KeyContent)); err != nil {
			return fmt.Errorf("invalid certificate content: %w", err)
		}
	case "self", "none":
		// No external material to validate.
	default:
		return fmt.Errorf("unknown cert_mode: %q (supported: http, dns, self, file, content, none)", mode)
	}
	return nil
}

// acmeFingerprint produces a stable string capturing every config field that
// requires re-running ACME when changed.
func acmeFingerprint(cfg config.CertConfig) string {
	keys := make([]string, 0, len(cfg.DNSEnv))
	for k := range cfg.DNSEnv {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	b.WriteString(strings.ToLower(strings.TrimSpace(cfg.CertMode)))
	b.WriteByte('|')
	b.WriteString(strings.TrimSpace(cfg.Domain))
	b.WriteByte('|')
	b.WriteString(strings.TrimSpace(cfg.Email))
	b.WriteByte('|')
	b.WriteString(strings.TrimSpace(cfg.DNSProvider))
	b.WriteByte('|')
	b.WriteString(fmt.Sprintf("%d", cfg.HTTPPort))
	b.WriteByte('|')
	for _, k := range keys {
		b.WriteString(k)
		b.WriteByte('=')
		b.WriteString(cfg.DNSEnv[k])
		b.WriteByte(';')
	}
	sum := sha256.Sum256([]byte(b.String()))
	return hex.EncodeToString(sum[:])
}

// resolveModeFor mirrors (*Manager).resolveMode() for an arbitrary cfg, used
// by Reconfigure to decide tear-down without mutating manager state.
func resolveModeFor(cfg config.CertConfig) string {
	mode := strings.ToLower(strings.TrimSpace(cfg.CertMode))
	if mode != "" {
		return mode
	}
	if cfg.AutoTLS {
		return "http"
	}
	if cfg.CertContent != "" && cfg.KeyContent != "" {
		return "content"
	}
	if cfg.CertFile != "" && cfg.KeyFile != "" {
		return "file"
	}
	return "none"
}

// IsEmptyOverride reports whether cfg carries no override fields at all. An
// empty cert_config from the panel (e.g. `cert_config: {}`) means "no opinion"
// and must not be interpreted as an explicit request to clear loaded certs.
// Only an explicit cert_mode: "none" clears the certificate.
func IsEmptyOverride(cfg config.CertConfig) bool {
	return strings.TrimSpace(cfg.CertMode) == "" &&
		strings.TrimSpace(cfg.Domain) == "" &&
		strings.TrimSpace(cfg.CertFile) == "" &&
		strings.TrimSpace(cfg.KeyFile) == "" &&
		strings.TrimSpace(cfg.CertContent) == "" &&
		strings.TrimSpace(cfg.KeyContent) == "" &&
		strings.TrimSpace(cfg.DNSProvider) == ""
}

// resolveMode returns the effective cert mode, handling backward compat for auto_tls.
func (m *Manager) resolveMode() string {
	return resolveModeFor(m.cfg)
}

func (m *Manager) HasCert() bool {
	mat := m.mat.Load()
	return mat != nil && len(mat.certPEM) > 0 && len(mat.keyPEM) > 0
}
func (m *Manager) CertRenewed() bool { return m.renewed.Swap(false) }

// MarkRenewed flags the certificate as renewed so the next CertRenewed check
// triggers a kernel reload. Used by renewal sources outside the ACME event
// callback (and by tests exercising the reload path).
func (m *Manager) MarkRenewed() { m.renewed.Store(true) }

// TLSCert returns the current PEM material as a kernel.TLSCert.
func (m *Manager) TLSCert() kernel.TLSCert {
	mat := m.mat.Load()
	if mat == nil {
		return kernel.TLSCert{}
	}
	return kernel.TLSCert{CertPEM: mat.certPEM, KeyPEM: mat.keyPEM}
}

// pemEqual reports whether two TLSCert values carry identical PEM content.
func pemEqual(a, b kernel.TLSCert) bool {
	return string(a.CertPEM) == string(b.CertPEM) && string(a.KeyPEM) == string(b.KeyPEM)
}

// Start initializes the cert manager based on the resolved mode.
func (m *Manager) Start(ctx context.Context) error {
	m.mu.Lock()
	mode := m.resolveMode()
	if mode == "http" || mode == "dns" {
		if m.acmeStarted {
			m.mu.Unlock()
			return nil
		}
		run, err := m.prepareACME(ctx)
		if err != nil {
			m.mu.Unlock()
			return err
		}
		m.mu.Unlock()
		_, err = m.finishACME(ctx, run)
		return err
	}
	defer m.mu.Unlock()
	return m.startLocked(ctx)
}

// startLocked handles the non-ACME modes with m.mu already held. ACME modes
// are driven by Start/Reconfigure so ObtainCertSync can run outside the lock.
func (m *Manager) startLocked(ctx context.Context) error {
	mode := m.resolveMode()

	switch mode {
	case "none", "":
		// No TLS: drop any previously loaded material so kernels stop
		// seeing a stale cert after switching to none at runtime.
		m.mat.Store(nil)
		return nil
	case "file":
		return m.startFile()
	case "self":
		return m.startSelfSigned()
	case "content":
		return m.startContent()
	case "http", "dns":
		return fmt.Errorf("internal: ACME mode must be started via Start or Reconfigure")
	default:
		return fmt.Errorf("unknown cert_mode: %q (supported: http, dns, self, file, content, none)", mode)
	}
}

// Stop releases ACME background work: cancels the active obtain/manage
// context and stops certmagic's cache maintenance goroutines. It takes m.mu so
// a concurrent Reconfigure cannot race the teardown. Waiting for m.mu also
// serializes with an in-flight renewal callback; the generation bump then
// invalidates any callback or finishACME commit captured before Stop.
func (m *Manager) Stop() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.acmeGen++
	if m.acmeCancel != nil {
		m.acmeCancel()
		m.acmeCancel = nil
	}
	if m.acmeCache != nil {
		m.acmeCache.Stop()
		m.acmeCache = nil
	}
	m.magic = nil
	m.acmeStarted = false
	m.acmeFingerprint = ""
}

// ─── Mode: file ────────────────────────────────────────────────────────────

func (m *Manager) startFile() error {
	certPEM, err := os.ReadFile(m.cfg.CertFile)
	if err != nil {
		return fmt.Errorf("cert file: %w", err)
	}
	keyPEM, err := os.ReadFile(m.cfg.KeyFile)
	if err != nil {
		return fmt.Errorf("key file: %w", err)
	}
	if err := validateCertForDomain(certPEM, keyPEM, m.cfg.Domain, time.Now()); err != nil {
		return fmt.Errorf("invalid certificate pair: %w", err)
	}
	m.storePEM(certPEM, keyPEM)
	nlog.Core().Debug("TLS certificate loaded from files", "cert", m.cfg.CertFile, "key", m.cfg.KeyFile)
	return nil
}

// ─── Mode: self ────────────────────────────────────────────────────────────

// selfSignedFlag marks the persisted cert.pem/key.pem in cert_dir as generated
// by self mode. Without it, startSelfSigned must not reuse material left behind
// by ACME (dns/http), file or content mode.
const selfSignedFlag = "self-signed.flag"

func (m *Manager) selfSignedFlagExists() bool {
	if m.cfg.CertDir == "" {
		return false
	}
	_, err := os.Stat(filepath.Join(m.cfg.CertDir, selfSignedFlag))
	return err == nil
}

func (m *Manager) markSelfSigned() {
	if m.cfg.CertDir == "" {
		return
	}
	if err := os.WriteFile(filepath.Join(m.cfg.CertDir, selfSignedFlag), []byte("self\n"), 0o644); err != nil {
		nlog.Core().Warn("cert: failed to write self-signed marker", "error", err)
	}
}

// persistedCoversDomain reports whether the currently loaded certificate is
// valid for domain (SAN or CN).
func (m *Manager) persistedCoversDomain(domain string) bool {
	mat := m.mat.Load()
	if mat == nil || len(mat.certPEM) == 0 {
		return false
	}
	block, _ := pem.Decode(mat.certPEM)
	if block == nil {
		return false
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return false
	}
	if ip := net.ParseIP(domain); ip != nil {
		for _, candidate := range leaf.IPAddresses {
			if candidate.Equal(ip) {
				return true
			}
		}
		return false
	}
	for _, name := range leaf.DNSNames {
		if strings.EqualFold(name, domain) {
			return true
		}
	}
	return strings.EqualFold(leaf.Subject.CommonName, domain)
}

func (m *Manager) startSelfSigned() error {
	domain := m.cfg.Domain
	if domain == "" {
		domain = "localhost"
	}

	// Reuse persisted material only when it was generated by self mode and
	// actually covers the current domain; a certificate for an old domain must
	// not be served after the panel changes cert.domain.
	if m.selfSignedFlagExists() && m.loadPersistedPEM() && m.persistedCoversDomain(domain) {
		return nil
	}

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return fmt.Errorf("generate key: %w", err)
	}

	serialNumber, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return fmt.Errorf("generate serial: %w", err)
	}

	template := &x509.Certificate{
		SerialNumber: serialNumber,
		Subject:      pkix.Name{CommonName: domain},
		NotBefore:    time.Now().Add(-1 * time.Hour),
		NotAfter:     time.Now().Add(10 * 365 * 24 * time.Hour), // 10 years
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}

	// Add SANs
	if ip := net.ParseIP(domain); ip != nil {
		template.IPAddresses = []net.IP{ip}
	} else {
		template.DNSNames = []string{domain}
	}

	certDER, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return fmt.Errorf("create certificate: %w", err)
	}

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return fmt.Errorf("marshal key: %w", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	m.storePEM(certPEM, keyPEM)
	m.markSelfSigned()
	nlog.Core().Info("self-signed certificate generated (in-memory)", "domain", domain, "valid_years", 10)
	return nil
}

// ─── Mode: content ────────────────────────────────────────────────────────

// startContent stores panel-supplied PEM strings in memory for inline use.
func (m *Manager) startContent() error {
	hasCert := strings.TrimSpace(m.cfg.CertContent) != ""
	hasKey := strings.TrimSpace(m.cfg.KeyContent) != ""
	if !hasCert && !hasKey {
		// No fresh content from panel — try previously persisted material.
		if m.loadPersistedPEM() {
			return nil
		}
		return fmt.Errorf("cert_mode 'content' requires both cert_content and key_content")
	}
	// Only a completely empty content pair may fall back to disk. A half pair
	// is a malformed push and must not silently keep serving the old cert.
	if !hasCert || !hasKey {
		return fmt.Errorf("cert_mode 'content' requires both cert_content and key_content")
	}
	certPEM := []byte(m.cfg.CertContent)
	keyPEM := []byte(m.cfg.KeyContent)
	if err := validateCertForDomain(certPEM, keyPEM, m.cfg.Domain, time.Now()); err != nil {
		return fmt.Errorf("invalid certificate content: %w", err)
	}
	m.storePEM(certPEM, keyPEM)
	nlog.Core().Info("TLS certificate loaded from panel content (in-memory)")
	return nil
}

// ─── Mode: http / dns (ACME) ──────────────────────────────────────────────

// prepareACME builds the certmagic instance for one ACME run. Caller must
// hold m.mu; the blocking ObtainCertSync is deliberately left to finishACME.
func (m *Manager) prepareACME(ctx context.Context) (*acmeRun, error) {
	if m.acmeStarted {
		return nil, fmt.Errorf("acme already started")
	}

	mode := m.resolveMode()
	var dnsSolver *certmagic.DNS01Solver
	if mode == "dns" {
		solver, err := m.buildDNSSolver()
		if err != nil {
			return nil, fmt.Errorf("build dns solver: %w", err)
		}
		dnsSolver = solver
	}

	if m.cfg.Domain == "" {
		return nil, fmt.Errorf("cert.domain is required for ACME modes (http/dns)")
	}

	if err := os.MkdirAll(m.cfg.CertDir, 0o755); err != nil {
		return nil, fmt.Errorf("create cert dir: %w", err)
	}

	storage := &certmagic.FileStorage{Path: m.cfg.CertDir}
	domain := m.cfg.Domain
	certDir := m.cfg.CertDir
	fingerprint := acmeFingerprint(m.cfg)

	// Every start gets a fresh generation. The renewal callback captures it so
	// a late event from an old certmagic instance can be ignored.
	m.acmeGen++
	gen := m.acmeGen

	var magic *certmagic.Config
	cache := certmagic.NewCache(certmagic.CacheOptions{
		GetConfigForCert: func(_ certmagic.Certificate) (*certmagic.Config, error) {
			return magic, nil
		},
	})

	magic = certmagic.New(cache, certmagic.Config{
		Storage: storage,
		OnEvent: func(evtCtx context.Context, event string, data map[string]any) error {
			// Only react to renewals; initial load happens explicitly after ObtainCertSync.
			if event != "cert_obtained" {
				return nil
			}
			if renewed, _ := data["renewal"].(bool); !renewed {
				return nil
			}
			issuerKey, _ := data["issuer"].(string)
			if issuerKey == "" {
				return nil
			}
			m.handleRenewalEvent(evtCtx, storage, issuerKey, domain, certDir, gen)
			return nil
		},
	})

	issuer := certmagic.ACMEIssuer{
		CA:    certmagic.LetsEncryptProductionCA,
		Email: m.cfg.Email,
	}

	if dnsSolver != nil {
		// DNS-01 mode: no HTTP port needed, supports wildcards.
		issuer.DNS01Solver = dnsSolver
		issuer.DisableHTTPChallenge = true
		issuer.DisableTLSALPNChallenge = true
	} else {
		// HTTP-01 mode.
		httpPort := m.cfg.HTTPPort
		if httpPort == 0 {
			httpPort = 80
		}
		issuer.AltHTTPPort = httpPort
		issuer.DisableTLSALPNChallenge = true
	}

	magic.Issuers = []certmagic.Issuer{
		certmagic.NewACMEIssuer(magic, issuer),
	}

	acmeCtx, acmeCancel := context.WithCancel(ctx)
	run := &acmeRun{
		ctx:         acmeCtx,
		cancel:      acmeCancel,
		magic:       magic,
		storage:     storage,
		domain:      domain,
		certDir:     certDir,
		fingerprint: fingerprint,
		gen:         gen,
	}
	// Publish the in-flight instance immediately so a concurrent Reconfigure can
	// cancel this obtain via tearDownACME.
	m.magic = magic
	m.acmeCache = cache
	m.acmeCancel = acmeCancel
	m.acmeFingerprint = fingerprint
	m.acmeStarted = true
	return run, nil
}

// finishACME performs the blocking certificate obtain outside m.mu, then
// re-acquires the lock and commits the material only if this run is still the
// current generation/domain. A superseded run returns (false, nil) and must not
// overwrite the newer configuration's certificate.
func (m *Manager) finishACME(ctx context.Context, run *acmeRun) (bool, error) {
	if err := run.magic.ObtainCertSync(run.ctx, run.domain); err != nil {
		run.cancel()
		m.mu.Lock()
		if run.gen == m.acmeGen {
			m.tearDownACME(m.resolveMode())
		}
		m.mu.Unlock()
		return false, fmt.Errorf("obtain certificate: %w", err)
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	if run.gen != m.acmeGen || m.cfg.Domain != run.domain {
		run.cancel()
		return false, nil
	}

	issuerKey := run.magic.Issuers[0].IssuerKey()
	if err := m.loadPEMFromStorage(run.ctx, run.storage, issuerKey, run.domain, run.certDir); err != nil {
		run.cancel()
		m.tearDownACME(m.resolveMode())
		return false, fmt.Errorf("load cert from storage: %w", err)
	}

	if err := run.magic.ManageAsync(run.ctx, []string{run.domain}); err != nil {
		run.cancel()
		m.tearDownACME(m.resolveMode())
		return false, fmt.Errorf("start cert manager: %w", err)
	}

	m.acmeCancel = run.cancel
	m.acmeFingerprint = run.fingerprint
	m.acmeStarted = true
	return true, nil
}

// handleRenewalEvent validates a renewal against the live generation/domain
// while holding m.mu, so an old certmagic callback can never overwrite the
// certificate material of a newer configuration.
func (m *Manager) handleRenewalEvent(ctx context.Context, storage certmagic.Storage, issuerKey, domain, certDir string, gen uint64) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if gen != m.acmeGen || m.cfg.Domain != domain {
		nlog.Core().Debug("ignoring stale ACME renewal event",
			"event_gen", gen, "current_gen", m.acmeGen, "domain", domain)
		return
	}
	if err := m.loadPEMFromStorage(ctx, storage, issuerKey, domain, certDir); err != nil {
		nlog.Core().Error("failed to reload cert after renewal", "error", err)
		return
	}
	m.renewed.Store(true)
	nlog.Core().Info("TLS certificate reloaded after renewal", "domain", domain)
}

func validateKeyPair(certPEM, keyPEM []byte) error {
	if _, err := tls.X509KeyPair(certPEM, keyPEM); err != nil {
		return err
	}
	block, _ := pem.Decode(certPEM)
	if block == nil {
		return fmt.Errorf("certificate PEM contains no certificate block")
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return fmt.Errorf("parse leaf certificate: %w", err)
	}
	if time.Now().After(leaf.NotAfter) {
		return fmt.Errorf("certificate expired at %s", leaf.NotAfter.UTC().Format(time.RFC3339))
	}
	return nil
}

// validateCertForDomain additionally enforces that the leaf is valid at now
// and, when domain is set, that it is valid for that host. VerifyHostname
// applies the standard library's DNS/IP SAN matching rules.
func validateCertForDomain(certPEM, keyPEM []byte, domain string, now time.Time) error {
	if err := validateKeyPair(certPEM, keyPEM); err != nil {
		return err
	}
	block, _ := pem.Decode(certPEM)
	if block == nil {
		return fmt.Errorf("certificate PEM contains no certificate block")
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return fmt.Errorf("parse leaf certificate: %w", err)
	}
	if now.Before(leaf.NotBefore) {
		return fmt.Errorf("certificate not valid before %s", leaf.NotBefore.UTC().Format(time.RFC3339))
	}
	if domain != "" {
		if err := leaf.VerifyHostname(domain); err != nil {
			return fmt.Errorf("certificate does not cover domain %q: %w", domain, err)
		}
	}
	return nil
}

// ─── DNS Provider Factory ──────────────────────────────────────────────────

// buildDNSSolver builds a certmagic DNS01Solver from the configured provider.
func (m *Manager) buildDNSSolver() (*certmagic.DNS01Solver, error) {
	provider, err := m.newDNSProvider()
	if err != nil {
		return nil, err
	}
	return &certmagic.DNS01Solver{DNSManager: certmagic.DNSManager{DNSProvider: provider}}, nil
}

func (m *Manager) newDNSProvider() (certmagic.DNSProvider, error) {
	name := strings.TrimSpace(m.cfg.DNSProvider)
	if name == "" {
		return nil, fmt.Errorf("dns_provider is required for cert_mode=dns")
	}
	env := m.cfg.DNSEnv
	if env == nil {
		env = map[string]string{}
	}
	p, ok := dnsproviders.Get(name)
	if !ok {
		return nil, fmt.Errorf("unsupported dns_provider: %q (supported: %s)",
			name, strings.Join(dnsproviders.CanonicalNames(), ", "))
	}
	return p.Build(env)
}

// ─── Helpers ───────────────────────────────────────────────────────────────

// loadPEMFromStorage reads cert + key for domain from certmagic storage into
// the in-memory cache. Single entry point for both initial load and renewal
// refresh. certDir is passed explicitly (captured at ACME setup) so the
// renewal path never reads mutable manager state without m.mu.
func (m *Manager) loadPEMFromStorage(ctx context.Context, storage certmagic.Storage, issuerKey, domain, certDir string) error {
	if issuerKey == "" || domain == "" {
		return fmt.Errorf("loadPEMFromStorage: issuerKey and domain are required")
	}
	certKey := certmagic.StorageKeys.SiteCert(issuerKey, domain)
	keyKey := certmagic.StorageKeys.SitePrivateKey(issuerKey, domain)

	certPEM, err := storage.Load(ctx, certKey)
	if err != nil {
		return fmt.Errorf("load cert %q: %w", certKey, err)
	}
	keyPEM, err := storage.Load(ctx, keyKey)
	if err != nil {
		return fmt.Errorf("load key %q: %w", keyKey, err)
	}
	if err := validateKeyPair(certPEM, keyPEM); err != nil {
		return fmt.Errorf("invalid cert/key pair on disk: %w", err)
	}
	m.storePEMTo(certPEM, keyPEM, certDir)
	return nil
}
