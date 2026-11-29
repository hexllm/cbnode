package singbox

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/hexllm/cbnode/internal/nlog"
)

// remoteListFetchTimeout bounds a single HTTP fetch of a plain-text domain list.
const remoteListFetchTimeout = 15 * time.Second

// remoteListRetryInterval is how often a failed fetch is retried. A goroutine
// exits as soon as a fetch succeeds; it never polls permanently.
const remoteListRetryInterval = 3 * time.Minute

// parseDomainList parses a plain-text domain list into a deduplicated, ordered
// slice of domain_suffix entries. It splits on lines, strips \r and surrounding
// whitespace, skips blank lines and full-line "#" comments, removes trailing
// "# ..." comments, and strips a leading "*." or "." wildcard prefix.
func parseDomainList(content []byte) []string {
	seen := make(map[string]bool)
	var out []string
	for _, line := range strings.Split(string(content), "\n") {
		line = strings.TrimSpace(strings.ReplaceAll(line, "\r", ""))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if idx := strings.Index(line, "#"); idx >= 0 {
			line = strings.TrimSpace(line[:idx])
		}
		if line == "" {
			continue
		}
		line = strings.TrimPrefix(line, "*.")
		line = strings.TrimPrefix(line, ".")
		line = strings.ToLower(strings.TrimSpace(line))
		if line == "" || seen[line] {
			continue
		}
		seen[line] = true
		out = append(out, line)
	}
	return out
}

// domainListRuleSetJSON renders the standard sing-box source rule_set JSON
// (version 2). An empty domain slice still produces a valid empty rule-set so
// sing-box never fails to start on a missing/empty list.
func domainListRuleSetJSON(domains []string) []byte {
	// Use a struct (not a map) so the JSON key order is stable and an empty
	// list is encoded as [] rather than null. sing-box's NewHeadlessRule
	// rejects an empty rule object with "missing conditions", so the empty
	// placeholder must have no rule entries at all.
	rs := struct {
		Version int `json:"version"`
		Rules   []M `json:"rules"`
	}{
		Version: 2,
		Rules:   []M{},
	}
	if len(domains) > 0 {
		rs.Rules = []M{{"domain_suffix": domains}}
	}
	data, err := json.Marshal(rs)
	if err != nil {
		// Cannot happen for this fixed shape; fall back to a valid empty set.
		return []byte(`{"version":2,"rules":[]}`)
	}
	return data
}

// writeRuleSetAtomic writes data to path via a temp file + os.Rename so sing-box's
// LocalRuleSet fswatch observes a single atomic replacement (no partial reads).
func writeRuleSetAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("mkdir rulesets: %w", err)
	}
	tmp, err := os.CreateTemp(dir, ".ruleset-*")
	if err != nil {
		return fmt.Errorf("create temp ruleset: %w", err)
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName) // no-op once renamed
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return fmt.Errorf("write temp ruleset: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp ruleset: %w", err)
	}
	if err := os.Chmod(tmpName, 0o644); err != nil {
		return fmt.Errorf("chmod temp ruleset: %w", err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("rename ruleset: %w", err)
	}
	return nil
}

// RemoteListManager fetches remote plain-text domain lists, caches them as local
// source rule_set files under <dir>/rulesets and retries failed fetches every
// remoteListRetryInterval until they succeed. It is safe for concurrent
// Sync/Close calls and never blocks kernel startup: a missing list is immediately
// replaced with a valid empty placeholder, and an existing cache is kept on error.
type RemoteListManager struct {
	dir           string
	client        *http.Client
	retryInterval time.Duration

	// allowInsecureHTTP is test-only. Production always requires HTTPS and
	// the default client's SSRF-safe dialer; tests using httptest may inject
	// a plain client and set this to true for http://127.0.0.1.
	allowInsecureHTTP bool

	mu     sync.Mutex
	ctx    context.Context
	cancel context.CancelFunc
	active map[string]context.CancelFunc // url -> retry goroutine cancel
	// completed marks URLs whose cache was written successfully. A later Sync
	// restarts the fetch when the cache file has disappeared (e.g. the
	// rulesets directory was cleaned out).
	completed map[string]bool
	closed    bool
}

// NewRemoteListManager creates a manager caching files under dir/rulesets.
// retryInterval <= 0 uses the production default (3 minutes); tests may inject
// a short interval.
func NewRemoteListManager(dir string, retryInterval time.Duration) *RemoteListManager {
	if retryInterval <= 0 {
		retryInterval = remoteListRetryInterval
	}
	ctx, cancel := context.WithCancel(context.Background())
	return &RemoteListManager{
		dir:           dir,
		client:        newSecureRemoteListClient(),
		retryInterval: retryInterval,
		ctx:           ctx,
		cancel:        cancel,
		active:        make(map[string]context.CancelFunc),
		completed:     make(map[string]bool),
	}
}

// newSecureRemoteListClient builds the production HTTP client. Redirects are
// rejected outright and every dial resolves the host first, rejects any
// non-public address, then connects to the validated IP directly so a second
// DNS answer cannot smuggle in a private target (DNS rebinding).
func newSecureRemoteListClient() *http.Client {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	// Never let an environment proxy bypass the SSRF dial check.
	transport.Proxy = nil
	transport.DialContext = safeRemoteListDialContext
	return &http.Client{
		Timeout:   remoteListFetchTimeout,
		Transport: transport,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return fmt.Errorf("remote list: redirects are not allowed")
		},
	}
}

// validateRemoteListURL enforces the production HTTPS-only policy. Tests may
// opt into plain HTTP for httptest servers only.
func validateRemoteListURL(rawURL string, allowHTTP bool) error {
	u, err := url.Parse(rawURL)
	if err != nil {
		return fmt.Errorf("remote list: invalid URL: %w", err)
	}
	if u.Host == "" {
		return fmt.Errorf("remote list: URL has no host")
	}
	if u.User != nil {
		return fmt.Errorf("remote list: URL userinfo is not allowed")
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "https" && !(allowHTTP && scheme == "http") {
		return fmt.Errorf("remote list: URL scheme %q is not allowed (https required)", scheme)
	}
	// Fail fast for a literal non-public host; DNS names are checked by the
	// safe dialer after resolution.
	if !allowHTTP {
		if addr, err := netip.ParseAddr(u.Hostname()); err == nil && isBlockedRemoteAddr(addr) {
			return fmt.Errorf("remote list: URL host %s is not a public address", addr)
		}
	}
	return nil
}

// blockedRemoteV4/V6 are reserved, private or otherwise non-public ranges that
// a remote plain-text list must never be fetched from. Loopback, RFC1918,
// link-local, ULA, unspecified and multicast are also covered by the netip
// predicate helpers in isBlockedRemoteAddr.
var (
	blockedRemoteV4 = []netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/8"),
		netip.MustParsePrefix("100.64.0.0/10"), // CGNAT
		netip.MustParsePrefix("192.0.0.0/24"),
		netip.MustParsePrefix("192.0.2.0/24"),
		netip.MustParsePrefix("192.88.99.0/24"),
		netip.MustParsePrefix("198.18.0.0/15"),
		netip.MustParsePrefix("198.51.100.0/24"),
		netip.MustParsePrefix("203.0.113.0/24"),
		netip.MustParsePrefix("240.0.0.0/4"),        // reserved
		netip.MustParsePrefix("255.255.255.255/32"), // limited broadcast
	}
	blockedRemoteV6 = []netip.Prefix{
		netip.MustParsePrefix("64:ff9b::/96"),  // NAT64
		netip.MustParsePrefix("2001:db8::/32"), // documentation
	}
)

// isBlockedRemoteAddr reports whether addr is not a safe public destination.
func isBlockedRemoteAddr(addr netip.Addr) bool {
	if !addr.IsValid() {
		return true
	}
	// Reject IPv4-mapped IPv6 (::ffff:0:0/96) outright instead of unwrapping
	// it, per the SSRF policy.
	if addr.Is4In6() {
		return true
	}
	if addr.IsLoopback() || addr.IsPrivate() || addr.IsUnspecified() ||
		addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() ||
		addr.IsMulticast() || addr.IsInterfaceLocalMulticast() {
		return true
	}
	prefixes := blockedRemoteV6
	if addr.Is4() {
		prefixes = blockedRemoteV4
	}
	for _, p := range prefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

// resolveRemoteListIPs resolves host to validated candidate addresses. Literal
// IP hosts are parsed directly so an IPv4-mapped literal is not normalised away
// by the net package.
func resolveRemoteListIPs(ctx context.Context, host string) ([]netip.Addr, error) {
	if addr, err := netip.ParseAddr(host); err == nil {
		return []netip.Addr{addr}, nil
	}
	ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, err
	}
	out := make([]netip.Addr, 0, len(ips))
	for _, ip := range ips {
		addr, ok := netip.AddrFromSlice(ip.IP)
		if !ok {
			continue
		}
		out = append(out, addr)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no addresses")
	}
	return out, nil
}

// safeRemoteListDialContext is the default Transport.DialContext. It validates
// every resolved address before dialing and then dials the validated IP (not
// the hostname) so a rebinding DNS server cannot swap in a private address.
func safeRemoteListDialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, fmt.Errorf("remote list: invalid dial address: %w", err)
	}
	ips, err := resolveRemoteListIPs(ctx, host)
	if err != nil {
		return nil, fmt.Errorf("remote list: resolve %q: %w", host, err)
	}
	for _, ip := range ips {
		if isBlockedRemoteAddr(ip) {
			return nil, fmt.Errorf("remote list: refusing to dial non-public address %s", ip)
		}
	}

	dialer := &net.Dialer{Timeout: remoteListFetchTimeout}
	var lastErr error
	for _, ip := range ips {
		conn, derr := dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
		if derr == nil {
			return conn, nil
		}
		lastErr = derr
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("no addresses")
	}
	return nil, lastErr
}

// Path returns the cache file path for a URL: <dir>/rulesets/<hash>.json.
// It must stay identical to dnsUnlockCollector.remoteListPath so the file the
// manager writes is exactly the one sing-box's rule_set.path loads.
func (m *RemoteListManager) Path(url string) string {
	sum := sha256.Sum256([]byte(url))
	return filepath.Join(m.dir, "rulesets", hex.EncodeToString(sum[:])[:16]+".json")
}

// Sync reconciles the managed URL set with urls: it cancels retry goroutines for
// removed URLs, ensures a placeholder exists for every new URL (so the kernel can
// start immediately) and launches a fetch goroutine for each URL not already running.
func (m *RemoteListManager) Sync(urls []string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return
	}

	// Deduplicate and cap the managed URL set. The collector applies the same
	// cap at config time; this guards direct Sync callers and bounds goroutines.
	want := make(map[string]bool, len(urls))
	unique := make([]string, 0, len(urls))
	skipped := 0
	for _, u := range urls {
		u = strings.TrimSpace(u)
		if u == "" || want[u] {
			continue
		}
		if len(unique) >= maxRemoteListURLs {
			skipped++
			continue
		}
		want[u] = true
		unique = append(unique, u)
	}
	if skipped > 0 {
		nlog.Core().Warn("remote list: too many URLs for one node, ignoring extra lists",
			"skipped", skipped, "limit", maxRemoteListURLs)
	}

	// Cancel goroutines and drop completion markers for URLs no longer referenced.
	for u, cancel := range m.active {
		if !want[u] {
			cancel()
			delete(m.active, u)
		}
	}
	for u := range m.completed {
		if !want[u] {
			delete(m.completed, u)
		}
	}
	for _, u := range unique {
		path := m.Path(u)
		if _, running := m.active[u]; running {
			continue
		}
		if m.completed[u] {
			// The cache was written successfully before. Keep it unless the
			// file disappeared on disk, in which case fetch it again.
			if _, err := os.Stat(path); err == nil {
				continue
			}
			delete(m.completed, u)
		}
		// Never block startup: ensure a valid file exists before the kernel loads it.
		if _, err := os.Stat(path); os.IsNotExist(err) {
			if err := writeRuleSetAtomic(path, domainListRuleSetJSON(nil)); err != nil {
				nlog.Core().Warn("remote list: write placeholder failed", "url", u, "error", err)
			}
		}
		ctx, cancel := context.WithCancel(m.ctx)
		m.active[u] = cancel
		go m.fetchLoop(ctx, u, path)
	}
}

// fetchLoop fetches url immediately and retries every retryInterval until both
// the fetch and the cache write succeed, or ctx is cancelled. On success it
// writes the cache and returns (no permanent polling). A successful fetch whose
// write fails keeps retrying instead of silently leaving a stale/missing cache.
// On failure it keeps an existing cache or writes an empty placeholder so
// sing-box always has a valid rule_set to load.
func (m *RemoteListManager) fetchLoop(ctx context.Context, url, path string) {
	// On success the goroutine clears its active entry and records completion;
	// on failure it retries until ctx is cancelled. Sync uses the completion
	// marker to avoid re-fetching a valid cache while still re-fetching when
	// the cache file is deleted on disk.
	for {
		data, err := m.fetch(ctx, url)
		if err == nil {
			domains := parseDomainList(data)
			if werr := writeRuleSetAtomic(path, domainListRuleSetJSON(domains)); werr != nil {
				nlog.Core().Warn("remote list: write cache failed, will retry", "url", url, "error", werr, "retry_interval", m.retryInterval.String())
			} else {
				nlog.Core().Info("remote list: fetched", "url", url, "domains", len(domains))
				// Mark completion so Sync can keep the cache without
				// re-fetching, while still detecting a deleted cache file.
				m.mu.Lock()
				delete(m.active, url)
				if !m.closed {
					m.completed[url] = true
				}
				m.mu.Unlock()
				return
			}
		} else {
			if ctx.Err() != nil {
				return
			}
			nlog.Core().Warn("remote list: fetch failed, will retry", "url", url, "error", err, "retry_interval", m.retryInterval.String())
			// Keep existing cache; only write a placeholder when no cache exists yet.
			if _, statErr := os.Stat(path); os.IsNotExist(statErr) {
				if werr := writeRuleSetAtomic(path, domainListRuleSetJSON(nil)); werr != nil {
					nlog.Core().Warn("remote list: write placeholder failed", "url", url, "error", werr)
				}
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(m.retryInterval):
		}
	}
}

func (m *RemoteListManager) fetch(ctx context.Context, url string) ([]byte, error) {
	if err := validateRemoteListURL(url, m.allowInsecureHTTP); err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := m.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 16<<20))
}

// Close cancels every retry goroutine and prevents further Sync calls. It is
// invoked from SingBox.Stop()/reload so no goroutine outlives the kernel.
func (m *RemoteListManager) Close() {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return
	}
	m.closed = true
	m.cancel()
	for u, cancel := range m.active {
		cancel()
		delete(m.active, u)
	}
	for u := range m.completed {
		delete(m.completed, u)
	}
}
