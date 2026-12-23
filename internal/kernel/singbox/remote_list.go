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

// maxRemoteListBytes is the maximum accepted size of a single remote list.
// Reads one extra byte so larger responses are rejected instead of silently
// truncated and cached as if complete.
const maxRemoteListBytes = 16 << 20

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

// writeRuleSetTemp writes data to a temp file in path's directory and returns
// its name. The caller owns the returned file and must either rename it into
// place or remove it.
func writeRuleSetTemp(path string, data []byte) (string, error) {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", fmt.Errorf("mkdir rulesets: %w", err)
	}
	tmp, err := os.CreateTemp(dir, ".ruleset-*")
	if err != nil {
		return "", fmt.Errorf("create temp ruleset: %w", err)
	}
	tmpName := tmp.Name()
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		os.Remove(tmpName)
		return "", fmt.Errorf("write temp ruleset: %w", err)
	}
	if err := tmp.Close(); err != nil {
		os.Remove(tmpName)
		return "", fmt.Errorf("close temp ruleset: %w", err)
	}
	if err := os.Chmod(tmpName, 0o644); err != nil {
		os.Remove(tmpName)
		return "", fmt.Errorf("chmod temp ruleset: %w", err)
	}
	return tmpName, nil
}

// commitRuleSetTemp atomically publishes a temp rule_set over path.
func commitRuleSetTemp(tmpName, path string) error {
	if err := os.Rename(tmpName, path); err != nil {
		os.Remove(tmpName)
		return fmt.Errorf("rename ruleset: %w", err)
	}
	return nil
}

// writeRuleSetAtomic writes data to path via a temp file + os.Rename so sing-box's
// LocalRuleSet fswatch observes a single atomic replacement (no partial reads).
func writeRuleSetAtomic(path string, data []byte) error {
	tmpName, err := writeRuleSetTemp(path, data)
	if err != nil {
		return err
	}
	return commitRuleSetTemp(tmpName, path)
}

// listTask identifies one fetch/retry goroutine. Sync compares the task stored
// in the active slot by identity, so a cancelled goroutine that completes late
// can never commit its result over a newer task for the same URL.
type listTask struct {
	cancel context.CancelFunc
	id     uint64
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
	active map[string]*listTask // url -> current fetch/retry task
	nextID uint64               // monotonically increasing task identity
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
		active:        make(map[string]*listTask),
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

// normalizeResolvedAddr converts an IPv4-mapped IPv6 address produced from a
// resolver result back to its plain 4-byte IPv4 form. Go's pure-Go hosts/DNS
// resolver can return an ordinary IPv4 address as a 16-byte IPv4-mapped value,
// which isBlockedRemoteAddr intentionally rejects when it is explicit. Literal
// hosts do not go through this helper, so an explicitly mapped literal keeps
// its original form and stays blocked.
func normalizeResolvedAddr(addr netip.Addr) netip.Addr {
	if addr.Is4In6() {
		return addr.Unmap()
	}
	return addr
}

// resolveRemoteListIPs resolves host to validated candidate addresses. Literal
// IP hosts are parsed directly so an IPv4-mapped literal is not normalised away
// by the net package. Resolver results are normalized so a hosts/DNS answer for
// a plain IPv4 address is not mistaken for an explicitly mapped address.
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
		out = append(out, normalizeResolvedAddr(addr))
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

// normalizeRemoteListURLs trims, deduplicates and caps urls. The collector
// applies the same cap at config time; this guards direct callers and bounds
// goroutines. It returns the wanted set, the ordered unique URLs and the number
// of URLs dropped by the cap.
func normalizeRemoteListURLs(urls []string) (map[string]bool, []string, int) {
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
	return want, unique, skipped
}

// ensurePlaceholdersLocked writes an empty valid rule_set for every URL whose
// cache file is missing. A placeholder is not a successful download, so it
// also clears any stale completion marker for that URL; the next Sync then
// fetches the list again instead of treating the empty file as final.
// Caller must hold m.mu.
func (m *RemoteListManager) ensurePlaceholdersLocked(unique []string) {
	for _, u := range unique {
		path := m.Path(u)
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			continue
		}
		delete(m.completed, u)
		if werr := writeRuleSetAtomic(path, domainListRuleSetJSON(nil)); werr != nil {
			nlog.Core().Warn("remote list: write placeholder failed", "url", u, "error", werr)
		}
	}
}

// EnsurePlaceholders writes a valid empty rule_set for every requested URL that
// has no cache file yet. It never cancels or starts a download and never changes
// the managed task set; callers use it before a kernel starts so every local
// rule_set path is loadable even while the real list is still being fetched.
func (m *RemoteListManager) EnsurePlaceholders(urls []string) {
	_, unique, _ := normalizeRemoteListURLs(urls)
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return
	}
	m.ensurePlaceholdersLocked(unique)
}

// Sync reconciles the managed URL set with urls: it cancels tasks for removed
// URLs, keeps the task identity of URLs that are still wanted, ensures a
// placeholder exists for every new URL (so the kernel can start immediately)
// and launches a fetch goroutine for each URL not already running.
func (m *RemoteListManager) Sync(urls []string) {
	want, unique, skipped := normalizeRemoteListURLs(urls)
	if skipped > 0 {
		nlog.Core().Warn("remote list: too many URLs for one node, ignoring extra lists",
			"skipped", skipped, "limit", maxRemoteListURLs)
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return
	}

	// Cancel tasks and drop completion markers for URLs no longer referenced.
	for u, task := range m.active {
		if !want[u] {
			task.cancel()
			delete(m.active, u)
		}
	}
	for u := range m.completed {
		if !want[u] {
			delete(m.completed, u)
		}
	}

	m.ensurePlaceholdersLocked(unique)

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
		ctx, cancel := context.WithCancel(m.ctx)
		m.nextID++
		task := &listTask{id: m.nextID, cancel: cancel}
		m.active[u] = task
		go m.fetchLoop(ctx, u, path, task)
	}
}

// taskActive reports whether task still owns the active slot for url.
func (m *RemoteListManager) taskActive(url string, task *listTask) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.active[url] == task
}

// writeRuleSetForTask writes data to url's cache via a temp file + rename, but
// only after confirming under m.mu that task still owns the active slot. The
// identity check and rename are performed while holding the lock, so a stale
// task can neither publish a result over a newer task nor clear its active
// slot. When complete is true a successful commit records completion and
// removes the task from the active set.
func (m *RemoteListManager) writeRuleSetForTask(url, path string, task *listTask, data []byte, complete bool) (bool, error) {
	tmpName, err := writeRuleSetTemp(path, data)
	if err != nil {
		return false, err
	}
	defer os.Remove(tmpName) // no-op once renamed

	m.mu.Lock()
	defer m.mu.Unlock()
	if m.active[url] != task {
		return false, nil
	}
	if err := commitRuleSetTemp(tmpName, path); err != nil {
		return false, err
	}
	if complete {
		delete(m.active, url)
		if !m.closed {
			m.completed[url] = true
		}
	}
	return true, nil
}

// fetchLoop fetches url immediately and retries every retryInterval until both
// the fetch and the cache write succeed, or ctx is cancelled. On success it
// writes the cache and returns (no permanent polling). A successful fetch whose
// write fails keeps retrying instead of silently leaving a stale/missing cache.
// On failure it keeps an existing cache or writes an empty placeholder so
// sing-box always has a valid rule_set to load. Results from a task that no
// longer owns the active slot are discarded without touching the filesystem.
func (m *RemoteListManager) fetchLoop(ctx context.Context, url, path string, task *listTask) {
	// On success the goroutine clears its active entry and records completion;
	// on failure it retries until ctx is cancelled. Sync uses the completion
	// marker to avoid re-fetching a valid cache while still re-fetching when
	// the cache file is deleted on disk.
	for {
		data, err := m.fetch(ctx, url)
		if err == nil {
			// A cancelled/replaced task must not write its late result.
			if !m.taskActive(url, task) {
				return
			}
			domains := parseDomainList(data)
			committed, werr := m.writeRuleSetForTask(url, path, task, domainListRuleSetJSON(domains), true)
			if werr != nil {
				nlog.Core().Warn("remote list: write cache failed, will retry", "url", url, "error", werr, "retry_interval", m.retryInterval.String())
			} else if !committed {
				return
			} else {
				nlog.Core().Info("remote list: fetched", "url", url, "domains", len(domains))
				return
			}
		} else {
			if ctx.Err() != nil {
				return
			}
			if !m.taskActive(url, task) {
				return
			}
			nlog.Core().Warn("remote list: fetch failed, will retry", "url", url, "error", err, "retry_interval", m.retryInterval.String())
			// Keep existing cache; only write a placeholder when no cache exists yet.
			if _, statErr := os.Stat(path); os.IsNotExist(statErr) {
				committed, werr := m.writeRuleSetForTask(url, path, task, domainListRuleSetJSON(nil), false)
				if werr != nil {
					nlog.Core().Warn("remote list: write placeholder failed", "url", url, "error", werr)
				} else if !committed {
					return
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
	if resp.ContentLength > maxRemoteListBytes {
		return nil, fmt.Errorf("remote list exceeds %d bytes", maxRemoteListBytes)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxRemoteListBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxRemoteListBytes {
		return nil, fmt.Errorf("remote list exceeds %d bytes", maxRemoteListBytes)
	}
	return data, nil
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
	for u, task := range m.active {
		task.cancel()
		delete(m.active, u)
	}
	for u := range m.completed {
		delete(m.completed, u)
	}
}
