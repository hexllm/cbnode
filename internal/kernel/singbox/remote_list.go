package singbox

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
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
	rule := M{}
	if len(domains) > 0 {
		rule["domain_suffix"] = domains
	}
	rs := M{
		"version": 2,
		"rules":   []M{rule},
	}
	data, err := json.Marshal(rs)
	if err != nil {
		// Cannot happen for this fixed shape; fall back to a valid empty set.
		return []byte(`{"version":2,"rules":[{}]}`)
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

	mu     sync.Mutex
	ctx    context.Context
	cancel context.CancelFunc
	active map[string]context.CancelFunc // url -> retry goroutine cancel
	closed bool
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
		client:        &http.Client{Timeout: remoteListFetchTimeout},
		retryInterval: retryInterval,
		ctx:           ctx,
		cancel:        cancel,
		active:        make(map[string]context.CancelFunc),
	}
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

	want := make(map[string]bool, len(urls))
	for _, u := range urls {
		want[u] = true
	}
	// Cancel goroutines for URLs no longer referenced.
	for u, cancel := range m.active {
		if !want[u] {
			cancel()
			delete(m.active, u)
		}
	}
	for _, u := range urls {
		path := m.Path(u)
		// Never block startup: ensure a valid file exists before the kernel loads it.
		if _, err := os.Stat(path); os.IsNotExist(err) {
			if err := writeRuleSetAtomic(path, domainListRuleSetJSON(nil)); err != nil {
				nlog.Core().Warn("remote list: write placeholder failed", "url", u, "error", err)
			}
		}
		if _, running := m.active[u]; running {
			continue
		}
		ctx, cancel := context.WithCancel(m.ctx)
		m.active[u] = cancel
		go m.fetchLoop(ctx, u, path)
	}
}

// fetchLoop fetches url immediately and, on failure, retries every retryInterval
// until success or ctx cancellation. On success it writes the cache and returns
// (no permanent polling). On failure it keeps an existing cache or writes an empty
// placeholder so sing-box always has a valid rule_set to load.
func (m *RemoteListManager) fetchLoop(ctx context.Context, url, path string) {
	// The active map is owned by Sync/Close; a completed goroutine leaves its
	// entry in place so an unchanged URL set is not re-fetched on every reload.
	for {
		data, err := m.fetch(ctx, url)
		if err == nil {
			domains := parseDomainList(data)
			if werr := writeRuleSetAtomic(path, domainListRuleSetJSON(domains)); werr != nil {
				nlog.Core().Warn("remote list: write cache failed", "url", url, "error", werr)
			} else {
				nlog.Core().Info("remote list: fetched", "url", url, "domains", len(domains))
			}
			return
		}
		nlog.Core().Warn("remote list: fetch failed, will retry", "url", url, "error", err, "retry_interval", m.retryInterval.String())
		// Keep existing cache; only write a placeholder when no cache exists yet.
		if _, statErr := os.Stat(path); os.IsNotExist(statErr) {
			if werr := writeRuleSetAtomic(path, domainListRuleSetJSON(nil)); werr != nil {
				nlog.Core().Warn("remote list: write placeholder failed", "url", url, "error", werr)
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
}
