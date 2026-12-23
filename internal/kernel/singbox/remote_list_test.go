package singbox

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/option"
)

func TestParseDomainList(t *testing.T) {
	input := "# full line comment\r\n" +
		"\r\n" +
		"example.com\r\n" +
		"*.netflix.com\n" +
		".hulu.com\n" +
		"  spaced.com  \n" +
		"example.com\n" + // duplicate
		"trailing.com # inline comment\n" +
		"#another comment\n" +
		"UPPER.COM\n"
	got := parseDomainList([]byte(input))
	want := []string{"example.com", "netflix.com", "hulu.com", "spaced.com", "trailing.com", "upper.com"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("parseDomainList = %v, want %v", got, want)
	}
}

func TestParseDomainListEmpty(t *testing.T) {
	for _, in := range []string{"", "\n\n", "# only comments\n# more\n"} {
		if got := parseDomainList([]byte(in)); len(got) != 0 {
			t.Fatalf("parseDomainList(%q) = %v, want empty", in, got)
		}
	}
}

// ruleSetFile is a minimal decode of the source rule_set JSON for assertions.
type ruleSetFile struct {
	Version int `json:"version"`
	Rules   []struct {
		DomainSuffix []string `json:"domain_suffix"`
	} `json:"rules"`
}

func decodeRuleSetFile(t *testing.T, data []byte) ruleSetFile {
	t.Helper()
	var rs ruleSetFile
	if err := json.Unmarshal(data, &rs); err != nil {
		t.Fatalf("invalid rule_set JSON: %v (%s)", err, data)
	}
	return rs
}

func TestDomainListRuleSetJSON(t *testing.T) {
	// Non-empty: version 2 + domain_suffix, accepted by sing-box PlainRuleSetCompat.
	data := domainListRuleSetJSON([]string{"a.com", "b.com"})
	var compat option.PlainRuleSetCompat
	if err := json.Unmarshal(data, &compat); err != nil {
		t.Fatalf("sing-box rejected rule_set: %v", err)
	}
	if compat.Version != 2 {
		t.Fatalf("version = %d, want 2", compat.Version)
	}
	rs := decodeRuleSetFile(t, data)
	if len(rs.Rules) != 1 || !reflect.DeepEqual(rs.Rules[0].DomainSuffix, []string{"a.com", "b.com"}) {
		t.Fatalf("unexpected rules: %+v", rs.Rules)
	}

	// Empty: still a valid version-2 rule-set placeholder, but with an empty
	// rules array (an empty {} rule is rejected by NewHeadlessRule).
	empty := domainListRuleSetJSON(nil)
	if string(empty) != `{"version":2,"rules":[]}` {
		t.Fatalf("empty rule_set = %s, want {\"version\":2,\"rules\":[]}", empty)
	}
	var emptyCompat option.PlainRuleSetCompat
	if err := json.Unmarshal(empty, &emptyCompat); err != nil {
		t.Fatalf("sing-box rejected empty rule_set: %v (%s)", err, empty)
	}
	if emptyCompat.Version != 2 {
		t.Fatalf("empty version = %d, want 2", emptyCompat.Version)
	}
	if rs := decodeRuleSetFile(t, empty); len(rs.Rules) != 0 {
		t.Fatalf("empty placeholder must have no rules, got %+v", rs.Rules)
	}
}

// newTestRemoteListManager returns a manager configured for httptest servers:
// plain HTTP is allowed and the SSRF-safe production dialer is replaced with a
// normal client so 127.0.0.1 is reachable. Production defaults are covered by
// TestRemoteListDefaultClientPolicy.
func newTestRemoteListManager(dir string, retry time.Duration) *RemoteListManager {
	m := NewRemoteListManager(dir, retry)
	m.allowInsecureHTTP = true
	m.client = &http.Client{Timeout: remoteListFetchTimeout}
	return m
}

func TestValidateRemoteListURL(t *testing.T) {
	for _, tc := range []struct {
		name    string
		url     string
		allow   bool
		wantErr bool
	}{
		{"https production", "https://lists.example.com/a.txt", false, false},
		{"https private literal rejected", "https://127.0.0.1/a.txt", false, true},
		{"https metadata literal rejected", "https://169.254.169.254/a.txt", false, true},
		{"http production rejected", "http://lists.example.com/a.txt", false, true},
		{"http test allowed", "http://127.0.0.1:1/a.txt", true, false},
		{"ftp rejected", "ftp://lists.example.com/a.txt", true, true},
		{"missing host", "https:///a.txt", false, true},
		{"userinfo rejected", "https://user:pass@lists.example.com/a.txt", false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := validateRemoteListURL(tc.url, tc.allow)
			if (err != nil) != tc.wantErr {
				t.Fatalf("validateRemoteListURL(%q, allow=%v) = %v, wantErr=%v", tc.url, tc.allow, err, tc.wantErr)
			}
		})
	}
}

func TestIsBlockedRemoteAddr(t *testing.T) {
	blocked := []string{
		"127.0.0.1",
		"127.1.2.3",
		"10.0.0.1",
		"172.16.0.1",
		"192.168.1.1",
		"169.254.169.254", // cloud metadata
		"0.0.0.0",
		"0.1.2.3",
		"100.64.0.1", // CGNAT
		"240.0.0.1",  // reserved
		"255.255.255.255",
		"::",
		"::1",
		"fc00::1", // ULA
		"fd12::1",
		"fe80::1",          // link-local
		"::ffff:127.0.0.1", // IPv4-mapped
		"::ffff:8.8.8.8",
		"64:ff9b::7f00:1", // NAT64
		"2001:db8::1",
	}
	for _, raw := range blocked {
		addr := netip.MustParseAddr(raw)
		if !isBlockedRemoteAddr(addr) {
			t.Errorf("isBlockedRemoteAddr(%s) = false, want blocked", raw)
		}
	}

	allowed := []string{"8.8.8.8", "1.1.1.1", "2606:4700:4700::1111", "2001:4860:4860::8888"}
	for _, raw := range allowed {
		addr := netip.MustParseAddr(raw)
		if isBlockedRemoteAddr(addr) {
			t.Errorf("isBlockedRemoteAddr(%s) = true, want allowed", raw)
		}
	}
}

func TestNormalizeResolvedAddr(t *testing.T) {
	for _, tc := range []struct {
		name string
		in   netip.Addr
		want netip.Addr
	}{
		{"mapped ipv4", netip.MustParseAddr("::ffff:1.2.3.4"), netip.MustParseAddr("1.2.3.4")},
		{"plain ipv4", netip.MustParseAddr("1.2.3.4"), netip.MustParseAddr("1.2.3.4")},
		{"ipv6", netip.MustParseAddr("2001:db8::1"), netip.MustParseAddr("2001:db8::1")},
		{"zero value", netip.Addr{}, netip.Addr{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := normalizeResolvedAddr(tc.in)
			if got != tc.want {
				t.Fatalf("normalizeResolvedAddr(%s) = %s, want %s", tc.in, got, tc.want)
			}
		})
	}

	// The mapped form must specifically come back as a 4-byte IPv4 so the
	// public-address check treats it like a normal resolver answer.
	got := normalizeResolvedAddr(netip.MustParseAddr("::ffff:1.2.3.4"))
	if !got.Is4() || got.Is4In6() {
		t.Fatalf("normalized mapped address = %s, want plain IPv4", got)
	}
}

// NODE-037: explicitly mapped addresses remain blocked; only resolver results
// are normalized before the policy check.
func TestIsBlockedRemoteAddrKeepsRejectingExplicitMapped(t *testing.T) {
	mapped := netip.MustParseAddr("::ffff:1.2.3.4")
	if !mapped.Is4In6() {
		t.Fatalf("test precondition: %s is not IPv4-mapped", mapped)
	}
	if !isBlockedRemoteAddr(mapped) {
		t.Fatalf("isBlockedRemoteAddr(%s) = false, want blocked", mapped)
	}

	normalized := normalizeResolvedAddr(mapped)
	if !normalized.Is4() || normalized.Is4In6() {
		t.Fatalf("normalizeResolvedAddr(%s) = %s, want plain IPv4", mapped, normalized)
	}
	if isBlockedRemoteAddr(normalized) {
		t.Fatalf("isBlockedRemoteAddr(%s) = true, want allowed", normalized)
	}
}

// NODE-037: the literal IP branch bypasses normalization so an explicitly
// mapped literal is still handed to the SSRF policy unchanged.
func TestResolveRemoteListIPsLiteralMappedStillRejected(t *testing.T) {
	ips, err := resolveRemoteListIPs(context.Background(), "::ffff:1.2.3.4")
	if err != nil {
		t.Fatalf("resolveRemoteListIPs: %v", err)
	}
	if len(ips) != 1 {
		t.Fatalf("resolveRemoteListIPs returned %d addresses, want 1", len(ips))
	}
	if !ips[0].Is4In6() {
		t.Fatalf("literal mapped address was normalized to %s, want Is4In6", ips[0])
	}
	if !isBlockedRemoteAddr(ips[0]) {
		t.Fatalf("isBlockedRemoteAddr(%s) = false, want blocked", ips[0])
	}
}

// TestRemoteListDefaultClientPolicy verifies production defaults: plain HTTP is
// rejected before any request and the safe dialer refuses loopback/private/
// metadata literals without touching the network.
func TestRemoteListDefaultClientPolicy(t *testing.T) {
	m := NewRemoteListManager(t.TempDir(), 0)
	defer m.Close()

	if _, err := m.fetch(context.Background(), "http://127.0.0.1:1/list.txt"); err == nil {
		t.Fatal("production fetch must reject plain http")
	}

	for _, addr := range []string{"127.0.0.1:443", "10.0.0.1:443", "169.254.169.254:80", "[::1]:443", "[::ffff:127.0.0.1]:443"} {
		if _, err := safeRemoteListDialContext(context.Background(), "tcp", addr); err == nil {
			t.Errorf("safe dialer must reject %s", addr)
		}
	}

	redirectErr := m.client.CheckRedirect(&http.Request{}, nil)
	if redirectErr == nil || !strings.Contains(redirectErr.Error(), "redirect") {
		t.Fatalf("redirect must be rejected, got %v", redirectErr)
	}
}

func TestWriteRuleSetAtomic(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "rulesets", "abc.json")
	if err := writeRuleSetAtomic(path, domainListRuleSetJSON([]string{"x.com"})); err != nil {
		t.Fatalf("write: %v", err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if rs := decodeRuleSetFile(t, data); len(rs.Rules) != 1 || rs.Rules[0].DomainSuffix[0] != "x.com" {
		t.Fatalf("unexpected content: %s", data)
	}
	// Overwrite atomically; no stray temp files left behind.
	if err := writeRuleSetAtomic(path, domainListRuleSetJSON([]string{"y.com"})); err != nil {
		t.Fatalf("rewrite: %v", err)
	}
	entries, _ := os.ReadDir(filepath.Dir(path))
	if len(entries) != 1 {
		t.Fatalf("expected only the final file, got %d entries", len(entries))
	}
}

func waitForFileDomains(t *testing.T, path string, want []string, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if data, err := os.ReadFile(path); err == nil {
			rs := decodeRuleSetFile(t, data)
			var got []string
			if len(rs.Rules) > 0 {
				got = rs.Rules[0].DomainSuffix
			}
			if reflect.DeepEqual(got, want) || (len(got) == 0 && len(want) == 0) {
				return
			}
		}
		time.Sleep(5 * time.Millisecond)
	}
	data, _ := os.ReadFile(path)
	t.Fatalf("timed out waiting for %v in %s (content: %s)", want, path, data)
}

func TestRemoteListManager_FetchSuccess(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("example.com\n*.netflix.com\n"))
	}))
	defer srv.Close()

	dir := t.TempDir()
	m := newTestRemoteListManager(dir, 20*time.Millisecond)
	defer m.Close()
	url := srv.URL + "/list.txt"
	m.Sync([]string{url})
	waitForFileDomains(t, m.Path(url), []string{"example.com", "netflix.com"}, 2*time.Second)
}

func TestRemoteListManager_RefetchesWhenCacheDeleted(t *testing.T) {
	var hits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if hits.Add(1) == 1 {
			w.Write([]byte("first.com\n"))
			return
		}
		w.Write([]byte("second.com\n"))
	}))
	defer srv.Close()

	dir := t.TempDir()
	m := newTestRemoteListManager(dir, 20*time.Millisecond)
	defer m.Close()
	url := srv.URL + "/list.txt"
	m.Sync([]string{url})
	waitForFileDomains(t, m.Path(url), []string{"first.com"}, 2*time.Second)

	// Wait for the success marker (written after the cache file).
	deadline := time.Now().Add(2 * time.Second)
	for {
		m.mu.Lock()
		done := m.completed[url]
		m.mu.Unlock()
		if done {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("fetch never marked completed")
		}
		time.Sleep(5 * time.Millisecond)
	}

	if err := os.Remove(m.Path(url)); err != nil {
		t.Fatalf("delete cache: %v", err)
	}
	m.Sync([]string{url})
	waitForFileDomains(t, m.Path(url), []string{"second.com"}, 2*time.Second)
	if got := hits.Load(); got < 2 {
		t.Fatalf("cache deletion must trigger a re-fetch, hits = %d", got)
	}
}

func TestRemoteListManager_SyncDeduplicatesAndCapsURLs(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-r.Context().Done()
	}))
	defer srv.Close()

	dir := t.TempDir()
	m := newTestRemoteListManager(dir, time.Hour)
	defer m.Close()
	urls := make([]string, 0, maxRemoteListURLs+8)
	for i := 0; i < maxRemoteListURLs+8; i++ {
		urls = append(urls, fmt.Sprintf("%s/list-%d.txt", srv.URL, i))
	}
	urls = append(urls, urls[0]) // duplicate
	m.Sync(urls)

	m.mu.Lock()
	active := len(m.active)
	m.mu.Unlock()
	if active != maxRemoteListURLs {
		t.Fatalf("active fetches = %d, want capped at %d", active, maxRemoteListURLs)
	}
}

func TestRemoteListManager_RetryThenStop(t *testing.T) {
	var hits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := hits.Add(1)
		if n <= 2 {
			http.Error(w, "boom", http.StatusInternalServerError)
			return
		}
		w.Write([]byte("success.com\n"))
	}))
	defer srv.Close()

	dir := t.TempDir()
	m := newTestRemoteListManager(dir, 20*time.Millisecond)
	defer m.Close()
	url := srv.URL + "/list.txt"
	m.Sync([]string{url})
	waitForFileDomains(t, m.Path(url), []string{"success.com"}, 2*time.Second)

	// After success the goroutine must exit: no further periodic polling.
	stable := hits.Load()
	time.Sleep(120 * time.Millisecond)
	if got := hits.Load(); got != stable {
		t.Fatalf("fetch goroutine kept polling after success: hits %d -> %d", stable, got)
	}
}

func TestRemoteListManager_FailureKeepsCache(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "down", http.StatusInternalServerError)
	}))
	defer srv.Close()

	dir := t.TempDir()
	m := newTestRemoteListManager(dir, 20*time.Millisecond)
	defer m.Close()
	url := srv.URL + "/list.txt"
	// Pre-existing cache must survive fetch failures.
	if err := writeRuleSetAtomic(m.Path(url), domainListRuleSetJSON([]string{"cached.com"})); err != nil {
		t.Fatalf("seed cache: %v", err)
	}
	m.Sync([]string{url})
	time.Sleep(80 * time.Millisecond)
	data, _ := os.ReadFile(m.Path(url))
	if rs := decodeRuleSetFile(t, data); len(rs.Rules) != 1 || rs.Rules[0].DomainSuffix[0] != "cached.com" {
		t.Fatalf("cache must be preserved on failure, got %s", data)
	}
}

// repeatReader yields an endless stream of its block without allocating the
// full response size up front.
type repeatReader struct {
	block []byte
}

func (r repeatReader) Read(p []byte) (int, error) {
	for n := 0; n < len(p); {
		n += copy(p[n:], r.block)
	}
	return len(p), nil
}

// CN-BUG-010: lists larger than maxRemoteListBytes must fail instead of being
// silently truncated; exactly maxRemoteListBytes is still accepted.
func TestRemoteListFetchSizeLimit(t *testing.T) {
	block := bytes.Repeat([]byte("a"), 1024)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := int64(maxRemoteListBytes)
		if r.URL.Path == "/too-large" {
			n++
		}
		_, _ = io.CopyN(w, repeatReader{block: block}, n)
	}))
	defer srv.Close()

	m := newTestRemoteListManager(t.TempDir(), time.Hour)
	defer m.Close()

	data, err := m.fetch(context.Background(), srv.URL+"/at-limit")
	if err != nil {
		t.Fatalf("fetch at %d bytes: unexpected error: %v", maxRemoteListBytes, err)
	}
	if len(data) != maxRemoteListBytes {
		t.Fatalf("fetch at limit returned %d bytes, want %d", len(data), maxRemoteListBytes)
	}

	_, err = m.fetch(context.Background(), srv.URL+"/too-large")
	if err == nil {
		t.Fatal("fetch over limit: expected error, got nil")
	}
	if !strings.Contains(err.Error(), "exceeds") || !strings.Contains(err.Error(), "16") {
		t.Fatalf("fetch over limit error = %v, want it to mention exceeds/16", err)
	}
}

// CN-BUG-010: an oversized list is a failed fetch and must not overwrite an
// existing cache with truncated content or with an empty placeholder.
func TestRemoteListManager_OversizeListKeepsCache(t *testing.T) {
	block := bytes.Repeat([]byte("a"), 1024)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.CopyN(w, repeatReader{block: block}, maxRemoteListBytes+1)
	}))
	defer srv.Close()

	dir := t.TempDir()
	m := newTestRemoteListManager(dir, 20*time.Millisecond)
	defer m.Close()
	url := srv.URL + "/list.txt"
	if err := writeRuleSetAtomic(m.Path(url), domainListRuleSetJSON([]string{"cached.com"})); err != nil {
		t.Fatalf("seed cache: %v", err)
	}
	m.Sync([]string{url})
	time.Sleep(80 * time.Millisecond)
	data, err := os.ReadFile(m.Path(url))
	if err != nil {
		t.Fatalf("read cache: %v", err)
	}
	if rs := decodeRuleSetFile(t, data); len(rs.Rules) != 1 || rs.Rules[0].DomainSuffix[0] != "cached.com" {
		t.Fatalf("oversize list must preserve cache, got %s", data)
	}
}

func TestRemoteListManager_FirstFailurePlaceholder(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "down", http.StatusInternalServerError)
	}))
	defer srv.Close()

	dir := t.TempDir()
	m := newTestRemoteListManager(dir, 20*time.Millisecond)
	defer m.Close()
	url := srv.URL + "/list.txt"
	m.Sync([]string{url})
	// A valid empty placeholder must exist immediately so the kernel can start.
	waitForFileDomains(t, m.Path(url), nil, 2*time.Second)
}

func TestRemoteListManager_SyncCancelsRemoved(t *testing.T) {
	var hits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		http.Error(w, "down", http.StatusInternalServerError) // keep retrying
	}))
	defer srv.Close()

	dir := t.TempDir()
	m := newTestRemoteListManager(dir, 20*time.Millisecond)
	defer m.Close()
	url := srv.URL + "/list.txt"
	m.Sync([]string{url})
	time.Sleep(60 * time.Millisecond)
	m.Sync(nil) // remove the URL -> cancel its retry goroutine
	time.Sleep(40 * time.Millisecond)
	stable := hits.Load()
	time.Sleep(120 * time.Millisecond)
	if got := hits.Load(); got != stable {
		t.Fatalf("removed URL goroutine still running: hits %d -> %d", stable, got)
	}
}

func TestRemoteListManager_PathMatchesCollector(t *testing.T) {
	dir := t.TempDir()
	m := NewRemoteListManager(dir, 0)
	defer m.Close()
	c := newDNSUnlockCollector(dir)
	url := "https://lists.example.com/stream.text.list"
	if m.Path(url) != c.remoteListPath(url) {
		t.Fatalf("manager path %q != collector path %q", m.Path(url), c.remoteListPath(url))
	}
}

// awaitRemoteListSignal waits for a test-side synchronization signal.
func awaitRemoteListSignal(t *testing.T, ch <-chan struct{}, what string) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out waiting for %s", what)
	}
}

// gatedRemoteListTransport completes the underlying exchange, buffers the full
// body and only then waits for the test to release that response. It creates a
// deterministic "fetch already has the data" point before task cancellation.
type gatedRemoteListTransport struct {
	base       http.RoundTripper
	calls      atomic.Int32
	oldReady   chan struct{}
	newReady   chan struct{}
	releaseOld chan struct{}
	releaseNew chan struct{}
	oldOnce    sync.Once
	newOnce    sync.Once
}

func newGatedRemoteListTransport() *gatedRemoteListTransport {
	return &gatedRemoteListTransport{
		base:       http.DefaultTransport,
		oldReady:   make(chan struct{}),
		newReady:   make(chan struct{}),
		releaseOld: make(chan struct{}),
		releaseNew: make(chan struct{}),
	}
}

func (g *gatedRemoteListTransport) releaseOldResponse() {
	g.oldOnce.Do(func() { close(g.releaseOld) })
}

func (g *gatedRemoteListTransport) releaseNewResponse() {
	g.newOnce.Do(func() { close(g.releaseNew) })
}

func (g *gatedRemoteListTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := g.base.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	body, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil {
		return nil, err
	}
	resp.Body = io.NopCloser(bytes.NewReader(body))
	switch g.calls.Add(1) {
	case 1:
		close(g.oldReady)
		<-g.releaseOld
	case 2:
		close(g.newReady)
		<-g.releaseNew
	}
	return resp, nil
}

// NODE-023: EnsurePlaceholders only fills missing files. It must not cancel a
// running task, start a task for another URL or create an active slot.
func TestRemoteListEnsurePlaceholdersDoesNotChangePlan(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-r.Context().Done()
	}))
	defer srv.Close()

	m := newTestRemoteListManager(t.TempDir(), time.Hour)
	defer m.Close()
	url1 := srv.URL + "/one.txt"
	url2 := srv.URL + "/two.txt"

	m.Sync([]string{url1})
	m.mu.Lock()
	task1 := m.active[url1]
	m.mu.Unlock()
	if task1 == nil {
		t.Fatal("Sync did not create an active task for url1")
	}

	m.EnsurePlaceholders([]string{url1, url2})

	data, err := os.ReadFile(m.Path(url2))
	if err != nil {
		t.Fatalf("EnsurePlaceholders did not create url2 placeholder: %v", err)
	}
	if rs := decodeRuleSetFile(t, data); len(rs.Rules) != 0 {
		t.Fatalf("url2 placeholder is not an empty rule_set: %s", data)
	}

	m.mu.Lock()
	task1After := m.active[url1]
	task2, task2Active := m.active[url2]
	activeCount := len(m.active)
	m.mu.Unlock()
	if task1After != task1 {
		t.Fatal("EnsurePlaceholders replaced the existing url1 task")
	}
	if task2Active || task2 != nil {
		t.Fatalf("EnsurePlaceholders started url2 (task=%p)", task2)
	}
	if activeCount != 1 {
		t.Fatalf("active tasks = %d, want only url1", activeCount)
	}
}

// NODE-023: Sync must preserve the task identity for a URL that is still
// wanted instead of cancelling and restarting its download.
func TestRemoteListSyncKeepsTaskForStillWantedURL(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		<-r.Context().Done()
	}))
	defer srv.Close()

	m := newTestRemoteListManager(t.TempDir(), time.Hour)
	defer m.Close()
	url := srv.URL + "/list.txt"

	m.Sync([]string{url})
	deadline := time.Now().Add(3 * time.Second)
	for hits.Load() < 1 && time.Now().Before(deadline) {
		time.Sleep(2 * time.Millisecond)
	}
	if hits.Load() != 1 {
		t.Fatalf("fetch did not start, hits=%d", hits.Load())
	}

	m.mu.Lock()
	first := m.active[url]
	m.mu.Unlock()
	if first == nil {
		t.Fatal("Sync did not create an active task")
	}

	m.Sync([]string{url})
	m.mu.Lock()
	second := m.active[url]
	m.mu.Unlock()
	if second != first {
		t.Fatalf("still-wanted URL got a new task: %p -> %p", first, second)
	}
	if first.id != second.id {
		t.Fatalf("still-wanted URL task id changed: %d -> %d", first.id, second.id)
	}

	time.Sleep(100 * time.Millisecond)
	if got := hits.Load(); got != 1 {
		t.Fatalf("still-wanted URL was fetched again, hits=%d", got)
	}
}

// NODE-023: a cancelled task whose response arrives later must not publish the
// old cache, remove the newer active task, or mark the URL completed.
func TestRemoteListLateCompletionDoesNotClobberNewTask(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if hits.Add(1) == 1 {
			io.WriteString(w, "old.example\n")
			return
		}
		io.WriteString(w, "new.example\n")
	}))
	defer srv.Close()

	m := newTestRemoteListManager(t.TempDir(), time.Hour)
	defer m.Close()
	gate := newGatedRemoteListTransport()
	t.Cleanup(gate.releaseOldResponse)
	t.Cleanup(gate.releaseNewResponse)
	m.client = &http.Client{Timeout: remoteListFetchTimeout, Transport: gate}
	url := srv.URL + "/list.txt"

	m.Sync([]string{url})
	awaitRemoteListSignal(t, gate.oldReady, "old response")
	m.mu.Lock()
	oldTask := m.active[url]
	m.mu.Unlock()
	if oldTask == nil {
		t.Fatal("first Sync did not create an active task")
	}

	// Cancel the first task and replace it with a new task for the same URL.
	m.Sync(nil)
	m.Sync([]string{url})
	awaitRemoteListSignal(t, gate.newReady, "new response")
	m.mu.Lock()
	newTask := m.active[url]
	completed := m.completed[url]
	m.mu.Unlock()
	if newTask == nil || newTask == oldTask {
		t.Fatalf("second Sync did not install a distinct task: old=%p new=%p", oldTask, newTask)
	}
	if newTask.id == oldTask.id {
		t.Fatalf("new task reused old id %d", oldTask.id)
	}
	if completed {
		t.Fatal("new task was marked completed before its fetch was released")
	}

	// Let the stale task finish its fetch. In the fixed code it must notice it
	// no longer owns the active slot and return without touching the cache.
	gate.releaseOldResponse()
	deadline := time.Now().Add(300 * time.Millisecond)
	for time.Now().Before(deadline) {
		m.mu.Lock()
		active := m.active[url]
		done := m.completed[url]
		m.mu.Unlock()
		if active != newTask || done {
			break
		}
		time.Sleep(2 * time.Millisecond)
	}
	m.mu.Lock()
	activeAfterOld := m.active[url]
	completedAfterOld := m.completed[url]
	m.mu.Unlock()
	if activeAfterOld != newTask {
		t.Fatal("late completion removed or replaced the new active task")
	}
	if completedAfterOld {
		t.Fatal("late completion marked the URL completed")
	}
	data, err := os.ReadFile(m.Path(url))
	if err != nil {
		t.Fatalf("read cache after late completion: %v", err)
	}
	if rs := decodeRuleSetFile(t, data); len(rs.Rules) != 0 {
		t.Fatalf("late completion wrote the old cache: %s", data)
	}

	// The new task still owns the slot and must publish its own content.
	gate.releaseNewResponse()
	waitForFileDomains(t, m.Path(url), []string{"new.example"}, 3*time.Second)
	deadline = time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		m.mu.Lock()
		_, stillActive := m.active[url]
		done := m.completed[url]
		m.mu.Unlock()
		if !stillActive && done {
			return
		}
		time.Sleep(2 * time.Millisecond)
	}
	t.Fatal("new task did not finish and mark the URL completed")
}

// A successful fetch whose cache write fails must not end the retry loop: the
// cached rule_set stays stale until a later write succeeds.
func TestFetchLoopRetriesAfterWriteFailure(t *testing.T) {
	var hits atomic.Int32
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		io.WriteString(w, "example.com\n")
	}))
	defer ts.Close()

	m := NewRemoteListManager(t.TempDir(), 10*time.Millisecond)
	defer m.Close()
	m.client = ts.Client()
	m.allowInsecureHTTP = true

	path := filepath.Join(m.dir, "rulesets", "list.json")
	// A directory at the target path makes os.Rename fail every time.
	if err := os.MkdirAll(path, 0o755); err != nil {
		t.Fatalf("mkdir target path: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	url := ts.URL + "/list.txt"
	task := &listTask{id: 1, cancel: cancel}
	m.mu.Lock()
	m.active[url] = task
	m.mu.Unlock()
	done := make(chan struct{})
	go func() {
		defer close(done)
		m.fetchLoop(ctx, url, path, task)
	}()

	deadline := time.Now().Add(3 * time.Second)
	for hits.Load() < 2 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if hits.Load() < 2 {
		t.Fatalf("fetchLoop stopped retrying after write failure, hits=%d", hits.Load())
	}

	if err := os.Remove(path); err != nil {
		t.Fatalf("remove blocking directory: %v", err)
	}
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("fetchLoop did not exit after the write finally succeeded")
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("rule_set cache was not written: %v", err)
	}
}
