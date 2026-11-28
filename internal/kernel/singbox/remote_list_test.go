package singbox

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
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

	// Empty: still a valid version-2 rule-set placeholder.
	empty := domainListRuleSetJSON(nil)
	var emptyCompat option.PlainRuleSetCompat
	if err := json.Unmarshal(empty, &emptyCompat); err != nil {
		t.Fatalf("sing-box rejected empty rule_set: %v (%s)", err, empty)
	}
	if emptyCompat.Version != 2 {
		t.Fatalf("empty version = %d, want 2", emptyCompat.Version)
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
	m := NewRemoteListManager(dir, 20*time.Millisecond)
	defer m.Close()
	url := srv.URL + "/list.txt"
	m.Sync([]string{url})
	waitForFileDomains(t, m.Path(url), []string{"example.com", "netflix.com"}, 2*time.Second)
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
	m := NewRemoteListManager(dir, 20*time.Millisecond)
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
	m := NewRemoteListManager(dir, 20*time.Millisecond)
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

func TestRemoteListManager_FirstFailurePlaceholder(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "down", http.StatusInternalServerError)
	}))
	defer srv.Close()

	dir := t.TempDir()
	m := NewRemoteListManager(dir, 20*time.Millisecond)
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
	m := NewRemoteListManager(dir, 20*time.Millisecond)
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
