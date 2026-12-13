package machine

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// unlockRoundTripFunc lets tests redirect the hard-coded provider URLs to a
// local httptest.Server. The original host is preserved in a request header so
// handlers can tell www.tiktok.com apart from www.primevideo.com and claude.ai.
type unlockRoundTripFunc func(*http.Request) (*http.Response, error)

func (f unlockRoundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func newUnlockTestClient(t *testing.T, handler http.Handler) *http.Client {
	t.Helper()
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	target, err := url.Parse(server.URL)
	if err != nil {
		t.Fatalf("parse httptest URL: %v", err)
	}
	base := server.Client().Transport
	return &http.Client{
		Timeout: 5 * time.Second,
		Transport: unlockRoundTripFunc(func(req *http.Request) (*http.Response, error) {
			clone := req.Clone(req.Context())
			originalHost := req.URL.Host
			rewritten := *req.URL
			rewritten.Scheme = target.Scheme
			rewritten.Host = target.Host
			clone.URL = &rewritten
			clone.Host = target.Host
			clone.Header.Set("X-Unlock-Test-Host", originalHost)
			return base.RoundTrip(clone)
		}),
	}
}

func unlockTestHost(r *http.Request) string {
	return strings.ToLower(r.Header.Get("X-Unlock-Test-Host"))
}

func unlockTestCheck(t *testing.T, id string) unlockCheck {
	t.Helper()
	for _, check := range unlockTestChecks {
		if check.id == id {
			return check
		}
	}
	t.Fatalf("check %q is not registered", id)
	return unlockCheck{}
}

func writeUnlockJSON(w http.ResponseWriter, body string) {
	w.Header().Set("Content-Type", "application/json")
	fmt.Fprint(w, body)
}

// successUnlockHandler serves one positive response for every provider. It is
// shared by the all-services, receipt, and isolation tests.
func successUnlockHandler(t *testing.T) http.Handler {
	t.Helper()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host := unlockTestHost(r)
		path := r.URL.Path
		switch {
		case strings.HasSuffix(host, "youtube.com") && path == "/premium":
			fmt.Fprint(w, `<html>"countryCode":"JP" purchaseButtonOverride</html>`)

		case strings.HasSuffix(host, "netflix.com") && strings.HasPrefix(path, "/title/"):
			fmt.Fprint(w, `{"requestCountry":{"id":"JP"}}<meta property="og:video">`)

		case strings.HasSuffix(host, "hbomax.com") && path == "/token":
			writeUnlockJSON(w, `{"data":{"attributes":{"token":"hbo-token"}}}`)
		case strings.HasSuffix(host, "hbomax.com") && path == "/session-context/headwaiter/v1/bootstrap":
			writeUnlockJSON(w, `{"routing":{"domain":"api.hbomax.com","tenant":"hbomax","env":"prd","homeMarket":"us"}}`)
		case strings.HasSuffix(host, "hbomax.com") && path == "/users/me":
			writeUnlockJSON(w, `{"data":{"attributes":{"currentLocationTerritory":"US"}}}`)
		case strings.HasSuffix(host, "hbomax.com") && path == "/cms/routes/home":
			writeUnlockJSON(w, `{"included":[{"type":"edit","id":"edit-1"}]}`)
		case strings.HasSuffix(host, "hbomax.com") && path == "/any/playback/v1/playbackInfo":
			writeUnlockJSON(w, `{"manifest":{"url":"https://cdn.invalid/manifest.mpd"}}`)

		case host == "www.tiktok.com" && path == "/":
			fmt.Fprint(w, `<html>tiktok</html>`)
		case host == "www.tiktok.com" && path == "/passport/web/store_region/":
			writeUnlockJSON(w, `{"data":{"store_region":"US"}}`)

		case host == "disney.api.edge.bamgrid.com" && path == "/devices":
			writeUnlockJSON(w, `{"assertion":"device-assertion"}`)
		case host == "disney.api.edge.bamgrid.com" && path == "/token":
			writeUnlockJSON(w, `{"refresh_token":"refresh-token"}`)
		case host == "disney.api.edge.bamgrid.com" && path == "/graph/v1/device/graphql":
			writeUnlockJSON(w, `{"data":{"countryCode":"US","inSupportedLocation":true}}`)

		case host == "www.primevideo.com":
			fmt.Fprint(w, `<html>"currentTerritory":"JP"</html>`)
		case strings.HasSuffix(host, "amazonvideo.com") && strings.HasPrefix(path, "/cdp/"):
			writeUnlockJSON(w, `{"ok":true}`)

		case host == "chatgpt.com" && path == "/api/auth/session":
			writeUnlockJSON(w, `{}`)
		case host == "chatgpt.com" && path == "/cdn-cgi/trace":
			fmt.Fprint(w, "fl=1\nloc=JP\n")
		case host == "ios.chat.openai.com":
			writeUnlockJSON(w, `{}`)

		case host == "claude.ai" && path == "/":
			fmt.Fprint(w, `<html>claude</html>`)

		case host == "gemini.google.com" && path == "/_/BardChatUi/data/batchexecute":
			fmt.Fprint(w, ")]}'\n"+`[["K4WWud","[[\"JP\",\"SWML"]]`+"\n")

		default:
			t.Errorf("unexpected unlock test request: host=%q path=%q", host, path)
			http.NotFound(w, r)
		}
	})
}

func TestUnlockTestRegistryEntry(t *testing.T) {
	spec, ok := agentOpRegistry[ActionUnlockTest]
	if !ok {
		t.Fatalf("%q is not registered", ActionUnlockTest)
	}
	if spec.maintenance {
		t.Error("unlock_test must not take the maintenance lock")
	}
	if spec.timeout != 45*time.Second {
		t.Errorf("unlock_test timeout = %v, want 45s", spec.timeout)
	}
	if ActionUnlockTest != "unlock_test" {
		t.Errorf("ActionUnlockTest = %q, want unlock_test", ActionUnlockTest)
	}
}

func TestCollectUnlockTestParsesAllNineServices(t *testing.T) {
	client := newUnlockTestClient(t, successUnlockHandler(t))
	now := time.Unix(1765500000, 0)

	result := collectUnlockTest(context.Background(), client, now)
	if result.CheckedAt != now.Unix() {
		t.Fatalf("checked_at = %d, want %d", result.CheckedAt, now.Unix())
	}
	if len(result.Items) != 9 {
		t.Fatalf("items = %d, want 9", len(result.Items))
	}

	want := []struct {
		id     string
		label  string
		region string
	}{
		{"youtube", "YouTube Premium", "JP"},
		{"netflix", "Netflix", "JP"},
		{"hbomax", "HBO Max", "US"},
		{"tiktok", "TikTok", "US"},
		{"disney", "Disney+", "US"},
		{"primevideo", "Prime Video", "JP"},
		{"chatgpt", "ChatGPT", "JP"},
		{"claude", "Claude", ""},
		{"gemini", "Gemini", "JP"},
	}
	for i, expected := range want {
		item := result.Items[i]
		if item.ID != expected.id || item.Label != expected.label {
			t.Errorf("item[%d] = %s/%q, want %s/%q", i, item.ID, item.Label, expected.id, expected.label)
		}
		if item.Status != UnlockStatusUnlocked {
			t.Errorf("%s status = %q, want unlocked (detail %q)", item.ID, item.Status, item.Detail)
		}
		if item.Region != expected.region {
			t.Errorf("%s region = %q, want %q", item.ID, item.Region, expected.region)
		}
		if strings.TrimSpace(item.Detail) == "" {
			t.Errorf("%s detail is empty", item.ID)
		}
		switch item.Status {
		case UnlockStatusUnlocked, UnlockStatusLocked, UnlockStatusFailed:
		default:
			t.Errorf("%s has invalid JSON status %q", item.ID, item.Status)
		}
	}
}

func TestCollectUnlockTestSingleFailureDoesNotStopOthers(t *testing.T) {
	success := successUnlockHandler(t)
	client := newUnlockTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(unlockTestHost(r), "youtube.com") {
			http.Error(w, "provider unavailable", http.StatusServiceUnavailable)
			return
		}
		success.ServeHTTP(w, r)
	}))

	result := collectUnlockTest(context.Background(), client, time.Unix(1765500000, 0))
	if len(result.Items) != 9 {
		t.Fatalf("items = %d, want 9 even when one check fails", len(result.Items))
	}
	if got := result.Items[0]; got.ID != "youtube" || got.Status != UnlockStatusFailed {
		t.Fatalf("youtube item = %+v, want failed", got)
	}
	for _, item := range result.Items[1:] {
		if item.Status != UnlockStatusUnlocked {
			t.Errorf("%s status = %q after unrelated failure, want unlocked (detail %q)", item.ID, item.Status, item.Detail)
		}
	}
}

func TestCollectUnlockTestTimeoutProducesAllItems(t *testing.T) {
	release := make(chan struct{})
	defer close(release)
	blocked := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-release:
		}
	})
	client := newUnlockTestClient(t, blocked)

	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	start := time.Now()
	result := collectUnlockTest(ctx, client, time.Unix(1765500000, 0))
	if elapsed := time.Since(start); elapsed > 3*time.Second {
		t.Fatalf("collect took %v after a 150ms deadline", elapsed)
	}
	if len(result.Items) != 9 {
		t.Fatalf("items = %d, want 9 timeout results", len(result.Items))
	}
	for _, item := range result.Items {
		if item.Status != UnlockStatusFailed {
			t.Errorf("%s status = %q, want failed on timeout", item.ID, item.Status)
		}
		if !strings.Contains(strings.ToLower(item.Detail), "timeout") {
			t.Errorf("%s detail = %q, want timeout", item.ID, item.Detail)
		}
	}
}

func TestCollectUnlockTestNon200FailsAllServices(t *testing.T) {
	client := newUnlockTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "bad gateway", http.StatusServiceUnavailable)
	}))

	result := collectUnlockTest(context.Background(), client, time.Unix(1765500000, 0))
	if len(result.Items) != 9 {
		t.Fatalf("items = %d, want 9", len(result.Items))
	}
	for _, item := range result.Items {
		if item.Status != UnlockStatusFailed {
			t.Errorf("%s status = %q, want failed on HTTP 503 (detail %q)", item.ID, item.Status, item.Detail)
		}
		if item.Region != "" {
			t.Errorf("%s region = %q, want empty on failure", item.ID, item.Region)
		}
	}
}

func TestUnlockTestAckAndParameterValidation(t *testing.T) {
	var requests atomic.Int64
	success := successUnlockHandler(t)
	client := newUnlockTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		success.ServeHTTP(w, r)
	}))

	rec := &ackRecorder{}
	ws := newConnectedWS(t, rec)
	exits := make(chan int, 4)
	a := newTestOps(t, ws, "v1.0.0", exits)
	a.httpClient = client

	invalid := []struct {
		name   string
		params map[string]any
	}{
		{"zero node_id", map[string]any{"node_id": float64(0)}},
		{"negative node_id", map[string]any{"node_id": float64(-1)}},
		{"fractional node_id", map[string]any{"node_id": 2.5}},
		{"string node_id", map[string]any{"node_id": "7"}},
		{"bool node_id", map[string]any{"node_id": true}},
		{"nil node_id", map[string]any{"node_id": nil}},
	}
	for i, tc := range invalid {
		reqID := fmt.Sprintf("req-unlock-invalid-%d", i)
		a.HandleOp(AgentOpRequest{RequestID: reqID, Action: ActionUnlockTest, Params: tc.params})
		rec.wait(t, i+1)
		ack := rec.find(reqID, "failed")
		if ack == nil {
			t.Fatalf("%s: no failed ack, got %+v", tc.name, rec.snapshot())
		}
		if !strings.Contains(ack.Message, "node_id") {
			t.Errorf("%s: message = %q, want node_id validation error", tc.name, ack.Message)
		}
	}
	if requests.Load() != 0 {
		t.Fatalf("%d HTTP requests were made for invalid parameters, want 0", requests.Load())
	}

	a.HandleOp(AgentOpRequest{
		RequestID: "req-unlock-valid", Action: ActionUnlockTest,
		Params: map[string]any{"node_id": float64(7)},
	})
	rec.wait(t, len(invalid)+1)
	ack := rec.find("req-unlock-valid", "succeeded")
	if ack == nil {
		t.Fatalf("valid request did not succeed: %+v", rec.snapshot())
	}
	if !strings.Contains(ack.Message, "node 7") {
		t.Errorf("valid ack message = %q, want node_id marker", ack.Message)
	}
	var result UnlockTestResult
	if err := json.Unmarshal([]byte(ack.Output), &result); err != nil {
		t.Fatalf("ack output is not JSON: %v\n%s", err, ack.Output)
	}
	if result.CheckedAt <= 0 || len(result.Items) != 9 {
		t.Fatalf("ack result = %+v, want checked_at and 9 items", result)
	}

	// node_id is optional: an empty params map must still run the test.
	before := requests.Load()
	a.HandleOp(AgentOpRequest{RequestID: "req-unlock-no-node", Action: ActionUnlockTest})
	rec.wait(t, len(invalid)+2)
	if rec.find("req-unlock-no-node", "succeeded") == nil {
		t.Fatalf("optional node_id request did not succeed: %+v", rec.snapshot())
	}
	if requests.Load() == before {
		t.Fatal("optional node_id request made no HTTP requests")
	}
	assertNoExit(t, exits)
}

func TestUnlockTestResultJSONSerialization(t *testing.T) {
	result := UnlockTestResult{
		CheckedAt: 1765500000,
		Items: []UnlockTestItem{
			{ID: "netflix", Label: "Netflix", Status: "unlocked", Region: "JP", Detail: "licensed title is playable"},
			{ID: "chatgpt", Label: "ChatGPT", Status: "failed", Region: "", Detail: "timeout"},
		},
	}
	encoded, err := json.Marshal(result)
	if err != nil {
		t.Fatalf("marshal result: %v", err)
	}
	want := `{"checked_at":1765500000,"items":[` +
		`{"id":"netflix","label":"Netflix","status":"unlocked","region":"JP","detail":"licensed title is playable"},` +
		`{"id":"chatgpt","label":"ChatGPT","status":"failed","region":"","detail":"timeout"}]}`
	if string(encoded) != want {
		t.Fatalf("encoded result = %s\nwant %s", encoded, want)
	}

	var decoded map[string]any
	if err := json.Unmarshal(encoded, &decoded); err != nil {
		t.Fatalf("unmarshal result: %v", err)
	}
	items, ok := decoded["items"].([]any)
	if !ok || len(items) != 2 {
		t.Fatalf("decoded items = %#v, want a 2-element array", decoded["items"])
	}
	item := items[0].(map[string]any)
	for _, key := range []string{"id", "label", "status", "region", "detail"} {
		if _, ok := item[key]; !ok {
			t.Errorf("serialized item is missing %q", key)
		}
	}
}

func TestUnlockValidateURLRejectsNonPublicRedirects(t *testing.T) {
	for _, raw := range []string{
		"http://127.0.0.1:1234/",
		"http://10.0.0.1/",
		"http://[::1]/",
		"ftp://example.com/file",
	} {
		u, err := url.Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		if err := unlockValidateURL(u); err == nil {
			t.Errorf("unlockValidateURL(%q) = nil, want error", raw)
		}
	}
	u, _ := url.Parse("https://www.example.com/")
	if err := unlockValidateURL(u); err != nil {
		t.Fatalf("public redirect rejected: %v", err)
	}
}

func TestUnlockTestPerServiceOutcomes(t *testing.T) {
	cases := []struct {
		name       string
		id         string
		handler    http.Handler
		wantStatus string
		wantRegion string
		wantDetail string
	}{
		{
			name: "youtube cn redirect",
			id:   "youtube",
			handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				fmt.Fprint(w, `<html>"countryCode":"US" www.google.cn</html>`)
			}),
			wantStatus: UnlockStatusLocked, wantRegion: "CN", wantDetail: "google.cn",
		},
		{
			name: "netflix originals only",
			id:   "netflix",
			handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				body := `{"requestCountry":{"id":"JP"}}`
				if strings.HasSuffix(r.URL.Path, "80100172") {
					body += `<meta property="og:video">`
				}
				fmt.Fprint(w, body)
			}),
			wantStatus: UnlockStatusLocked, wantRegion: "JP", wantDetail: "originals",
		},
		{
			name: "hbo max geo blocked",
			id:   "hbomax",
			handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/token":
					writeUnlockJSON(w, `{"data":{"attributes":{"token":"hbo-token"}}}`)
				case "/session-context/headwaiter/v1/bootstrap":
					writeUnlockJSON(w, `{"routing":{"domain":"api.hbomax.com","tenant":"hbomax","env":"prd","homeMarket":"us"}}`)
				case "/users/me":
					writeUnlockJSON(w, `{"errors":[{"detail":"geoblock"}]}`)
				case "/cms/routes/home":
					writeUnlockJSON(w, `{}`)
				default:
					http.NotFound(w, r)
				}
			}),
			wantStatus: UnlockStatusLocked, wantRegion: "", wantDetail: "geo-blocked",
		},
		{
			name: "hbo max missing token",
			id:   "hbomax",
			handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				writeUnlockJSON(w, `{"data":{"attributes":{}}}`)
			}),
			wantStatus: UnlockStatusFailed, wantRegion: "", wantDetail: "token is missing",
		},
		{
			name: "tiktok blocked landing",
			id:   "tiktok",
			handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/":
					http.Redirect(w, r, "https://www.tiktok.com/about", http.StatusFound)
				case "/about":
					w.WriteHeader(http.StatusOK)
				case "/passport/web/store_region/":
					writeUnlockJSON(w, `{"data":{"store_region":"US"}}`)
				default:
					http.NotFound(w, r)
				}
			}),
			wantStatus: UnlockStatusLocked, wantRegion: "US", wantDetail: "not available",
		},
		{
			name: "tiktok missing store region",
			id:   "tiktok",
			handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/passport/web/store_region/" {
					writeUnlockJSON(w, `{"data":{}}`)
					return
				}
				fmt.Fprint(w, "tiktok")
			}),
			wantStatus: UnlockStatusFailed, wantRegion: "", wantDetail: "store region is missing",
		},
		{
			name: "disney ip blocked",
			id:   "disney",
			handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				http.Error(w, "forbidden", http.StatusForbidden)
			}),
			wantStatus: UnlockStatusLocked, wantRegion: "", wantDetail: "IP",
		},
		{
			name: "disney not launched",
			id:   "disney",
			handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/devices":
					writeUnlockJSON(w, `{"assertion":"device-assertion"}`)
				case "/token":
					writeUnlockJSON(w, `{"refresh_token":"refresh-token"}`)
				case "/graph/v1/device/graphql":
					writeUnlockJSON(w, `{"data":{"countryCode":"DE","inSupportedLocation":false}}`)
				default:
					http.NotFound(w, r)
				}
			}),
			wantStatus: UnlockStatusLocked, wantRegion: "DE", wantDetail: "not launched",
		},
		{
			name: "prime video vpn",
			id:   "primevideo",
			handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/" {
					fmt.Fprint(w, `{"currentTerritory":"JP"}`)
					return
				}
				fmt.Fprint(w, "VPN or proxy detected")
			}),
			wantStatus: UnlockStatusLocked, wantRegion: "JP", wantDetail: "VPN/proxy",
		},
		{
			name: "prime video unsupported",
			id:   "primevideo",
			handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				fmt.Fprint(w, `{}`)
			}),
			wantStatus: UnlockStatusLocked, wantRegion: "", wantDetail: "not supported",
		},
		{
			name: "chatgpt unsupported region",
			id:   "chatgpt",
			handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/api/auth/session" {
					http.Error(w, "unsupported_country_region_territory", http.StatusForbidden)
					return
				}
				writeUnlockJSON(w, `{}`)
			}),
			wantStatus: UnlockStatusLocked, wantRegion: "", wantDetail: "not available",
		},
		{
			name: "chatgpt non-200",
			id:   "chatgpt",
			handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/api/auth/session" {
					http.Error(w, "nope", http.StatusForbidden)
					return
				}
				writeUnlockJSON(w, `{}`)
			}),
			wantStatus: UnlockStatusFailed, wantRegion: "", wantDetail: "HTTP 403",
		},
		{
			name: "claude unavailable redirect",
			id:   "claude",
			handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/" {
					http.Redirect(w, r, "https://claude.ai/unavailable", http.StatusFound)
					return
				}
				fmt.Fprint(w, "unavailable")
			}),
			wantStatus: UnlockStatusLocked, wantRegion: "", wantDetail: "unavailable",
		},
		{
			name: "gemini unsupported",
			id:   "gemini",
			handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				fmt.Fprint(w, "not available in your country")
			}),
			wantStatus: UnlockStatusLocked, wantRegion: "", wantDetail: "not available",
		},
		{
			name: "gemini inconclusive",
			id:   "gemini",
			handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				fmt.Fprint(w, "some other response")
			}),
			wantStatus: UnlockStatusFailed, wantRegion: "", wantDetail: "no landing region",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			client := newUnlockTestClient(t, tc.handler)
			check := unlockTestCheck(t, tc.id)
			item := executeUnlockCheck(context.Background(), client, check)
			if item.ID != tc.id {
				t.Errorf("id = %q, want %q", item.ID, tc.id)
			}
			if item.Status != tc.wantStatus {
				t.Errorf("status = %q, want %q (detail %q)", item.Status, tc.wantStatus, item.Detail)
			}
			if item.Region != tc.wantRegion {
				t.Errorf("region = %q, want %q", item.Region, tc.wantRegion)
			}
			if !strings.Contains(strings.ToLower(item.Detail), strings.ToLower(tc.wantDetail)) {
				t.Errorf("detail = %q, want substring %q", item.Detail, tc.wantDetail)
			}
		})
	}

}

func TestCollectUnlockTestRecoversTransportPanic(t *testing.T) {
	client := &http.Client{Transport: unlockRoundTripFunc(func(*http.Request) (*http.Response, error) {
		panic("transport boom")
	})}
	result := collectUnlockTest(context.Background(), client, time.Unix(1765500000, 0))
	if len(result.Items) != 9 {
		t.Fatalf("items = %d, want 9 after transport panic", len(result.Items))
	}
	for _, item := range result.Items {
		if item.Status != UnlockStatusFailed {
			t.Errorf("%s status = %q, want failed after transport panic", item.ID, item.Status)
		}
		if !strings.Contains(item.Detail, "panic") && !strings.Contains(item.Detail, "error") {
			t.Errorf("%s detail = %q, want panic/error", item.ID, item.Detail)
		}
	}
}

func TestExecuteUnlockCheckRecoversPanic(t *testing.T) {
	check := unlockCheck{
		id: "panic", label: "Panic",
		run: func(context.Context, *http.Client) unlockOutcome {
			panic("boom")
		},
	}
	item := executeUnlockCheck(context.Background(), nil, check)
	if item.Status != UnlockStatusFailed {
		t.Fatalf("status = %q, want failed after panic", item.Status)
	}
	if !strings.Contains(item.Detail, "internal error") {
		t.Errorf("detail = %q, want internal error", item.Detail)
	}
}
