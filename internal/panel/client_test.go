package panel

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func newTestServer(handler http.HandlerFunc) (*httptest.Server, *Client) {
	ts := httptest.NewServer(handler)
	client := NewClient(ClientConfig{
		URL:       ts.URL,
		Token:     "test-token",
		NodeID:    1,
		MachineID: 7,
	})
	return ts, client
}

func TestGetConfig_Success(t *testing.T) {
	ts, client := newTestServer(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v2/server/config" {
			t.Errorf("unexpected path: %s", r.URL.Path)
		}
		if r.URL.Query().Get("token") != "test-token" {
			t.Errorf("missing token in query")
		}
		if r.URL.Query().Get("machine_id") != "7" {
			t.Errorf("missing machine_id in query")
		}
		if r.URL.Query().Get("node_id") != "1" {
			t.Errorf("missing node_id in query")
		}
		w.Header().Set("ETag", `"etag-1"`)
		json.NewEncoder(w).Encode(NodeConfig{
			Protocol:   "shadowsocks",
			ServerPort: 111,
			Cipher:     "aes-128-gcm",
		})
	})
	defer ts.Close()

	cfg, err := client.GetConfig()
	if err != nil {
		t.Fatalf("GetConfig: %v", err)
	}
	if cfg == nil {
		t.Fatal("expected non-nil config")
	}
	if cfg.Protocol != "shadowsocks" {
		t.Errorf("protocol: got %q", cfg.Protocol)
	}
	if cfg.ServerPort != 111 {
		t.Errorf("server_port: got %d", cfg.ServerPort)
	}
}

func TestGetConfig_NotModified(t *testing.T) {
	callCount := 0
	ts, client := newTestServer(func(w http.ResponseWriter, r *http.Request) {
		callCount++
		if callCount == 1 {
			w.Header().Set("ETag", `"etag-1"`)
			json.NewEncoder(w).Encode(NodeConfig{Protocol: "shadowsocks"})
			return
		}
		if r.Header.Get("If-None-Match") != `"etag-1"` {
			t.Errorf("expected If-None-Match header, got %q", r.Header.Get("If-None-Match"))
		}
		w.WriteHeader(http.StatusNotModified)
	})
	defer ts.Close()

	// Only application of the first response enables a conditional fetch.
	cfg, accept, err := client.FetchConfig(context.Background(), false)
	if err != nil || cfg == nil || accept == nil {
		t.Fatalf("first FetchConfig: err=%v cfg=%v", err, cfg)
	}
	accept()

	// Second call — should be 304
	cfg, err = client.GetConfig()
	if err != nil {
		t.Fatalf("second GetConfig: %v", err)
	}
	if cfg != nil {
		t.Error("expected nil config for 304")
	}
}

func TestGetSnapshotsDoNotAdvanceUnacceptedETags(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		get        func(*Client) (bool, error)
	}{
		{"config", `{"protocol":"shadowsocks"}`, func(c *Client) (bool, error) {
			cfg, err := c.GetConfig()
			return cfg != nil, err
		}},
		{"users", `{"users":[]}`, func(c *Client) (bool, error) {
			users, err := c.GetUsers()
			return users != nil && len(users) == 0, err
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ts, client := newTestServer(func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("If-None-Match") == `"candidate"` {
					w.WriteHeader(http.StatusNotModified)
					return
				}
				w.Header().Set("ETag", `"candidate"`)
				_, _ = w.Write([]byte(tc.body))
			})
			defer ts.Close()
			for i := 0; i < 2; i++ {
				if got, err := tc.get(client); err != nil || !got {
					t.Fatalf("fetch %d must return the unaccepted snapshot again (including an empty list): present=%v err=%v", i+1, got, err)
				}
			}
		})
	}
}

func TestSnapshotETagsCommitIndependently(t *testing.T) {
	ctx := context.Background()
	steps := []struct {
		path, match, tag, body string
	}{
		{"config", "", `"c1"`, `{"protocol":"shadowsocks"}`},
		{"user", "", `"u1"`, `{"users":[{"id":1,"uuid":"u1"}]}`},
		{"config", `"c1"`, `"bad-config"`, `{"protocol":`},
		{"user", `"u1"`, `"bad-users"`, `{"users":null}`},
		{"config", `"c1"`, `"c2"`, `{"protocol":"shadowsocks","server_port":123}`},
		{"user", `"u1"`, `"u2"`, `{"users":[]}`},
		{"user", `"u1"`, `"u2"`, `{"users":[]}`},
		{"config", `"c1"`, `"c3"`, `{"protocol":"shadowsocks","server_port":124}`},
		{"user", `"u2"`, "", ""},
		{"config", `"c3"`, "", ""},
	}
	i := 0
	ts, c := newTestServer(func(w http.ResponseWriter, r *http.Request) {
		s := steps[i]
		i++
		if r.URL.Path != "/api/v2/server/"+s.path || r.Header.Get("If-None-Match") != s.match {
			t.Errorf("step %d: unexpected path/validator: %s %q", i, r.URL.Path, r.Header.Get("If-None-Match"))
		}
		if s.body == "" {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("ETag", s.tag)
		_, _ = w.Write([]byte(s.body))
	})
	defer ts.Close()
	getConfig := func() func() {
		t.Helper()
		_, accept, err := c.FetchConfig(ctx, false)
		if err != nil || accept == nil {
			t.Fatalf("config candidate: %v", err)
		}
		return accept
	}
	getUsers := func(want int) func() {
		t.Helper()
		users, accept, err := c.FetchUsers(ctx, false)
		if err != nil || accept == nil || users == nil || len(users) != want {
			t.Fatalf("user candidate: got %+v, want %d users, err=%v", users, want, err)
		}
		return accept
	}
	getConfig()()
	getUsers(1)()
	if _, accept, err := c.FetchConfig(ctx, false); err == nil || accept != nil {
		t.Fatal("bad config must not be accepted")
	}
	if _, accept, err := c.FetchUsers(ctx, false); err == nil || accept != nil {
		t.Fatal("null users must not be accepted as an empty list")
	}
	old := getConfig()
	_ = getUsers(0) // First application fails; the same empty list must be fetched again.
	getUsers(0)()
	getConfig()()
	old() // A late acknowledgement cannot replace a newer one.
	if users, accept, err := c.FetchUsers(ctx, false); users != nil || accept != nil || err != nil {
		t.Fatal("applied empty user snapshot should support 304")
	}
	if cfg, accept, err := c.FetchConfig(ctx, false); cfg != nil || accept != nil || err != nil {
		t.Fatal("latest applied config should support 304")
	}
}

func TestGetConfig_ServerError(t *testing.T) {
	ts, client := newTestServer(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		w.Write([]byte("internal error"))
	})
	defer ts.Close()

	_, err := client.GetConfig()
	if err == nil {
		t.Fatal("expected error for 500 response")
	}
}

func TestGetUsers_Success(t *testing.T) {
	ts, client := newTestServer(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v2/server/user" {
			t.Errorf("unexpected path: %s", r.URL.Path)
		}
		w.Header().Set("ETag", `"users-etag-1"`)
		json.NewEncoder(w).Encode(UsersResponse{
			Users: []User{
				{ID: 1, UUID: "uuid-1", SpeedLimit: 3, DeviceLimit: 2},
				{ID: 2, UUID: "uuid-2", SpeedLimit: 0, DeviceLimit: 0},
			},
		})
	})
	defer ts.Close()

	users, err := client.GetUsers()
	if err != nil {
		t.Fatalf("GetUsers: %v", err)
	}
	if len(users) != 2 {
		t.Fatalf("users count: got %d", len(users))
	}
	if users[0].UUID != "uuid-1" {
		t.Errorf("user[0].uuid: got %q", users[0].UUID)
	}
}

func TestGetUsers_NotModified(t *testing.T) {
	callCount := 0
	ts, client := newTestServer(func(w http.ResponseWriter, r *http.Request) {
		callCount++
		if callCount == 1 {
			w.Header().Set("ETag", `"u-etag"`)
			json.NewEncoder(w).Encode(UsersResponse{Users: []User{{ID: 1, UUID: "u1"}}})
			return
		}
		if got := r.Header.Get("If-None-Match"); got != `"u-etag"` {
			t.Errorf("user validator = %q, want accepted ETag", got)
		}
		w.WriteHeader(http.StatusNotModified)
	})
	defer ts.Close()

	users, accept, err := client.FetchUsers(context.Background(), false)
	if err != nil || len(users) != 1 || accept == nil {
		t.Fatalf("first FetchUsers: got %d users, err=%v", len(users), err)
	}
	accept()
	users, err = client.GetUsers()
	if err != nil {
		t.Fatalf("second GetUsers: %v", err)
	}
	if users != nil {
		t.Error("expected nil for 304")
	}
}

func TestStringOrArrayDecodeHook(t *testing.T) {
	// Test case: []interface{} -> StringOrArray
	input := map[string]interface{}{
		"padding_scheme": []interface{}{"stop=8", "0=30-30", "1=100-400"},
	}

	type TestConfig struct {
		PaddingScheme StringOrArray `json:"padding_scheme"`
	}

	var cfg TestConfig
	if err := decodeWeakRaw(input, &cfg); err != nil {
		t.Fatalf("decodeWeakRaw failed: %v", err)
	}

	want := "stop=8\n0=30-30\n1=100-400"
	if string(cfg.PaddingScheme) != want {
		t.Errorf("got %q, want %q", cfg.PaddingScheme, want)
	}
}

func TestStringOrArrayDecodeHook_String(t *testing.T) {
	// Test case: string -> StringOrArray
	input := map[string]interface{}{
		"padding_scheme": "stop=8\n0=30-30",
	}

	type TestConfig struct {
		PaddingScheme StringOrArray `json:"padding_scheme"`
	}

	var cfg TestConfig
	if err := decodeWeakRaw(input, &cfg); err != nil {
		t.Fatalf("decodeWeakRaw failed: %v", err)
	}

	want := "stop=8\n0=30-30"
	if string(cfg.PaddingScheme) != want {
		t.Errorf("got %q, want %q", cfg.PaddingScheme, want)
	}
}

func TestReport_GeneratesIdempotencyKeyForTraffic(t *testing.T) {
	var headers []string
	var bodyIDs []string
	ts, client := newTestServer(func(w http.ResponseWriter, r *http.Request) {
		header := r.Header.Get("X-Report-Id")
		headers = append(headers, header)
		var body map[string]any
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Errorf("decode report body: %v", err)
		}
		id, _ := body["report_id"].(string)
		bodyIDs = append(bodyIDs, id)
		w.WriteHeader(http.StatusOK)
	})
	defer ts.Close()

	traffic := map[int][2]int64{1: {10, 20}}
	for i := 0; i < 2; i++ {
		if err := client.Report(traffic, nil, nil, 0, [2]uint64{}, [2]uint64{}, [2]uint64{}, nil); err != nil {
			t.Fatalf("Report: %v", err)
		}
	}
	if len(headers) != 2 || headers[0] == "" || headers[1] == "" {
		t.Fatalf("X-Report-Id missing: %v", headers)
	}
	if headers[0] != bodyIDs[0] || headers[1] != bodyIDs[1] {
		t.Fatalf("header/body report_id mismatch: headers=%v body=%v", headers, bodyIDs)
	}
	if headers[0] == headers[1] {
		t.Fatalf("report_id must be unique per report, got %q twice", headers[0])
	}

	// A report without traffic must not carry an idempotency key.
	if err := client.Report(nil, nil, nil, 0, [2]uint64{}, [2]uint64{}, [2]uint64{}, nil); err != nil {
		t.Fatalf("Report without traffic: %v", err)
	}
	if headers[2] != "" || bodyIDs[2] != "" {
		t.Fatalf("report without traffic must omit report_id, header=%q body=%q", headers[2], bodyIDs[2])
	}
}

func TestRedactURLErrorMasksToken(t *testing.T) {
	const secret = "super-secret-token"
	rawURL := "https://panel.example.com/api?token=" + secret + "&node_id=7"
	original := &url.Error{Op: "Get", URL: rawURL, Err: errors.New("connection refused")}

	redacted := redactURLError(original)
	msg := redacted.Error()
	if strings.Contains(msg, secret) {
		t.Fatalf("redacted error leaked token: %s", msg)
	}
	if !strings.Contains(msg, "token=***") {
		t.Fatalf("token was not masked: %s", msg)
	}
	if original.URL != rawURL {
		t.Fatal("redactURLError must not mutate the original url.Error")
	}

	wrapped := errors.New("request failed: https://panel.example.com/api?token=" + secret + "&node_id=7")
	if got := redactURLError(wrapped).Error(); strings.Contains(got, secret) || !strings.Contains(got, "token=***") {
		t.Fatalf("wrapped error not redacted: %s", got)
	}
}

// Panels sometimes serialize numeric user fields as strings; GetUsers must use
// the same weak decoding as the WS sync.users path instead of failing.
func TestGetUsers_WeakNumericStrings(t *testing.T) {
	ts, client := newTestServer(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"users":[{"id":"7","uuid":"uuid-7","speed_limit":"12","device_limit":"3"}]}`))
	})
	defer ts.Close()

	users, err := client.GetUsers()
	if err != nil {
		t.Fatalf("GetUsers: %v", err)
	}
	if len(users) != 1 {
		t.Fatalf("users count: got %d", len(users))
	}
	if users[0].ID != 7 || users[0].SpeedLimit != 12 || users[0].DeviceLimit != 3 {
		t.Fatalf("weak decode failed: %#v", users[0])
	}
}

// P1-9: the caller-provided report_id must be used verbatim so retries of the
// same traffic batch are idempotent on the panel.
func TestReportWithContextReusesProvidedReportID(t *testing.T) {
	var headers []string
	var bodyIDs []string
	ts, client := newTestServer(func(w http.ResponseWriter, r *http.Request) {
		headers = append(headers, r.Header.Get("X-Report-Id"))
		var body map[string]any
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Errorf("decode report body: %v", err)
		}
		id, _ := body["report_id"].(string)
		bodyIDs = append(bodyIDs, id)
		w.WriteHeader(http.StatusOK)
	})
	defer ts.Close()

	traffic := map[int][2]int64{1: {10, 20}}
	for i := 0; i < 2; i++ {
		if err := client.ReportWithContext(context.Background(), "batch-id-1", traffic, nil, nil, 0, [2]uint64{}, [2]uint64{}, [2]uint64{}, nil); err != nil {
			t.Fatalf("ReportWithContext: %v", err)
		}
	}
	if len(headers) != 2 || headers[0] != "batch-id-1" || headers[1] != "batch-id-1" {
		t.Fatalf("provided report_id not reused: headers=%v", headers)
	}
	if bodyIDs[0] != "batch-id-1" || bodyIDs[1] != "batch-id-1" {
		t.Fatalf("body report_id mismatch: %v", bodyIDs)
	}
}

// P1-6: ReportWithContext must honor caller cancellation instead of waiting
// for the client's 30s HTTP timeout.
func TestReportWithContextHonorsCancel(t *testing.T) {
	block := make(chan struct{})
	ts, client := newTestServer(func(w http.ResponseWriter, r *http.Request) {
		<-block
	})
	defer ts.Close()
	defer close(block)

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	start := time.Now()
	err := client.ReportWithContext(ctx, "", map[int][2]int64{1: {1, 1}}, nil, nil, 0, [2]uint64{}, [2]uint64{}, [2]uint64{}, nil)
	if err == nil {
		t.Fatal("expected context cancellation error")
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Fatalf("ReportWithContext ignored cancellation for %s", elapsed)
	}
}

// P2-9: a non-nil empty alive map must be serialized as {} (clear signal),
// while a nil map omits the field entirely.
func TestReportAliveEmptyVsNil(t *testing.T) {
	var bodies []map[string]json.RawMessage
	ts, client := newTestServer(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]json.RawMessage
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Errorf("decode report body: %v", err)
		}
		bodies = append(bodies, body)
		w.WriteHeader(http.StatusOK)
	})
	defer ts.Close()

	if err := client.Report(nil, map[int][]string{}, nil, 0, [2]uint64{}, [2]uint64{}, [2]uint64{}, nil); err != nil {
		t.Fatalf("Report with empty alive: %v", err)
	}
	raw, ok := bodies[0]["alive"]
	if !ok {
		t.Fatal("non-nil empty alive map must be present in the payload")
	}
	if string(raw) != "{}" {
		t.Fatalf("alive = %s, want {}", raw)
	}

	if err := client.Report(nil, nil, nil, 0, [2]uint64{}, [2]uint64{}, [2]uint64{}, nil); err != nil {
		t.Fatalf("Report with nil alive: %v", err)
	}
	if _, ok := bodies[1]["alive"]; ok {
		t.Fatal("nil alive map must omit the alive field")
	}
}
