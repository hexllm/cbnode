package panel

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"testing"
	"testing/iotest"
	"testing/synctest"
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

func TestGetMachineNodes_ValidInventory(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		want       []MachineNode
		baseConfig MachineBaseConfig
	}{
		{name: "empty", body: `{"nodes":[]}`, want: []MachineNode{}},
		{name: "surrounding whitespace", body: " \t\r\n{\"nodes\":[]}\n\t ", want: []MachineNode{}},
		{
			name: "populated",
			body: `{
				"nodes": [
					{"id":9,"type":"shadowsocks","name":"north"},
					{"id":2,"type":"trojan","name":"south"},
					{"id":5,"type":"anytls","name":""},
					{"id":1,"type":"snell","name":"west"}
				],
				"base_config":{"push_interval":30,"pull_interval":60}
			}`,
			want: []MachineNode{
				{ID: 9, Type: "shadowsocks", Name: "north"},
				{ID: 2, Type: "trojan", Name: "south"},
				{ID: 5, Type: "anytls", Name: ""},
				{ID: 1, Type: "snell", Name: "west"},
			},
			baseConfig: MachineBaseConfig{PushInterval: 30, PullInterval: 60, HasPushInterval: true, HasPullInterval: true},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ts, client := newTestServer(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodPost || r.URL.Path != "/api/v2/server/machine/nodes" || r.URL.RawQuery != "" {
					t.Error("expected POST to the machine nodes path without a query")
				}
				var auth map[string]any
				if err := json.NewDecoder(r.Body).Decode(&auth); err != nil {
					t.Errorf("decode request body: %v", err)
				} else if len(auth) != 3 || auth["token"] != "test-token" || auth["machine_id"] != float64(7) || auth["node_id"] != float64(1) {
					t.Error("expected only token, machine_id and node_id in the request body")
				}
				_, _ = w.Write([]byte(tc.body))
			})
			defer ts.Close()

			got, err := client.GetMachineNodes()
			if err != nil || got == nil {
				t.Fatalf("GetMachineNodes: response=%+v, err=%v", got, err)
			}
			if got.Nodes == nil || !slices.Equal(got.Nodes, tc.want) {
				t.Fatalf("nodes = %#v, want %#v", got.Nodes, tc.want)
			}
			if got.BaseConfig != tc.baseConfig {
				t.Fatalf("base_config = %+v, want %+v", got.BaseConfig, tc.baseConfig)
			}
		})
	}
}

func TestGetMachineNodes_RejectsInvalidInventory(t *testing.T) {
	for _, tc := range []struct{ name, body string }{
		{"missing nodes", `{}`},
		{"null nodes", `{"nodes":null}`},
		{"non-array nodes", `{"nodes":{}}`},
		{"null entry", `{"nodes":[null]}`},
		{"missing id", `{"nodes":[{"type":"trojan","name":"node"}]}`},
		{"null id", `{"nodes":[{"id":null,"type":"trojan","name":"node"}]}`},
		{"zero id", `{"nodes":[{"id":0,"type":"trojan","name":"node"}]}`},
		{"negative id", `{"nodes":[{"id":-2,"type":"trojan","name":"node"}]}`},
		{"string id", `{"nodes":[{"id":"2","type":"trojan","name":"node"}]}`},
		{"decimal id", `{"nodes":[{"id":2.0,"type":"trojan","name":"node"}]}`},
		{"exponent id", `{"nodes":[{"id":2e0,"type":"trojan","name":"node"}]}`},
		{"missing type", `{"nodes":[{"id":2,"name":"node"}]}`},
		{"missing name", `{"nodes":[{"id":2,"type":"trojan"}]}`},
		{"null name", `{"nodes":[{"id":2,"type":"trojan","name":null}]}`},
		{"unsupported type after valid entry", `{"nodes":[{"id":1,"type":"trojan","name":"first"},{"id":2,"type":"synthetic-inventory-marker","name":"second"}]}`},
		{"duplicate id across types", `{"nodes":[{"id":1,"type":"trojan","name":"first"},{"id":1,"type":"snell","name":"second"}]}`},
		{"incomplete response", `{"nodes":[]`},
		{"trailing response data", `{"nodes":[]} {}`},
		{"invalid base config", `{"nodes":[],"base_config":"synthetic-inventory-marker"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ts, client := newTestServer(func(w http.ResponseWriter, r *http.Request) {
				_, _ = w.Write([]byte(tc.body))
			})
			defer ts.Close()

			got, err := client.GetMachineNodes()
			if err == nil || got != nil {
				t.Fatalf("invalid inventory must return an error and no response (error=%t, response=%t)", err != nil, got != nil)
			}
			if msg := err.Error(); strings.Contains(msg, "test-token") || strings.Contains(msg, "synthetic-inventory-marker") || strings.Contains(msg, tc.body) {
				t.Fatal("inventory error echoed request credentials or response data")
			}
		})
	}
}

func TestReportMachineStatus_RequestShape(t *testing.T) {
	for _, tc := range []struct {
		name   string
		netOut float64
	}{
		{"with net", 12.5},
		{"without net", -1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			want := map[string]any{
				"token":      "test-token",
				"machine_id": float64(7),
				"node_id":    float64(1),
				"cpu":        10.5,
				"mem":        map[string]any{"total": float64(100), "used": float64(50)},
				"swap":       map[string]any{"total": float64(20), "used": float64(2)},
				"disk":       map[string]any{"total": float64(200), "used": float64(80)},
				"version":    "v1.2.3",
			}
			if tc.netOut >= 0 {
				want["net"] = map[string]any{"in_speed": float64(0), "out_speed": tc.netOut}
			}
			ts, client := newTestServer(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodPost || r.URL.Path != "/api/v2/server/machine/status" || r.URL.RawQuery != "" {
					t.Error("expected POST to the machine status path without a query")
				}
				var payload map[string]any
				if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
					t.Errorf("decode request body: %v", err)
				} else if !reflect.DeepEqual(payload, want) {
					t.Error("unexpected machine status request payload")
				}
				w.WriteHeader(http.StatusOK)
			})
			defer ts.Close()

			if err := client.ReportMachineStatus(10.5, [2]uint64{100, 50}, [2]uint64{20, 2}, [2]uint64{200, 80}, 0, tc.netOut, "v1.2.3"); err != nil {
				t.Fatalf("ReportMachineStatus: %v", err)
			}
		})
	}
}

type machineRoundTripFunc func(*http.Request) (*http.Response, error)

func (f machineRoundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.Body != nil {
		defer r.Body.Close()
	}
	return f(r)
}

func TestMachineRESTContextsHonorCancel(t *testing.T) {
	for _, tc := range []struct {
		name string
		call func(*Client, context.Context) error
	}{
		{"nodes", func(c *Client, ctx context.Context) error {
			_, err := c.GetMachineNodesContext(ctx)
			return err
		}},
		{"status", func(c *Client, ctx context.Context) error {
			return c.ReportMachineStatusContext(ctx, 0, [2]uint64{}, [2]uint64{}, [2]uint64{}, -1, -1, "v1.2.3")
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			called := false
			client := NewClient(ClientConfig{URL: "https://panel.invalid", Token: "test-token", MachineID: 7})
			client.httpClient = &http.Client{Transport: machineRoundTripFunc(func(r *http.Request) (*http.Response, error) {
				called = true
				if r.Context() != ctx {
					t.Error("transport did not receive the caller's context")
				}
				cancel()
				if err := r.Context().Err(); err != nil {
					return nil, err
				}
				return nil, errors.New("transport did not receive cancellation")
			})}
			if err := tc.call(client, ctx); !called || !errors.Is(err, context.Canceled) {
				t.Fatalf("transport called=%t, request error=%v, want context.Canceled", called, err)
			}
		})
	}
}

func TestMachineRESTStatusReadInterrupted(t *testing.T) {
	for _, endpoint := range []struct {
		name string
		call func(*testing.T, *Client) error
	}{
		{"nodes", func(t *testing.T, c *Client) error {
			got, err := c.GetMachineNodesContext(context.Background())
			if got != nil {
				t.Error("interrupted response returned an inventory")
			}
			return err
		}},
		{"status", func(_ *testing.T, c *Client) error {
			return c.ReportMachineStatusContext(context.Background(), 0, [2]uint64{}, [2]uint64{}, [2]uint64{}, -1, -1, "v1.2.3")
		}},
	} {
		for _, tc := range []struct {
			name  string
			cause error
		}{
			{"cancel", context.Canceled},
			{"deadline", context.DeadlineExceeded},
		} {
			t.Run(endpoint.name+"/"+tc.name, func(t *testing.T) {
				const partial = "synthetic-partial-body"
				const readDetail = "synthetic-read-detail"
				readErr := fmt.Errorf("%s: %w", readDetail, tc.cause)
				client := NewClient(ClientConfig{URL: "https://panel.invalid", Token: "test-token", MachineID: 7})
				client.httpClient = &http.Client{Transport: machineRoundTripFunc(func(*http.Request) (*http.Response, error) {
					return &http.Response{
						StatusCode: http.StatusServiceUnavailable,
						Body:       io.NopCloser(io.MultiReader(strings.NewReader(partial), iotest.ErrReader(readErr))),
					}, nil
				})}

				err := endpoint.call(t, client)
				if err == nil || !strings.Contains(err.Error(), "status 503") {
					t.Fatal("response error must preserve HTTP status 503")
				}
				if !errors.Is(err, tc.cause) {
					t.Errorf("response error must preserve %v", tc.cause)
				}
				if strings.Contains(err.Error(), partial) || strings.Contains(err.Error(), readDetail) {
					t.Error("response error echoed body data or read-error details")
				}
			})
		}
	}
}

func TestGetMachineNodesContextCanceledWhileReading(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	client := NewClient(ClientConfig{URL: "https://panel.invalid", Token: "test-token", MachineID: 7})
	client.httpClient = &http.Client{Transport: machineRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		cancel()
		readErr := r.Context().Err()
		if readErr == nil {
			return nil, errors.New("transport did not receive cancellation")
		}
		return &http.Response{
			StatusCode: http.StatusOK,
			Body:       io.NopCloser(iotest.ErrReader(readErr)),
		}, nil
	})}

	got, err := client.GetMachineNodesContext(ctx)
	if got != nil || !errors.Is(err, context.Canceled) {
		t.Fatalf("response=%+v, error=%v, want nil response and context.Canceled", got, err)
	}
}

func TestReadMachineNodesBody(t *testing.T) {
	const limit = 4
	for _, tc := range []struct {
		name, input string
		unread      int
	}{
		{"EOF before limit", "abc", 0},
		{"exact limit", "abcd", 0},
		{"one byte over limit", "abcde", 0},
		{"stop at limit plus one", "abcdef", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := strings.NewReader(tc.input)
			got, err := readMachineNodesBody(r, limit)
			if len(tc.input) > limit {
				if got != nil || err == nil || !strings.Contains(err.Error(), "exceeds 4 bytes") {
					t.Fatal("oversize body must return a size error and no bytes")
				}
			} else if err != nil || string(got) != tc.input {
				t.Fatal("body ending at or before the limit must be read completely")
			}
			if r.Len() != tc.unread {
				t.Errorf("unread bytes = %d, want %d", r.Len(), tc.unread)
			}
		})
	}

	t.Run("read error", func(t *testing.T) {
		r := io.MultiReader(strings.NewReader("abc"), iotest.ErrReader(context.DeadlineExceeded))
		if got, err := readMachineNodesBody(r, limit); got != nil || !errors.Is(err, context.DeadlineExceeded) {
			t.Fatal("interrupted read must preserve the deadline error and discard bytes")
		}
	})
}

type machineReadFunc func([]byte) (int, error)

func (f machineReadFunc) Read(p []byte) (int, error) { return f(p) }

type handshakeCleanupBody struct {
	io.Reader
	onClose func()
}

func (b handshakeCleanupBody) Close() error {
	b.onClose()
	return nil
}

func TestHandshakeContextCleanup(t *testing.T) {
	for _, tc := range []struct {
		name            string
		waitForDeadline bool
		cancelOnClose   bool
		wantErr         error
	}{
		{name: "before_deadline"},
		{name: "deadline_during_drain", waitForDeadline: true, wantErr: context.DeadlineExceeded},
		{name: "canceled_during_close", cancelOnClose: true, wantErr: context.Canceled},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithTimeout(context.Background(), time.Second)
				defer cancel()

				// Supply the complete JSON before the trailing bytes that cleanup reads.
				jsonBody := strings.NewReader(`{"settings":{"push_interval":17}}`)
				tail := strings.NewReader(strings.Repeat(" ", 513))
				drainAttempted, closeCalls := false, 0
				client := NewClient(ClientConfig{URL: "https://panel.invalid", MachineID: 7})
				client.httpClient = &http.Client{Transport: machineRoundTripFunc(func(r *http.Request) (*http.Response, error) {
					return &http.Response{
						StatusCode: http.StatusOK,
						Body: handshakeCleanupBody{
							Reader: io.MultiReader(jsonBody, machineReadFunc(func(p []byte) (int, error) {
								drainAttempted = true
								if tc.waitForDeadline {
									<-r.Context().Done()
									return 0, r.Context().Err()
								}
								return tail.Read(p)
							})),
							onClose: func() {
								closeCalls++
								if tc.cancelOnClose {
									cancel()
								}
							},
						},
					}, nil
				})}

				hs, err := client.HandshakeContext(ctx)
				if !drainAttempted || closeCalls != 1 {
					t.Errorf("response cleanup: drain attempted=%t, close calls=%d", drainAttempted, closeCalls)
				}
				if !tc.waitForDeadline && tail.Len() != 1 {
					t.Errorf("trailing bytes remaining=%d, want 1 after bounded cleanup", tail.Len())
				}
				if tc.wantErr != nil {
					if hs != nil || !errors.Is(err, tc.wantErr) {
						t.Fatalf("snapshot present=%t, error=%v, want nil snapshot and %v", hs != nil, err, tc.wantErr)
					}
					return
				}
				if err != nil || hs == nil || hs.Settings.PushInterval != 17 {
					t.Fatalf("handshake response=%+v, error=%v, want push interval 17", hs, err)
				}
			})
		})
	}
}

type handshakeDeadlineContext struct {
	context.Context
	deadline time.Time
}

func (c handshakeDeadlineContext) Deadline() (time.Time, bool) {
	return c.deadline, true
}

func TestHandshakeContextDeadlineClock(t *testing.T) {
	for _, tc := range []struct {
		name    string
		offset  time.Duration
		wantErr error
	}{
		{name: "before_deadline", offset: -time.Nanosecond},
		{name: "at_deadline", wantErr: context.DeadlineExceeded},
		{name: "after_deadline", offset: time.Nanosecond, wantErr: context.DeadlineExceeded},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				// Model a deadline whose cancellation callback has not run yet.
				parent, cancel := context.WithCancel(context.Background())
				defer cancel()
				deadline := time.Now().Add(time.Second)
				ctx := handshakeDeadlineContext{Context: parent, deadline: deadline}

				client := NewClient(ClientConfig{URL: "https://panel.invalid", MachineID: 7})
				client.httpClient = &http.Client{Transport: machineRoundTripFunc(func(*http.Request) (*http.Response, error) {
					return &http.Response{
						StatusCode: http.StatusOK,
						Body: handshakeCleanupBody{
							Reader: strings.NewReader(`{"settings":{"push_interval":17}}`),
							onClose: func() {
								time.Sleep(time.Until(deadline.Add(tc.offset)))
							},
						},
					}, nil
				})}

				hs, err := client.HandshakeContext(ctx)
				if got := time.Since(deadline); got != tc.offset {
					t.Fatalf("offset from deadline after cleanup=%v, want %v", got, tc.offset)
				}
				select {
				case <-ctx.Done():
					t.Fatal("context signaled cancellation before the handshake returned")
				default:
				}
				if tc.wantErr != nil {
					if hs != nil || !errors.Is(err, tc.wantErr) {
						t.Fatalf("snapshot present=%t, error=%v, want nil snapshot and %v", hs != nil, err, tc.wantErr)
					}
					return
				}
				if err != nil || hs == nil || hs.Settings.PushInterval != 17 {
					t.Fatalf("handshake response=%+v, error=%v, want push interval 17", hs, err)
				}
			})
		})
	}
}

func TestGetMachineNodesRejectsReadErrorWithCompleteJSON(t *testing.T) {
	const body = `{"nodes":[]}`
	reader := strings.NewReader(body)
	client := NewClient(ClientConfig{URL: "https://panel.invalid", Token: "test-token", MachineID: 7})
	client.httpClient = &http.Client{Transport: machineRoundTripFunc(func(*http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: http.StatusOK,
			Body: io.NopCloser(machineReadFunc(func(p []byte) (int, error) {
				n, err := reader.Read(p)
				if n > 0 && reader.Len() == 0 {
					return n, io.ErrUnexpectedEOF
				}
				return n, err
			})),
		}, nil
	})}
	if got, err := client.GetMachineNodes(); got != nil || err == nil {
		t.Fatal("a complete JSON prefix with a read error must not yield an inventory")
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

// P2 J1b: Report must expose a machine-checkable HTTP status error so the
// service can tell a terminal 4xx (disabled/migrated node) from a retryable
// 5xx/network failure. Error text stays compatible with the previous format.
func TestReportHTTPStatusError(t *testing.T) {
	for _, code := range []int{400, 403, 404, 408, 429, 500} {
		t.Run(fmt.Sprint(code), func(t *testing.T) {
			ts, client := newTestServer(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/api/v2/server/report" {
					t.Errorf("unexpected path: %s", r.URL.Path)
				}
				w.WriteHeader(code)
				_, _ = w.Write([]byte("denied"))
			})
			defer ts.Close()

			err := client.Report(map[int][2]int64{1: {10, 20}}, nil, nil, 0,
				[2]uint64{}, [2]uint64{}, [2]uint64{}, nil)
			var statusErr *HTTPStatusError
			if !errors.As(err, &statusErr) {
				t.Fatalf("Report error = %v, want *HTTPStatusError", err)
			}
			if statusErr.StatusCode != code {
				t.Fatalf("StatusCode = %d, want %d", statusErr.StatusCode, code)
			}
			if got, want := err.Error(), fmt.Sprintf("status %d: denied", code); got != want {
				t.Fatalf("error text = %q, want %q", got, want)
			}
		})
	}
}
