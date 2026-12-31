package panel

import (
	"bytes"
	"context"
	cryptorand "crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/go-viper/mapstructure/v2"
	"github.com/hexllm/cbnode/internal/nlog"
)

var (
	trafficMapPool = sync.Pool{New: func() interface{} { return make(map[string][2]int64) }}
	aliveMapPool   = sync.Pool{New: func() interface{} { return make(map[string][]string) }}
	onlineMapPool  = sync.Pool{New: func() interface{} { return make(map[string]int) }}
)

// Client communicates with the CloudBox panel API using machine-level
// authentication (machine_id + token).
type Client struct {
	baseURL    string
	token      string
	nodeID     int
	machineID  int
	httpClient *http.Client

	configETag appliedETag
	userETag   appliedETag

	apiSuccess atomic.Uint64
	apiFailure atomic.Uint64
}

// ClientConfig carries the panel endpoint and machine auth binding for a client.
type ClientConfig struct {
	URL       string
	Token     string
	NodeID    int
	MachineID int
}

// NewClient creates a new panel API client.
func NewClient(cfg ClientConfig) *Client {
	return &Client{
		baseURL:   strings.TrimRight(cfg.URL, "/"),
		token:     cfg.Token,
		nodeID:    cfg.NodeID,
		machineID: cfg.MachineID,
		httpClient: &http.Client{
			Timeout: 30 * time.Second,
			Transport: &http.Transport{
				MaxIdleConns:        10,
				MaxIdleConnsPerHost: 10,
				IdleConnTimeout:     90 * time.Second,
			},
		},
	}
}

// ForNode returns a new client bound to a specific node_id, sharing the
// same base URL, auth and HTTP transport. ETags and metric counters start fresh.
func (c *Client) ForNode(nodeID int) *Client {
	return &Client{
		baseURL:    c.baseURL,
		token:      c.token,
		nodeID:     nodeID,
		machineID:  c.machineID,
		httpClient: c.httpClient,
	}
}

// Handshake calls the new v2 API to get WS config + initial data in one shot.
func (c *Client) Handshake() (*HandshakeResponse, error) {
	return c.HandshakeContext(context.Background())
}

// HandshakeContext is Handshake bound to ctx.
func (c *Client) HandshakeContext(ctx context.Context) (snapshot *HandshakeResponse, err error) {
	resp, err := c.doRequestWithHeadersContext(ctx, "POST", "/api/v2/server/handshake", nil, "", nil)
	if err != nil {
		return nil, fmt.Errorf("handshake: %w", err)
	}
	defer func() {
		drainAndClose(resp.Body)
		if err != nil {
			return
		}
		// The request can end during cleanup even after a successful decode.
		// Check the clock too, in case the deadline callback has not run yet.
		if ctxErr := ctx.Err(); ctxErr != nil {
			snapshot, err = nil, fmt.Errorf("handshake: %w", ctxErr)
		} else if deadline, ok := ctx.Deadline(); ok && time.Until(deadline) <= 0 {
			snapshot, err = nil, fmt.Errorf("handshake: %w", context.DeadlineExceeded)
		}
	}()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return nil, fmt.Errorf("handshake status %d: %s", resp.StatusCode, body)
	}

	var hs HandshakeResponse
	if err := json.NewDecoder(resp.Body).Decode(&hs); err != nil {
		return nil, fmt.Errorf("decode handshake: %w", err)
	}
	return &hs, nil
}

// Report sends consolidated traffic + alive + status data to the panel.
// The optional metrics map allows the node to submit richer telemetry
// (active connections, per-core CPU, GC stats, limiter hits, etc.)
// without changing the core schema of status.
func (c *Client) Report(traffic map[int][2]int64, alive map[int][]string, online map[int]int,
	cpu float64, mem, swap, disk [2]uint64,
	metrics map[string]interface{},
) error {
	return c.ReportWithContext(context.Background(), "", traffic, alive, online, cpu, mem, swap, disk, metrics)
}

// ReportWithContext is Report bound to ctx. A non-empty reportID is reused as
// the batch idempotency key so retries of the same traffic batch carry the
// same report_id; an empty id is generated per call when traffic is present.
func (c *Client) ReportWithContext(ctx context.Context, reportID string, traffic map[int][2]int64, alive map[int][]string, online map[int]int,
	cpu float64, mem, swap, disk [2]uint64,
	metrics map[string]interface{},
) error {
	payload := make(map[string]interface{})

	if len(traffic) > 0 {
		t := trafficMapPool.Get().(map[string][2]int64)
		for uid, d := range traffic {
			t[strconv.Itoa(uid)] = d
		}
		payload["traffic"] = t
		defer func() {
			for k := range t {
				delete(t, k)
			}
			trafficMapPool.Put(t)
		}()
	}

	// alive != nil means the tracker explicitly wants this snapshot reported,
	// including the empty map that clears all devices on the panel. Only a nil
	// map (unchanged/not initialized) omits the field.
	if alive != nil {
		a := aliveMapPool.Get().(map[string][]string)
		for uid, ips := range alive {
			a[strconv.Itoa(uid)] = ips
		}
		payload["alive"] = a
		defer func() {
			for k := range a {
				delete(a, k)
			}
			aliveMapPool.Put(a)
		}()
	}

	if len(online) > 0 {
		o := onlineMapPool.Get().(map[string]int)
		for uid, count := range online {
			o[strconv.Itoa(uid)] = count
		}
		payload["online"] = o
		defer func() {
			for k := range o {
				delete(o, k)
			}
			onlineMapPool.Put(o)
		}()
	}

	status := map[string]interface{}{
		"cpu":  cpu,
		"mem":  map[string]interface{}{"total": mem[0], "used": mem[1]},
		"swap": map[string]interface{}{"total": swap[0], "used": swap[1]},
		"disk": map[string]interface{}{"total": disk[0], "used": disk[1]},
	}
	payload["status"] = status

	if len(metrics) > 0 {
		payload["metrics"] = metrics
	}

	headers := map[string]string(nil)
	if len(traffic) > 0 {
		if reportID == "" {
			reportID = newReportID(c.nodeID)
		}
		payload["report_id"] = reportID
		headers = map[string]string{"X-Report-Id": reportID}
	}

	return c.postJSONWithHeadersContext(ctx, "/api/v2/server/report", payload, headers)
}

// newReportID produces a unique idempotency key for a traffic-bearing report.
// The nanosecond timestamp and random suffix keep concurrent reports distinct
// even when the panel retries or the node id is reused.
func newReportID(nodeID int) string {
	var suffix [4]byte
	if _, err := cryptorand.Read(suffix[:]); err != nil {
		// crypto/rand failure is essentially impossible on Linux; the
		// nanosecond component still keeps ids unique per call.
		for i := range suffix {
			suffix[i] = 0
		}
	}
	return fmt.Sprintf("%d-%d-%x", nodeID, time.Now().UnixNano(), suffix)
}

var (
	tokenInErrorRE = regexp.MustCompile(`token=[^&\s"']+`)
	tokenQueryRE   = regexp.MustCompile(`(^|&)token=[^&]*`)
)

// redactURLError masks the machine token in *url.Error values (and in any
// wrapped error text) so request failures can be logged without leaking it.
func redactURLError(err error) error {
	if err == nil {
		return nil
	}
	var urlErr *url.Error
	if errors.As(err, &urlErr) {
		cloned := *urlErr
		cloned.URL = redactTokenInURL(urlErr.URL)
		return &cloned
	}
	if msg := err.Error(); tokenInErrorRE.MatchString(msg) {
		return errors.New(tokenInErrorRE.ReplaceAllString(msg, "token=***"))
	}
	return err
}

func redactTokenInURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return tokenInErrorRE.ReplaceAllString(raw, "token=***")
	}
	if u.Query().Get("token") == "" {
		return raw
	}
	// Keep the replacement literal (***) rather than percent-encoding it, so
	// logs remain easy to grep while the value is unmistakably masked.
	u.RawQuery = tokenQueryRE.ReplaceAllString(u.RawQuery, "${1}token=***")
	return u.String()
}

// certConfigLegacyKeysHook restores the legacy "mode"/"cert_domain" keys that
// CertConfig.UnmarshalJSON accepts but the mapstructure path (json tags only)
// would silently drop. It fires for map → CertConfig decodes and rewrites the
// fallback keys onto the canonical ones without mutating the caller's map.
func certConfigLegacyKeysHook(f, t reflect.Type, v interface{}) (interface{}, error) {
	if t != reflect.TypeOf(CertConfig{}) {
		return v, nil
	}
	m, ok := v.(map[string]interface{})
	if !ok {
		return v, nil
	}
	str := func(key string) string {
		s, _ := m[key].(string)
		return s
	}
	needMode := str("cert_mode") == "" && str("mode") != ""
	needDomain := str("domain") == "" && str("cert_domain") != ""
	if !needMode && !needDomain {
		return v, nil
	}
	copied := make(map[string]interface{}, len(m)+2)
	for k, val := range m {
		copied[k] = val
	}
	if needMode {
		copied["cert_mode"] = m["mode"]
	}
	if needDomain {
		copied["domain"] = m["cert_domain"]
	}
	return copied, nil
}

// phpEmptyArrayHook treats PHP's empty-array encoding ([]) as the zero value
// for object-typed config fields (base_config, cert_config, multiplex, the
// network/tls settings maps). Without it mapstructure would try to decode a
// slice into a struct/map and reject the whole config.
func phpEmptyArrayHook(f, t reflect.Type, v interface{}) (interface{}, error) {
	rv := reflect.ValueOf(v)
	if rv.Kind() != reflect.Slice || rv.Len() != 0 {
		return v, nil
	}
	switch t {
	case reflect.TypeOf(WSConfig{}), reflect.TypeOf(BaseConfig{}),
		reflect.TypeOf(CertConfig{}), reflect.TypeOf(MultiplexConfig{}):
		return reflect.Zero(t).Interface(), nil
	}
	if t.Kind() == reflect.Ptr {
		switch t.Elem() {
		case reflect.TypeOf(WSConfig{}), reflect.TypeOf(BaseConfig{}),
			reflect.TypeOf(CertConfig{}), reflect.TypeOf(MultiplexConfig{}):
			return reflect.Zero(t).Interface(), nil
		}
	}
	if t.Kind() == reflect.Map {
		return reflect.Zero(t).Interface(), nil
	}
	return v, nil
}

// decodeWeakRaw decodes an interface (from JSON map) into a struct using weak type conversion.
func decodeWeakRaw(input map[string]interface{}, output interface{}) error {
	config := &mapstructure.DecoderConfig{
		Metadata:         nil,
		Result:           output,
		WeaklyTypedInput: true,
		TagName:          "json",
		DecodeHook: mapstructure.ComposeDecodeHookFunc(
			phpEmptyArrayHook,
			certConfigLegacyKeysHook,
			func(f, t reflect.Type, v interface{}) (interface{}, error) {
				// Handle []interface{} -> StringOrArray
				if t == reflect.TypeOf(StringOrArray("")) && f.Kind() == reflect.Slice {
					arr, _ := v.([]interface{})
					var strs []string
					for _, x := range arr {
						if s, ok := x.(string); ok {
							strs = append(strs, s)
						}
					}
					return StringOrArray(strings.Join(strs, "\n")), nil
				}
				return v, nil
			},
			mapstructure.StringToSliceHookFunc(","),
		),
	}
	decoder, _ := mapstructure.NewDecoder(config)
	return decoder.Decode(input)
}

// appliedETag stores only the validator for the currently installed REST
// representation. A fetch returns a commit callback, not a new validator.
// Revisions protect against late accepts and against a WS update changing the
// representation while the HTTP request is in flight.
type appliedETag struct {
	mu       sync.Mutex
	tag      string
	issued   uint64
	accepted uint64
}

func (e *appliedETag) begin() (string, uint64) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.issued++
	return e.tag, e.issued
}

func (e *appliedETag) accept(seq uint64, tag string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if seq > e.accepted {
		e.tag, e.accepted = tag, seq
	}
}

func (e *appliedETag) invalidate() {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.issued++
	e.tag, e.accepted = "", e.issued
}

// InvalidateConfigETag/InvalidateUsersETag are used when the installed state
// no longer matches the corresponding REST representation.
func (c *Client) InvalidateConfigETag() { c.configETag.invalidate() }
func (c *Client) InvalidateUsersETag()  { c.userETag.invalidate() }

// GetConfig fetches node configuration without accepting its ETag.
func (c *Client) GetConfig() (*NodeConfig, error) {
	return c.GetConfigContext(context.Background())
}

func (c *Client) GetConfigContext(ctx context.Context) (*NodeConfig, error) {
	cfg, _, err := c.FetchConfig(ctx, false)
	return cfg, err
}

// FetchConfig returns a REST candidate and its accept callback. A 304 has no
// candidate. Full requests are used when the caller needs a fresh snapshot.
func (c *Client) FetchConfig(ctx context.Context, full bool) (*NodeConfig, func(), error) {
	cfg, accept, err := fetchSnapshot(ctx, c, "/api/v2/server/config", &c.configETag, full, func(raw map[string]any) (*NodeConfig, error) {
		var cfg NodeConfig
		if err := decodeWeakRaw(raw, &cfg); err != nil {
			return nil, fmt.Errorf("weak decode config: %w", err)
		}
		if cfg.Protocol == "" {
			return nil, errors.New("invalid config: missing protocol")
		}
		return &cfg, nil
	})
	if err != nil {
		return nil, nil, fmt.Errorf("get config: %w", err)
	}
	return cfg, accept, nil
}

// GetUsers fetches available users without accepting their ETag.
func (c *Client) GetUsers() ([]User, error) {
	return c.GetUsersContext(context.Background())
}

func (c *Client) GetUsersContext(ctx context.Context) ([]User, error) {
	users, _, err := c.FetchUsers(ctx, false)
	return users, err
}

// FetchUsers is the user equivalent of FetchConfig. Only an explicit empty
// list is a valid empty snapshot; missing/null users are not a revocation.
func (c *Client) FetchUsers(ctx context.Context, full bool) ([]User, func(), error) {
	users, accept, err := fetchSnapshot(ctx, c, "/api/v2/server/user", &c.userETag, full, func(raw map[string]any) ([]User, error) {
		if _, ok := raw["users"].([]any); !ok {
			return nil, errors.New("invalid users snapshot: expected users list")
		}
		var out UsersResponse
		// Retain weak conversion of numeric user fields for older panels.
		if err := decodeWeakRaw(raw, &out); err != nil {
			return nil, fmt.Errorf("weak decode users: %w", err)
		}
		if out.Users == nil {
			out.Users = []User{}
		}
		return out.Users, nil
	})
	if err != nil {
		return nil, nil, fmt.Errorf("get users: %w", err)
	}
	return users, accept, nil
}

func fetchSnapshot[T any](ctx context.Context, c *Client, path string, validator *appliedETag, full bool, decode func(map[string]any) (T, error)) (T, func(), error) {
	var zero T
	etag, seq := validator.begin()
	if full {
		etag = ""
	}
	resp, err := c.doRequestWithHeadersContext(ctx, "GET", path, nil, etag, nil)
	if err != nil {
		return zero, nil, err
	}
	defer drainAndClose(resp.Body)
	if resp.StatusCode == http.StatusNotModified && etag != "" {
		return zero, nil, nil
	}
	if resp.StatusCode != http.StatusOK {
		return zero, nil, fmt.Errorf("unexpected HTTP status %d", resp.StatusCode)
	}
	var raw map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&raw); err != nil {
		return zero, nil, fmt.Errorf("decode response: %w", err)
	}
	value, err := decode(raw)
	if err != nil {
		return zero, nil, err
	}
	tag := resp.Header.Get("ETag")
	return value, func() { validator.accept(seq, tag) }, nil
}

// maxMachineNodesResponseBytes is the response body limit for the machine nodes endpoint.
const maxMachineNodesResponseBytes = 10 << 20

// GetMachineNodes fetches the list of active nodes bound to this machine.
func (c *Client) GetMachineNodes() (*MachineNodesResponse, error) {
	return c.GetMachineNodesContext(context.Background())
}

// GetMachineNodesContext is GetMachineNodes bound to ctx.
func (c *Client) GetMachineNodesContext(ctx context.Context) (*MachineNodesResponse, error) {
	resp, err := c.doRequestWithHeadersContext(ctx, "POST", "/api/v2/server/machine/nodes", nil, "", nil)
	if err != nil {
		return nil, fmt.Errorf("get machine nodes: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, readHTTPStatusError(resp, "machine nodes status")
	}

	body, err := readMachineNodesBody(resp.Body, maxMachineNodesResponseBytes)
	if err != nil {
		return nil, fmt.Errorf("read machine nodes: %w", err)
	}
	var wire struct {
		Nodes []struct {
			ID   *int    `json:"id"`
			Type *string `json:"type"`
			Name *string `json:"name"`
		} `json:"nodes"`
		BaseConfig MachineBaseConfig `json:"base_config"`
	}
	if err := json.Unmarshal(body, &wire); err != nil {
		// Decoder errors can contain response data.
		return nil, errors.New("decode machine nodes: invalid response")
	}
	if wire.Nodes == nil {
		return nil, errors.New("invalid machine nodes: expected nodes array")
	}

	nodes := make([]MachineNode, len(wire.Nodes))
	seen := make(map[int]struct{}, len(wire.Nodes))
	for i, entry := range wire.Nodes {
		if entry.ID == nil || entry.Type == nil || entry.Name == nil {
			return nil, fmt.Errorf("invalid machine nodes: entry %d requires id, type and name", i)
		}
		id, nodeType := *entry.ID, *entry.Type
		if id <= 0 {
			return nil, fmt.Errorf("invalid machine nodes: entry %d has a non-positive id", i)
		}
		if _, exists := seen[id]; exists {
			return nil, fmt.Errorf("invalid machine nodes: entry %d has a duplicate id", i)
		}
		switch nodeType {
		case "shadowsocks", "trojan", "anytls", "snell":
		default:
			return nil, fmt.Errorf("invalid machine nodes: entry %d has an unsupported type", i)
		}
		seen[id] = struct{}{}
		nodes[i] = MachineNode{ID: id, Type: nodeType, Name: *entry.Name}
	}
	return &MachineNodesResponse{Nodes: nodes, BaseConfig: wire.BaseConfig}, nil
}

func readMachineNodesBody(r io.Reader, maxBytes int64) ([]byte, error) {
	// Read one extra byte to distinguish a body at the limit from a truncated one.
	body, err := io.ReadAll(io.LimitReader(r, maxBytes+1))
	if err != nil {
		return nil, safeBodyReadError(err)
	}
	if int64(len(body)) > maxBytes {
		return nil, fmt.Errorf("response body exceeds %d bytes", maxBytes)
	}
	return body, nil
}

// ReportMachineStatus sends machine-level load metrics to the panel.
// netIn/netOut are bytes/sec; negative values mean "unavailable" (first sample).
func (c *Client) ReportMachineStatus(cpu float64, mem, swap, disk [2]uint64, netIn, netOut float64, version string) error {
	return c.ReportMachineStatusContext(context.Background(), cpu, mem, swap, disk, netIn, netOut, version)
}

// ReportMachineStatusContext is ReportMachineStatus bound to ctx.
func (c *Client) ReportMachineStatusContext(ctx context.Context, cpu float64, mem, swap, disk [2]uint64, netIn, netOut float64, version string) error {
	payload := map[string]interface{}{
		"cpu":     cpu,
		"mem":     map[string]interface{}{"total": mem[0], "used": mem[1]},
		"swap":    map[string]interface{}{"total": swap[0], "used": swap[1]},
		"disk":    map[string]interface{}{"total": disk[0], "used": disk[1]},
		"version": version,
	}
	if netIn >= 0 && netOut >= 0 {
		payload["net"] = map[string]interface{}{"in_speed": netIn, "out_speed": netOut}
	}
	return c.postJSONWithHeadersContext(ctx, "/api/v2/server/machine/status", payload, nil)
}

// injectAuth writes machine authentication fields into a payload map.
func (c *Client) injectAuth(m map[string]interface{}) {
	m["token"] = c.token
	m["machine_id"] = c.machineID
	if c.nodeID > 0 {
		m["node_id"] = c.nodeID
	}
}

// authQuery builds URL query parameters for GET requests.
func (c *Client) authQuery() url.Values {
	q := url.Values{}
	q.Set("token", c.token)
	q.Set("machine_id", strconv.Itoa(c.machineID))
	if c.nodeID > 0 {
		q.Set("node_id", strconv.Itoa(c.nodeID))
	}
	return q
}

// postJSONWithHeadersContext injects auth, marshals the payload and POSTs it.
func (c *Client) postJSONWithHeadersContext(ctx context.Context, path string, payload map[string]interface{}, headers map[string]string) error {
	c.injectAuth(payload)

	body, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("marshal: %w", err)
	}

	resp, err := c.doRequestWithHeadersContext(ctx, "POST", path, body, "", headers)
	if err != nil {
		return fmt.Errorf("post %s: %w", path, err)
	}
	if resp.StatusCode != http.StatusOK {
		defer resp.Body.Close()
		return readHTTPStatusError(resp, "status")
	}
	defer drainAndClose(resp.Body)
	// doRequestWithHeadersContext already counted this response in apiSuccess.
	return nil
}

// HTTPStatusError is returned when the panel replies with a non-200 status.
// It keeps the historical "prefix status: body" text while exposing the code
// so callers can distinguish a terminal 4xx (disabled/migrated node) from a
// retryable 5xx, timeout or transport failure.
type HTTPStatusError struct {
	StatusCode int
	Body       string
	Prefix     string
	// ReadErr records a body read failure. The response status is still known,
	// so callers can keep applying status-based policy.
	ReadErr error
}

func (e *HTTPStatusError) Error() string {
	if e.ReadErr != nil {
		return fmt.Sprintf("%s %d: %v", e.Prefix, e.StatusCode, e.ReadErr)
	}
	return fmt.Sprintf("%s %d: %s", e.Prefix, e.StatusCode, e.Body)
}

// Unwrap exposes a body read failure so errors.Is can still match context
// cancellation/deadline errors on an interrupted status response.
func (e *HTTPStatusError) Unwrap() error { return e.ReadErr }

func readHTTPStatusError(resp *http.Response, prefix string) error {
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if err != nil {
		return &HTTPStatusError{
			StatusCode: resp.StatusCode,
			Prefix:     prefix,
			ReadErr:    safeBodyReadError(err),
		}
	}
	return &HTTPStatusError{
		StatusCode: resp.StatusCode,
		Body:       string(body),
		Prefix:     prefix,
	}
}

// safeBodyReadError preserves context errors without exposing read-error text.
func safeBodyReadError(err error) error {
	switch {
	case errors.Is(err, context.Canceled):
		return context.Canceled
	case errors.Is(err, context.DeadlineExceeded):
		return context.DeadlineExceeded
	default:
		return errors.New("could not read response body")
	}
}

func (c *Client) doRequestWithHeadersContext(ctx context.Context, method, path string, body []byte, ifNoneMatch string, headers map[string]string) (*http.Response, error) {
	fullURL := c.baseURL + path

	var bodyReader io.Reader
	if method == "GET" {
		fullURL += "?" + c.authQuery().Encode()
	} else if body != nil {
		bodyReader = bytes.NewReader(body)
	} else {
		authOnly := make(map[string]interface{})
		c.injectAuth(authOnly)
		merged, _ := json.Marshal(authOnly)
		bodyReader = bytes.NewReader(merged)
	}

	req, err := http.NewRequestWithContext(ctx, method, fullURL, bodyReader)
	if err != nil {
		return nil, err
	}

	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	if ifNoneMatch != "" {
		req.Header.Set("If-None-Match", ifNoneMatch)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}

	nlog.Core().Debug("panel request", "method", method, "path", path)

	resp, err := c.httpClient.Do(req)
	if err != nil {
		c.apiFailure.Add(1)
		return nil, redactURLError(err)
	}

	if resp.StatusCode >= 200 && resp.StatusCode < 400 {
		c.apiSuccess.Add(1)
	} else {
		c.apiFailure.Add(1)
	}

	nlog.Core().Debug("panel response", "method", method, "path", path, "status", resp.StatusCode)
	return resp, nil
}

// drainAndClose reads any remaining bytes (up to 512B) and closes the body.
// This allows the HTTP transport to reuse the underlying TCP connection.
func drainAndClose(body io.ReadCloser) {
	io.CopyN(io.Discard, body, 512)
	body.Close()
}

// APIMetrics holds aggregated API call statistics.
type APIMetrics struct {
	Success uint64
	Failure uint64
}

// SnapshotMetrics returns a snapshot of API metrics.
func (c *Client) SnapshotMetrics() APIMetrics {
	return APIMetrics{
		Success: c.apiSuccess.Load(),
		Failure: c.apiFailure.Load(),
	}
}
