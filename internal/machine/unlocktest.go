package machine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/hexllm/cbnode/internal/panel"
)

// unlockTestTimeout is the overall budget for the unlock_test agent op. Each
// individual HTTP request is additionally capped at unlockRequestTimeout so one
// hanging service cannot consume the whole budget.
const (
	unlockTestTimeout    = 45 * time.Second
	unlockRequestTimeout = 10 * time.Second
	// unlockTestConcurrency bounds how many services are probed at once. Nine
	// goroutines are created (so every item always produces a result), but only
	// this many services run their request pipeline concurrently; an individual
	// check may still issue its reference script's parallel subrequests.
	unlockTestConcurrency = 4
	unlockMaxBody         = 2 << 20
	unlockRegionLimit     = 16
	unlockDetailLimit     = 240
)

// UnlockStatus values are the only statuses emitted in the JSON contract.
const (
	UnlockStatusUnlocked = "unlocked"
	UnlockStatusLocked   = "locked"
	UnlockStatusFailed   = "failed"
)

// UnlockTestResult is the output of the unlock_test agent op.
type UnlockTestResult struct {
	CheckedAt int64            `json:"checked_at"`
	Items     []UnlockTestItem `json:"items"`
}

// UnlockTestItem is one service's unlock result. Region is empty when the
// service did not expose a location (or the check failed before learning it).
type UnlockTestItem struct {
	ID     string `json:"id"`
	Label  string `json:"label"`
	Status string `json:"status"`
	Region string `json:"region"`
	Detail string `json:"detail"`
}

type unlockOutcome struct {
	status string
	region string
	detail string
}

type unlockCheck struct {
	id    string
	label string
	run   func(context.Context, *http.Client) unlockOutcome
}

// unlockTestChecks is the fixed, ordered set of services checked by the op.
var unlockTestChecks = []unlockCheck{
	{id: "youtube", label: "YouTube Premium", run: checkYouTube},
	{id: "netflix", label: "Netflix", run: checkNetflix},
	{id: "hbomax", label: "HBO Max", run: checkHBOMax},
	{id: "tiktok", label: "TikTok", run: checkTikTok},
	{id: "disney", label: "Disney+", run: checkDisney},
	{id: "primevideo", label: "Prime Video", run: checkPrimeVideo},
	{id: "chatgpt", label: "ChatGPT", run: checkChatGPT},
	{id: "claude", label: "Claude", run: checkClaude},
	{id: "gemini", label: "Gemini", run: checkGemini},
}

// runUnlockTest checks the nine supported services from the machine's own
// egress. node_id is accepted only as a receipt marker; no node proxy or
// per-node kernel is involved.
func (a *AgentOps) runUnlockTest(ctx context.Context, req AgentOpRequest) {
	start := time.Now()

	nodeID := 0
	if raw, present := req.Params["node_id"]; present {
		id, ok := unlockTestNodeID(raw)
		if !ok {
			a.sendAck(panel.AgentAck{
				RequestID: req.RequestID, Action: req.Action, Status: "failed",
				Message: "node_id must be a positive integer", DurationMS: time.Since(start).Milliseconds(),
			})
			return
		}
		nodeID = id
	}

	if a.httpClient == nil {
		a.sendAck(panel.AgentAck{
			RequestID: req.RequestID, Action: req.Action, Status: "failed",
			Message: "unlock test HTTP client is not configured", DurationMS: time.Since(start).Milliseconds(),
		})
		return
	}
	if err := ctx.Err(); err != nil {
		a.sendAck(panel.AgentAck{
			RequestID: req.RequestID, Action: req.Action, Status: "failed",
			Message: "unlock test cancelled: " + err.Error(), DurationMS: time.Since(start).Milliseconds(),
		})
		return
	}

	// HandleOp already applies unlockTestTimeout; applying it here as well keeps
	// direct handler calls bounded without changing the registry contract.
	ctx, cancel := context.WithTimeout(ctx, unlockTestTimeout)
	defer cancel()

	result := collectUnlockTest(ctx, unlockTestClient(a.httpClient), time.Now())
	output, err := json.Marshal(result)
	if err != nil {
		a.sendAck(panel.AgentAck{
			RequestID: req.RequestID, Action: req.Action, Status: "failed",
			Message:    fmt.Sprintf("encode unlock test result: %v", err),
			DurationMS: time.Since(start).Milliseconds(),
		})
		return
	}

	message := "unlock test completed"
	if nodeID > 0 {
		message = fmt.Sprintf("unlock test completed for node %d", nodeID)
	}
	a.sendAck(panel.AgentAck{
		RequestID: req.RequestID, Action: req.Action, Status: "succeeded",
		Message: message, Output: string(output), DurationMS: time.Since(start).Milliseconds(),
	})
}

// unlockTestNodeID reuses route_test's strict positive-integer parser; the
// value is never used to resolve a node or to select an egress path.
func unlockTestNodeID(value any) (int, bool) {
	return routeTestNodeID(value)
}

// unlockTestClient applies the op's 10s per-request cap to the configured
// client without mutating it. Tests can therefore inject any *http.Client
// (including an httptest transport) and still exercise the production limit.
func unlockTestClient(base *http.Client) *http.Client {
	if base == nil {
		return nil
	}
	client := *base
	if client.Timeout <= 0 || client.Timeout > unlockRequestTimeout {
		client.Timeout = unlockRequestTimeout
	}
	if client.CheckRedirect == nil {
		client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
			if len(via) >= 6 {
				return errors.New("too many redirects")
			}
			return unlockValidateURL(req.URL)
		}
	}
	return &client
}

// unlockValidateURL rejects redirect targets that are not http(s) or that
// resolve to a non-public address. The fixed checks are public sites; a
// redirect into loopback/RFC1918/link-local must never be followed by a node.
func unlockValidateURL(target *url.URL) error {
	if target == nil {
		return errors.New("empty redirect target")
	}
	scheme := strings.ToLower(target.Scheme)
	if scheme != "http" && scheme != "https" {
		return fmt.Errorf("redirect scheme %q is not http(s)", target.Scheme)
	}
	host := target.Hostname()
	if host == "" {
		return errors.New("redirect target has no host")
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		if isNonPublicProbeAddr(addr) {
			return fmt.Errorf("redirect target %s is not public", host)
		}
		return nil
	}
	// Hostnames are left to the default resolver. The SSRF primitive this
	// guards is a literal private/loopback Location; resolving every redirect
	// would make the fixed public checks depend on DNS and reject split-horizon
	// test environments.
	return nil
}

// collectUnlockTest runs every check with bounded concurrency and returns the
// items in their declared order regardless of completion order. A failed or
// panicking check only affects its own item.
func collectUnlockTest(ctx context.Context, client *http.Client, now time.Time) UnlockTestResult {
	items := make([]UnlockTestItem, len(unlockTestChecks))
	sem := make(chan struct{}, unlockTestConcurrency)
	var wg sync.WaitGroup

	for index := range unlockTestChecks {
		wg.Add(1)
		go func(index int) {
			defer wg.Done()
			check := unlockTestChecks[index]
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				items[index] = unlockItem(check, unlockOutcome{
					status: UnlockStatusFailed,
					detail: "timeout",
				})
				return
			}
			items[index] = executeUnlockCheck(ctx, client, check)
		}(index)
	}
	wg.Wait()

	return UnlockTestResult{CheckedAt: now.Unix(), Items: items}
}

// executeUnlockCheck isolates a single check, including a panic in parsing or
// in an injected HTTP transport, so the other eight services still finish.
func executeUnlockCheck(ctx context.Context, client *http.Client, check unlockCheck) UnlockTestItem {
	outcome := unlockOutcome{status: UnlockStatusFailed, detail: "check did not run"}
	func() {
		defer func() {
			if recovered := recover(); recovered != nil {
				outcome = unlockOutcome{
					status: UnlockStatusFailed,
					detail: fmt.Sprintf("internal error: %v", recovered),
				}
			}
		}()
		if err := ctx.Err(); err != nil {
			outcome = unlockOutcome{status: UnlockStatusFailed, detail: "timeout"}
			return
		}
		if check.run == nil {
			outcome = unlockOutcome{status: UnlockStatusFailed, detail: "check is not implemented"}
			return
		}
		outcome = check.run(ctx, client)
	}()
	return unlockItem(check, outcome)
}

// unlockItem normalises a check outcome before it reaches the JSON contract:
// unknown statuses become "failed", regions are upper-cased, details are
// trimmed, and no field is allowed to grow without bound.
func unlockItem(check unlockCheck, outcome unlockOutcome) UnlockTestItem {
	status := outcome.status
	switch status {
	case UnlockStatusUnlocked, UnlockStatusLocked, UnlockStatusFailed:
	default:
		status = UnlockStatusFailed
		if strings.TrimSpace(outcome.detail) == "" {
			outcome.detail = "check returned an invalid status"
		}
	}

	region := strings.ToUpper(strings.TrimSpace(outcome.region))
	region = truncateUnlockText(region, unlockRegionLimit)

	detail := strings.TrimSpace(outcome.detail)
	if detail == "" {
		switch status {
		case UnlockStatusUnlocked:
			detail = "available"
		case UnlockStatusLocked:
			detail = "not available"
		default:
			detail = "check failed"
		}
	}

	return UnlockTestItem{
		ID:     check.id,
		Label:  check.label,
		Status: status,
		Region: region,
		Detail: truncateUnlockText(detail, unlockDetailLimit),
	}
}

// ─── HTTP helpers ───────────────────────────────────────────────────────────

const unlockUserAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 " +
	"(KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36"

type unlockResponse struct {
	status   int
	header   http.Header
	body     []byte
	finalURL string
}

// unlockRequest performs one HTTP request with its own hard 10s deadline. The
// caller's context still bounds the whole operation.
func unlockRequest(ctx context.Context, client *http.Client, method, endpoint string, headers map[string]string, body string) (result *unlockResponse, err error) {
	// A check may issue its own parallel subrequests, so recover here as well as
	// in executeUnlockCheck: a bad injected transport must not crash the agent.
	defer func() {
		if recovered := recover(); recovered != nil {
			result = nil
			err = fmt.Errorf("HTTP request panic: %v", recovered)
		}
	}()
	if client == nil {
		return nil, errors.New("HTTP client is not configured")
	}
	reqCtx, cancel := context.WithTimeout(ctx, unlockRequestTimeout)
	defer cancel()

	var reader io.Reader
	if body != "" {
		reader = strings.NewReader(body)
	}
	req, err := http.NewRequestWithContext(reqCtx, method, endpoint, reader)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", unlockUserAgent)
	req.Header.Set("Accept-Language", "en-US,en;q=0.9")
	req.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
	for name, value := range headers {
		req.Header.Set(name, value)
	}

	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	data, err := io.ReadAll(io.LimitReader(resp.Body, unlockMaxBody))
	if err != nil {
		return nil, err
	}
	finalURL := endpoint
	if resp.Request != nil && resp.Request.URL != nil {
		finalURL = resp.Request.URL.String()
	}
	return &unlockResponse{
		status:   resp.StatusCode,
		header:   resp.Header,
		body:     data,
		finalURL: finalURL,
	}, nil
}

// unlockFollow follows at most six redirects manually, mirroring the reference
// script's fetchFinalUrl. A manual loop also makes the final URL observable
// when tests inject a client whose redirect policy differs from the default.
func unlockFollow(ctx context.Context, client *http.Client, endpoint string, headers map[string]string) (*unlockResponse, error) {
	if client == nil {
		return nil, errors.New("HTTP client is not configured")
	}
	noRedirect := *client
	noRedirect.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}

	current := endpoint
	for hop := 0; hop < 6; hop++ {
		resp, err := unlockRequest(ctx, &noRedirect, http.MethodGet, current, headers, "")
		if err != nil {
			return nil, err
		}
		if resp.status >= 300 && resp.status < 400 {
			location := strings.TrimSpace(resp.header.Get("Location"))
			if location != "" {
				base, err := url.Parse(current)
				if err != nil {
					return nil, err
				}
				next, err := base.Parse(location)
				if err != nil {
					return nil, err
				}
				if err := unlockValidateURL(next); err != nil {
					return nil, err
				}
				current = next.String()
				continue
			}
		}
		resp.finalURL = current
		return resp, nil
	}
	return nil, errors.New("too many redirects")
}

func unlockIsOK(resp *unlockResponse) bool {
	return resp != nil && resp.status >= 200 && resp.status < 300
}

func unlockRequestDetail(err error) string {
	if err == nil {
		return "unknown error"
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		return "timeout"
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return "timeout"
	}
	return truncateUnlockText(err.Error(), unlockDetailLimit)
}

func unlockFailure(err error) unlockOutcome {
	return unlockOutcome{status: UnlockStatusFailed, detail: unlockRequestDetail(err)}
}

func unlockHTTPFailure(prefix string, status int) unlockOutcome {
	detail := fmt.Sprintf("HTTP %d", status)
	if prefix != "" {
		detail = prefix + ": " + detail
	}
	return unlockOutcome{status: UnlockStatusFailed, detail: detail}
}

func unlockMergeHeaders(base map[string]string, pairs ...string) map[string]string {
	out := make(map[string]string, len(base)+(len(pairs)/2))
	for name, value := range base {
		out[name] = value
	}
	for i := 0; i+1 < len(pairs); i += 2 {
		out[pairs[i]] = pairs[i+1]
	}
	return out
}

func truncateUnlockText(text string, limit int) string {
	text = strings.TrimSpace(text)
	runes := []rune(text)
	if len(runes) <= limit {
		return text
	}
	if limit <= 3 {
		return string(runes[:limit])
	}
	return string(runes[:limit-3]) + "..."
}

func unlockMatch(re *regexp.Regexp, text string) string {
	match := re.FindStringSubmatch(text)
	if len(match) > 1 {
		return strings.TrimSpace(match[1])
	}
	return ""
}

func unlockUpper(value string) string {
	return strings.ToUpper(strings.TrimSpace(value))
}

// ─── YouTube Premium ───────────────────────────────────────────────────────

const youtubePremiumCookie = "YSC=BiCUU3-5Gdk; CONSENT=YES+cb.20220301-11-p0.en+FX+700; " +
	"GPS=1; VISITOR_INFO1_LIVE=4VwPMkB7W5A; PREF=tz=Asia.Shanghai; " +
	"_gcl_au=1.1.1809531354.1646633279"

var youtubeCountryRE = regexp.MustCompile(`"countryCode"\s*:\s*"([A-Za-z]{2})"`)

// checkYouTube ports the reference's two-request premium probe: the cookie and
// cookie-less bodies are combined, google.cn denotes the CN redirect, and the
// purchase/trial markers indicate an available Premium offer.
func checkYouTube(ctx context.Context, client *http.Client) unlockOutcome {
	type pageRequest struct {
		headers map[string]string
	}
	type pageResult struct {
		resp *unlockResponse
		err  error
	}

	requests := []pageRequest{
		{headers: map[string]string{"Cookie": youtubePremiumCookie}},
		{headers: nil},
	}
	results := make(chan pageResult, len(requests))
	for _, request := range requests {
		go func(headers map[string]string) {
			resp, err := unlockRequest(ctx, client, http.MethodGet, "https://www.youtube.com/premium", headers, "")
			results <- pageResult{resp: resp, err: err}
		}(request.headers)
	}

	var bodies []string
	var firstErr error
	firstStatus := 0
	for range requests {
		result := <-results
		if result.err != nil {
			if firstErr == nil {
				firstErr = result.err
			}
			continue
		}
		if !unlockIsOK(result.resp) {
			if firstStatus == 0 {
				firstStatus = result.resp.status
			}
			continue
		}
		bodies = append(bodies, string(result.resp.body))
	}

	if len(bodies) == 0 {
		if firstErr != nil {
			return unlockFailure(firstErr)
		}
		return unlockHTTPFailure("youtube", firstStatus)
	}

	combined := strings.Join(bodies, ":")
	region := unlockMatch(youtubeCountryRE, combined)
	if strings.Contains(combined, "www.google.cn") {
		return unlockOutcome{
			status: UnlockStatusLocked, region: "CN",
			detail: "YouTube is redirected to google.cn",
		}
	}
	if strings.Contains(combined, "purchaseButtonOverride") || strings.Contains(combined, "Start trial") {
		return unlockOutcome{
			status: UnlockStatusUnlocked, region: region,
			detail: "YouTube Premium offer is available",
		}
	}
	return unlockOutcome{
		status: UnlockStatusLocked, region: region,
		detail: "YouTube Premium offer was not found",
	}
}

// ─── Netflix ───────────────────────────────────────────────────────────────

var netflixCountryRE = regexp.MustCompile(`"requestCountry"\s*:\s*\{[^}]*"id"\s*:\s*"([A-Z]{2})"`)

// checkNetflix ports the three-title probe. A licensed title with an og:video
// card means full unlock; only-original playback is reported as locked because
// the JSON contract has no "originals only" status.
func checkNetflix(ctx context.Context, client *http.Client) unlockOutcome {
	titles := []struct {
		id       string
		original bool
	}{
		{id: "70143836"},
		{id: "81280792"},
		{id: "80100172", original: true},
	}

	type titleResult struct {
		index int
		resp  *unlockResponse
		err   error
	}
	results := make(chan titleResult, len(titles))
	for index, title := range titles {
		go func(index int, id string) {
			resp, err := unlockRequest(ctx, client, http.MethodGet, "https://www.netflix.com/title/"+id, nil, "")
			results <- titleResult{index: index, resp: resp, err: err}
		}(index, title.id)
	}

	reachable := false
	licensed := false
	originals := false
	region := ""
	firstErr := error(nil)
	firstStatus := 0
	for range titles {
		result := <-results
		if result.err != nil {
			if firstErr == nil {
				firstErr = result.err
			}
			continue
		}
		if !unlockIsOK(result.resp) {
			if firstStatus == 0 {
				firstStatus = result.resp.status
			}
			continue
		}
		reachable = true
		body := string(result.resp.body)
		if strings.Contains(body, "og:video") {
			if titles[result.index].original {
				originals = true
			} else {
				licensed = true
			}
		}
		if region == "" {
			region = unlockMatch(netflixCountryRE, body)
		}
	}

	if !reachable {
		if firstErr != nil {
			return unlockFailure(firstErr)
		}
		return unlockHTTPFailure("netflix", firstStatus)
	}

	switch {
	case licensed:
		return unlockOutcome{
			status: UnlockStatusUnlocked, region: region,
			detail: "licensed Netflix title is playable",
		}
	case originals:
		return unlockOutcome{
			status: UnlockStatusLocked, region: region,
			detail: "only Netflix originals are playable",
		}
	default:
		return unlockOutcome{
			status: UnlockStatusLocked, region: region,
			detail: "no playable Netflix title was found",
		}
	}
}

// ─── HBO Max ───────────────────────────────────────────────────────────────

const (
	hboDeviceID  = "afbb5daa-c327-461d-9460-d8e4b3ee4a1f"
	hboSessionID = "da0cdd94-5a39-42ef-aa68-54cbc1b852c3"

	hboTokenURL     = "https://default.any-any.prd.api.hbomax.com/token?realm=bolt&deviceId=" + hboDeviceID
	hboBootstrapURL = "https://default.any-any.prd.api.hbomax.com/session-context/headwaiter/v1/bootstrap"
	hboZeroEditID   = "00000000-0000-0000-0000-000000000000"
)

var (
	hboComponentRE = regexp.MustCompile(`^[A-Za-z0-9.-]+$`)
	hboEditIDRE    = regexp.MustCompile(`^[A-Za-z0-9-]{1,64}$`)
)

type unlockAPIError struct {
	Code    string `json:"code"`
	Detail  string `json:"detail"`
	Message string `json:"message"`
}

func unlockErrorsText(errs []unlockAPIError) string {
	parts := make([]string, 0, len(errs))
	for _, item := range errs {
		fields := make([]string, 0, 3)
		for _, value := range []string{item.Code, item.Detail, item.Message} {
			if value = strings.TrimSpace(value); value != "" {
				fields = append(fields, value)
			}
		}
		if len(fields) > 0 {
			parts = append(parts, strings.Join(fields, " "))
		}
	}
	return truncateUnlockText(strings.Join(parts, "; "), unlockDetailLimit)
}

func hboBaseHeaders() map[string]string {
	return map[string]string{
		"x-device-info":  fmt.Sprintf("beam/5.0.0 (desktop/desktop; Windows/10; %s/%s)", hboDeviceID, hboSessionID),
		"x-disco-client": "WEB:10.15.7:dotcom-hbomax:7.7.0",
		"x-disco-params": "realm=bolt,bid=beam,features=ar",
	}
}

func hboPlaybackBody(editID string) string {
	if !hboEditIDRE.MatchString(editID) {
		editID = hboZeroEditID
	}
	return fmt.Sprintf(`{
		"appBundle":"beam",
		"applicationSessionId":"%s",
		"consumptionType":"streaming",
		"capabilities":{
			"manifests":{"formats":{"dash":{}}},
			"codecs":{"video":{"hdrFormats":[],"decoders":[]},"audio":{"decoders":[]}},
			"devicePlatform":{
				"network":{
					"capabilities":{"protocols":{"http":{"byteRangeRequests":true}}},
					"lastKnownStatus":{"networkTransportType":"unknown"}
				},
				"videoSink":{
					"capabilities":{"colorGamuts":["standard"],"hdrFormats":[]},
					"lastKnownStatus":{"height":1080,"width":1920}
				}
			}
		},
		"deviceInfo":{
			"browser":{"name":"chrome","version":"120.0.0.0"},
			"deviceId":"%s",
			"make":"desktop",
			"model":"desktop",
			"os":{"name":"Windows","version":"10"},
			"platform":"web",
			"player":{
				"mediaEngine":{"name":"shaka","version":"4.0.0"},
				"playerView":{"height":1080,"width":1920},
				"sdk":{"name":"beam","version":"5.0.0"}
			},
			"type":"desktop"
		},
		"editId":"%s",
		"firstPlay":false,
		"gdpr":false,
		"playbackSessionId":"%s",
		"userPreferences":{}
	}`, hboSessionID, hboDeviceID, editID, hboSessionID)
}

// checkHBOMax ports the reference token → bootstrap → home/me → playback flow.
// The routing host components returned by bootstrap are validated before being
// interpolated into URLs, and the final playback response decides the status so
// a reachable catalog page is not mistaken for an unlocked account.
func checkHBOMax(ctx context.Context, client *http.Client) unlockOutcome {
	tokenResp, err := unlockRequest(ctx, client, http.MethodGet, hboTokenURL, hboBaseHeaders(), "")
	if err != nil {
		return unlockFailure(err)
	}
	if tokenResp.status == http.StatusTooManyRequests {
		return unlockOutcome{status: UnlockStatusFailed, detail: "token request was rate limited (HTTP 429)"}
	}
	if !unlockIsOK(tokenResp) {
		return unlockHTTPFailure("hbo max token", tokenResp.status)
	}

	var tokenPayload struct {
		Data struct {
			Attributes struct {
				Token string `json:"token"`
			} `json:"attributes"`
		} `json:"data"`
	}
	if err := json.Unmarshal(tokenResp.body, &tokenPayload); err != nil {
		return unlockOutcome{status: UnlockStatusFailed, detail: "hbo max token response is not valid JSON"}
	}
	token := strings.TrimSpace(tokenPayload.Data.Attributes.Token)
	if token == "" {
		return unlockOutcome{status: UnlockStatusFailed, detail: "hbo max token is missing"}
	}

	authHeaders := unlockMergeHeaders(hboBaseHeaders(), "Cookie", "st="+token)
	bootResp, err := unlockRequest(ctx, client, http.MethodPost, hboBootstrapURL, authHeaders, "")
	if err != nil {
		return unlockFailure(err)
	}
	if bootResp.status == http.StatusTooManyRequests {
		return unlockOutcome{status: UnlockStatusFailed, detail: "bootstrap request was rate limited (HTTP 429)"}
	}
	if !unlockIsOK(bootResp) {
		return unlockHTTPFailure("hbo max bootstrap", bootResp.status)
	}

	var bootstrap struct {
		Routing struct {
			Domain     string `json:"domain"`
			Tenant     string `json:"tenant"`
			Env        string `json:"env"`
			HomeMarket string `json:"homeMarket"`
		} `json:"routing"`
	}
	if err := json.Unmarshal(bootResp.body, &bootstrap); err != nil {
		return unlockOutcome{status: UnlockStatusFailed, detail: "hbo max bootstrap response is not valid JSON"}
	}
	routing := bootstrap.Routing
	routing.Domain = strings.TrimSpace(routing.Domain)
	routing.Tenant = strings.TrimSpace(routing.Tenant)
	routing.Env = strings.TrimSpace(routing.Env)
	routing.HomeMarket = strings.TrimSpace(routing.HomeMarket)
	if routing.Domain == "" || routing.Tenant == "" || routing.Env == "" || routing.HomeMarket == "" {
		return unlockOutcome{status: UnlockStatusFailed, detail: "hbo max bootstrap routing is incomplete"}
	}
	for _, component := range []string{routing.Domain, routing.Tenant, routing.Env, routing.HomeMarket} {
		if !hboComponentRE.MatchString(component) {
			return unlockOutcome{status: UnlockStatusFailed, detail: "hbo max bootstrap routing is invalid"}
		}
	}

	market := routing.HomeMarket
	meURL := fmt.Sprintf("https://default.%s-%s.%s.%s/users/me",
		routing.Tenant, market, routing.Env, routing.Domain)
	homeURL := fmt.Sprintf("https://default.any-%s.%s.%s/cms/routes/home?include=default",
		market, routing.Env, routing.Domain)

	type routeResult struct {
		resp *unlockResponse
		err  error
	}
	meCh := make(chan routeResult, 1)
	homeCh := make(chan routeResult, 1)
	go func() {
		resp, err := unlockRequest(ctx, client, http.MethodGet, meURL, authHeaders, "")
		meCh <- routeResult{resp: resp, err: err}
	}()
	go func() {
		resp, err := unlockRequest(ctx, client, http.MethodGet, homeURL, authHeaders, "")
		homeCh <- routeResult{resp: resp, err: err}
	}()
	me := <-meCh
	home := <-homeCh

	region := ""
	meBody := ""
	if me.err != nil {
		// Keep the error for the final classification; home may still parse.
	} else {
		meBody = string(me.resp.body)
		if unlockIsOK(me.resp) {
			var mePayload struct {
				Data struct {
					Attributes struct {
						CurrentLocationTerritory string `json:"currentLocationTerritory"`
					} `json:"attributes"`
				} `json:"data"`
			}
			if json.Unmarshal(me.resp.body, &mePayload) == nil {
				region = unlockUpper(mePayload.Data.Attributes.CurrentLocationTerritory)
			}
		}
	}

	editID := hboZeroEditID
	homeErrorText := ""
	if home.err == nil {
		var homePayload struct {
			Errors   []unlockAPIError `json:"errors"`
			Included []struct {
				Type string `json:"type"`
				ID   string `json:"id"`
			} `json:"included"`
		}
		if json.Unmarshal(home.resp.body, &homePayload) == nil {
			homeErrorText = unlockErrorsText(homePayload.Errors)
			for _, included := range homePayload.Included {
				if included.Type == "edit" && hboEditIDRE.MatchString(included.ID) {
					editID = included.ID
					break
				}
			}
		}
	}

	if region == "" {
		combined := strings.ToLower(meBody + " " + homeErrorText)
		if strings.Contains(combined, "geoblock") {
			return unlockOutcome{status: UnlockStatusLocked, detail: "hbo max is geo-blocked"}
		}
		if me.err != nil && home.err != nil {
			return unlockFailure(me.err)
		}
		if me.err != nil {
			return unlockFailure(me.err)
		}
		if !unlockIsOK(me.resp) {
			return unlockHTTPFailure("hbo max users/me", me.resp.status)
		}
		return unlockOutcome{status: UnlockStatusFailed, detail: "hbo max current location is missing"}
	}

	homeErrorLower := strings.ToLower(homeErrorText)
	if strings.Contains(homeErrorLower, "vpn") || strings.Contains(homeErrorLower, "proxy") {
		return unlockOutcome{status: UnlockStatusLocked, region: region, detail: "hbo max detected a VPN/proxy"}
	}
	if strings.Contains(homeErrorLower, "geoblock") {
		return unlockOutcome{status: UnlockStatusLocked, region: region, detail: "hbo max is geo-blocked"}
	}

	playURL := fmt.Sprintf("https://default.any-%s.%s.%s/any/playback/v1/playbackInfo",
		market, routing.Env, routing.Domain)
	playHeaders := unlockMergeHeaders(authHeaders, "Content-Type", "application/json")
	playResp, err := unlockRequest(ctx, client, http.MethodPost, playURL, playHeaders, hboPlaybackBody(editID))
	if err != nil {
		return unlockFailure(err)
	}

	var playback struct {
		Errors   []unlockAPIError `json:"errors"`
		Manifest struct {
			URL string `json:"url"`
		} `json:"manifest"`
	}
	_ = json.Unmarshal(playResp.body, &playback)
	playErrorText := unlockErrorsText(playback.Errors)
	if playErrorText != "" {
		playErrorLower := strings.ToLower(playErrorText)
		switch {
		case strings.Contains(playErrorLower, "vpn") || strings.Contains(playErrorLower, "proxy"):
			return unlockOutcome{status: UnlockStatusLocked, region: region, detail: "hbo max detected a VPN/proxy"}
		case strings.Contains(playErrorLower, "geoblock"):
			return unlockOutcome{status: UnlockStatusLocked, region: region, detail: "hbo max is geo-blocked"}
		case strings.Contains(playErrorLower, "not.found") ||
			strings.Contains(playErrorLower, "unauthorized") ||
			strings.Contains(playErrorLower, "entitlement"):
			return unlockOutcome{status: UnlockStatusUnlocked, region: region, detail: "hbo max entitlement was accepted"}
		default:
			return unlockOutcome{
				status: UnlockStatusFailed, region: region,
				detail: "hbo max playback rejected: " + playErrorText,
			}
		}
	}
	if strings.TrimSpace(playback.Manifest.URL) != "" {
		return unlockOutcome{status: UnlockStatusUnlocked, region: region, detail: "hbo max playback manifest is available"}
	}
	if playResp.status == http.StatusTooManyRequests {
		return unlockOutcome{status: UnlockStatusFailed, region: region, detail: "playback request was rate limited (HTTP 429)"}
	}
	if !unlockIsOK(playResp) {
		return unlockHTTPFailure("hbo max playback", playResp.status)
	}
	return unlockOutcome{status: UnlockStatusFailed, region: region, detail: "hbo max playback response has no manifest"}
}

// ─── TikTok ────────────────────────────────────────────────────────────────

// checkTikTok ports the reference's final-URL + store-region probe. The final
// landing URL identifies the "about/status/landing" block pages while the
// passport endpoint supplies the store region.
func checkTikTok(ctx context.Context, client *http.Client) unlockOutcome {
	type pageResult struct {
		resp *unlockResponse
		err  error
	}
	pageCh := make(chan pageResult, 1)
	regionCh := make(chan pageResult, 1)

	go func() {
		resp, err := unlockFollow(ctx, client, "https://www.tiktok.com/", nil)
		pageCh <- pageResult{resp: resp, err: err}
	}()
	go func() {
		headers := map[string]string{"Content-Type": "application/x-www-form-urlencoded"}
		resp, err := unlockRequest(ctx, client, http.MethodPost,
			"https://www.tiktok.com/passport/web/store_region/", headers, "")
		regionCh <- pageResult{resp: resp, err: err}
	}()

	page := <-pageCh
	regionResult := <-regionCh
	if page.err != nil {
		return unlockFailure(page.err)
	}
	if !unlockIsOK(page.resp) {
		return unlockHTTPFailure("tiktok landing page", page.resp.status)
	}
	if regionResult.err != nil {
		return unlockFailure(regionResult.err)
	}
	if !unlockIsOK(regionResult.resp) {
		return unlockHTTPFailure("tiktok store region", regionResult.resp.status)
	}

	var regionPayload struct {
		Data struct {
			StoreRegion string `json:"store_region"`
		} `json:"data"`
	}
	if err := json.Unmarshal(regionResult.resp.body, &regionPayload); err != nil {
		return unlockOutcome{status: UnlockStatusFailed, detail: "tiktok store region response is not valid JSON"}
	}
	region := unlockUpper(regionPayload.Data.StoreRegion)
	if region == "" {
		return unlockOutcome{status: UnlockStatusFailed, detail: "tiktok store region is missing"}
	}

	finalURL := strings.ToLower(page.resp.finalURL)
	blocked := strings.Contains(finalURL, "/about") ||
		strings.Contains(finalURL, "/status") ||
		strings.Contains(finalURL, "landing")
	if blocked {
		if region == "CN" {
			return unlockOutcome{status: UnlockStatusLocked, region: region, detail: "tiktok redirected to Douyin (CN)"}
		}
		return unlockOutcome{status: UnlockStatusLocked, region: region, detail: "tiktok is not available in this region"}
	}
	return unlockOutcome{status: UnlockStatusUnlocked, region: region, detail: "tiktok store is available"}
}

// ─── Disney+ ───────────────────────────────────────────────────────────────

const (
	disneyToken = "ZGlzbmV5JmJyb3dzZXImMS4wLjA.Cu56AgSfBTDag5NiRA81oLHkDZfu5L3CKadnefEAY84"
	disneyGrant = "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Atoken-exchange&" +
		"latitude=0&longitude=0&platform=browser&subject_token=DISNEYASSERTION&" +
		"subject_token_type=urn%3Abamtech%3Aparams%3Aoauth%3Atoken-type%3Adevice"
	disneyGraphQuery = `{"query":"mutation refreshToken($input: RefreshTokenInput!) { refreshToken(refreshToken: $input) { activeSession { sessionId } } }","variables":{"input":{"refreshToken":"ILOVEDISNEY"}}}`
)

var (
	disneyCountryRE   = regexp.MustCompile(`"countryCode"\s*:\s*"([A-Za-z]{2})"`)
	disneySupportedRE = regexp.MustCompile(`"inSupportedLocation"\s*:\s*(true|false)`)
)

// checkDisney ports the device → token → GraphQL exchange. The reference
// treats HTTP 403 and forbidden-location as an IP block, which is a locked
// result rather than an inconclusive failure.
func checkDisney(ctx context.Context, client *http.Client) unlockOutcome {
	deviceHeaders := map[string]string{
		"Authorization":   "Bearer " + disneyToken,
		"Content-Type":    "application/json; charset=UTF-8",
		"Accept-Language": "en",
	}
	deviceBody := `{"deviceFamily":"browser","applicationRuntime":"chrome","deviceProfile":"windows","attributes":{}}`
	deviceResp, err := unlockRequest(ctx, client, http.MethodPost,
		"https://disney.api.edge.bamgrid.com/devices", deviceHeaders, deviceBody)
	if err != nil {
		return unlockFailure(err)
	}
	if deviceResp.status == http.StatusForbidden {
		return unlockOutcome{status: UnlockStatusLocked, detail: "disney+ blocked this IP address (HTTP 403)"}
	}
	if !unlockIsOK(deviceResp) {
		return unlockHTTPFailure("disney+ devices", deviceResp.status)
	}

	var devicePayload struct {
		Assertion string `json:"assertion"`
	}
	if err := json.Unmarshal(deviceResp.body, &devicePayload); err != nil {
		return unlockOutcome{status: UnlockStatusFailed, detail: "disney+ device response is not valid JSON"}
	}
	assertion := strings.TrimSpace(devicePayload.Assertion)
	if assertion == "" {
		return unlockOutcome{status: UnlockStatusFailed, detail: "disney+ device assertion is missing"}
	}

	tokenHeaders := map[string]string{
		"Authorization": "Bearer " + disneyToken,
		"Content-Type":  "application/x-www-form-urlencoded",
	}
	tokenResp, err := unlockRequest(ctx, client, http.MethodPost,
		"https://disney.api.edge.bamgrid.com/token", tokenHeaders,
		strings.ReplaceAll(disneyGrant, "DISNEYASSERTION", assertion))
	if err != nil {
		return unlockFailure(err)
	}
	tokenText := string(tokenResp.body)
	tokenLower := strings.ToLower(tokenText)
	if tokenResp.status == http.StatusForbidden ||
		strings.Contains(tokenLower, "forbidden-location") ||
		strings.Contains(tokenLower, "403 error") {
		return unlockOutcome{status: UnlockStatusLocked, detail: "disney+ blocked this IP address"}
	}
	if !unlockIsOK(tokenResp) {
		return unlockHTTPFailure("disney+ token", tokenResp.status)
	}

	var tokenPayload struct {
		RefreshToken string `json:"refresh_token"`
	}
	if err := json.Unmarshal(tokenResp.body, &tokenPayload); err != nil {
		return unlockOutcome{status: UnlockStatusFailed, detail: "disney+ token response is not valid JSON"}
	}
	refreshToken := strings.TrimSpace(tokenPayload.RefreshToken)
	if refreshToken == "" {
		return unlockOutcome{status: UnlockStatusFailed, detail: "disney+ refresh token is missing"}
	}

	graphHeaders := map[string]string{
		"Authorization": disneyToken,
		"Content-Type":  "application/json",
	}
	graphResp, err := unlockRequest(ctx, client, http.MethodPost,
		"https://disney.api.edge.bamgrid.com/graph/v1/device/graphql", graphHeaders,
		strings.ReplaceAll(disneyGraphQuery, "ILOVEDISNEY", refreshToken))
	if err != nil {
		return unlockFailure(err)
	}
	if graphResp.status == http.StatusForbidden {
		return unlockOutcome{status: UnlockStatusLocked, detail: "disney+ blocked this IP address (HTTP 403)"}
	}
	if !unlockIsOK(graphResp) {
		return unlockHTTPFailure("disney+ graphql", graphResp.status)
	}

	graphText := string(graphResp.body)
	region := unlockMatch(disneyCountryRE, graphText)
	if region == "" {
		return unlockOutcome{status: UnlockStatusLocked, detail: "disney+ location is not supported"}
	}
	supportedText := unlockMatch(disneySupportedRE, graphText)
	switch {
	case region == "JP":
		return unlockOutcome{status: UnlockStatusUnlocked, region: region, detail: "disney+ is available"}
	case supportedText == "false":
		return unlockOutcome{status: UnlockStatusLocked, region: region, detail: "disney+ is not launched in this region yet"}
	case supportedText == "true":
		return unlockOutcome{status: UnlockStatusUnlocked, region: region, detail: "disney+ is available"}
	default:
		return unlockOutcome{status: UnlockStatusFailed, region: region, detail: "disney+ supported-location flag is missing"}
	}
}

// ─── Prime Video ───────────────────────────────────────────────────────────

const primeVideoAPIURL = "https://ab9f7h23rcdn.eu.api.amazonvideo.com/cdp/appleedge/getDataByTransform/v1/apple/detail/vod/v1.kt" +
	"?itemId=amzn1.dv.gti.e6b39984-2bb6-f7d0-33e4-08ec574947f0" +
	"&deviceId=6F97F9CCFA2243F1A3C44BD3C7F7908E" +
	"&deviceTypeId=A3JTVZS31ZJ340&density=2x&firmware=10.6800.16104.3&format=json" +
	"&enabledFeatures=denarius.location.gen4.daric.siglos.siglosPartnerBilling.contentDescriptors.contentDescriptorsV2.productPlacement.zeno.seriesSearch.tapsV2.dateTimeLocalization.multiSourcedEvents.mseEventLevelOffers.liveWatchModal.lbv.daapi.maturityRatingDecoration.seasonTrailer.cleanSlate.xbdModalV2.xbdModalVdp.playbackPinV2.exploreTab.reactions.progBadging.atfEpTimeVis.prereleaseCx.vppaConsent.episodicRelease.movieVam.movieVamCatalog" +
	"&journeyIngressContext=8%7CEgRzdm9k&osLocale=zh_Hans_CN&timeZoneId=Asia%2FShanghai&uxLocale=zh_CN"

var (
	primeTerritoryRE = regexp.MustCompile(`"currentTerritory"\s*:\s*"([A-Za-z]{2})"`)
	primeVPNRE       = regexp.MustCompile(`(?i)您的设备使用了 VPN 或代理服务连接互联网|VPN or proxy`)
)

// checkPrimeVideo ports the territory probe followed by the Amazon Video
// detail request. A VPN/proxy warning is a locked result; a missing territory
// means Prime Video is not offered in the region.
func checkPrimeVideo(ctx context.Context, client *http.Client) unlockOutcome {
	pageResp, err := unlockRequest(ctx, client, http.MethodGet, "https://www.primevideo.com", nil, "")
	if err != nil {
		return unlockFailure(err)
	}
	if !unlockIsOK(pageResp) {
		return unlockHTTPFailure("prime video", pageResp.status)
	}
	region := unlockMatch(primeTerritoryRE, string(pageResp.body))
	if region == "" {
		return unlockOutcome{status: UnlockStatusLocked, detail: "prime video is not supported in this region"}
	}

	apiHeaders := map[string]string{
		"User-Agent":      "PrimeVideo/10.68 (iPad; iOS 18.3.2; Scale/2.00)",
		"Accept-Language": "zh-CN,zh;q=0.9",
	}
	apiResp, err := unlockRequest(ctx, client, http.MethodGet, primeVideoAPIURL, apiHeaders, "")
	if err != nil {
		return unlockFailure(err)
	}
	if !unlockIsOK(apiResp) {
		return unlockHTTPFailure("prime video detail", apiResp.status)
	}
	if primeVPNRE.Match(apiResp.body) {
		return unlockOutcome{status: UnlockStatusLocked, region: region, detail: "prime video detected a VPN/proxy"}
	}
	return unlockOutcome{status: UnlockStatusUnlocked, region: region, detail: "prime video catalog is available"}
}

// ─── ChatGPT ───────────────────────────────────────────────────────────────

var chatGPTLocationRE = regexp.MustCompile(`(?m)^loc=([A-Z]{2})\s*$`)

func validUnlockJSON(data []byte) bool {
	var value any
	if err := json.Unmarshal(data, &value); err != nil {
		return false
	}
	return value != nil
}

// checkChatGPT ports the session/ios/trace probe. A 200 session with valid
// JSON is available (ISP-limited sessions are reported through the detail);
// unsupported-country signals are locked, while a Cloudflare challenge or an
// unexpected status is an inconclusive failure.
func checkChatGPT(ctx context.Context, client *http.Client) unlockOutcome {
	type requestResult struct {
		index int
		resp  *unlockResponse
		err   error
	}
	endpoints := []string{
		"https://chatgpt.com/api/auth/session",
		"https://ios.chat.openai.com",
		"https://chatgpt.com/cdn-cgi/trace",
	}
	results := make(chan requestResult, len(endpoints))
	for index, endpoint := range endpoints {
		go func(index int, endpoint string) {
			resp, err := unlockRequest(ctx, client, http.MethodGet, endpoint, nil, "")
			results <- requestResult{index: index, resp: resp, err: err}
		}(index, endpoint)
	}
	responses := make([]requestResult, len(endpoints))
	for range endpoints {
		result := <-results
		responses[result.index] = result
	}
	session := responses[0]
	if session.err != nil {
		return unlockFailure(session.err)
	}
	if session.resp == nil {
		return unlockOutcome{status: UnlockStatusFailed, detail: "chatgpt session response is empty"}
	}

	sessionBody := string(session.resp.body)
	iosBody := ""
	if responses[1].err == nil && responses[1].resp != nil {
		iosBody = string(responses[1].resp.body)
	}
	traceBody := ""
	if responses[2].err == nil && responses[2].resp != nil {
		traceBody = string(responses[2].resp.body)
	}
	region := unlockMatch(chatGPTLocationRE, traceBody)

	cfDetails := ""
	if iosBody != "" {
		var iosPayload struct {
			CFDetails string `json:"cf_details"`
		}
		if json.Unmarshal([]byte(iosBody), &iosPayload) == nil {
			cfDetails = iosPayload.CFDetails
		}
	}

	if session.resp.status == http.StatusOK && validUnlockJSON(session.resp.body) {
		switch {
		case strings.Contains(cfDetails, "(1)"):
			return unlockOutcome{status: UnlockStatusUnlocked, region: region, detail: "chatgpt web only (ISP1)"}
		case strings.Contains(cfDetails, "(2)"):
			return unlockOutcome{status: UnlockStatusUnlocked, region: region, detail: "chatgpt web only (ISP2)"}
		default:
			return unlockOutcome{status: UnlockStatusUnlocked, region: region, detail: "chatgpt session is available"}
		}
	}

	if strings.Contains(iosBody, "blocked_why_headline") {
		return unlockOutcome{status: UnlockStatusLocked, region: region, detail: "chatgpt blocked this connection"}
	}
	if strings.Contains(iosBody, "unsupported_country_region_territory") ||
		strings.Contains(sessionBody, "unsupported_country_region_territory") {
		return unlockOutcome{status: UnlockStatusLocked, region: region, detail: "chatgpt is not available in this region"}
	}
	switch {
	case strings.Contains(cfDetails, "(1)"):
		return unlockOutcome{status: UnlockStatusLocked, region: region, detail: "chatgpt requires web-only access (ISP1)"}
	case strings.Contains(cfDetails, "(2)"):
		return unlockOutcome{status: UnlockStatusLocked, region: region, detail: "chatgpt requires web-only access (ISP2)"}
	case strings.Contains(sessionBody, "Just a moment") || strings.Contains(sessionBody, "challenge-platform"):
		return unlockOutcome{status: UnlockStatusFailed, region: region, detail: "chatgpt returned a Cloudflare challenge"}
	case session.resp.status != http.StatusOK:
		return unlockHTTPFailure("chatgpt session", session.resp.status)
	default:
		return unlockOutcome{status: UnlockStatusFailed, region: region, detail: "chatgpt response is inconclusive"}
	}
}

// ─── Claude ────────────────────────────────────────────────────────────────

// checkClaude ports the landing-page redirect probe. The reference treats 200
// and 403 as reachable; an "unavailable" final URL is a region block.
func checkClaude(ctx context.Context, client *http.Client) unlockOutcome {
	resp, err := unlockFollow(ctx, client, "https://claude.ai/", nil)
	if err != nil {
		return unlockFailure(err)
	}
	if strings.Contains(strings.ToLower(resp.finalURL), "unavailable") {
		return unlockOutcome{status: UnlockStatusLocked, detail: "claude is unavailable in this region"}
	}
	switch resp.status {
	case http.StatusOK, http.StatusForbidden:
		return unlockOutcome{status: UnlockStatusUnlocked, detail: "claude landing page is reachable"}
	default:
		return unlockHTTPFailure("claude", resp.status)
	}
}

// ─── Gemini ────────────────────────────────────────────────────────────────

var geminiLandingRE = regexp.MustCompile(`\[\[\\"([^"\\]+)\\",\\"SWML`)

const geminiRequestBody = `f.req=[[["K4WWud","[[0],[\"en-US\"]]",null,"generic"]]]`

// checkGemini ports the batchexecute probe. The landing marker is extracted
// from the K4WWud line; explicit unsupported-region text is locked and any
// other response is inconclusive rather than unlocked.
func checkGemini(ctx context.Context, client *http.Client) unlockOutcome {
	headers := map[string]string{
		"accept-language": "en-US",
		"Content-Type":    "application/x-www-form-urlencoded;charset=UTF-8",
	}
	resp, err := unlockRequest(ctx, client, http.MethodPost,
		"https://gemini.google.com/_/BardChatUi/data/batchexecute", headers, geminiRequestBody)
	if err != nil {
		return unlockFailure(err)
	}
	if !unlockIsOK(resp) {
		return unlockHTTPFailure("gemini", resp.status)
	}

	body := string(resp.body)
	line := body
	for _, candidate := range strings.Split(body, "\n") {
		if strings.Contains(candidate, "K4WWud") {
			line = candidate
			break
		}
	}
	if region := unlockMatch(geminiLandingRE, line); region != "" {
		return unlockOutcome{status: UnlockStatusUnlocked, region: region, detail: "gemini landing region is available"}
	}

	lower := strings.ToLower(body)
	if strings.Contains(lower, "unsupported") ||
		strings.Contains(lower, "not available in your country") ||
		strings.Contains(lower, "not available in your region") {
		return unlockOutcome{status: UnlockStatusLocked, detail: "gemini is not available in this region"}
	}
	return unlockOutcome{status: UnlockStatusFailed, detail: "gemini response has no landing region"}
}
