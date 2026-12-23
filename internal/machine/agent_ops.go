package machine

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"io/fs"
	"math"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/hexllm/cbnode/internal/kernel/singbox"
	"github.com/hexllm/cbnode/internal/model"
	"github.com/hexllm/cbnode/internal/monitor"
	"github.com/hexllm/cbnode/internal/nlog"
	"github.com/hexllm/cbnode/internal/panel"
)

// defaultGitHubAPIBase is the public release API for hexllm/cbnode (no token
// required now that the repository is public).
const defaultGitHubAPIBase = "https://api.github.com/repos/hexllm/cbnode"

// agentOpOutputLimit caps AgentAck.Output at 32KB; longer output is truncated
// keeping the tail (the most recent / most relevant lines).
const agentOpOutputLimit = 32 * 1024

// Whitelisted agent.op action names.
const (
	ActionSysinfo    = "sysinfo"
	ActionLogs       = "logs"
	ActionProbe      = "probe"
	ActionTestExit   = "test_exit"
	ActionRouteTest  = "route_test"
	ActionUnlockTest = "unlock_test"
	ActionSysUpgrade = "sys_upgrade"
	ActionUpgrade    = "upgrade"
	ActionReboot     = "reboot"
	ActionUninstall  = "uninstall"
	ActionTCPTune    = "tcp_tune"
)

// AgentOpRequest is one panel → machine agent.op request.
type AgentOpRequest struct {
	RequestID string
	Action    string
	Params    map[string]any
}

// agentOpSpec describes one whitelisted action: its overall timeout, whether it
// needs the single-machine maintenance lock, and its handler.
type agentOpSpec struct {
	timeout     time.Duration
	maintenance bool
	handler     func(a *AgentOps, ctx context.Context, req AgentOpRequest)
}

// agentOpRegistry is the extensible whitelist of remote operations. Adding a new
// action means adding one entry here plus a handler method.
var agentOpRegistry = map[string]agentOpSpec{
	ActionSysinfo:    {15 * time.Second, false, (*AgentOps).runSysinfo},
	ActionLogs:       {15 * time.Second, false, (*AgentOps).runLogs},
	ActionProbe:      {15 * time.Second, false, (*AgentOps).runProbe},
	ActionTestExit:   {15 * time.Second, false, (*AgentOps).runTestExit},
	ActionRouteTest:  {20 * time.Second, false, (*AgentOps).runRouteTest},
	ActionUnlockTest: {unlockTestTimeout, false, (*AgentOps).runUnlockTest},
	ActionSysUpgrade: {10 * time.Minute, true, (*AgentOps).runSysUpgrade},
	ActionUpgrade:    {120 * time.Second, true, (*AgentOps).runUpgrade},
	ActionReboot:     {30 * time.Second, true, (*AgentOps).runReboot},
	ActionUninstall:  {60 * time.Second, true, (*AgentOps).runUninstall},
	ActionTCPTune:    {30 * time.Second, true, (*AgentOps).runTCPTune},
}

// AgentOps executes the whitelisted agent.op actions received over the machine
// WS connection and reports agent.ack receipts back to the panel. Every
// side-effecting dependency (exit, command execution, executable path, release
// API base, HTTP client, filesystem sources, uninstall paths, probe dialer) is
// injectable so unit tests never exit the process, run real system commands or
// touch the real filesystem/GitHub/network.
type AgentOps struct {
	ws             *panel.WSClient
	currentVersion string

	// ackMu guards the bounded ack replay cache. Panel retries may resend the
	// same non-empty RequestID; HandleOp replays the last ack for that request
	// instead of executing the action again.
	ackMu      sync.Mutex
	opAcks     map[string]panel.AgentAck
	opAckOrder []string

	// pendingUpgradeMu serialises the pending-upgrade marker lifecycle
	// (load -> build/cache succeeded ack -> send -> clear) across
	// ReportPendingUpgrade, ClearPendingUpgrade, ConfirmPendingUpgrade and
	// HandleOp's pending-marker check. This prevents a resent agent.op from
	// validating an old marker or running a second upgrade concurrently.
	pendingUpgradeMu sync.Mutex

	requestExit    func(code int)
	stopNodes      func()
	executablePath func() (string, error)
	apiBase        string
	httpClient     *http.Client
	flushDelay     time.Duration
	ackTimeout     time.Duration

	// execCommand runs an external command, returning combined output, exit
	// code and error. lookPath resolves a binary on PATH.
	execCommand func(ctx context.Context, name string, args ...string) (string, int, error)
	lookPath    func(name string) (string, error)

	// Filesystem sources for sysinfo / sys_upgrade.
	osReleasePath      string
	procRoot           string
	rebootRequiredPath string
	certDirs           func() []string
	collectResources   func() (memTotal, memUsed, diskTotal, diskUsed uint64)

	// Hardcoded uninstall whitelist paths (injectable for tests only).
	servicePath string
	etcDir      string

	// tcp_tune paths (injectable for tests only).
	sysctlDir        string
	modulesLoadDir   string
	tcpTuneStatePath string

	// pendingUpgradePath is where a replaced binary records the target version
	// until the restarted process can confirm it (empty means the production
	// default).
	pendingUpgradePath string

	// Probe dependencies (pure Go, no shell).
	probeDial      func(network, address string, timeout time.Duration) (net.Conn, error)
	probeResolve   func(ctx context.Context, host string) ([]string, error)
	probeEgressURL string
	probeSites     []string

	// testExit runs a protocol-level exit connectivity test in a throwaway
	// sing-box instance. Injectable so unit tests never open real sockets.
	testExit func(ctx context.Context, outbound model.OutboundConfig, target string) singbox.ExitTestResult

	// routeTest matches a target against one running node's effective route.
	// The orchestrator installs the production implementation; nil means this
	// AgentOps cannot serve route_test (unit tests replace it).
	routeTest func(ctx context.Context, nodeID int, target string) (singbox.RouteTestResult, error)

	// maintenance is the single-machine lock shared by the long-running /
	// interrupting actions (sys_upgrade, upgrade, reboot, uninstall).
	maintenance atomic.Bool
	// hostLockPath is the host-wide file lock shared with other cbnode
	// processes (including a new orchestrator after reload) and with
	// install.sh. It is created and released per maintenance action.
	hostLockPath string
	// opSlots bounds concurrent non-maintenance operations (sysinfo/logs/
	// probe) so a burst of panel requests cannot spawn unbounded work.
	opSlots chan struct{}
}

// maxConcurrentAgentOps is the capacity of the non-maintenance operation
// semaphore.
const maxConcurrentAgentOps = 4

// maxAgentOpAcks bounds the replay cache so a long-lived agent cannot grow it
// without limit. Eviction is oldest-first by first receipt.
const maxAgentOpAcks = 512

// defaultProbeSites are the common sites checked by the default outbound probe.
var defaultProbeSites = []string{
	"www.google.com:443",
	"1.1.1.1:443",
	"github.com:443",
	"www.youtube.com:443",
	"api.openai.com:443",
}

// NewAgentOps creates an AgentOps with production defaults.
func NewAgentOps(ws *panel.WSClient, currentVersion string) *AgentOps {
	return &AgentOps{
		ws:             ws,
		currentVersion: currentVersion,
		requestExit:    os.Exit,
		stopNodes:      func() {},
		executablePath: defaultExecutablePath,
		apiBase:        defaultGitHubAPIBase,
		httpClient:     &http.Client{Timeout: 120 * time.Second},
		flushDelay:     time.Second,
		ackTimeout:     3 * time.Second,
		execCommand:    defaultExecCommand,
		lookPath:       exec.LookPath,

		osReleasePath:      "/etc/os-release",
		procRoot:           "/proc",
		rebootRequiredPath: "/var/run/reboot-required",
		certDirs:           func() []string { return []string{"/etc/cbnode/certs"} },
		collectResources:   defaultCollectResources,

		servicePath: "/etc/systemd/system/cbnode.service",
		etcDir:      "/etc/cbnode",

		sysctlDir:        "/etc/sysctl.d",
		modulesLoadDir:   "/etc/modules-load.d",
		tcpTuneStatePath: "/etc/cbnode/tcp-tune.json",

		pendingUpgradePath: defaultPendingUpgradePath,

		probeDial:      defaultProbeDial,
		probeResolve:   defaultProbeResolve,
		probeEgressURL: "https://www.cloudflare.com/cdn-cgi/trace",
		probeSites:     defaultProbeSites,
		testExit:       singbox.TestExit,
		opSlots:        make(chan struct{}, maxConcurrentAgentOps),
		hostLockPath:   defaultHostMaintenanceLockPath,
	}
}

// HandleOp dispatches one agent.op request through the whitelist registry.
// A non-empty RequestID that was already acknowledged is replayed from the ack
// cache instead of running again. Unknown actions are rejected with an
// unsupported ack. Maintenance actions share a single concurrency lock; a
// concurrent request for another operation is rejected immediately.
func (a *AgentOps) HandleOp(req AgentOpRequest) {
	// A retried request must not execute its side effects twice. Replaying the
	// last receipt is safe even while the original handler is still running
	// (the panel then sees the current "running" state).
	if ack, ok := a.cachedAck(req.RequestID); ok {
		a.sendCachedAck(ack)
		return
	}
	spec, ok := agentOpRegistry[req.Action]
	if !ok {
		a.sendAck(panel.AgentAck{
			RequestID: req.RequestID, Action: req.Action, Status: "unsupported",
			Message: fmt.Sprintf("unknown action %q", req.Action),
		})
		return
	}
	if req.Action == ActionUpgrade && a.handlePendingUpgradeOp(req) {
		return
	}
	if spec.maintenance {
		if !a.maintenance.CompareAndSwap(false, true) {
			a.sendAck(panel.AgentAck{
				RequestID: req.RequestID, Action: req.Action, Status: "failed",
				Message: "another maintenance operation is already running",
			})
			return
		}
		release, ok, err := NewHostMaintenanceLock(a.hostLockPath).TryAcquire()
		if err != nil || !ok {
			a.maintenance.Store(false)
			if err != nil {
				nlog.Core().Warn("agent: host maintenance lock failed", "error", err)
			}
			a.sendAck(panel.AgentAck{
				RequestID: req.RequestID, Action: req.Action, Status: "failed",
				Message: "another maintenance operation is running on this host",
			})
			return
		}
		// Release the host file lock before clearing the in-process bit so a
		// caller that sees the atomic as free can acquire the host lock too.
		defer a.maintenance.Store(false)
		defer release()
	} else if a.opSlots != nil {
		// Bound non-maintenance work: reject instead of queueing an unbounded
		// number of sysinfo/logs/probe requests.
		select {
		case a.opSlots <- struct{}{}:
			defer func() { <-a.opSlots }()
		default:
			a.sendAck(panel.AgentAck{
				RequestID: req.RequestID, Action: req.Action, Status: "failed",
				Message: "too many concurrent operations",
			})
			return
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), spec.timeout)
	defer cancel()
	spec.handler(a, ctx, req)
}

func (a *AgentOps) sendAck(ack panel.AgentAck) {
	ack.CurrentVersion = a.currentVersion
	// The 32KB tail cap can start in the middle of a line. A secret key cut in
	// half would no longer match maskSecrets, so drop the incomplete first line
	// before redacting.
	if len(ack.Output) >= agentOpOutputLimit {
		if i := strings.IndexByte(ack.Output, '\n'); i >= 0 {
			ack.Output = ack.Output[i+1:]
		}
	}
	ack = maskAck(ack)
	ack.Output = truncateTail(ack.Output, agentOpOutputLimit)
	// Record before sending: a retry that arrives after this point must replay
	// this receipt even if it races with the socket write.
	a.rememberAck(ack)
	a.sendCachedAck(ack)
}

// sendCachedAck transmits a receipt exactly as stored. Replayed acks must not
// re-run the truncation/redaction pipeline: a second "drop the partial first
// line" pass would make a retry's receipt differ from the original. It reports
// whether a live WS session accepted the frame.
func (a *AgentOps) sendCachedAck(ack panel.AgentAck) bool {
	sent := false
	if a.ws != nil {
		sent = a.ws.SendAgentAck(ack, a.ackTimeout)
	}
	nlog.Core().Info("agent ack", "action", ack.Action, "status", ack.Status,
		"request_id", ack.RequestID, "message", ack.Message)
	return sent
}

// cachedAck returns the last receipt sent for requestID. Empty request IDs
// belong to the legacy panel path and are never cached or replayed.
func (a *AgentOps) cachedAck(requestID string) (panel.AgentAck, bool) {
	if requestID == "" {
		return panel.AgentAck{}, false
	}
	a.ackMu.Lock()
	defer a.ackMu.Unlock()
	ack, ok := a.opAcks[requestID]
	return ack, ok
}

// rememberAck stores the latest receipt for a non-empty request ID, evicting
// the oldest entries once the cache reaches maxAgentOpAcks.
func (a *AgentOps) rememberAck(ack panel.AgentAck) {
	if ack.RequestID == "" {
		return
	}
	a.ackMu.Lock()
	defer a.ackMu.Unlock()
	if a.opAcks == nil {
		a.opAcks = make(map[string]panel.AgentAck)
	}
	if _, exists := a.opAcks[ack.RequestID]; !exists {
		a.opAckOrder = append(a.opAckOrder, ack.RequestID)
	}
	a.opAcks[ack.RequestID] = ack
	for len(a.opAckOrder) > maxAgentOpAcks {
		oldest := a.opAckOrder[0]
		a.opAckOrder = a.opAckOrder[1:]
		delete(a.opAcks, oldest)
	}
}

// forgetAck removes a cached receipt only when it still matches ack. It is
// used when a pending-upgrade confirmation could not be delivered so a later
// retry re-checks the marker instead of replaying an unsent success.
func (a *AgentOps) forgetAck(ack panel.AgentAck) {
	if ack.RequestID == "" {
		return
	}
	a.ackMu.Lock()
	defer a.ackMu.Unlock()
	if cached, ok := a.opAcks[ack.RequestID]; !ok || cached != ack {
		return
	}
	delete(a.opAcks, ack.RequestID)
	for i, id := range a.opAckOrder {
		if id == ack.RequestID {
			a.opAckOrder = append(a.opAckOrder[:i], a.opAckOrder[i+1:]...)
			break
		}
	}
}

func (a *AgentOps) waitFlush() {
	if a.flushDelay > 0 {
		time.Sleep(a.flushDelay)
	}
}

// truncateTail keeps the last limit bytes of s (used for the 32KB output cap).
// When the cut lands inside a UTF-8 sequence it skips the leading continuation
// bytes so the result remains valid UTF-8.
func truncateTail(s string, limit int) string {
	if len(s) <= limit {
		return s
	}
	s = s[len(s)-limit:]
	for i := 0; i < len(s); i++ {
		if s[i]&0xc0 != 0x80 {
			return s[i:]
		}
	}
	return ""
}

// ─── sysinfo ────────────────────────────────────────────────────────────────

func (a *AgentOps) runSysinfo(ctx context.Context, req AgentOpRequest) {
	start := time.Now()
	var sb strings.Builder
	fmt.Fprintf(&sb, "os: %s\n", readOSRelease(a.osReleasePath))
	fmt.Fprintf(&sb, "kernel: %s\n", readProcFile(a.procRoot, "sys/kernel/osrelease"))
	fmt.Fprintf(&sb, "uptime: %s\n", readHostUptime(a.procRoot))
	fmt.Fprintf(&sb, "tcp_congestion_control: %s\n", readProcFile(a.procRoot, "sys/net/ipv4/tcp_congestion_control"))
	rebootRequired := fileExists(a.rebootRequiredPath)
	fmt.Fprintf(&sb, "reboot_required: %t\n", rebootRequired)

	memTotal, memUsed, diskTotal, diskUsed := a.collectResources()
	fmt.Fprintf(&sb, "mem_total: %s\n", formatHumanBytes(memTotal))
	fmt.Fprintf(&sb, "mem_used: %s\n", formatHumanBytes(memUsed))
	fmt.Fprintf(&sb, "mem_free: %s\n", formatHumanBytes(subBytes(memTotal, memUsed)))
	fmt.Fprintf(&sb, "disk_total: %s\n", formatHumanBytes(diskTotal))
	fmt.Fprintf(&sb, "disk_used: %s\n", formatHumanBytes(diskUsed))
	fmt.Fprintf(&sb, "disk_free: %s\n", formatHumanBytes(subBytes(diskTotal, diskUsed)))

	certs := scanCertDirs(a.certDirs())
	if len(certs) == 0 {
		sb.WriteString("certs: none\n")
	} else {
		for _, c := range certs {
			fmt.Fprintf(&sb, "cert: %s not_after=%s\n", c.domain, c.notAfter.UTC().Format(time.RFC3339))
		}
	}

	a.sendAck(panel.AgentAck{
		RequestID: req.RequestID, Action: req.Action, Status: "succeeded",
		Message: "sysinfo collected", Output: sb.String(),
		RebootRequired: rebootRequired, DurationMS: time.Since(start).Milliseconds(),
	})
}

func subBytes(total, used uint64) uint64 {
	if used > total {
		return 0
	}
	return total - used
}

func formatHumanBytes(b uint64) string {
	const (
		kb = 1024
		mb = 1024 * kb
		gb = 1024 * mb
	)
	switch {
	case b >= gb:
		return fmt.Sprintf("%.2f GB", float64(b)/float64(gb))
	case b >= mb:
		return fmt.Sprintf("%.1f MB", float64(b)/float64(mb))
	case b >= kb:
		return fmt.Sprintf("%.1f KB", float64(b)/float64(kb))
	default:
		return fmt.Sprintf("%d B", b)
	}
}

func defaultCollectResources() (memTotal, memUsed, diskTotal, diskUsed uint64) {
	s := monitor.Collect()
	return s.MemTotal, s.MemUsed, s.DiskTotal, s.DiskUsed
}

func readOSRelease(path string) string {
	data, err := os.ReadFile(path)
	if err != nil {
		return "unknown"
	}
	var pretty, name, version string
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(line, "PRETTY_NAME="):
			pretty = unquoteOSRelease(strings.TrimPrefix(line, "PRETTY_NAME="))
		case strings.HasPrefix(line, "NAME="):
			name = unquoteOSRelease(strings.TrimPrefix(line, "NAME="))
		case strings.HasPrefix(line, "VERSION_ID="):
			version = unquoteOSRelease(strings.TrimPrefix(line, "VERSION_ID="))
		}
	}
	if pretty != "" {
		return pretty
	}
	if name != "" {
		if version != "" {
			return name + " " + version
		}
		return name
	}
	return "unknown"
}

func unquoteOSRelease(s string) string {
	s = strings.TrimSpace(s)
	if len(s) >= 2 && (s[0] == '"' || s[0] == '\'') && s[len(s)-1] == s[0] {
		return s[1 : len(s)-1]
	}
	return s
}

func readProcFile(root, rel string) string {
	data, err := os.ReadFile(filepath.Join(root, rel))
	if err != nil {
		return "unknown"
	}
	return strings.TrimSpace(string(data))
}

// readHostUptime reads the host's Linux /proc/uptime and formats it for the
// sysinfo report. The file contains "<uptime_sec> <idle_sec>"; only the first
// field (host uptime) is used. This is deliberately not monitor.Collect():
// that reports the cbnode process uptime, not the system uptime.
func readHostUptime(procRoot string) string {
	data, err := os.ReadFile(filepath.Join(procRoot, "uptime"))
	if err != nil {
		return "unknown"
	}
	fields := strings.Fields(string(data))
	if len(fields) == 0 {
		return "unknown"
	}
	seconds, err := strconv.ParseFloat(fields[0], 64)
	if err != nil || math.IsNaN(seconds) || math.IsInf(seconds, 0) || seconds < 0 ||
		seconds > float64(math.MaxInt64) {
		return "unknown"
	}
	return formatUptime(int64(seconds))
}

// formatUptime renders whole seconds as a compact human-readable duration:
// "12d 3h 45m", "3h 45m", "45m", or "45s" below one minute.
func formatUptime(seconds int64) string {
	if seconds < 0 {
		return "unknown"
	}
	if seconds < 60 {
		return fmt.Sprintf("%ds", seconds)
	}
	days := seconds / 86400
	hours := (seconds % 86400) / 3600
	minutes := (seconds % 3600) / 60

	var parts []string
	if days > 0 {
		parts = append(parts, fmt.Sprintf("%dd", days))
	}
	if hours > 0 {
		parts = append(parts, fmt.Sprintf("%dh", hours))
	}
	if minutes > 0 {
		parts = append(parts, fmt.Sprintf("%dm", minutes))
	}
	if len(parts) == 0 {
		return "0s"
	}
	return strings.Join(parts, " ")
}

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

// agentCertInfo is one issued certificate discovered under a cert dir.
type agentCertInfo struct {
	domain   string
	notAfter time.Time
}

// scanCertDirs walks the given cert directories (bounded depth / file count)
// and collects the domain + expiry of every PEM certificate found. It reads
// both the cbnode cert.pem layout and certmagic's certificates/<issuer>/<domain>
// *.crt layout. Best-effort: unreadable entries are skipped.
func scanCertDirs(dirs []string) []agentCertInfo {
	seen := make(map[string]time.Time)
	for _, dir := range dirs {
		if dir == "" {
			continue
		}
		files := 0
		_ = filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return nil
			}
			if d.IsDir() {
				rel, _ := filepath.Rel(dir, path)
				if rel != "." && strings.Count(rel, string(os.PathSeparator)) >= 4 {
					return filepath.SkipDir
				}
				return nil
			}
			name := d.Name()
			if name != "cert.pem" && !strings.HasSuffix(name, ".crt") {
				return nil
			}
			files++
			if files > 200 {
				return filepath.SkipAll
			}
			// Skip oversized candidates from their directory entry so a huge
			// cert bundle is never read into memory just to be discarded.
			if info, err := d.Info(); err != nil || info.Size() > 1<<20 {
				return nil
			}
			data, err := os.ReadFile(path)
			if err != nil || len(data) > 1<<20 {
				return nil
			}
			for {
				block, rest := pem.Decode(data)
				if block == nil {
					break
				}
				data = rest
				if block.Type != "CERTIFICATE" {
					continue
				}
				cert, err := x509.ParseCertificate(block.Bytes)
				if err != nil {
					continue
				}
				domains := cert.DNSNames
				if len(domains) == 0 && cert.Subject.CommonName != "" {
					domains = []string{cert.Subject.CommonName}
				}
				for _, domain := range domains {
					if prev, ok := seen[domain]; !ok || cert.NotAfter.After(prev) {
						seen[domain] = cert.NotAfter
					}
				}
			}
			return nil
		})
	}
	out := make([]agentCertInfo, 0, len(seen))
	for domain, notAfter := range seen {
		out = append(out, agentCertInfo{domain: domain, notAfter: notAfter})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].domain < out[j].domain })
	return out
}

// ─── logs ───────────────────────────────────────────────────────────────────

func (a *AgentOps) runLogs(ctx context.Context, req AgentOpRequest) {
	start := time.Now()
	lines := paramInt(req.Params, "lines", 100)
	if lines < 50 {
		lines = 50
	}
	if lines > 300 {
		lines = 300
	}
	if _, err := a.lookPath("journalctl"); err != nil {
		a.sendAck(panel.AgentAck{
			RequestID: req.RequestID, Action: req.Action, Status: "unsupported",
			Message: "journalctl not available", DurationMS: time.Since(start).Milliseconds(),
		})
		return
	}
	output, code, err := a.execCommand(ctx, "journalctl", "-u", "cbnode", "-n", strconv.Itoa(lines), "--no-pager")
	// Redaction happens in sendAck. Masking here first would shorten the
	// payload below the 32KB threshold and hide the fact that the tail starts
	// in the middle of a line.
	status, message := "succeeded", fmt.Sprintf("last %d log lines", lines)
	if err != nil || code != 0 {
		status, message = "failed", fmt.Sprintf("journalctl exited with code %d", code)
	}
	a.sendAck(panel.AgentAck{
		RequestID: req.RequestID, Action: req.Action, Status: status, Message: message,
		Output: output, ExitCode: code, DurationMS: time.Since(start).Milliseconds(),
	})
}

// Secret-masking patterns: key=value (env / slog / URL query), JSON
// "key": "value", YAML `key: value`, and HTTP Authorization headers. Keys
// containing token/secret/password/apikey/psk plus user/uuid identities are
// masked, as are all Authorization schemes (Bearer, Basic, Digest, ...).
var (
	secretKVRE       = regexp.MustCompile(`(?i)([a-z0-9_]*(?:token|secret|password|api_?key|psk)[a-z0-9_]*=)[^\s&"']+`)
	secretIdentityKV = regexp.MustCompile(`(?i)\b(user|uuid)=[^\s&"']+`)
	secretJSONRE     = regexp.MustCompile(`(?i)("[a-z0-9_]*(?:token|secret|password|api_?key|psk)[a-z0-9_]*"\s*:\s*")[^"]*(")`)
	secretJSONIDRE   = regexp.MustCompile(`(?i)("(?:user|uuid)"\s*:\s*")[^"]*(")`)
	secretYAMLRE     = regexp.MustCompile(`(?im)^(\s*[a-z0-9_.-]*(?:token|secret|password|api_?key|psk)[a-z0-9_.-]*\s*:\s*)(.+)$`)
	secretYAMLIDRE   = regexp.MustCompile(`(?im)^(\s*(?:user|uuid)\s*:\s*)(.+)$`)
	// Any Authorization scheme (Bearer, Basic, Digest, ...), not just Bearer.
	secretAuthRE = regexp.MustCompile(`(?i)(authorization\s*:\s*[a-z][a-z0-9._-]*\s+)\S+`)
)

func maskSecrets(s string) string {
	s = secretKVRE.ReplaceAllString(s, "${1}***")
	s = secretIdentityKV.ReplaceAllString(s, "${1}=***")
	s = secretJSONRE.ReplaceAllString(s, "${1}***${2}")
	s = secretJSONIDRE.ReplaceAllString(s, "${1}***${2}")
	s = secretYAMLRE.ReplaceAllString(s, "${1}***")
	s = secretYAMLIDRE.ReplaceAllString(s, "${1}***")
	s = secretAuthRE.ReplaceAllString(s, "${1}***")
	return s
}

// maskAck redacts credentials from the panel-visible text fields of an ack.
// Every outbound receipt must pass through it, including acks that are built
// outside HandleOp/sendAck.
func maskAck(ack panel.AgentAck) panel.AgentAck {
	ack.Message = maskSecrets(ack.Message)
	ack.Output = maskSecrets(ack.Output)
	return ack
}

// ─── probe ──────────────────────────────────────────────────────────────────

func (a *AgentOps) runProbe(ctx context.Context, req AgentOpRequest) {
	start := time.Now()
	target := paramString(req.Params, "target")
	var output, message, status string
	if target == "" {
		output = a.probeDefault(ctx)
		status, message = "succeeded", "outbound probe completed"
	} else {
		var ok bool
		output, message, ok = a.probeTarget(ctx, target)
		if ok {
			status = "succeeded"
		} else {
			status = "failed"
		}
	}
	a.sendAck(panel.AgentAck{
		RequestID: req.RequestID, Action: req.Action, Status: status, Message: message,
		Output: output, DurationMS: time.Since(start).Milliseconds(),
	})
}

// probeDefault fetches the egress IPv4/IPv6 concurrently and measures TCP/TLS
// connect latency to the common sites concurrently (3s budget each).
func (a *AgentOps) probeDefault(ctx context.Context) string {
	var sb strings.Builder

	type ipResult struct{ network, ip, errStr string }
	ipCh := make(chan ipResult, 2)
	for _, network := range []string{"tcp4", "tcp6"} {
		go func(network string) {
			ip, err := a.fetchEgressIP(ctx, network)
			r := ipResult{network: network, ip: ip}
			if err != nil {
				r.errStr = err.Error()
			}
			ipCh <- r
		}(network)
	}
	ips := make(map[string]ipResult, 2)
	for i := 0; i < 2; i++ {
		r := <-ipCh
		ips[r.network] = r
	}
	for _, network := range []string{"tcp4", "tcp6"} {
		r := ips[network]
		label := "egress_ipv4"
		if network == "tcp6" {
			label = "egress_ipv6"
		}
		if r.errStr != "" {
			fmt.Fprintf(&sb, "%s: unavailable (%s)\n", label, r.errStr)
		} else {
			fmt.Fprintf(&sb, "%s: %s\n", label, r.ip)
		}
	}

	type siteResult struct {
		addr   string
		ms     float64
		errStr string
	}
	sites := a.probeSites
	results := make([]siteResult, len(sites))
	var wg sync.WaitGroup
	for i, addr := range sites {
		wg.Add(1)
		go func(i int, addr string) {
			defer wg.Done()
			d, err := a.probeSiteTLS(ctx, addr)
			if err != nil {
				results[i] = siteResult{addr: addr, errStr: err.Error()}
			} else {
				results[i] = siteResult{addr: addr, ms: float64(d.Microseconds()) / 1000.0}
			}
		}(i, addr)
	}
	wg.Wait()
	for _, r := range results {
		if r.errStr != "" {
			fmt.Fprintf(&sb, "site %s: error (%s)\n", r.addr, r.errStr)
		} else {
			fmt.Fprintf(&sb, "site %s: %.1fms\n", r.addr, r.ms)
		}
	}
	return sb.String()
}

// fetchEgressIP queries the lightweight trace endpoint forcing the given IP
// family (tcp4 / tcp6) with a 3s budget.
func (a *AgentOps) fetchEgressIP(ctx context.Context, network string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	dialer := &net.Dialer{Timeout: 3 * time.Second}
	transport := &http.Transport{
		DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
			return dialer.DialContext(ctx, network, addr)
		},
		TLSHandshakeTimeout: 3 * time.Second,
		// One-shot probe: never pool idle connections, and release any that
		// linger so repeated probes do not accumulate sockets/goroutines.
		DisableKeepAlives: true,
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{
		Timeout:   3 * time.Second,
		Transport: transport,
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, a.probeEgressURL, nil)
	if err != nil {
		return "", err
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if err != nil {
		return "", err
	}
	text := strings.TrimSpace(string(body))
	ip := text
	for _, line := range strings.Split(text, "\n") {
		if strings.HasPrefix(line, "ip=") {
			ip = strings.TrimSpace(strings.TrimPrefix(line, "ip="))
			break
		}
	}
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return "", fmt.Errorf("invalid egress ip %q", ip)
	}
	return addr.String(), nil
}

// probeSiteTLS measures TCP + TLS handshake latency to addr (3s budget).
func (a *AgentOps) probeSiteTLS(ctx context.Context, addr string) (time.Duration, error) {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return 0, err
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	start := time.Now()
	conn, err := a.probeDial("tcp", addr, 3*time.Second)
	if err != nil {
		return 0, err
	}
	defer conn.Close()
	tlsConn := tls.Client(conn, &tls.Config{ServerName: host})
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		return 0, err
	}
	return time.Since(start), nil
}

// probeBlockedV4/V6 mirror the kernel's remote-list SSRF policy: a probe must
// never be usable as an internal port scanner. Loopback, RFC1918, link-local,
// ULA, unspecified and multicast are also covered by the netip predicates.
var (
	probeBlockedV4 = []netip.Prefix{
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
	probeBlockedV6 = []netip.Prefix{
		netip.MustParsePrefix("64:ff9b::/96"),  // NAT64
		netip.MustParsePrefix("2001:db8::/32"), // documentation
	}
)

// isNonPublicProbeAddr reports whether addr must not be dialed by a probe.
func isNonPublicProbeAddr(addr netip.Addr) bool {
	if !addr.IsValid() {
		return true
	}
	// Reject IPv4-mapped IPv6 (::ffff:0:0/96) outright, like the kernel does.
	if addr.Is4In6() {
		return true
	}
	if addr.IsLoopback() || addr.IsPrivate() || addr.IsUnspecified() ||
		addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() ||
		addr.IsMulticast() || addr.IsInterfaceLocalMulticast() {
		return true
	}
	prefixes := probeBlockedV6
	if addr.Is4() {
		prefixes = probeBlockedV4
	}
	for _, p := range prefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

// probeTarget resolves the custom target once, then runs 5 serial TCP connects
// (1s each, 100ms apart) and reports success/loss and min/avg/max latency.
func (a *AgentOps) probeTarget(ctx context.Context, target string) (output, message string, ok bool) {
	host, port, err := splitProbeTarget(target)
	if err != nil {
		return "", err.Error(), false
	}
	var ip string
	if addr, err := netip.ParseAddr(host); err == nil {
		if isNonPublicProbeAddr(addr) {
			return "", fmt.Sprintf("refusing to probe non-public address %s", addr), false
		}
		ip = addr.String()
	} else {
		ips, err := a.probeResolve(ctx, host)
		if err != nil {
			return "", fmt.Sprintf("dns lookup failed: %v", err), false
		}
		if len(ips) == 0 {
			return "", "dns lookup returned no addresses", false
		}
		for _, candidate := range ips {
			addr, err := netip.ParseAddr(candidate)
			if err != nil || isNonPublicProbeAddr(addr) {
				continue
			}
			ip = addr.String()
			break
		}
		if ip == "" {
			return "", fmt.Sprintf("refusing to probe non-public address %s", strings.Join(ips, ", ")), false
		}
	}
	address := net.JoinHostPort(ip, strconv.Itoa(port))

	const attempts = 5
	var latencies []float64
	success := 0
	for i := 0; i < attempts; i++ {
		if i > 0 {
			select {
			case <-time.After(100 * time.Millisecond):
			case <-ctx.Done():
			}
		}
		start := time.Now()
		conn, err := a.probeDial("tcp", address, time.Second)
		if err == nil {
			latencies = append(latencies, float64(time.Since(start).Microseconds())/1000.0)
			success++
			conn.Close()
		}
	}

	var sb strings.Builder
	fmt.Fprintf(&sb, "target: %s\n", target)
	fmt.Fprintf(&sb, "resolved_ip: %s\n", ip)
	fmt.Fprintf(&sb, "success: %d/%d\n", success, attempts)
	fmt.Fprintf(&sb, "loss_rate: %.1f%%\n", float64(attempts-success)/float64(attempts)*100)
	if len(latencies) > 0 {
		min, max, sum := latencies[0], latencies[0], 0.0
		for _, l := range latencies {
			if l < min {
				min = l
			}
			if l > max {
				max = l
			}
			sum += l
		}
		fmt.Fprintf(&sb, "latency_ms min/avg/max: %.1f/%.1f/%.1f\n", min, sum/float64(len(latencies)), max)
	} else {
		sb.WriteString("latency_ms min/avg/max: n/a\n")
	}
	if success == 0 {
		return sb.String(), "all 5 connection attempts failed", false
	}
	return sb.String(), fmt.Sprintf("success %d/%d", success, attempts), true
}

// splitProbeTarget parses "host:port" or a bare host/IP (default port 443),
// strictly validating the host and the port range 1..65535.
func splitProbeTarget(target string) (string, int, error) {
	target = strings.TrimSpace(target)
	if target == "" {
		return "", 0, fmt.Errorf("invalid target: empty")
	}
	if addr, err := netip.ParseAddr(target); err == nil {
		return addr.String(), 443, nil
	}
	host, portStr, err := net.SplitHostPort(target)
	if err != nil {
		host, portStr = target, "443"
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return "", 0, fmt.Errorf("invalid target port: %q", portStr)
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		return addr.String(), port, nil
	}
	if !isValidProbeHost(host) {
		return "", 0, fmt.Errorf("invalid target host: %q", host)
	}
	return host, port, nil
}

func isValidProbeHost(host string) bool {
	if len(host) == 0 || len(host) > 253 {
		return false
	}
	for _, label := range strings.Split(host, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, r := range label {
			if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-') {
				return false
			}
		}
	}
	return true
}

func defaultProbeDial(network, address string, timeout time.Duration) (net.Conn, error) {
	return net.DialTimeout(network, address, timeout)
}

func defaultProbeResolve(ctx context.Context, host string) ([]string, error) {
	return net.DefaultResolver.LookupHost(ctx, host)
}

// ─── test_exit ──────────────────────────────────────────────────────────────

// defaultTestExitTarget is the destination used when the panel omits target.
const defaultTestExitTarget = "cp.cloudflare.com:80"

// runTestExit builds one temporary outbound from panel-supplied protocol
// settings, dials target through it and issues GET /generate_204. The result is
// purely diagnostic: no config is written and the node kernel is untouched.
func (a *AgentOps) runTestExit(ctx context.Context, req AgentOpRequest) {
	start := time.Now()
	protocol := strings.ToLower(paramString(req.Params, "protocol"))
	if protocol == "" {
		a.sendAck(panel.AgentAck{
			RequestID: req.RequestID, Action: req.Action, Status: "failed",
			Output:  fmt.Sprintf("ok: false\nstage: build\nerror: protocol is required\nduration_ms: %d\n", time.Since(start).Milliseconds()),
			Message: "protocol is required", DurationMS: time.Since(start).Milliseconds(),
		})
		return
	}
	if !isTestExitProtocol(protocol) {
		a.sendAck(panel.AgentAck{
			RequestID: req.RequestID, Action: req.Action, Status: "unsupported",
			Message: fmt.Sprintf("protocol %q is not supported by test_exit", protocol),
		})
		return
	}

	settings, _ := req.Params["settings"].(map[string]any)
	if testExitUsesProxyTag(req.Params, settings) {
		a.sendAck(panel.AgentAck{
			RequestID: req.RequestID, Action: req.Action, Status: "unsupported",
			Message: "test_exit does not support proxy_tag or chained outbounds",
		})
		return
	}
	if len(settings) == 0 {
		a.sendAck(panel.AgentAck{
			RequestID: req.RequestID, Action: req.Action, Status: "failed",
			Output:  fmt.Sprintf("ok: false\nstage: build\nerror: settings is required\nduration_ms: %d\n", time.Since(start).Milliseconds()),
			Message: "settings is required", DurationMS: time.Since(start).Milliseconds(),
		})
		return
	}

	outbound := model.OutboundConfig{Tag: singbox.TestExitTag, Protocol: protocol, Settings: settings}
	if err := model.ValidateCustomOutboundsForKernel([]model.OutboundConfig{outbound}, "singbox", nil); err != nil {
		a.sendAck(panel.AgentAck{
			RequestID: req.RequestID, Action: req.Action, Status: "failed",
			Output:  fmt.Sprintf("ok: false\nstage: build\nerror: %v\nduration_ms: %d\n", err, time.Since(start).Milliseconds()),
			Message: "invalid exit settings", DurationMS: time.Since(start).Milliseconds(),
		})
		return
	}

	target := paramString(req.Params, "target")
	if target == "" {
		target = defaultTestExitTarget
	}
	result := a.testExit(ctx, outbound, target)
	if result.DurationMS == 0 {
		result.DurationMS = time.Since(start).Milliseconds()
	}

	var output strings.Builder
	fmt.Fprintf(&output, "protocol: %s\n", protocol)
	fmt.Fprintf(&output, "target: %s\n", target)
	fmt.Fprintf(&output, "ok: %t\n", result.OK)
	if result.StatusCode != 0 {
		fmt.Fprintf(&output, "status_code: %d\n", result.StatusCode)
	}
	fmt.Fprintf(&output, "duration_ms: %d\n", result.DurationMS)
	if !result.OK {
		stage := result.Stage
		if stage == "" {
			stage = singbox.ExitTestStageBuild
		}
		fmt.Fprintf(&output, "stage: %s\n", stage)
		if result.Err != nil {
			fmt.Fprintf(&output, "error: %s\n", redactExitError(result.Err, settings))
		}
	}

	status, message := "succeeded", "exit test succeeded"
	if !result.OK {
		status = "failed"
		message = "exit test failed at " + string(result.Stage)
		if result.Stage == "" {
			message = "exit test failed at build"
		}
	}
	a.sendAck(panel.AgentAck{
		RequestID: req.RequestID, Action: req.Action, Status: status, Message: message,
		Output: output.String(), DurationMS: time.Since(start).Milliseconds(),
	})
}

// exitSecretSettingKeys are settings whose values must never appear in a
// test_exit receipt, even if a build/dial error happens to echo them.
var exitSecretSettingKeys = map[string]struct{}{
	"password":      {},
	"psk":           {},
	"uuid":          {},
	"token":         {},
	"auth":          {},
	"auth_str":      {},
	"obfs_password": {},
	"private_key":   {},
	"privatekey":    {},
	"secret_key":    {},
	"secretkey":     {},
	"short_id":      {},
}

// redactExitError removes credential settings values from an error string and
// then applies the generic key=value/JSON/YAML masking. Values are replaced
// longest-first so one secret cannot survive as a substring of another.
func redactExitError(err error, settings map[string]any) string {
	if err == nil {
		return ""
	}
	text := err.Error()
	type secretValue struct {
		value  string
		length int
	}
	var secrets []secretValue
	for key, value := range settings {
		if _, secret := exitSecretSettingKeys[strings.ToLower(strings.TrimSpace(key))]; !secret {
			continue
		}
		textValue := strings.TrimSpace(fmt.Sprintf("%v", value))
		if textValue != "" {
			secrets = append(secrets, secretValue{value: textValue, length: len(textValue)})
		}
	}
	sort.Slice(secrets, func(i, j int) bool { return secrets[i].length > secrets[j].length })
	for _, secret := range secrets {
		text = strings.ReplaceAll(text, secret.value, "***")
	}
	return maskSecrets(text)
}

// isTestExitProtocol reports whether protocol is a concrete proxy outbound that
// test_exit can build. Group protocols are deliberately excluded.
func isTestExitProtocol(protocol string) bool {
	if model.IsGroupProtocol(protocol) {
		return false
	}
	support, ok := model.OutboundSupportMatrix()["singbox"]
	if !ok {
		return false
	}
	for _, candidate := range support.Protocols {
		if strings.EqualFold(candidate, protocol) {
			return true
		}
	}
	return false
}

// testExitUsesProxyTag reports whether proxy_tag/detour was supplied either at
// the request top level or inside settings. test_exit does not chain outbounds.
func testExitUsesProxyTag(params, settings map[string]any) bool {
	keys := []string{"proxy_tag", "proxyTag", "detour"}
	for _, key := range keys {
		if value, ok := params[key]; ok && strings.TrimSpace(fmt.Sprintf("%v", value)) != "" {
			return true
		}
		if value, ok := settings[key]; ok && strings.TrimSpace(fmt.Sprintf("%v", value)) != "" {
			return true
		}
	}
	return false
}

// ─── sys_upgrade ────────────────────────────────────────────────────────────

func (a *AgentOps) runSysUpgrade(ctx context.Context, req AgentOpRequest) {
	start := time.Now()
	if _, err := a.lookPath("apt-get"); err != nil {
		a.sendAck(panel.AgentAck{
			RequestID: req.RequestID, Action: req.Action, Status: "unsupported",
			Message: "apt-get not available", DurationMS: time.Since(start).Milliseconds(),
		})
		return
	}
	a.sendAck(panel.AgentAck{
		RequestID: req.RequestID, Action: req.Action, Status: "running",
		Message: "system upgrade started", DurationMS: time.Since(start).Milliseconds(),
	})

	out1, code1, err1 := a.execCommand(ctx, "apt-get", "update")
	if err1 != nil || code1 != 0 {
		a.sendAck(panel.AgentAck{
			RequestID: req.RequestID, Action: req.Action, Status: "failed",
			Message: fmt.Sprintf("apt-get update exited with code %d", code1),
			Output:  out1, ExitCode: code1, DurationMS: time.Since(start).Milliseconds(),
		})
		return
	}
	out2, code2, err2 := a.execCommand(ctx, "apt-get", "-y",
		"-o", "Dpkg::Options::=--force-confdef",
		"-o", "Dpkg::Options::=--force-confold",
		"full-upgrade")
	rebootRequired := fileExists(a.rebootRequiredPath)
	status, message := "succeeded", "system upgrade completed"
	if err2 != nil || code2 != 0 {
		status, message = "failed", fmt.Sprintf("apt-get full-upgrade exited with code %d", code2)
	}
	// Never auto-reboot the host; only report reboot_required.
	a.sendAck(panel.AgentAck{
		RequestID: req.RequestID, Action: req.Action, Status: status, Message: message,
		Output: out1 + "\n" + out2, ExitCode: code2, RebootRequired: rebootRequired,
		DurationMS: time.Since(start).Milliseconds(),
	})
}

// ─── upgrade (self-upgrade from GitHub release) ─────────────────────────────

func (a *AgentOps) runUpgrade(ctx context.Context, req AgentOpRequest) {
	start := time.Now()
	version := paramString(req.Params, "version")
	a.sendAck(panel.AgentAck{
		RequestID: req.RequestID, Action: req.Action, Status: "running",
		Message: "downloading release", TargetVersion: version,
		DurationMS: time.Since(start).Milliseconds(),
	})
	fail := func(msg string) {
		a.sendAck(panel.AgentAck{
			RequestID: req.RequestID, Action: req.Action, Status: "failed",
			Message: msg, TargetVersion: version, DurationMS: time.Since(start).Milliseconds(),
		})
	}

	tag, assetURL, checksumURL, err := a.resolveRelease(ctx, version)
	if err != nil {
		fail(err.Error())
		return
	}
	assetName := releaseAssetName()
	expected, err := a.fetchChecksum(ctx, checksumURL, assetName)
	if err != nil {
		fail(err.Error())
		return
	}
	exePath, err := a.executablePath()
	if err != nil {
		fail(fmt.Sprintf("resolve executable: %v", err))
		return
	}
	tmpPath, err := a.downloadAndVerify(ctx, assetURL, exePath, expected)
	if err != nil {
		fail(err.Error())
		return
	}
	if err := os.Chmod(tmpPath, 0o755); err != nil {
		os.Remove(tmpPath)
		fail(fmt.Sprintf("chmod new binary: %v", err))
		return
	}
	if err := os.Rename(tmpPath, exePath); err != nil {
		os.Remove(tmpPath)
		fail(fmt.Sprintf("replace binary: %v", err))
		return
	}

	// The running process still has the old executable mapped, so replacing
	// the file is not proof that the new version starts. Persist the target
	// before exiting; the restarted binary confirms it through
	// ReportPendingUpgrade. If the marker cannot be written, report failure
	// rather than claiming an unverifiable upgrade.
	pending := PendingUpgrade{
		RequestID:     req.RequestID,
		TargetVersion: tag,
		StartedAt:     time.Now().UTC(),
	}
	if err := SavePendingUpgrade(a.pendingUpgradePath, pending); err != nil {
		nlog.Core().Warn("agent: record pending upgrade failed",
			"request_id", req.RequestID, "target_version", tag, "error", err)
		a.sendAck(panel.AgentAck{
			RequestID: req.RequestID, Action: req.Action, Status: "failed",
			Message:       fmt.Sprintf("binary replaced but record pending upgrade: %v", err),
			TargetVersion: tag, DurationMS: time.Since(start).Milliseconds(),
		})
		return
	}

	a.sendAck(panel.AgentAck{
		RequestID: req.RequestID, Action: req.Action, Status: "accepted",
		Message: "binary replaced; restarting to verify", TargetVersion: tag,
		DurationMS: time.Since(start).Milliseconds(),
	})
	a.waitFlush()
	nlog.Core().Info("agent: exiting for upgrade", "target_version", tag)
	a.requestExit(0)
}

// handlePendingUpgradeOp applies the persistent pending-upgrade marker before
// an upgrade request may execute. It returns true when the request was fully
// handled (succeeded replay or failed rejection) and must not fall through to
// maintenance/runUpgrade. It returns false only when no marker exists.
func (a *AgentOps) handlePendingUpgradeOp(req AgentOpRequest) bool {
	a.pendingUpgradeMu.Lock()
	defer a.pendingUpgradeMu.Unlock()

	// Re-check the ack cache under the pending-upgrade lock: an async
	// ReportPendingUpgrade/ConfirmPendingUpgrade may have just cached and
	// cleared the marker while this request waited for the lock. Falling
	// through here would upgrade a second time for the same request_id.
	if ack, ok := a.cachedAck(req.RequestID); ok {
		a.sendCachedAck(ack)
		return true
	}

	pending, err := LoadPendingUpgrade(a.pendingUpgradePath)
	if err != nil {
		nlog.Core().Warn("agent: load pending upgrade failed", "error", err)
		a.sendAck(panel.AgentAck{
			RequestID: req.RequestID, Action: req.Action, Status: "failed",
			Message:       "pending upgrade marker is unreadable; refusing upgrade until it is resolved",
			TargetVersion: paramString(req.Params, "version"),
		})
		return true
	}
	if pending == nil {
		return false
	}

	if pending.TargetVersion != "" && pending.TargetVersion == a.currentVersion &&
		pending.RequestID == req.RequestID {
		a.confirmPendingUpgradeLocked(pending, a.currentVersion, a.sendCachedAck)
		return true
	}

	message := "a pending upgrade is awaiting confirmation"
	if pending.TargetVersion != "" {
		message = fmt.Sprintf("a pending upgrade to %s is awaiting confirmation", pending.TargetVersion)
	}
	a.sendAck(panel.AgentAck{
		RequestID: req.RequestID, Action: req.Action, Status: "failed",
		Message:       message,
		TargetVersion: pending.TargetVersion,
	})
	return true
}

// cachePendingUpgradeAck builds the succeeded receipt for a verified marker,
// redacts it and records it for replay. Caller must hold pendingUpgradeMu.
func (a *AgentOps) cachePendingUpgradeAck(pending *PendingUpgrade, currentVersion string) panel.AgentAck {
	// Confirmation may be sent directly through the WS client (not sendAck),
	// so apply the same redaction here.
	ack := maskAck(panel.AgentAck{
		RequestID:      pending.RequestID,
		Action:         ActionUpgrade,
		Status:         "succeeded",
		Message:        "upgrade verified; target version is running",
		CurrentVersion: currentVersion,
		TargetVersion:  pending.TargetVersion,
	})
	a.rememberAck(ack)
	return ack
}

// confirmPendingUpgradeLocked sends the verified pending-upgrade receipt and
// clears the marker only after send reports success. On send failure the ack
// cache entry is dropped so a later retry re-checks the retained marker. The
// caller must hold pendingUpgradeMu.
func (a *AgentOps) confirmPendingUpgradeLocked(pending *PendingUpgrade, currentVersion string, send func(panel.AgentAck) bool) bool {
	ack := a.cachePendingUpgradeAck(pending, currentVersion)
	if send == nil || !send(ack) {
		a.forgetAck(ack)
		return false
	}
	if err := ClearPendingUpgrade(a.pendingUpgradePath); err != nil {
		nlog.Core().Warn("agent: clear pending upgrade failed", "error", err)
		return false
	}
	return true
}

// ConfirmPendingUpgrade reads the pending-upgrade marker, builds and caches
// the succeeded receipt, sends it through send and clears the marker only when
// send returns true. It returns true when the marker was confirmed and
// cleared. A missing/mismatched/unreadable marker or a failed send leaves the
// marker in place (unreadable markers are only logged).
func (a *AgentOps) ConfirmPendingUpgrade(currentVersion string, send func(panel.AgentAck) bool) bool {
	a.pendingUpgradeMu.Lock()
	defer a.pendingUpgradeMu.Unlock()

	pending, err := LoadPendingUpgrade(a.pendingUpgradePath)
	if err != nil {
		nlog.Core().Warn("agent: load pending upgrade failed", "error", err)
		return false
	}
	if pending == nil || pending.TargetVersion == "" || pending.TargetVersion != currentVersion {
		return false
	}
	return a.confirmPendingUpgradeLocked(pending, currentVersion, send)
}

// ReportPendingUpgrade returns the terminal acknowledgement for a binary
// replacement recorded by the previous process. It only reports success when
// the process actually runs the recorded TargetVersion, and caches the ack for
// replay. A version mismatch (or an unreadable marker) returns nil and leaves
// the marker in place for manual inspection. The caller sends the returned ack
// and then clears the marker (or uses ConfirmPendingUpgrade for the combined
// send-and-clear path).
func (a *AgentOps) ReportPendingUpgrade(currentVersion string) *panel.AgentAck {
	a.pendingUpgradeMu.Lock()
	defer a.pendingUpgradeMu.Unlock()

	pending, err := LoadPendingUpgrade(a.pendingUpgradePath)
	if err != nil {
		nlog.Core().Warn("agent: load pending upgrade failed", "error", err)
		return nil
	}
	if pending == nil || pending.TargetVersion == "" || pending.TargetVersion != currentVersion {
		return nil
	}
	ack := a.cachePendingUpgradeAck(pending, currentVersion)
	return &ack
}

// ClearPendingUpgrade removes the pending marker after the terminal ack has
// actually been flushed to the panel.
func (a *AgentOps) ClearPendingUpgrade() error {
	a.pendingUpgradeMu.Lock()
	defer a.pendingUpgradeMu.Unlock()
	return ClearPendingUpgrade(a.pendingUpgradePath)
}

// releaseAssetName matches the CI release artifact naming: cbnode-<goos>-<goarch>
// (e.g. cbnode-linux-amd64). See .github/workflows/ci.yml and Makefile.
func releaseAssetName() string {
	return fmt.Sprintf("cbnode-%s-%s", runtime.GOOS, runtime.GOARCH)
}

type githubRelease struct {
	TagName string `json:"tag_name"`
	Assets  []struct {
		Name               string `json:"name"`
		BrowserDownloadURL string `json:"browser_download_url"`
	} `json:"assets"`
}

func (a *AgentOps) resolveRelease(ctx context.Context, version string) (tag, assetURL, checksumURL string, err error) {
	endpoint := a.apiBase + "/releases/latest"
	if v := strings.TrimSpace(version); v != "" {
		endpoint = a.apiBase + "/releases/tags/" + url.PathEscape(v)
	}
	var rel githubRelease
	if err := a.getJSON(ctx, endpoint, &rel); err != nil {
		return "", "", "", fmt.Errorf("release lookup: %w", err)
	}
	assetName := releaseAssetName()
	for _, as := range rel.Assets {
		switch as.Name {
		case assetName:
			assetURL = as.BrowserDownloadURL
		case "checksums.txt":
			checksumURL = as.BrowserDownloadURL
		}
	}
	if assetURL == "" {
		return "", "", "", fmt.Errorf("release %s has no asset %q", rel.TagName, assetName)
	}
	if checksumURL == "" {
		return "", "", "", fmt.Errorf("release %s has no checksums.txt asset", rel.TagName)
	}
	return rel.TagName, assetURL, checksumURL, nil
}

func (a *AgentOps) getJSON(ctx context.Context, endpoint string, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	resp, err := a.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		// The body may echo credentials (e.g. a rejected token); mask it before
		// it can reach an ack message or the logs.
		return fmt.Errorf("HTTP %d from %s: %s", resp.StatusCode, endpoint,
			maskSecrets(strings.TrimSpace(string(body))))
	}
	return json.NewDecoder(resp.Body).Decode(out)
}

// fetchChecksum downloads checksums.txt and returns the lowercase SHA256 for
// assetName. The file uses standard sha256sum output: "<hex>  <filename>".
func (a *AgentOps) fetchChecksum(ctx context.Context, checksumURL, assetName string) (string, error) {
	data, err := a.downloadBytes(ctx, checksumURL)
	if err != nil {
		return "", fmt.Errorf("download checksums: %w", err)
	}
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		name := strings.TrimPrefix(fields[len(fields)-1], "*")
		if name == assetName {
			sum := strings.ToLower(fields[0])
			if len(sum) != 64 {
				return "", fmt.Errorf("invalid checksum for %s", assetName)
			}
			return sum, nil
		}
	}
	return "", fmt.Errorf("checksums.txt has no entry for %s", assetName)
}

func (a *AgentOps) downloadBytes(ctx context.Context, endpoint string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	resp, err := a.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d from %s", resp.StatusCode, endpoint)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 16<<20))
}

// downloadAndVerify streams the asset into a temp file beside exePath while
// hashing it, then compares the SHA256 to expected. On any error the temp file
// is removed and the current executable is left untouched. The request inherits
// the operation ctx and the body is capped at 256 MiB.
func (a *AgentOps) downloadAndVerify(ctx context.Context, assetURL, exePath, expected string) (string, error) {
	tmp, err := os.CreateTemp(filepath.Dir(exePath), ".cbnode-upgrade-*")
	if err != nil {
		return "", fmt.Errorf("create temp binary: %w", err)
	}
	tmpPath := tmp.Name()
	cleanup := func() {
		tmp.Close()
		os.Remove(tmpPath)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, assetURL, nil)
	if err != nil {
		cleanup()
		return "", fmt.Errorf("download binary: %w", err)
	}
	resp, err := a.httpClient.Do(req)
	if err != nil {
		cleanup()
		return "", fmt.Errorf("download binary: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		cleanup()
		return "", fmt.Errorf("download binary: HTTP %d from %s", resp.StatusCode, assetURL)
	}
	h := sha256.New()
	if _, err := io.Copy(io.MultiWriter(tmp, h), io.LimitReader(resp.Body, 256<<20)); err != nil {
		cleanup()
		return "", fmt.Errorf("write binary: %w", err)
	}
	if err := tmp.Close(); err != nil {
		os.Remove(tmpPath)
		return "", fmt.Errorf("close temp binary: %w", err)
	}
	if got := hex.EncodeToString(h.Sum(nil)); !strings.EqualFold(got, expected) {
		os.Remove(tmpPath)
		return "", fmt.Errorf("checksum mismatch: got %s, want %s", got, expected)
	}
	return tmpPath, nil
}

// defaultExecutablePath resolves the real running binary (following symlinks)
// so the upgrade replaces the actual file systemd launched.
func defaultExecutablePath() (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	return filepath.EvalSymlinks(exe)
}

// ─── reboot ─────────────────────────────────────────────────────────────────

func (a *AgentOps) runReboot(ctx context.Context, req AgentOpRequest) {
	a.sendAck(panel.AgentAck{
		RequestID: req.RequestID, Action: req.Action, Status: "accepted",
		Message: "rebooting host",
	})
	a.waitFlush()
	a.stopNodes()
	// Best-effort flush of filesystem buffers before rebooting.
	_, _, _ = a.execCommand(ctx, "sync")
	_, _, err := a.execCommand(ctx, "systemctl", "reboot")
	if err != nil {
		_, _, err = a.execCommand(ctx, "/sbin/reboot")
	}
	if err != nil {
		a.sendAck(panel.AgentAck{
			RequestID: req.RequestID, Action: req.Action, Status: "failed",
			Message: fmt.Sprintf("reboot command failed: %v", err),
		})
		return
	}
	nlog.Core().Info("agent: reboot issued")
	a.requestExit(0)
}

// ─── uninstall ──────────────────────────────────────────────────────────────

func (a *AgentOps) runUninstall(ctx context.Context, req AgentOpRequest) {
	a.sendAck(panel.AgentAck{
		RequestID: req.RequestID, Action: req.Action, Status: "accepted",
		Message: "uninstalling cbnode",
	})
	a.waitFlush()
	a.stopNodes()

	var errs []string
	runCmd := func(name string, args ...string) {
		if _, _, err := a.execCommand(ctx, name, args...); err != nil {
			errs = append(errs, fmt.Sprintf("%s %s: %v", name, strings.Join(args, " "), err))
		}
	}
	remove := func(path string) {
		if err := os.RemoveAll(path); err != nil {
			errs = append(errs, fmt.Sprintf("remove %s: %v", path, err))
		}
	}

	// Hardcoded whitelist cleanup; disable first so systemd does not relaunch.
	runCmd("systemctl", "disable", "cbnode.service")
	remove(a.servicePath)
	runCmd("systemctl", "daemon-reload")
	// Drop any failed-unit state left by the removal so systemd does not keep
	// the old unit queued for restart. Best-effort: after the file is gone
	// systemd may report the unit as not loaded.
	if _, _, err := a.execCommand(ctx, "systemctl", "reset-failed", "cbnode.service"); err != nil {
		nlog.Core().Debug("agent: reset-failed after unit removal failed", "error", err)
	}
	remove(a.etcDir)
	if exe, err := a.executablePath(); err == nil {
		remove(exe)
	} else {
		errs = append(errs, fmt.Sprintf("resolve executable: %v", err))
	}

	// Drop the pending-upgrade marker so a later reinstall cannot load the
	// previous request_id and acknowledge it as a fresh upgrade success. This
	// is best-effort: cleanup failure is logged but does not change the
	// uninstall result, since the service and unit are already gone.
	upgradeMarker := pendingUpgradeFile(a.pendingUpgradePath)
	if err := a.ClearPendingUpgrade(); err != nil {
		nlog.Core().Warn("agent: failed to clear pending upgrade marker", "path", upgradeMarker, "error", err)
	} else if stateDir := filepath.Dir(upgradeMarker); stateDir != "." && stateDir != string(filepath.Separator) {
		if err := os.Remove(stateDir); err != nil && !os.IsNotExist(err) {
			// Most commonly the state dir still holds unrelated files.
			nlog.Core().Debug("agent: state dir not removed after upgrade marker cleanup", "path", stateDir, "error", err)
		}
	}

	status, message := "succeeded", "cbnode uninstalled"
	if len(errs) > 0 {
		status, message = "failed", strings.Join(errs, "; ")
	}
	a.sendAck(panel.AgentAck{
		RequestID: req.RequestID, Action: req.Action, Status: status, Message: message,
	})
	a.waitFlush()

	// The terminal ack is flushed. systemd's Restart=always may still relaunch
	// the process after we exit, so ask a detached transient unit to stop the
	// (already removed) unit one second from now. Never stop cbnode.service
	// synchronously before the ack — that would kill this process first.
	a.scheduleResidualUnitStop()

	nlog.Core().Info("agent: exiting after uninstall")
	a.requestExit(0)
}

// scheduleResidualUnitStop uses systemd-run to stop cbnode.service shortly
// after this process exits. It is best-effort and never affects the ack.
func (a *AgentOps) scheduleResidualUnitStop() {
	if a.lookPath == nil || a.execCommand == nil {
		return
	}
	if _, err := a.lookPath("systemd-run"); err != nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, _, err := a.execCommand(ctx, "systemd-run", "--no-block", "--on-active=1", "--quiet", "systemctl", "stop", "cbnode.service"); err != nil {
		nlog.Core().Debug("agent: failed to schedule residual unit stop", "error", err)
	}
}

// ─── command execution & param helpers ──────────────────────────────────────

// tailBuffer is an io.Writer that retains only the last limit bytes written.
// Commands are attached to it while they run, so memory stays bounded instead
// of collecting the full output and truncating afterwards. Stderr and stdout
// may be copied concurrently, so writes are serialized.
type tailBuffer struct {
	mu    sync.Mutex
	buf   []byte
	limit int
}

func newTailBuffer(limit int) *tailBuffer {
	return &tailBuffer{limit: limit}
}

func (b *tailBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.limit <= 0 {
		return len(p), nil
	}
	if len(p) >= b.limit {
		b.buf = append(b.buf[:0], p[len(p)-b.limit:]...)
		return len(p), nil
	}
	if drop := len(b.buf) + len(p) - b.limit; drop > 0 {
		b.buf = b.buf[drop:]
	}
	b.buf = append(b.buf, p...)
	return len(p), nil
}

func (b *tailBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return string(b.buf)
}

// defaultExecCommand runs a command with DEBIAN_FRONTEND=noninteractive so
// apt-get never prompts. Returns combined output, exit code (-1 on spawn
// failure) and error. Output is capped while the command runs: only the last
// agentOpOutputLimit bytes are retained.
func defaultExecCommand(ctx context.Context, name string, args ...string) (string, int, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env = append(os.Environ(), "DEBIAN_FRONTEND=noninteractive")
	tail := newTailBuffer(agentOpOutputLimit)
	cmd.Stdout = tail
	cmd.Stderr = tail
	err := cmd.Run()
	code := 0
	if err != nil {
		if ee, ok := err.(*exec.ExitError); ok {
			code = ee.ExitCode()
		} else {
			code = -1
		}
	}
	return tail.String(), code, err
}

func paramString(params map[string]any, key string) string {
	if v, ok := params[key]; ok {
		if s, ok := v.(string); ok {
			return strings.TrimSpace(s)
		}
	}
	return ""
}

func paramInt(params map[string]any, key string, def int) int {
	v, ok := params[key]
	if !ok {
		return def
	}
	switch t := v.(type) {
	case float64:
		return int(t)
	case int:
		return t
	case int64:
		return int(t)
	case json.Number:
		if n, err := t.Int64(); err == nil {
			return int(n)
		}
	case string:
		if n, err := strconv.Atoi(strings.TrimSpace(t)); err == nil {
			return n
		}
	}
	return def
}
