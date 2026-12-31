package machine

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/hexllm/cbnode/internal/panel"
)

const (
	tcpTuneMemSmall = "small"
	tcpTuneMemLarge = "large"

	tcpTuneMarker = "# managed by cbnode tcp_tune"
)

// tcpTuneKey is one sysctl key/value in the applied configuration.
type tcpTuneKey struct {
	Name  string
	Value string
}

// tcpTuneSnapshot records the values that were live before an apply, so a
// rollback can restore every managed key without a reboot.
type tcpTuneSnapshot struct {
	AppliedAt string            `json:"applied_at"`
	Mem       string            `json:"mem"`
	Conf      string            `json:"conf"`
	Keys      map[string]string `json:"keys"`
	Iface     string            `json:"iface"`
	Qdisc     string            `json:"qdisc"`
}

// runTCPTune applies, inspects or rolls back the 32M sysctl family.
//
// The panel passes only enum values (mode/mem); every sysctl value is
// built from constants in this file, so a compromised panel cannot inject
// arbitrary sysctl keys or shell text.
func (a *AgentOps) runTCPTune(ctx context.Context, req AgentOpRequest) {
	start := time.Now()
	mode := paramString(req.Params, "mode")
	if mode == "" {
		mode = "apply"
	}
	mem := paramString(req.Params, "mem")
	if mem == "" {
		mem = tcpTuneMemLarge
	}

	finish := func(status, message, output string, code int) {
		a.sendAck(panel.AgentAck{
			RequestID: req.RequestID, Action: req.Action, Status: status,
			Message: message, Output: output, ExitCode: code,
			DurationMS: time.Since(start).Milliseconds(),
		})
	}

	if !validTCPTuneMode(mode) {
		finish("failed", fmt.Sprintf("invalid mode %q", mode), "", 1)
		return
	}
	keys, err := tcpTuneKeys(mem)
	if err != nil {
		finish("failed", err.Error(), fmt.Sprintf("memory: %s\n", mem), 1)
		return
	}

	a.sendAck(panel.AgentAck{
		RequestID: req.RequestID, Action: req.Action,
		Status: "running", Message: "tcp_tune started",
	})

	switch mode {
	case "status":
		output, err := a.tcpTuneStatus(ctx, mem, keys)
		if err != nil {
			finish("failed", err.Error(), output, 1)
			return
		}
		finish("succeeded", "tcp tune status collected", output, 0)
	case "rollback":
		output, err := a.tcpTuneRollback(ctx)
		if err != nil {
			finish("failed", err.Error(), output, 1)
			return
		}
		finish("succeeded", "tcp tune rolled back", output, 0)
	default:
		output, err := a.tcpTuneApply(ctx, mem, keys)
		if err != nil {
			finish("failed", err.Error(), output, 1)
			return
		}
		finish("succeeded", "tcp tune applied", output, 0)
	}
}

// tcpTuneKeys returns the exact 14 keys for the 32M family. The two memory
// tiers follow the 32M convention: buffer x6/x9/x12 for large, x2/x6/x8 for
// small.
func tcpTuneKeys(mem string) ([]tcpTuneKey, error) {
	const buffer = 33554432

	var tcpMem string
	switch mem {
	case tcpTuneMemSmall:
		tcpMem = "16384 49152 65536" // 64/192/256 MiB
	case tcpTuneMemLarge:
		tcpMem = "49152 73728 98304" // 192/288/384 MiB
	default:
		return nil, fmt.Errorf("unsupported memory tier %q", mem)
	}

	buf := strconv.Itoa(buffer)
	return []tcpTuneKey{
		{"net.core.rmem_max", buf},
		{"net.core.wmem_max", buf},
		{"net.ipv4.tcp_rmem", "4096 262144 " + buf},
		{"net.ipv4.tcp_wmem", "4096 262144 " + buf},
		{"net.core.default_qdisc", "fq"},
		{"net.ipv4.tcp_congestion_control", "bbr"},
		{"net.core.somaxconn", "4096"},
		{"net.ipv4.tcp_max_syn_backlog", "4096"},
		{"net.core.netdev_max_backlog", "4000"},
		{"net.ipv4.tcp_slow_start_after_idle", "0"},
		{"net.ipv4.tcp_mtu_probing", "1"},
		{"net.ipv4.tcp_notsent_lowat", "131072"},
		{"net.ipv4.tcp_fastopen", "1"},
		{"net.ipv4.tcp_mem", tcpMem},
	}, nil
}

func tcpTuneConfContent(mem string, keys []tcpTuneKey) string {
	var sb strings.Builder
	fmt.Fprintf(&sb, "%s\n", tcpTuneMarker)
	fmt.Fprintf(&sb, "# profile: 32m, memory: %s\n", mem)
	sb.WriteString("# kernel >= 6.6; do not edit by hand\n")
	for _, key := range keys {
		fmt.Fprintf(&sb, "%s = %s\n", key.Name, key.Value)
	}
	return sb.String()
}

func (a *AgentOps) tcpTuneApply(ctx context.Context, mem string, keys []tcpTuneKey) (string, error) {
	var sb strings.Builder
	fmt.Fprintf(&sb, "profile: 32m\nmemory: %s\n", mem)

	if err := a.tcpTuneKernelOK(ctx); err != nil {
		return sb.String(), err
	}
	for _, name := range []string{"sysctl", "ip", "tc"} {
		if _, err := a.lookPath(name); err != nil {
			return sb.String(), fmt.Errorf("%s is not available", name)
		}
	}
	if err := a.ensureBBR(ctx); err != nil {
		return sb.String(), err
	}

	confPath := filepath.Join(a.sysctlDir, "zz-tune-32m.conf")
	content := tcpTuneConfContent(mem, keys)
	fmt.Fprintf(&sb, "conf: %s\n", confPath)

	alreadyApplied := false
	if existing, err := os.ReadFile(confPath); err == nil && string(existing) == content {
		if ok, _ := a.tcpTuneVerify(ctx, keys); ok {
			alreadyApplied = true
		}
	}

	if !alreadyApplied {
		snapshot, err := a.tcpTuneSnapshotNow(ctx, mem, confPath, keys)
		if err != nil {
			return sb.String(), err
		}
		if err := a.writeTCPTuneSnapshot(snapshot); err != nil {
			return sb.String(), fmt.Errorf("write snapshot: %w", err)
		}
		if err := writeFileAtomic(confPath, []byte(content), 0o644); err != nil {
			return sb.String(), fmt.Errorf("write %s: %w", confPath, err)
		}
		a.removeOtherManagedTCPTuneConfs(confPath)

		out, code, err := a.execCommand(ctx, "sysctl", "--load", confPath)
		if err != nil || code != 0 {
			// Older procps builds only accept -p; the values are the same.
			out2, code2, err2 := a.execCommand(ctx, "sysctl", "-p", confPath)
			if err2 != nil || code2 != 0 {
				fmt.Fprintf(&sb, "%s%s\n", out, out2)
				return sb.String(), fmt.Errorf("sysctl load failed (exit %d)", code)
			}
		}

		ok, detail := a.tcpTuneVerify(ctx, keys)
		sb.WriteString(detail)
		if !ok {
			return sb.String(), fmt.Errorf("readback mismatch after sysctl --load")
		}
	} else {
		sb.WriteString("already applied; runtime values match\n")
	}

	iface, err := a.defaultIface(ctx)
	if err != nil {
		return sb.String(), err
	}
	qdiscOut, code, err := a.execCommand(ctx, "tc", "qdisc", "replace", "dev", iface, "root", "fq")
	if err != nil || code != 0 {
		fmt.Fprintf(&sb, "%s\n", strings.TrimSpace(qdiscOut))
		return sb.String(), fmt.Errorf("tc qdisc replace failed on %s (exit %d)", iface, code)
	}
	if !a.qdiscIsFQ(ctx, iface) {
		return sb.String(), fmt.Errorf("qdisc fq is not active on %s", iface)
	}

	cc, err := a.sysctlGet(ctx, "net.ipv4.tcp_congestion_control")
	if err != nil || strings.TrimSpace(cc) != "bbr" {
		return sb.String(), fmt.Errorf("congestion control is %q, want bbr", strings.TrimSpace(cc))
	}
	fmt.Fprintf(&sb, "qdisc: fq on %s\nresult: applied\n", iface)
	return sb.String(), nil
}

func (a *AgentOps) tcpTuneStatus(ctx context.Context, mem string, keys []tcpTuneKey) (string, error) {
	var sb strings.Builder
	fmt.Fprintf(&sb, "profile: 32m\nmemory: %s\n", mem)
	for _, key := range keys {
		value, err := a.sysctlGet(ctx, key.Name)
		if err != nil {
			fmt.Fprintf(&sb, "%s: <error: %v>\n", key.Name, err)
			continue
		}
		fmt.Fprintf(&sb, "%s: %s\n", key.Name, value)
	}

	confPath := filepath.Join(a.sysctlDir, "zz-tune-32m.conf")
	if _, err := os.Stat(confPath); err == nil {
		fmt.Fprintf(&sb, "conf: %s (present)\n", confPath)
	} else {
		fmt.Fprintf(&sb, "conf: %s (absent)\n", confPath)
	}

	if iface, err := a.defaultIface(ctx); err == nil {
		fmt.Fprintf(&sb, "iface: %s\n", iface)
		if out, code, err := a.execCommand(ctx, "tc", "qdisc", "show", "dev", iface); err == nil && code == 0 {
			fmt.Fprintf(&sb, "qdisc: %s\n", qdiscSummary(out))
		}
	}
	if snap, err := a.readTCPTuneSnapshot(); err == nil {
		fmt.Fprintf(&sb, "snapshot: %s (memory %s)\n", snap.AppliedAt, snap.Mem)
	}
	return sb.String(), nil
}

func (a *AgentOps) tcpTuneRollback(ctx context.Context) (string, error) {
	snapshot, err := a.readTCPTuneSnapshot()
	if err != nil {
		return "", fmt.Errorf("read snapshot: %w", err)
	}
	if len(snapshot.Keys) == 0 {
		return "", fmt.Errorf("snapshot has no managed keys")
	}

	var sb strings.Builder
	fmt.Fprintf(&sb, "snapshot: %s (memory %s)\nconf: %s\n", snapshot.AppliedAt, snapshot.Mem, snapshot.Conf)
	if snapshot.Iface != "" {
		fmt.Fprintf(&sb, "qdisc: %s was active on %s; runtime qdisc stays fq until reboot\n", snapshot.Qdisc, snapshot.Iface)
	}
	var errs []string
	for _, key := range sortedTuneKeys(snapshot.Keys) {
		value := strings.TrimSpace(snapshot.Keys[key])
		if value == "" {
			continue
		}
		out, code, err := a.execCommand(ctx, "sysctl", "-w", key+"="+value)
		if err != nil || code != 0 {
			errs = append(errs, fmt.Sprintf("%s: %s", key, strings.TrimSpace(out)))
		}
	}

	if snapshot.Conf != "" {
		if data, err := os.ReadFile(snapshot.Conf); err == nil && strings.Contains(string(data), tcpTuneMarker) {
			if err := os.Remove(snapshot.Conf); err != nil {
				errs = append(errs, fmt.Sprintf("remove %s: %v", snapshot.Conf, err))
			}
		}
	}

	for _, key := range sortedTuneKeys(snapshot.Keys) {
		want := strings.TrimSpace(snapshot.Keys[key])
		if want == "" {
			continue
		}
		got, err := a.sysctlGet(ctx, key)
		if err != nil || normalizeSysctl(got) != normalizeSysctl(want) {
			errs = append(errs, fmt.Sprintf("%s: got %q, want %q", key, got, want))
			continue
		}
		fmt.Fprintf(&sb, "%s: %s (restored)\n", key, got)
	}

	if len(errs) > 0 {
		fmt.Fprintf(&sb, "errors:\n%s\n", strings.Join(errs, "\n"))
		return sb.String(), fmt.Errorf("rollback incomplete")
	}
	sb.WriteString("result: rolled back\n")
	return sb.String(), nil
}

func (a *AgentOps) tcpTuneSnapshotNow(ctx context.Context, mem, confPath string, keys []tcpTuneKey) (tcpTuneSnapshot, error) {
	values := make(map[string]string, len(keys))
	for _, key := range keys {
		value, err := a.sysctlGet(ctx, key.Name)
		if err != nil {
			value = ""
		}
		values[key.Name] = value
	}
	iface, _ := a.defaultIface(ctx)
	qdisc := ""
	if iface != "" {
		if out, code, err := a.execCommand(ctx, "tc", "qdisc", "show", "dev", iface); err == nil && code == 0 {
			qdisc = qdiscSummary(out)
		}
	}
	return tcpTuneSnapshot{
		AppliedAt: time.Now().UTC().Format(time.RFC3339),
		Mem:       mem,
		Conf:      confPath,
		Keys:      values,
		Iface:     iface,
		Qdisc:     qdisc,
	}, nil
}

func (a *AgentOps) tcpTuneVerify(ctx context.Context, keys []tcpTuneKey) (bool, string) {
	var sb strings.Builder
	ok := true
	for _, key := range keys {
		got, err := a.sysctlGet(ctx, key.Name)
		if err != nil {
			ok = false
			fmt.Fprintf(&sb, "%s: <error: %v> (want %q)\n", key.Name, err, key.Value)
			continue
		}
		if normalizeSysctl(got) != normalizeSysctl(key.Value) {
			ok = false
			fmt.Fprintf(&sb, "%s: %q (want %q)\n", key.Name, got, key.Value)
			continue
		}
		fmt.Fprintf(&sb, "%s: %s (ok)\n", key.Name, got)
	}
	return ok, sb.String()
}

func (a *AgentOps) tcpTuneKernelOK(ctx context.Context) error {
	out, code, err := a.execCommand(ctx, "uname", "-r")
	if err != nil || code != 0 {
		return fmt.Errorf("uname -r failed (exit %d)", code)
	}
	release := strings.TrimSpace(out)
	parts := strings.FieldsFunc(release, func(r rune) bool { return r == '.' || r == '-' })
	if len(parts) < 2 {
		return fmt.Errorf("cannot parse kernel release %q", release)
	}
	major, err1 := strconv.Atoi(parts[0])
	minor, err2 := strconv.Atoi(parts[1])
	if err1 != nil || err2 != nil {
		return fmt.Errorf("cannot parse kernel release %q", release)
	}
	if major < 6 || (major == 6 && minor < 6) {
		return fmt.Errorf("kernel %s is older than 6.6", release)
	}
	return nil
}

// ensureBBR loads the tcp_bbr module when the kernel only offers it as a
// module, persists it across boots, and fails when BBR is genuinely missing.
func (a *AgentOps) ensureBBR(ctx context.Context) error {
	available := readProcFile(a.procRoot, "sys/net/ipv4/tcp_available_congestion_control")
	if !containsWord(available, "bbr") {
		if _, err := a.lookPath("modprobe"); err != nil {
			return fmt.Errorf("bbr is unavailable and modprobe is missing")
		}
		out, code, err := a.execCommand(ctx, "modprobe", "tcp_bbr")
		if err != nil || code != 0 {
			return fmt.Errorf("modprobe tcp_bbr failed: %s", strings.TrimSpace(out))
		}
		available = readProcFile(a.procRoot, "sys/net/ipv4/tcp_available_congestion_control")
	}
	if !containsWord(available, "bbr") {
		return fmt.Errorf("bbr is not available (kernel offers: %s)", strings.TrimSpace(available))
	}

	if _, err := os.Stat("/sys/module/tcp_bbr"); err == nil && a.modulesLoadDir != "" {
		if err := os.MkdirAll(a.modulesLoadDir, 0o755); err != nil {
			return fmt.Errorf("create modules-load.d: %w", err)
		}
		path := filepath.Join(a.modulesLoadDir, "tcp_bbr.conf")
		if err := os.WriteFile(path, []byte("tcp_bbr\n"), 0o644); err != nil {
			return fmt.Errorf("persist tcp_bbr module: %w", err)
		}
	}
	return nil
}

func (a *AgentOps) defaultIface(ctx context.Context) (string, error) {
	for _, family := range []string{"-4", "-6"} {
		out, code, err := a.execCommand(ctx, "ip", family, "route", "show", "default")
		if err != nil || code != 0 {
			continue
		}
		for _, line := range strings.Split(out, "\n") {
			fields := strings.Fields(line)
			for i, field := range fields {
				if field == "dev" && i+1 < len(fields) {
					return fields[i+1], nil
				}
			}
		}
	}
	return "", fmt.Errorf("default route interface not found")
}

func (a *AgentOps) qdiscIsFQ(ctx context.Context, iface string) bool {
	out, code, err := a.execCommand(ctx, "tc", "qdisc", "show", "dev", iface)
	if err != nil || code != 0 {
		return false
	}
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "qdisc fq ") {
			return true
		}
	}
	return false
}

func (a *AgentOps) sysctlGet(ctx context.Context, key string) (string, error) {
	out, code, err := a.execCommand(ctx, "sysctl", "-n", key)
	if err != nil || code != 0 {
		return "", fmt.Errorf("sysctl -n %s failed (exit %d)", key, code)
	}
	return strings.TrimSpace(out), nil
}

func (a *AgentOps) snapshotPath() string {
	if a.tcpTuneStatePath != "" {
		return a.tcpTuneStatePath
	}
	return "/etc/cbnode/tcp-tune.json"
}

func (a *AgentOps) writeTCPTuneSnapshot(snapshot tcpTuneSnapshot) error {
	data, err := json.MarshalIndent(snapshot, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	return writeFileAtomic(a.snapshotPath(), data, 0o600)
}

func (a *AgentOps) readTCPTuneSnapshot() (tcpTuneSnapshot, error) {
	var snapshot tcpTuneSnapshot
	data, err := os.ReadFile(a.snapshotPath())
	if err != nil {
		return snapshot, err
	}
	if err := json.Unmarshal(data, &snapshot); err != nil {
		return snapshot, err
	}
	return snapshot, nil
}

// removeOtherManagedTCPTuneConfs deletes stale files created by this op when
// the selected family changes. Files without the marker (vendor/user configs)
// are never touched.
func (a *AgentOps) removeOtherManagedTCPTuneConfs(keep string) {
	for _, pattern := range []string{"zz-tune-*.conf", "99-tune-*.conf"} {
		matches, _ := filepath.Glob(filepath.Join(a.sysctlDir, pattern))
		for _, path := range matches {
			if path == keep {
				continue
			}
			data, err := os.ReadFile(path)
			if err != nil || !strings.Contains(string(data), tcpTuneMarker) {
				continue
			}
			_ = os.Remove(path)
		}
	}
}

func writeFileAtomic(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".tcp-tune-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)

	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(mode); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpName, path)
}

// qdiscSummary describes the active qdisc hierarchy rather than only the root
// kind. Multiqueue NICs keep an "mq" root with one leaf qdisc per TX queue
// (chosen from net.core.default_qdisc), so `tc qdisc show` prints "mq" first
// even when every queue runs fq; reporting the leaves avoids misreading that
// as fq not being active.
func qdiscSummary(out string) string {
	rootKind := ""
	children := map[string]int{}
	childTotal := 0
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 3 || fields[0] != "qdisc" {
			continue
		}
		kind := fields[1]
		isRoot, isParent := false, false
		for _, f := range fields[3:] {
			switch f {
			case "root":
				isRoot = true
			case "parent":
				isParent = true
			}
		}
		switch {
		case isRoot:
			rootKind = kind
		case isParent:
			children[kind]++
			childTotal++
		}
	}
	if rootKind == "" {
		return "unknown"
	}
	if childTotal == 0 {
		return rootKind
	}
	kinds := make([]string, 0, len(children))
	for kind := range children {
		kinds = append(kinds, kind)
	}
	sort.Slice(kinds, func(i, j int) bool {
		if children[kinds[i]] != children[kinds[j]] {
			return children[kinds[i]] > children[kinds[j]]
		}
		return kinds[i] < kinds[j]
	})
	unit := "queues"
	if childTotal == 1 {
		unit = "queue"
	}
	if len(kinds) == 1 {
		return fmt.Sprintf("%s + %s (%d %s)", rootKind, kinds[0], childTotal, unit)
	}
	var sb strings.Builder
	fmt.Fprintf(&sb, "%s + ", rootKind)
	for i, kind := range kinds {
		if i > 0 {
			sb.WriteString(", ")
		}
		fmt.Fprintf(&sb, "%s x%d", kind, children[kind])
	}
	fmt.Fprintf(&sb, " (%d %s)", childTotal, unit)
	return sb.String()
}

func sortedTuneKeys(values map[string]string) []string {
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

func normalizeSysctl(value string) string {
	return strings.Join(strings.Fields(value), " ")
}

func containsWord(list, word string) bool {
	for _, field := range strings.Fields(list) {
		if field == word {
			return true
		}
	}
	return false
}

func validTCPTuneMode(mode string) bool {
	return mode == "apply" || mode == "status" || mode == "rollback"
}
