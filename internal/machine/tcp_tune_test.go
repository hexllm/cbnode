package machine

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hexllm/cbnode/internal/panel"
)

func newTCPTuneTestOps(t *testing.T) (*AgentOps, *ackRecorder, map[string]string) {
	t.Helper()
	rec := &ackRecorder{}
	ws := newConnectedWS(t, rec)
	a := newTestOps(t, ws, "test-version", make(chan int, 1))
	a.sysctlDir = filepath.Join(t.TempDir(), "sysctl.d")
	a.modulesLoadDir = filepath.Join(t.TempDir(), "modules-load.d")
	a.tcpTuneStatePath = filepath.Join(t.TempDir(), "tcp-tune.json")

	procFile := filepath.Join(a.procRoot, "sys/net/ipv4/tcp_available_congestion_control")
	if err := os.MkdirAll(filepath.Dir(procFile), 0o755); err != nil {
		t.Fatalf("create proc dir: %v", err)
	}
	if err := os.WriteFile(procFile, []byte("cubic bbr\n"), 0o644); err != nil {
		t.Fatalf("write proc file: %v", err)
	}

	state := map[string]string{}
	for _, key := range []string{
		"net.core.rmem_max", "net.core.wmem_max", "net.ipv4.tcp_rmem", "net.ipv4.tcp_wmem",
		"net.core.default_qdisc", "net.ipv4.tcp_congestion_control", "net.core.somaxconn",
		"net.ipv4.tcp_max_syn_backlog", "net.core.netdev_max_backlog",
		"net.ipv4.tcp_slow_start_after_idle", "net.ipv4.tcp_mtu_probing",
		"net.ipv4.tcp_notsent_lowat", "net.ipv4.tcp_fastopen", "net.ipv4.tcp_mem",
	} {
		state[key] = "old-" + key
	}

	a.lookPath = func(name string) (string, error) { return "/usr/bin/" + name, nil }
	a.execCommand = func(ctx context.Context, name string, args ...string) (string, int, error) {
		switch name {
		case "uname":
			return "6.12.0-test\n", 0, nil
		case "modprobe":
			return "", 0, nil
		case "ip":
			return "default via 192.0.2.1 dev eth0 proto static\n", 0, nil
		case "tc":
			if len(args) >= 2 && args[0] == "qdisc" && args[1] == "show" {
				return "qdisc fq 8001: root refcnt 2 limit 10000p\n", 0, nil
			}
			return "", 0, nil
		case "sysctl":
			switch {
			case len(args) == 2 && args[0] == "-n":
				value, ok := state[args[1]]
				if !ok {
					return "", 1, fmt.Errorf("unknown sysctl key %s", args[1])
				}
				return value + "\n", 0, nil
			case len(args) == 2 && args[0] == "-w":
				parts := strings.SplitN(args[1], "=", 2)
				if len(parts) != 2 {
					return "", 1, fmt.Errorf("bad sysctl assignment")
				}
				state[parts[0]] = parts[1]
				return args[1] + "\n", 0, nil
			case len(args) == 2 && (args[0] == "--load" || args[0] == "-p"):
				data, err := os.ReadFile(args[1])
				if err != nil {
					return "", 1, err
				}
				for _, line := range strings.Split(string(data), "\n") {
					line = strings.TrimSpace(line)
					if line == "" || strings.HasPrefix(line, "#") {
						continue
					}
					parts := strings.SplitN(line, "=", 2)
					if len(parts) != 2 {
						continue
					}
					state[strings.TrimSpace(parts[0])] = strings.TrimSpace(parts[1])
				}
				return "", 0, nil
			}
		}
		return "", 1, fmt.Errorf("unexpected command %s %v", name, args)
	}
	return a, rec, state
}

func runTCPTuneOp(t *testing.T, a *AgentOps, rec *ackRecorder, params map[string]any) panel.AgentAck {
	t.Helper()
	before := len(rec.snapshot())
	requestID := fmt.Sprintf("tcp-tune-%s-%d", t.Name(), time.Now().UnixNano())
	a.HandleOp(AgentOpRequest{RequestID: requestID, Action: ActionTCPTune, Params: params})
	acks := rec.wait(t, before+1)
	return acks[before]
}

func TestTCPTuneRegistryEntry(t *testing.T) {
	spec, ok := agentOpRegistry[ActionTCPTune]
	if !ok {
		t.Fatalf("ActionTCPTune is not registered")
	}
	if spec.timeout != 30*time.Second {
		t.Fatalf("timeout = %v, want 30s", spec.timeout)
	}
	if !spec.maintenance {
		t.Fatalf("tcp_tune must take the maintenance lock")
	}
}

func TestTCPTuneApply32Large(t *testing.T) {
	a, rec, state := newTCPTuneTestOps(t)
	ack := runTCPTuneOp(t, a, rec, map[string]any{"mode": "apply", "mem": "large"})
	if ack.Status != "succeeded" {
		t.Fatalf("status = %q, message = %q, output = %s", ack.Status, ack.Message, ack.Output)
	}
	if state["net.ipv4.tcp_mem"] != "49152 73728 98304" {
		t.Fatalf("tcp_mem = %q", state["net.ipv4.tcp_mem"])
	}
	if state["net.ipv4.tcp_rmem"] != "4096 262144 33554432" {
		t.Fatalf("tcp_rmem = %q", state["net.ipv4.tcp_rmem"])
	}
	conf, err := os.ReadFile(filepath.Join(a.sysctlDir, "zz-tune-32m.conf"))
	if err != nil {
		t.Fatalf("read conf: %v", err)
	}
	for _, want := range []string{
		"# managed by cbnode tcp_tune",
		"net.ipv4.tcp_mem = 49152 73728 98304",
		"net.ipv4.tcp_rmem = 4096 262144 33554432",
		"net.core.default_qdisc = fq",
		"net.ipv4.tcp_congestion_control = bbr",
	} {
		if !strings.Contains(string(conf), want) {
			t.Fatalf("conf missing %q:\n%s", want, conf)
		}
	}

	data, err := os.ReadFile(a.tcpTuneStatePath)
	if err != nil {
		t.Fatalf("read snapshot: %v", err)
	}
	var snapshot tcpTuneSnapshot
	if err := json.Unmarshal(data, &snapshot); err != nil {
		t.Fatalf("decode snapshot: %v", err)
	}
	if snapshot.Mem != "large" {
		t.Fatalf("snapshot = %+v", snapshot)
	}
	if snapshot.Keys["net.ipv4.tcp_mem"] != "old-net.ipv4.tcp_mem" {
		t.Fatalf("snapshot did not record the pre-apply value: %+v", snapshot.Keys)
	}
}

func TestTCPTuneApply32Small(t *testing.T) {
	a, rec, state := newTCPTuneTestOps(t)
	ack := runTCPTuneOp(t, a, rec, map[string]any{"mode": "apply", "mem": "small"})
	if ack.Status != "succeeded" {
		t.Fatalf("status = %q, output = %s", ack.Status, ack.Output)
	}
	if state["net.ipv4.tcp_mem"] != "16384 49152 65536" {
		t.Fatalf("tcp_mem = %q", state["net.ipv4.tcp_mem"])
	}
}

func TestTCPTuneUnknownMemoryRejected(t *testing.T) {
	a, rec, state := newTCPTuneTestOps(t)
	ack := runTCPTuneOp(t, a, rec, map[string]any{"mode": "apply", "mem": "medium"})
	if ack.Status != "failed" {
		t.Fatalf("status = %q, want failed", ack.Status)
	}
	if _, err := os.Stat(filepath.Join(a.sysctlDir, "zz-tune-32m.conf")); !os.IsNotExist(err) {
		t.Fatalf("conf must not be written for an unknown memory tier")
	}
	if state["net.ipv4.tcp_mem"] == "49152 73728 98304" {
		t.Fatalf("unknown memory tier must not change sysctl values")
	}
}

func TestTCPTuneRollbackRestoresSnapshot(t *testing.T) {
	a, rec, state := newTCPTuneTestOps(t)
	ack := runTCPTuneOp(t, a, rec, map[string]any{"mode": "apply", "mem": "large"})
	if ack.Status != "succeeded" {
		t.Fatalf("apply status = %q, output = %s", ack.Status, ack.Output)
	}

	state["net.core.rmem_max"] = "1"
	state["net.ipv4.tcp_mem"] = "1 1 1"
	ack = runTCPTuneOp(t, a, rec, map[string]any{"mode": "rollback", "mem": "large"})
	if ack.Status != "succeeded" {
		t.Fatalf("rollback status = %q, message = %q, output = %s", ack.Status, ack.Message, ack.Output)
	}
	if state["net.core.rmem_max"] != "old-net.core.rmem_max" {
		t.Fatalf("rmem_max = %q", state["net.core.rmem_max"])
	}
	if state["net.ipv4.tcp_mem"] != "old-net.ipv4.tcp_mem" {
		t.Fatalf("tcp_mem = %q", state["net.ipv4.tcp_mem"])
	}
	if _, err := os.Stat(filepath.Join(a.sysctlDir, "zz-tune-32m.conf")); !os.IsNotExist(err) {
		t.Fatalf("managed conf must be removed on rollback")
	}
}

func TestTCPTuneReadbackMismatchFails(t *testing.T) {
	a, rec, _ := newTCPTuneTestOps(t)
	base := a.execCommand
	a.execCommand = func(ctx context.Context, name string, args ...string) (string, int, error) {
		if name == "sysctl" && len(args) == 2 && args[0] == "-n" && args[1] == "net.core.rmem_max" {
			return "1\n", 0, nil
		}
		return base(ctx, name, args...)
	}
	ack := runTCPTuneOp(t, a, rec, map[string]any{"mode": "apply", "mem": "large"})
	if ack.Status != "failed" {
		t.Fatalf("status = %q, want failed", ack.Status)
	}
	if !strings.Contains(ack.Output, "want \"33554432\"") {
		t.Fatalf("output does not show the mismatch:\n%s", ack.Output)
	}
}

func TestTCPTuneKernelTooOld(t *testing.T) {
	a, rec, _ := newTCPTuneTestOps(t)
	a.execCommand = func(ctx context.Context, name string, args ...string) (string, int, error) {
		if name == "uname" {
			return "5.15.0-test\n", 0, nil
		}
		return "", 1, fmt.Errorf("unexpected command %s", name)
	}
	ack := runTCPTuneOp(t, a, rec, map[string]any{"mode": "apply", "mem": "large"})
	if ack.Status != "failed" || !strings.Contains(ack.Message, "older than 6.6") {
		t.Fatalf("status = %q, message = %q", ack.Status, ack.Message)
	}
}
