package main

import (
	"context"
	"flag"
	"fmt"
	"math"
	"net"
	"net/http"
	"os"
	"os/signal"
	"reflect"
	"runtime/debug"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/hexllm/cbnode/internal/config"
	"github.com/hexllm/cbnode/internal/machine"
	"github.com/hexllm/cbnode/internal/nlog"
)

var (
	version   = "dev"
	buildTime = "unknown"
)

func main() {
	configPath := flag.String("c", "config.yml", "config file path")
	showVersion := flag.Bool("v", false, "show version")
	flag.Parse()

	if *showVersion {
		fmt.Printf("cbnode %s (built %s)\n", version, buildTime)
		os.Exit(0)
	}

	cfg, err := config.Load(*configPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "failed to load config: %v\n", err)
		os.Exit(1)
	}
	config.InitLogger(cfg.Log)

	// Apply runtime memory tuning before anything else allocates.
	applyRuntimeConfig(cfg.Runtime)

	runWithReload(cfg, *configPath)
}

// startHealthServer builds and binds the loopback health endpoint. Binding is
// deliberately separated from serving so a port conflict is returned as an
// ordinary error: the optional probe must never take the proxy process down.
func startHealthServer(port int) (*http.Server, net.Listener, error) {
	// Bind loopback only: the health endpoint must not be exposed on
	// 0.0.0.0 to the public internet.
	ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		return nil, nil, err
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(`{"status":"ok"}`))
	})
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	go func() {
		nlog.Core().Debug(fmt.Sprintf("health check listening on 127.0.0.1:%d", port))
		if err := srv.Serve(ln); err != nil && err != http.ErrServerClosed {
			nlog.Core().Warn("health check server stopped", "error", err)
		}
	}()
	return srv, ln, nil
}

// runWithReload runs the single machine-mode orchestrator and restarts it when
// the config file changes.
func runWithReload(initial *config.Config, configPath string) {
	var healthSrv *http.Server
	var healthPort int
	var stopping atomic.Bool

	// stopSigCh lives for the whole process and is read by the main reload
	// loop itself (never a per-iteration goroutine). A SIGINT/SIGTERM can
	// therefore never slip through the window where a new agent is about to
	// be started after a config reload.
	stopSigCh := make(chan os.Signal, 1)
	signal.Notify(stopSigCh, syscall.SIGINT, syscall.SIGTERM)
	defer signal.Stop(stopSigCh)

	startHealth := func(port int) {
		if port <= 0 {
			// Disabling the probe must also release an existing listener.
			if healthSrv != nil {
				healthSrv.Close()
				healthSrv = nil
			}
			// Reset the remembered port so disabling and later re-enabling
			// the same port is not skipped by the healthPort comparison.
			healthPort = 0
			return
		}
		srv, _, err := startHealthServer(port)
		if err != nil {
			nlog.Core().Error("failed to start health check listener, continuing without health endpoint",
				"port", port, "error", err)
			healthPort = 0
			return
		}
		healthSrv = srv
		healthPort = port
	}

	startHealth(initial.HealthPort)
	defer func() {
		if healthSrv != nil {
			healthSrv.Close()
		}
	}()

	for cfg := initial; ; {
		ctx, cancel := context.WithCancel(context.Background())

		// SIGHUP only reloads config; it is scoped to the current iteration.
		hupCh := make(chan os.Signal, 1)
		signal.Notify(hupCh, syscall.SIGHUP)

		reloadCh := make(chan *config.Config, 1)

		watcher, err := config.WatchConfig(ctx, configPath, func(newCfg *config.Config) {
			select {
			case reloadCh <- newCfg:
			default:
			}
		})
		if err != nil {
			nlog.Core().Warn("config watcher unavailable, hot-reload disabled", "error", err)
		}

		if cfg.HealthPort != healthPort {
			if healthSrv != nil {
				healthSrv.Close()
				healthSrv = nil
			}
			startHealth(cfg.HealthPort)
		}

		errCh := make(chan error, 1)
		doneCh := make(chan struct{})
		go func() {
			defer close(doneCh)
			machineID := 0
			if cfg.Machine != nil {
				machineID = cfg.Machine.MachineID
			}
			nlog.Core().Info("starting machine agent",
				"machine_id", machineID, "panel_url", cfg.Panel.URL)
			orch := machine.New(cfg)
			orch.SetVersion(version)
			if err := orch.Run(ctx); err != nil {
				nlog.Core().Error("machine agent exited with error", "error", err)
				errCh <- err
				cancel()
			}
		}()

		var newCfg *config.Config
	waitLoop:
		for {
			select {
			case newCfg = <-reloadCh:
				nlog.Core().Info("config changed, restarting machine agent...")
				cancel()
				// A termination signal during this wait marks stopping
				// (and a second one force-exits) before the loop can restart
				// the agent.
				waitAgentShutdown(doneCh, stopSigCh, &stopping, os.Exit, 15*time.Second, 1)
				break waitLoop
			case <-doneCh:
				break waitLoop
			case sig := <-stopSigCh:
				stopping.Store(true)
				nlog.Core().Info(fmt.Sprintf("received %v, shutting down...", sig))
				cancel()
				waitAgentShutdown(doneCh, stopSigCh, &stopping, os.Exit, 15*time.Second, 0)
				break waitLoop
			case <-hupCh:
				nlog.Core().Info("received SIGHUP, reloading config from disk")
				cfg, err := config.Load(configPath)
				if err != nil {
					nlog.Core().Error("SIGHUP config reload failed", "error", err)
					continue
				}
				select {
				case reloadCh <- cfg:
				default:
					nlog.Core().Warn("config reload already pending, ignoring SIGHUP")
				}
			}
		}

		signal.Stop(hupCh)
		if watcher != nil {
			watcher.Stop()
		}

		// The old watcher is stopped before the new one exists, so events for
		// saves made in that window are never delivered. Read the file once
		// more so the restart uses the latest valid config instead of a stale
		// pending one. A failed read is not fatal: keep the pending config and
		// let the host fix the file before the next change.
		if newCfg != nil && !stopping.Load() {
			latest, updated, err := rereadConfigBeforeTakeover(configPath, newCfg)
			if err != nil {
				nlog.Core().Error("config reread before restart failed, keeping pending config", "path", configPath, "error", err)
			} else if updated {
				nlog.Core().Info("config changed during restart, using reread config")
				newCfg = latest
			}
		}

		// Consume a termination signal that was delivered between the select
		// above and this decision point: it must never be followed by a new
		// agent start.
		if newCfg != nil && !stopping.Load() {
			select {
			case sig := <-stopSigCh:
				stopping.Store(true)
				nlog.Core().Info(fmt.Sprintf("received %v before restart, stopping", sig))
			default:
			}
		}

		if newCfg == nil || stopping.Load() {
			close(errCh)
			if err := <-errCh; err != nil {
				os.Exit(1)
			}
			nlog.Core().Info("stopped")
			return
		}

		config.InitLogger(newCfg.Log)
		applyRuntimeConfig(newCfg.Runtime)
		cfg = newCfg
		nlog.Core().Info("reload complete, machine agent restarting with new config")
	}
}

// rereadConfigBeforeTakeover performs one final read after the old config
// watcher has been stopped. Events are not delivered while the old watcher is
// stopped and the new one has not started, so a save in that window would
// otherwise be lost until the next change. It returns pending unchanged when
// the file is equivalent, the freshly loaded config when the file differs, and
// pending plus a descriptive error when the file cannot be loaded.
func rereadConfigBeforeTakeover(path string, pending *config.Config) (*config.Config, bool, error) {
	latest, err := config.Load(path)
	if err != nil {
		return pending, false, fmt.Errorf("reread config before takeover (%s): %w", path, err)
	}
	if pending == nil {
		return latest, true, nil
	}
	if reflect.DeepEqual(latest, pending) {
		return pending, false, nil
	}
	return latest, true, nil
}

// waitAgentShutdown waits for the current agent goroutine to exit while also
// watching the process-lifetime signal channel. signalsBeforeForce is the
// number of signals still handled gracefully; 0 means the next signal forces
// an immediate exit. This keeps a SIGTERM received during a reload from
// allowing a second agent to start, without relying on goroutine scheduling.
func waitAgentShutdown(done <-chan struct{}, stopCh <-chan os.Signal, stopping *atomic.Bool, forceExit func(int), timeout time.Duration, signalsBeforeForce int) {
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	for {
		select {
		case <-done:
			return
		case sig := <-stopCh:
			if stopping != nil {
				stopping.Store(true)
			}
			if signalsBeforeForce <= 0 {
				nlog.Core().Warn("received second signal, forcing exit", "signal", sig)
				if forceExit != nil {
					forceExit(1)
				}
				return
			}
			signalsBeforeForce--
			nlog.Core().Info(fmt.Sprintf("received %v during shutdown, waiting for agent to exit...", sig))
		case <-timer.C:
			nlog.Core().Error("shutdown timed out, forcing exit", "timeout", timeout)
			if forceExit != nil {
				forceExit(2)
			}
			return
		}
	}
}

// applyRuntimeConfig wires up Go runtime memory limits from the config file.
// Both settings can also be overridden by environment variables (GOMEMLIMIT /
// GOGC) — the env vars take precedence because Go's runtime reads them before
// we can call these functions, but we set them here for completeness and so
// the values are logged.
func applyRuntimeConfig(rt config.RuntimeConfig) {
	// GOGC — env takes precedence: when GOGC is set in the environment, leave
	// the runtime value alone. Otherwise always align to the target (config
	// value when positive, Go's default 100 when cleared) so reloads that
	// remove the setting restore the default instead of keeping the old value.
	if os.Getenv("GOGC") == "" {
		target := 100
		if rt.GoGCPercent > 0 {
			target = rt.GoGCPercent
		}
		prev := debug.SetGCPercent(target)
		if prev != target {
			nlog.Core().Info("runtime: GOGC set", "target", target, "prev", prev)
		}
	}

	// GOMEMLIMIT — env takes precedence: when GOMEMLIMIT is set in the
	// environment, leave the runtime value alone. Otherwise always align to
	// the target: parsed config size, or Go's default math.MaxInt64 when
	// cleared or invalid (invalid values warn and restore the default rather
	// than retaining the previous limit).
	if os.Getenv("GOMEMLIMIT") == "" {
		target := int64(math.MaxInt64)
		if rt.GoMemLimit != "" {
			limit, err := parseMemLimit(rt.GoMemLimit)
			if err != nil {
				nlog.Core().Warn("runtime: invalid gomemlimit, restoring default", "value", rt.GoMemLimit, "error", err)
			} else {
				target = limit
			}
		}
		prev := debug.SetMemoryLimit(target)
		if prev != target {
			nlog.Core().Info("runtime: GOMEMLIMIT set",
				"limit", rt.GoMemLimit,
				"bytes", target,
				"prev_bytes", prev,
			)
		}
	}
}

// parseMemLimit converts a human-readable size string to bytes.
// Supported suffixes (case-insensitive, longest match first):
// TiB/TB/T, GiB/GB/G, MiB/MB/M, KiB/KB/K, B. A bare number is raw bytes.
func parseMemLimit(s string) (int64, error) {
	s = strings.TrimSpace(s)
	suffixes := []struct {
		suffix string
		mult   int64
	}{
		{"TIB", 1 << 40},
		{"TB", 1 << 40},
		{"T", 1 << 40},
		{"GIB", 1 << 30},
		{"GB", 1 << 30},
		{"G", 1 << 30},
		{"MIB", 1 << 20},
		{"MB", 1 << 20},
		{"M", 1 << 20},
		{"KIB", 1 << 10},
		{"KB", 1 << 10},
		{"K", 1 << 10},
		{"B", 1},
	}
	upper := strings.ToUpper(s)
	for _, sf := range suffixes {
		if strings.HasSuffix(upper, sf.suffix) {
			numStr := strings.TrimSpace(strings.TrimSuffix(upper, sf.suffix))
			n, err := strconv.ParseInt(numStr, 10, 64)
			if err != nil {
				return 0, fmt.Errorf("parse number %q: %w", numStr, err)
			}
			if n <= 0 {
				return 0, fmt.Errorf("size must be positive, got %q", s)
			}
			if n > math.MaxInt64/sf.mult {
				return 0, fmt.Errorf("size %q overflows int64", s)
			}
			return n * sf.mult, nil
		}
	}
	// No suffix: treat as raw bytes.
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("unrecognised size format %q", s)
	}
	if n <= 0 {
		return 0, fmt.Errorf("size must be positive, got %q", s)
	}
	return n, nil
}
