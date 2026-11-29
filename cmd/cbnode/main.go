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

// runWithReload runs the single machine-mode orchestrator and restarts it when
// the config file changes.
func runWithReload(initial *config.Config, configPath string) {
	var healthSrv *http.Server
	var healthPort int
	var stopping atomic.Bool
	// stopSigCh stays armed for the whole process so a SIGINT/SIGTERM that
	// arrives while the reload path is waiting for the old agent to exit is
	// still observed and aborts the restart.
	stopSigCh := make(chan os.Signal, 1)
	signal.Notify(stopSigCh, syscall.SIGINT, syscall.SIGTERM)
	defer signal.Stop(stopSigCh)
	startHealth := func(port int) {
		if port <= 0 {
			// Reset the remembered port so disabling and later re-enabling
			// the same port is not skipped by the healthPort comparison.
			healthPort = 0
			return
		}
		// Bind loopback only: the health endpoint must not be exposed on
		// 0.0.0.0 to the public internet.
		ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
		if err != nil {
			nlog.Core().Error("failed to start health check listener", "port", port, "error", err)
			os.Exit(1)
		}
		mux := http.NewServeMux()
		mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			w.Write([]byte(`{"status":"ok"}`))
		})
		healthSrv = &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second}
		srv := healthSrv
		healthPort = port
		go func(s *http.Server, l net.Listener) {
			nlog.Core().Debug(fmt.Sprintf("health check listening on 127.0.0.1:%d", port))
			if err := s.Serve(l); err != nil && err != http.ErrServerClosed {
				nlog.Core().Warn("health check server stopped", "error", err)
			}
		}(srv, ln)
	}

	startHealth(initial.HealthPort)
	defer func() {
		if healthSrv != nil {
			healthSrv.Close()
		}
	}()

	for cfg := initial; ; {
		ctx, cancel := context.WithCancel(context.Background())

		sigCh := make(chan os.Signal, 1)
		signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)

		reloadCh := make(chan *config.Config, 1)
		reloadNotify := make(chan struct{}, 1)

		watcher, err := config.WatchConfig(ctx, configPath, func(newCfg *config.Config) {
			select {
			case reloadCh <- newCfg:
			default:
			}
		})
		if err != nil {
			nlog.Core().Warn("config watcher unavailable, hot-reload disabled", "error", err)
		}

		go func() {
			for {
				select {
				case sig := <-sigCh:
					if sig == syscall.SIGHUP {
						// SIGHUP only reloads config; the process keeps running.
						nlog.Core().Info("received SIGHUP, reloading config from disk")
						newCfg, err := config.Load(configPath)
						if err != nil {
							nlog.Core().Error("SIGHUP config reload failed", "error", err)
							continue
						}
						select {
						case reloadCh <- newCfg:
						default:
							nlog.Core().Warn("config reload already pending, ignoring SIGHUP")
						}
						continue
					}
					nlog.Core().Info(fmt.Sprintf("received %v, shutting down...", sig))
					stopping.Store(true)
					cancel()

					// A real SIGINT/SIGTERM shutdown keeps the second-signal and
					// 15s force-exit path. reloadNotify releases this goroutine
					// if a hot reload is also in flight.
					for {
						select {
						case sig = <-sigCh:
							if sig == syscall.SIGHUP {
								// Config reload is pointless while shutting down.
								nlog.Core().Info("ignoring SIGHUP during shutdown")
								continue
							}
							nlog.Core().Warn("received second signal, forcing exit", "signal", sig)
							os.Exit(1)
						case <-time.After(15 * time.Second):
							nlog.Core().Error("shutdown timed out after 15s, forcing exit")
							os.Exit(2)
						case <-reloadNotify:
							return
						}
					}
				case <-ctx.Done():
					return
				}
			}
		}()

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
		select {
		case newCfg = <-reloadCh:
			nlog.Core().Info("config changed, restarting machine agent...")
			cancel()
			select {
			case reloadNotify <- struct{}{}:
			default:
			}
			<-doneCh
		case <-doneCh:
		}

		// A SIGINT/SIGTERM that arrived while reloading was waiting for the
		// old agent to exit must not be followed by a restart.
		select {
		case <-stopSigCh:
			if newCfg != nil {
				nlog.Core().Info("received termination signal during config reload, stopping")
			}
			stopping.Store(true)
		default:
		}

		signal.Stop(sigCh)
		if watcher != nil {
			watcher.Stop()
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

// applyRuntimeConfig wires up Go runtime memory limits from the config file.
// Both settings can also be overridden by environment variables (GOMEMLIMIT /
// GOGC) — the env vars take precedence because Go's runtime reads them before
// we can call these functions, but we set them here for completeness and so
// the values are logged.
func applyRuntimeConfig(rt config.RuntimeConfig) {
	// GOGC — env takes precedence: only apply the config value when GOGC is
	// not already set in the environment.
	if rt.GoGCPercent > 0 && os.Getenv("GOGC") == "" {
		prev := debug.SetGCPercent(rt.GoGCPercent)
		nlog.Core().Info("runtime: GOGC set", "gogc", rt.GoGCPercent, "prev", prev)
	}

	// GOMEMLIMIT — parse human-readable size string (e.g. "30MiB"). Env takes
	// precedence: only apply the config value when GOMEMLIMIT is unset.
	if rt.GoMemLimit != "" && os.Getenv("GOMEMLIMIT") == "" {
		limit, err := parseMemLimit(rt.GoMemLimit)
		if err != nil {
			nlog.Core().Warn("runtime: invalid gomemlimit, ignoring", "value", rt.GoMemLimit, "error", err)
		} else {
			prev := debug.SetMemoryLimit(limit)
			nlog.Core().Info("runtime: GOMEMLIMIT set",
				"limit", rt.GoMemLimit,
				"bytes", limit,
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
