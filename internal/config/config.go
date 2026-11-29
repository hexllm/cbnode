package config

import (
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/hexllm/cbnode/internal/nlog"
	"golang.org/x/term"
	"gopkg.in/yaml.v3"
)

// Config is the flat single-machine configuration. cbnode runs exactly one
// machine-mode agent per process: it discovers every node bound to
// machine.machine_id on the panel and manages them dynamically.
type Config struct {
	Panel   PanelConfig    `yaml:"panel"`
	Machine *MachineConfig `yaml:"machine,omitempty"`
	Kernel  KernelConfig   `yaml:"kernel"`
	Cert    CertConfig     `yaml:"cert"`
	Log     LogConfig      `yaml:"log"`
	Runtime RuntimeConfig  `yaml:"runtime"`

	// HealthPort enables a lightweight HTTP health-check endpoint on the
	// given port (e.g. 65530). 0 = disabled (default).
	HealthPort int `yaml:"health_port"`

	// Node and WS are internal runtime tuning defaults. They are intentionally
	// not part of the public flat config: machine mode takes push/pull
	// intervals from the panel and uses fixed, safe WS defaults.
	Node NodeConfig `yaml:"-"`
	WS   WSConfig   `yaml:"-"`
}

// Default runtime intervals (seconds). Kept as constants so a flat machine
// config does not need node/ws tuning blocks.
const (
	DefaultTrackIntervalSeconds        = 10
	DefaultDeviceReportIntervalSeconds = 30
	DefaultWSStatusIntervalSeconds     = 10
	DefaultWSHandshakeTimeoutSeconds   = 15
	DefaultWSBackoffInitialSeconds     = 1
	DefaultWSBackoffMaxSeconds         = 60
	DefaultWSDiscoveryIntervalSeconds  = 300
)

// PanelConfig identifies the CloudBox panel.
type PanelConfig struct {
	URL string `yaml:"url"`
}

// MachineConfig identifies this host as a panel-managed machine.
type MachineConfig struct {
	MachineID int    `yaml:"machine_id"`
	Token     string `yaml:"token"`
	TokenEnv  string `yaml:"token_env,omitempty"`
}

// RuntimeConfig tunes Go runtime memory behaviour.
// These knobs let operators trade CPU against memory on constrained machines
// without recompiling.
//
// Example (config.yml):
//
//	runtime:
//	  gomemlimit: "30MiB"   # soft RSS cap; GC becomes more aggressive above this
//	  gogc: 50              # halve GC target → lower peak RSS, slightly more CPU
type RuntimeConfig struct {
	// GoMemLimit is a human-readable soft memory limit passed to runtime/debug.SetMemoryLimit.
	// Valid suffixes: B, KiB, MiB, GiB, TiB.  Empty = no limit (default).
	// Recommended starting point: set to ~80% of the machine's available RAM.
	GoMemLimit string `yaml:"gomemlimit"`

	// GoGCPercent overrides GOGC (default 100).
	// Lower values (e.g. 50) trigger GC more often → lower memory, slightly higher CPU.
	// 0 means "use the default (100)".
	GoGCPercent int `yaml:"gogc"`
}

type NodeConfig struct {
	PushInterval         int `yaml:"-"`
	PullInterval         int `yaml:"-"`
	TrackInterval        int `yaml:"-"`
	DeviceReportInterval int `yaml:"-"`
}

// WSConfig holds WebSocket client tuning options.
type WSConfig struct {
	StatusInterval    int `yaml:"-"`
	HandshakeTimeout  int `yaml:"-"`
	BackoffInitial    int `yaml:"-"`
	BackoffMax        int `yaml:"-"`
	DiscoveryInterval int `yaml:"-"`
}

type KernelConfig struct {
	// Type is a legacy field kept for config compatibility. The node is
	// sing-box-only: any value (including "xray") is ignored and the runtime
	// kernel is always "singbox".
	Type      string `yaml:"type"`
	ConfigDir string `yaml:"config_dir"`
	LogLevel  string `yaml:"log_level"`

	// CustomOutbound adds outbound entries to the generated kernel config.
	// Each item is a raw sing-box-native outbound object.
	CustomOutbound []map[string]any `yaml:"custom_outbound"`

	// CustomRoute adds route rules to the generated kernel config.
	// Each item is a raw kernel-native route rule object.
	CustomRoute []map[string]any `yaml:"custom_route"`

	// CustomConfig is the path to a kernel-native config file (JSON or YAML)
	// that is deep-merged into the auto-generated config. This enables full
	// customization of dns, outbounds, endpoints, route, experimental, etc.
	// Compatible with V2bX OriginalPath format.
	CustomConfig string `yaml:"custom_config"`
}

type CertConfig struct {
	AutoTLS  bool   `yaml:"auto_tls"`
	Domain   string `yaml:"domain"`
	Email    string `yaml:"email"`
	CertFile string `yaml:"cert_file"`
	KeyFile  string `yaml:"key_file"`
	CertDir  string `yaml:"cert_dir"`
	HTTPPort int    `yaml:"http_port"` // port for HTTP-01 challenge (default: 80)

	// CertMode selects the TLS certificate strategy:
	//   ""       - auto-detect: if CertFile is set → file; if AutoTLS → http; else none
	//   "http"   - ACME HTTP-01 challenge (requires port 80)
	//   "dns"    - ACME DNS-01 challenge (requires DNSProvider + DNSEnv)
	//   "self"   - generate a self-signed certificate (valid 10 years)
	//   "file"   - use manually provided CertFile/KeyFile paths
	//   "content"- cert/key PEM provided directly in CertContent/KeyContent
	//   "none"   - no TLS
	CertMode string `yaml:"cert_mode"`

	// DNSProvider specifies the DNS provider for DNS-01 challenge.
	// Supported: "cloudflare" (alias "cf").
	DNSProvider string `yaml:"dns_provider"`

	// DNSEnv passes credentials to the DNS provider as key=value pairs.
	// Example for cloudflare: {"CF_API_TOKEN": "xxxx"}
	DNSEnv map[string]string `yaml:"dns_env"`

	// CertContent / KeyContent hold PEM-encoded certificate and private key.
	// Used when CertMode == "content" (e.g. panel pushes a cert directly).
	// The values are written to CertDir and then referenced as files by the kernel.
	CertContent string `yaml:"cert_content,omitempty"`
	KeyContent  string `yaml:"key_content,omitempty"`
}

type LogConfig struct {
	Level  string `yaml:"level"`
	Output string `yaml:"output"`
}

// configBaseDir resolves the canonical base directory from the config file path.
// This directory is used as the default for config_dir when not explicitly set,
// so that data (certs, sing-box cache, …) lives next to the config file.
func configBaseDir(configPath string) string {
	abs, err := filepath.Abs(configPath)
	if err != nil {
		return "/etc/cbnode"
	}
	return filepath.Dir(abs)
}

// Load reads configuration from a YAML file, then applies environment variable
// overrides. If the config file does not exist, a config is built entirely from
// environment variables (useful for env-only deployments).
func Load(path string) (*Config, error) {
	cfg := &Config{}

	data, err := os.ReadFile(path)
	if err == nil {
		if err := yaml.Unmarshal(data, cfg); err != nil {
			return nil, fmt.Errorf("parse config: %w", err)
		}
	} else if !os.IsNotExist(err) {
		return nil, fmt.Errorf("read config file: %w", err)
	}

	baseDir := configBaseDir(path)

	if err := cfg.applyEnvOverrides(); err != nil {
		return nil, err
	}
	cfg.resolveEnvRefs()
	cfg.setDefaultsFrom(baseDir)

	if err := cfg.validate(); err != nil {
		return nil, fmt.Errorf("invalid config: %w", err)
	}

	return cfg, nil
}

// envFirst returns the first non-empty value among the given env var names.
func envFirst(names ...string) string {
	for _, n := range names {
		if v := os.Getenv(n); v != "" {
			return v
		}
	}
	return ""
}

func (c *Config) applyEnvOverrides() error {
	if v := envFirst("apiHost", "API_HOST"); v != "" {
		c.Panel.URL = v
	}
	// machineID / MACHINE_ID: a positive integer is required to run.
	if v := envFirst("machineID", "MACHINE_ID"); v != "" {
		id, err := strconv.Atoi(strings.TrimSpace(v))
		if err != nil || id <= 0 {
			return fmt.Errorf("machineID must be a positive integer, got %q", v)
		}
		if c.Machine == nil {
			c.Machine = &MachineConfig{}
		}
		c.Machine.MachineID = id
	}
	if v := envFirst("machineToken", "MACHINE_TOKEN"); v != "" {
		if c.Machine == nil {
			c.Machine = &MachineConfig{}
		}
		c.Machine.Token = v
	}
	if v := envFirst("certFile", "CERT_FILE"); v != "" {
		c.Cert.CertFile = v
	}
	if v := envFirst("keyFile", "KEY_FILE"); v != "" {
		c.Cert.KeyFile = v
	}
	if v := envFirst("domain", "DOMAIN"); v != "" {
		c.Cert.Domain = v
		c.Cert.AutoTLS = true
	}
	if v := envFirst("logLevel", "LOG_LEVEL"); v != "" {
		c.Log.Level = v
	}
	return nil
}

func (c *Config) resolveEnvRefs() {
	if c.Machine == nil {
		return
	}
	if c.Machine.Token == "" && c.Machine.TokenEnv != "" {
		c.Machine.Token = os.Getenv(c.Machine.TokenEnv)
	}
}

func (c *Config) setDefaultsFrom(baseDir string) {
	// Single-kernel node: always sing-box. Legacy kernel.type values from
	// older config files (e.g. "xray") are tolerated and ignored.
	c.Kernel.Type = "singbox"
	if c.Kernel.ConfigDir == "" {
		c.Kernel.ConfigDir = baseDir
	}
	if c.Kernel.LogLevel == "" {
		c.Kernel.LogLevel = "warn"
	}
	if c.Log.Level == "" {
		c.Log.Level = "info"
	}
	if c.Log.Output == "" {
		c.Log.Output = "stdout"
	}
	if c.Cert.CertDir == "" {
		c.Cert.CertDir = filepath.Join(c.Kernel.ConfigDir, "certs")
	}
	if c.Cert.HTTPPort == 0 {
		c.Cert.HTTPPort = 80
	}
	// Internal runtime defaults (not exposed in the flat config).
	if c.Node.TrackInterval == 0 {
		c.Node.TrackInterval = DefaultTrackIntervalSeconds
	}
	if c.Node.DeviceReportInterval == 0 {
		c.Node.DeviceReportInterval = DefaultDeviceReportIntervalSeconds
	}
	if c.WS.StatusInterval == 0 {
		c.WS.StatusInterval = DefaultWSStatusIntervalSeconds
	}
	if c.WS.HandshakeTimeout == 0 {
		c.WS.HandshakeTimeout = DefaultWSHandshakeTimeoutSeconds
	}
	if c.WS.BackoffInitial == 0 {
		c.WS.BackoffInitial = DefaultWSBackoffInitialSeconds
	}
	if c.WS.BackoffMax == 0 {
		c.WS.BackoffMax = DefaultWSBackoffMaxSeconds
	}
	if c.WS.DiscoveryInterval == 0 {
		c.WS.DiscoveryInterval = DefaultWSDiscoveryIntervalSeconds
	}
}

// ExpandMachineNode returns a copy of the machine config scoped to one
// discovered node. Every node gets an isolated config/cert directory.
func (c *Config) ExpandMachineNode(nodeID int, _ ...string) *Config {
	nodeCfg := *c
	nodeCfg.Kernel.ConfigDir = filepath.Join(c.Kernel.ConfigDir, fmt.Sprintf("node-%d", nodeID))
	nodeCfg.Cert.CertDir = filepath.Join(nodeCfg.Kernel.ConfigDir, "certs")
	return &nodeCfg
}

func (c *Config) validate() error {
	if strings.TrimSpace(c.Panel.URL) == "" {
		return fmt.Errorf("panel.url is required")
	}
	if c.Machine == nil || c.Machine.MachineID <= 0 {
		return fmt.Errorf("machine.machine_id must be positive")
	}
	if c.Machine.Token == "" {
		return fmt.Errorf("machine.token is required (or set machine.token_env / MACHINE_TOKEN)")
	}
	if c.Cert.AutoTLS && c.Cert.Domain == "" {
		return fmt.Errorf("cert.domain is required when cert.auto_tls is enabled")
	}
	if c.Node.TrackInterval < 0 {
		return fmt.Errorf("node.track_interval must not be negative")
	}
	if c.Node.DeviceReportInterval < 0 {
		return fmt.Errorf("node.device_report_interval must not be negative")
	}
	if c.WS.StatusInterval < 0 {
		return fmt.Errorf("ws.status_interval must not be negative")
	}
	if c.WS.HandshakeTimeout < 0 {
		return fmt.Errorf("ws.handshake_timeout must not be negative")
	}
	if c.WS.BackoffInitial < 0 {
		return fmt.Errorf("ws.backoff_initial must not be negative")
	}
	if c.WS.BackoffMax < 0 {
		return fmt.Errorf("ws.backoff_max must not be negative")
	}
	if c.WS.DiscoveryInterval < 0 {
		return fmt.Errorf("ws.discovery_interval must not be negative")
	}
	return nil
}

func InitLogger(cfg LogConfig) {
	var minLevel slog.Level
	switch cfg.Level {
	case "debug":
		minLevel = slog.LevelDebug
	case "warn":
		minLevel = slog.LevelWarn
	case "error":
		minLevel = slog.LevelError
	default:
		minLevel = slog.LevelInfo
	}

	var w io.Writer
	useColor := false
	switch cfg.Output {
	case "stdout", "":
		w = os.Stdout
		useColor = term.IsTerminal(int(os.Stdout.Fd()))
	case "stderr":
		w = os.Stderr
		useColor = term.IsTerminal(int(os.Stderr.Fd()))
	default:
		dir := filepath.Dir(cfg.Output)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			fmt.Fprintf(os.Stderr, "failed to create log dir, falling back to stdout: %v\n", err)
			w = os.Stdout
			useColor = term.IsTerminal(int(os.Stdout.Fd()))
		} else {
			f, err := os.OpenFile(cfg.Output, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
			if err != nil {
				fmt.Fprintf(os.Stderr, "failed to open log file, falling back to stdout: %v\n", err)
				w = os.Stdout
				useColor = term.IsTerminal(int(os.Stdout.Fd()))
			} else {
				w = f
				useColor = false
			}
		}
	}

	nlog.Init(w, minLevel, useColor)
	// Application logging goes through nlog; silence slog.Default for stray library use.
	slog.SetDefault(slog.New(slog.DiscardHandler))
}
