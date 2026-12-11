package panel

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
)

// StringOrArray is a type that can unmarshal from either a JSON string or an array of strings.
// When it's an array, the elements are joined with newlines.
type StringOrArray string

func (s *StringOrArray) UnmarshalJSON(data []byte) error {
	var str string
	if err := json.Unmarshal(data, &str); err == nil {
		*s = StringOrArray(str)
		return nil
	}
	var arr []string
	if err := json.Unmarshal(data, &arr); err == nil {
		*s = StringOrArray(strings.Join(arr, "\n"))
		return nil
	}
	return fmt.Errorf("StringOrArray: expected string or []string, got %s", string(data))
}

// HandshakeResponse is the response from POST /api/v2/server/handshake
type HandshakeResponse struct {
	WebSocket WSConfig `json:"websocket"`
	Settings  Settings `json:"settings"`
}

func (h *HandshakeResponse) UnmarshalJSON(data []byte) error {
	type Alias HandshakeResponse
	aux := &struct {
		Settings json.RawMessage `json:"settings"`
		*Alias
	}{
		Alias: (*Alias)(h),
	}
	if err := json.Unmarshal(data, &aux); err != nil {
		return err
	}
	// If settings is an empty array [], skip unmarshaling it into the struct
	if len(aux.Settings) > 0 && string(aux.Settings) != "[]" {
		if err := json.Unmarshal(aux.Settings, &h.Settings); err != nil {
			return err
		}
	}
	return nil
}

// WSConfig holds WebSocket connection settings from the panel
type WSConfig struct {
	Enabled bool   `json:"enabled"`
	WSURL   string `json:"ws_url,omitempty"`
}

// UnmarshalJSON tolerates PHP's empty-array encoding ([]) for an unset object.
func (w *WSConfig) UnmarshalJSON(data []byte) error {
	if isJSONEmptyArray(data) {
		*w = WSConfig{}
		return nil
	}
	type alias WSConfig
	var aux alias
	if err := json.Unmarshal(data, &aux); err != nil {
		return err
	}
	*w = WSConfig(aux)
	return nil
}

// Settings holds panel-defined intervals
type Settings struct {
	PushInterval int `json:"push_interval"`
	PullInterval int `json:"pull_interval"`
}

// MachineNode is a single entry returned by POST /api/v2/server/machine/nodes.
type MachineNode struct {
	ID   int    `json:"id"`
	Type string `json:"type"`
	Name string `json:"name"`
}

// MachineNodesResponse is the response from POST /api/v2/server/machine/nodes.
type MachineNodesResponse struct {
	Nodes      []MachineNode     `json:"nodes"`
	BaseConfig MachineBaseConfig `json:"base_config"`
}

// MachineBaseConfig holds polling intervals for machine mode.
type MachineBaseConfig struct {
	PushInterval int `json:"push_interval"`
	PullInterval int `json:"pull_interval"`

	// Presence flags track non-null integers, including zero and negative values.
	HasPushInterval bool `json:"-"`
	HasPullInterval bool `json:"-"`
}

// UnmarshalJSON tolerates panels that serialize an unset base_config as [] or
// null and records which interval fields have non-null values.
func (b *MachineBaseConfig) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) || trimmed[0] == '[' {
		*b = MachineBaseConfig{}
		return nil
	}
	var wire struct {
		PushInterval *int `json:"push_interval"`
		PullInterval *int `json:"pull_interval"`
	}
	if err := json.Unmarshal(trimmed, &wire); err != nil {
		return err
	}
	*b = MachineBaseConfig{}
	if wire.PushInterval != nil {
		b.PushInterval = *wire.PushInterval
		b.HasPushInterval = true
	}
	if wire.PullInterval != nil {
		b.PullInterval = *wire.PullInterval
		b.HasPullInterval = true
	}
	return nil
}

// isJSONEmptyArray reports whether data is PHP's empty-array encoding ([]).
func isJSONEmptyArray(data []byte) bool {
	return bytes.Equal(bytes.TrimSpace(data), []byte("[]"))
}

// UnmarshalJSON normalizes PHP's [] for object-typed fields. networkSettings,
// tls_settings, cert_config and multiplex are objects in the panel contract;
// an empty array means "unset" and must not fail the whole config decode.
func (n *NodeConfig) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		*n = NodeConfig{}
		return nil
	}
	if trimmed[0] != '{' {
		return fmt.Errorf("NodeConfig: expected object or null, got %s", string(trimmed))
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &raw); err != nil {
		return err
	}
	for _, key := range []string{
		"networkSettings", "network_settings", "tls_settings", "TLSSettings",
		"cert_config", "multiplex", "base_config",
	} {
		if v, ok := raw[key]; ok && isJSONEmptyArray(v) {
			delete(raw, key)
		}
	}
	normalized, err := json.Marshal(raw)
	if err != nil {
		return err
	}
	type alias NodeConfig
	var aux alias
	if err := json.Unmarshal(normalized, &aux); err != nil {
		return err
	}
	*n = NodeConfig(aux)
	return nil
}

// NodeConfig is the response from GET /api/v2/server/config.
type NodeConfig struct {
	// NodeID is populated in machine-mode WS events for routing.
	NodeID          int                    `json:"node_id,omitempty"`
	Protocol        string                 `json:"protocol"`
	ListenIP        string                 `json:"listen_ip"`
	ServerPort      int                    `json:"server_port"`
	Network         string                 `json:"network"`
	NetworkSettings map[string]interface{} `json:"networkSettings"`
	BaseConfig      BaseConfig             `json:"base_config"`
	Routes          []RouteRule            `json:"routes"`

	// Kernel settings (CloudBox extension)
	KernelType       string            `json:"kernel_type,omitempty"`      // Legacy panel hint, ignored (sing-box only)
	KernelLogLevel   string            `json:"kernel_log_level,omitempty"` // "info", "warn", etc.
	BlockBitTorrent  bool              `json:"block_bittorrent,omitempty"`
	BlockWebRTC      bool              `json:"block_webrtc,omitempty"`
	DefaultOutbound  string            `json:"default_outbound,omitempty"` // route.final tag; empty/direct = direct
	CustomOutbounds  []OutboundConfig  `json:"custom_outbounds,omitempty"`
	CustomRoutes     []map[string]any  `json:"custom_routes,omitempty"`
	CustomRouteRules []CustomRouteRule `json:"custom_route_rules,omitempty"`

	// Certificate settings (CloudBox extension)
	CertConfig *CertConfig `json:"cert_config,omitempty"`
	AutoTLS    bool        `json:"auto_tls,omitempty"` // Deprecated: use CertConfig
	Domain     string      `json:"domain,omitempty"`   // Deprecated: use CertConfig

	// Shadowsocks
	Cipher    string `json:"cipher,omitempty"`
	Plugin    string `json:"plugin,omitempty"`
	ServerKey string `json:"server_key,omitempty"`

	// Trojan / AnyTLS
	TLS         int                    `json:"tls,omitempty"`
	TLSSettings map[string]interface{} `json:"tls_settings,omitempty"`

	// Trojan
	Host       string `json:"host,omitempty"`
	ServerName string `json:"server_name,omitempty"`

	// Snell (version fixed 6; 0 = unset)
	Version int `json:"version,omitempty"`

	// Snell v6 (sing-box kernel only): default / unshaped / unsafe-raw.
	// Each enabled user's UUID doubles as the per-user PSK; no userkey needed.
	SnellMode string `json:"mode,omitempty"`

	// AnyTLS
	PaddingScheme StringOrArray `json:"padding_scheme,omitempty"`

	// Multiplex
	Multiplex *MultiplexConfig `json:"multiplex,omitempty"`

	// Proxy Protocol (supports both top-level and networkSettings for compatibility)
	AcceptProxyProtocol bool `json:"accept_proxy_protocol,omitempty"`
}

type MultiplexConfig struct {
	Enabled bool          `json:"enabled"`
	Padding bool          `json:"padding"`
	Brutal  *BrutalConfig `json:"brutal,omitempty"`
}

// UnmarshalJSON tolerates PHP's empty-array encoding ([]) for an unset object.
func (m *MultiplexConfig) UnmarshalJSON(data []byte) error {
	if isJSONEmptyArray(data) {
		*m = MultiplexConfig{}
		return nil
	}
	type alias MultiplexConfig
	var aux alias
	if err := json.Unmarshal(data, &aux); err != nil {
		return err
	}
	*m = MultiplexConfig(aux)
	return nil
}

type BrutalConfig struct {
	Enabled  bool `json:"enabled"`
	UpMbps   int  `json:"up_mbps"`
	DownMbps int  `json:"down_mbps"`
}

// CertConfig holds certificate automation settings from the panel.
// The panel may send the mode field as either "cert_mode" or "mode" and the
// domain field as either "domain" or "cert_domain"; a custom UnmarshalJSON
// handles both.
type CertConfig struct {
	CertMode    string            `json:"cert_mode"`    // none, dns, http, self, file, content
	Domain      string            `json:"domain"`       // Certificate domain
	Email       string            `json:"email"`        // ACME email
	DNSProvider string            `json:"dns_provider"` // dns mode: registered provider name (see cert/dnsproviders)
	DNSEnv      map[string]string `json:"dns_env"`      // Provider-specific API keys/tokens
	HTTPPort    int               `json:"http_port"`    // ACME HTTP-01 local port (default 80)
	CertFile    string            `json:"cert_file"`    // file mode: path to cert file
	KeyFile     string            `json:"key_file"`     // file mode: path to key file
	CertContent string            `json:"cert_content"` // content mode: certificate raw string
	KeyContent  string            `json:"key_content"`  // content mode: private key raw string
}

func (c *CertConfig) UnmarshalJSON(data []byte) error {
	if isJSONEmptyArray(data) {
		*c = CertConfig{}
		return nil
	}
	type plain CertConfig
	var raw struct {
		plain
		ModeFallback   string `json:"mode"`
		DomainFallback string `json:"cert_domain"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	*c = CertConfig(raw.plain)
	if c.CertMode == "" && raw.ModeFallback != "" {
		c.CertMode = raw.ModeFallback
	}
	if c.Domain == "" && raw.DomainFallback != "" {
		c.Domain = raw.DomainFallback
	}
	return nil
}

// OutboundConfig defines a custom outbound for kernel
type OutboundConfig struct {
	Tag      string         `json:"tag"`                 // Unique tag for routing
	Protocol string         `json:"protocol"`            // vmess, vless, shadowsocks, etc. (see model.OutboundSupportMatrix)
	Settings map[string]any `json:"settings,omitempty"`  // Protocol-specific settings
	ProxyTag string         `json:"proxy_tag,omitempty"` // Chain proxy: next outbound tag
}

type BaseConfig struct {
	PushInterval int `json:"push_interval"`
	PullInterval int `json:"pull_interval"`
}

// UnmarshalJSON tolerates PHP's empty-array encoding ([]) for an unset object.
func (b *BaseConfig) UnmarshalJSON(data []byte) error {
	if isJSONEmptyArray(data) {
		*b = BaseConfig{}
		return nil
	}
	type alias BaseConfig
	var aux alias
	if err := json.Unmarshal(data, &aux); err != nil {
		return err
	}
	*b = BaseConfig(aux)
	return nil
}

type RouteRule struct {
	ID          int      `json:"id"`
	Match       []string `json:"match"`
	Action      string   `json:"action"`
	ActionValue string   `json:"action_value,omitempty"`
}

type CustomRouteRule struct {
	Name     string      `json:"name,omitempty"`
	Disabled bool        `json:"disabled,omitempty"`
	Match    RouteMatch  `json:"match,omitempty"`
	Action   RouteAction `json:"action"`
}

type RouteMatch struct {
	Domains        []string `json:"domains,omitempty"`
	DomainSuffixes []string `json:"domain_suffixes,omitempty"`
	IPCIDRs        []string `json:"ip_cidrs,omitempty"`
	Ports          []string `json:"ports,omitempty"`
	Networks       []string `json:"networks,omitempty"`
	SourceCIDRs    []string `json:"source_cidrs,omitempty"`
	SourcePorts    []string `json:"source_ports,omitempty"`
}

type RouteAction struct {
	Type   string `json:"type"`
	Target string `json:"target,omitempty"`
}

// User represents a user returned by the panel
type User struct {
	ID          int    `json:"id"`
	UUID        string `json:"uuid"`
	SpeedLimit  int    `json:"speed_limit"`  // Mbps, 0 = unlimited
	DeviceLimit int    `json:"device_limit"` // max devices, 0 = unlimited
}

type UsersResponse struct {
	Users []User `json:"users"`
}
