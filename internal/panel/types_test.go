package panel

import (
	"encoding/json"
	"testing"
)

func TestStringOrArray_UnmarshalString(t *testing.T) {
	input := `"hello world"`
	var s StringOrArray
	if err := json.Unmarshal([]byte(input), &s); err != nil {
		t.Fatalf("unmarshal string: %v", err)
	}
	if string(s) != "hello world" {
		t.Errorf("got %q, want %q", s, "hello world")
	}
}

func TestStringOrArray_UnmarshalArray(t *testing.T) {
	input := `["stop=8","0=30-30","1=100-400"]`
	var s StringOrArray
	if err := json.Unmarshal([]byte(input), &s); err != nil {
		t.Fatalf("unmarshal array: %v", err)
	}
	want := "stop=8\n0=30-30\n1=100-400"
	if string(s) != want {
		t.Errorf("got %q, want %q", s, want)
	}
}

func TestStringOrArray_UnmarshalEmptyArray(t *testing.T) {
	input := `[]`
	var s StringOrArray
	if err := json.Unmarshal([]byte(input), &s); err != nil {
		t.Fatalf("unmarshal empty array: %v", err)
	}
	if string(s) != "" {
		t.Errorf("got %q, want empty", s)
	}
}

func TestStringOrArray_UnmarshalNull(t *testing.T) {
	input := `null`
	var s StringOrArray
	if err := json.Unmarshal([]byte(input), &s); err != nil {
		t.Fatalf("unmarshal null: %v", err)
	}
	if string(s) != "" {
		t.Errorf("got %q, want empty", s)
	}
}

func TestNodeConfig_UnmarshalWithPaddingSchemeArray(t *testing.T) {
	input := `{
		"protocol": "anytls",
		"server_port": 443,
		"padding_scheme": ["stop=8", "0=30-30", "1=100-400"]
	}`
	var nc NodeConfig
	if err := json.Unmarshal([]byte(input), &nc); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if nc.Protocol != "anytls" {
		t.Errorf("protocol: got %q, want %q", nc.Protocol, "anytls")
	}
	want := "stop=8\n0=30-30\n1=100-400"
	if string(nc.PaddingScheme) != want {
		t.Errorf("padding_scheme: got %q, want %q", nc.PaddingScheme, want)
	}
}

func TestNodeConfig_UnmarshalWithPaddingSchemeString(t *testing.T) {
	input := `{
		"protocol": "anytls",
		"server_port": 443,
		"padding_scheme": "stop=8\n0=30-30"
	}`
	var nc NodeConfig
	if err := json.Unmarshal([]byte(input), &nc); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	want := "stop=8\n0=30-30"
	if string(nc.PaddingScheme) != want {
		t.Errorf("padding_scheme: got %q, want %q", nc.PaddingScheme, want)
	}
}

func TestNodeConfig_UnmarshalFullPanelResponse(t *testing.T) {
	input := `{
		"protocol": "shadowsocks",
		"listen_ip": "0.0.0.0",
		"server_port": 111,
		"cipher": "aes-128-gcm",
		"network": null,
		"networkSettings": null,
		"server_name": "",
		"base_config": {
			"push_interval": 60,
			"pull_interval": 60
		}
	}`
	var nc NodeConfig
	if err := json.Unmarshal([]byte(input), &nc); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if nc.Protocol != "shadowsocks" {
		t.Errorf("protocol: got %q", nc.Protocol)
	}
	if nc.ServerPort != 111 {
		t.Errorf("server_port: got %d", nc.ServerPort)
	}
	if nc.Cipher != "aes-128-gcm" {
		t.Errorf("cipher: got %q", nc.Cipher)
	}
	if nc.BaseConfig.PushInterval != 60 {
		t.Errorf("push_interval: got %d", nc.BaseConfig.PushInterval)
	}
}

func TestUsersResponse_Unmarshal(t *testing.T) {
	input := `{
		"users": [
			{"id": 1, "uuid": "abc-123", "speed_limit": 3, "device_limit": 2},
			{"id": 2, "uuid": "def-456", "speed_limit": 0, "device_limit": 0}
		]
	}`
	var resp UsersResponse
	if err := json.Unmarshal([]byte(input), &resp); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if len(resp.Users) != 2 {
		t.Fatalf("users count: got %d, want 2", len(resp.Users))
	}
	if resp.Users[0].SpeedLimit != 3 {
		t.Errorf("user[0].speed_limit: got %d", resp.Users[0].SpeedLimit)
	}
	if resp.Users[1].DeviceLimit != 0 {
		t.Errorf("user[1].device_limit: got %d", resp.Users[1].DeviceLimit)
	}
}

// TestCertConfig_CertDomainFallback verifies that panels sending the domain as
// "cert_domain" (CloudBox machine-mode payload) still populate Domain.
func TestCertConfig_CertDomainFallback(t *testing.T) {
	input := `{"cert_mode":"dns","cert_domain":"example.com","dns_provider":"cloudflare"}`
	var c CertConfig
	if err := json.Unmarshal([]byte(input), &c); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if c.Domain != "example.com" {
		t.Errorf("Domain = %q, want example.com (cert_domain fallback)", c.Domain)
	}
	if c.CertMode != "dns" {
		t.Errorf("CertMode = %q, want dns", c.CertMode)
	}
	if c.DNSProvider != "cloudflare" {
		t.Errorf("DNSProvider = %q, want cloudflare", c.DNSProvider)
	}
}

// TestCertConfig_DomainPrecedence: an explicit "domain" wins over the
// "cert_domain" fallback; "mode" still backfills "cert_mode".
func TestCertConfig_DomainPrecedence(t *testing.T) {
	input := `{"mode":"http","domain":"primary.example.com","cert_domain":"fallback.example.com"}`
	var c CertConfig
	if err := json.Unmarshal([]byte(input), &c); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if c.Domain != "primary.example.com" {
		t.Errorf("Domain = %q, want primary.example.com (domain takes precedence)", c.Domain)
	}
	if c.CertMode != "http" {
		t.Errorf("CertMode = %q, want http (mode fallback)", c.CertMode)
	}

	// Nested inside a full node config the custom unmarshaler must still run.
	var nc NodeConfig
	if err := json.Unmarshal([]byte(`{"protocol":"trojan","server_port":443,"cert_config":{"cert_mode":"dns","cert_domain":"nested.example.com"}}`), &nc); err != nil {
		t.Fatalf("unmarshal node config: %v", err)
	}
	if nc.CertConfig == nil || nc.CertConfig.Domain != "nested.example.com" {
		t.Errorf("nested cert_config domain = %+v, want nested.example.com", nc.CertConfig)
	}
}

// TestDecodeWeakRaw_CertConfigLegacyKeys verifies the mapstructure production
// decode path (WS sync.config / REST config) keeps the legacy "mode" /
// "cert_domain" keys, matching CertConfig.UnmarshalJSON.
func TestDecodeWeakRaw_CertConfigLegacyKeys(t *testing.T) {
	var raw map[string]interface{}
	input := `{"protocol":"trojan","server_port":443,"cert_config":{"mode":"dns","cert_domain":"a.example.com","dns_provider":"cloudflare"}}`
	if err := json.Unmarshal([]byte(input), &raw); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	var nc NodeConfig
	if err := decodeWeakRaw(raw, &nc); err != nil {
		t.Fatalf("decodeWeakRaw: %v", err)
	}
	if nc.CertConfig == nil {
		t.Fatal("cert_config not decoded")
	}
	if nc.CertConfig.CertMode != "dns" {
		t.Errorf("CertMode = %q, want dns (mode fallback)", nc.CertConfig.CertMode)
	}
	if nc.CertConfig.Domain != "a.example.com" {
		t.Errorf("Domain = %q, want a.example.com (cert_domain fallback)", nc.CertConfig.Domain)
	}
	if nc.CertConfig.DNSProvider != "cloudflare" {
		t.Errorf("DNSProvider = %q, want cloudflare", nc.CertConfig.DNSProvider)
	}
	// The hook must not mutate the caller's map.
	certRaw := raw["cert_config"].(map[string]interface{})
	if _, added := certRaw["cert_mode"]; added {
		t.Error("decodeWeakRaw must not write fallback keys into the input map")
	}

	// Canonical keys take precedence over the legacy fallbacks.
	var raw2 map[string]interface{}
	if err := json.Unmarshal([]byte(`{"cert_config":{"cert_mode":"http","mode":"dns","domain":"primary.example.com","cert_domain":"fallback.example.com"}}`), &raw2); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	var nc2 NodeConfig
	if err := decodeWeakRaw(raw2, &nc2); err != nil {
		t.Fatalf("decodeWeakRaw: %v", err)
	}
	if nc2.CertConfig == nil || nc2.CertConfig.CertMode != "http" || nc2.CertConfig.Domain != "primary.example.com" {
		t.Errorf("canonical keys must win, got %+v", nc2.CertConfig)
	}
}

func TestMachineNodesResponseBaseConfigPresence(t *testing.T) {
	for _, tc := range []struct {
		name, config string
		want         MachineBaseConfig
	}{
		{"missing", ``, MachineBaseConfig{}},
		{"null", `,"base_config":null`, MachineBaseConfig{}},
		{"empty object", `,"base_config":{}`, MachineBaseConfig{}},
		{"PHP empty array", `,"base_config":[]`, MachineBaseConfig{}},
		{"null members", `,"base_config":{"push_interval":null,"pull_interval":null}`, MachineBaseConfig{}},
		{"push only", `,"base_config":{"push_interval":30}`, MachineBaseConfig{PushInterval: 30, HasPushInterval: true}},
		{"explicit push zero", `,"base_config":{"push_interval":0}`, MachineBaseConfig{HasPushInterval: true}},
		{"explicit pull zero", `,"base_config":{"pull_interval":0}`, MachineBaseConfig{HasPullInterval: true}},
		{"negative pull and null push", `,"base_config":{"push_interval":null,"pull_interval":-5}`, MachineBaseConfig{PullInterval: -5, HasPullInterval: true}},
		{"both", `,"base_config":{"push_interval":30,"pull_interval":60}`, MachineBaseConfig{PushInterval: 30, PullInterval: 60, HasPushInterval: true, HasPullInterval: true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			payload := `{"nodes":[{"id":1,"type":"trojan","name":"node"}]` + tc.config + `}`
			var out MachineNodesResponse
			if err := json.Unmarshal([]byte(payload), &out); err != nil {
				t.Fatalf("unmarshal: %v", err)
			}
			if len(out.Nodes) != 1 || out.Nodes[0].ID != 1 {
				t.Fatalf("nodes lost: %#v", out.Nodes)
			}
			if out.BaseConfig != tc.want {
				t.Fatalf("base_config = %+v, want %+v", out.BaseConfig, tc.want)
			}
		})
	}
}

func TestMachineBaseConfigPresenceIsNotOnWire(t *testing.T) {
	cfg := MachineBaseConfig{PullInterval: -5, HasPushInterval: true, HasPullInterval: true}
	got, err := json.Marshal(cfg)
	if err != nil {
		t.Fatalf("marshal base_config: %v", err)
	}
	if want := `{"push_interval":0,"pull_interval":-5}`; string(got) != want {
		t.Fatalf("base_config JSON = %s, want %s", got, want)
	}
}

// P2-23: PHP serializes an unset object as []; every object-typed config field
// must decode as its zero value instead of failing the whole payload.
func TestNodeConfigToleratesPHPEmptyArrays(t *testing.T) {
	payload := `{
		"protocol":"trojan","server_port":443,
		"base_config":[],"networkSettings":[],"tls_settings":[],
		"cert_config":[],"multiplex":[]
	}`
	var nc NodeConfig
	if err := json.Unmarshal([]byte(payload), &nc); err != nil {
		t.Fatalf("json.Unmarshal: %v", err)
	}
	if nc.BaseConfig.PushInterval != 0 || nc.BaseConfig.PullInterval != 0 {
		t.Fatalf("base_config = %+v, want zero", nc.BaseConfig)
	}
	if nc.NetworkSettings != nil || nc.TLSSettings != nil {
		t.Fatalf("settings maps must be nil, got network=%v tls=%v", nc.NetworkSettings, nc.TLSSettings)
	}
	if nc.CertConfig != nil {
		t.Fatalf("cert_config = %+v, want nil", nc.CertConfig)
	}
	if nc.Multiplex != nil {
		t.Fatalf("multiplex = %+v, want nil", nc.Multiplex)
	}

	// The same payload through the weak decoder used by REST and WS.
	var raw map[string]interface{}
	if err := json.Unmarshal([]byte(payload), &raw); err != nil {
		t.Fatalf("unmarshal raw: %v", err)
	}
	var nc2 NodeConfig
	if err := decodeWeakRaw(raw, &nc2); err != nil {
		t.Fatalf("decodeWeakRaw: %v", err)
	}
	if nc2.NetworkSettings != nil || nc2.TLSSettings != nil || nc2.CertConfig != nil || nc2.Multiplex != nil {
		t.Fatalf("weak decode must zero empty-array objects: %+v", nc2)
	}
}

func TestObjectTypesToleratePHPEmptyArray(t *testing.T) {
	var ws WSConfig
	if err := json.Unmarshal([]byte(`[]`), &ws); err != nil || ws.Enabled || ws.WSURL != "" {
		t.Fatalf("WSConfig [] = %+v, err=%v", ws, err)
	}
	var bc BaseConfig
	if err := json.Unmarshal([]byte(`[]`), &bc); err != nil || bc.PushInterval != 0 || bc.PullInterval != 0 {
		t.Fatalf("BaseConfig [] = %+v, err=%v", bc, err)
	}
	var cc CertConfig
	if err := json.Unmarshal([]byte(`[]`), &cc); err != nil || cc.CertMode != "" {
		t.Fatalf("CertConfig [] = %+v, err=%v", cc, err)
	}
	var mc MultiplexConfig
	if err := json.Unmarshal([]byte(`[]`), &mc); err != nil || mc.Enabled || mc.Padding {
		t.Fatalf("MultiplexConfig [] = %+v, err=%v", mc, err)
	}
}

// TestNodeConfig_DecodeWeakRawDefaultOutboundAndGroups verifies the production
// WS/REST weak-decode path keeps the new default_outbound field and group
// outbound settings (it uses json tags, not field names).
func TestNodeConfig_DecodeWeakRawDefaultOutboundAndGroups(t *testing.T) {
	var raw map[string]interface{}
	input := `{
		"protocol": "trojan",
		"server_port": 443,
		"default_outbound": "cb-group-12",
		"custom_outbounds": [
			{"tag": "cb-exit-1", "protocol": "socks", "settings": {"server": "1.2.3.4", "server_port": 1080}},
			{"tag": "cb-group-12", "protocol": "fallback", "settings": {"members": ["cb-exit-1"], "cooldown_seconds": 30}}
		]
	}`
	if err := json.Unmarshal([]byte(input), &raw); err != nil {
		t.Fatalf("unmarshal raw: %v", err)
	}
	var nc NodeConfig
	if err := decodeWeakRaw(raw, &nc); err != nil {
		t.Fatalf("decodeWeakRaw: %v", err)
	}
	if nc.DefaultOutbound != "cb-group-12" {
		t.Fatalf("DefaultOutbound = %q, want cb-group-12", nc.DefaultOutbound)
	}
	if len(nc.CustomOutbounds) != 2 {
		t.Fatalf("custom_outbounds = %d, want 2", len(nc.CustomOutbounds))
	}
	members, ok := nc.CustomOutbounds[1].Settings["members"].([]interface{})
	if !ok || len(members) != 1 || members[0] != "cb-exit-1" {
		t.Fatalf("group members = %#v, want [cb-exit-1]", nc.CustomOutbounds[1].Settings["members"])
	}
}
