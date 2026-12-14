package model

import (
	"fmt"
	"strconv"
	"strings"
)

func ValidateCustomOutboundsForKernel(outbounds []OutboundConfig, kernelType string, additionalTags []string) error {
	if len(outbounds) == 0 {
		return nil
	}

	kernelType = strings.ToLower(strings.TrimSpace(kernelType))
	allowedProtocols := map[string]struct{}{}
	if kernelType != "" {
		support, ok := OutboundSupportMatrix()[kernelType]
		if !ok {
			return fmt.Errorf("unsupported kernel type %q", kernelType)
		}
		for _, protocol := range support.Protocols {
			allowedProtocols[strings.ToLower(protocol)] = struct{}{}
		}
	}

	seen := make(map[string]struct{}, len(outbounds))
	availableTags := make(map[string]struct{}, len(outbounds)+len(additionalTags)+2)
	availableTags["direct"] = struct{}{}
	availableTags["block"] = struct{}{}
	for _, tag := range additionalTags {
		tag = strings.ToLower(strings.TrimSpace(tag))
		if tag != "" {
			availableTags[tag] = struct{}{}
		}
	}

	for i, outbound := range outbounds {
		tag := strings.TrimSpace(outbound.Tag)
		protocol := strings.ToLower(strings.TrimSpace(outbound.Protocol))
		if tag == "" {
			return fmt.Errorf("custom_outbounds[%d].tag is required", i)
		}
		if protocol == "" {
			return fmt.Errorf("custom_outbounds[%d].protocol is required", i)
		}
		if _, obsolete := ObsoleteOutboundProtocols[protocol]; obsolete {
			return fmt.Errorf("custom_outbounds[%d].protocol %q is obsolete and no longer supported", i, outbound.Protocol)
		}
		if protocol == "wireguard" {
			return fmt.Errorf("custom_outbounds[%d].protocol %q is no longer supported: sing-box 1.14 removed the wireguard outbound (endpoint only); use custom_config endpoints instead", i, outbound.Protocol)
		}
		if kernelType != "" {
			if _, ok := allowedProtocols[protocol]; !ok {
				return fmt.Errorf("custom_outbounds[%d].protocol %q is not supported by kernel %q", i, outbound.Protocol, kernelType)
			}
		}
		if err := validateOutboundSettings(i, outbound.Settings); err != nil {
			return err
		}
		if protocol == "snell" {
			if err := validateSnellOutboundSettings(i, outbound.Settings); err != nil {
				return err
			}
		}
		key := strings.ToLower(tag)
		if key == "direct" || key == "block" {
			return fmt.Errorf("custom_outbounds[%d].tag %q must not override the built-in %s outbound", i, tag, key)
		}
		if _, exists := seen[key]; exists {
			return fmt.Errorf("custom_outbounds[%d].tag duplicates %q", i, tag)
		}
		seen[key] = struct{}{}
		availableTags[key] = struct{}{}
	}

	for i, outbound := range outbounds {
		if outbound.ProxyTag == "" || IsGroupProtocol(outbound.Protocol) {
			// Groups carry no detour: fallback/urltest members are their chain.
			// validateOutboundGroups rejects proxy_tag on them with a clear error.
			continue
		}
		proxyTag := strings.ToLower(strings.TrimSpace(outbound.ProxyTag))
		if proxyTag == "" {
			return fmt.Errorf("custom_outbounds[%d].proxy_tag must not be blank", i)
		}
		if proxyTag == strings.ToLower(strings.TrimSpace(outbound.Tag)) {
			return fmt.Errorf("custom_outbounds[%d].proxy_tag must not reference itself", i)
		}
		if _, exists := availableTags[proxyTag]; !exists {
			return fmt.Errorf("custom_outbounds[%d].proxy_tag references unknown outbound %q", i, outbound.ProxyTag)
		}
	}

	// Detect detour cycles (A -> B -> A): sing-box would fail to start or
	// loop forever dialing through itself. Self-references are already
	// rejected above; DFS catches longer chains.
	proxyOf := make(map[string]string, len(outbounds))
	for _, outbound := range outbounds {
		if strings.TrimSpace(outbound.ProxyTag) == "" || IsGroupProtocol(outbound.Protocol) {
			continue
		}
		proxyOf[strings.ToLower(strings.TrimSpace(outbound.Tag))] = strings.ToLower(strings.TrimSpace(outbound.ProxyTag))
	}
	const (
		white = 0
		gray  = 1
		black = 2
	)
	state := make(map[string]int, len(proxyOf))
	var visit func(tag string) error
	visit = func(tag string) error {
		switch state[tag] {
		case gray:
			return fmt.Errorf("custom_outbounds proxy_tag cycle detected at %q", tag)
		case black:
			return nil
		}
		state[tag] = gray
		if next, ok := proxyOf[tag]; ok {
			if err := visit(next); err != nil {
				return err
			}
		}
		state[tag] = black
		return nil
	}
	for tag := range proxyOf {
		if err := visit(tag); err != nil {
			return err
		}
	}

	// Groups are validated last: their member lists must resolve against the
	// complete tag set (including direct/block and local custom outbounds) and
	// must not form membership cycles of their own.
	if err := validateOutboundGroups(outbounds, availableTags); err != nil {
		return err
	}

	return nil
}

var outboundSettingAliases = []struct {
	alias     string
	canonical string
}{
	{alias: "serverPort", canonical: "server_port"},
	{alias: "privateKey", canonical: "private_key"},
	{alias: "secretKey", canonical: "secret_key"},
}

func validateOutboundSettings(index int, settings map[string]any) error {
	if len(settings) == 0 {
		return fmt.Errorf("custom_outbounds[%d].settings is required", index)
	}
	for _, reservedKey := range []string{"tag", "type", "protocol", "proxy_tag", "proxyTag", "detour"} {
		if _, exists := settings[reservedKey]; exists {
			return fmt.Errorf("custom_outbounds[%d].settings.%s is reserved", index, reservedKey)
		}
	}
	for _, field := range []string{"server", "uuid", "password", "method", "cipher", "private_key", "secret_key", "privateKey", "secretKey"} {
		if value, ok := settings[field]; ok {
			if strings.TrimSpace(fmt.Sprintf("%v", value)) == "" {
				return fmt.Errorf("custom_outbounds[%d].settings.%s must not be blank", index, field)
			}
		}
	}
	if value, ok := settings["server_port"]; ok {
		if _, err := asPort(value); err != nil {
			return fmt.Errorf("custom_outbounds[%d].settings.server_port %w", index, err)
		}
	}
	if value, ok := settings["serverPort"]; ok {
		if _, err := asPort(value); err != nil {
			return fmt.Errorf("custom_outbounds[%d].settings.serverPort %w", index, err)
		}
	}
	for _, pair := range outboundSettingAliases {
		canonicalValue, hasCanonical := settings[pair.canonical]
		aliasValue, hasAlias := settings[pair.alias]
		if !hasCanonical || !hasAlias {
			continue
		}
		if !outboundSettingAliasValuesEqual(pair.canonical, canonicalValue, aliasValue) {
			return fmt.Errorf("custom_outbounds[%d].settings.%s conflicts with %s", index, pair.alias, pair.canonical)
		}
	}
	return nil
}

// outboundSettingAliasValuesEqual compares a canonical/alias pair after the
// same normalization the config builder applies, so 1080 and "1080" are
// equivalent and may both appear without ambiguity.
func outboundSettingAliasValuesEqual(canonical string, canonicalValue, aliasValue any) bool {
	if canonical == "server_port" {
		canonicalPort, canonicalErr := asPort(canonicalValue)
		aliasPort, aliasErr := asPort(aliasValue)
		return canonicalErr == nil && aliasErr == nil && canonicalPort == aliasPort
	}
	return strings.TrimSpace(fmt.Sprintf("%v", canonicalValue)) ==
		strings.TrimSpace(fmt.Sprintf("%v", aliasValue))
}

func asPort(value any) (int, error) {
	switch v := value.(type) {
	case int:
		if v < 1 || v > 65535 {
			return 0, fmt.Errorf("must be between 1 and 65535")
		}
		return v, nil
	case int32:
		return asPort(int(v))
	case int64:
		return asPort(int(v))
	case float64:
		if v != float64(int(v)) {
			return 0, fmt.Errorf("must be an integer")
		}
		return asPort(int(v))
	case string:
		parsed, err := strconv.Atoi(strings.TrimSpace(v))
		if err != nil {
			return 0, fmt.Errorf("must be an integer")
		}
		return asPort(parsed)
	default:
		return 0, fmt.Errorf("must be an integer")
	}
}

// validateSnellOutboundSettings checks the sing-box v1.14 SnellOutboundOptions
// contract: server/server_port/psk/version are required; version is 4 or 6
// (outbound supports 4 and 6, NOT 5); v4 takes obfs_mode/obfs_host, v6 takes mode.
func validateSnellOutboundSettings(index int, settings map[string]any) error {
	prefix := fmt.Sprintf("custom_outbounds[%d].settings", index)
	for _, field := range []string{"server", "psk"} {
		v, ok := settings[field]
		if !ok || strings.TrimSpace(fmt.Sprintf("%v", v)) == "" {
			return fmt.Errorf("%s.%s is required for snell", prefix, field)
		}
	}
	port, hasServerPort := settings["server_port"]
	if !hasServerPort {
		port, hasServerPort = settings["serverPort"]
	}
	if !hasServerPort {
		return fmt.Errorf("%s.server_port is required for snell", prefix)
	}
	if _, err := asPort(port); err != nil {
		return fmt.Errorf("%s.server_port %w", prefix, err)
	}
	ver, ok := settings["version"]
	if !ok {
		return fmt.Errorf("%s.version is required for snell (4 or 6)", prefix)
	}
	version, err := snellOutboundVersion(ver)
	if err != nil {
		return fmt.Errorf("%s.version %w", prefix, err)
	}
	switch version {
	case 4:
		if _, ok := settings["mode"]; ok {
			return fmt.Errorf("%s.mode is only valid for snell version 6", prefix)
		}
		if v, ok := settings["obfs_mode"]; ok {
			switch strings.ToLower(strings.TrimSpace(fmt.Sprintf("%v", v))) {
			case "", "none", "http", "tls":
			default:
				return fmt.Errorf("%s.obfs_mode %q is invalid (want none, http or tls)", prefix, v)
			}
		}
	case 6:
		for _, k := range []string{"obfs_mode", "obfs_host"} {
			if _, ok := settings[k]; ok {
				return fmt.Errorf("%s.%s is only valid for snell version 4", prefix, k)
			}
		}
		if v, ok := settings["mode"]; ok {
			switch strings.ToLower(strings.TrimSpace(fmt.Sprintf("%v", v))) {
			case "", "default", "unshaped":
			default:
				return fmt.Errorf("%s.mode %q is invalid (want default or unshaped)", prefix, v)
			}
		}
	}
	return nil
}

func snellOutboundVersion(v any) (int, error) {
	var n int
	switch t := v.(type) {
	case int:
		n = t
	case int64:
		n = int(t)
	case float64:
		if t != float64(int(t)) {
			return 0, fmt.Errorf("must be an integer")
		}
		n = int(t)
	case string:
		p, err := strconv.Atoi(strings.TrimSpace(t))
		if err != nil {
			return 0, fmt.Errorf("must be an integer")
		}
		n = p
	default:
		return 0, fmt.Errorf("must be an integer")
	}
	if n != 4 && n != 6 {
		return 0, fmt.Errorf("must be 4 or 6 (sing-box snell outbound supports versions 4 and 6)")
	}
	return n, nil
}
