package model

import (
	"encoding/json"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Outbound group protocols. "fallback" is cbnode's primary/backup group
// (implemented in internal/kernel/singbox); "urltest" is passed through to
// sing-box's built-in urltest outbound.
const (
	GroupProtocolFallback = "fallback"
	GroupProtocolURLTest  = "urltest"
)

// Group defaults and limits. The panel may omit optional fields; the config
// builder then emits these defaults so the values a running kernel sees match
// what validation accepted.
const (
	DefaultFallbackCooldownSeconds = 30
	MaxFallbackCooldownSeconds     = 3600

	DefaultURLTestURL       = "http://cp.cloudflare.com/generate_204"
	DefaultURLTestInterval  = "3m"
	DefaultURLTestTolerance = 50

	MinURLTestInterval  = 10 * time.Second
	MaxURLTestInterval  = 30 * time.Minute
	MinURLTestTolerance = 1
	MaxURLTestTolerance = 65535
)

// IsGroupProtocol reports whether protocol is an outbound group rather than a
// concrete proxy protocol.
func IsGroupProtocol(protocol string) bool {
	switch strings.ToLower(strings.TrimSpace(protocol)) {
	case GroupProtocolFallback, GroupProtocolURLTest:
		return true
	default:
		return false
	}
}

// GroupMemberField returns the settings key that carries a group's member list.
func GroupMemberField(protocol string) string {
	if strings.EqualFold(strings.TrimSpace(protocol), GroupProtocolFallback) {
		return "members"
	}
	return "outbounds"
}

// ParseGroupMemberList parses a group member list from panel settings. Tags are
// trimmed and lower-cased (the kernel config builder lower-cases every outbound
// tag); order is preserved. Errors are phrased for use after a
// "custom_outbounds[i].settings.<field>" prefix.
func ParseGroupMemberList(value any) ([]string, error) {
	var raw []any
	switch v := value.(type) {
	case []string:
		raw = make([]any, len(v))
		for i, item := range v {
			raw[i] = item
		}
	case []any:
		raw = v
	default:
		return nil, fmt.Errorf("must be a list of outbound tags")
	}
	if len(raw) == 0 {
		return nil, fmt.Errorf("must not be empty")
	}
	members := make([]string, 0, len(raw))
	for _, item := range raw {
		tag, ok := item.(string)
		if !ok {
			return nil, fmt.Errorf("must contain only outbound tag strings")
		}
		tag = strings.ToLower(strings.TrimSpace(tag))
		if tag == "" {
			return nil, fmt.Errorf("must not contain blank outbound tags")
		}
		members = append(members, tag)
	}
	return members, nil
}

// ParseFallbackCooldownSeconds parses settings.cooldown_seconds. Missing/zero
// means the default; negative and over-limit values are rejected.
func ParseFallbackCooldownSeconds(value any) (int, error) {
	seconds, err := groupSettingInt(value)
	if err != nil {
		return 0, fmt.Errorf("must be an integer number of seconds")
	}
	if seconds < 0 || seconds > MaxFallbackCooldownSeconds {
		return 0, fmt.Errorf("must be between 0 and %d seconds", MaxFallbackCooldownSeconds)
	}
	if seconds == 0 {
		return DefaultFallbackCooldownSeconds, nil
	}
	return seconds, nil
}

// ParseURLTestInterval parses settings.interval. A JSON number is interpreted
// as seconds; strings accept Go duration syntax ("3m", "180s").
func ParseURLTestInterval(value any) (time.Duration, error) {
	var duration time.Duration
	switch v := value.(type) {
	case string:
		parsed, err := time.ParseDuration(strings.TrimSpace(v))
		if err != nil {
			return 0, fmt.Errorf("must be a duration such as %q", DefaultURLTestInterval)
		}
		duration = parsed
	case int:
		duration = time.Duration(v) * time.Second
	case int32:
		duration = time.Duration(v) * time.Second
	case int64:
		duration = time.Duration(v) * time.Second
	case float64:
		if v != float64(int64(v)) {
			return 0, fmt.Errorf("must be a whole number of seconds")
		}
		duration = time.Duration(int64(v)) * time.Second
	case json.Number:
		seconds, err := v.Int64()
		if err != nil {
			return 0, fmt.Errorf("must be a duration such as %q", DefaultURLTestInterval)
		}
		duration = time.Duration(seconds) * time.Second
	default:
		return 0, fmt.Errorf("must be a duration such as %q", DefaultURLTestInterval)
	}
	if duration < MinURLTestInterval || duration > MaxURLTestInterval {
		return 0, fmt.Errorf("must be between %s and %s", MinURLTestInterval, MaxURLTestInterval)
	}
	return duration, nil
}

// ParseURLTestTolerance parses settings.tolerance (delay difference in ms).
func ParseURLTestTolerance(value any) (int, error) {
	tolerance, err := groupSettingInt(value)
	if err != nil {
		return 0, fmt.Errorf("must be an integer")
	}
	if tolerance < MinURLTestTolerance || tolerance > MaxURLTestTolerance {
		return 0, fmt.Errorf("must be between %d and %d", MinURLTestTolerance, MaxURLTestTolerance)
	}
	return tolerance, nil
}

func groupSettingInt(value any) (int, error) {
	switch v := value.(type) {
	case int:
		return v, nil
	case int32:
		return int(v), nil
	case int64:
		return int(v), nil
	case float64:
		if v != float64(int64(v)) {
			return 0, fmt.Errorf("not an integer")
		}
		return int(v), nil
	case json.Number:
		n, err := v.Int64()
		if err != nil {
			return 0, err
		}
		return int(n), nil
	case string:
		n, err := strconv.Atoi(strings.TrimSpace(v))
		if err != nil {
			return 0, err
		}
		return n, nil
	default:
		return 0, fmt.Errorf("not an integer")
	}
}

// validateOutboundGroups validates fallback/urltest group outbounds. It must run
// after the tag/duplicates pass so availableTags already contains every
// outbound tag declared by the node (panel + local static/config outbounds).
func validateOutboundGroups(outbounds []OutboundConfig, availableTags map[string]struct{}) error {
	groupMembers := make(map[string][]string, len(outbounds))

	for i, outbound := range outbounds {
		protocol := strings.ToLower(strings.TrimSpace(outbound.Protocol))
		if !IsGroupProtocol(protocol) {
			continue
		}
		tag := strings.ToLower(strings.TrimSpace(outbound.Tag))
		if strings.TrimSpace(outbound.ProxyTag) != "" {
			return fmt.Errorf("custom_outbounds[%d].proxy_tag is not supported for %s groups", i, protocol)
		}
		settings := outbound.Settings
		field := GroupMemberField(protocol)
		switch protocol {
		case GroupProtocolFallback:
			if err := rejectUnknownGroupSettings(i, settings, "members", "cooldown_seconds"); err != nil {
				return err
			}
		case GroupProtocolURLTest:
			if err := rejectUnknownGroupSettings(i, settings, "outbounds", "url", "interval", "tolerance"); err != nil {
				return err
			}
		}

		rawMembers, ok := settings[field]
		if !ok {
			return fmt.Errorf("custom_outbounds[%d].settings.%s is required for %s groups", i, field, protocol)
		}
		members, err := ParseGroupMemberList(rawMembers)
		if err != nil {
			return fmt.Errorf("custom_outbounds[%d].settings.%s %w", i, field, err)
		}
		if err := validateGroupMembers(i, field, tag, members, availableTags); err != nil {
			return err
		}
		groupMembers[tag] = members

		if protocol == GroupProtocolURLTest {
			if value, ok := settings["url"]; ok {
				if err := validateURLTestURL(i, value); err != nil {
					return err
				}
			}
			if value, ok := settings["interval"]; ok {
				if _, err := ParseURLTestInterval(value); err != nil {
					return fmt.Errorf("custom_outbounds[%d].settings.interval %w", i, err)
				}
			}
			if value, ok := settings["tolerance"]; ok {
				if _, err := ParseURLTestTolerance(value); err != nil {
					return fmt.Errorf("custom_outbounds[%d].settings.tolerance %w", i, err)
				}
			}
		}
		if protocol == GroupProtocolFallback {
			if value, ok := settings["cooldown_seconds"]; ok {
				if _, err := ParseFallbackCooldownSeconds(value); err != nil {
					return fmt.Errorf("custom_outbounds[%d].settings.cooldown_seconds %w", i, err)
				}
			}
		}
	}

	return validateGroupCycles(groupMembers)
}

func rejectUnknownGroupSettings(index int, settings map[string]any, allowed ...string) error {
	allowedKeys := make(map[string]struct{}, len(allowed))
	for _, key := range allowed {
		allowedKeys[key] = struct{}{}
	}
	for key := range settings {
		if _, ok := allowedKeys[key]; ok {
			continue
		}
		return fmt.Errorf("custom_outbounds[%d].settings.%s is not supported for outbound groups", index, key)
	}
	return nil
}

func validateGroupMembers(index int, field, selfTag string, members []string, availableTags map[string]struct{}) error {
	seen := make(map[string]struct{}, len(members))
	for _, member := range members {
		if member == selfTag {
			return fmt.Errorf("custom_outbounds[%d].settings.%s must not reference the group itself %q", index, field, member)
		}
		if _, duplicate := seen[member]; duplicate {
			return fmt.Errorf("custom_outbounds[%d].settings.%s contains duplicate outbound %q", index, field, member)
		}
		seen[member] = struct{}{}
		if _, exists := availableTags[member]; !exists {
			return fmt.Errorf("custom_outbounds[%d].settings.%s references unknown outbound %q", index, field, member)
		}
	}
	return nil
}

func validateURLTestURL(index int, value any) error {
	text, ok := value.(string)
	if !ok {
		return fmt.Errorf("custom_outbounds[%d].settings.url must be a string", index)
	}
	text = strings.TrimSpace(text)
	if text == "" {
		return nil
	}
	parsed, err := url.Parse(text)
	if err != nil || parsed.Host == "" {
		return fmt.Errorf("custom_outbounds[%d].settings.url %q is not a valid URL", index, text)
	}
	switch strings.ToLower(parsed.Scheme) {
	case "http", "https":
		return nil
	default:
		return fmt.Errorf("custom_outbounds[%d].settings.url must use http or https, got %q", index, parsed.Scheme)
	}
}

// validateGroupCycles rejects group membership cycles (A -> B -> A). Leaves
// (concrete outbounds, direct/block) are not part of the graph.
func validateGroupCycles(groupMembers map[string][]string) error {
	const (
		gray  = 1
		black = 2
	)
	state := make(map[string]int, len(groupMembers))
	var visit func(tag string) error
	visit = func(tag string) error {
		switch state[tag] {
		case gray:
			return fmt.Errorf("custom_outbounds group cycle detected at %q", tag)
		case black:
			return nil
		}
		state[tag] = gray
		for _, member := range groupMembers[tag] {
			if _, isGroup := groupMembers[member]; !isGroup {
				continue
			}
			if err := visit(member); err != nil {
				return err
			}
		}
		state[tag] = black
		return nil
	}
	for tag := range groupMembers {
		if err := visit(tag); err != nil {
			return err
		}
	}
	return nil
}
