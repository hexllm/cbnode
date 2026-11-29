package model

import (
	"fmt"
	"net/netip"
	"strings"

	"github.com/hexllm/cbnode/internal/config"
)

func ValidateNodeSpec(n *NodeSpec, kcfg config.KernelConfig) error {
	if n == nil {
		return nil
	}

	// Single-kernel node: validation always uses the sing-box support matrix.
	// Legacy kernel hints (kcfg.Type / n.KernelType, e.g. "xray") are ignored.
	const kernelType = "singbox"

	if err := validateSnellSpec(n); err != nil {
		return err
	}
	if err := validateShadowsocksSpec(n); err != nil {
		return err
	}
	// Reject an invalid listen_ip instead of silently falling back to "::" in
	// the kernel config: a typo should surface as a validation error.
	if ip := strings.TrimSpace(n.ListenIP); ip != "" && ip != "0.0.0.0" {
		if _, err := netip.ParseAddr(ip); err != nil {
			return fmt.Errorf("listen_ip %q is not a valid IP address", n.ListenIP)
		}
	}

	additionalOutboundSources, err := collectAdditionalOutboundTagSources(kcfg.CustomConfig, kcfg.CustomOutbound)
	if err != nil {
		return fmt.Errorf("collect additional outbound tags: %w", err)
	}
	if err := validateOutboundTagCollisions(n.CustomOutbounds, additionalOutboundSources); err != nil {
		return fmt.Errorf("validate outbound tags: %w", err)
	}
	additionalTags := additionalTagNames(additionalOutboundSources)
	availableTags := buildAvailableOutboundTags(n.CustomOutbounds, additionalTags)
	if err := ValidateCustomOutboundsForKernel(n.CustomOutbounds, kernelType, additionalTags); err != nil {
		return fmt.Errorf("validate custom outbounds: %w", err)
	}
	if err := ValidateCustomRouteRules(n.CustomRouteRules, kernelType, availableTags); err != nil {
		return fmt.Errorf("validate custom route rules: %w", err)
	}
	if err := validateTransportKernel(n.Network); err != nil {
		return err
	}
	return nil
}

// singboxUnsupportedTransports lists transport types that sing-box does not
// support. The node is sing-box-only, so these are rejected outright.
var singboxUnsupportedTransports = map[string]bool{
	"xhttp":     true,
	"splithttp": true,
}

func validateTransportKernel(network string) error {
	net := strings.ToLower(strings.TrimSpace(network))
	if singboxUnsupportedTransports[net] {
		return fmt.Errorf("transport %q is not supported by the sing-box kernel", net)
	}
	return nil
}

// validateSnellSpec checks the Snell v6 contract fields: version is fixed at 6
// (0 = unset, treated as 6) and mode must be one of the three v6 modes.
func validateSnellSpec(n *NodeSpec) error {
	if !strings.EqualFold(strings.TrimSpace(n.Protocol), "snell") {
		return nil
	}
	if n.Version != 0 && n.Version != 6 {
		return fmt.Errorf("snell: unsupported version %d (only version 6 is supported)", n.Version)
	}
	// unsafe-raw is only valid for a single-user inbound: its plaintext first
	// record cannot be trial-decrypted per PSK, so the multi-PSK inbound
	// (NewSnellMultiInbound) rejects unsafe-raw with more than one user to
	// avoid attributing every connection to the first user.
	switch strings.ToLower(strings.TrimSpace(n.SnellMode)) {
	case "", "default", "unshaped", "unsafe-raw":
		return nil
	default:
		return fmt.Errorf("snell: unknown mode %q (want default, unshaped or unsafe-raw)", n.SnellMode)
	}
}

// validateShadowsocksSpec rejects SS2022 ciphers that sing-box v1.14.4 cannot
// serve in a multi-user inbound. chacha20-poly1305 is only available for
// single-user upstream services, so accepting it would break every panel user.
func validateShadowsocksSpec(n *NodeSpec) error {
	if !strings.EqualFold(strings.TrimSpace(n.Protocol), "shadowsocks") {
		return nil
	}
	if strings.EqualFold(strings.TrimSpace(n.Cipher), "2022-blake3-chacha20-poly1305") {
		return fmt.Errorf("shadowsocks: cipher %q is not supported by sing-box v1.14.4 multi-user inbounds (use 2022-blake3-aes-128-gcm or 2022-blake3-aes-256-gcm)", n.Cipher)
	}
	return nil
}

func buildAvailableOutboundTags(structured []OutboundConfig, rawTags []string) map[string]struct{} {
	available := map[string]struct{}{
		"direct": {},
		"block":  {},
	}
	for _, outbound := range structured {
		tag := strings.ToLower(strings.TrimSpace(outbound.Tag))
		if tag != "" {
			available[tag] = struct{}{}
		}
	}
	for _, tag := range rawTags {
		tag = strings.ToLower(strings.TrimSpace(tag))
		if tag != "" {
			available[tag] = struct{}{}
		}
	}
	return available
}
