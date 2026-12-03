package model

import (
	"fmt"
	"net"
	"strconv"
	"strings"
)

// ParseRealityDest parses a Reality handshake destination. It accepts a bare
// host/IP (using fallbackPort), host:port, bracketed IPv6 with or without a
// port, and bare IPv6. Invalid host/port combinations return an error instead
// of silently falling back to the default port.
func ParseRealityDest(dest string, fallbackPort int) (host string, port int, err error) {
	if dest == "" {
		return "", 0, nil
	}
	if host, portText, splitErr := net.SplitHostPort(dest); splitErr == nil {
		if strings.TrimSpace(host) == "" {
			return "", 0, fmt.Errorf("invalid reality dest %q: host is empty", dest)
		}
		parsed, parseErr := strconv.Atoi(portText)
		if parseErr != nil || parsed < 1 || parsed > 65535 {
			return "", 0, fmt.Errorf("invalid reality dest %q: port %q must be between 1 and 65535", dest, portText)
		}
		return host, parsed, nil
	}

	if strings.HasPrefix(dest, "[") && strings.HasSuffix(dest, "]") {
		host = dest[1 : len(dest)-1]
		if net.ParseIP(host) == nil {
			return "", 0, fmt.Errorf("invalid reality dest %q: bracketed host is not a valid IP address", dest)
		}
		if err := validateRealityFallbackPort(dest, fallbackPort); err != nil {
			return "", 0, err
		}
		return host, fallbackPort, nil
	}

	if net.ParseIP(dest) != nil {
		if err := validateRealityFallbackPort(dest, fallbackPort); err != nil {
			return "", 0, err
		}
		return dest, fallbackPort, nil
	}

	if !strings.Contains(dest, ":") {
		if err := validateRealityFallbackPort(dest, fallbackPort); err != nil {
			return "", 0, err
		}
		return dest, fallbackPort, nil
	}

	return "", 0, fmt.Errorf("invalid reality dest %q: expected host, host:port, or IPv6 address", dest)
}

// validateRealityFallbackPort checks the port used only when dest has no
// explicit port; an explicit host:port must not be rejected because the
// fallback server_port is out of range.
func validateRealityFallbackPort(dest string, fallbackPort int) error {
	if fallbackPort < 1 || fallbackPort > 65535 {
		return fmt.Errorf("invalid reality dest %q: fallback port %d must be between 1 and 65535", dest, fallbackPort)
	}
	return nil
}
