package kernel

import (
	"strings"

	"github.com/hexllm/cbnode/internal/model"
)

// NeedsGeoIP returns true when any panel route rule contains a "geoip:" match entry.
func NeedsGeoIP(routes []model.RouteRule) bool {
	for _, r := range routes {
		for _, m := range r.Match {
			if strings.HasPrefix(strings.ToLower(strings.TrimSpace(m)), "geoip:") {
				return true
			}
		}
	}
	return false
}

// NeedsGeoSite returns true when any panel route rule contains a "geosite:" match entry.
func NeedsGeoSite(routes []model.RouteRule) bool {
	for _, r := range routes {
		for _, m := range r.Match {
			if strings.HasPrefix(strings.ToLower(strings.TrimSpace(m)), "geosite:") {
				return true
			}
		}
	}
	return false
}
