package kernel

import (
	"strings"

	"github.com/hexllm/cbnode/internal/model"
)

func NeedsGeoIPRules(rules []model.CustomRouteRule) bool {
	for _, r := range rules {
		for _, v := range r.Match.IPCIDRs {
			if strings.HasPrefix(strings.ToLower(strings.TrimSpace(v)), "geoip:") {
				return true
			}
		}
	}
	return false
}

func NeedsGeoSiteRules(rules []model.CustomRouteRule) bool {
	for _, r := range rules {
		for _, v := range r.Match.Domains {
			if strings.HasPrefix(strings.ToLower(strings.TrimSpace(v)), "geosite:") {
				return true
			}
		}
		for _, v := range r.Match.DomainSuffixes {
			if strings.HasPrefix(strings.ToLower(strings.TrimSpace(v)), "geosite:") {
				return true
			}
		}
	}
	return false
}
