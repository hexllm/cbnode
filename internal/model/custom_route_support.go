package model

func RouteSupportMatrix() map[string]KernelRouteSupport {
	return map[string]KernelRouteSupport{
		"singbox": {
			Matchers: []string{
				"domains",
				"domain_suffixes",
				"ip_cidrs",
				"ports",
				"networks",
				"source_cidrs",
				"source_ports",
			},
			Actions: []string{"block", "direct", "route", "dns"},
		},
	}
}

type KernelRouteSupport struct {
	Matchers []string
	Actions  []string
}
