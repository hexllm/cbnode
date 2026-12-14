package model

// ObsoleteOutboundProtocols are removed protocols. They are intentionally not
// part of OutboundSupportMatrix; this explicit list keeps errors and cleanup
// references in one place.
var ObsoleteOutboundProtocols = map[string]struct{}{
	"vless":     {},
	"tuic":      {},
	"hysteria2": {},
}

func OutboundSupportMatrix() map[string]KernelOutboundSupport {
	return map[string]KernelOutboundSupport{
		"singbox": {
			Protocols: []string{
				"vmess",
				"trojan",
				"shadowsocks",
				"socks",
				"http",
				"anytls",
				"snell",
				GroupProtocolFallback,
				GroupProtocolURLTest,
			},
		},
	}
}

type KernelOutboundSupport struct {
	Protocols []string
}
