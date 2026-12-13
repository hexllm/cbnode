package model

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
