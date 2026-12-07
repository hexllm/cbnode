package model

func OutboundSupportMatrix() map[string]KernelOutboundSupport {
	return map[string]KernelOutboundSupport{
		"singbox": {
			Protocols: []string{
				"vmess",
				"vless",
				"trojan",
				"shadowsocks",
				"socks",
				"http",
				"tuic",
				"hysteria2",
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
