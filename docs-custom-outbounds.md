# Custom Outbounds

## Quick Example

```json
{
  "custom_outbounds": [
    {
      "tag": "exit",
      "protocol": "socks",
      "settings": {"server": "162.159.195.1", "server_port": 1080}
    },
    {
      "tag": "us-proxy",
      "protocol": "socks",
      "settings": {"server": "1.2.3.4", "server_port": 1080},
      "proxy_tag": "exit"
    }
  ]
}
```

## Supported Protocols

The node runs a single sing-box kernel. Supported outbound protocols:

| Protocol | Sing-box |
|----------|----------|
| vmess | ✅ |
| vless | ✅ |
| trojan | ✅ |
| shadowsocks | ✅ |
| socks | ✅ |
| http | ✅ |
| wireguard | ❌ removed in sing-box 1.14 (use `custom_config` endpoints) |
| tuic | ✅ |
| hysteria2 | ✅ |
| anytls | ✅ |
| snell | ✅ |
| naive | ✅ |

## Core Fields

| Field | Required | Description |
|-------|----------|-------------|
| `tag` | ✅ | Outbound tag, referenced in routes |
| `protocol` | ✅ | Protocol type |
| `settings` | ✅ | Protocol-specific configuration |
| `proxy_tag` | ❌ | Chain to another outbound tag (mapped to sing-box `detour`) |

## Best Practices

- **Prefer** `custom_outbounds`: structured, panel-managed
- **Use** `kernel.custom_outbound` only: when native sing-box fields are needed
