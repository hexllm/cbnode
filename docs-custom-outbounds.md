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

## Core Fields

| Field | Required | Description |
|-------|----------|-------------|
| `tag` | ✅ | Outbound tag, referenced in routes. Trimmed; compared case-insensitively. `direct` and `block` are reserved for the built-in outbounds and cannot be overridden. |
| `protocol` | ✅ | Protocol type (normalized to lowercase) |
| `settings` | ✅ | Protocol-specific configuration. `tag`, `type`, `protocol`, `proxy_tag`, `proxyTag` and `detour` are reserved keys. |
| `proxy_tag` | ❌ | Chain to another outbound tag (mapped to sing-box `detour`). Use this instead of a raw `detour` setting so tag existence and cycles are validated. |

## Best Practices

- **Prefer** `custom_outbounds`: structured, panel-managed
- **Use** `kernel.custom_outbound` only: when native sing-box fields are needed
