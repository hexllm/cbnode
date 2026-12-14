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

## Node Default Outbound

`default_outbound` on the node config selects the tag used for `route.final`.
An empty value keeps the historical `direct` final. If the tag is not present
in the final outbound list (panel `custom_outbounds`, `kernel.custom_outbound`
or `custom_config` outbounds), cbnode logs a warning and falls back to `direct`
instead of failing to start the kernel.

```json
{
  "default_outbound": "cb-group-12",
  "custom_outbounds": [
    {"tag": "cb-exit-1", "protocol": "socks", "settings": {"server": "1.2.3.4", "server_port": 1080}},
    {"tag": "cb-group-12", "protocol": "fallback", "settings": {"members": ["cb-exit-1"], "cooldown_seconds": 30}}
  ]
}
```

## Supported Protocols

The node runs a single sing-box kernel. Supported outbound protocols:

| Protocol | Sing-box |
|----------|----------|
| vmess | ✅ |
| trojan | ✅ |
| shadowsocks | ✅ |
| socks | ✅ |
| http | ✅ |
| wireguard | ❌ removed in sing-box 1.14 (use `custom_config` endpoints) |
| vless / tuic / hysteria2 | ❌ obsolete; rejected and cleaned from panel data |
| anytls | ✅ |
| snell | ✅ |
| fallback | ✅ cbnode primary/backup group (see below) |
| urltest | ✅ passed through to sing-box urltest |

## Outbound Groups

Two group protocols are accepted in `custom_outbounds`. Group members must be
non-empty, unique, must not reference the group itself, must exist in the final
outbound list, and groups may not form membership cycles (`A -> B -> A`).

### fallback

Tries members in order. A member that fails is marked down for
`cooldown_seconds` (default 30) and skipped until the cooldown expires. If every
member is down, all are retried in order so the group can recover. TCP and UDP
are both supported. This group is implemented by cbnode (not sing-box).

```json
{
  "tag": "cb-group-12",
  "protocol": "fallback",
  "settings": {
    "members": ["cb-exit-1", "cb-exit-2"],
    "cooldown_seconds": 30
  }
}
```

### urltest

Passed through unchanged to sing-box's built-in `urltest` outbound. The URL must
be `http` or `https`; `interval` defaults to `3m` (allowed range 10s–30m) and
`tolerance` defaults to `50` ms (allowed range 1–65535).

```json
{
  "tag": "cb-group-13",
  "protocol": "urltest",
  "settings": {
    "outbounds": ["cb-exit-3", "cb-exit-4"],
    "url": "http://cp.cloudflare.com/generate_204",
    "interval": "3m",
    "tolerance": 50
  }
}
```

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
