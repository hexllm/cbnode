# Custom Routes

## Quick Example

```json
{
  "custom_route_rules": [
    {
      "name": "direct-example",
      "match": {"domain_suffixes": ["example.com"]},
      "action": {"type": "direct"}
    },
    {
      "name": "block-ads",
      "match": {"domains": ["ads.example.com"]},
      "action": {"type": "block"}
    },
    {
      "name": "route-warp",
      "match": {"ip_cidrs": ["1.1.1.0/24"], "ports": ["80", "443"]},
      "action": {"type": "route", "target": "warp-out"}
    }
  ]
}
```

## Match Conditions

| Condition | Description | Example |
|-----------|-------------|---------|
| `domains` | Exact domain match | `["api.example.com"]` |
| `domain_suffixes` | Suffix match, `geosite:*`, or remote plain-text domain list `http(s)://` URL | `["example.com", "geosite:netflix", "https://example.com/list.txt"]` |
| `ip_cidrs` | IP CIDR ranges | `["10.0.0.0/8"]` |
| `ports` | Port (single or range) | `["443", "8000-9000"]` |
| `networks` | Protocol | `["tcp"]` or `["udp"]` |
| `source_cidrs` | Source IP CIDR | `["192.168.1.0/24"]` |
| `source_ports` | Source port | `["1024-65535"]` |

## Action Types

| Action | Description |
|--------|-------------|
| `{"type": "direct"}` | Direct connection, bypass proxy |
| `{"type": "block"}` | Block connection |
| `{"type": "route", "target": "tag"}` | Route to specified outbound (by tag) |
| `{"type": "dns", "target": "1.2.3.4"}` | DNS unlock split: resolve via the target UDP DNS (`ip` / `ip:port`) or DoH URL (`https://host[:port][/path]`) and send direct |

## Application Order

1. Non-DNS structured `custom_route_rules` (highest priority)
2. Raw `custom_routes`
3. DNS-unlock `resolve` rules (structured `custom_route_rules` then panel `routes`)
4. Built-in private/SSRF blocklist rules (intercepts private IPs — including `0.0.0.0/8`, `::/128`, RFC1918/ULA — **after** `resolve` and **before** `direct` to prevent DNS-rebinding SSRF)
5. DNS-unlock `direct` egress rules
6. Other panel `routes`

## Kernel Compatibility

The node runs a single sing-box kernel. All match conditions and
direct / block / route / dns actions are supported.

## Best Practices

- **Prefer** `custom_route_rules`: structured, panel-managed
- **Use** `custom_routes` only: when native sing-box features are needed (e.g., load balancing)
