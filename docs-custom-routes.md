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
| `domain_suffixes` | Suffix match, `geosite:*`, or remote plain-text domain list `https://` URL (HTTPS only) | `["example.com", "geosite:netflix", "https://example.com/list.txt"]` |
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

## Raw `custom_routes` (native rules)

Raw `custom_routes` entries are native sing-box route rules (JSON). Panel save
accepts these actions and action-specific fields (anything else is rejected
with 422); the same rules are re-validated against the embedded kernel when
cbnode builds its config:

| action | panel-accepted action fields |
|--------|------------------------------|
| `route` (or omitted) | `outbound` (required), `override_address`, `override_port`, `udp_connect`, `udp_timeout`, `udp_disable_domain_unmapping` |
| `route-options` | `override_address`, `override_port`, `udp_connect`, `udp_timeout`, `udp_disable_domain_unmapping` — at least one non-zero option, no `outbound` |
| `reject` | `method` (`default` / `drop` / `reply`), `no_drop` (not with `method: drop`) |
| `sniff` | `sniffer` (list from `tls`, `http`, `quic`, `dns`, `stun`, `bittorrent`, `dtls`, `ssh`, `rdp`, `ntp`), `timeout` |
| `resolve` | `server`, `timeout`, `strategy` (`as_is` / `prefer_ipv4` / `prefer_ipv6` / `ipv4_only` / `ipv6_only`), `disable_cache`, `rewrite_ttl`, `client_subnet` |
| `hijack-dns` | none |

- `action: "direct"` is not a native sing-box action — use `"outbound": "direct"`.
- `resolve.server` may only be `dns-default` (or omitted to use the default
  resolver). Generated DNS-unlock servers (`dns-unlock-*`) are internal and
  cannot be referenced by raw rules.
- Outbound references (`outbound`) must exist in the final node outbounds
  (`direct`, `block`, `custom_outbounds`, and exit-group tags `cb-group-*` /
  `cb-exit-*` for groups the node references).
- cbnode is fail-safe on legacy data: an invalid raw rule (unknown action
  field, bad option value, unknown outbound or DNS server reference) is skipped
  with a warning when the config is built, so one stale rule cannot stop the
  kernel from starting. Structured `route` targets and panel route targets are
  validated against the available outbounds on the panel and again when the
  node payload is accepted.
- The panel does not expose the remaining sing-box fields (`tls_*`,
  `network_strategy`, `fallback_delay`, `disable_optimistic_cache`).

## Match Semantics

All non-empty match fields combine with **AND**; multiple values inside one
field are OR alternatives. Different destination fields (`domains`,
`domain_suffixes`, `ip_cidrs`, including their `geosite:`/`geoip:`/remote-list
branches) are compiled as a sing-box `logical` AND rule, because sing-box
treats destination fields in one flat rule as OR.

For `direct` actions the guard resolves using the non-IP conditions first,
then blocks private/reserved answers and applies the full AND (including
`ip_cidrs`) to the resolved addresses. For `block`/`route` actions `ip_cidrs`
only matches IP destinations or addresses already resolved by an earlier rule;
use a `dns` unlock action when resolution must happen before matching.

## Application Order

1. Non-DNS structured `custom_route_rules` (highest priority)
2. Raw `custom_routes` — the escape hatch, below structured rules
3. Built-in private/SSRF blocklist rules, emitted as front blocks. They cover
   IPv4 `0.0.0.0/8`, RFC1918, CGNAT, loopback, link-local, documentation
   (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`), benchmarking,
   multicast (`224.0.0.0/4`) and reserved (`240.0.0.0/4`) ranges, plus IPv6
   `::/128`, `::1/128`, IPv4-mapped, NAT64 (`64:ff9b::/96`), 6to4
   (`2002::/16`), ULA, site-local (`fec0::/10`), link-local and multicast
   (`ff00::/8`)
4. Structured custom DNS-unlock rules (`custom_route_rules` with action `dns`), each expanded as `resolve` + SSRF block for the resolved answer + `direct`
5. Panel `routes` (including panel action `dns` unlock rules, which expand inline to the same `resolve` + SSRF block + `direct` sequence)

In other words, structured and raw custom routes are evaluated **before** the
global SSRF block, while panel unlock and panel routes are evaluated **after**
it. The SSRF block runs again immediately after every DNS `resolve`, so a
malicious or hijacked unlock DNS answer cannot route a private address (DNS
rebinding). Every rule that egresses to `direct` — structured, panel, and native
raw `custom_routes` alike (including IP-only, logical, and destination-less
rules) — is compiled as `resolve` → private-IP `block` (IPv4 + IPv6) → the
original direct rule, and when `final` falls back to `direct` a trailing
`resolve` → private-IP `block` guard is appended; this prevents domain targets
from bypassing the private-IP blocklist. Node-local `custom_config` has been
removed, so this compilation covers all route configuration.

## Kernel Compatibility

The node embeds sing-box v1.14.11. Structured match conditions and
direct / block / route / dns actions are supported. Raw native rules follow the
validated action matrix above; rules that fail the embedded kernel's parser or
reference a missing outbound/DNS server are skipped with a warning instead of
aborting kernel startup.

## Best Practices

- **Prefer** `custom_route_rules`: structured, panel-managed
- **Use** `custom_routes` only: when native sing-box features are needed (e.g., load balancing)
