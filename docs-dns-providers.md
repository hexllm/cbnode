# DNS Providers

Used by `cert_config.cert_mode: "dns"` for ACME DNS-01.

cbnode ships only the **Cloudflare** provider. The registry framework
(`internal/cert/dnsproviders/registry.go` + `helpers.go`) is kept generic: to
re-add another provider later, drop a new file into that package and call
`Register(&Provider{...})` from `init()` — no other code changes are needed.

```yaml
cert_config:
  cert_mode: "dns"
  dns_provider: "cloudflare"
  dns_env:
    CLOUDFLARE_DNS_API_TOKEN: "xxx"
```

| provider | aliases | env |
|---|---|---|
| cloudflare | cf | `CLOUDFLARE_DNS_API_TOKEN`, `CF_API_TOKEN`, `CLOUDFLARE_API_TOKEN` |

The Cloudflare token needs `Zone:DNS:Edit` permission for the target zone.