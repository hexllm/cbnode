# cbnode

Node backend for [CloudBox](https://github.com/hexllm/cloudbox).
**Single kernel: [sing-box](https://github.com/SagerNet/sing-box) v1.14.4 embedded as a Go library** —
no external kernel binary, no kernel switching. Legacy `kernel.type` values in old
config files (including `xray`) are tolerated and ignored; the runtime kernel is
always `singbox`.

> **Disclaimer**: This project is for educational and learning purposes only.

## Features

- **Inbound protocols**: Shadowsocks (incl. SS2022 `2022-blake3-aes-128-gcm` /
  `2022-blake3-aes-256-gcm`), Trojan,
  AnyTLS, **Snell v6 multi-user**
- **Snell v6 multi-user**: one port, every panel user gets their own PSK (the user
  UUID) via cbnode's `cb-snell-multi` inbound; supported modes are `default` and
  `unshaped` only.
- **Sync**: WebSocket push with REST polling for configuration and users while
  disconnected. The shared machine WebSocket authenticates with `machine_id` and
  the machine token; it accepts a session only after the first application
  message is `auth.success`. Node events and device reports retain their
  `node_id` in the message payload; machine and node status continue through
  their existing panel reporting paths. While connected, an independent
  one-minute REST poll reconciles users. Accepted node configuration can update
  the fallback polling interval (`base_config.pull_interval`) and traffic
  reporting interval (`base_config.push_interval`). The WebSocket setup budget
  covers both the HTTP upgrade and the first application reply.
- **User controls**: speed limit, device limit, alive-IP tracking, hot update.
  Device snapshots are usable within their WebSocket session for up to 60
  seconds from local receipt of the complete message. They survive kernel
  rebuilds and are cleared on node exit after current and retired listeners close.
- **DNS unlock split** (`action = dns`) and **remote plain-text domain lists** with
  hot reload (see below)
- **Custom outbounds**: panel-managed chain proxies — `shadowsocks` / `trojan` /
  `anytls` / `snell` verified against sing-box options, plus vmess, socks,
  http; node-level `default_outbound` (`route.final`) and
  `fallback` / `urltest` outbound groups
- **Remote operations**: unified `agent.op` whitelist (`sysinfo` / `logs` /
  `probe` / `route_test` / `unlock_test` / `test_exit` / `tcp_tune` /
  `sys_upgrade` / `upgrade` / `reboot` / `uninstall`) over the machine WS
  connection, with SHA256-verified self-upgrade on bare metal
- **Deployment**: one process = one panel machine (Machine mode); nodes bound to
  the machine are discovered dynamically and managed automatically.
  Startup, periodic refresh, and `sync.nodes` share the same REST inventory
  request path, coalescing refresh hints and discarding responses superseded by
  newer hints. Accepted inventories, including empty ones, can update machine
  discovery (`base_config.pull_interval`) and host status reporting
  (`base_config.push_interval`). Both default to 60 seconds at startup. An
  omitted or `null` field keeps its current interval. Explicit values below
  30 seconds for pull or 10 seconds for push fall back to 60 seconds. Values
  above 86400 seconds are capped at 86400 seconds. Machine intervals are
  independent of logical node intervals.
- **ACME certificates** via certmagic: HTTP-01 and DNS-01 (Cloudflare)

## Install

cbnode deploys as a native `systemd` binary — **there is no Docker image**. The
installer downloads `cbnode`, **verifies it against the release `checksums.txt`
(SHA256)**, writes the config and installs `cbnode.service`. Re-running it is
idempotent and preserves `/etc/cbnode/certs/`.

Development one-liner (uses the moving `dev` branch):

```bash
curl -fsSL https://raw.githubusercontent.com/hexllm/cbnode/dev/install.sh | \
  bash -s -- --panel https://panel.example.com \
    --machine-id 1 --token MACHINE_TOKEN --yes
```

For production, use the fixed release tag described in
[docs/production.md](docs/production.md); do not deploy the moving `dev`
branch. Installer actions: `install` (default) and `uninstall`.

| Flag | Meaning |
|------|---------|
| `--panel`, `-a` | panel URL |
| `--machine-id` | machine ID (positive integer) |
| `--token`, `-t` | machine token (stored in `credentials.env` as `MACHINE_TOKEN`) |
| `--version` | release version or `latest` (default) |
| `--gh-token` | optional GitHub token (rate-limit headroom; repo is public) |
| `--health-port` | local health port (default `65530`, `0` disables) |
| `--gomemlimit` / `--gogc` | Go runtime memory tuning (e.g. `256MiB` / `50`) |
| `--binary` | use a local `cbnode` binary instead of downloading |
| `--purge` | with `uninstall`: also delete `/etc/cbnode` |
| `--yes`, `-y` | non-interactive confirmation for `uninstall` |

The installer places `cbnode` in `/usr/local/bin`, writes
`/etc/cbnode/config.yml` + `/etc/cbnode/credentials.env`, and installs
`cbnode.service` with `Restart=always`, `RestartSec=3` (start rate limiting is
disabled so a node that keeps failing on startup retries forever instead of
stopping at `start-limit-hit`), `LimitNOFILE=1048576`,
`After=network-online.target` (which is what makes the remote `upgrade` /
`reboot` operations work). The local `http://127.0.0.1:65530/healthz` endpoint is
a **liveness** probe only (the process is up and serving); it is not a deep
readiness or kernel-health check.

### Emergency re-run / rollback

If the host is unreachable or a release must be rolled back, re-run the
installer with only a version. When `/etc/cbnode/config.yml` already exists and
`--panel` / `--machine-id` / `--token` are omitted, the installer keeps the
existing config and credentials and only replaces the binary and restarts the
service:

```bash
bash install.sh --version v1.2.3
```

### Uninstall

```bash
bash install.sh uninstall          # keep /etc/cbnode
bash install.sh uninstall --purge --yes
```

### Environment variables (optional)

The binary still reads these at startup (camelCase and UPPER_CASE variants are
equivalent), e.g. via `credentials.env` / the systemd `EnvironmentFile`:

| Env | Effect |
|-----|--------|
| `apiHost` / `API_HOST` | panel URL |
| `machineID` / `MACHINE_ID` | machine ID (positive integer) |
| `machineToken` / `MACHINE_TOKEN` | machine token |
| `domain` / `DOMAIN` | TLS domain (enables `auto_tls`) |
| `certFile` / `CERT_FILE` | TLS certificate path |
| `keyFile` / `KEY_FILE` | TLS key path |
| `logLevel` / `LOG_LEVEL` | log level |

There is no kernel selection env var — the node is sing-box-only.

## Configuration

`cbnode -c /path/to/config.yml` (default `config.yml`); `cbnode -v` prints the
version. The config is flat and single-machine: every process manages exactly
one panel machine and discovers all nodes bound to it.

```yaml
panel:
  url: "https://panel.example.com"
machine:
  machine_id: 1
  token_env: MACHINE_TOKEN   # read the token from an env var
  # token: "literal-machine-token-here"   # literal value, not an env var name
kernel:
  type: singbox             # legacy, ignored (always sing-box)
  config_dir: /etc/cbnode
  log_level: warn
log:
  level: info
  output: stdout
health_port: 65530
runtime:
  gomemlimit: 256MiB
  gogc: 50
```

Useful keys:

- `machine.machine_id` — required, positive integer.
- `machine.token` / `machine.token_env` — required machine token.
  `token` is the **literal secret value**; `token_env` names an environment
  variable that holds it (the installer writes `MACHINE_TOKEN` into
  `credentials.env`). The environment variable `MACHINE_TOKEN` is also accepted.
- `kernel.config_dir` — working directory for generated state; defaults to the
  config file's directory. Each discovered node gets its own
  `<config_dir>/node-<id>` subdirectory.
- `kernel.custom_config` — path to a sing-box-native JSON/YAML file merged into
  the generated config with a narrow, explicit policy: `experimental` is
  **replaced** by the custom value, a custom `dns` section is kept and the
  generated DNS-unlock servers/rules are **merged into it** when unlock routes
  exist; `outbounds` and `endpoints` are **appended**; `route.rule_set` is
  **appended** and `route.rules` is **prepended** (custom rules match before
  panel rules), while other `route` keys override the generated ones. Other
  top-level sections (for example `inbounds` and `log`) are **not** merged.
- `kernel.custom_outbound` / `kernel.custom_route` — raw sing-box-native
  outbound / route rule entries.
- `cert.cert_mode` — `http` | `dns` | `self` | `file` | `content` | `none`;
  certificates are stored under `<config_dir>/certs`.
- `health_port` — local `/healthz` endpoint (`0` = disabled).
- `runtime.gomemlimit` / `runtime.gogc` — Go runtime memory tuning.

## DNS unlock split & remote domain lists

A route with `action = "dns"` resolves the matched domains through a dedicated
unlock DNS server and then egresses **direct** (split horizon for streaming
unlock). The unlock address may be a plain UDP IP (optionally with port) or a
DoH URL (`https://host[:port][/path]`):

Panel route (`routes`):

```json
{"id": 1, "match": ["netflix.com", "*.netflix.com"], "action": "dns", "action_value": "1.2.3.4"}
{"id": 2, "match": ["disneyplus.com"], "action": "dns", "action_value": "https://dns.example.com/dns-query"}
```

Structured custom route (`custom_route_rules`):

```json
{
  "name": "unlock",
  "match": {"domain_suffixes": ["netflix.com"]},
  "action": {"type": "dns", "target": "5.6.7.8:5353"}
}
```

- Accepted targets: `1.2.3.4`, `1.2.3.4:5353`, `2001:db8::1`, `[2001:db8::1]:53`,
  or DoH `https://host[:port][/path]` (defaults to port `443` and path
  `/dns-query`; domain-based DoH servers automatically attach
  `"domain_resolver": "dns-default"` to avoid resolution loops).
  Invalid/empty values are skipped with a warning — the node keeps running.
- Match entries may also be `geoip:<code>` / `geosite:<code>` (downloaded as
  remote `.srs` rule_sets from SagerNet/sing-geoip & sing-geosite) or an
  `https://` URL pointing to a **remote plain-text domain list** (plain HTTP is
  rejected). A single node may reference at most 32 distinct remote lists.
- Full-line `# ...` comments and blank lines in a panel route `match` list are
  ignored, so sample headers can be pasted as-is. Trailing `# ...` comments are
  **not** stripped (a line like `dazn.com # DAZN` matches nothing); use a remote
  list URL for annotated lists.
- Private-IP SSRF blocks always take precedence over unlock `direct` rules.

Remote plain-text lists are managed by the node itself:

- Format: one domain per line; `#` comments (full-line and trailing), blank
  lines, `*.` / `.` wildcard prefixes and duplicates are handled automatically.
- Each list is cached as a sing-box source rule_set at
  `<config_dir>/rulesets/<sha256(url)[:16]>.json` and **hot-reloaded** by
  sing-box's native file watcher — no restart, no re-push from the panel.
- Startup never blocks on the network: a valid empty placeholder is written
  immediately, failed fetches retry every 3 minutes until they succeed, and an
  existing cache survives fetch failures.

## Custom outbounds (4-protocol chain proxies)

Panel-managed `custom_outbounds` use `tag` / `protocol` / `settings` /
`proxy_tag`. The chain key `proxy_tag` is mapped to sing-box's native `detour`
dialer field. `shadowsocks`, `trojan`, `anytls` and `snell` (v4 and v6) are
verified against sing-box v1.14.4 options in CI:

```json
{
  "custom_outbounds": [
    {"tag": "ss", "protocol": "shadowsocks",
     "settings": {"server": "1.1.1.1", "server_port": 8388, "method": "aes-128-gcm", "password": "p"}},
    {"tag": "trojan", "protocol": "trojan", "proxy_tag": "ss",
     "settings": {"server": "2.2.2.2", "server_port": 443, "password": "p", "tls": {"enabled": true}}},
    {"tag": "anytls", "protocol": "anytls",
     "settings": {"server": "3.3.3.3", "server_port": 8443, "password": "p", "tls": {"enabled": true}}},
    {"tag": "snell", "protocol": "snell",
     "settings": {"server": "4.4.4.4", "server_port": 9100, "psk": "k", "version": 6}}
  ]
}
```

Snell outbound settings: v4 uses `obfs_mode` / `obfs_host`; v6 uses `mode`
(e.g. `unshaped`). See [docs-custom-outbounds.md](docs-custom-outbounds.md) for
the full protocol matrix and [docs-custom-routes.md](docs-custom-routes.md) for
structured route matching.

## Remote operations (machine mode)

The panel operates the agent over the machine WS connection through a single
extensible whitelist event, **`agent.op`** (the legacy `agent.upgrade` event is
still accepted and mapped to the `upgrade` action; `agent.restart` was removed).

**Panel → Machine** — event `agent.op`:

```json
{
  "request_id": "uuid",
  "action": "sysinfo | logs | probe | route_test | unlock_test | test_exit | tcp_tune | sys_upgrade | upgrade | reboot | uninstall",
  "params": {}
}
```

**Machine → Panel** — event `agent.ack`:

```json
{
  "request_id": "uuid",
  "action": "...",
  "status": "accepted | running | succeeded | failed | unsupported",
  "message": "short summary",
  "output": "multi-line output (tail-truncated to 32KB)",
  "exit_code": 0,
  "duration_ms": 123,
  "reboot_required": false,
  "current_version": "...",
  "target_version": "..."
}
```

`accepted` / `running` are intermediate states; `succeeded` / `failed` /
`unsupported` are terminal. Interrupting acks are flushed to the socket before
the process exits, so they are never lost.

Actions:

| Action | Kind | Params | Behaviour |
|--------|------|--------|-----------|
| `sysinfo` | regular | — | OS / kernel / host uptime / TCP congestion / reboot-required / memory & root disk / issued certs (domain + expiry). |
| `logs` | regular | `lines` (default 100, clamped 50–300) | `journalctl -u cbnode -n <lines> --no-pager`; secrets masked; `unsupported` without journalctl. |
| `probe` | regular | `target` (optional) | Empty: concurrent egress IPv4/IPv6 + TCP/TLS latency to common sites. Set: resolve once, 5 serial TCP connects (1s each), success/loss + min/avg/max. |
| `route_test` | regular | `node_id` (positive integer), `target` (required, max 255 bytes) | Read-only match of `target` against one running node's effective route; returns the matched rule index and action as JSON. The production kernel is untouched. |
| `unlock_test` | regular | `node_id` (optional receipt marker) | Checks YouTube, Netflix, HBO Max, TikTok, Disney+, Prime Video, ChatGPT, Claude and Gemini from the machine's own egress; returns per-service `unlocked` / `locked` / `failed` plus region. |
| `test_exit` | regular | `protocol`, `settings`, `target` (default `cp.cloudflare.com:80`) | Builds one temporary outbound with the same converter as node configs, dials `target`, sends `GET /generate_204`; reports `ok`, `duration_ms`, failure stage (`build`/`dial`/`http`), status code and masked error. `proxy_tag`/chains return `unsupported`; no config is written and the node kernel is untouched. |
| `tcp_tune` | maintenance | `mode` (`apply` default / `status` / `rollback`), `mem` (`large` default / `small`) | Applies the 32M sysctl family to `/etc/sysctl.d/zz-tune-32m.conf` and sets `fq`; snapshots prior values for rollback. Kernel 6.6+; no automatic rollback. |
| `sys_upgrade` | maintenance | — | `apt-get update && apt-get … full-upgrade`; reports `reboot_required`, **never auto-reboots**; `unsupported` without apt-get. |
| `upgrade` | maintenance | `version` (empty = latest) | GitHub release download + `checksums.txt` SHA256 verify + atomic binary swap + graceful exit. |
| `reboot` | maintenance | — | ack `accepted`, `sync` + `systemctl reboot` (fallback `/sbin/reboot`). |
| `uninstall` | maintenance | — | ack `accepted`, stop nodes, disable/remove `cbnode.service`, remove `/etc/cbnode` and the binary, then exit. |

The five maintenance actions (`sys_upgrade`, `upgrade`, `reboot`, `uninstall`,
`tcp_tune`) share a single-machine concurrency lock: a duplicate while one is
running is rejected with `failed` / `"another maintenance operation is already
running"`. Each action runs under a `context.WithTimeout` (sysinfo/logs/probe/
test_exit 15s, route_test 20s, unlock_test 45s, tcp_tune 30s, upgrade 120s,
sys_upgrade 10min).

Release assets published by CI: `cbnode-linux-amd64`, `cbnode-linux-arm64`,
`checksums.txt`.

## Extensions

- Custom routes: [docs-custom-routes.md](docs-custom-routes.md)
- Custom outbounds: [docs-custom-outbounds.md](docs-custom-outbounds.md)
- DNS providers (ACME DNS-01, Cloudflare): [docs-dns-providers.md](docs-dns-providers.md)

## Development

```bash
make build   # builds cbnode (sing-box build tags)
make test    # go test -v -race -count=1 ./internal/... ./cmd/...
```

## License

MPL-2.0.
