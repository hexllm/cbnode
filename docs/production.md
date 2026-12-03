# 生产部署条件

本文列出 CBNode 在生产环境必须满足的条件。示例域名统一使用 `example.com` 保留域。

## 1. 面板与节点通信

- 面板与节点之间必须使用 HTTPS（REST）与 WSS（WebSocket）；不要在生产中禁用 TLS 校验或退回明文 HTTP。
- TLS 可以在反向代理（Nginx/Caddy/Cloudflare Tunnel）终结，也可以由节点证书提供。两种拓扑都要保证：
  - 节点只信任面板地址的证书链；
  - 反向代理透传 `Host` 与真实的 `X-Forwarded-*` 头，且只信任自身管理的代理来源；
  - WebSocket 升级路径不被缓冲或超时截断。
- 节点健康端口只监听 `127.0.0.1`，不要暴露到公网；它只用于本机 systemd/安装脚本判断存活。

## 2. 可信规则来源

- 节点只使用面板下发的配置、用户与规则列表；不要手工在节点上叠加未受面板管理的远程规则源。
- 远程列表下载失败时，节点保留上一次成功规则并按既有退避重试，不会静默放行全部流量；若需要更严格的失败策略，应在面板侧收敛规则源。
- 自定义出站/路由规则来自面板管理员保存的内容；节点会拒绝引用不存在出站、非法 CIDR/端口或缺少目标的结构化规则。

## 3. 安装脚本与制品

- 生产安装必须使用固定 release tag 的 `install.sh` 与 `cbnode-linux-<arch>`，并用同版本 `checksums.txt` 校验 SHA-256；不要使用 `latest` 或可变的 `dev` 分支制品。
- `install.sh` 会获取宿主维护锁（`/run/cbnode-maintenance.lock`），与 Agent 运维动作互斥；锁文件权限为 `0600`。
- 仅二进制刷新：重跑 `install.sh --version <tag>`，且不要带 `--panel`/`--machine-id`/`--token` 等部署参数。脚本会保留现有 unit、配置、凭据与启用状态；没有已安装 unit 时会拒绝刷新。脚本没有 `--refresh-binary` 开关。

## 4. ACME 证书条件

- HTTP-01：需要 80 端口可从公网访问，且域名 A/AAAA 记录指向本机；反向代理必须放行 `/.well-known/acme-challenge/`。
- DNS-01：需要对应 DNS provider 的 API 凭据，并确保节点能访问 provider API。凭据由面板下发的 `cert_config.dns_env` 传入（例如 `CF_API_TOKEN`），保存在节点配置/内存中，不会从进程环境变量读取；请限制面板管理员与节点 root 权限，并避免把凭据写入日志或工单。
- 证书域名必须是可解析域名；纯 IP 地址不适用 ACME，请使用 `cert_mode=file` 或上游 TLS。
- 证书到期前的续期由节点证书管理器负责；若使用外部反代终结 TLS，请在该层配置续期与告警。

## 5. 资源与在线判定

- cbnode 本身没有资源档位或内存上限常量；容器/面板侧样例的 1024 MiB 估算来自 CloudBox 的入口脚本，不适用于裸机 cbnode。生产请按实际负载设置 cgroup 内存/CPU 限制并观察 OOM。
- `server_pull_interval` 与心跳间隔可能大于面板 UI 的 180 秒、节点/设备 300 秒在线判断窗口；在线展示还依赖 WS 事件，不要把单一时间窗口当作强制下线依据。
