# sb — sing-box 五协议部署（自用融合脚本）

五协议：Reality / XHTTP / Snell / AnyTLS / Hysteria2，附加 WARP 分流。当前版本 `2026.12.30.94`。

## 安装

Alpine / Debian / Ubuntu，root 运行：

一条命令完成下载、检查非空和语法、执行，任一步失败即停：

```bash
wget -qO /tmp/sb-install.sh 'https://github.com/MilliePeterso/sb/raw/main/sb.sh' && [ -s /tmp/sb-install.sh ] && sh -n /tmp/sb-install.sh && SB_AUTO_INSTALL=1 sh /tmp/sb-install.sh
```

没有 wget 时改用 curl：

```bash
curl -fsSL -o /tmp/sb-install.sh 'https://github.com/MilliePeterso/sb/raw/main/sb.sh' && [ -s /tmp/sb-install.sh ] && sh -n /tmp/sb-install.sh && SB_AUTO_INSTALL=1 sh /tmp/sb-install.sh
```

- 自动安装：按内存选内核、自签证书、默认 SNI `www.analog.com`、Hy2 不限速；已有安装会先备份再补齐，不删已有协议。安装时会回车确认起始端口，需 5 个协议端口加订阅端口共 6 个连续端口（订阅在起始端口前一位）。
- 逐项选择：去掉 `SB_AUTO_INSTALL=1`，改用 `SB_INTERACTIVE=1`。内核始终按有效内存自动选择，不在安装时强制指定。
- 不要用 `curl | sh`（端口提问会读脚本内容）；管理用 `sb` 命令，不要重跑安装命令。

## 升级

面板 `sb` → `7. 内核/脚本管理`：可分别更新脚本（自动迁移参数、刷新订阅）、更新内核、切换内核。参数变化后客户端更新一次订阅。升级前建议备份 `/etc/sing-box`。

## 内存分档

按有效内存（MemTotal 与 cgroup 上限取小）自动分档：

| 内存 | 内核 | GOMEMLIMIT | 说明 |
| --- | --- | --- | --- |
| <128MB | extended-lite | 24MiB | 五协议保留；无 WARP |
| 128MB | extended | 48MiB | 完整模式，含 WARP |
| 256MB 及以上 | extended | 96MiB | 分档封顶（以 NAT 机为主） |

128MB 起 OOM 优先保 sing-box 主力，次要进程先被回收。菜单 `7` → `切换内核` 可手动切换。

BBR 低内存/完整模式共用安全参数：`tcp_slow_start_after_idle=0`、`tcp_mtu_probing=1`，不采用大缓冲区或长队列参数。

## 协议与端口

| 协议 | 默认端口 |
| --- | --- |
| Reality | TCP 40443 |
| XHTTP | TCP 40444 |
| Snell | TCP 40445 |
| AnyTLS | TCP 40446 |
| Hysteria2 | UDP 40447 |
| 订阅 | TCP 40442（首个节点端口前一位） |

客户端要求：Mihomo 1.19.34+；v2rayN 用 Xray-core 25.9.5+。官方 sing-box 不支持 XHTTP / VLESS Encryption / Snell v6，必须用扩展内核。

## 订阅

- Clash/Mihomo：`http://<IP>:<订阅端口>/<token>/clash.yaml`；v2ray：同路径 `/v2ray`（无 Snell）。默认 HTTP 明文：订阅内容（含节点凭据）在传输中可被中间人看到，token 只防猜测不防窃听；介意请切 HTTPS 或只在可信网络拉取。菜单 `3` → `4` 可一键切换 HTTPS：需受信任证书链、serverAuth、SAN 覆盖用于 URL 的证书域名且未过期，非泛域名；切换后旧地址失效，需重新导入订阅。自签证书不启用 HTTPS。
- 菜单 `3` → `3` 可轮换订阅 token；轮换后旧订阅地址立即失效。
- Clash/Mihomo 自签 TLS 节点写入证书 SHA-256 `fingerprint`，v2ray 链接保留 `pinSHA256`，不再只靠跳过证书校验。
- 节点顺序：Reality → XHTTP → Snell → AnyTLS → Hysteria2。
- Clash/Mihomo 首次导入会在线拉取 GEOSITE/GEOIP 与 anti-AD 规则集（客户端行为），无网或拉取失败时相关分流规则不生效，节点本身不受影响。
- 故障切换组每 60 秒健康检查、连续失败才切换（加迟滞防弱网横跳）；影音社交组访问时才检查（60 秒）。订阅重载保留选中节点与 fake-ip 映射。订阅默认只监听本机（`allow-lan: false`）。

## WARP 与其他

- WARP 分流（菜单 `5`，需完整模式）：OpenAI / Claude / Gemini / Google / TikTok / Twitter / YouTube / Netflix / Telegram，只声明已启用服务的规则集；也可加自备 socks5/http 落地出站。
- 服务端 DNS：DoH 三级自动接管 Cloudflare → Google → Quad9 无过滤版，故障自动切换（总超时 10s）；自定义 `dns.json` 不会被迁移覆盖。
- 证书：自签（本机生成 ECDSA P-384）/ 外部目录 / acme 真证书（菜单 `6`）；Reality SNI 与证书 SNI 独立，换证书不影响 Reality。外部目录扫描跟随 symlink，可直接指定 Let's Encrypt 的 `live/`；自签私钥只在本机生成，不向远程服务索取；证书来源记在 `cert-origin`，旧版远程获取的存量证书在更新脚本时自动轮换为本机生成（无 openssl 时保留继续可用），本机生成的不轮换。
- 回国屏蔽（菜单 `4`）：非 CN 出口时自动开启，规则集北京时间周一凌晨每周刷新（错过窗口、超过 8 天未刷新会在下次唤醒时补跑；无 crontab 时需手动更新），更新先经内核校验、失败自动保留旧版；私网/特殊段拒绝与回国屏蔽均先解析域名再匹配，域名形态也生效。
- 下载的内核 / jq 均做 SHA-256 校验并带大小上限，失败保留原组件；脚本自更新先验证、拒绝降级，失败自动回滚旧版。
- 启动失败会明确报错。订阅/链接生成失败时保留旧版，不会生成空订阅；更新/回滚失败时保留备份并报路径，组件更新未全部成功不升版本号、可重试。

## 文件

`sb.sh` 入口 · `sb-core.sh` 完整脚本 · `acme.sh` 真证书工具 · `server.json`/`client.json` 手动部署示例 · `UPSTREAM.md` 上游对照

- 示例中所有 `CHANGE_ME_*` 占位符必须替换。
- `server.json` 与 `client.json` 的 Snell/AnyTLS/Hysteria2/Salamander PSK 和密码必须填同一个值；Reality、VLESS Encryption 的私钥/公钥必须成对生成并对应。
- `server.json` 的 AnyTLS/Hysteria2 `server_name` 必须与客户端 `server_name` 一致，并填写服务端实际证书路径；默认自签证书路径示例为 `/etc/sing-box/cert/www.analog.com.crt` 和 `/etc/sing-box/cert/www.analog.com.key`。
- `server.json` 中 VLESS Reality 的 `tls.reality.handshake.server` 必须与客户端 Reality `server_name` 一致。
- `client.json` 的 AnyTLS/Hy2 `insecure: true` 对应默认自签证书；使用真证书时改为 `false`，并填证书真实 SNI。自签时更推荐填证书 pin（sing-box 出站 `certificate_public_key_sha256` / Clash `fingerprint`，值见订阅生成结果），并把 `insecure` 改 `false`。

## 订阅拉不到时

1. `cat /etc/sing-box/subscription.info` 看地址；IP 是内网段说明公网 IP 检测失败，把实际 IP 写入 `/etc/sing-box/server-ip` 后重新生成。
2. 客户端版本是否达标（Mihomo 1.19.34+ / Xray-core 25.9.5+）。
