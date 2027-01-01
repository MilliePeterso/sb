# sb — sing-box 四协议部署（自用融合脚本）

四协议：Reality / XHTTP / AnyTLS / Hysteria2，附加 WARP 分流。当前版本 `2027.01.01.99`。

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

- 自动安装：按内存选内核、自签证书、默认 SNI `www.analog.com`、Hy2 不限速；已有安装会先备份再补齐，不删已有四协议；旧 Snell 入站会在安装/更新时自动移除，其余协议端口不变（AnyTLS/Hysteria2 不会前移补位），更新后需刷新订阅。安装时会回车确认起始端口，需 4 个协议端口加订阅端口共 5 个连续端口（订阅在起始端口前一位）。
- 逐项选择：去掉 `SB_AUTO_INSTALL=1`，改用 `SB_INTERACTIVE=1`。内核始终按有效内存自动选择，不在安装时强制指定。
- 不要用 `curl | sh`（端口提问会读脚本内容）；日常管理用 `sb` 面板。重跑自动安装只用于补齐/修复（会先备份并移除旧 Snell），升级请走面板 `7→3`。

## 升级

面板 `sb` → `7. 内核/脚本管理`：`7→3` 更新脚本（刷新订阅）、`7→1` 更新内核、`7→2` 切换内核（低内存 / 完整）。升级顺序：先 `7→3` 更新脚本，再 `7→1` 更新内核；参数变化后客户端更新一次订阅。升级前建议备份 `/etc/sing-box`。

不做旧版迁移：旧版本机器不保证直接更新，参数变化靠重装/补齐；唯一例外是旧 Snell 入站会在安装/更新时自动移除。

## 面板菜单

| 菜单 | 功能 |
| --- | --- |
| `1` | 安装 sing-box（补齐四协议） |
| `2` | 卸载 sing-box |
| `3` | 订阅│节点信息（`3→1` 查看/刷新、`3→2` V4/V6 订阅切换、`3→3` 轮换 token、`3→4` 切换订阅 HTTPS） |
| `4` | 回国流量屏蔽（`4→3` 手动更新规则集） |
| `5` | WARP 分流管理 |
| `6` | 证书管理（`6→1` 重新生成自签、`6→2` 指定证书目录、`6→3` acme 真证书） |
| `7` | 内核/脚本管理（`7→1` 更新内核、`7→2` 切换内核、`7→3` 更新脚本） |
| `0` | 退出脚本 |

## 内存分档

按有效内存（MemTotal 与 cgroup 上限取小）自动分档：

| 内存 | 内核 | GOMEMLIMIT | 说明 |
| --- | --- | --- | --- |
| <128MB | extended-lite | 24MiB | 四协议保留；无 WARP |
| 128–255MB | extended | 48MiB | 完整模式，含 WARP |
| 256MB 及以上 | extended | 96MiB | 分档封顶（以 NAT 机为主） |

阈值按有效内存（MemTotal 与 cgroup 上限取小）112/224 MiB 判定；lite 内核恒为 24MiB。64MB 机器为四协议直连，不加 WARP（lite 内核不含 gVisor，内存也无余量）。128MB 起 OOM 优先保 sing-box 主力，次要进程先被回收。菜单 `7→2` 可手动切换内核。

BBR 低内存/完整模式共用安全参数：`tcp_slow_start_after_idle=0`、`tcp_mtu_probing=1`，不采用大缓冲区或长队列参数。

## 协议与端口

| 协议 | 默认端口 |
| --- | --- |
| Reality | TCP 40443 |
| XHTTP | TCP 40444 |
| AnyTLS | TCP 40445 |
| Hysteria2 | UDP 40446 |
| 订阅 | TCP 40442（首个节点端口前一位） |

客户端要求：Mihomo 1.19.34+；v2rayN 用 Xray-core 25.9.5+。官方 sing-box 不支持 XHTTP / VLESS Encryption，必须用扩展内核。

## 订阅

- Clash/Mihomo：`http://<IP>:<订阅端口>/<token>/clash.yaml`；v2ray：同路径 `/v2ray`。默认 HTTP 明文：订阅内容（含节点凭据）在传输中可被中间人看到，token 只防猜测不防窃听；介意请切 HTTPS 或只在可信网络拉取。菜单 `3` → `4` 可一键切换 HTTPS：需受信任证书链、serverAuth、SAN 覆盖用于 URL 的证书域名且未过期（泛域名证书需已指定被覆盖的具体主机名）；切换后旧地址失效，需重新导入订阅。自签证书不启用 HTTPS。
- 菜单 `3` → `3` 可轮换订阅 token；轮换后旧订阅地址立即失效。
- Clash/Mihomo 自签 TLS 节点写入证书 SHA-256 `fingerprint`，v2ray 链接保留 `pinSHA256`，不再只靠跳过证书校验。
- 节点顺序：Reality → XHTTP → AnyTLS → Hysteria2。NAT/双栈机器可用菜单 `3→2` 切换订阅使用 IPv4 或 IPv6 地址。
- Clash/Mihomo 首次导入会在线拉取 GEOSITE/GEOIP 与 anti-AD 规则集（客户端行为），无网或拉取失败时相关分流规则不生效，节点本身不受影响。
- 故障切换组每 60 秒健康检查、连续失败才切换（加迟滞防弱网横跳）；影音社交组访问时才检查（60 秒）。订阅重载保留选中节点与 fake-ip 映射。订阅默认只监听本机（`allow-lan: false`）。

## WARP 与其他

- WARP 分流（菜单 `5→1` 设置服务，需完整模式）：OpenAI / Claude / Gemini / Google / TikTok / Twitter / YouTube / Netflix / Telegram，只声明已启用服务的规则集；也可加自备 socks5/http 落地出站（`5→3`/`5→4`），并可把全局出站（route.final）设为 direct / wireguard-out / 自备出站（`5→5`）。lite 内核仅可用自备出站与全局出站，无 WARP。
- 服务端 DNS：DoH 三级自动接管 Cloudflare → Google → Quad9 无过滤版，故障自动切换（总超时 10s）；自定义 `dns.json` 不会被覆盖。
- 证书：自签（本机生成 ECDSA P-384）/ 外部目录 / acme 真证书（菜单 `6`）；Reality SNI 与证书 SNI 独立，换证书不影响 Reality。外部目录扫描跟随 symlink，可直接指定 Let's Encrypt 的 `live/`；自签私钥只在本机生成，不向远程服务索取。
- 回国屏蔽（菜单 `4`）：非 CN 出口时自动开启，规则集北京时间周一 04:17 唤醒检查、每周刷新（错过窗口、超过 8 天未刷新会在下次唤醒时补跑；无 crontab 时在面板 `4→3` 手动更新），更新先经内核校验、失败自动保留旧版；私网/特殊段拒绝与回国屏蔽均先解析域名再匹配，域名形态也生效。
- 下载的内核 / jq 均做 SHA-256 校验并带大小上限，失败保留原组件；脚本自更新先验证、拒绝降级，失败自动回滚旧版。
- 启动失败会明确报错。订阅/链接生成失败时保留旧版，不会生成空订阅；更新/回滚失败时保留备份并报路径，组件更新未全部成功不升版本号、可重试。

## 文件

`sb.sh` 入口 · `sb-core.sh` 完整脚本 · `acme.sh` 真证书工具 · `server.json`/`client.json` 手动部署示例 · `UPSTREAM.md` 上游对照

- 示例中所有 `CHANGE_ME_*` 占位符必须替换。
- `server.json` 与 `client.json` 配对清单：UUID、short_id、XHTTP path 两边必须一致；AnyTLS 密码、Hysteria2 密码、Salamander obfs 密码各自在两边填同一个值（三者互不相同）；Reality 与 VLESS Encryption 的私钥在 server、公钥在 client，TCP 与 XHTTP 各一套，不能混用。XHTTP path 脚本默认形如 `<UUID>-xh`（无前导斜杠）。示例为精简版，不含订阅、WARP、回国屏蔽；Hy2 示例为不限速，如需限速在两边同时填上下行带宽。
- `server.json` 的 AnyTLS/Hysteria2 `server_name` 必须与客户端 `server_name` 一致，并填写服务端实际证书路径；默认自签证书路径示例为 `/etc/sing-box/cert/www.analog.com.crt` 和 `/etc/sing-box/cert/www.analog.com.key`，自定义 SNI 时文件名随 SNI 变（IPv6 冒号转下划线）。
- `server.json` 中 VLESS Reality 的 `tls.server_name`、`tls.reality.handshake.server` 必须与客户端 Reality `server_name` 三处同值；Reality SNI 与证书 SNI 独立，默认同为 `www.analog.com`，可分别改。
- `client.json` 的 AnyTLS/Hy2 `insecure: true` 对应默认自签证书（示例默认跳过验证）；使用真证书时改为 `false`，并填证书真实 SNI。注意脚本订阅里的证书 SHA-256 指纹是 Clash `fingerprint` / pinSHA256 的值，不能填进 sing-box 的 `certificate_public_key_sha256`（那是公钥 SPKI 哈希，两者不同）。

## 订阅拉不到时

1. `cat /etc/sing-box/subscription.info` 看地址；IP 是内网段说明公网 IP 检测失败，把实际 IP 写入 `/etc/sing-box/server-ip` 后，在面板 `3→1` 查看/刷新（或 `3→2` 切换地址）重新生成。
2. 客户端版本是否达标（Mihomo 1.19.34+ / Xray-core 25.9.5+）。
