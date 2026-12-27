# sb — sing-box 五协议部署（自用融合脚本）

五协议：Vless-tcp-reality-enc / Vless-xhttp-reality-enc / Snell v6 / AnyTLS / Hysteria2，附加 Argo 隧道（VLESS-WS，备用）与 WARP 分流。当前版本 `2026.12.27.86`（定版）。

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

- 自动安装：按内存选内核、自签证书、默认 SNI `www.analog.com`、Hy2 不限速；已有安装会先备份再补齐，不删已有协议。
- 逐项选择：去掉 `SB_AUTO_INSTALL=1`，改用 `SB_INTERACTIVE=1`。内核始终按有效内存自动选择，不在安装时强制指定。
- 不要用 `curl | sh`（端口提问会读脚本内容）；管理用 `sb` 命令，不要重跑安装命令。

## 升级

面板 `sb` → `8. 内核/脚本管理`：可分别更新脚本（自动迁移参数、刷新订阅）、更新内核、切换内核。参数变化后客户端更新一次订阅。升级前建议备份 `/etc/sing-box`。

## 内存分档

按有效内存（MemTotal 与 cgroup 上限取小）自动分档：

| 内存 | 内核 | GOMEMLIMIT | 说明 |
| --- | --- | --- | --- |
| <128MB | extended-lite | 24MiB | 五协议保留；无 WARP；Argo 不自动启动 |
| 128MB | extended | 48MiB | 完整模式，WARP + Argo 自动启动 |
| 256MB 及以上 | extended | 96MiB | 分档封顶（以 NAT 机为主） |

128MB 起 OOM 优先保 sing-box 主力，cloudflared 等次要进程先被回收。菜单 `8` → `切换内核` 可手动切换。

BBR 低内存/完整模式共用安全参数：`tcp_slow_start_after_idle=0`、`tcp_mtu_probing=1`，不采用大缓冲区或长队列参数。

## 协议与端口

| 协议 | 默认端口 |
| --- | --- |
| Vless-tcp-reality-enc | TCP 40443 |
| Vless-xhttp-reality-enc | TCP 40444 |
| Snell v6 | TCP 40445 |
| AnyTLS | TCP 40446 |
| Hysteria2 | UDP 40447 |
| VLESS-Argo | 本机 127.0.0.1:8001（隧道回源） |
| 订阅 | TCP 40442（首个节点端口前一位） |

客户端要求：Mihomo 1.19.34+；v2rayN 用 Xray-core 25.9.5+。官方 sing-box 不支持 XHTTP / VLESS Encryption / Snell v6，必须用扩展内核。

## 订阅

- Clash/Mihomo：`http://<IP>:<订阅端口>/<token>/clash.yaml`；v2ray：同路径 `/v2ray`（无 Snell）。默认 HTTP；菜单 `4` → `4` 可一键切换 HTTPS：需受信任证书链、serverAuth、SAN 覆盖用于 URL 的证书域名且未过期，非泛域名；切换后旧地址失效，需重新导入订阅。自签证书不启用 HTTPS。
- 菜单 `4` → `3` 可轮换订阅 token；轮换后旧订阅地址立即失效。
- Clash/Mihomo 自签 TLS 节点写入证书 SHA-256 `fingerprint`，v2ray 链接保留 `pinSHA256`，不再只靠跳过证书校验。
- 节点顺序：tcp-reality → xhttp-reality → Snell → AnyTLS → Hy2 → VLESS-Argo（域名可用时）。
- 故障切换组每 15 秒健康检查，连接失败立即触发切换。订阅默认只监听本机（`allow-lan: false`）。
- 手机主用建议开订阅自动更新：Argo 临时隧道换域名后靠它同步。

## Argo（备用）

- 临时隧道自动创建、扫描域名，DNS 就绪才发布节点，失败自动重建；换域名后客户端需更新订阅。128MB 及以上另有端到端探活（约 5 分钟一次，连续 2 次不通判定假活并撤发布重扫），64MB 仅进程自愈。
- 固定隧道：菜单 `5` 添加，token 可粘贴 Cloudflare 安装命令自动提取；Public Hostname 指向 `http://127.0.0.1:8001`。域名不变，免更新订阅；128MB 及以上完整模式下固定隧道进程退出会自动重启、就绪才发布节点。
- 无可用域名时不生成 Argo 节点。低内存机不建议启动 Argo。

## WARP 与其他

- WARP 分流（菜单 `6`，需完整模式）：OpenAI / Claude / Gemini / Google / TikTok / Twitter / YouTube / Netflix / Telegram，只声明已启用服务的规则集；也可加自备 socks5/http 落地出站。
- 服务端 DNS：DoH 三级自动接管 Cloudflare → Google → Quad9 无过滤版，故障自动切换（总超时 10s）；自定义 `dns.json` 不会被迁移覆盖。
- 证书：自签（本机生成 ECDSA P-384）/ 外部目录 / acme 真证书（菜单 `7`）；Reality SNI 与证书 SNI 独立，换证书不影响 Reality。外部目录扫描跟随 symlink，可直接指定 Let's Encrypt 的 `live/`；自签私钥只在本机生成，不向远程服务索取；证书来源记在 `cert-origin`，旧版远程获取的存量证书在更新脚本时自动轮换为本机生成（无 openssl 时保留继续可用），本机生成的不轮换。
- 回国屏蔽：非 CN 出口时自动开启，规则集每周刷新，更新先经内核校验、失败自动保留旧版；私网/特殊段拒绝与回国屏蔽均先解析域名再匹配，域名形态也生效。
- 下载的内核 / cloudflared / jq 均做 SHA-256 校验并带大小上限，失败保留原组件；脚本自更新先验证、拒绝降级，失败自动回滚旧版。
- 启动失败会明确报错。订阅/链接生成失败时保留旧版，不会生成空订阅。

## 文件

`sb.sh` 入口 · `sb-core.sh` 完整脚本 · `acme.sh` 真证书工具 · `server.json`/`client.json` 手动部署示例 · `UPSTREAM.md` 上游对照

- 示例中所有 `CHANGE_ME_*` 占位符必须替换。
- `server.json` 与 `client.json` 的 Snell/AnyTLS/Hysteria2/Salamander PSK 和密码必须填同一个值；Reality、VLESS Encryption 的私钥/公钥必须成对生成并对应。
- `server.json` 的 AnyTLS/Hysteria2 `server_name` 必须与客户端 `server_name` 一致，并填写服务端实际证书路径；默认自签证书路径示例为 `/etc/sing-box/cert/www.analog.com.crt` 和 `/etc/sing-box/cert/www.analog.com.key`。
- `server.json` 中 VLESS Reality 的 `tls.reality.handshake.server` 必须与客户端 Reality `server_name` 一致。
- `client.json` 的 AnyTLS/Hy2 `insecure: true` 对应默认自签证书；使用真证书时改为 `false`，并填证书真实 SNI。

## 订阅拉不到时

1. `cat /etc/sing-box/subscription.info` 看地址；IP 是内网段说明公网 IP 检测失败，把实际 IP 写入 `/etc/sing-box/server-ip` 后重新生成。
2. 客户端版本是否达标（Mihomo 1.19.34+ / Xray-core 25.9.5+）。
