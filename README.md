# sing-box 四协议部署：XHTTP / Snell v6 / AnyTLS / Hysteria2

| 文件 | 用途 |
| --- | --- |
| `sb.sh` | 一键安装 / 管理脚本（自动生成凭据和证书） |
| `cert.sh` | 可选的真实证书申请脚本 |
| `server.json` | 服务端完整配置，四个入站同时启用 |
| `client.json` | 手动 sing-box 客户端示例（不参与订阅输出） |
| `README.md` | 本说明 |

## 一键安装

在 Alpine / Debian / Ubuntu 上以 root 运行（脚本会自动安装内核和依赖）：

```bash
wget -qO /tmp/sb.sh https://github.com/MilliePeterso/sb/raw/main/sb.sh && sh /tmp/sb.sh
```

如果系统只有 curl：

```bash
curl -fsSL https://github.com/MilliePeterso/sb/raw/main/sb.sh -o /tmp/sb.sh && sh /tmp/sb.sh
```

> 脚本已超过部分系统的 `sh -c` 参数长度限制（约 128 KiB），不要再用 `sh -c "$(wget -qO- ...)"` 这种把整个脚本塞进参数的方式。上面的命令会先下载到 `/tmp/sb.sh` 再执行，交互输入不会被管道占用。

部署完成后管理命令：

```bash
sb
```

脚本会创建 `sb` 命令；旧的 `lsb`、`singbox` 命令和 `install-singbox.sh` 安装入口已移除。安装脚本会自动下载 [sing-box-extended-lite](https://github.com/MANCrimSon/sing-box-extended-lite)，并部署 XHTTP、Snell v6、AnyTLS、Hysteria2。

## 管理面板

安装后输入 `sb` 进入。面板顶部显示系统、运行模式、sing-box 内核版本、脚本版本、运行状态、客户端地址、节点数、订阅服务状态和回国流量屏蔽状态；菜单按「节点管理 / 服务与网络 / 配置与更新 / 系统」分组，并使用 `[编号]` 与终端颜色显示。客户端地址可在 `[9] V4/V6订阅切换` 中切换 IPv4 / IPv6。

首次运行安装脚本时也会显示同样风格的部署标题，并依次引导内核、证书、回国流量屏蔽，随后直接安装全部四个协议。

`[7] 更新脚本` 只更新脚本和配套组件；面板顶部的 `sing-box 内核` 和 `脚本版本` 分别对应内核与脚本，`[7]` 不改变内核版本；内核更新只在 `[6] 更新内核` 中进行。

## 端口与订阅

安装时自动添加全部四个协议，不再逐个选择协议；仍需确认证书来源、起始端口、Hysteria2 带宽（默认留空不限速）和回国流量屏蔽等选项，端口默认使用 40443、40444、40445、40446。管理面板 `[1] 添加配置` 会自动补齐缺失协议。

本地 IP 订阅端口固定为**第一个端口的前一位**（默认 40442）。安装完成后，管理面板 `sb` → `[2] 分享链接 / 订阅` 会显示完整 URL：

- `Clash/Mihomo本地IP订阅地址：http://<服务器IP>:<订阅端口>/<token>/clash.yaml`：包含全部四个协议（含 Snell v6）
- Clash 代理组为 `🛡️故障切换`，类型 `fallback`；顺序固定为 xhttp → Snell v6 → AnyTLS → Hysteria2，只在当前节点健康检查失败时切换到下一个可用节点，不按延迟切换
- 还包含 `🖥️影音社交`（`fallback`，Hysteria2 → xhttp → Snell v6 → AnyTLS；仅分流 Telegram / Instagram / YouTube / Twitter / TikTok）和 `🚫广告拦截`（`select`，`REJECT` / `DIRECT`）分组
- Clash 通过 anti-AD 规则集拦截广告，规则源为 `https://anti-ad.net/clash.yaml`，默认走 `🚫广告拦截` 的 `REJECT`
- Clash 订阅内置 fake-ip DNS：国内域名通过新增的 `ChinaMaxDomain` 规则集走阿里 / 腾讯 DoH，其他域名走 `1.1.1.1` / `8.8.8.8`；代理节点域名和 `.lan` / `.local` 使用国内 DNS
- `graph.instagram.com`、`graph-fallback.instagram.com` 在 anti-AD 之前放行，避免 Instagram Graph API 被误判为广告
- TikTok、其 API/CDN 和支持域名（`tiktok*`、`ttwstatic.com`、`ttlivecdn.com`、`byteoversea.com`、`byteintlapi.com` 等）先于 anti-AD 和 ChinaMax 匹配，并加入 TikTok Android 包名 `com.zhiliaoapp.musically` / `com.ss.android.ugc.trill` 的 `PROCESS-NAME` 规则；避免 `mcs-*.tiktokv.com` 被广告规则拒绝、`tiktokrow-cdn.com` 被误判直连
- YouTube Android 进程（`com.google.android.youtube`、YouTube Music、YouTube TV）先于 anti-AD 和 ChinaMax；`gvt1.com` / `gvt2.com` / `gvt3.com` 先于 anti-AD 和 ChinaMax 并走主 `🛡️故障切换` 组（它们也用于 Google Play / Chrome 组件下载）。YouTube 主体域名用 `DOMAIN-KEYWORD,youtube` 兜底，只保留 YouTube 需要的 `yt3.ggpht.com`、`yt3.googleusercontent.com`，以及 `gstatic.com`、`video.google.com`、`yt.be` 等，避免 `gvt2.com` 被广告规则拒绝、`redirector.gvt1.com` 被直连，也避免 Google Drive / Photos / Chrome 下载被误送进影音组
- Telegram / Instagram / Twitter 补齐完整域名和客户端进程：Telegram 增加 `cdn-telegram.org`、`telegra.ph`、`telesco.pe` 等及通话 IP 段；Instagram 增加 Meta CDN `fbcdn.net`；Twitter 增加 `twvid.com`、`twimg.org`、`twttr.*`、`pscp.tv` 等视频域名和 IP 段
- 国内直连拆分为三个规则集：`ChinaMaxDomain.yaml`（域名，同时供 DNS 策略使用）、`ChinaMax.yaml`（关键词与进程）和 `ChinaMax_IP.yaml`（IP），避免重复加载完整的 `ChinaMax_Classical.yaml`
- 规则按「本地/局域网直连 → TikTok / YouTube 进程及 gvt 基础设施 → anti-AD 广告拦截 → 其余应用域名、进程与 IP（含 YouTube 主体） → 国内直连 → MATCH 故障切换」顺序匹配
- `v2ray本地IP订阅地址：http://<服务器IP>:<订阅端口>/<token>/v2ray`：Base64 订阅，包含 XHTTP / AnyTLS / Hysteria2

IPv6 地址会自动加上方括号，例如 `http://[2001:db8::1]:40442/<token>/clash.yaml`；v2ray 分享链接中的节点地址也会是 `@[2001:db8::1]:端口`。

订阅路径带随机 token，不会直接暴露在根路径。只保留 Clash 和 v2ray 两种订阅；Snell v6 没有通用 URI，因此只出现在 Clash 订阅中。

> `sb.sh` 会在 `/etc/sing-box` 动态生成凭据；下面的 `server.json` 和 `client.json` 是适合手动部署的静态配置示例。订阅只输出 Clash 和 v2ray 两种格式。

## 协议与混淆

| 协议 | 默认端口 | 混淆 / 伪装 |
| --- | --- | --- |
| VLESS + XHTTP + REALITY | TCP 40443 | REALITY + 随机路径 + XHTTP 填充混淆 |
| Snell v6 | TCP 40444 | `mode: default` 流量塑形 |
| AnyTLS | TCP 40445 | TLS + AnyTLS 填充方案 |
| Hysteria2 | UDP 40446 | TLS + Salamander 混淆 |

## 内核要求

必须使用支持 XHTTP 的 `sing-box-extended`（推荐 `sing-box-extended-lite`）。官方 sing-box 不支持 XHTTP；Snell v6 还需要 sing-box 1.14.0 及以上。

```bash
sing-box version
```

如果版本输出中没有 `extended`，服务器配置里的 XHTTP 入站会报 `unknown transport type: xhttp`。

参考：

- Snell 入站：<https://singbox.ai/wiki/zh/configuration/inbound/snell/index.html>
- sing-box-extended：<https://github.com/shtorm-7/sing-box-extended>

## 部署前必须替换

两个 JSON 里所有以 `CHANGE_ME_`、`YOUR_SERVER_IP` 开头的值，以及示例 UUID、路径、端口、证书路径，都要改成自己的真实值。

| 位置 | 需要替换 |
| --- | --- |
| `server.json` / `client.json` | `CHANGE_ME_REALITY_PRIVATE_KEY`（仅服务端）→ 真实私钥；`CHANGE_ME_REALITY_PUBLIC_KEY`（仅客户端）→ 对应公钥 |
| 两处 | `00000000-0000-0000-0000-000000000001` → 新 UUID |
| 两处 | `0123456789abcdef` → 新 ShortID（16 位十六进制） |
| 两处 | `/xhttp-7f3a9c2e` → 新的随机路径（客户端和服务端必须一致） |
| 两处 | `CHANGE_ME_SNELL_V6_PSK_0123456789` → 12–255 字节的 PSK |
| 两处 | `CHANGE_ME_ANYTLS_PASSWORD_0123456789` → AnyTLS 密码 |
| 两处 | `CHANGE_ME_HYSTERIA2_PASSWORD_0123456789` → Hysteria2 认证密码 |
| 两处 | `CHANGE_ME_SALAMANDER_PASSWORD_0123456789` → Hysteria2 混淆密码 |
| 仅客户端 | `YOUR_SERVER_IP` → 服务器 IP 或域名 |
| 服务端 | `/etc/sing-box/cert/example.com.crt` / `.key` → 真实证书路径；`example.com` → 证书域名 |

### 生成凭据

```bash
# UUID
sing-box generate uuid

# REALITY 密钥对：PrivateKey 填服务端，PublicKey 填客户端
sing-box generate reality-keypair

# ShortID：取前 16 个十六进制字符
openssl rand -hex 8

# 32 位随机 PSK / 密码（Snell、AnyTLS、Hysteria2 可分别生成）
LC_ALL=C tr -dc 'A-Za-z0-9' </dev/urandom | head -c 32; echo

# 随机 XHTTP 路径
printf '/xhttp-%s\n' "$(openssl rand -hex 4)"
```

UUID、REALITY 密钥、ShortID、XHTTP 路径、PSK 和各协议密码在服务端与客户端必须一致。

### 证书

AnyTLS 和 Hysteria2 需要 TLS 证书。可以使用已有证书（Nginx / 宝塔 / acme.sh / certbot），也可以生成自签证书：

```bash
mkdir -p /etc/sing-box/cert
openssl req -x509 -newkey rsa:2048 -nodes -days 36500 \
  -subj "/CN=example.com" \
  -addext "subjectAltName=DNS:example.com" \
  -keyout /etc/sing-box/cert/example.com.key \
  -out /etc/sing-box/cert/example.com.crt
```

把证书域名同步填到 `server.json` 和 `client.json` 的 `server_name`。使用受信任的真实证书时，把客户端 AnyTLS / Hysteria2 的 `"insecure": true` 改成 `false`；使用自签证书时保留 `true`，或导入证书并固定。

## 服务端

```bash
# 替换占位符并确认证书路径后校验
sing-box check -c server.json

# 前台运行测试
sing-box run -c server.json
```

需要放行的端口：

- TCP 40443（XHTTP）
- TCP 40444（Snell v6）
- TCP 40445（AnyTLS）
- UDP 40446（Hysteria2）
- TCP 40442（订阅，默认值为第一个端口的前一位）

NAT 小鸡要在服务商面板分别做 TCP / UDP 端口映射。XHTTP、Snell、AnyTLS 走 TCP，Hysteria2 走 UDP，订阅服务走 TCP（默认 40442）。

长期运行可用 systemd，例如：

```ini
[Unit]
Description=sing-box server
After=network.target

[Service]
Type=simple
ExecStart=/usr/local/bin/sing-box run -c /etc/sing-box/config.json
Restart=on-failure
RestartSec=5

[Install]
WantedBy=multi-user.target
```

把 `server.json` 放到 `/etc/sing-box/config.json` 后启用。

## 客户端

```bash
sing-box check -c client.json
sing-box run -c client.json
```

- 本地混合代理入口：`127.0.0.1:10808`（HTTP 和 SOCKS5）
- `selector` 默认选择 `xhttp`；可在 sing-box 客户端的出站选择中切换为 `snell`、`anytls` 或 `hysteria2`
- 如果所用客户端不识别 XHTTP 填充混淆字段，请关闭服务端 `x_padding_obfs_mode`，并在客户端移除对应字段后重试
- Snell v6 没有通用分享 URI，本配置直接使用 `snell` 出站
- 客户端支持多出站时，四个协议可同时保留；只用一个时删除其余出站即可

## 说明

- 服务端路由默认拒绝访问私网和保留地址（`route.rules` 第一条 `ip_is_private` 拒绝规则），避免客户端借服务器探测其内网；需要访问服务器内网的场景可删掉该条规则后重启。
- 手动 sing-box 客户端会把 `localhost`、`.local` 和私网目标直连，其余流量走 `proxy`；同时启用 `cache_file` 记住切换后的出站选择（默认在当前工作目录生成 `cache.db`）。
- Debian/Ubuntu 未运行 systemd 时，脚本回退到 crontab 自启并直接启动服务；系统没有 cron 时当前会话仍会启动服务，重启后需要手工拉起。
- 协议和客户端参数参考 `yonggekkk/sing-box-yg`、`0xdabiaoge/singbox-lite` 优化：XHTTP 服务端 `mode=auto`、客户端 `stream-one` + `support-x25519mlkem768` 且 `flow` 留空，Snell `reuse=false`，AnyTLS 使用 `stop=2` / `100-200` padding、服务端 `h2` / `http/1.1` ALPN、空闲检查 30 秒并预热 5 条空闲会话，Hysteria2 分享链接包含 `alpn=h3` 与证书指纹、默认不写带宽等。
- 服务端默认使用双 DNS：`1.1.1.1` 和 `8.8.8.8`；面板不再提供 DNS 修改入口。
- 更新脚本/组件时，依赖已齐全则跳过包管理器；配置校验前会暂停正在运行的 sing-box，校验后再由启动流程拉起，避免 64MB 机器同时运行两个 sing-box 进程触发 OOM。
- 脚本更新先下载到临时文件，通过语法和版本校验后再原子替换；下载或校验失败时保留原脚本。
- systemd 的 sing-box 服务同样设置 `GOMEMLIMIT=24MiB` 和 `OOMScoreAdjust=800`，与 cron/直连启动模式的内存限制保持一致。
- 服务运行中且版本记录缺失时，更新检测和面板不会额外拉起 `sing-box version`，避免再启动第二个内核进程占用内存。
- systemd 与 crontab 自启入口互斥；cron watchdog 在维护锁中的进程仍存活时不会拉起服务，避免更新期间重复启动。
- v2ray 订阅里的 XHTTP `extra` 使用 URL 编码的 Xray JSON 字段（`xPaddingBytes` 等），同时保留 `x_padding_bytes` 给 sing-box 系客户端，保证 v2rayN 能正确读取填充参数。
- `server.json` 中 Snell 使用单用户 PSK 模式；多用户需按 Snell 文档增加 `users[].userkey` 并在客户端填写 `userkey`
- `mode: "default"` 是 Snell v6 的默认流量塑形；`unsafe-raw` 会失去 v6 的混淆效果
- Hysteria2 客户端必须同时填写 `obfs: salamander` 和对应 `obfs-password`
- Hysteria2 默认不写带宽（留空），由 BBR 自动探测吞吐，能跑多少用多少；只有上下行都填写带宽时才会限速并同步到 Clash 配置
- XHTTP 的 `x_padding_*` 是客户端和服务端必须完全一致的参数
- REALITY 的 SNI 与握手目标默认 `itunes.apple.com`，可替换成其他支持 TLS 1.3 的目标域名

## 订阅导入失败排查

1. 订阅端口需要单独放行：它是**第一个节点端口的前一位**（默认 TCP `40442`），NAT 小鸡要在服务商面板额外映射这个 TCP 端口，防火墙也要放行。
2. 在服务器上确认服务在监听：

```bash
cat /etc/sing-box/subscription.info
cat /etc/sing-box/sub-port
ss -lntp | grep "$(cat /etc/sing-box/sub-port)"
```

3. 本机测试订阅响应：

```bash
# token 和端口从 subscription.info 获取
curl -I "http://127.0.0.1:40442/<token>/v2ray"
curl -I "http://127.0.0.1:40442/<token>/clash.yaml"
```

4. 导入时区分格式：Clash / Clash Verge Rev 使用 `/clash.yaml`，v2rayN 使用 `/v2ray`。Clash 客户端需使用支持 XHTTP 和 Snell v6 的 Mihomo 版本（XHTTP 至少 1.19.22，Snell v6 至少 1.19.34）。旧内核会报 `proxy 1: snell version error: 6` 并导致整个 Clash 订阅导入失败，更新内核即可。v2rayN 需要使用支持 XHTTP（`stream-one`）和 AnyTLS 的较新版本。
5. Alpine 上提供订阅 HTTP 服务的程序来自 `busybox-extras` 包，脚本会自动安装；老版本升级脚本后请更新脚本并重启订阅服务。
6. 如果 `subscription.info` 里的 IP 是 `10.x`、`172.16-31.x`、`192.168.x` 或 `127.x`，说明公网 IP 检测失败。请先确认服务器能访问外网，再重新生成链接。NAT 机的回程公网 IP 与入站公网 IP 不同时，把实际入站 IP 写入 `/etc/sing-box/server-ip`，再执行 `/etc/sing-box/generate-links.sh` 并重启订阅服务。
7. 如果服务器只有 IPv6 或 IPv4 被墙：进入 `sb` → `[9] V4/V6订阅切换`，选择 `[2] 使用 IPv6`。脚本会重新生成分享链接、订阅并用 IPv6 绑定订阅 HTTP 服务；之后使用新的 `[IPv6]` 订阅地址。订阅端口仍需要在 IPv6 防火墙中放行。
8. 还分不清是客户端还是网络问题时，从外网执行 `curl -v "http://<IP>:<PORT>/<TOKEN>/clash.yaml"`：返回 200 且能看到 `mixed-port` 是客户端版本/导入方式问题；连接超时是端口映射或防火墙问题；返回 404 检查 token 是否来自最新的 `/etc/sing-box/subscription.info`。
