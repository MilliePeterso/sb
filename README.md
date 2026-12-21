# sing-box 五协议部署：Vless-tcp-reality-enc / Vless-xhttp-reality-enc / Snell v6 / AnyTLS / Hysteria2

当前 `sb.sh` 版本：`2026.12.21.5`；`acme.sh` 为 `2026.12.19.8`

| 文件 | 用途 |
| --- | --- |
| `sb.sh` | 一键安装 / 管理脚本（自动生成凭据和证书） |
| `acme.sh` | 可选的真实证书工具 |
| `server.json` | 手动部署示例：服务端完整配置，五个入站同时启用 |
| `client.json` | 手动部署示例：sing-box 客户端配置（不参与订阅输出） |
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

> 脚本体积约 139 KiB，请先下载到 `/tmp/sb.sh` 再执行；交互输入不会被下载过程占用。

部署完成后管理命令：

```bash
sb
```

脚本会创建 `sb` 命令，自动下载 [sing-box-extended-lite](https://github.com/MANCrimSon/sing-box-extended-lite)，并部署 Vless-tcp-reality-enc、Vless-xhttp-reality-enc、Snell v6、AnyTLS、Hysteria2。

## 管理面板

安装后输入 `sb` 进入。面板顶部显示系统、内核、处理器、虚拟化、BBR 算法、本地 IPv4/IPv6 地址、服务器地区，以及合并为一行的 Sing-box / 订阅服务 / 回国流量屏蔽状态；下方继续显示 sing-box 版本、运行模式、脚本版本、客户端地址和节点数。本地 IPv4/IPv6 在进入面板时检测，检测服务失败会回退 `/etc/sing-box/server-ip` 和网卡全局地址；服务器地区依次尝试 ipwho.is、ip-api.com、ip.fm，仍失败时回退 `/etc/sing-box/server-info` 中记录的国家代码，仍为空显示 `未知`。菜单按「节点管理 / 服务与网络 / 配置与更新 / 系统」分组，并使用 `[编号]` 与终端颜色显示。客户端地址可在 `[9] V4/V6订阅切换` 中切换 IPv4 / IPv6。

`[3] 服务状态` 全部以中文显示：运行模式、sing-box 主服务与订阅服务的运行状态、开机自启和进程号；不输出英文状态原文。

首次运行安装脚本时也会显示同样风格的部署标题，并依次引导内核、证书来源（脚本自签 / 已有证书目录 / 上游脚本申请真实证书）、回国流量屏蔽，随后直接安装全部五个协议。

`[7] 更新脚本` 只更新脚本和配套组件；面板中的 `sing-box 版本` 和 `脚本版本` 分别对应 sing-box 程序与脚本，`[7]` 不改变 `sing-box 版本`；sing-box 更新只在 `[6] 更新内核` 中进行。

## 端口与订阅

安装时自动添加全部五个协议（无需逐个选择）；仍需确认证书来源（可直接选证书申请）、起始端口、Hysteria2 带宽（默认留空不限速）和回国流量屏蔽等选项。端口按协议显示顺序默认分配：Vless-tcp-reality-enc 40443、Vless-xhttp-reality-enc 40444、Snell v6 40445、AnyTLS 40446、Hysteria2 40447（UDP）。已有节点的端口在升级脚本时保持不变；新顺序用于全新安装，旧安装补缺失协议时仍从下一个空闲端口开始。管理面板 `[1] 添加配置` 会自动补齐缺失协议（包括 Vless-tcp-reality-enc）；升级旧安装时会给已有 xhttp 节点补上 VLESS Encryption，并把两个 VLESS 节点同步为甬哥参数（Vision / XHTTP mode=auto / path=`<UUID>-xh` / 默认 padding），需要扩展内核 1.14 及以上。

本地 IP 订阅端口固定为**第一个端口的前一位**（默认 40442）。安装完成后，管理面板 `sb` → `[2] 分享链接 / 订阅` 会显示完整 URL：

- `Clash/Mihomo本地IP订阅地址：http://<服务器IP>:<订阅端口>/<token>/clash.yaml`：包含全部五个协议（含 Snell v6）
- Clash 代理组为 `🛡️故障切换`，类型 `fallback`；顺序固定为 Vless-tcp-reality-enc → Vless-xhttp-reality-enc → Snell v6 → AnyTLS → Hysteria2，只在当前节点健康检查失败时切换到下一个可用节点，不按延迟切换
- `🖥️影音社交` 分组，类型 `fallback`，顺序为 Hysteria2 → Vless-tcp-reality-enc → Vless-xhttp-reality-enc → Snell v6 → AnyTLS；Instagram、Telegram、TikTok、YouTube、Twitter 的 GEOSITE 规则命中该组
- 规则顺序：`GEOSITE,private,DIRECT` → `GEOIP,LAN,DIRECT,no-resolve` → `GEOSITE,category-ads-all,REJECT` → `RULE-SET,anti-AD,REJECT` → 五个影音社交 GEOSITE → `GEOSITE,CN,DIRECT` → `GEOIP,CN,DIRECT,no-resolve` → `MATCH,🛡️故障切换`
- Clash 订阅内置 fake-ip DNS：`default-nameserver` 为 `223.5.5.5` / `119.29.29.29`；`geosite:cn,private` 走阿里 / 腾讯 DoH，其他域名走 `1.1.1.1` / `8.8.8.8`；代理节点域名使用国内 DoH
- 内置 Anti-AD 广告规则集（`rule-providers.anti-AD`，Mihomo `.mrs` 格式，域名规则），命中后 `REJECT`；保留 `🛡️故障切换` 和 `🖥️影音社交` 两个分组
- 使用 GEOSITE / GEOIP 规则和 DNS 策略需要客户端加载 GeoIP / GeoSite 数据库，Mihomo 会自动下载
- `v2ray本地IP订阅地址：http://<服务器IP>:<订阅端口>/<token>/v2ray`：Base64 订阅，包含 Vless-tcp-reality-enc / Vless-xhttp-reality-enc / AnyTLS / Hysteria2

IPv6 地址会自动加上方括号，例如 `http://[2001:db8::1]:40442/<token>/clash.yaml`；v2ray 分享链接中的节点地址也会是 `@[2001:db8::1]:端口`。

订阅路径带随机 token，不会直接暴露在根路径。只保留 Clash 和 v2ray 两种订阅；Snell v6 没有通用 URI，因此只出现在 Clash 订阅中。

`sb` 面板 `[2] 分享链接 / 订阅`、安装完成后的节点信息和订阅内的节点顺序都按 `Vless-tcp-reality-enc → Vless-xhttp-reality-enc → Snell v6 → AnyTLS → Hysteria2` 输出；`🖥️影音社交` 分组仍以 Hysteria2 为首。

> `sb.sh` 会在 `/etc/sing-box` 动态生成凭据；下面的 `server.json` 和 `client.json` 是适合手动部署的静态配置示例。订阅只输出 Clash 和 v2ray 两种格式。

## 协议与混淆

| 协议 | 默认端口 | 混淆 / 伪装 |
| --- | --- | --- |
| Vless-tcp-reality-enc | TCP 40443 | REALITY + VLESS Encryption + Vision（`flow=xtls-rprx-vision`）；TCP 直连 |
| Vless-xhttp-reality-enc | TCP 40444 | REALITY + VLESS Encryption + Vision + XHTTP（`mode=auto`，path=`<UUID>-xh`） |
| Snell v6 | TCP 40445 | `mode: default` 流量塑形 |
| AnyTLS | TCP 40446 | TLS + AnyTLS 填充方案 |
| Hysteria2 | UDP 40447 | TLS + Salamander 混淆 |

节点备注格式为 `<出口国家简称>-<协议名>`，例如 `US-Vless-tcp-reality-enc`；分享链接、订阅节点和 `🛡️故障切换` 分组按上面的协议顺序排列，`🖥️影音社交` 分组仍以 Hysteria2 为首。

## 内核要求

必须使用支持 XHTTP 和 VLESS Encryption 的 `sing-box-extended`（推荐 `sing-box-extended-lite`）1.14.0 及以上。官方 sing-box 不支持 XHTTP，也不包含本脚本使用的 VLESS Encryption 字段；Snell v6 同样需要 1.14.0 及以上。

```bash
sing-box version
```

如果版本输出中没有 `extended`，服务器配置里的 XHTTP 入站会报 `unknown transport type: xhttp`，VLESS Encryption 字段也无法解析。

参考：

- Snell 入站：<https://singbox.ai/wiki/zh/configuration/inbound/snell/index.html>
- sing-box-extended：<https://github.com/shtorm-7/sing-box-extended>
- Xray VLESS Encryption 字段：<https://xtls.github.io/config/inbounds/vless.html>
- Mihomo VLESS（`encryption` / `xhttp`）：<https://wiki.metacubex.one/config/proxies/vless/>
- 甬哥 Argosbx 协议参数：<https://github.com/yonggekkk/argosbx>

## 手动部署配置（可选）

> 以下 `server.json` / `client.json` 章节仅用于手动部署参考；使用 `sb.sh` 安装时，凭据、证书、入站配置和服务都由脚本自动生成，不需要编辑这两个示例文件。

两个 JSON 里所有以 `CHANGE_ME_`、`YOUR_SERVER_IP` 开头的值，以及示例 UUID、路径、端口、证书路径，都要改成自己的真实值。

这两个示例同样需要 `sing-box-extended` 1.14.0 及以上（支持 XHTTP 与 VLESS Encryption）。

| 位置 | 需要替换 |
| --- | --- |
| `server.json` / `client.json` | `CHANGE_ME_REALITY_PRIVATE_KEY_TCP`（仅服务端）→ TCP 节点 REALITY 私钥；`CHANGE_ME_REALITY_PUBLIC_KEY_TCP`（仅客户端）→ 对应公钥 |
| `server.json` / `client.json` | `CHANGE_ME_REALITY_PRIVATE_KEY_XHTTP`（仅服务端）→ XHTTP 节点 REALITY 私钥；`CHANGE_ME_REALITY_PUBLIC_KEY_XHTTP`（仅客户端）→ 对应公钥 |
| `server.json` / `client.json` | `CHANGE_ME_VLESS_TCP_PRIVATE_KEY`（仅服务端）→ VLESS Encryption 私钥；`CHANGE_ME_VLESS_TCP_PUBLIC_KEY`（仅客户端）→ 对应公钥 |
| `server.json` / `client.json` | `CHANGE_ME_VLESS_XHTTP_PRIVATE_KEY`（仅服务端）→ VLESS Encryption 私钥；`CHANGE_ME_VLESS_XHTTP_PUBLIC_KEY`（仅客户端）→ 对应公钥 |
| 多处 | `00000000-0000-0000-0000-000000000002`（TCP）/ `00000000-0000-0000-0000-000000000001`（XHTTP）→ 各自的新 UUID |
| 多处 | `fedcba9876543210`（TCP）/ `0123456789abcdef`（XHTTP）→ 新的 ShortID（16 位十六进制） |
| 两处 | `00000000-0000-0000-0000-000000000001-xh` → XHTTP 路径（由 XHTTP 节点 UUID 派生，客户端和服务端必须一致） |
| 两处 | `CHANGE_ME_SNELL_V6_PSK_0123456789` → 12–255 字节的 PSK |
| 两处 | `CHANGE_ME_ANYTLS_PASSWORD_0123456789` → AnyTLS 密码 |
| 两处 | `CHANGE_ME_HYSTERIA2_PASSWORD_0123456789` → Hysteria2 认证密码 |
| 两处 | `CHANGE_ME_SALAMANDER_PASSWORD_0123456789` → Hysteria2 混淆密码 |
| 仅客户端 | `YOUR_SERVER_IP` → 服务器 IP 或域名 |
| 服务端 | `/etc/sing-box/acme/fullchain.pem` / `privkey.pem` → 真实证书路径（使用自签证书时为 `/etc/sing-box/cert/<域名>.crt` / `.key`）；`example.com` → 证书域名 |

### 生成凭据

```bash
# UUID
sing-box generate uuid

# REALITY 密钥对：PrivateKey 填服务端，PublicKey 填客户端
sing-box generate reality-keypair

# VLESS Encryption 的 X25519 认证密钥对：服务端 decryption 用 PrivateKey，客户端 encryption 用 PublicKey
sing-box generate reality-keypair
# 服务端 decryption 写成：mlkem768x25519plus.native.600s.<PrivateKey>
# 客户端 encryption 写成：mlkem768x25519plus.native.0rtt.<PublicKey>

# ShortID：取前 16 个十六进制字符
openssl rand -hex 8

# 32 位随机 PSK / 密码（Snell、AnyTLS、Hysteria2 可分别生成）
LC_ALL=C tr -dc 'A-Za-z0-9' </dev/urandom | head -c 32; echo

# XHTTP 路径由 XHTTP 节点 UUID 派生：<UUID>-xh（无需单独生成）
```

UUID、REALITY 密钥、VLESS Encryption 密钥对、ShortID、XHTTP 路径（`<UUID>-xh`）、PSK 和各协议密码在服务端与客户端必须一致；脚本会为每个节点分别生成 REALITY 密钥、VLESS Encryption 密钥、UUID 和 ShortID。

### 证书

AnyTLS 和 Hysteria2 需要 TLS 证书。`sb.sh` 在安装时会提示证书来源：

- `[1]` 脚本自签（默认，100 年，可自定义域名 / IP）：`/etc/sing-box/cert/<域名>.crt` / `.key`
- `[2]` 使用已有证书目录：递归查找 `fullchain.pem` + `privkey.pem`
- `[3]` 申请真实证书：运行仓库里的 `acme.sh`（80 端口 / DNS API 验证），证书保存到 `/etc/sing-box/acme/fullchain.pem` / `privkey.pem`

安装后可在面板 `[5] 证书管理` 随时重新申请、切换已有证书目录或恢复自签证书；切换后脚本会自动更新节点证书路径、写入 `cert-source.conf` 并重启服务。真实证书续期由 acme.sh 的 cron 完成，续期后自动重启 sing-box。

手动使用 `server.json` / `client.json` 时，请把证书路径和 `server_name` 改成实际值；示例按真实证书配置，客户端 AnyTLS / Hysteria2 的 `"insecure"` 为 `false`。如果改用自签证书，证书路径改为 `/etc/sing-box/cert/<域名>.crt` / `.key`，并把客户端 AnyTLS / Hysteria2 的 `"insecure"` 设为 `true`（或导入证书并固定）。

### 手动服务端示例

```bash
# 替换占位符并确认证书路径后校验
sing-box check -c server.json

# 前台运行测试
sing-box run -c server.json
```

需要放行的端口：

- TCP 40443（Vless-tcp-reality-enc）
- TCP 40444（Vless-xhttp-reality-enc）
- TCP 40445（Snell v6）
- TCP 40446（AnyTLS）
- UDP 40447（Hysteria2）
- TCP 40442（订阅，默认值为第一个端口的前一位）

NAT 小鸡要在服务商面板分别做 TCP / UDP 端口映射。Vless-tcp-reality-enc、Vless-xhttp-reality-enc、Snell v6、AnyTLS 走 TCP，Hysteria2 走 UDP，订阅服务走 TCP（默认 40442）。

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

### 手动客户端示例

```bash
sing-box check -c client.json
sing-box run -c client.json
```

- 本地混合代理入口：`127.0.0.1:10808`（HTTP 和 SOCKS5）
- `selector` 默认选择 `vless-tcp-reality-enc`（与故障切换顺序一致）；可在 sing-box 客户端的出站选择中切换为 `vless-xhttp-reality-enc`、`snell`、`anytls` 或 `hysteria2`
- `vless-tcp-reality-enc` 和 `vless-xhttp-reality-enc` 都启用了 VLESS Encryption 与 Vision，客户端必须保留 `encryption` 和 `flow=xtls-rprx-vision` 字段，并使用支持这些字段的内核
- `vless-xhttp-reality-enc` 使用 `mode=auto`、空 host、路径 `<UUID>-xh`；不携带自定义 XHTTP padding 参数
- Snell v6 没有通用分享 URI，本配置直接使用 `snell` 出站
- 客户端支持多出站时，五个协议可同时保留；只用一个时删除其余出站即可

## 说明

- 服务端路由默认拒绝访问私网和保留地址（`route.rules` 第一条 `ip_is_private` 拒绝规则），避免客户端借服务器探测其内网；需要访问服务器内网的场景可删掉该条规则后重启。
- 手动 sing-box 客户端会把 `localhost`、`.local` 和私网目标直连，其余流量走 `proxy`；同时启用 `cache_file` 记住切换后的出站选择（默认在当前工作目录生成 `cache.db`）。
- Debian/Ubuntu 未运行 systemd 时，脚本回退到 crontab 自启并直接启动服务；系统没有 cron 时当前会话仍会启动服务，重启后需要手工拉起。
- 两个 VLESS 协议参数对齐甬哥 Argosbx：`flow=xtls-rprx-vision`、XHTTP `mode=auto`、路径 `<UUID>-xh`、host 留空、不显式设置 ALPN、不启用自定义 padding 混淆；sing-box 必需的 `x_padding_bytes` 固定为 `100-1000`（与 Xray 默认一致，Clash/v2ray 客户端使用默认 padding）。Snell `reuse=false`，AnyTLS 使用 `stop=2` / `100-200` padding、服务端 `h2` / `http/1.1` ALPN、空闲检查 30 秒并预热 5 条空闲会话，Hysteria2 分享链接包含 `alpn=h3` 与证书指纹、默认不写带宽等。
- 两个 VLESS 节点都启用了 VLESS Encryption 与 Vision：服务端 `decryption` 为 `mlkem768x25519plus.native.600s.<X25519 私钥>`，客户端 `encryption` 为 `mlkem768x25519plus.native.0rtt.<X25519 公钥>`；它与 REALITY 的 `support-x25519mlkem768` 是不同字段。
- 更新脚本时，旧的 xhttp 入站会自动写入 `decryption`，并把两个 VLESS 节点同步为甬哥参数（Vision、XHTTP `mode=auto`、path=`<UUID>-xh`、默认 padding，并移除旧的 `alpn` / `host` / 自定义 padding 字段）；客户端 `VLESS_ENCRYPTION` 保存到 `/etc/sing-box/info/xhttp`。如果内核低于 1.14 会保留原配置并提示先在面板 `[6]` 更新内核。新的 Vless-tcp-reality-enc 通过面板 `[1] 添加配置` 补齐；客户端需要更新订阅后才会看到新节点和新的加密/ Vision 参数。
- 服务端默认使用双 DNS：`1.1.1.1` 和 `8.8.8.8`；面板不提供 DNS 修改入口。
- 更新脚本/组件时，依赖已齐全则跳过包管理器；配置校验前会暂停正在运行的 sing-box，校验后再由启动流程拉起，避免 64MB 机器同时运行两个 sing-box 进程触发 OOM。
- 脚本更新先下载到临时文件，通过语法和版本校验后再原子替换；下载或校验失败时保留原脚本。
- systemd 的 sing-box 服务同样设置 `GOMEMLIMIT=24MiB` 和 `OOMScoreAdjust=800`，与 cron/直连启动模式的内存限制保持一致。
- 服务运行中且版本记录缺失时，更新检测和面板不会额外拉起 `sing-box version`，避免再启动第二个内核进程占用内存。
- systemd 与 crontab 自启入口互斥；cron watchdog 在维护锁中的进程仍存活时不会拉起服务，避免更新期间重复启动。
- v2ray 订阅里的 VLESS-XHTTP 链接不再携带自定义 XHTTP padding/`extra`；客户端使用 Xray/Mihomo 默认的 `100-1000` padding，服务端 `x_padding_bytes` 使用相同的默认值。
- `server.json` 中 Snell 使用单用户 PSK 模式；多用户需按 Snell 文档增加 `users[].userkey` 并在客户端填写 `userkey`
- `mode: "default"` 是 Snell v6 的默认流量塑形；`unsafe-raw` 会失去 v6 的混淆效果
- Hysteria2 客户端必须同时填写 `obfs: salamander` 和对应 `obfs-password`
- Hysteria2 默认不写带宽（留空），由 BBR 自动探测吞吐，能跑多少用多少；只有上下行都填写带宽时才会限速并同步到 Clash 配置
- Vless-xhttp-reality-enc 的 `x_padding_bytes` 固定为 `100-1000`（sing-box 必填且与 Xray 默认一致）；其余 padding 混淆参数不再启用
- 默认伪装域统一为 `www.analog.com`：用于 Vless-tcp-reality-enc / Vless-xhttp-reality-enc 的 REALITY SNI / 握手目标，以及 AnyTLS、Hysteria2 自签证书的 SNI；可在面板 `[5] 证书管理` 修改证书域名 / SNI（Reality 握手域名需支持 TLS 1.3）
- 修改后，现有节点配置中的证书路径、Reality SNI / 握手目标和订阅内容会自动同步；客户端更新订阅即可使用新参数，无需新建或重置节点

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

4. 导入时区分格式：Clash / Clash Verge Rev 使用 `/clash.yaml`，v2rayN 使用 `/v2ray`。Clash 客户端需使用 Mihomo 1.19.34 及以上（XHTTP 至少 1.19.22，VLESS Encryption 至少 1.19.13，Snell v6 至少 1.19.34）；内核版本过低会报 `proxy 1: snell version error: 6` 或无法识别 `encryption` / `flow` 字段，并可能导致整个 Clash 订阅导入失败，更新内核即可。v2rayN 需要使用 Xray-core 25.9.5+，并支持 XHTTP（`mode=auto`）、VLESS Encryption 与 Vision。
5. Alpine 上提供订阅 HTTP 服务的程序来自 `busybox-extras` 包，脚本会自动安装。
6. 如果 `subscription.info` 里的 IP 是 `10.x`、`172.16-31.x`、`192.168.x` 或 `127.x`，说明公网 IP 检测失败。请先确认服务器能访问外网，再重新生成链接。NAT 机的回程公网 IP 与入站公网 IP 不同时，把实际入站 IP 写入 `/etc/sing-box/server-ip`，再执行 `/etc/sing-box/generate-links.sh` 并重启订阅服务。
7. 如果服务器只有 IPv6 或 IPv4 被墙：进入 `sb` → `[9] V4/V6订阅切换`，选择 `[2] 使用 IPv6`。脚本会重新生成分享链接、订阅并用 IPv6 绑定订阅 HTTP 服务；之后使用新的 `[IPv6]` 订阅地址。订阅端口仍需要在 IPv6 防火墙中放行。
8. 还分不清是客户端还是网络问题时，从外网执行 `curl -v "http://<IP>:<PORT>/<TOKEN>/clash.yaml"`：返回 200 且能看到 `port: 7890` 是客户端版本/导入方式问题；连接超时是端口映射或防火墙问题；返回 404 检查 token 是否来自最新的 `/etc/sing-box/subscription.info`。
