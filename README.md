# sing-box 五协议部署：Vless-tcp-reality-enc / Vless-xhttp-reality-enc / Snell v6 / AnyTLS / Hysteria2

附加功能：Argo 隧道（VLESS-WS）与 WARP 分流。内存低于 128MB 自动使用低内存裁剪内核，128MB 及以上使用完整版内核。

当前 `sb.sh` 版本：`2026.12.26.46`；`acme.sh` 为 `2026.12.26.11`

| 文件 | 用途 |
| --- | --- |
| `sb.sh` | 轻量入口，供 `sh -c "$(wget -qO- ...)"` 下载并执行完整脚本 |
| `sb-core.sh` | 完整安装 / 管理脚本（安装后保存为 `/usr/local/bin/sb.sh`） |
| `acme.sh` | 可选的真实证书工具 |
| `server.json` | 手动部署示例：服务端完整配置，五个入站同时启用 |
| `client.json` | 手动部署示例：sing-box 客户端配置（不参与订阅输出） |
| `README.md` | 本说明 |

## 一键安装

在 Alpine / Debian / Ubuntu 上以 root 运行（使用系统自带 `sh` 与 `wget`，不需要 bash）：

```bash
SB_AUTO_INSTALL=1 sh -c "$(wget -qO- 'https://github.com/MilliePeterso/sb/raw/main/sb.sh')"
```

如果系统只有 curl：

```bash
SB_AUTO_INSTALL=1 sh -c "$(curl -fsSL 'https://github.com/MilliePeterso/sb/raw/main/sb.sh')"
```

> 上述命令始终按自动安装流程运行：`SB_AUTO_INSTALL=1` 会强制自动安装/补齐，按内存自动选择内核，采用自签证书、默认 SNI、Hysteria2 不限速；只有需要新增协议时手动输入端口，其余保持默认。首次安装或已有安装都会走该流程；已有 `/etc/sing-box/config.json` 时会先备份到 `/etc/sing-box.backup.<时间>.<pid>`，已有协议文件会跳过而不是删除。需要逐项选择时，去掉 `SB_AUTO_INSTALL=1` 并改用 `SB_INTERACTIVE=1` 重跑。管理面板请使用 `sb`，不要再次粘贴安装命令。安装完成或组件更新后会自动重启服务，使回国流量屏蔽等配置立即生效。
>
> `sb.sh` 是轻量入口：它会先下载完整脚本 `sb-core.sh` 到临时文件后执行，安装完成后完整脚本保存为 `/usr/local/bin/sb.sh`。使用 `sh -c "$(wget ...)"` 可兼容 Alpine 的 busybox ash 并保留端口输入；不要改成 `curl | sh`，否则端口提问会读取脚本内容而不是终端。

之后也可输入 `sb` 进入管理面板：

```bash
sb
```

脚本会创建 `sb` 命令；安装时按内存自动选择内核：低于 128MB 下载 [sing-box-extended-lite](https://github.com/MANCrimSon/sing-box-extended-lite)，128MB 及以上下载 [sing-box-extended](https://github.com/shtorm-7/sing-box-extended)，并部署 Vless-tcp-reality-enc、Vless-xhttp-reality-enc、Snell v6、AnyTLS、Hysteria2；同时准备 Argo 隧道组件（VLESS-WS）。

自动化安装可用 `SB_KERNEL=lite` 或 `SB_KERNEL=full` 强制指定内核模式；不设置时按内存自动识别（NAT 内存读数异常时也可强制指定）。

## 管理面板

上述带 `SB_AUTO_INSTALL=1` 的安装命令始终按自动流程安装/补齐；管理面板使用 `sb` 进入。顶部显示系统与虚拟化、内核/模式、本地 IPv4/IPv6、服务器地区、回国流量屏蔽、节点数、Argo 状态和 WARP 分流状态；完整模式下本地 IP 与服务器地区在后台刷新，低内存模式使用本地/缓存信息避免额外网络进程。菜单：
`1. 安装sing-box`、`2. 卸载sing-box`、`3. 节点信息｜订阅`、`4. V4/V6订阅切换`、`5. Argo隧道管理`、`6. 回国流量屏蔽`、`7. WARP分流管理`、`8. 证书管理`、`9. 更新/切换内核`、`10. 更新脚本`。

安装时会保存检测到的完整地区；面板优先保留最近一次完整的国家/地区/城市结果；网络探测失败时不会用国家代码覆盖，而会显示完整英文国名。

自动安装会安装全部五个核心协议：自签证书、默认 SNI、Hysteria2 不限速、需要新增协议时端口手动填写；确认非 CN 出口时开启回国流量屏蔽（检测失败默认关闭）。需要逐项确认时，去掉 `SB_AUTO_INSTALL=1` 并使用 `SB_INTERACTIVE=1`。IPv4/IPv6 自动选择（默认 IPv4）。安装完成后还会准备 Argo 隧道组件；低内存模式不会自动启动它。

## 低内存模式（低于 128MB）

- 安装时内存低于 128MB 会自动使用 `sing-box-extended-lite`，当前五个核心协议全部保留；它不含 gVisor，因此 WARP 不可用。128MB 及以上自动使用 `sing-box-extended` 完整模式，也可在菜单 `9` 手动切换。
- 内存识别会参考容器 cgroup 与 OpenVZ 内存上限；cgroup/OpenVZ 以 128MB 为界，等于或大于使用完整版；MemTotal 不含内核/固件保留，仍以 112MiB 作为名义 128MB 的下界。
- 低内存模式下 Argo 的 `cloudflared` 组件和 `VLESS-Argo` 入站仍会安装，但不会自动启动，也不会设置为开机自启；需要时可在菜单 `5` 手动启动（低内存机器不建议启动）。
- 内存设置：`GOMEMLIMIT=24MiB`、下载限速 2m、OOM score 800、watchdog；低内存模式不后台联网探测，也不为检测 WARP 启动 `sing-box version`。
- 菜单 `9` 可在 `sing-box-extended-lite` 与 `sing-box-extended` 之间更新/切换；切换到低内存模式时会停止 Argo 并关闭其开机自启（之后可在菜单 `5` 手动启动）；切回完整模式后可手动启动 Argo。存在 WARP 配置时会先确认并移除。

## Argo 隧道

- `5. Argo隧道管理`：启动、停止、重启、添加固定隧道、切换回临时隧道、自动扫描可用临时域名。
- 安装时自动准备 `cloudflared` 和本机 `VLESS + WebSocket` 入站（仅监听 `127.0.0.1:8001`，由 Cloudflare Tunnel 回源；2026.12.26.42 起由 VMess-WS 升级为 VLESS-WS，端口、WS path `/vmess-argo` 与 UUID 均不变，Cloudflare 后台配置不用改）。低内存模式准备组件但不自动启动、不设置开机自启；完整模式自动启动。
- 临时隧道由后台守护循环自动创建并扫描：优先使用 cloudflared `auto` 协议，失败时在 `auto / http2 / quic` 之间轮换；只有日志出现隧道域名、连接已注册且域名 DNS 已发布后才写入节点。失败会自动重建重试；启动、重启、开机或断线后都会自动刷新 `VLESS-Argo` 节点和订阅。
- 固定隧道 token 可直接粘贴 Cloudflare 安装命令自动提取；切换前会验证隧道就绪（Registered + 域名可解析），失败恢复旧配置不发布节点。Cloudflare 后台 Public Hostname 请指向 `http://127.0.0.1:8001`（实际回源端口以菜单提示为准）。
- Argo 菜单 `7` 可设置优选域名/IP（CFIP/CFPORT，默认关闭）：节点 server 改用优选值，host/sni 仍为隧道域名，链接与 Clash 订阅同步生效。
- 固定隧道支持 token 或 JSON 凭据；需要先在 Cloudflare 把对应域名指向该隧道。
- 没有可用的 Argo 域名时不会生成 `VLESS-Argo` 节点。
- 协议升级说明：VLESS 本身不加密（`encryption=none`），靠 Cloudflare 边缘 TLS，避免 VMess 与 TLS 双层加密，也不依赖客户端时间同步，与核心协议统一为 VLESS 族。存量机器更新脚本（面板选 `10`）时入站自动迁移为 VLESS 并刷新链接/订阅，客户端需更新一次订阅；旧 VMess 节点在迁移后失效。内部入站文件名/tag 与 WS path 保留 `vmess-argo` 字样仅为存量兼容，不影响使用。

## WARP 分流

- `7. WARP分流管理`：按服务添加或删除 WARP 分流规则；也可添加自备 socks5/http 落地出站并设置全局出站（route.final，默认直连，不改 WARP 规则；低内存模式下自备出站仍可用）。
- 需要完整模式 `sing-box-extended`（含 gVisor 和内置 WARP endpoint）；请先在面板选 `9. 更新/切换内核` 切换为完整模式。
- WARP 配置由内核自动向 Cloudflare 注册，首次启用需访问 Cloudflare API；配置缓存到 `/etc/sing-box/cache.db`。
- 支持 OpenAI、Claude、Gemini、Google、TikTok、Twitter、YouTube、Netflix、Telegram。
- 命中的流量经 `wireguard-out`（Cloudflare WARP WireGuard）发出，其他流量继续直连。
- 配置保存在 `/etc/sing-box/warp-endpoints.json` 与 `/etc/sing-box/warp-route.json`。

## 端口与订阅

核心协议默认端口见下表；订阅端口固定为第一个核心协议节点端口的前一位（默认 TCP 40442），升级时已有节点端口不变。Argo 的本地 8001 端口不参与订阅端口计算。

`3. 节点信息｜订阅` 显示：

- Clash/Mihomo：`http://<服务器IP>:<订阅端口>/<token>/clash.yaml`（五个核心协议；Argo 可用时含 `VLESS-Argo`）
- v2ray：`http://<服务器IP>:<订阅端口>/<token>/v2ray`（Base64，不含 Snell v6；Argo 可用时含 `VLESS-Argo`）

节点顺序固定为 Vless-tcp-reality-enc → Vless-xhttp-reality-enc → Snell v6 → AnyTLS → Hysteria2 → VLESS-Argo（Argo 域名可用时）。Clash 的 `🖥️影音社交` 分组在 Argo 域名可用时也会包含 VLESS-Argo（排在核心协议之后）。订阅路径带随机 token，IPv6 地址自动加方括号。Clash 订阅另含 fake-ip DNS、GEOSITE/GEOIP/anti-AD 规则和故障切换组；故障切换组与 `🖥️影音社交` 组每 5 秒后台测速，并设 `max-failed-times: 1`，实际连接失败会更快触发健康检查，随后只在节点探测失败时按顺序切换，不按延迟高低改选。客户端需加载 GeoIP/GeoSite 数据库。客户端要求：Mihomo 1.19.34+；v2rayN 使用 Xray-core 25.9.5+（均需支持 XHTTP / VLESS Encryption）。

## 协议与混淆

| 协议 | 默认端口 | 混淆 / 伪装 |
| --- | --- | --- |
| Vless-tcp-reality-enc | TCP 40443 | REALITY + VLESS Encryption + Vision（`flow=xtls-rprx-vision`）；TCP 直连 |
| Vless-xhttp-reality-enc | TCP 40444 | REALITY + VLESS Encryption + Vision + XHTTP（`mode=auto`，path=`<UUID>-xh`） |
| Snell v6 | TCP 40445 | `mode: default` 流量塑形 |
| AnyTLS | TCP 40446 | TLS + AnyTLS 填充方案 |
| Hysteria2 | UDP 40447 | TLS + Salamander 混淆 |
| VLESS-Argo（附加） | 本机 TCP 8001（Cloudflare Tunnel 回源） | VLESS + WebSocket + TLS（Cloudflare 边缘，`encryption=none`） |

节点备注格式：`<出口国家简称>-<协议名>`。

## 内核要求

当前五个协议依赖扩展内核的 XHTTP、VLESS Encryption、Snell v6 等能力，官方 `sing-box` 不支持。内存低于 128MB 使用 `sing-box-extended-lite` 1.14.0+（当前五协议均支持，但不含 WARP/gVisor）；128MB 及以上使用完整版 `sing-box-extended` 1.14.0+。`sing-box version` 输出需包含 `extended`。

参考：[sing-box-extended](https://github.com/shtorm-7/sing-box-extended) · [sing-box-extended-lite](https://github.com/MANCrimSon/sing-box-extended-lite) · [Xray VLESS Encryption](https://xtls.github.io/config/inbounds/vless.html) · [Mihomo VLESS](https://wiki.metacubex.one/config/proxies/vless/)。

## 手动部署配置（可选）

`server.json` / `client.json` 仅作手动部署参考；使用 `sb.sh` 时凭据、证书、配置和服务会自动生成。手动使用时替换 `CHANGE_ME_*`、`YOUR_SERVER_IP`、UUID、路径和证书路径，并保持服务端与客户端一致。

```bash
sing-box generate uuid                      # UUID
sing-box generate reality-keypair           # REALITY / VLESS Encryption 密钥对，各节点分别生成
openssl rand -hex 8                         # ShortID
LC_ALL=C tr -dc 'A-Za-z0-9' </dev/urandom | head -c 32; echo  # PSK / 密码
```

- XHTTP 路径：`<UUID>-xh`；VLESS Encryption 服务端 `decryption` 用私钥，客户端 `encryption` 用公钥。
- 证书：支持自签、已有证书目录或 acme.sh 真实证书；自签时客户端 AnyTLS/Hysteria2 设 `insecure=true` 或固定证书。
- 校验/运行：`sing-box check -c server.json`、`sing-box run -c server.json`；客户端同理。
- 放行 TCP 40443-40446、UDP 40447；NAT 主机需映射订阅端口（默认 TCP 40442）。

## 说明

- 安装时内存低于 128MB 自动使用低内存模式：`sing-box-extended-lite`，保留五协议；Argo 不自动启动，WARP 需完整模式。
- 内存 128MB 及以上自动使用完整模式：`sing-box-extended`，支持 WARP 和自动启动 Argo；菜单 `9` 可手动切换内核。
- 内存使用 `GOMEMLIMIT=24MiB`、下载限速 2m、OOM score 800 和 watchdog；低内存机器不建议启动 Argo。
- 服务端默认拒绝访问私网和保留地址；默认伪装域 `www.analog.com`，可在 `8. 证书管理` 修改。
- Hysteria2 带宽默认留空不限速；更新脚本不会改变内核；参数变化后客户端需更新订阅。
- `server.json` / `client.json` 仅是手动部署示例。

## 本版升级要点（2026.12.26.46）

- sing-box 内存限制按有效内存分档（MemTotal 与 cgroup 上限取小，NAT 容器按实际配额）：64MB 档保持 `GOMEMLIMIT=24MiB`、`OOMScoreAdjust=800` 不变；128MB 档 `48MiB`、256MB 档 `96MiB`、512MB 档 `192MiB`、1GB 以上 `384MiB` 封顶，128MB 起 `OOMScoreAdjust=-200`（内存不足时优先保主力 sing-box，cloudflared 等次要进程先被回收）。此前一刀切 24MiB 在 128MB 完整内核 + WARP + 规则集下 GC 过于频繁。systemd / cron / Alpine local.d / 面板手动启动 / block-cn 重启全部按档生效，分档结果落盘 `gomemlimit`、`oom-score`。存量机器更新脚本后重启服务生效，客户端无感。

## 上一版升级要点（2026.12.26.45）

- 生成的 Clash/Mihomo 订阅默认只监听本机：`allow-lan: false` + `bind-address: "127.0.0.1"`，DNS 由 `0.0.0.0:1053` 改为 `127.0.0.1:1053`。此前局域网内任何设备都能无鉴权使用你的代理和 DNS；自用默认关闭，需要共享给局域网时在客户端把 `allow-lan` 改 `true` 并删掉 `bind-address`（订阅更新会覆盖本地修改）。存量机器更新脚本后客户端更新一次订阅生效。

## 上一版升级要点（2026.12.26.44）

- 服务端默认 DNS 由明文 UDP（1.1.1.1 / 8.8.8.8）升级为 DoH 三级自动接管：扩展内核的 `type: fallback` DNS 服务器（`dns-fallback`，`strategy: sequential`，总预算 10s）按 Cloudflare `https://1.1.1.1/dns-query`（`dns-1`）→ Google `https://8.8.8.8/dns-query`（`dns-2`）→ Quad9 无过滤版 `https://9.9.9.10/dns-query`（`dns-3`）顺序查询，故障自动换下一个，`dns.final` 指向 `dns-fallback`。均 IP 直连免 bootstrap 并校验 TLS 域名；sequential 平时只问 Cloudflare，不增加查询量。防 VPS 商家/上游窥探或劫持 UDP 53，NAT 机拦截 UDP 53 时走 443 更稳。存量机器更新脚本时仅迁移出厂默认 DNS，自定义 `dns.json` 不动；`server.json` 模板同步。

## 上一版升级要点（2026.12.26.43）

- Clash/Mihomo 订阅的「🛡️故障切换」与「🖥️影音社交」两个 fallback 组健康检查间隔由 5 秒改为 15 秒：兼顾故障切换速度与客户端耗电/探测流量，Argo 仅作备用时不必每 5 秒测一遍。存量机器更新脚本后客户端更新一次订阅生效。

## 上一版升级要点（2026.12.26.42）

- Argo 协议纯升级：VMess-WS → VLESS-WS。去双层加密（VLESS `encryption=none`，靠 Cloudflare 边缘 TLS）、不依赖客户端时间同步、与核心协议统一为 VLESS 族。回源端口 `127.0.0.1:8001`、WS path `/vmess-argo?ed=2560`、Argo 独立 UUID 全部不变，固定隧道 Public Hostname 与临时隧道配置均不用改。节点改名 `VLESS-Argo`，v2ray 链接改为 `vless://` 格式，Clash/Mihomo 改为 `type: vless` + `ws-opts`（含 `max-early-data: 2560`）；手动优选 CFIP/CFPORT 行为不变。存量机器面板选 `10` 更新脚本时入站自动迁移并刷新订阅，客户端请更新一次订阅。本版未改 WARP、自动扫描、订阅分发与五个核心协议。

## 上一版升级要点（2026.12.26.41）

- Reality dest/SNI 与证书 SNI 解耦（独立保存于 `/etc/sing-box/reality-sni`）：切 acme/外部真证书不再污染 Reality；已被污染的存量机器更新脚本时自动恢复。IP 证书按 IP SAN 解析 SNI，泛域名证书要求填写具体主机名，外部证书应用前校验有效期/配对/SAN 覆盖。
- Hysteria2 链接的 `pinSHA256` 只用于自签证书，真证书续期不再使链接失效；AnyTLS/Hy2 链接 `insecure` 与 `allowInsecure` 双写。存量自签证书更新时一次性轮换为本机 ECDSA P-384（旧证书有备份），请更新订阅。
- acme 申请失败自动恢复旧证书与 acme 状态；内层 acme.sh 客户端固定 3.1.8 并关闭自动升级。
- Argo：隧道域名 DNS 就绪才发布节点；固定隧道失败回滚；`max_early_data=2560` 服务端与 Clash 订阅补齐（含存量修复）；Argo 改用独立 UUID（更新后请更新订阅）；cloudflared 无校验下载默认拒绝（`SB_ALLOW_UNVERIFIED_CLOUDFLARED=1` 可放行）。
- 回国屏蔽 geoip-cn 规则集每周自动刷新（周一 04:17 cron，维护期间跳过）。
- 新增可选优选域名/IP（Argo 菜单 7，默认关闭）与自备 socks5/http 落地出站（分流菜单 3-5，默认不启用）。

## 2026.12.26.40 升级要点

- 内核 / cloudflared / jq 下载均按 GitHub Release 的 SHA-256 digest（或上游 `sha256sum.txt`）校验后才安装；校验失败保留原有组件。`cloudflared` 在更新脚本时会自动检查并升级到最新正式版。
- WARP 远程规则集由已弃用的 `download_detour` 迁移到 sing-box 1.14 的 `http_clients` / `route.default_http_client`（旧字段将于 1.16 移除）；已有 `warp-route.json` 会自动迁移。
- 默认 DNS 增加 1.14 的 `optimistic` 缓存与 `timeout: 5s`；WARP 的 cache file 增加 `store_dns`。自定义 `dns.json` 不会被改动。
- Hysteria2 显式写入 `bbr_profile: standard`（上游默认值）；Mihomo 订阅的 XHTTP 显式写入 `x-padding-bytes: "100-1000"`。
- 自签证书改为本机 openssl 生成 ECDSA P-384 私钥，远程证书服务仅在 openssl 不可用时兜底（其私钥由远程生成，存在留存风险）。
- `acme.sh` 的上游脚本固定到已审阅提交，不再跟随浮动的 `main` 分支执行。
- 系统依赖默认只补缺不升级；需要把依赖升到发行版仓库最新版时，运行前设置 `SB_UPGRADE_DEPS=1`。
- 内核仍按内存自动选择扩展版 / 裁剪版并动态获取最新正式版（截至 2026-12-26 为 `v1.14.10-extended-2.7.6`）；官方 sing-box 最新正式版为 `v1.14.11`，但官方内核不支持本脚本的 XHTTP / VLESS Encryption / Snell v6，故不切换。

## 订阅导入失败排查

1. 订阅端口需要单独放行：第一个节点端口的前一位（默认 TCP 40442）；NAT 主机要在服务商面板额外映射。
2. 确认订阅服务正在监听：

```bash
cat /etc/sing-box/subscription.info
ss -lntp | grep "$(cat /etc/sing-box/sub-port)"
```

3. Clash/Mihomo 使用 `/clash.yaml`（Mihomo 1.19.34+）；v2rayN 使用 `/v2ray`（Xray-core 25.9.5+）。版本过低会无法识别 XHTTP / VLESS Encryption 参数。
4. 如果 `subscription.info` 里的 IP 是 `10.x`、`172.16-31.x`、`192.168.x` 或 `127.x`，说明公网 IP 检测失败；把实际 IP 写入 `/etc/sing-box/server-ip` 后重新生成链接并重启订阅。仅有 IPv6 或被墙时，用 `4. V4/V6订阅切换` 切换。
