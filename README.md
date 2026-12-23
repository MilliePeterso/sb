# sing-box 五协议部署：Vless-tcp-reality-enc / Vless-xhttp-reality-enc / Snell v6 / AnyTLS / Hysteria2

附加功能：Argo 隧道（VMess-WS）与 WARP 分流。默认使用低内存裁剪内核，保留当前五协议；完整版内核可选。

当前 `sb.sh` 版本：`2026.12.22.23`；`acme.sh` 为 `2026.12.19.9`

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
sh -c "$(wget -qO- https://github.com/MilliePeterso/sb/raw/main/sb.sh)"
```

如果系统只有 curl：

```bash
sh -c "$(curl -fsSL https://github.com/MilliePeterso/sb/raw/main/sb.sh)"
```

> 首次运行会直接安装 sing-box（内核、依赖、五个核心协议并准备 Argo 隧道）。安装时选择运行模式：默认 `1` 为低内存模式（`sing-box-extended-lite`，适合 64MB 机器，Argo 不自动启动）；`2` 为完整模式（`sing-box-extended`，含 gVisor/WARP，自动启动 Argo）。已安装时重新运行该命令会自动刷新 `sb.sh`、`sb` 和 `sing-box-manager`，清理旧入口、旧临时文件和未被引用的旧证书残留后直接进入管理面板，不会改动已部署配置。
>
> `sb.sh` 是轻量入口：它会先下载完整脚本 `sb-core.sh` 到临时文件后执行，安装完成后完整脚本保存为 `/usr/local/bin/sb.sh`。使用 `sh -c "$(wget ...)"` 可兼容 Alpine 的 busybox ash 并保留终端交互输入；不要改成 `curl | sh`，否则安装过程中的提问会读取脚本内容而不是终端。

之后也可输入 `sb` 进入管理面板：

```bash
sb
```

脚本会创建 `sb` 命令；安装时默认下载 [sing-box-extended-lite](https://github.com/MANCrimSon/sing-box-extended-lite)，完整模式下载 [sing-box-extended](https://github.com/shtorm-7/sing-box-extended)，并部署 Vless-tcp-reality-enc、Vless-xhttp-reality-enc、Snell v6、AnyTLS、Hysteria2；同时准备 Argo 隧道组件（VMess-WS）。

自动化安装可用 `SB_KERNEL=lite` 或 `SB_KERNEL=full` 跳过内核选择；不带该变量时首次安装默认低内存模式。

## 管理面板

首次运行安装命令会直接安装；已安装时再次运行命令会进入管理面板，之后输入 `sb` 也可进入。顶部显示系统与虚拟化、内核/模式、本地 IPv4/IPv6、服务器地区、回国流量屏蔽、节点数、Argo 状态和 WARP 分流状态；完整模式下本地 IP 与服务器地区在后台刷新，低内存模式使用本地/缓存信息避免额外网络进程。菜单：
`1. 安装sing-box`、`2. 卸载sing-box`、`3. 节点信息｜订阅`、`4. Argo隧道管理`、`5. V4/V6订阅切换`、`6. 回国流量屏蔽`、`7. WARP分流管理`、`8. 证书管理`、`9. 更新/切换内核`、`10. 更新脚本`。

首次运行会自动安装全部五个核心协议，并确认证书来源、统一伪装域名 (SNI)、起始端口、Hysteria2 带宽和回国流量屏蔽；IPv4/IPv6 自动选择（默认 IPv4）。安装完成后还会准备 Argo 隧道组件；低内存模式不会自动启动它。

## 低内存模式（64MB）

- 首次安装时选 `1`（默认）使用 `sing-box-extended-lite`，当前五个核心协议全部保留；它不含 gVisor，因此 WARP 不可用。需要自动 Argo/WARP 的机器选 `2` 完整模式，或之后在菜单 `9` 切换。
- 旧版 lite 内核也曾把类型写成 `extended`；升级后脚本会根据内核二进制中的 gVisor 构建标签自动迁移为 `extended-lite`，不会误启用 WARP。
- 低内存模式下 Argo 的 `cloudflared` 组件和 `VMess-Argo` 入站仍会安装，但不会自动启动，也不会设置为开机自启；需要时可在菜单 `4` 手动启动（cloudflared 额外占用约 34MB，64MB 机器不建议启动）。
- 继承 loser641 方案的内存策略：Go 进程 `GOMEMLIMIT=24MiB`、下载限速 2m、OOM score 800、工作目录避开 tmpfs 大文件、watchdog 拉起；面板低内存模式不后台联网探测，也不为判断 WARP 支持而启动 `sing-box version`，避免额外的进程峰值。
- 实测（arm64，空闲入站、`GOMEMLIMIT=24MiB` 启动峰值）：`sing-box-extended-lite` 约 40MB，完整 `sing-box-extended` 约 63MB；单独 `cloudflared` 启动峰值约 34MB。因此 64MB 机器应保持默认低内存模式，并且不要启动 Argo。
- 菜单 `9` 可在 `sing-box-extended-lite` 与 `sing-box-extended` 之间更新/切换；切换到低内存模式时会停止 Argo 并关闭其开机自启（之后可在菜单 `4` 手动启动）；切回完整模式不会自动启动 Argo，需要时请在菜单 `4` 启动。存在 WARP 配置时会先确认并移除 WARP 配置，避免新内核运行 WARP 失败。

## Argo 隧道

- `4. Argo隧道管理`：启动、停止、重启、添加固定隧道、切换回临时隧道、自动扫描可用临时域名。
- 安装时自动准备 `cloudflared` 和本机 `VMess + WebSocket` 入站（仅监听 `127.0.0.1:8001`，由 Cloudflare Tunnel 回源）。低内存模式准备组件但不自动启动、不设置开机自启；完整模式自动启动。
- 临时隧道由后台守护循环自动创建并扫描：优先使用 cloudflared `auto` 协议，失败时在 `auto / http2 / quic` 之间轮换；只有日志出现隧道域名且连接已注册后才写入节点。失败会自动重建重试；启动、重启、开机或断线后都会自动刷新 `VMess-Argo` 节点和订阅。
- 固定隧道支持 token 或 JSON 凭据；需要先在 Cloudflare 把对应域名指向该隧道。
- 没有可用的 Argo 域名时不会生成 `VMess-Argo` 节点。

## WARP 分流

- `7. WARP分流管理`：按服务添加或删除 WARP 分流规则。
- 需要完整模式 `sing-box-extended`（含 gVisor 和内置 WARP endpoint）；请先在面板选 `9. 更新/切换内核` 切换为完整模式。
- WARP 配置由内核自动向 Cloudflare 注册，首次启用需访问 Cloudflare API；配置缓存到 `/etc/sing-box/cache.db`。
- 支持 OpenAI、Claude、Gemini、Google、TikTok、Twitter、YouTube、Netflix、Telegram。
- 命中的流量经 `wireguard-out`（Cloudflare WARP WireGuard）发出，其他流量继续直连。
- 配置保存在 `/etc/sing-box/warp-endpoints.json` 与 `/etc/sing-box/warp-route.json`。

## 端口与订阅

核心协议默认端口见下表；订阅端口固定为第一个核心协议节点端口的前一位（默认 TCP 40442），升级时已有节点端口不变。Argo 的本地 8001 端口不参与订阅端口计算。

`3. 节点信息｜订阅` 显示：

- Clash/Mihomo：`http://<服务器IP>:<订阅端口>/<token>/clash.yaml`（五个核心协议；Argo 可用时含 `VMess-Argo`）
- v2ray：`http://<服务器IP>:<订阅端口>/<token>/v2ray`（Base64，不含 Snell v6；Argo 可用时含 `VMess-Argo`）

节点顺序固定为 Vless-tcp-reality-enc → Vless-xhttp-reality-enc → Snell v6 → AnyTLS → Hysteria2 → VMess-Argo（Argo 域名可用时）。订阅路径带随机 token，IPv6 地址自动加方括号。Clash 订阅另含 fake-ip DNS、GEOSITE/GEOIP/anti-AD 规则和故障切换组，客户端需加载 GeoIP/GeoSite 数据库。客户端要求：Mihomo 1.19.34+；v2rayN 使用 Xray-core 25.9.5+（均需支持 XHTTP / VLESS Encryption）。

## 协议与混淆

| 协议 | 默认端口 | 混淆 / 伪装 |
| --- | --- | --- |
| Vless-tcp-reality-enc | TCP 40443 | REALITY + VLESS Encryption + Vision（`flow=xtls-rprx-vision`）；TCP 直连 |
| Vless-xhttp-reality-enc | TCP 40444 | REALITY + VLESS Encryption + Vision + XHTTP（`mode=auto`，path=`<UUID>-xh`） |
| Snell v6 | TCP 40445 | `mode: default` 流量塑形 |
| AnyTLS | TCP 40446 | TLS + AnyTLS 填充方案 |
| Hysteria2 | UDP 40447 | TLS + Salamander 混淆 |
| VMess-Argo（附加） | 本机 TCP 8001（Cloudflare Tunnel 回源） | VMess + WebSocket + TLS（Cloudflare 边缘） |

节点备注格式：`<出口国家简称>-<协议名>`。

## 内核要求

当前五个协议依赖扩展内核的 XHTTP、VLESS Encryption、Snell v6 等能力，官方 `sing-box` 不支持。默认低内存模式使用 `sing-box-extended-lite` 1.14.0+（当前五协议均支持，但不含 WARP/gVisor）；WARP 需要完整版 `sing-box-extended` 1.14.0+。`sing-box version` 输出需包含 `extended`。

低内存模式采用扩展裁剪内核而不是会移除 Snell/XHTTP/VLESS Encryption 的普通 `sing-box-lite`，以保留当前配置；WARP/gVisor 相关功能只在完整模式提供。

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

- 服务端默认拒绝访问私网和保留地址；需要访问服务器内网时删除 `ip_is_private` 规则后重启。
- VLESS 节点参数：Vision、XHTTP `mode=auto`、`path=<UUID>-xh`、`x_padding_bytes=100-1000`；VLESS Encryption 与 REALITY 字段独立。
- 默认伪装域 `www.analog.com`，可在 `8. 证书管理` 修改；证书和域名修改会自动同步节点与订阅。
- Hysteria2 带宽默认留空不限速；上下行都填写时才限速。
- 更新脚本不会改变内核；内核更新/切换使用菜单 `9`，参数变化后客户端需更新订阅。无 systemd 时回退 crontab 启动。
- `server.json` / `client.json` 仅是手动部署示例，凭据、证书、端口需自行替换并保持一致。

## 订阅导入失败排查

1. 订阅端口需要单独放行：第一个节点端口的前一位（默认 TCP 40442）；NAT 主机要在服务商面板额外映射。
2. 确认订阅服务正在监听：

```bash
cat /etc/sing-box/subscription.info
ss -lntp | grep "$(cat /etc/sing-box/sub-port)"
```

3. Clash/Mihomo 使用 `/clash.yaml`（Mihomo 1.19.34+）；v2rayN 使用 `/v2ray`（Xray-core 25.9.5+）。版本过低会无法识别 XHTTP / VLESS Encryption 参数。
4. 如果 `subscription.info` 里的 IP 是 `10.x`、`172.16-31.x`、`192.168.x` 或 `127.x`，说明公网 IP 检测失败；把实际 IP 写入 `/etc/sing-box/server-ip` 后重新生成链接并重启订阅。仅有 IPv6 或被墙时，用 `5. V4/V6订阅切换` 切换。
