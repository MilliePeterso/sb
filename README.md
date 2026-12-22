# sing-box 五协议部署：Vless-tcp-reality-enc / Vless-xhttp-reality-enc / Snell v6 / AnyTLS / Hysteria2

当前 `sb.sh` 版本：`2026.12.22.6`；`acme.sh` 为 `2026.12.19.8`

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

输入 `sb` 进入。顶部显示系统与虚拟化、本地 IPv4/IPv6、服务器地区、回国流量屏蔽和节点数。菜单：
`1. 安装sing-box`、`2. 卸载sing-box`、`3. 分享链接 / 订阅`、`4. V4/V6订阅切换`、`5. 服务状态`、`6. 回国流量屏蔽`、`7. 证书管理`、`8. 更新内核`、`9. 更新脚本`。

首次安装会自动添加全部五个协议；安装时确认证书来源、统一伪装域名 (SNI)、起始端口、Hysteria2 带宽和回国流量屏蔽，IPv4/IPv6 自动选择（默认 IPv4）。

## 端口与订阅

协议默认端口见下表；订阅端口固定为第一个节点端口的前一位（默认 TCP 40442），升级时已有节点端口不变。

`3. 分享链接 / 订阅` 显示：

- Clash/Mihomo：`http://<服务器IP>:<订阅端口>/<token>/clash.yaml`（全部五个协议）
- v2ray：`http://<服务器IP>:<订阅端口>/<token>/v2ray`（Base64，不含 Snell v6）

节点顺序固定为 Vless-tcp-reality-enc → Vless-xhttp-reality-enc → Snell v6 → AnyTLS → Hysteria2。订阅路径带随机 token，IPv6 地址自动加方括号。Clash 订阅另含 fake-ip DNS、GEOSITE/GEOIP/anti-AD 规则和故障切换组，客户端需加载 GeoIP/GeoSite 数据库。客户端要求：Mihomo 1.19.34+；v2rayN 使用 Xray-core 25.9.5+（均需支持 XHTTP / VLESS Encryption）。

## 协议与混淆

| 协议 | 默认端口 | 混淆 / 伪装 |
| --- | --- | --- |
| Vless-tcp-reality-enc | TCP 40443 | REALITY + VLESS Encryption + Vision（`flow=xtls-rprx-vision`）；TCP 直连 |
| Vless-xhttp-reality-enc | TCP 40444 | REALITY + VLESS Encryption + Vision + XHTTP（`mode=auto`，path=`<UUID>-xh`） |
| Snell v6 | TCP 40445 | `mode: default` 流量塑形 |
| AnyTLS | TCP 40446 | TLS + AnyTLS 填充方案 |
| Hysteria2 | UDP 40447 | TLS + Salamander 混淆 |

节点备注格式：`<出口国家简称>-<协议名>`。

## 内核要求

需要 `sing-box-extended`（推荐 `sing-box-extended-lite`）1.14.0+，支持 XHTTP、VLESS Encryption 和 Snell v6；官方 sing-box 不支持。`sing-box version` 输出需包含 `extended`。

参考：[sing-box-extended](https://github.com/shtorm-7/sing-box-extended) · [Xray VLESS Encryption](https://xtls.github.io/config/inbounds/vless.html) · [Mihomo VLESS](https://wiki.metacubex.one/config/proxies/vless/) · [甬哥 Argosbx](https://github.com/yonggekkk/argosbx)。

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
- VLESS 节点参数对齐甬哥 Argosbx：Vision、XHTTP `mode=auto`、`path=<UUID>-xh`、`x_padding_bytes=100-1000`；VLESS Encryption 与 REALITY 字段独立。
- 默认伪装域 `www.analog.com`，可在 `7. 证书管理` 修改；证书和域名修改会自动同步节点与订阅。
- Hysteria2 带宽默认留空不限速；上下行都填写时才限速。
- 更新脚本不会改变内核；参数变化后客户端需更新订阅。无 systemd 时回退 crontab 启动。
- `server.json` / `client.json` 仅是手动部署示例，凭据、证书、端口需自行替换并保持一致。

## 订阅导入失败排查

1. 订阅端口需要单独放行：第一个节点端口的前一位（默认 TCP 40442）；NAT 主机要在服务商面板额外映射。
2. 确认订阅服务正在监听：

```bash
cat /etc/sing-box/subscription.info
ss -lntp | grep "$(cat /etc/sing-box/sub-port)"
```

3. Clash/Mihomo 使用 `/clash.yaml`（Mihomo 1.19.34+）；v2rayN 使用 `/v2ray`（Xray-core 25.9.5+）。版本过低会无法识别 XHTTP / VLESS Encryption 参数。
4. 如果 `subscription.info` 里的 IP 是 `10.x`、`172.16-31.x`、`192.168.x` 或 `127.x`，说明公网 IP 检测失败；把实际 IP 写入 `/etc/sing-box/server-ip` 后重新生成链接并重启订阅。仅有 IPv6 或被墙时，用 `4. V4/V6订阅切换` 切换。
