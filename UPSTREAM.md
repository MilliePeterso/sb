# 上游对照表（UPSTREAM）

本仓库是自用融合脚本，借鉴四个上游。融合脚本无法直接 merge 上游，每次同步只看“上次核对 commit 之后”的增量里与借鉴部分相关的参数改动，手动移植到配置生成逻辑并给旧配置做迁移，验证后升 `SCRIPT_VERSION` 发布；已装机器先在面板选 `7 → 3` 更新脚本、再选 `7 → 1` 更新内核。

> 当前脚本版本 `2026.12.30.95`；下表基线为 2026-12-26 核对时的上游 commit，同步状态中 .41 等为当时的历史里程碑，不代表当前功能清单。

## 分工与基线

| 上游 | 仓库 / 文件 | 借鉴内容 | 本次核对 commit（2026-12-26） | 上游版本 | 同步状态 |
|---|---|---|---|---|---|
| loser641 | `loser641/singbox-deploy`（sb.sh） | 主体骨架（约半数代码）：整体架构、/etc/sing-box 布局、inbounds 分文件+rebuild、面板/链接生成器内嵌、证书体系（自签/外部目录，远程获取已取消）、低内存手法、回国屏蔽全套 | `b5e8fc6894440bbc61f7ab7ebebedeae6fe71f1c`（2026-11-23） | SCRIPT_VERSION 2026.11.23.1 | 已同步并反超；.41 补 geoip-cn 每周 cron 刷新；上游停更中 |
| loser641 | `loser641/sing-box-lite` | 低内存裁剪内核（参考，未采用） | `eea84286eb9f42abe0e4faadcd2df5e079dd43c4`（2026-10-25），Release v1.14.9-lite.1 | — | 不用跟：裁掉 snell/vmess，与五协议不兼容；本地用 MANCrimSon/sing-box-extended-lite |
| 甬哥 yonggekkk | `yonggekkk/sing-box-yg`（sb.sh） | acme 真证书全流程（运行时引用 acme-yg）+ argosbx 新协议参数（Reality+Vision+VLESS Encryption、XHTTP、Snell v6）+ busybox httpd 订阅结构与 Clash 模板 | `f3d9c05066c29708571e453611c92a96e985d062`（2026-12-16） | v26.4.11 | 2026.12.26.41 已修复 M1/M1b/M2/M4（证书/Reality 解耦等） |
| 甬哥 yonggekkk | `yonggekkk/acme-yg`（acme.sh） | acme 证书申请（包装器固定提交引用） | `bf19937200bf45625a84dfa4c0748be6b401a059`（2026-12-08） | V26.6.17 | 已同步：UPSTREAM_REF 与此 commit 相同；.41 包装器已加失败备份恢复（M3）与内层 acme.sh 固定 3.1.8 |
| 大表哥 0xdabiaoge | `0xdabiaoge/singbox-lite`（singbox.sh） | 参数层小份额：默认伪装域名 www.analog.com、AnyTLS padding_scheme、XHTTP/Snell 约定（与 argosbx 重叠）；隧道域名门控/early data 为早期借鉴（隧道功能 .89 已移除，勿再移植） | `7e5efd8ecbaf30cd00e49f2bd6d3f0d19017f237`（2026-12-23） | v39 | 早期已同步隧道相关逻辑，.89 起隧道功能整体移除，当前脚本无此功能 |
| 大表哥 0xdabiaoge | `0xdabiaoge/sblite-core` | 域名相关（核查后无专有逻辑，fork 改动只有 XHTTP） | `5d1f91c478c62b3df23a0d264f60f78f40f9cc4c` | Biao-Box 1.0.1（基于 sing-box 1.14.7） | 无需同步 |
| 老王 eooce | `eooce/Sing-box`（sing-box.sh） | WARP 分流框架（规则集逐字同源）、管理面板三级菜单骨架、Argo VMess-WS 产品形态（本脚本 .89 已移除 Argo，仅保留存量清理） | `b1c3e10be74818902f8d2e961f662d839eda9439`（2026-11-27） | 无版本号，文件头 2026.11.25 | 自备 socks5/http 落地出站仍在用；优选域名/IP 已移除，当前脚本无此功能 |

## 各上游只看什么

- **loser641**：内存阈值/GOMEMLIMIT/OOM、work_dir 与下载限速、校验防双进程、block-cn 规则集来源与 route.json 写法。不要跟其 lite 内核源与手选内核方式；其 README 的 GOMEMLIMIT=48MiB 是文档错误，代码为 24MiB。
  - 注：`CilantroPU/Sing-Box-PU` 不是 loser641 的项目（功能相似的独立实现），不要当上游跟版。
- **甬哥**：协议 inbound 字段/默认值、客户端链接参数、证书申请/续期/切换。不要跟 TUIC、端口跳跃、apple/bing 默认值、共用 UUID、1.10 遗留字段。本地 XHTTP/Snell/VLESS Encryption/Hy2 obfs 在上游无对应，不要回退。
- **大表哥**：域名校验。不要跟优选/CDN 干净链接（本地协议组合不适用）、每节点独立 SNI 与弱校验。
- **老王**：分流规则集与出站、输出排版。不要跟自有域名下载、VMess 公网监听、共享 WARP 私钥、download_detour、sublink 外部订阅转换。回国屏蔽是 loser641 的，不在本路。

## 同步流程

1. 对每个上游看基线 commit 之后的新提交，只挑与借鉴部分相关的参数 diff。
2. 移植到 `sb-core.sh` 配置生成逻辑，同时在迁移逻辑（apply_protocol_defaults / --update-components 路径）处理旧配置，保证已装机器更新脚本后自动换新写法。
3. 验证：`sh -n`、生成样例配置、目标内核 check、旧配置迁移测试；低内存机器注意校验时不要双开内核进程。
4. 升 `SCRIPT_VERSION`（sb.sh 与 sb-core.sh 同步），推送 main，更新本表基线 commit 与同步状态。
5. 已装机器升级顺序：备份 `/etc/sing-box` → 面板 `7 → 3` 更新脚本 → `7 → 1` 更新内核；不要用 `SB_AUTO_INSTALL=1` 升级（强制重装）。

## 核对记录

- 2026-12-26：首次四路上游全量核对，必须同步 7 点（甬哥证书/Reality 耦合 5 点、大表哥隧道域名门控与 early data），建议约 15 项；loser641 与老王无必须项。本表基线 commit 即本次核对版本。
