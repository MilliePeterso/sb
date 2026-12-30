#!/bin/sh

# SB_CORE_SCRIPT
# Full implementation; downloaded and executed by the lightweight sb.sh entry.

# ==========================================================
# sing-box Multi-Protocol Server Installer
#
# Supported:
#   Alpine Linux
#   Debian
#   Ubuntu
#
# Protocol:
#   Reality（VLESS + TCP + REALITY + Vision + VLESS Encryption）
#   XHTTP（VLESS + XHTTP + REALITY + Vision + VLESS Encryption）
#   Snell（v6 流量塑形混淆）
#   AnyTLS（TLS + 填充方案）
#   Hysteria2（TLS + Salamander QUIC 混淆）
#
# Features:
#   - Auto detect architecture
#   - 双内核：按内存自动选择（低于128MB用 sing-box-extended-lite，128MB及以上用完整版）
#   - UUID / Reality KeyPair / ShortID
#   - 100-year self-signed certificate (domain / IP configurable)
#   - 支持指定已有证书目录（自动扫描 fullchain.pem+privkey.pem 或 cert.crt+private.key）
#   - BBR auto enable
#   - Default dual DNS 1.1.1.1 + 8.8.8.8
#   - Interactive configuration
#   - Multi-config management
#   - Reality / XHTTP / AnyTLS / Hysteria2 links + Snell 客户端配置
#   - WARP split routing via wireguard endpoint
#   - systemd / crontab（Alpine）
#   - sb management panel
# ==========================================================

set -u
umask 077

# Keep in sync with SCRIPT_VERSION in sb.sh for older manager update checks.
SCRIPT_VERSION="2026.12.30.95"

KERNEL_REPO="shtorm-7/sing-box-extended"
KERNEL_REPO_LITE="MANCrimSon/sing-box-extended-lite"
DEPLOY_REPO="${DEPLOY_REPO:-MilliePeterso/sb}"
KERNEL_FLAVOR=""
AUTO_INSTALL=0
AUTO_INSTALL_FORCED=0

BIN="/usr/local/bin/sing-box"
BASE="/etc/sing-box"
INBOUND_DIR="$BASE/inbounds"
LINK_DIR="$BASE/links"
CONFIG="$BASE/config.json"
INFO="$BASE/server-info"
COUNTRY="US"
COUNTRY_FALLBACK=0
SUB_DIR="$BASE/subscription"
SUB_SCRIPT="$BASE/serve-subscription.sh"
SUB_INFO="$BASE/subscription.info"
SUB_PORT_FILE="$BASE/sub-port"
SUB_TOKEN_FILE="$BASE/sub-token"
SUB_HTTPS_MARK="$BASE/sub-https"
SUB_LOCK="$BASE/.subscription.lock"
SERVER_IP_FILE="$BASE/server-ip"

WARP_ENDPOINTS_FILE="$BASE/warp-endpoints.json"
WARP_ROUTE_FILE="$BASE/warp-route.json"

if [ -t 1 ]; then
    C_RESET='\033[0m'
    C_CYAN='\033[36m'
    C_PURPLE='\033[35m'
    C_GREEN='\033[32m'
    C_YELLOW='\033[33m'
    C_RED='\033[31m'
    C_BRIGHT_GREEN='\033[92m'
    C_BLUE='\033[94m'
    C_BRIGHT_MAGENTA='\033[95m'
    C_ORANGE='\033[38;5;208m'
    C_BRIGHT_RED='\033[91m'
    C_BRIGHT_YELLOW='\033[93m'
    C_BRIGHT_CYAN='\033[96m'
    C_PINK='\033[38;5;213m'
    C_VIOLET='\033[38;5;141m'
    C_MINT='\033[38;5;121m'
    C_CORAL='\033[38;5;203m'
    C_GOLD='\033[38;5;220m'
    C_PEACH='\033[38;5;215m'
else
    C_RESET=""
    C_CYAN=""
    C_PURPLE=""
    C_GREEN=""
    C_YELLOW=""
    C_RED=""
    C_BRIGHT_GREEN=""
    C_BLUE=""
    C_BRIGHT_MAGENTA=""
    C_ORANGE=""
    C_BRIGHT_RED=""
    C_BRIGHT_YELLOW=""
    C_BRIGHT_CYAN=""
    C_PINK=""
    C_VIOLET=""
    C_MINT=""
    C_CORAL=""
    C_GOLD=""
    C_PEACH=""
fi

ui_title() {
    printf '\n'
    printf '%b\n' "  ${C_BRIGHT_CYAN}================================================${C_RESET}"
    printf '%b\n' "  ${C_GOLD}             $1${C_RESET}"
    printf '%b\n' "  ${C_BRIGHT_MAGENTA}================================================${C_RESET}"
    printf '\n'
}

# TLS 证书：默认脚本自签（域名可自定义）；cert-source.conf 可指向已有证书目录
CERT_DIR="$BASE/cert"
CERT_DEFAULT_SNI="www.analog.com"
CERT_SNI="$CERT_DEFAULT_SNI"
CERT_CRT=""
CERT_KEY=""
CERT_INSECURE="1"
CERT_SRC_CONF="$BASE/cert-source.conf"
CERT_NAME_FILE="$BASE/cert-name"
# Reality dest/SNI 与证书 SNI 解耦：证书域名通常解析到本机/CDN，不满足
# Reality handshake dest 要求，切真证书时绝不能把 Reality 一并改过去。
REALITY_SNI="$CERT_DEFAULT_SNI"
REALITY_SNI_FILE="$BASE/reality-sni"
CERT_ORIGIN_FILE="$BASE/cert-origin"
ACME_CERT_DIR="$BASE/acme"

mkdir -p "$BASE"

# 证书文件名安全化：IPv6 的冒号不适合直接做文件名
cert_file_base() {
    printf '%s' "$1" | tr ':' '_'
}

# 依据 CERT_SNI 计算证书路径
cert_apply_name() {
    _BASE_NAME="$(cert_file_base "$CERT_SNI")"
    CERT_CRT="$CERT_DIR/$_BASE_NAME.crt"
    CERT_KEY="$CERT_DIR/$_BASE_NAME.key"
}

# 本地校验域名 / IPv4 / IPv6（服务端会再校验一次，这里只避免白跑一趟）
cert_valid_name() {

    _N="$1"
    [ -n "$_N" ] || return 1
    [ "${#_N}" -le 253 ] || return 1

    # 协议前缀、路径、查询串、用户信息、空白一律拒绝
    case "$_N" in
        *://*) return 1 ;;
        */*|*\?*|*#*|*@*) return 1 ;;
        *" "*) return 1 ;;
        *"	"*) return 1 ;;
    esac

    # 只允许 [0-9A-Za-z.:-]，其余字符（含中文、下划线）直接拒
    case "$_N" in
        *[!0-9A-Za-z.:-]*) return 1 ;;
    esac

    # IPv6：含冒号
    case "$_N" in
        *:*)
            # 只允许十六进制、冒号、点
            case "$_N" in
                *[!0-9A-Fa-f:.]*) return 1 ;;
                *:::*|*:.:*|*::.*|*\.::*) return 1 ;;
            esac
            # 最多一个 "::"
            _REST="$_N"
            _DBL=0
            while :; do
                case "$_REST" in
                    *::*)
                        _DBL=$((_DBL + 1))
                        _REST="${_REST#*::}"
                        ;;
                    *) break ;;
                esac
            done
            [ "$_DBL" -le 1 ] || return 1
            return 0
            ;;
    esac

    # IPv4：只有数字和点
    case "$_N" in
        *[!0-9.]*)
            : # 不是 IPv4，继续按域名校验
            ;;
        *)
            # 四段、0-255、无前导零
            _O1="${_N%%.*}"
            _R="${_N#*.}"
            [ "$_R" != "$_N" ] || return 1
            _O2="${_R%%.*}"
            _R="${_R#*.}"
            [ "$_R" != "${_R#*.}" ] || return 1
            _O3="${_R%%.*}"
            _O4="${_R#*.}"

            case "$_O4" in
                *.*) return 1 ;;
            esac

            for _O in "$_O1" "$_O2" "$_O3" "$_O4"; do
                [ -n "$_O" ] || return 1
                case "$_O" in
                    0) ;;
                    0*) return 1 ;;                       # 前导零
                    *[!0-9]*) return 1 ;;
                esac
                [ "${#_O}" -le 3 ] || return 1
                [ "$_O" -le 255 ] 2>/dev/null || return 1
            done
            return 0
            ;;
    esac

    # 域名：点分段，每段 1-63，字母数字开头结尾，中间可带连字符
    case "$_N" in
        .*|*.|*..*) return 1 ;;
    esac

    _CNT=0
    _REST="$_N"
    while :; do
        case "$_REST" in
            *.*)
                _L="${_REST%%.*}"
                _REST="${_REST#*.}"
                ;;
            *)
                _L="$_REST"
                _REST=""
                ;;
        esac

        _CNT=$((_CNT + 1))
        [ -n "$_L" ] || return 1
        [ "${#_L}" -le 63 ] || return 1
        case "$_L" in
            -*|*-) return 1 ;;
            *[!0-9A-Za-z-]*) return 1 ;;
        esac

        [ -n "$_REST" ] || break
    done
    [ "$_CNT" -ge 2 ] || return 1

    # 顶级域：纯字母，或 xn-- 开头的 punycode
    _TLD="${_N##*.}"
    case "$_TLD" in
        [Xx][Nn]--*)
            _TAIL="${_TLD#??--}"
            [ -n "$_TAIL" ] || return 1
            [ "${#_TAIL}" -le 59 ] || return 1
            case "$_TAIL" in
                *[!0-9A-Za-z-]*) return 1 ;;
            esac
            ;;
        *[!A-Za-z]*) return 1 ;;
        *)
            [ "${#_TLD}" -ge 2 ] && [ "${#_TLD}" -le 63 ] || return 1
            ;;
    esac

    return 0
}

# 记住用户选的证书域名，下次运行沿用
cert_save_name() {
    printf '%s\n' "$CERT_SNI" > "$CERT_NAME_FILE"
    chmod 600 "$CERT_NAME_FILE" 2>/dev/null || true
}

load_cert_source() {

    # 1) 默认：脚本自签，域名取 cert-name（缺省 www.analog.com）
    CERT_SNI="$CERT_DEFAULT_SNI"
    _CERT_NAME_SNI=""

    if [ -s "$CERT_NAME_FILE" ]; then
        _N="$(sed -n '1p' "$CERT_NAME_FILE" | sed 's/^[[:space:]]*//; s/[[:space:]]*$//')"
        if [ -n "$_N" ]; then
            CERT_SNI="$_N"
            _CERT_NAME_SNI="$_N"
        fi
    fi

    CERT_INSECURE="1"
    CERT_EXTERNAL="0"
    cert_apply_name

    # 2) 外部证书目录优先
    if [ -f "$CERT_SRC_CONF" ]; then
        . "$CERT_SRC_CONF"

        # 外部证书被移走时回退自签，避免配置指向不存在的文件；
        # 保留原 SNI（.92）：重置为默认伪装域名会让 AnyTLS/Hy2 的
        # SNI 与客户端订阅整体漂移，用户也看不出证书已丢失。
        if [ ! -s "$CERT_CRT" ] || [ ! -s "$CERT_KEY" ]; then
            echo "[!] 外部证书文件缺失（$CERT_CRT / $CERT_KEY），已回退脚本自签并保留原 SNI $CERT_SNI；请恢复证书文件或在证书管理重新指定。" >&2
            CERT_INSECURE="1"
            CERT_EXTERNAL="0"
            cert_apply_name
        else
            CERT_EXTERNAL="1"
            # CERT_INSECURE 按当前证书重算（.92）：旧 conf 里的旧值
            # 在证书被替换/续期后可能已不成立（真证书变自签或反之），
            # 不能只信落盘值。无 openssl 时保留落盘值。
            # 注意：首次调用时 cert_is_selfsigned 等函数尚未定义，
            # 这里内联 openssl 判定，不能依赖后定义的函数。
            if command -v openssl >/dev/null 2>&1; then
                _CI_ISS="$(openssl x509 -in "$CERT_CRT" -noout -issuer 2>/dev/null | sed 's/^issuer=//')"
                _CI_SUB="$(openssl x509 -in "$CERT_CRT" -noout -subject 2>/dev/null | sed 's/^subject=//')"
                _CI_CA=""
                for _CI_F in /etc/ssl/certs/ca-certificates.crt /etc/ssl/cert.pem /etc/pki/tls/certs/ca-bundle.crt; do
                    [ -s "$_CI_F" ] && { _CI_CA="$_CI_F"; break; }
                done
                if [ -n "$_CI_ISS" ] && [ "$_CI_ISS" = "$_CI_SUB" ] &&
                   openssl verify -CAfile "$CERT_CRT" "$CERT_CRT" >/dev/null 2>&1; then
                    CERT_INSECURE="1"
                elif [ -n "$_CI_CA" ] && openssl verify -CAfile "$_CI_CA" -untrusted "$CERT_CRT" "$CERT_CRT" >/dev/null 2>&1; then
                    CERT_INSECURE="0"
                elif [ -n "$_CI_CA" ]; then
                    CERT_INSECURE="1"
                fi
            fi
        fi
    fi

    # 3) Reality dest 独立解析：reality-sni 文件优先；旧版无此文件时，
    #    自签用户保留其原统一 SNI（当时 dest 就是它），外部证书用户恢复
    #    默认伪装域名（旧版把证书域名写进 Reality 属于污染，见迁移函数
    #    对存量入站 dest 的进一步甄别）。
    REALITY_SNI="$CERT_DEFAULT_SNI"
    if [ -s "$REALITY_SNI_FILE" ]; then
        _R="$(sed -n '1p' "$REALITY_SNI_FILE" | sed 's/^[[:space:]]*//; s/[[:space:]]*$//')"
        if [ -n "$_R" ] && cert_valid_name "$_R"; then
            REALITY_SNI="$_R"
        fi
    elif [ "$CERT_EXTERNAL" != "1" ] && [ -n "$_CERT_NAME_SNI" ] &&
         cert_valid_name "$_CERT_NAME_SNI"; then
        REALITY_SNI="$_CERT_NAME_SNI"
    fi
}

# 把当前 REALITY_SNI 落盘，之后换证书不再影响 Reality dest。
reality_sni_save() {
    printf '%s\n' "$REALITY_SNI" > "$REALITY_SNI_FILE" 2>/dev/null || true
    chmod 600 "$REALITY_SNI_FILE" 2>/dev/null || true
}

load_cert_source

if [ "$(id -u)" != "0" ]; then
    echo "请使用 root 运行。"
    exit 1
fi

# 内存分档：按有效内存（MemTotal 与 cgroup 上限取小）给 sing-box 定
# GOMEMLIMIT 与 OOM 优先级。64MB 档保持原样（24MiB/800，优先保系统）；
# 128MB 起放宽堆上限减少 GC 抖动，OOM 时优先保主力 sing-box、让
# 次要进程先被杀。结果落盘供 block-cn 等子脚本读取。
sb_memory_tier() {
    _MT_KB=""
    _MT_MEMINFO="${SB_MEMINFO_FILE:-/proc/meminfo}"
    if [ -r "$_MT_MEMINFO" ]; then
        _MT_KB="$(awk '/^MemTotal:/ {print $2; exit}' "$_MT_MEMINFO" 2>/dev/null)"
    fi
    case "$_MT_KB" in ''|*[!0-9]*) _MT_KB="" ;; esac

    _MT_CGROOT="${SB_CGROUP_ROOT:-/sys/fs/cgroup}"
    _MT_FILES="$_MT_CGROOT/memory.max $_MT_CGROOT/memory/memory.limit_in_bytes"
    _MT_CGFILE="${SB_PROC_CGROUP_FILE:-/proc/self/cgroup}"
    if [ -r "$_MT_CGFILE" ]; then
        _MT_P="$(awk -F: '$1=="0" && $2=="" {print $3; exit}' "$_MT_CGFILE" 2>/dev/null)"
        case "$_MT_P" in
            /*)
                while :; do
                    _MT_FILES="$_MT_FILES $_MT_CGROOT${_MT_P%/}/memory.max"
                    [ "$_MT_P" = "/" ] && break
                    _MT_P="${_MT_P%/*}"; [ -n "$_MT_P" ] || _MT_P="/"
                done
                ;;
        esac
        _MT_P="$(awk -F: '$2 ~ /(^|,)memory(,|$)/ {print $3; exit}' "$_MT_CGFILE" 2>/dev/null)"
        case "$_MT_P" in
            /*)
                while :; do
                    _MT_FILES="$_MT_FILES $_MT_CGROOT/memory${_MT_P%/}/memory.limit_in_bytes"
                    [ "$_MT_P" = "/" ] && break
                    _MT_P="${_MT_P%/*}"; [ -n "$_MT_P" ] || _MT_P="/"
                done
                ;;
        esac
    fi
    for _MT_F in $_MT_FILES; do
        [ -r "$_MT_F" ] || continue
        _MT_V="$(tr -d ' \r\n' < "$_MT_F" 2>/dev/null)"
        case "$_MT_V" in ''|max|*[!0-9]*) continue ;; esac
        # v1 无限制时是天文数字，超过 1TB 视为无限制，避免算术溢出
        [ "${#_MT_V}" -gt 12 ] && continue
        _MT_CGKB=$((_MT_V / 1024))
        if [ -z "$_MT_KB" ] || [ "$_MT_CGKB" -lt "$_MT_KB" ]; then
            _MT_KB="$_MT_CGKB"
        fi
    done

    # 阈值按名义内存下界（MemTotal 扣保留）：112/224 MiB。
    # 分档封顶 256MB 档（以 NAT 机为主）：256MB 及以上统一 96MiB。
    if [ -z "$_MT_KB" ] || [ "$_MT_KB" -lt $((112 * 1024)) ]; then
        SB_GOMEMLIMIT="24MiB"; SB_OOM_ADJ="800"
    elif [ "$_MT_KB" -lt $((224 * 1024)) ]; then
        SB_GOMEMLIMIT="48MiB"; SB_OOM_ADJ="-200"
    else
        SB_GOMEMLIMIT="96MiB"; SB_OOM_ADJ="-200"
    fi
    # lite 内核必须与低堆上限配对，避免 OpenVZ/边界 cgroup 下选到
    # 裁剪内核却继承高 GOMEMLIMIT；旧版 lite 的 kernel-gvisor=0 也识别。
    _MT_FLAVOR="$(sed -n '1p' "$BASE/kernel-flavor" 2>/dev/null | tr -d ' \r\n')"
    _MT_GVISOR="$(sed -n '1p' "$BASE/kernel-gvisor" 2>/dev/null | tr -d ' \r\n')"
    case "$_MT_FLAVOR:$_MT_GVISOR" in
        extended-lite:*|lite:*|extended:0) SB_GOMEMLIMIT="24MiB" ;;
    esac
    export GOMEMLIMIT="$SB_GOMEMLIMIT"
    if [ -n "${BASE:-}" ] && [ -d "$BASE" ]; then
        printf '%s\n' "$SB_GOMEMLIMIT" > "$BASE/gomemlimit" 2>/dev/null || true
        printf '%s\n' "$SB_OOM_ADJ" > "$BASE/oom-score" 2>/dev/null || true
    fi
}
sb_memory_tier

GLOBAL_LOCK="$BASE/.global-operation.lock"
GLOBAL_LOCK_HELD=0
# 全局操作锁（.78 统一实现）：主脚本/面板/两生成器共用同一份文本。
# 持有者写 pid+start+token 并 export 令牌，同步子进程凭令牌复用；
# 后台守护拉起时清除令牌，不借血缘绕锁。stale 回收走 mv 核验，
# 回收后重新 mkdir 并补写 token/export。等待上限 SB_GLOBAL_LOCK_WAIT
# 秒（面板设 0 立即拒绝，其余默认 30）。
global_lock_release() {
    [ "$GLOBAL_LOCK_HELD" = "1" ] || return 0
    _GLR_PID="$(cat "$GLOBAL_LOCK/pid" 2>/dev/null | tr -d ' 
')"
    _GLR_START="$(cat "$GLOBAL_LOCK/start" 2>/dev/null | tr -d ' 
')"
    _GLR_MY="$(awk '{print $22}' "/proc/$$/stat" 2>/dev/null || true)"
    GLOBAL_LOCK_HELD=0
    if [ "$_GLR_PID" = "$$" ] && { [ -z "$_GLR_START" ] || [ "$_GLR_START" = "$_GLR_MY" ]; }; then
        rm -rf "$GLOBAL_LOCK" 2>/dev/null || true
        unset SB_GLOBAL_LOCK_TOKEN
    fi
}
global_lock_acquire() {
    _GL_MY_START="$(awk '{print $22}' "/proc/$$/stat" 2>/dev/null || true)"
    _GL_WAIT_MAX="${SB_GLOBAL_LOCK_WAIT:-30}"
    case "$_GL_WAIT_MAX" in ''|*[!0-9]*) _GL_WAIT_MAX=30 ;; esac
    _GL_WAITED=0
    _GL_EMPTY=0
    _GL_LOOP=0
    while :; do
        _GL_LOOP=$((_GL_LOOP + 1))
        [ "$_GL_LOOP" -gt 180 ] && return 1
        if mkdir "$GLOBAL_LOCK" 2>/dev/null; then
            _GL_TOKEN="$$:$_GL_MY_START"
            if ! printf '%s
' "$$" > "$GLOBAL_LOCK/pid" 2>/dev/null ||
               ! printf '%s
' "$_GL_MY_START" > "$GLOBAL_LOCK/start" 2>/dev/null ||
               ! printf '%s
' "$_GL_TOKEN" > "$GLOBAL_LOCK/token" 2>/dev/null; then
                rm -rf "$GLOBAL_LOCK" 2>/dev/null || true
                return 1
            fi
            SB_GLOBAL_LOCK_TOKEN="$_GL_TOKEN"; export SB_GLOBAL_LOCK_TOKEN
            GLOBAL_LOCK_HELD=1
            trap 'global_lock_release' EXIT
            trap 'exit 130' INT
            trap 'exit 143' TERM
            return 0
        fi
        _GL_PID="$(cat "$GLOBAL_LOCK/pid" 2>/dev/null | tr -d ' 
')"
        _GL_START="$(cat "$GLOBAL_LOCK/start" 2>/dev/null | tr -d ' 
')"
        _GL_TFILE="$(cat "$GLOBAL_LOCK/token" 2>/dev/null | tr -d ' 
')"
        if [ "$_GL_PID" = "$$" ] && [ -n "$_GL_MY_START" ] && [ "$_GL_START" = "$_GL_MY_START" ]; then
            SB_GLOBAL_LOCK_TOKEN="$$:$_GL_MY_START"; export SB_GLOBAL_LOCK_TOKEN
            GLOBAL_LOCK_HELD=1
            trap 'global_lock_release' EXIT
            trap 'exit 130' INT
            trap 'exit 143' TERM
            return 0
        fi
        if [ -n "${SB_GLOBAL_LOCK_TOKEN:-}" ] && [ -n "$_GL_TFILE" ] && [ "$_GL_TFILE" = "$SB_GLOBAL_LOCK_TOKEN" ]; then
            return 0
        fi
        case "$_GL_PID" in ''|*[!0-9]*) _GL_PID="" ;; esac
        if [ -n "$_GL_PID" ] && [ -n "$_GL_START" ] && [ -r "/proc/$_GL_PID/stat" ]; then
            _GL_CUR="$(awk '{print $22}' "/proc/$_GL_PID/stat" 2>/dev/null || true)"
            if [ -n "$_GL_CUR" ] && [ "$_GL_CUR" = "$_GL_START" ]; then
                _GL_EMPTY=0
                if [ "$_GL_WAITED" -ge "$_GL_WAIT_MAX" ]; then
                    echo "[!] 全局操作锁正被使用（PID $_GL_PID），请稍后重试。" >&2
                    return 1
                fi
                sleep 1
                _GL_WAITED=$((_GL_WAITED + 1))
                continue
            fi
        fi
        if [ -n "$_GL_PID" ] && [ -z "$_GL_START" ] && [ -r "/proc/$_GL_PID/stat" ]; then
            # pid 已写 start 未写且进程活着（.92）：是刚抢到锁的
            # 持有者，不能当 stale 回收活锁，等待即可。
            if [ "$_GL_WAITED" -ge "$_GL_WAIT_MAX" ]; then
                echo "[!] 全局操作锁正被使用（PID $_GL_PID），请稍后重试。" >&2
                return 1
            fi
            sleep 1
            _GL_WAITED=$((_GL_WAITED + 1))
            continue
        fi
        if [ -z "$_GL_PID" ] || [ -z "$_GL_START" ]; then
            _GL_EMPTY=$((_GL_EMPTY + 1))
            if [ "$_GL_EMPTY" -le 5 ]; then
                sleep 1
                continue
            fi
        fi
        _GL_PID2="$(cat "$GLOBAL_LOCK/pid" 2>/dev/null | tr -d ' 
')"
        _GL_START2="$(cat "$GLOBAL_LOCK/start" 2>/dev/null | tr -d ' 
')"
        if [ "$_GL_PID2" != "$_GL_PID" ] || [ "$_GL_START2" != "$_GL_START" ]; then
            sleep 1
            continue
        fi
        _GL_STALE="$GLOBAL_LOCK.stale.$$"
        rm -rf "$_GL_STALE" 2>/dev/null || true
        if mv "$GLOBAL_LOCK" "$_GL_STALE" 2>/dev/null; then
            _GL_MP="$(cat "$_GL_STALE/pid" 2>/dev/null | tr -d ' 
')"
            _GL_MS="$(cat "$_GL_STALE/start" 2>/dev/null | tr -d ' 
')"
            if [ "$_GL_MP" = "$_GL_PID" ] && [ "$_GL_MS" = "$_GL_START" ]; then
                rm -rf "$_GL_STALE" 2>/dev/null || true
                _GL_EMPTY=0
            else
                mv "$_GL_STALE" "$GLOBAL_LOCK" 2>/dev/null || true
                sleep 1
            fi
        else
            sleep 1
        fi
    done
}

# 拉起 sing-box 后补写 OOM adj：读落盘 oom-score（内存分档结果），
# 缺失/非法时回退当前分档值。写法与 watchdog/local.d 一致（pgrep 首个 pid）。
sb_apply_oom_adj() {
    sleep 1
    _OA="$(cat "$BASE/oom-score" 2>/dev/null | tr -d ' \r\n')"
    case "$_OA" in -*) _OAN="${_OA#-}" ;; *) _OAN="$_OA" ;; esac
    case "$_OAN" in ''|*[!0-9]*) _OA="${SB_OOM_ADJ:-800}" ;; esac
    _OPID="$(pgrep -f "^$BIN" 2>/dev/null | head -n 1)"
    if [ -n "$_OPID" ]; then
        echo "$_OA" > "/proc/$_OPID/oom_score_adj" 2>/dev/null || true
    fi
}

# 原子拷贝（.91）：同目录 tmp + mv 替换。原地 cp 在失败/断电时
# 会截断目标文件；先写临时文件，成功才 rename，失败清 tmp 且
# 原文件不动。仅用于 geoip-cn.srs 备份/回滚，权限统一 600。
sb_atomic_copy() {
    _SAC_TMP="$2.tmp.$$"
    rm -f "$_SAC_TMP" 2>/dev/null || return 1
    if ! cp -f "$1" "$_SAC_TMP" 2>/dev/null; then
        rm -f "$_SAC_TMP"
        return 1
    fi
    if ! chmod 600 "$_SAC_TMP" 2>/dev/null; then
        rm -f "$_SAC_TMP"
        return 1
    fi
    sync "$_SAC_TMP" 2>/dev/null || true
    if ! mv -f "$_SAC_TMP" "$2" 2>/dev/null; then
        rm -f "$_SAC_TMP"
        return 1
    fi
    return 0
}

# geoip-cn.srs 指纹：换 SRS 前记录，rebuild 校验失败时仅在文件确实
# 变化且有备份时才回滚，避免无谓降级到更旧的规则集。
sb_srs_fingerprint() {
    _SF="$BASE/rule-set/geoip-cn.srs"
    if [ ! -f "$_SF" ]; then
        printf '%s' "none"
        return 0
    fi
    _SH="$(sha256_file "$_SF" 2>/dev/null)"
    if [ -n "$_SH" ]; then
        printf '%s' "$_SH"
    else
        wc -c < "$_SF" 2>/dev/null | tr -d ' \r\n'
    fi
}

sb_srs_rollback_if_changed() {
    [ "$(sb_srs_fingerprint)" != "$1" ] || return 1
    [ -s "$BASE/rule-set/geoip-cn.srs.bak" ] || return 1
    sb_atomic_copy "$BASE/rule-set/geoip-cn.srs.bak" "$BASE/rule-set/geoip-cn.srs" || return 1
    echo "[!] 已用 geoip-cn.srs.bak 回滚规则集。"
    return 0
}

# 强制安装备份（${BASE}.backup.*）只保留最近 2 份。按名字里的时间戳
# 排序（.50）：cp -a 保留源目录旧 mtime，按 mtime 会误删刚做的备份。
prune_auto_backups() {
    ls -d "$BASE".backup.* 2>/dev/null | sort -r | tail -n +3 | while IFS= read -r _PB; do
        case "$_PB" in
            "$BASE".backup.*) [ -d "$_PB" ] && rm -rf -- "$_PB" ;;
        esac
    done
}

# acme reloadcmd：运行时读 gomemlimit/oom-score 落盘，不再烘焙固定值；
# \$ 保证生成/保存时不展开，续期执行时才求值。acme.sh 包装器生成的
# reloadcmd 与此保持同形，存量配置靠 migrate_acme_reloadcmd 迁移。
sb_acme_reloadcmd() {
    printf '%s' "if [ -d $BASE/.global-operation.lock ]; then date +%s > $BASE/.cert-pin-dirty; exit 0; fi; if command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet sing-box; then systemctl restart sing-box; sleep 2; echo \$(cat $BASE/oom-score 2>/dev/null || echo 800) > /proc/\$(pgrep -f ^/usr/local/bin/sing-box | head -1)/oom_score_adj 2>/dev/null; elif pgrep -f ^/usr/local/bin/sing-box >/dev/null 2>&1; then printf %s \$\$ > $BASE/.maintenance; kill \$(pgrep -f ^/usr/local/bin/sing-box) 2>/dev/null; sleep 1; GOMEMLIMIT=\$(cat $BASE/gomemlimit 2>/dev/null || echo 24MiB) nohup /usr/local/bin/sing-box run -c $BASE/config.json >/dev/null 2>&1 & sleep 2; echo \$(cat $BASE/oom-score 2>/dev/null || echo 800) > /proc/\$(pgrep -f ^/usr/local/bin/sing-box | head -1)/oom_score_adj 2>/dev/null; rm -f $BASE/.maintenance; fi; if pgrep -f ^/usr/local/bin/sing-box >/dev/null 2>&1 && [ -x $BASE/generate-links.sh ]; then if $BASE/generate-links.sh >/dev/null 2>&1; then rm -f $BASE/.cert-pin-dirty $BASE/.cert-pin-dirty.state; else date +%s > $BASE/.cert-pin-dirty; rm -f $BASE/.cert-pin-dirty.state; fi; else date +%s > $BASE/.cert-pin-dirty; rm -f $BASE/.cert-pin-dirty.state; fi"
}

# 存量迁移：重写 ~/.acme.sh 域名配置里本脚本烘焙的旧 reloadcmd
# （含 sing-box 路径与 GOMEMLIMIT/维护锁字样才动，用户自备的不碰）。
# SB_ACME_HOME 设置时只扫该目录（测试/自定义 acme home）。
migrate_acme_reloadcmd() {
    _MA_NEW="$(sb_acme_reloadcmd)"
    if [ -n "${SB_ACME_HOME:-}" ]; then
        _MA_HOMES="$SB_ACME_HOME"
    else
        _MA_HOMES="${HOME:-/root}/.acme.sh /root/.acme.sh"
    fi
    _MA_SEEN=""
    for _MA_HOME in $_MA_HOMES; do
        [ -d "$_MA_HOME" ] || continue
        case " $_MA_SEEN " in *" $_MA_HOME "*) continue ;; esac
        _MA_SEEN="$_MA_SEEN $_MA_HOME"
        for _MA_CONF in "$_MA_HOME"/*/*.conf; do
            [ -f "$_MA_CONF" ] || continue
            grep -q '^Le_ReloadCmd=' "$_MA_CONF" 2>/dev/null || continue
            grep '^Le_ReloadCmd=' "$_MA_CONF" 2>/dev/null | grep -q '/usr/local/bin/sing-box' || continue
            grep '^Le_ReloadCmd=' "$_MA_CONF" 2>/dev/null | grep -Fq "$BASE/.maintenance" || continue
            grep -Fq "$_MA_NEW" "$_MA_CONF" 2>/dev/null && continue
            _MA_TMP="$_MA_CONF.sb.$$"
            if SB_NEW_RELOADCMD="$_MA_NEW" awk -v q="'" \
                '/^Le_ReloadCmd=/ { print "Le_ReloadCmd=" q ENVIRON["SB_NEW_RELOADCMD"] q; next } { print }' \
                "$_MA_CONF" > "$_MA_TMP" 2>/dev/null && [ -s "$_MA_TMP" ]; then
                cat "$_MA_TMP" > "$_MA_CONF" 2>/dev/null || true
            fi
            rm -f "$_MA_TMP"
        done
    done
}

# ==========================================================
# Common
# ==========================================================

random_password() {
    # 用内核随机源，避免拉起 sing-box 进程（小内存机器上会被 OOM 杀掉导致空值）
    if [ -r /dev/urandom ]; then
        tr -dc 'A-Za-z0-9' < /dev/urandom | head -c 32
    else
        "$BIN" generate rand --base64 24 2>/dev/null | tr -d '\n'
    fi
}

normalize_uint() {
    _NU="${1:-}"
    case "$_NU" in
        ''|*[!0-9]*) printf '%s' "$_NU"; return 0 ;;
    esac
    _NU="$(printf '%s' "$_NU" | sed 's/^0*//')"
    [ -n "$_NU" ] || _NU=0
    printf '%s' "$_NU"
}

valid_port() {
    case "${1:-}" in
        ''|*[!0-9]*) return 1 ;;
    esac
    [ "$1" -ge 1 ] && [ "$1" -le 65535 ]
}

# PID 身份校验（.50）：kill/判活前核对 /proc/<pid>/cmdline 含期望特征，
# 防重启后 PID 被复用时误杀无关进程、锁永久假活。cmdline 不可读视为不匹配。
sb_pid_is() {
    case "${1:-}" in ''|*[!0-9]*) return 1 ;; esac
    [ -n "${2:-}" ] || return 1
    [ -r "/proc/$1/cmdline" ] || return 1
    tr '\0' ' ' < "/proc/$1/cmdline" 2>/dev/null | grep -Fq -- "$2"
}

# 按 pid 文件杀进程：身份不符（PID 已复用）则不杀，只清文件。
sb_kill_pidfile() {
    _KP_PID="$(cat "$1" 2>/dev/null | tr -d ' \r\n')"
    if [ -n "$_KP_PID" ] && sb_pid_is "$_KP_PID" "$2"; then
        kill "${3:--9}" "$_KP_PID" 2>/dev/null || true
    fi
    rm -f "$1"
}

# 订阅子进程可能是 httpd 或 HTTPS 的 openssl s_server。
sb_kill_subscription_child() {
    _KSC_PID="$(cat "$BASE/.subscription-httpd.pid" 2>/dev/null | tr -d ' \r\n')"
    if [ -n "$_KSC_PID" ]; then
        if sb_pid_is "$_KSC_PID" "httpd" || sb_pid_is "$_KSC_PID" "openssl"; then
            kill -9 "$_KSC_PID" 2>/dev/null || true
        fi
    fi
    rm -f "$BASE/.subscription-httpd.pid"
}

# 端口实际占用检测（.50）：读 /proc/net/{tcp,tcp6,udp,udp6} 本地端口，
# 不依赖 ss/netstat（Alpine/BusyBox 兼容）；/proc 不可用时降级 ss。
port_in_use() {
    case "${1:-}" in ''|*[!0-9]*) return 1 ;; esac
    _PU_HEX="$(printf '%04X' "$1" 2>/dev/null)"
    [ -n "$_PU_HEX" ] || return 1
    for _PU_F in /proc/net/tcp /proc/net/tcp6; do
        [ -r "$_PU_F" ] || continue
        awk -v h=":$_PU_HEX" '$2 ~ (h "$") && $4 == "0A" { found=1 } END { exit(found ? 0 : 1) }' "$_PU_F" 2>/dev/null && return 0
    done
    for _PU_F in /proc/net/udp /proc/net/udp6; do
        [ -r "$_PU_F" ] || continue
        awk -v h=":$_PU_HEX" '$2 ~ (h "$") { found=1 } END { exit(found ? 0 : 1) }' "$_PU_F" 2>/dev/null && return 0
    done
    if [ ! -r /proc/net/tcp ] && command -v ss >/dev/null 2>&1; then
        ss -lntu 2>/dev/null | grep -Eq "[:.]$1[[:space:]]" && return 0
    fi
    return 1
}

inbound_has_port() {
    for _F in "$INBOUND_DIR"/*.json; do
        [ -s "$_F" ] || continue
        case "$_F" in "$INBOUND_DIR/vless-argo.json"|"$INBOUND_DIR/vmess-argo.json") continue ;; esac
        [ "$(jq -r '.listen_port' "$_F" 2>/dev/null)" = "$1" ] && return 0
    done
    return 1
}

next_inbound_port() {
    _MAX=0
    for _F in "$INBOUND_DIR"/*.json; do
        [ -s "$_F" ] || continue
        case "$_F" in "$INBOUND_DIR/vless-argo.json"|"$INBOUND_DIR/vmess-argo.json") continue ;; esac
        _P="$(jq -r '.listen_port' "$_F" 2>/dev/null)"
        case "$_P" in
            ''|*[!0-9]*) continue ;;
        esac
        [ "$_P" -gt "$_MAX" ] && _MAX="$_P"
    done
    if [ "$_MAX" -eq 0 ]; then
        echo 40443
    elif [ "$_MAX" -ge 65535 ]; then
        echo ""
    else
        echo $((_MAX + 1))
    fi
}

pause() {
    echo
    printf '%b' "${C_BRIGHT_CYAN}按 Enter 继续...${C_RESET}"
    read x
}

command_exists() {
    command -v "$1" >/dev/null 2>&1
}

# 安全读 crontab（.92）：区分"无 crontab"（空表可写）与读取失败
# （权限/损坏，此时重写会清空用户其他 cron，必须中止）。
# 成功时把现有内容写到 $1 文件并返回 0；读取失败返回 1。
sb_cron_read() {
    _SCR_ERR="$1.err.$$"
    if crontab -l > "$1" 2> "$_SCR_ERR"; then
        rm -f "$_SCR_ERR"
        return 0
    fi
    if grep -qiE 'no crontab|no such file or directory' "$_SCR_ERR" 2>/dev/null; then
        : > "$1"
        rm -f "$_SCR_ERR"
        return 0
    fi
    echo "[!] 读取现有 crontab 失败（$(cat "$_SCR_ERR" 2>/dev/null | head -n 1)），已中止 crontab 修改，避免清空其他条目。" >&2
    rm -f "$_SCR_ERR"
    return 1
}

# 下载完整性校验：使用 GitHub Release API 返回的 asset digest（sha256:...），
# 或上游发布的 sha256sum.txt。校验不过一律拒绝使用下载文件，避免被篡改的
# 二进制以 root 身份运行。低内存机器上 sha256sum 为流式计算，内存占用可忽略。
sha256_file() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$1" 2>/dev/null | awk '{print $1}'
    elif command -v shasum >/dev/null 2>&1; then
        shasum -a 256 "$1" 2>/dev/null | awk '{print $1}'
    elif command -v openssl >/dev/null 2>&1; then
        openssl dgst -sha256 "$1" 2>/dev/null | sed 's/.*= //'
    else
        return 1
    fi
}

verify_sha256() {
    _VS_FILE="$1"
    _VS_EXPECTED="$(printf '%s' "${2:-}" | sed 's/^sha256://' | tr 'A-F' 'a-f')"
    case "$_VS_EXPECTED" in
        ''|*[!0-9a-f]*)
            echo "[!] 缺少有效的 SHA-256 校验值，已拒绝使用下载文件：$_VS_FILE" >&2
            return 1
            ;;
    esac
    if [ "${#_VS_EXPECTED}" -ne 64 ]; then
        echo "[!] SHA-256 校验值长度异常，已拒绝使用下载文件：$_VS_FILE" >&2
        return 1
    fi
    _VS_ACTUAL="$(sha256_file "$_VS_FILE")"
    _VS_ACTUAL="$(printf '%s' "$_VS_ACTUAL" | tr 'A-F' 'a-f')"
    if [ -z "$_VS_ACTUAL" ]; then
        echo "[!] 无法计算 SHA-256（需要 sha256sum / shasum / openssl），已拒绝使用下载文件。" >&2
        return 1
    fi
    if [ "$_VS_ACTUAL" != "$_VS_EXPECTED" ]; then
        echo "[!] SHA-256 校验失败：$_VS_FILE" >&2
        echo "    期望：$_VS_EXPECTED" >&2
        echo "    实际：$_VS_ACTUAL" >&2
        return 1
    fi
    echo "[+] SHA-256 校验通过：$(basename "$_VS_FILE")"
    return 0
}

kernel_binary_has_gvisor() {
    [ -x "$BIN" ] && [ -r "$BIN" ] || return 2
    LC_ALL=C grep -q -- 'with_gvisor,' "$BIN" 2>/dev/null
    return $?
}

kernel_flavor_current() {
    _KF=""
    if [ -r "$BASE/kernel-flavor" ]; then
        IFS= read -r _KF < "$BASE/kernel-flavor" || _KF=""
    fi
    case "$_KF" in
        extended-lite|lite)
            printf '%s' "extended-lite"
            return 0
            ;;
    esac

    # 旧版 lite 内核也把 kernel-flavor 写成 extended；用缓存/构建信息一次性识别，
    # 避免面板反复启动 sing-box version（完整内核会带来 40-60MB 的额外峰值）。
    _KG=""
    if [ -r "$BASE/kernel-gvisor" ]; then
        IFS= read -r _KG < "$BASE/kernel-gvisor" || _KG=""
    fi
    case "$_KG" in
        0|1) ;;
        *)
            kernel_binary_has_gvisor
            _KGRC=$?
            case "$_KGRC" in
                0) _KG=1 ;;
                1) _KG=0 ;;
                *) _KG=1 ;;
            esac
            if [ "$_KGRC" -le 1 ]; then
                printf '%s\n' "$_KG" > "$BASE/kernel-gvisor" 2>/dev/null || true
            fi
            ;;
    esac

    if [ "$_KG" = "0" ]; then
        if [ "$_KF" != "extended-lite" ]; then
            printf '%s\n' "extended-lite" > "$BASE/kernel-flavor" 2>/dev/null || true
        fi
        printf '%s' "extended-lite"
    else
        printf '%s' "extended"
    fi
}

kernel_display_name() {
    case "${1:-$(kernel_flavor_current)}" in
        extended-lite|lite) printf '%s' "sing-box-extended-lite" ;;
        *) printf '%s' "sing-box-extended" ;;
    esac
}

kernel_lite_mode() {
    [ "$(kernel_flavor_current)" = "extended-lite" ]
}

systemd_running() {
    [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1
}

dependencies_ready() {
    for _DC in curl wget tar gzip jq openssl busybox pgrep; do
        command_exists "$_DC" || return 1
    done
    # CA 根证书缺失时所有 HTTPS 下载/校验都会失败，提前算依赖不齐（.92）
    if [ ! -s /etc/ssl/certs/ca-certificates.crt ] && [ ! -s /etc/ssl/cert.pem ] &&
       [ ! -s /etc/pki/tls/certs/ca-bundle.crt ] && [ ! -s /etc/ssl/ca-bundle.pem ] &&
       [ ! -s /etc/ssl/certs/ca-bundle.crt ]; then
        return 1
    fi
    # 无 systemd 时自启/watchdog/geoip 刷新全靠 crontab（.92）
    if ! systemd_running && ! command_exists crontab; then
        return 1
    fi
    if command_exists httpd || [ -x /usr/sbin/httpd ]; then
        return 0
    fi
    busybox --list 2>/dev/null | grep -qx httpd
}

singbox_running() {
    if pgrep -f ^$BIN >/dev/null 2>&1; then
        return 0
    fi
    systemd_running && systemctl is-active --quiet sing-box 2>/dev/null
}

# 订阅服务存活：systemd 看 unit，非 systemd 看 wrapper 进程身份
subscription_running() {
    if systemd_running; then
        systemctl is-active --quiet sing-box-sub 2>/dev/null
        return $?
    fi
    _SR_PID="$(cat "$BASE/.subscription.lock" 2>/dev/null | tr -d ' \r\n')"
    sb_pid_is "$_SR_PID" "serve-subscription.sh"
}

singbox_stop_for_check() {
    if systemd_running; then
        systemctl stop sing-box 2>/dev/null || true
    fi
    _STOP_PIDS="$(pgrep -f ^$BIN 2>/dev/null)"
    if [ -n "$_STOP_PIDS" ]; then
        kill $_STOP_PIDS 2>/dev/null || true
    fi
    _STOP_WAIT=0
    while singbox_running && [ "$_STOP_WAIT" -lt 10 ]; do
        sleep 1
        _STOP_WAIT=$((_STOP_WAIT + 1))
    done
    ! singbox_running
}

ask_yes_no() {

    printf '%b' "${C_BRIGHT_YELLOW}$1 [y/N]: ${C_RESET}"
    read ANSWER

    case "$ANSWER" in
        [yY]|[yY][eE][sS]) return 0 ;;
        *) return 1 ;;
    esac
}

# 默认 Y（直接回车即开启）
ask_yes_no_yes() {

    printf "%s [Y/n]: " "$1"
    read ANSWER

    case "$ANSWER" in
        [nN]|[nN][oO]) return 1 ;;
        *) return 0 ;;
    esac
}

work_dir() {
    # /tmp 在小内存机器上是 tmpfs（内存盘），大文件放进去会触发 OOM 杀掉 SSH 会话
    for d in /var/tmp /root /usr/local/src; do
        mkdir -p "$d" 2>/dev/null || continue
        case "$(df -P "$d" 2>/dev/null | tail -n 1 | awk '{print $1}')" in
            tmpfs*) ;;
            *)
                echo "$d/$1"
                return 0
                ;;
        esac
    done

    echo "/root/$1"
}

# 带大小上限的下载（.50）：curl 用 --max-filesize 硬限；wget 无硬限，
# 下载后查大小超限即删。防异常响应塞爆小磁盘。
sb_download_capped() {
    _DC_URL="$1"; _DC_OUT="$2"; _DC_CAP="$3"
    if command -v curl >/dev/null 2>&1; then
        curl -fL --connect-timeout 15 --max-time 300 --max-filesize "$_DC_CAP" \
            --limit-rate 2m "$_DC_URL" -o "$_DC_OUT"
        _DC_RC=$?
        [ "$_DC_RC" = "0" ] && return 0
        # curl 失败再试 wget（.92）：部分 NAT/镜像环境只有其一能通。
        # 超限（curl 63）不重试，避免 wget 无硬限把大文件拉满磁盘。
        rm -f "$_DC_OUT"
        [ "$_DC_RC" = "63" ] && return 1
        command -v wget >/dev/null 2>&1 || return 1
        echo "[!] curl 下载失败，改用 wget 重试。" >&2
    fi
    wget -q -T 300 --limit-rate=2m "$_DC_URL" -O "$_DC_OUT" || return 1
    _DC_SIZE="$(wc -c < "$_DC_OUT" 2>/dev/null | tr -d ' ')"
    case "$_DC_SIZE" in ''|*[!0-9]*) _DC_SIZE=0 ;; esac
    if [ "$_DC_SIZE" -gt "$_DC_CAP" ]; then
        rm -f "$_DC_OUT"
        echo "[!] 下载文件超过大小上限（$_DC_SIZE > $_DC_CAP 字节），已拒绝。" >&2
        return 1
    fi
    return 0
}



# ==========================================================
# Detect OS
# ==========================================================

detect_os() {

    if [ ! -f /etc/os-release ]; then
        echo "无法识别 Linux 系统。"
        exit 1
    fi

    . /etc/os-release

    OS_ID="${ID:-unknown}"
    OS_NAME="${NAME:-unknown}"
    ARCH="$(uname -m)"

    case "$ARCH" in
        x86_64|amd64)
            SB_ARCH="amd64"
            ;;
        aarch64|arm64)
            SB_ARCH="arm64"
            ;;
        armv7l|armv7)
            SB_ARCH="armv7"
            ;;
        *)
            echo "不支持架构：$ARCH"
            exit 1
            ;;
    esac

    case "$OS_ID" in
        alpine)
            LIBC="musl"
            ;;
        debian|ubuntu)
            LIBC="glibc"
            ;;
        *)
            echo "当前仅支持 Alpine / Debian / Ubuntu。"
            echo "当前系统：$OS_NAME"
            exit 1
            ;;
    esac

    echo
    echo "系统      : $OS_NAME"
    echo "架构      : $ARCH"
    echo "sing-box  : linux-$SB_ARCH"
    echo "C Library : $LIBC"
}

# ==========================================================
# Dependencies
# ==========================================================

install_dependencies() {

    # 磁盘预检（.92）：内核包+解压+备份约需 256MB，空间不足在下载
    # 前明确中止，不在解压/替换中途爆盘留残缺组件。df 读不到时不拦。
    _DISK_AVAIL_KB="$(df -Pk "$BASE" 2>/dev/null | awk 'NR==2 {print $4}')"
    case "$_DISK_AVAIL_KB" in
        ''|*[!0-9]*) ;;
        *)
            if [ "$_DISK_AVAIL_KB" -lt 262144 ]; then
                echo "[!] $BASE 所在分区可用空间不足 256MB（约 $((_DISK_AVAIL_KB / 1024))MB），已中止；清理磁盘后重跑。" >&2
                return 1
            fi
            ;;
    esac

    if dependencies_ready; then
        # 默认不为“升级而升级”惊动低内存机器的软件源；显式设置
        # SB_UPGRADE_DEPS=1 时，把已装依赖升到发行版仓库的最新版。
        case "${SB_UPGRADE_DEPS:-0}" in
            1|true|TRUE|yes|YES)
                echo
                echo "[+] SB_UPGRADE_DEPS=1：升级系统依赖到仓库最新版..."
                if [ "$OS_ID" = "alpine" ]; then
                    apk update >/dev/null 2>&1
                    apk upgrade curl wget tar gzip ca-certificates iproute2 jq procps coreutils openssl busybox busybox-extras >/dev/null 2>&1 || true
                else
                    export DEBIAN_FRONTEND=noninteractive
                    apt-get update >/dev/null 2>&1 || true
                    apt-get install -y --only-upgrade curl wget tar gzip ca-certificates iproute2 jq procps coreutils openssl busybox >/dev/null 2>&1 || true
                fi
                dependencies_ready && return 0
                echo "[!] 依赖升级后仍有缺失，继续走下面的安装流程。"
                ;;
            *)
                return 0
                ;;
        esac
    fi

    echo
    echo "[+] 安装依赖..."

    APT_LOG="$BASE/.apt-install.log"

    if [ "$OS_ID" = "alpine" ]; then

        apk update >/dev/null 2>&1

        apk add \
            curl \
            wget \
            tar \
            gzip \
            ca-certificates \
            iproute2 \
            jq \
            procps \
            coreutils \
            openssl \
            busybox \
            busybox-extras \
            procps \
            >/dev/null 2>&1

    else

        export DEBIAN_FRONTEND=noninteractive

        : > "$APT_LOG"

        apt-get update >>"$APT_LOG" 2>&1 || true

        apt-get install -y \
            curl \
            wget \
            tar \
            gzip \
            ca-certificates \
            iproute2 \
            jq \
            procps \
            coreutils \
            openssl \
            busybox \
            cron \
            >>"$APT_LOG" 2>&1 || true

        # Debian 转 LTS 后常见：Packages 索引里还留着旧版本号，
        # 但对应 .deb 已从 pool 下架 → 404。清缓存强制走 IPv4 再试一次。
        if ! command_exists jq; then
            rm -rf /var/lib/apt/lists/*
            apt-get update -o Acquire::ForceIPv4=true >>"$APT_LOG" 2>&1 || true
            apt-get install -y \
                curl \
                wget \
                tar \
                gzip \
                ca-certificates \
                iproute2 \
                jq \
                procps \
                coreutils \
                openssl \
                busybox \
                cron \
                -o Acquire::ForceIPv4=true \
                >>"$APT_LOG" 2>&1 || true
        fi
    fi

    # 软件源彻底坏掉时兜底：jq 是单文件静态二进制，直接从 GitHub 取
    if ! command_exists jq; then
        install_jq_static || true
    fi

    # 逐个核对，缺什么说什么，不再静默继续到后面才炸
    MISSING=""
    for c in curl wget tar gzip jq openssl busybox pgrep; do
        command_exists "$c" || MISSING="${MISSING:+$MISSING }$c"
    done
    if [ ! -s /etc/ssl/certs/ca-certificates.crt ] && [ ! -s /etc/ssl/cert.pem ] &&
       [ ! -s /etc/pki/tls/certs/ca-bundle.crt ] && [ ! -s /etc/ssl/ca-bundle.pem ] &&
       [ ! -s /etc/ssl/certs/ca-bundle.crt ]; then
        MISSING="${MISSING:+$MISSING }ca-certificates"
    fi
    if ! systemd_running && ! command_exists crontab; then
        if [ "$OS_ID" = "alpine" ]; then
            MISSING="${MISSING:+$MISSING }busybox-extras(crontab)"
        else
            MISSING="${MISSING:+$MISSING }cron"
        fi
    fi

    # Alpine 的 httpd 在 busybox-extras 包里；Debian 用 busybox 的 httpd applet
    if ! command_exists httpd && [ ! -x /usr/sbin/httpd ]; then
        if ! command_exists busybox || ! busybox --list 2>/dev/null | grep -qx httpd; then
            if [ "$OS_ID" = "alpine" ]; then
                MISSING="${MISSING:+$MISSING }busybox-extras"
            else
                MISSING="${MISSING:+$MISSING }busybox"
            fi
        fi
    fi

    if [ -n "$MISSING" ]; then

        echo
        echo "[!] 依赖安装失败，缺少：$MISSING"

        if [ -s "$APT_LOG" ]; then
            echo
            echo "----- 软件源错误（末尾 15 行）-----"
            tail -n 15 "$APT_LOG"
            echo "-----------------------------------"
        fi

        echo
        if [ "$OS_ID" = "alpine" ]; then
            echo "可手动安装后重跑：apk add $MISSING"
        else
            echo "可手动安装后重跑：apt-get install -y $MISSING"
        fi
        return 1
    fi

    rm -f "$APT_LOG"
    return 0
}

# jq 静态二进制兜底（apt 源 404 / 索引不同步时用）
# 上游每个 release 同时发布 sha256sum.txt；先下载到临时文件校验通过再安装，
# 不再把未校验的二进制直接写进 /usr/local/bin。
install_jq_static() {

    case "$SB_ARCH" in
        amd64) JQ_ARCH="amd64" ;;
        arm64) JQ_ARCH="arm64" ;;
        armv7) JQ_ARCH="armhf" ;;
        *) return 1 ;;
    esac

    echo "[+] 软件源不可用，尝试下载 jq 静态二进制..."

    _JQ_TMP="/usr/local/bin/.jq-download.$$"
    _JQ_SUMS="$BASE/.jq-sha256sum.$$"
    rm -f "$_JQ_TMP" "$_JQ_SUMS"

    # 先解析 latest 的具体 tag，二进制与校验文件取同一 release
    # （.92）：两次 latest 之间若恰好发新版，校验必失败白跑。
    _JQ_TAG="$(curl -fsSL --max-time 15 -H "Accept: application/vnd.github+json" \
        "https://api.github.com/repos/jqlang/jq/releases/latest" 2>/dev/null |
        sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -n 1)"
    case "$_JQ_TAG" in
        ''|*[!0-9A-Za-z.-]*) _JQ_BASE="https://github.com/jqlang/jq/releases/latest/download" ;;
        *) _JQ_BASE="https://github.com/jqlang/jq/releases/download/$_JQ_TAG" ;;
    esac
    if ! sb_download_capped "$_JQ_BASE/jq-linux-$JQ_ARCH" "$_JQ_TMP" 8388608 2>/dev/null; then
        rm -f "$_JQ_TMP"
        return 1
    fi

    if ! sb_download_capped "$_JQ_BASE/sha256sum.txt" "$_JQ_SUMS" 1048576 2>/dev/null; then
        echo "[!] 无法下载 jq 的 sha256sum.txt，已放弃静态二进制兜底。"
        rm -f "$_JQ_TMP" "$_JQ_SUMS"
        return 1
    fi

    _JQ_EXPECTED="$(awk -v f="jq-linux-$JQ_ARCH" '$2 == f || $2 == "*" f {print $1; exit}' "$_JQ_SUMS" 2>/dev/null)"
    rm -f "$_JQ_SUMS"

    if ! verify_sha256 "$_JQ_TMP" "$_JQ_EXPECTED"; then
        rm -f "$_JQ_TMP"
        return 1
    fi

    chmod 755 "$_JQ_TMP" 2>/dev/null || { rm -f "$_JQ_TMP"; return 1; }

    if "$_JQ_TMP" --version >/dev/null 2>&1; then
        if mv -f "$_JQ_TMP" /usr/local/bin/jq; then
            echo "[+] jq 已安装到 /usr/local/bin/jq（$(/usr/local/bin/jq --version)）"
            return 0
        fi
    fi

    rm -f "$_JQ_TMP"
    return 1
}

# ==========================================================
# Latest Stable sing-box
# ==========================================================

# 所有协议都依赖扩展内核（官方内核不支持 XHTTP / VLESS Encryption）。
# 安装时按内存自动选择：低于 128MB 使用裁剪版，128MB 及以上使用完整版。
detect_memory_mode() {
    _DM_MEM_KB=""
    if [ -r /proc/meminfo ]; then
        _DM_MEM_KB="$(awk '/^MemTotal:/ {print $2; exit}' /proc/meminfo 2>/dev/null)"
    fi
    case "$_DM_MEM_KB" in
        ''|*[!0-9]*) _DM_MEM_KB="" ;;
    esac
    # cgroup/OpenVZ 是实际硬限制：128MB（十进制）及以上使用完整版。
    # MemTotal 不含内核/固件保留，仍用 112MiB 作为名义 128MB 的下界。
    _DM_HARD_LOW_BYTES=$((128 * 1000 * 1000))
    _DM_MEM_LOW_KB=$((112 * 1024))

    _DM_CG_LOW=0
    _DM_CG_SEEN=0
    _DM_CG_FILES="/sys/fs/cgroup/memory.max /sys/fs/cgroup/memory/memory.limit_in_bytes"

    # cgroup v2：当前 cgroup 及其父级都可能设置内存上限。
    _DM_V2PATH=""
    if [ -r /proc/self/cgroup ]; then
        _DM_V2PATH="$(awk -F: '$1=="0" && $2=="" {print $3; exit}' /proc/self/cgroup 2>/dev/null)"
    fi
    case "$_DM_V2PATH" in
        /*)
            _DM_P="$_DM_V2PATH"
            while :; do
                _DM_CG_FILES="$_DM_CG_FILES /sys/fs/cgroup${_DM_P%/}/memory.max"
                [ "$_DM_P" = "/" ] && break
                _DM_P="${_DM_P%/*}"
                [ -n "$_DM_P" ] || _DM_P="/"
            done
            ;;
    esac

    # cgroup v1：memory 控制器下的当前 cgroup 及其父级。
    _DM_V1PATH=""
    if [ -r /proc/self/cgroup ]; then
        _DM_V1PATH="$(awk -F: '$2 ~ /(^|,)memory(,|$)/ {print $3; exit}' /proc/self/cgroup 2>/dev/null)"
    fi
    case "$_DM_V1PATH" in
        /*)
            _DM_P="$_DM_V1PATH"
            while :; do
                _DM_CG_FILES="$_DM_CG_FILES /sys/fs/cgroup/memory${_DM_P%/}/memory.limit_in_bytes"
                [ "$_DM_P" = "/" ] && break
                _DM_P="${_DM_P%/*}"
                [ -n "$_DM_P" ] || _DM_P="/"
            done
            ;;
    esac

    for _DM_FILE in $_DM_CG_FILES; do
        [ -r "$_DM_FILE" ] || continue
        _DM_VAL="$(tr -d ' \r\n' < "$_DM_FILE" 2>/dev/null)"
        case "$_DM_VAL" in
            ''|max|*[!0-9]*) continue ;;
        esac
        _DM_CG_SEEN=1
        if [ "${#_DM_VAL}" -le 8 ]; then
            _DM_CG_LOW=1
        elif [ "${#_DM_VAL}" -eq 9 ] && [ "$_DM_VAL" -lt "$_DM_HARD_LOW_BYTES" ]; then
            _DM_CG_LOW=1
        fi
    done

    if [ "$_DM_CG_LOW" = "1" ]; then
        printf '%s\n' "extended-lite"
        return 0
    fi

    # OpenVZ/UBC：vmguarpages 等内存资源以页为单位。
    _DM_OVZ_LOW=0
    _DM_PAGE_BYTES=4096
    if command -v getconf >/dev/null 2>&1; then
        _DM_PS="$(getconf PAGESIZE 2>/dev/null)"
        case "$_DM_PS" in
            ''|*[!0-9]*) ;;
            *)
                [ "$_DM_PS" -gt 0 ] && _DM_PAGE_BYTES="$_DM_PS"
                ;;
        esac
    fi
    _DM_OVZ_LIMIT=$((_DM_HARD_LOW_BYTES / _DM_PAGE_BYTES))
    for _DM_BC in /proc/user_beancounters /proc/bc/*/resources; do
        [ -r "$_DM_BC" ] || continue
        if awk -v lim="$_DM_OVZ_LIMIT" '
            {
                for (i = 1; i <= NF; i++) {
                    if ($i == "vmguarpages" || $i == "privvmpages" ||
                        $i == "oomguarpages" || $i == "physpages") {
                        b = $(i + 3) + 0;
                        l = $(i + 4) + 0;
                        if ((b > 0 && b < lim) || (l > 0 && l < lim)) low = 1;
                    }
                }
            }
            END { exit !low }
        ' "$_DM_BC" 2>/dev/null; then
            _DM_OVZ_LOW=1
        fi
    done
    if [ "$_DM_OVZ_LOW" = "1" ]; then
        printf '%s\n' "extended-lite"
        return 0
    fi

    if [ -n "$_DM_MEM_KB" ]; then
        # MemTotal 已扣除内核/固件保留，用 112MiB 作为名义 128MB 的下界。
        if [ "${#_DM_MEM_KB}" -le 5 ] ||
           { [ "${#_DM_MEM_KB}" -eq 6 ] && [ "$_DM_MEM_KB" -lt "$_DM_MEM_LOW_KB" ]; }; then
            printf '%s\n' "extended-lite"
        else
            printf '%s\n' "extended"
        fi
        return 0
    fi

    if [ "$_DM_CG_SEEN" = "1" ]; then
        printf '%s\n' "extended"
        return 0
    fi

    printf '%s\n' "extended-lite"
}

select_kernel_flavor() {

    KERNEL_FLAVOR="$(detect_memory_mode)"
    _KERNEL_REASON="已按系统内存自动识别"
    case "$KERNEL_FLAVOR" in
        extended-lite|extended) ;;
        *) KERNEL_FLAVOR="extended-lite" ;;
    esac

    if [ -r /proc/user_beancounters ]; then
        echo "  提示：检测到 OpenVZ/UBC 内存限制，档位按硬限制判定；与商家标称不一致时以面板 [7→2] 切换内核为准。"
    fi
    ui_title "内核准备"
    printf '%b\n' "  ${_KERNEL_REASON}: ${C_CYAN}$(kernel_display_name "$KERNEL_FLAVOR")${C_RESET}"
    if [ "$KERNEL_FLAVOR" = "extended-lite" ]; then
        echo "  低内存模式：保留当前五协议；不含 WARP"
    else
        echo "  完整模式：含 gVisor / WARP"
    fi
    echo
    return 0
}

install_singbox() {

    FLAVOR="${KERNEL_FLAVOR:-$(kernel_flavor_current)}"
    case "$FLAVOR" in
        extended-lite|lite)
            FLAVOR="extended-lite"
            _KREPO="$KERNEL_REPO_LITE"
            _KLABEL="sing-box-extended-lite"
            _KFILEPREFIX="sing-box-extended-lite"
            ;;
        *)
            FLAVOR="extended"
            _KREPO="$KERNEL_REPO"
            _KLABEL="sing-box-extended"
            _KFILEPREFIX="sing-box"
            ;;
    esac

    echo
    echo "=========================================="
    echo " 下载最新 stable ${_KLABEL}"
    echo "=========================================="

    API="https://api.github.com/repos/${_KREPO}/releases/latest"
    JSON="$(curl -fsSL --max-time 15 --retry 2 --retry-delay 2 \
        -H "Accept: application/vnd.github+json" \
        -H "X-GitHub-Api-Version: 2022-11-28" \
        "$API" 2>/dev/null || true)"
    LTAG="$(printf '%s\n' "$JSON" | jq -r '.tag_name // empty' 2>/dev/null)"

    if [ -z "$LTAG" ] || [ "$LTAG" = "null" ]; then
        echo "获取 ${_KLABEL} 最新版本失败。"
        case "$JSON" in
            *"rate limit"*|*"API rate"*) echo "GitHub API 已限流（未认证 60 次/小时/IP），等约一小时或换出口 IP 后重试。" ;;
            *) echo "请检查网络后重试（也可能是 GitHub API 限流）。" ;;
        esac
        exit 1
    fi

    # releases/latest 按 GitHub 定义只返回最新正式版；再显式拒绝 draft / prerelease，
    # 并校验 tag 形状，避免异常响应拼出意料之外的下载地址。
    if ! printf '%s\n' "$JSON" | jq -e '.draft == false and .prerelease == false' >/dev/null 2>&1; then
        echo "上游最新 release 不是正式版（draft/prerelease），已中止：$LTAG"
        exit 1
    fi

    VERSION="${LTAG#v}"
    case "$VERSION" in
        [0-9]*.[0-9]*.[0-9]*|*-extended-[0-9]*.[0-9]*.[0-9]*) ;;
        *)
            echo "上游内核版本号异常，已中止：$LTAG"
            exit 1
            ;;
    esac
    case "$VERSION" in
        *[!0-9A-Za-z.-]*)
            echo "上游内核版本号含非法字符，已中止：$LTAG"
            exit 1
            ;;
    esac

    _CUR_K_VER="$(cat "$BASE/sing-box-version" 2>/dev/null | tr -d ' \r\n')"
    if [ -z "$_CUR_K_VER" ] && [ -x "$BIN" ]; then
        _CUR_K_VER="$("$BIN" version 2>/dev/null | head -n 1 | awk '{print $3}')"
    fi
    if [ "$(kernel_flavor_current)" = "$FLAVOR" ] && [ -n "$_CUR_K_VER" ] && sb_version_lt "$VERSION" "$_CUR_K_VER" ]; then
        echo "目标内核 $VERSION 低于当前 $_CUR_K_VER，已拒绝降级。"
        exit 1
    fi

    FILE="${_KFILEPREFIX}-${VERSION}-linux-${SB_ARCH}.tar.gz"

    # 直接使用 release 中同名 asset 的下载地址与 digest，不再自行拼接后盲目解压。
    URL="$(printf '%s\n' "$JSON" | jq -r --arg f "$FILE" \
        '.assets[]? | select(.name == $f) | .browser_download_url // empty' 2>/dev/null | head -n 1)"
    DIGEST="$(printf '%s\n' "$JSON" | jq -r --arg f "$FILE" \
        '.assets[]? | select(.name == $f) | .digest // empty' 2>/dev/null | head -n 1)"

    if [ -z "$URL" ] || [ -z "$DIGEST" ]; then
        echo "上游 release $LTAG 中没有适用于 linux-${SB_ARCH} 的文件或其 SHA-256 digest：$FILE"
        echo "已中止，避免下载到错误架构或未校验的内核。"
        exit 1
    fi

    echo "内核版本：$VERSION"
    echo "内核类型：$FLAVOR"

    TMP="$(work_dir singbox-install).$$"
    ARCHIVE="$TMP/$FILE"

    echo "[+] $URL"

    OK=""
    TRY=0

    while [ -z "$OK" ] && [ "$TRY" -lt 3 ]; do
        TRY=$((TRY+1))

        rm -rf "$TMP"
        mkdir -p "$TMP"

        # 先落盘校验，再解压；旧版 wget | tar 管道无法校验完整性。
        if sb_download_capped "$URL" "$ARCHIVE" 134217728 \
           && verify_sha256 "$ARCHIVE" "$DIGEST" \
           && ! tar -tzf "$ARCHIVE" 2>/dev/null | grep -Eq '(^/|(^|/)\.\.(/|$))' \
           && tar -xzf "$ARCHIVE" -C "$TMP"; then
            OK=1
        else
            echo "下载、校验或解压失败，重试 $TRY/3 ..."
            sleep 3
        fi
    done

    [ -n "$OK" ] || {
        echo "下载、校验或解压失败。"
        rm -rf "$TMP"
        exit 1
    }

    SB="$(find "$TMP" -type f -name sing-box | head -n 1)"

    [ -n "$SB" ] || {
        echo "sing-box 二进制不存在。"
        rm -rf "$TMP"
        exit 1
    }

    if [ ! -x "$SB" ] || ! "$SB" version >/dev/null 2>&1; then
        echo "新内核不可执行或版本检查失败，已中止安装，当前内核未改动。"
        rm -rf "$TMP"
        exit 1
    fi

    _BIN_OLD=""
    if [ -x "$BIN" ]; then
        _BIN_OLD="$BASE/.sing-box-install-old.$$"
        if ! cp -p "$BIN" "$_BIN_OLD" 2>/dev/null; then
            echo "无法备份当前内核，已中止安装。"
            rm -rf "$TMP"
            exit 1
        fi
    fi
    _OLD_VER="$(cat "$BASE/sing-box-version" 2>/dev/null || true)"
    _OLD_FLAVOR="$(cat "$BASE/kernel-flavor" 2>/dev/null || true)"
    _OLD_GVISOR="$(cat "$BASE/kernel-gvisor" 2>/dev/null || true)"

    # 同目录临时文件 + rename，避免替换到一半留下残缺二进制；失败恢复旧内核与 metadata。
    _BIN_TMP="${BIN}.new.$$"
    rm -f "$_BIN_TMP"
    if ! cp -f "$SB" "$_BIN_TMP" || ! chmod 755 "$_BIN_TMP" || ! mv -f "$_BIN_TMP" "$BIN"; then
        echo "sing-box 二进制安装失败。"
        rm -f "$_BIN_TMP"
        rm -rf "$TMP"
        if [ -n "$_BIN_OLD" ] && [ -f "$_BIN_OLD" ]; then
            if cp -p "$_BIN_OLD" "$BIN" 2>/dev/null; then
                chmod 755 "$BIN" 2>/dev/null || true
                rm -f "$_BIN_OLD"
            else
                echo "[!] 旧内核恢复失败，备份保留在 $_BIN_OLD。" >&2
            fi
        fi
        exit 1
    fi
    chown 0:0 "$BIN" 2>/dev/null || true
    chmod 755 "$BIN"

    _INSTALL_OK=1
    if ! "$BIN" version >/dev/null 2>&1; then
        _INSTALL_OK=0
    fi
    # 存量配置用新内核校验（.92）：过不了就回滚旧内核，不留装完才发现
    # 服务起不来的组合。无存量配置（首装）跳过。
    if [ "$_INSTALL_OK" = "1" ] && [ -s "$CONFIG" ]; then
        if command -v timeout >/dev/null 2>&1; then
            timeout 60 "$BIN" check -c "$CONFIG" >/dev/null 2>&1 || _INSTALL_OK=0
        else
            "$BIN" check -c "$CONFIG" >/dev/null 2>&1 || _INSTALL_OK=0
        fi
        [ "$_INSTALL_OK" = "1" ] || echo "[!] 新内核无法通过存量配置校验，正在恢复旧内核。" >&2
    fi
    if [ "$_INSTALL_OK" = "1" ]; then
        printf '%s\n' "$VERSION" > "$BASE/sing-box-version" || _INSTALL_OK=0
    fi
    if [ "$_INSTALL_OK" = "1" ]; then
        printf '%s\n' "$FLAVOR" > "$BASE/kernel-flavor" || _INSTALL_OK=0
    fi
    if [ "$_INSTALL_OK" = "1" ]; then
        if [ "$FLAVOR" = "extended" ]; then
            printf '%s\n' 1 > "$BASE/kernel-gvisor" 2>/dev/null || _INSTALL_OK=0
        else
            printf '%s\n' 0 > "$BASE/kernel-gvisor" 2>/dev/null || _INSTALL_OK=0
        fi
    fi
    if [ "$_INSTALL_OK" != "1" ]; then
        echo "[!] 新内核验证或 metadata 写入失败，正在恢复旧内核。" >&2
        if [ -n "$_BIN_OLD" ] && [ -f "$_BIN_OLD" ]; then
            if cp -p "$_BIN_OLD" "$BIN" 2>/dev/null; then
                chown 0:0 "$BIN" 2>/dev/null || true
                chmod 755 "$BIN" 2>/dev/null || true
                rm -f "$_BIN_OLD"
            else
                echo "[!] 旧内核恢复失败，备份保留在 $_BIN_OLD。" >&2
            fi
        else
            rm -f "$BIN"
        fi
        if [ -n "$_OLD_VER" ]; then printf '%s\n' "$_OLD_VER" > "$BASE/sing-box-version" 2>/dev/null || true; else rm -f "$BASE/sing-box-version" 2>/dev/null || true; fi
        if [ -n "$_OLD_FLAVOR" ]; then printf '%s\n' "$_OLD_FLAVOR" > "$BASE/kernel-flavor" 2>/dev/null || true; else rm -f "$BASE/kernel-flavor" 2>/dev/null || true; fi
        if [ -n "$_OLD_GVISOR" ]; then printf '%s\n' "$_OLD_GVISOR" > "$BASE/kernel-gvisor" 2>/dev/null || true; else rm -f "$BASE/kernel-gvisor" 2>/dev/null || true; fi
        rm -rf "$TMP"
        # 只有恢复成功才在分支内删除备份；失败时保留给人工处理。
        exit 1
    fi
    rm -rf "$TMP"
    rm -f "$_BIN_OLD"
    KERNEL_FLAVOR="$FLAVOR"

    echo
    "$BIN" version
}

# ==========================================================
# Generate 100-year self-signed certificate (domain configurable)
# ==========================================================

# 询问证书域名 / IP，回车沿用当前值
ask_cert_domain() {

    if [ "${AUTO_INSTALL:-0}" = "1" ]; then
        echo "[自动安装] 使用默认 SNI：$CERT_SNI"
        return 0
    fi

    _ACD_TRY=0
    while :; do
        echo
        printf '%b' "${C_BRIGHT_CYAN}请输入证书域名 (SNI，仅 AnyTLS/Hysteria2 使用；Reality dest 保持 ${REALITY_SNI}) [默认: ${CERT_SNI}]: ${C_RESET}"
        # EOF（非交互 stdin）沿用默认 SNI，与旧行为一致；填错
        # 域名才走下面的重试/取消，不把无输入当填错中止安装。
        if ! IFS= read -r CERT_INPUT; then
            [ -n "$CERT_INPUT" ] || return 0
        fi
        CERT_INPUT="$(printf '%s' "$CERT_INPUT" | sed 's/^[[:space:]]*//; s/[[:space:]]*$//')"
        [ -n "$CERT_INPUT" ] || return 0
        cert_valid_name "$CERT_INPUT" && break
        _ACD_TRY=$((_ACD_TRY + 1))
        echo
        echo "[!] 域名格式不合法：$CERT_INPUT"
        echo "    域名需含至少两段（如 example.com），IP 需为标准写法。"
        if [ "$_ACD_TRY" -ge 3 ]; then
            echo "[!] 多次输入不合法，已取消，未改用默认 SNI 冒充。" >&2
            return 1
        fi
    done

    CERT_SNI="$CERT_INPUT"
    cert_apply_name
    cert_save_name

    echo "[+] 已设为：$CERT_SNI"
    return 0
}

generate_certificate() {

    mkdir -p "$CERT_DIR"

    cert_apply_name
    CRT="$CERT_CRT"
    KEY="$CERT_KEY"

    if [ -s "$CRT" ] && [ -s "$KEY" ]; then
        echo "[+] 已存在 $CERT_SNI 证书（含 acme 真证书），直接复用。"
        return
    fi

    # 残缺证书（空文件或缺一半）清掉重新生成，避免新旧混用
    rm -f "$CRT" "$KEY"

    echo
    echo "=========================================="
    echo " 生成 100 年自签名 TLS 证书"
    echo "=========================================="
    echo
    echo "域名：$CERT_SNI"

    # 私钥只在本机生成，绝不向任何远程服务索取现成私钥：服务方
    # 理论上可留存该私钥并冒充节点。openssl 不可用时明确报错中止，
    # 保留原状态，不静默降级。
    command_exists openssl || {
        if [ "$OS_ID" = "alpine" ]; then
            apk add openssl >/dev/null 2>&1
        else
            DEBIAN_FRONTEND=noninteractive apt-get install -y openssl >/dev/null 2>&1
        fi
    }

    if command_exists openssl; then
        # SAN 类型随目标变化：IP 用 IP.1，域名用 DNS.1
        case "$CERT_SNI" in
            *:*) SAN_LINE="IP.1 = $CERT_SNI" ;;
            *)
                if printf '%s' "$CERT_SNI" | grep -qE '^[0-9.]+$'; then
                    SAN_LINE="IP.1 = $CERT_SNI"
                else
                    SAN_LINE="DNS.1 = $CERT_SNI"
                fi
                ;;
        esac

        cat > "$CERT_DIR/openssl.cnf" <<EOF
[req]
distinguished_name = req_distinguished_name
x509_extensions = v3_req
prompt = no

[req_distinguished_name]
CN = $CERT_SNI

[v3_req]
subjectAltName = @alt_names
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature
extendedKeyUsage = serverAuth

[alt_names]
$SAN_LINE
EOF

        # 与上游 ACME 客户端新默认一致：ECDSA P-384（旧版为 RSA-2048）。
        # 极旧 openssl 不支持 EC 参数时回退 RSA-3072。
        openssl req \
            -x509 \
            -nodes \
            -newkey ec \
            -pkeyopt ec_paramgen_curve:P-384 \
            -sha384 \
            -days 36500 \
            -keyout "$KEY" \
            -out "$CRT" \
            -config "$CERT_DIR/openssl.cnf" \
            >/dev/null 2>&1 || {
            rm -f "$CRT" "$KEY"
            openssl req \
                -x509 \
                -nodes \
                -newkey rsa:3072 \
                -sha256 \
                -days 36500 \
                -keyout "$KEY" \
                -out "$CRT" \
                -config "$CERT_DIR/openssl.cnf" \
                >/dev/null 2>&1 || rm -f "$CRT" "$KEY"
        }
    fi

    if [ ! -s "$KEY" ] || [ ! -s "$CRT" ]; then
        rm -f "$CRT" "$KEY"
        if command_exists openssl; then
            echo "[!] 本机自签证书生成失败，已中止，未写入新证书。" >&2
            echo "    请检查磁盘空间与 $CERT_DIR 写权限后重试，或改用 acme 真证书 / 外部证书目录。" >&2
        else
            echo "[!] 本机无 openssl 且自动安装失败，无法生成自签证书，已中止。" >&2
            echo "    请先安装 openssl 后重试，或改用 acme 真证书 / 外部证书目录。" >&2
        fi
        return 1
    fi

    printf '%s\n' "local" > "$CERT_ORIGIN_FILE" 2>/dev/null || true
    chmod 600 "$CERT_ORIGIN_FILE" 2>/dev/null || true

    chmod 600 "$KEY"
    chmod 644 "$CRT"

    echo
    echo "证书：$CRT"
    echo "私钥：$KEY"

    openssl x509 \
        -in "$CRT" \
        -noout \
        -subject \
        -issuer \
        -dates 2>/dev/null || echo "(证书已生成，如需查看详情请安装 openssl)"
}

# ==========================================================
# Ensure certificate (TLS inbounds)
# ==========================================================

ensure_certificate() {

    if [ -s "$CERT_CRT" ] && [ -s "$CERT_KEY" ]; then
        return
    fi

    generate_certificate
}

# ==========================================================
# Certificate source (self-signed / existing directory)
# ==========================================================

# 在目录中递归查找同目录下的证书+私钥配对，兼容两种常见命名：
# fullchain.pem + privkey.pem（acme/letsencrypt）与
# cert.crt + private.key（甬哥等脚本的外部证书目录）。
# 输出：证书路径|私钥路径
cert_scan_dir() {

    DIR="$1"

    [ -d "$DIR" ] || return 1

    LIST="$BASE/.cert-scan.$$"

    # -L 跟随 symlink：Let's Encrypt 的 live/<域名>/fullchain.pem 与
    # privkey.pem 都是指向 ../../archive/ 的软链，不跟随则 -type f
    # 扫不到（断链在 -L 下不是 f，天然排除）。
    find -L "$DIR" -maxdepth 6 -type f \
        \( -name fullchain.pem -o -name privkey.pem \
           -o -name cert.crt -o -name private.key \) \
        2>/dev/null | sort > "$LIST"

    _PAIR_DIRS="$(while IFS= read -r F; do case "$F" in */fullchain.pem|*/cert.crt) dirname "$F" ;; esac; done < "$LIST" | sort -u | wc -l | tr -d ' ')"
    case "$_PAIR_DIRS" in ''|*[!0-9]*) _PAIR_DIRS=1 ;; esac
    if [ "$_PAIR_DIRS" -gt 1 ]; then
        echo "[!] 目录下有 $_PAIR_DIRS 处证书，按路径排序取第一处同目录配对；不对请直接指定具体证书目录。" >&2
    fi
    # 先找同目录完整配对，fullchain 命名优先
    for _PAIR in "fullchain.pem privkey.pem" "cert.crt private.key"; do
        _CRT_NAME="${_PAIR%% *}"
        _KEY_NAME="${_PAIR#* }"
        while IFS= read -r F; do
            case "$F" in
                */"$_CRT_NAME")
                    D="$(dirname "$F")"
                    if [ -s "$D/$_KEY_NAME" ]; then
                        rm -f "$LIST"
                        printf '%s|%s\n' "$F" "$D/$_KEY_NAME"
                        return 0
                    fi
                    ;;
            esac
        done < "$LIST"
    done

    # 不再跨目录拼配（.92）：不同目录的证书+私钥大概率不配对，
    # 拼出来只会在校验/启动时才爆；要求同目录完整配对。
    rm -f "$LIST"
    return 1
}

# 从证书中取 SNI：优先非泛域名 DNS SAN，其次 IP SAN（LE 的 IP 证书
# SAN 是 iPAddress 且 CN 常为空，旧版只认 DNS SAN/CN 会错填默认域名），
# 再其次泛域名 SAN（原样返回 *.example.com，由调用方要求填具体主机名），
# 最后 CN。
cert_sni_from_crt() {

    [ -s "$1" ] || return 1
    command_exists openssl || return 1

    _SAN="$(openssl x509 -in "$1" -noout -ext subjectAltName 2>/dev/null |
        tr ',' '\n' |
        sed 's/^[[:space:]]*//; s/[[:space:]]*$//')"

    SNI="$(printf '%s\n' "$_SAN" | sed -n 's/^DNS://p' |
        grep -v '^\*\.' | head -n 1)"

    if [ -z "$SNI" ]; then
        SNI="$(printf '%s\n' "$_SAN" |
            sed -n 's/^IP Address:[[:space:]]*//p' | head -n 1)"
    fi

    if [ -z "$SNI" ]; then
        SNI="$(printf '%s\n' "$_SAN" | sed -n 's/^DNS://p' | head -n 1)"
    fi

    if [ -z "$SNI" ]; then
        SNI="$(openssl x509 -in "$1" -noout -subject 2>/dev/null |
            sed -n 's/.*CN *= *//p' |
            sed 's/,.*//' |
            head -n 1)"
    fi

    SNI="$(printf '%s' "$SNI" | sed 's/^[[:space:]]*//; s/[[:space:]]*$//')"
    [ -n "$SNI" ] || return 1

    printf '%s' "$SNI"
}

# 证书 SAN 是否覆盖给定 SNI（DNS 精确/单级泛域名、IP 精确）。
# 无 SAN 的旧证书退回 CN 精确匹配。
cert_covers_sni() {
    _CRT="$1"
    _WANT="$2"
    command_exists openssl || return 1

    _SAN="$(openssl x509 -in "$_CRT" -noout -ext subjectAltName 2>/dev/null |
        tr ',' '\n' |
        sed 's/^[[:space:]]*//; s/[[:space:]]*$//')"

    if [ -n "$_SAN" ]; then
        printf '%s\n' "$_SAN" | awk -v want="$_WANT" '
            /^DNS:/ {
                d = substr($0, 5)
                if (d == want) found = 1
                else if (substr(d, 1, 2) == "*.") {
                    suf = substr(d, 2)
                    if (length(want) > length(suf) &&
                        substr(want, length(want) - length(suf) + 1) == suf) {
                        pre = substr(want, 1, length(want) - length(suf))
                        if (pre != "" && index(pre, ".") == 0) found = 1
                    }
                }
            }
            /^IP Address:/ {
                ip = $0
                sub(/^IP Address:[[:space:]]*/, "", ip)
                if (ip == want) found = 1
            }
            END { exit(found ? 0 : 1) }
        '
        return $?
    fi

    _CN="$(openssl x509 -in "$_CRT" -noout -subject 2>/dev/null |
        sed -n 's/.*CN *= *//p' | sed 's/,.*//' | head -n 1 |
        sed 's/^[[:space:]]*//; s/[[:space:]]*$//')"
    [ -n "$_CN" ] && [ "$_CN" = "$_WANT" ]
}

cert_chain_verify() {
    _CC_CRT="$1"
    command_exists openssl || return 1
    cert_is_selfsigned "$_CC_CRT" && return 0
    _CC_CA=""
    for _CC_F in "${SSL_CERT_FILE:-}" /etc/ssl/certs/ca-certificates.crt /etc/ssl/cert.pem /etc/pki/tls/certs/ca-bundle.crt; do
        [ -n "$_CC_F" ] && [ -s "$_CC_F" ] && { _CC_CA="$_CC_F"; break; }
    done
    [ -n "$_CC_CA" ] || return 1
    _CC_BLOCKS="$(grep -c 'BEGIN CERTIFICATE' "$_CC_CRT" 2>/dev/null)"
    case "$_CC_BLOCKS" in ''|*[!0-9]*) _CC_BLOCKS=1 ;; esac
    if [ "$_CC_BLOCKS" -ge 2 ]; then
        openssl verify -CAfile "$_CC_CA" -untrusted "$_CC_CRT" "$_CC_CRT" >/dev/null 2>&1
    else
        openssl verify -CAfile "$_CC_CA" "$_CC_CRT" >/dev/null 2>&1
    fi
}

# 应用外部/存量证书前校验：文件可读、未过期、证书与私钥配对、SAN 覆盖 SNI。
# 不合格返回非零，调用方应拒绝切换并保持旧证书。
cert_validate_pair() {
    _CRT="$1"
    _KEY="$2"
    _SNI="$3"

    [ -s "$_CRT" ] && [ -s "$_KEY" ] || {
        echo "[!] 证书或私钥文件不存在/为空。" >&2
        return 1
    }
    command_exists openssl || {
        echo "[!] 未安装 openssl，无法校验外部证书，已拒绝切换。" >&2
        return 1
    }
    openssl x509 -in "$_CRT" -noout -subject >/dev/null 2>&1 || {
        echo "[!] 证书文件无法解析：$_CRT" >&2
        return 1
    }
    openssl pkey -in "$_KEY" -noout >/dev/null 2>&1 || {
        echo "[!] 私钥文件无法解析：$_KEY" >&2
        return 1
    }
    if ! openssl x509 -in "$_CRT" -noout -checkend 0 >/dev/null 2>&1; then
        echo "[!] 证书已过期，已拒绝切换：$_CRT" >&2
        return 1
    fi
    _CPUB="$(openssl x509 -in "$_CRT" -noout -pubkey 2>/dev/null |
        openssl dgst -sha256 2>/dev/null | sed 's/.*= //')"
    _KPUB="$(openssl pkey -in "$_KEY" -pubout 2>/dev/null |
        openssl dgst -sha256 2>/dev/null | sed 's/.*= //')"
    if [ -z "$_CPUB" ] || [ "$_CPUB" != "$_KPUB" ]; then
        echo "[!] 证书与私钥不配对，已拒绝切换。" >&2
        return 1
    fi
    if ! cert_covers_sni "$_CRT" "$_SNI"; then
        echo "[!] 证书 SAN 不覆盖 SNI $_SNI，已拒绝切换。" >&2
        return 1
    fi
    # 证书链/EKU 只警告不拦截（.50）：缺中间证书或 EKU 无 serverAuth 时
    # 部分客户端会校验失败，但不因此拒绝切换。
    _CBLOCKS="$(grep -c 'BEGIN CERTIFICATE' "$_CRT" 2>/dev/null)"
    case "$_CBLOCKS" in ''|*[!0-9]*) _CBLOCKS=0 ;; esac
    if [ "$_CBLOCKS" -lt 2 ] && ! cert_is_selfsigned "$_CRT"; then
        echo "[!] 警告：证书文件只有叶子证书、缺中间证书链，部分客户端可能校验失败（建议用 fullchain）。" >&2
    fi
    _CEKU="$(openssl x509 -in "$_CRT" -noout -ext extendedKeyUsage 2>/dev/null)"
    if [ -z "$_CEKU" ]; then
        echo "[!] 警告：证书无 EKU 扩展，部分客户端可能拒绝用于 TLS 服务端。" >&2
    elif [ -n "$_CEKU" ]; then
        case "$_CEKU" in
            *"TLS Web Server Authentication"*|*serverAuth*) ;;
            *) echo "[!] 警告：证书 EKU 不含 serverAuth，TLS 服务端校验可能失败。" >&2 ;;
        esac
    fi
    if ! cert_chain_verify "$_CRT"; then
        echo "[!] 警告：证书链无法用系统 CA 校验（缺中间证书、根不受信或链不完整），客户端可能校验失败。" >&2
    fi
    return 0
}

# 证书是否为自签（issuer == subject）
cert_is_selfsigned() {
    command_exists openssl || return 1
    _ISS="$(openssl x509 -in "$1" -noout -issuer 2>/dev/null | sed 's/^issuer=//')"
    _SUB="$(openssl x509 -in "$1" -noout -subject 2>/dev/null | sed 's/^subject=//')"
    [ -n "$_ISS" ] && [ "$_ISS" = "$_SUB" ] || return 1
    # issuer==subject 只说明名字相同，再验自签名成立（.92），
    # 防同名 CA 签发的证书被误判自签而写 pin。
    openssl verify -CAfile "$1" "$1" >/dev/null 2>&1
}

# 读取证书来源标记（generate_certificate / set_cert_dir 写入）：
# local=本机生成，external=外部目录；remote 仅为旧版存量标记
# （远程获取路径已删除，存量证书更新时轮换为本机生成，无 openssl 时保留）。
# 文件缺失/为空/未知取值时输出空串，由调用方回退推断。
cert_origin_value() {
    [ -f "$CERT_ORIGIN_FILE" ] || return 0
    head -n 1 "$CERT_ORIGIN_FILE" 2>/dev/null |
        tr -d '\r' |
        sed 's/^[[:space:]]*//; s/[[:space:]]*$//'
}

write_cert_source() {

    mkdir -p "$BASE"
    # 单引号转义 + 原子写（.92）：路径含 ' 时旧写法会写坏 conf，
    # 之后每次 source 都报错；换行直接拒绝。
    case "$CERT_CRT$CERT_KEY$CERT_SNI" in
        *"
"*) echo "[!] 证书路径/SNI 含换行，已拒绝写入。" >&2; return 1 ;;
    esac
    _WCS_TMP="$CERT_SRC_CONF.tmp.$$"
    if ! {
        printf "CERT_CRT='%s'\n" "$(printf '%s' "$CERT_CRT" | sed "s/'/'\\\\''/g")"
        printf "CERT_KEY='%s'\n" "$(printf '%s' "$CERT_KEY" | sed "s/'/'\\\\''/g")"
        printf "CERT_SNI='%s'\n" "$(printf '%s' "$CERT_SNI" | sed "s/'/'\\\\''/g")"
        printf "CERT_INSECURE='%s'\n" "$CERT_INSECURE"
    } > "$_WCS_TMP" || ! chmod 600 "$_WCS_TMP" || ! mv -f "$_WCS_TMP" "$CERT_SRC_CONF"; then
        rm -f "$_WCS_TMP"
        echo "[!] 无法写入证书来源配置：$CERT_SRC_CONF" >&2
        return 1
    fi
}

cert_using_external() {

    [ "${CERT_EXTERNAL:-0}" = "1" ]
}

# 证书切换状态事务（.50）：切换前备份入站/info/证书状态文件，
# rebuild 校验失败时整体恢复，面板与实际运行保持一致。
CERT_STATE_BK=""
cert_state_backup() {
    _CSB="$BASE/.cert-state-backup.$$"
    rm -rf "$_CSB" || return 1
    mkdir -p "$_CSB/inbounds" "$_CSB/info" || return 1
    if ! cp -a "$INBOUND_DIR"/. "$_CSB/inbounds/" 2>/dev/null; then
        echo "[!] 无法备份证书切换前的入站配置。" >&2
        rm -rf "$_CSB"
        return 1
    fi
    if ! cp -a "$BASE/info"/. "$_CSB/info/" 2>/dev/null; then
        echo "[!] 无法备份证书切换前的节点信息。" >&2
        rm -rf "$_CSB"
        return 1
    fi
    if [ -f "$CONFIG" ] && ! cp -p "$CONFIG" "$_CSB/config.json" 2>/dev/null; then
        echo "[!] 无法备份证书切换前的 config.json。" >&2
        rm -rf "$_CSB"
        return 1
    fi
    if [ -d "$LINK_DIR" ]; then
        if ! cp -a "$LINK_DIR" "$_CSB/links" 2>/dev/null; then
            echo "[!] 无法备份证书切换前的 links。" >&2
            rm -rf "$_CSB"
            return 1
        fi
    elif ! : > "$_CSB/links.absent"; then
        rm -rf "$_CSB"
        return 1
    fi
    if [ -d "$SUB_DIR" ]; then
        if ! cp -a "$SUB_DIR" "$_CSB/subscription" 2>/dev/null; then
            echo "[!] 无法备份证书切换前的 subscription。" >&2
            rm -rf "$_CSB"
            return 1
        fi
    elif ! : > "$_CSB/subscription.absent"; then
        rm -rf "$_CSB"
        return 1
    fi
    for _CSF in "$CERT_SRC_CONF" "$CERT_ORIGIN_FILE" "$REALITY_SNI_FILE" "$CERT_NAME_FILE" "$SUB_INFO" "$SUB_PORT_FILE" "$SUB_TOKEN_FILE" "$SUB_HTTPS_MARK"; do
        if [ -f "$_CSF" ]; then
            if ! cp -p "$_CSF" "$_CSB/$(basename "$_CSF")" 2>/dev/null; then
                echo "[!] 无法备份证书状态文件：$_CSF" >&2
                rm -rf "$_CSB"
                return 1
            fi
        elif ! : > "$_CSB/$(basename "$_CSF").absent"; then
            echo "[!] 无法记录缺失的证书状态文件：$_CSF" >&2
            rm -rf "$_CSB"
            return 1
        fi
    done
    printf '%s' "$_CSB"
}
cert_state_restore() {
    if [ -z "${CERT_STATE_BK:-}" ] || [ ! -d "$CERT_STATE_BK" ]; then
        echo "[!] 没有可用的证书状态备份，无法恢复。" >&2
        return 1
    fi
    _CSR_FAIL=0
    # 先 staged 拷贝成功再换入（.92），不再先删后 cp 中途失败留空目录
    for _CSR_PAIR in "inbounds:$INBOUND_DIR" "info:$BASE/info"; do
        _CSR_SRC="$CERT_STATE_BK/${_CSR_PAIR%%:*}"
        _CSR_DST="${_CSR_PAIR#*:}"
        _CSR_STAGE="$_CSR_DST.sb-restore.$$"
        rm -rf "$_CSR_STAGE"
        if mkdir -p "$_CSR_STAGE" && cp -a "$_CSR_SRC"/. "$_CSR_STAGE/" 2>/dev/null; then
            rm -rf "$_CSR_DST" && mv "$_CSR_STAGE" "$_CSR_DST" || _CSR_FAIL=1
        else
            rm -rf "$_CSR_STAGE"
            _CSR_FAIL=1
        fi
    done
    if [ -f "$CERT_STATE_BK/config.json" ]; then
        cp -p "$CERT_STATE_BK/config.json" "$CONFIG" 2>/dev/null || _CSR_FAIL=1
        chmod 600 "$CONFIG" 2>/dev/null || true
    fi
    for _CSR_PAIR in "links:$LINK_DIR" "subscription:$SUB_DIR"; do
        _CSR_SRC="$CERT_STATE_BK/${_CSR_PAIR%%:*}"
        _CSR_DST="${_CSR_PAIR#*:}"
        if [ -d "$_CSR_SRC" ]; then
            _CSR_STAGE="$_CSR_DST.sb-restore.$$"
            rm -rf "$_CSR_STAGE"
            if cp -a "$_CSR_SRC" "$_CSR_STAGE" 2>/dev/null; then
                rm -rf "$_CSR_DST" && mv "$_CSR_STAGE" "$_CSR_DST" || _CSR_FAIL=1
            else
                rm -rf "$_CSR_STAGE"
                _CSR_FAIL=1
            fi
        elif [ -f "$_CSR_SRC.absent" ]; then
            rm -rf "$_CSR_DST" || _CSR_FAIL=1
        fi
    done
    for _CSF in "$CERT_SRC_CONF" "$CERT_ORIGIN_FILE" "$REALITY_SNI_FILE" "$CERT_NAME_FILE" "$SUB_INFO" "$SUB_PORT_FILE" "$SUB_TOKEN_FILE" "$SUB_HTTPS_MARK"; do
        if [ -f "$CERT_STATE_BK/$(basename "$_CSF")" ]; then
            cp -p "$CERT_STATE_BK/$(basename "$_CSF")" "$_CSF" 2>/dev/null || _CSR_FAIL=1
        elif [ -f "$CERT_STATE_BK/$(basename "$_CSF").absent" ]; then
            rm -f "$_CSF" 2>/dev/null || _CSR_FAIL=1
        fi
    done
    if [ "$_CSR_FAIL" != "0" ]; then
        echo "[!] 证书状态恢复不完整，备份保留在 $CERT_STATE_BK，请手动检查。" >&2
        return 1
    fi
    rm -rf "$CERT_STATE_BK" || _CSR_FAIL=1
    if [ "$_CSR_FAIL" != "0" ]; then
        echo "[!] 证书状态已恢复但清理备份失败：$CERT_STATE_BK" >&2
        return 1
    fi
    CERT_STATE_BK=""
    load_cert_source
    echo "[!] 证书切换失败，已恢复切换前的证书状态与节点配置。" >&2
    return 0
}
cert_state_discard() {
    [ -n "${CERT_STATE_BK:-}" ] && rm -rf "$CERT_STATE_BK"
    CERT_STATE_BK=""
}

# 把当前证书路径/SNI 同步到已有节点。Reality 入站只同步独立的
# REALITY_SNI（dest），绝不写证书域名；AnyTLS/Hy2 同步证书路径与证书 SNI。
apply_cert_paths() {

    CHANGED=""
    _ACP_FAIL=0

    for F in "$INBOUND_DIR"/*.json; do

        [ -s "$F" ] || continue

        jq -e '.tls != null' "$F" >/dev/null 2>&1 || continue

        TMPF="$F.cert.tmp.$$"

        if jq --arg crt "$CERT_CRT" \
              --arg key "$CERT_KEY" \
              --arg sni "$CERT_SNI" \
              --arg rsni "$REALITY_SNI" \
              'if .tls.reality.enabled == true then
                 .tls.server_name = $rsni
                 | .tls.reality.handshake.server = $rsni
                 | .tls.reality.handshake.server_port = 443
               else
                 .tls.certificate_path = $crt
                 | .tls.key_path = $key
                 | .tls.server_name = $sni
               end' \
              "$F" > "$TMPF" 2>/dev/null; then
            if ! cmp -s "$TMPF" "$F"; then
                if mv "$TMPF" "$F"; then
                    chmod 600 "$F" 2>/dev/null || true
                    CHANGED=1
                else
                    rm -f "$TMPF"
                    echo "[!] 证书路径写入入站失败：$F" >&2
                    _ACP_FAIL=1
                fi
            else
                rm -f "$TMPF"
            fi
        else
            rm -f "$TMPF"
            echo "[!] 入站证书字段更新失败（jq）：$F" >&2
            _ACP_FAIL=1
        fi

    done

    # info 里的 SNI：VLESS/XHTTP 是 Reality dest，其余是证书 SNI，分开写
    for INF in "$BASE/info"/*; do
        [ -f "$INF" ] || continue
        grep -q '^SNI=' "$INF" 2>/dev/null || continue
        case "$(basename "$INF")" in
            xhttp|vless-tcp-reality-enc)
                sed -i "s|^SNI=.*|SNI=$REALITY_SNI|" "$INF"
                ;;
            *)
                sed -i "s|^SNI=.*|SNI=$CERT_SNI|" "$INF"
                ;;
        esac
    done

    reality_sni_save

    if [ "$_ACP_FAIL" = "1" ]; then
        echo "[!] 部分入站证书更新失败，正在恢复旧证书状态。" >&2
        if ! cert_state_restore; then
            echo "[!] 旧证书状态恢复失败，未继续启动服务。" >&2
            return 1
        fi
        start_service >/dev/null 2>&1 || true
        return 1
    fi
    if [ -z "$CHANGED" ]; then
        echo "[+] 证书文件已更新，刷新链接、订阅与证书 pin。"
    else
        echo "[+] 已刷新现有节点的证书路径、SNI 和订阅配置（Reality dest 保持 $REALITY_SNI）。"
    fi

    if rebuild_config; then
        if ! start_service; then
            echo "[!] 证书已应用但 sing-box 启动失败，正在恢复旧配置。" >&2
            if ! cert_state_restore; then
                echo "[!] 旧证书状态恢复失败，未继续启动服务。" >&2
                return 1
            fi
            start_service >/dev/null 2>&1 || true
            return 1
        fi
        cert_state_discard
    else
        if ! cert_state_restore; then
            echo "[!] 旧证书状态恢复失败，未继续启动服务。" >&2
            return 1
        fi
        start_service >/dev/null 2>&1 || true
        return 1
    fi
}

# 指定已有证书目录（自动扫描 fullchain.pem+privkey.pem 或 cert.crt+private.key）
set_cert_dir() {

    DIR="$1"

    [ -n "$DIR" ] || return 1
    [ -d "$DIR" ] || {
        echo "目录不存在：$DIR"
        return 1
    }

    FOUND="$(cert_scan_dir "$DIR")"

    [ -n "$FOUND" ] || {
        echo "在 $DIR 中没有找到证书与私钥配对（fullchain.pem+privkey.pem 或 cert.crt+private.key，已递归扫描 6 层）。"
        return 1
    }

    NEW_CRT="${FOUND%%|*}"
    NEW_KEY="${FOUND#*|}"

    _SAN_COUNT="$(openssl x509 -in "$NEW_CRT" -noout -ext subjectAltName 2>/dev/null | tr ',' '\n' | grep -c 'DNS:' || true)"
    case "$_SAN_COUNT" in ''|*[!0-9]*) _SAN_COUNT=0 ;; esac
    if [ "$_SAN_COUNT" -gt 1 ]; then
        echo "[!] 证书含 $_SAN_COUNT 个 DNS SAN，取第一个非泛域名作 SNI；若该域名不指向本机，客户端校验会失败，请确认或改用单域名证书。" >&2
    fi
    NEW_SNI="$(cert_sni_from_crt "$NEW_CRT")"
    NEW_SNI="$(printf '%s' "$NEW_SNI" | sed 's/^[[:space:]]*//; s/[[:space:]]*$//')"

    # 泛域名证书：SNI 必须是被覆盖的具体主机名，不能把 *.example.com
    # 或默认伪装域名填进去（客户端按 SNI 校验必失败）。
    case "$NEW_SNI" in
        \*.*)
            _WILD_SUF="${NEW_SNI#\*.}"
            echo "[!] 检测到泛域名证书：$NEW_SNI"
            if [ "${AUTO_INSTALL:-0}" = "1" ]; then
                echo "自动安装无法确认泛域名证书的具体主机名，已取消切换，保持旧证书。"
                return 1
            fi
            printf '%b' "${C_BRIGHT_CYAN}请输入该证书覆盖的具体主机名（如 node.${_WILD_SUF}）: ${C_RESET}"
            IFS= read -r NEW_SNI || return 1
            NEW_SNI="$(printf '%s' "$NEW_SNI" | sed 's/^[[:space:]]*//; s/[[:space:]]*$//')"
            case "$NEW_SNI" in
                *."$_WILD_SUF") ;;
                *)
                    echo "[!] 主机名不在泛域名覆盖范围内，已取消切换，保持旧证书。"
                    return 1
                    ;;
            esac
            ;;
    esac

    if [ -z "$NEW_SNI" ] || ! cert_valid_name "$NEW_SNI"; then
        # 真证书解析不到 SNI 时不猜（旧版填默认域名会导致校验必失败）；
        # 自签证书无 SAN/CN 时才允许人工指定。
        if ! cert_is_selfsigned "$NEW_CRT"; then
            echo "[!] 无法从真证书解析 SNI（无 DNS/IP SAN 与 CN）或未安装 openssl，已取消切换，保持旧证书。"
            return 1
        fi
        echo "[!] 自签证书无可用 SAN/CN。"
        if [ "${AUTO_INSTALL:-0}" = "1" ]; then
            echo "自动安装无法确认外部证书的 SNI，已取消。"
            return 1
        fi
        printf '%b' "${C_BRIGHT_CYAN}请输入证书域名 (SNI) [默认: ${CERT_DEFAULT_SNI}]: ${C_RESET}"
        IFS= read -r NEW_SNI || return 1
        NEW_SNI="$(printf '%s' "$NEW_SNI" | sed 's/^[[:space:]]*//; s/[[:space:]]*$//')"
        [ -n "$NEW_SNI" ] || NEW_SNI="$CERT_DEFAULT_SNI"
    fi

    if ! cert_valid_name "$NEW_SNI"; then
        echo "[!] SNI 不合法：$NEW_SNI，已取消切换，保持旧证书。"
        return 1
    fi

    # 应用前校验：未过期、证书私钥配对、SAN 覆盖 SNI；不合格保持旧证书
    cert_validate_pair "$NEW_CRT" "$NEW_KEY" "$NEW_SNI" || {
        echo "[!] 外部证书校验未通过，已取消切换，保持旧证书。"
        return 1
    }

    if ! CERT_STATE_BK="$(cert_state_backup)"; then
        echo "[!] 证书状态备份失败，已取消切换，保持旧证书。" >&2
        return 1
    fi
    CERT_CRT="$NEW_CRT"
    CERT_KEY="$NEW_KEY"
    CERT_SNI="$NEW_SNI"
    CERT_INSECURE="0"
    CERT_EXTERNAL="1"

    # 自签、私有 CA 或缺少中间链：客户端系统信任库无法验证，必须启用跳过验证/证书 pin。
    if cert_is_selfsigned "$CERT_CRT" || ! cert_chain_verify "$CERT_CRT"; then
        CERT_INSECURE="1"
    fi
    if ! printf '%s\n' "external" > "$CERT_ORIGIN_FILE" 2>/dev/null; then
        echo "[!] 无法写入证书来源标记，正在恢复旧证书状态。" >&2
        cert_state_restore
        return 1
    fi
    chmod 600 "$CERT_ORIGIN_FILE" 2>/dev/null || true

    if ! write_cert_source; then
        echo "[!] 证书来源配置写入失败，正在恢复旧证书状态。" >&2
        cert_state_restore
        return 1
    fi

    echo
    echo "[+] 证书：$CERT_CRT"
    echo "[+] 私钥：$CERT_KEY"
    echo "[+] 域名（SNI）：$CERT_SNI"

    if [ "$CERT_INSECURE" = "0" ]; then
        echo "[+] 客户端可按系统根证书校验（无需跳过验证）"
    else
        echo "[+] 检测为自签证书，客户端仍需跳过验证或固定 PEM"
    fi

    apply_cert_paths
}

cert_use_selfsigned() {

    if ! CERT_STATE_BK="$(cert_state_backup)"; then
        echo "[!] 证书状态备份失败，已取消切换，保持旧证书。" >&2
        return 1
    fi
    rm -f "$CERT_SRC_CONF"

    load_cert_source

    if ! ask_cert_domain; then
        cert_state_restore
        return 1
    fi

    # 菜单文案是"重新生成"（.92）：必须真换新证书/pin，不能复用
    # 旧文件。旧证书先备份，生成或应用失败时恢复。
    cert_apply_name
    _CUS_BK=""
    if [ -s "$CERT_CRT" ] || [ -s "$CERT_KEY" ]; then
        _CUS_BK="$CERT_DIR/.pre-regen.$$"
        _CUS_CP_OK=1
        mkdir -p "$_CUS_BK" || _CUS_CP_OK=0
        [ -s "$CERT_CRT" ] && { cp -p "$CERT_CRT" "$_CUS_BK/" 2>/dev/null || _CUS_CP_OK=0; }
        [ -s "$CERT_KEY" ] && { cp -p "$CERT_KEY" "$_CUS_BK/" 2>/dev/null || _CUS_CP_OK=0; }
        if [ "$_CUS_CP_OK" != "1" ]; then
            echo "[!] 无法备份旧自签证书，已取消重新生成。" >&2
            rm -rf "$_CUS_BK"
            cert_state_restore
            return 1
        fi
        chmod 700 "$_CUS_BK" 2>/dev/null || true
        rm -f "$CERT_CRT" "$CERT_KEY"
    fi
    if ! generate_certificate; then
        if [ -n "$_CUS_BK" ]; then
            cp -p "$_CUS_BK/$(basename "$CERT_CRT")" "$CERT_CRT" 2>/dev/null || true
            cp -p "$_CUS_BK/$(basename "$CERT_KEY")" "$CERT_KEY" 2>/dev/null || true
            rm -rf "$_CUS_BK"
        fi
        cert_state_restore
        return 1
    fi

    if ! apply_cert_paths; then
        if [ -n "$_CUS_BK" ] && [ -d "$_CUS_BK" ]; then
            cp -p "$_CUS_BK/$(basename "$CERT_CRT")" "$CERT_CRT" 2>/dev/null || true
            cp -p "$_CUS_BK/$(basename "$CERT_KEY")" "$CERT_KEY" 2>/dev/null || true
            rm -rf "$_CUS_BK"
        fi
        [ -n "${CERT_STATE_BK:-}" ] && cert_state_restore
        return 1
    fi
    [ -n "$_CUS_BK" ] && rm -rf "$_CUS_BK"

    echo "[+] 已切回脚本自签证书（SNI $CERT_SNI）。"
}

# 下载并运行仓库里的证书申请脚本，再把申请结果接入当前节点。
# SB_CERT_FROM_MENU=1 让包装器只负责申请，应用证书在当前进程内完成。
apply_real_cert_acme() {
    echo "下载证书申请脚本..."
    # mktemp 随机路径（.50）：固定 /tmp 路径可被预置 symlink 劫持
    CERT_TOOL="$(mktemp "${TMPDIR:-/tmp}/sb-acme.XXXXXX" 2>/dev/null)" || {
        echo "无法创建临时文件。"
        return 1
    }

    if ! sb_download_capped "https://raw.githubusercontent.com/${DEPLOY_REPO}/main/acme.sh" "$CERT_TOOL" 2097152; then
        rm -f "$CERT_TOOL"
        echo "下载失败，请检查网络。"
        return 1
    fi
    if ! grep -q 'SB_CERT_FROM_MENU' "$CERT_TOOL" || ! sh -n "$CERT_TOOL"; then
        rm -f "$CERT_TOOL"
        echo "证书申请脚本语法校验失败，已中止。"
        return 1
    fi

    ACME_CERT_DIR="$ACME_CERT_DIR" SB_CERT_FROM_MENU=1 sh "$CERT_TOOL"
    _ACME_RC=$?
    rm -f "$CERT_TOOL"
    if [ "$_ACME_RC" -ne 0 ]; then
        echo "证书申请失败（退出码 $_ACME_RC），保持旧证书。"
        return 1
    fi

    if [ -s "$ACME_CERT_DIR/fullchain.pem" ] && [ -s "$ACME_CERT_DIR/privkey.pem" ]; then
        set_cert_dir "$ACME_CERT_DIR"
    else
        echo "未生成证书文件：$ACME_CERT_DIR"
        return 1
    fi
}

cert_menu() {

    load_cert_source

    ui_title "TLS 证书管理"

    if cert_using_external; then
        printf '%b\n' "${C_BRIGHT_GREEN}当前：已有证书目录${C_RESET}"
        printf '%b\n' "  ${C_BLUE}证书：${C_RESET}${C_BRIGHT_CYAN}$CERT_CRT${C_RESET}"
        printf '%b\n' "  ${C_ORANGE}私钥：${C_RESET}${C_PEACH}$CERT_KEY${C_RESET}"
        printf '%b\n' "  ${C_BRIGHT_MAGENTA}域名：${C_RESET}${C_PINK}$CERT_SNI${C_RESET}"
    else
        printf '%b\n' "${C_BRIGHT_GREEN}当前：脚本自签证书（${C_PINK}$CERT_SNI${C_BRIGHT_GREEN}，客户端跳过验证或固定 PEM）${C_RESET}"
        if [ "$(cert_origin_value)" = "remote" ]; then
            echo "  注意：当前证书为旧版远程获取，继续可用；更新脚本或重新生成时将换为本机生成（需更新订阅）。"
        fi
    fi

    printf '%b\n' "  ${C_GOLD}【证书操作】${C_RESET}"
    printf '%b\n' "    ${C_BRIGHT_GREEN}[1] 重新生成自签证书（可自定义域名 / IP，生成后 pin 变化需更新订阅）${C_RESET}"
    printf '%b\n' "    ${C_BLUE}[2] 指定已有证书目录（自动扫描 fullchain.pem+privkey.pem 或 cert.crt+private.key）${C_RESET}"
    printf '%b\n' "    ${C_BRIGHT_MAGENTA}[3] 申请真实证书（acme.sh）${C_RESET}"
    printf '%b\n' "    ${C_RED}[0] 返回${C_RESET}"
    echo
    printf '%b' "  ${C_BRIGHT_MAGENTA}请输入选项 [0-3]：${C_RESET}"
    read C

    case "$C" in

        1)
            cert_use_selfsigned
            ;;

        2)
            printf '%b' "${C_BRIGHT_CYAN}证书目录（如 /etc/nginx/cert）：${C_RESET}"
            read DIR
            [ -n "$DIR" ] || {
                echo "未输入。"
                return
            }
            set_cert_dir "$DIR"
            ;;

        3)
            apply_real_cert_acme
            ;;

        *)
            echo "未修改。"
            ;;
    esac
}

select_cert_source() {

    load_cert_source

    if cert_using_external && [ -f "$CERT_SRC_CONF" ]; then
        return 0
    fi

    if [ "${AUTO_INSTALL:-0}" = "1" ]; then
        echo "[自动安装] 使用脚本自签证书（SNI：$CERT_SNI）"
        return 0
    fi

    ui_title "TLS 证书"
    printf '%b\n' "  ${C_GOLD}【证书来源】${C_RESET}"
    printf '%b\n' "    ${C_BRIGHT_GREEN}[1] 脚本自签证书（默认，100 年，域名可自定义，客户端跳过验证或固定 PEM）${C_RESET}"
    printf '%b\n' "    ${C_BLUE}[2] 使用已有证书目录（递归查找 fullchain.pem+privkey.pem 或 cert.crt+private.key）${C_RESET}"
    printf '%b\n' "    ${C_BRIGHT_MAGENTA}[3] 申请真实证书（80 端口 / DNS API 验证）${C_RESET}"
    echo
    printf '%b' "  ${C_BRIGHT_MAGENTA}请输入选项 [1]：${C_RESET}"
    read C

    case "$C" in
        2)
            printf '%b' "${C_BRIGHT_CYAN}证书目录（如 /etc/nginx/cert）：${C_RESET}"
            read DIR

            if [ -n "$DIR" ]; then
                set_cert_dir "$DIR" || echo "已保持脚本自签证书。"
            fi
            ;;
        3)
            if ! apply_real_cert_acme; then
                echo "真实证书申请未完成，继续使用脚本自签证书。"
                ask_cert_domain || return 1
            fi
            ;;
        *)
            # 默认自签：允许指定域名 / IP
            ask_cert_domain || return 1
            ;;
    esac
}

# ==========================================================
# BBR
# ==========================================================

enable_bbr() {

    echo
    echo "=========================================="
    echo " BBR 检测"
    echo "=========================================="

    if [ ! -f /proc/sys/net/ipv4/tcp_congestion_control ]; then
        echo "当前系统无法检测 BBR。"
        return
    fi

    AVAILABLE="$(
        cat /proc/sys/net/ipv4/tcp_available_congestion_control 2>/dev/null
    )"

    CURRENT="$(
        cat /proc/sys/net/ipv4/tcp_congestion_control 2>/dev/null
    )"

    echo "当前：$CURRENT"
    echo "可用：$AVAILABLE"

    case " $AVAILABLE " in
        *" bbr "*)

            echo "[+] 检测到 BBR，启用。"

            mkdir -p /etc/sysctl.d

            # 低内存/完整模式共用；只加内存中性的 TCP 行为参数。
            cat > /etc/sysctl.d/99-sing-box-bbr.conf <<EOF
net.core.default_qdisc=fq
net.ipv4.tcp_congestion_control=bbr
net.ipv4.tcp_slow_start_after_idle=0
net.ipv4.tcp_mtu_probing=1
EOF

            sysctl --system >/dev/null 2>&1 || true

            if [ -f /proc/sys/net/ipv4/tcp_congestion_control ]; then
                sysctl -w \
                    net.ipv4.tcp_congestion_control=bbr \
                    >/dev/null 2>&1 || true
            fi

            ;;

        *)
            echo "当前内核不支持 BBR，不修改。"
            ;;
    esac
}

# ==========================================================
# DNS
# ==========================================================

ensure_vless_encryption_for_tag() {
    _VE_TAG="$1"
    _VE_FILE="$BASE/inbounds/$_VE_TAG.json"
    [ -s "$_VE_FILE" ] || return 0
    command_exists jq || return 0

    _VE_INFO="$BASE/info/$_VE_TAG"
    [ -f "$_VE_INFO" ] || return 0
    jq -e '.type == "vless"' "$_VE_FILE" >/dev/null 2>&1 || return 0

    _VE_DEC="$(jq -r '.decryption // empty' "$_VE_FILE" 2>/dev/null)"
    if [ -n "$_VE_DEC" ] && [ "$_VE_DEC" != "none" ]; then
        return 0
    fi

    # 不在迁移时额外拉起 sing-box check，避免 64MB 机器上出现两个内核进程；
    # VLESS Encryption 从扩展内核 1.14 起可用，版本读不到时保持原配置。
    _VE_KVER="$(sed -n '1p' "$BASE/sing-box-version" 2>/dev/null)"
    _VE_KVER="${_VE_KVER#v}"
    if [ -z "$_VE_KVER" ] ||
       ! printf '%s\n' "$_VE_KVER" | awk -F'[.-]' '{ exit !($1 + 0 > 1 || ($1 + 0 == 1 && $2 + 0 >= 14)) }'; then
        echo "[!] 未确认内核支持 VLESS Encryption（需要 1.14 及以上），$_VE_TAG 保持原有配置；请先在面板 [7→1] 更新内核。"
        return 1
    fi

    generate_vless_encryption || return 1

    _VE_TMP="$BASE/.vless-enc.$_VE_TAG.$$.json"

    if jq --arg dec "$VLESS_DECRYPTION" '.decryption = $dec' "$_VE_FILE" > "$_VE_TMP" 2>/dev/null; then

        mv -f "$_VE_TMP" "$_VE_FILE"
        chmod 600 "$_VE_FILE" 2>/dev/null || true

        _VE_INFO_TMP="$_VE_INFO.$$.tmp"
        if awk '!/^VLESS_DECRYPTION=/ && !/^VLESS_ENCRYPTION=/' "$_VE_INFO" > "$_VE_INFO_TMP" 2>/dev/null; then
            printf 'VLESS_DECRYPTION=%s\n' "$VLESS_DECRYPTION" >> "$_VE_INFO_TMP"
            printf 'VLESS_ENCRYPTION=%s\n' "$VLESS_ENCRYPTION" >> "$_VE_INFO_TMP"
            mv -f "$_VE_INFO_TMP" "$_VE_INFO"
            chmod 600 "$_VE_INFO" 2>/dev/null || true
        else
            rm -f "$_VE_INFO_TMP"
        fi

        rm -f "$_VE_TMP"
        echo "[+] 已为 $_VE_TAG 节点启用 VLESS Encryption。"
        return 0
    fi

    rm -f "$_VE_TMP"
    echo "[!] $_VE_TAG 配置写入 VLESS Encryption 字段失败，已保留原配置。"
    return 1
}

apply_vless_reality_profile() {
    _VP_TAG="$1"
    _VP_FILE="$BASE/inbounds/$_VP_TAG.json"
    [ -s "$_VP_FILE" ] || return 0
    command_exists jq || return 0
    jq -e '.type == "vless"' "$_VP_FILE" >/dev/null 2>&1 || return 0

    _VP_DEC="$(jq -r '.decryption // empty' "$_VP_FILE" 2>/dev/null)"
    if [ -z "$_VP_DEC" ] || [ "$_VP_DEC" = "none" ]; then
        return 0
    fi

    _VP_NEW="$BASE/.vless-profile.$_VP_TAG.$$.json"

    if [ "$_VP_TAG" = "xhttp" ]; then
        jq -e '.transport.type == "xhttp"' "$_VP_FILE" >/dev/null 2>&1 || return 0

        _VP_UUID="$(jq -r '.users[0].uuid // empty' "$_VP_FILE" 2>/dev/null)"
        [ -n "$_VP_UUID" ] || return 0
        _VP_PATH="${_VP_UUID}-xh"

        if jq --arg path "$_VP_PATH" '
            .users |= map(. + {flow: "xtls-rprx-vision"})
            | del(.tls.alpn)
            | .transport.mode = "auto"
            | del(.transport.host)
            | .transport.path = $path
            | .transport.x_padding_bytes = "100-1000"
            | del(
                .transport.x_padding_obfs_mode,
                .transport.x_padding_key,
                .transport.x_padding_header,
                .transport.x_padding_placement,
                .transport.x_padding_method
              )
        ' "$_VP_FILE" > "$_VP_NEW" 2>/dev/null; then
            if ! cmp -s "$_VP_NEW" "$_VP_FILE"; then
                mv -f "$_VP_NEW" "$_VP_FILE"
                chmod 600 "$_VP_FILE" 2>/dev/null || true
                echo "[+] 已为 $_VP_TAG 应用协议参数（Vision / XHTTP auto / 默认 padding）。"
            else
                rm -f "$_VP_NEW"
            fi
        else
            rm -f "$_VP_NEW"
            echo "[!] $_VP_TAG 配置写入协议参数失败，已保留原配置。"
            return 1
        fi

        _VP_INFO="$BASE/info/$_VP_TAG"
        if [ -f "$_VP_INFO" ]; then
            _VP_INFO_TMP="$_VP_INFO.$$.tmp"
            if awk -v path="$_VP_PATH" '
                BEGIN { found = 0 }
                /^PATH=/ { print "PATH=" path; found = 1; next }
                { print }
                END { if (!found) print "PATH=" path }
            ' "$_VP_INFO" > "$_VP_INFO_TMP" 2>/dev/null; then
                if ! cmp -s "$_VP_INFO_TMP" "$_VP_INFO"; then
                    mv -f "$_VP_INFO_TMP" "$_VP_INFO"
                    chmod 600 "$_VP_INFO" 2>/dev/null || true
                else
                    rm -f "$_VP_INFO_TMP"
                fi
            else
                rm -f "$_VP_INFO_TMP"
            fi
        fi
    else
        if jq '
            .users |= map(. + {flow: "xtls-rprx-vision"})
            | del(.tls.alpn)
        ' "$_VP_FILE" > "$_VP_NEW" 2>/dev/null; then
            if ! cmp -s "$_VP_NEW" "$_VP_FILE"; then
                mv -f "$_VP_NEW" "$_VP_FILE"
                chmod 600 "$_VP_FILE" 2>/dev/null || true
                echo "[+] 已为 $_VP_TAG 应用协议参数（Vision）。"
            else
                rm -f "$_VP_NEW"
            fi
        else
            rm -f "$_VP_NEW"
            echo "[!] $_VP_TAG 配置写入协议参数失败，已保留原配置。"
            return 1
        fi
    fi

    return 0
}

# 存量迁移（更新脚本时自动执行，无需重装）：
# 1) Reality dest 与证书 SNI 解耦：旧版切真证书会把证书域名写进
#    Reality server_name/handshake，恢复为独立 REALITY_SNI；
#    用户手工改过的 dest（与证书域名不同）予以保留并落盘。
# 2) 外部证书 SNI 错写修正：IP 证书旧版错填默认域名时按 IP SAN 修正；
#    泛域名证书若现有 SNI 不被覆盖则警告人工处理，不猜主机名。
# 3) 存量自签证书轮换：旧版远程获取的私钥可能被服务方留存
#    （该路径已删除）。以 cert-origin 来源标记判定：remote 必轮换
#    （不受一次性标记 .cert-rotated-41 拦截），local/external
#    不轮换（本机 RSA 回退生成也不误换指纹）；标记缺失/未知时才
#    回退旧推断——非 EC P-384 的存量自签一次性轮换为本机生成。
#    无 openssl 时保留旧证书继续可用，不强制更换。
migrate_cert_and_reality() {
    command_exists jq || return 0
    load_cert_source

    # 存量外部证书状态自愈：旧版按“非自签”写 insecure=0 的私有 CA/
    # 缺中间链证书，升级后必须重新按系统信任链判定，避免客户端无 pin 失败。
    if [ "$CERT_EXTERNAL" = "1" ] && [ -s "$CERT_CRT" ]; then
        _CERT_INSECURE_NOW="0"
        if cert_is_selfsigned "$CERT_CRT" || ! cert_chain_verify "$CERT_CRT"; then
            _CERT_INSECURE_NOW="1"
        fi
        if [ "$CERT_INSECURE" != "$_CERT_INSECURE_NOW" ]; then
            CERT_INSECURE="$_CERT_INSECURE_NOW"
            write_cert_source
            echo "[+] 已按当前证书链重算证书 insecure/pin 状态。"
        fi
    fi

    # --- Reality dest 甄别 ---
    if [ ! -s "$REALITY_SNI_FILE" ]; then
        _DEST=""
        for _F in "$INBOUND_DIR"/vless-tcp-reality-enc.json "$INBOUND_DIR"/xhttp.json; do
            [ -s "$_F" ] || continue
            _DEST="$(jq -r '.tls.reality.handshake.server // .tls.server_name // empty' "$_F" 2>/dev/null | head -n 1)"
            [ -n "$_DEST" ] && break
        done
        if [ -n "$_DEST" ] && cert_valid_name "$_DEST"; then
            if [ "$CERT_EXTERNAL" = "1" ] && [ "$_DEST" = "$CERT_SNI" ] &&
               [ "$_DEST" != "$CERT_DEFAULT_SNI" ]; then
                # 被证书域名污染：恢复默认伪装域名
                REALITY_SNI="$CERT_DEFAULT_SNI"
                echo "[+] 检测到 Reality dest 已被证书域名污染（$_DEST），恢复为 $REALITY_SNI。"
            else
                REALITY_SNI="$_DEST"
            fi
        fi
        reality_sni_save
    fi

    # --- 外部证书 SNI 修正 ---
    if [ "$CERT_EXTERNAL" = "1" ] && [ -s "$CERT_CRT" ] && command_exists openssl; then
        _PARSED="$(cert_sni_from_crt "$CERT_CRT" 2>/dev/null || true)"
        case "$_PARSED" in
            \*.*)
                if ! cert_covers_sni "$CERT_CRT" "$CERT_SNI"; then
                    echo "[!] 当前证书为泛域名证书（$_PARSED），现有 SNI $CERT_SNI 不被覆盖；请在证书管理中重新指定证书目录并填写具体主机名。"
                fi
                ;;
            '')
                ;;
            *)
                if [ "$_PARSED" != "$CERT_SNI" ] &&
                   ! cert_covers_sni "$CERT_CRT" "$CERT_SNI"; then
                    echo "[+] 修正证书 SNI：$CERT_SNI -> $_PARSED（按证书 SAN 解析）"
                    CERT_SNI="$_PARSED"
                    write_cert_source
                fi
                ;;
        esac
    fi

    # --- 把解耦结果写回存量入站与 info（不重启，调用方统一 rebuild） ---
    for _F in "$INBOUND_DIR"/*.json; do
        [ -s "$_F" ] || continue
        jq -e '.tls != null' "$_F" >/dev/null 2>&1 || continue
        if jq --arg crt "$CERT_CRT" --arg key "$CERT_KEY" \
              --arg sni "$CERT_SNI" --arg rsni "$REALITY_SNI" \
              'if .tls.reality.enabled == true then
                 .tls.server_name = $rsni
                 | .tls.reality.handshake.server = $rsni
                 | .tls.reality.handshake.server_port = 443
               elif .type == "anytls" or .type == "hysteria2" then
                 .tls.certificate_path = $crt
                 | .tls.key_path = $key
                 | .tls.server_name = $sni
               else . end' \
              "$_F" > "$_F.mig.tmp.$$" 2>/dev/null; then
            if ! cmp -s "$_F.mig.tmp.$$" "$_F"; then
                mv -f "$_F.mig.tmp.$$" "$_F"
                chmod 600 "$_F" 2>/dev/null || true
            else
                rm -f "$_F.mig.tmp.$$"
            fi
        else
            rm -f "$_F.mig.tmp.$$"
        fi
    done
    for _INF in "$BASE/info"/*; do
        [ -f "$_INF" ] || continue
        grep -q '^SNI=' "$_INF" 2>/dev/null || continue
        case "$(basename "$_INF")" in
            xhttp|vless-tcp-reality-enc)
                sed -i "s|^SNI=.*|SNI=$REALITY_SNI|" "$_INF" ;;
            *)
                sed -i "s|^SNI=.*|SNI=$CERT_SNI|" "$_INF" ;;
        esac
    done

    # --- 存量自签轮换（仅 --update-components 路径，SB_ROTATE_CERT=1） ---
    [ "${SB_ROTATE_CERT:-0}" = "1" ] || return 0
    _CERT_ORIGIN="$(cert_origin_value)"
    # 一次性标记只拦截推断路径：来源明确为旧版 remote 的证书
    # 必须轮换为本机生成。
    if [ "$_CERT_ORIGIN" != "remote" ] && [ -f "$BASE/.cert-rotated-41" ]; then
        return 0
    fi
    if [ "$CERT_EXTERNAL" = "1" ] || [ ! -s "$CERT_CRT" ] || [ ! -s "$CERT_KEY" ]; then
        printf '%s\n' "done" > "$BASE/.cert-rotated-41" 2>/dev/null || true
        return 0
    fi
    if ! command_exists openssl; then
        # 无 openssl 无法判定/轮换（.92）：不写一次性标记，
        # 装好 openssl 后下次更新仍会处理，不写死跳过。
        echo "[!] 本机无 openssl，存量自签证书轮换暂缓；装好 openssl 后更新脚本会自动处理。"
        return 0
    fi
    if ! cert_is_selfsigned "$CERT_CRT"; then
        printf '%s\n' "done" > "$BASE/.cert-rotated-41" 2>/dev/null || true
        return 0
    fi
    case "$_CERT_ORIGIN" in
        local|external)
            # 本机生成（含旧 openssl 的 RSA 回退）/ 外部提供：不轮换，
            # 不无谓更换 Hy2 指纹。
            printf '%s\n' "done" > "$BASE/.cert-rotated-41" 2>/dev/null || true
            return 0
            ;;
        remote)
            # 旧版远程来源：无论曲线是否为 P-384 都轮换为本机私钥。
            ;;
        *)
            # 标记缺失/未知：回退旧推断。已是 EC P-384 视为上一版
            # 本机生成，无需再换指纹，并补写来源标记。
            if command_exists openssl &&
               openssl pkey -in "$CERT_KEY" -text -noout 2>/dev/null |
                   grep -qi 'secp384r1\|P-384'; then
                printf '%s\n' "local" > "$CERT_ORIGIN_FILE" 2>/dev/null || true
                printf '%s\n' "done" > "$BASE/.cert-rotated-41" 2>/dev/null || true
                return 0
            fi
            ;;
    esac
    if ! command_exists openssl; then
        if [ "$_CERT_ORIGIN" = "remote" ]; then
            echo "[!] 当前自签证书为旧版远程获取，但本机无 openssl，暂保留继续可用；装好 openssl 后更新脚本会自动轮换为本机生成。"
        else
            echo "[!] 存量自签证书可能为旧版远程获取，但本机无 openssl，暂保留继续可用；装好 openssl 后更新脚本会自动轮换为本机生成。"
        fi
        return 0
    fi
    _BAK_DIR="$CERT_DIR/.pre-rotate-$(date +%Y%m%d%H%M%S)"
    if ! mkdir -p "$_BAK_DIR" 2>/dev/null; then
        echo "[!] 无法创建证书轮换备份目录，已跳过轮换。" >&2
        return 1
    fi
    if ! cp -p "$CERT_CRT" "$CERT_KEY" "$_BAK_DIR/" 2>/dev/null; then
        echo "[!] 无法备份旧证书，已跳过轮换。" >&2
        return 1
    fi
    chmod 700 "$_BAK_DIR" 2>/dev/null || true
    rm -f "$CERT_CRT" "$CERT_KEY"
    if generate_certificate; then
        # generate_certificate 只在本机生成；来源标记已更新为
        # local 时落一次性标记，避免重复轮换。
        if [ "$(cert_origin_value)" != "remote" ]; then
            printf '%s\n' "done" > "$BASE/.cert-rotated-41" 2>/dev/null || true
        fi
        echo "[+] 存量自签证书已轮换为本机 ECDSA P-384（旧证书备份在 $_BAK_DIR）；Hysteria2 链接指纹已变化，请更新订阅。"
    else
        if ! cp -p "$_BAK_DIR/$(basename "$CERT_CRT")" "$CERT_CRT" 2>/dev/null ||
           ! cp -p "$_BAK_DIR/$(basename "$CERT_KEY")" "$CERT_KEY" 2>/dev/null; then
            echo "[!] 自签证书轮换失败且旧证书恢复不完整，备份保留在 $_BAK_DIR。" >&2
            return 1
        fi
        echo "[!] 自签证书轮换失败，已恢复旧证书。"
    fi
    return 0
}


apply_protocol_defaults() {
    # 失败聚合（.91）：任一关键迁移/默认参数步骤失败都返回非零，
    # 组件更新据此不升版本号、可重试；不再无条件 return 0 吞失败。
    # 入站为空按缺失跳过（补齐路径处理），不算本函数失败。
    _APD_OK=1
    migrate_cert_and_reality || _APD_OK=0
    _HF="$BASE/inbounds/hysteria2.json"
    if [ -s "$_HF" ] && command_exists jq; then
        if jq '.bbr_profile = (.bbr_profile // "standard")' "$_HF" > "$_HF.opt" 2>/dev/null; then
            if mv -f "$_HF.opt" "$_HF" 2>/dev/null; then
                chmod 600 "$_HF" 2>/dev/null || true
            else
                rm -f "$_HF.opt"
                echo "[!] Hysteria2 协议默认参数替换失败，已保留原配置。" >&2
                _APD_OK=0
            fi
        else
            rm -f "$_HF.opt"
            echo "[!] Hysteria2 协议默认参数写入失败，已保留原配置。" >&2
            _APD_OK=0
        fi
    fi

    _F="$BASE/inbounds/anytls.json"
    if [ -s "$_F" ] && command_exists jq; then
        if jq '.padding_scheme = ["stop=2", "0=100-200", "1=100-200"] | .tls.alpn = ["h2", "http/1.1"]' "$_F" > "$_F.opt" 2>/dev/null; then
            if mv -f "$_F.opt" "$_F" 2>/dev/null; then
                chmod 600 "$_F" 2>/dev/null || true
            else
                rm -f "$_F.opt"
                echo "[!] AnyTLS 协议默认参数替换失败，已保留原配置。" >&2
                _APD_OK=0
            fi
        else
            rm -f "$_F.opt"
            echo "[!] AnyTLS 协议默认参数写入失败，已保留原配置。" >&2
            _APD_OK=0
        fi
    fi

    ensure_vless_encryption_for_tag xhttp || _APD_OK=0
    ensure_vless_encryption_for_tag vless-tcp-reality-enc || _APD_OK=0
    apply_vless_reality_profile xhttp || _APD_OK=0
    apply_vless_reality_profile vless-tcp-reality-enc || _APD_OK=0
    fix_credential_perms
    if [ "$_APD_OK" != "1" ]; then
        echo "[!] 协议默认参数/迁移未全部完成（见上），可修复后重试。" >&2
        return 1
    fi
    return 0
}

ensure_default_dns() {

    DNS_FILE="$BASE/dns.json"

    # 服务端默认 DNS：DoH 三级自动接管。扩展内核支持 type:fallback
    # DNS 服务器（sequential：按序查询，失败自动换下一个），故
    # Cloudflare(dns-1) -> Google(dns-2) -> Quad9 无过滤版(dns-3) 故障自动
    # 切换，final 指向 dns-fallback。全部 IP 直连免 bootstrap 并校验
    # TLS 域名；明文 UDP 53 易被 VPS 商家/上游窥探或劫持，NAT 机
    # 还可能拦截，DoH 走 443 更稳。sequential 平时只问 Cloudflare，
    # 不增加查询量与泄露面；optimistic 缓存 + store_dns 使握手开销
    # 可忽略。DNS 不走 WARP（WARP 挂了不连带解析全灭）。
    if [ -s "$DNS_FILE" ]; then
        command_exists jq || return 0
        # 仅迁移出厂默认（旧单/双 UDP、.44 双 DoH、已是新三级默认补
        # 字段）；其他自定义配置一律保留。保留改过的 optimistic；timeout
        # 出厂值 5s 迁到 10s 与 fallback 总预算对齐（5s 会把预算三级平分、
        # 截断第三级接管），用户改过的其他值保留。
        if jq -e '
            def udp: ((.type // "udp") == "udp")
                and ((keys_unsorted - ["type", "tag", "server"]) | length == 0);
            def doh: (.type == "https")
                and ((keys_unsorted - ["type", "tag", "server", "server_port", "path", "headers", "tls"]) | length == 0);
            def dohcf: .type == "https" and .server == "1.1.1.1"
                and ((.server_port // 443) == 443)
                and ((.path // "/dns-query") == "/dns-query")
                and ((.headers // {}) == {"Host": "cloudflare-dns.com"})
                and ((.tls // {}) == {"enabled": true, "server_name": "cloudflare-dns.com"});
            def dohgg: .type == "https" and .server == "8.8.8.8"
                and ((.server_port // 443) == 443)
                and ((.path // "/dns-query") == "/dns-query")
                and ((.headers // {}) == {"Host": "dns.google"})
                and ((.tls // {}) == {"enabled": true, "server_name": "dns.google"});
            def dohq9: .type == "https" and .server == "9.9.9.10"
                and ((.server_port // 443) == 443)
                and ((.path // "/dns-query") == "/dns-query")
                and ((.headers // {}) == {"Host": "dns10.quad9.net"})
                and ((.tls // {}) == {"enabled": true, "server_name": "dns10.quad9.net"});
            def fallback: (.type == "fallback")
                and ((keys_unsorted - ["type", "tag", "servers", "strategy", "timeout"]) | length == 0);
            def tags1: (.dns.servers | length) == 1
                and .dns.servers[0].tag == "dns-1" and .dns.final == "dns-1";
            def tags2: (.dns.servers | length) == 2
                and .dns.servers[0].tag == "dns-1"
                and .dns.servers[1].tag == "dns-2" and .dns.final == "dns-1";
            def tags4: (.dns.servers | length) == 4
                and .dns.servers[0].tag == "dns-1"
                and .dns.servers[1].tag == "dns-2"
                and .dns.servers[2].tag == "dns-3"
                and .dns.servers[3].tag == "dns-fallback"
                and .dns.final == "dns-fallback";
            (. | type == "object")
            and ((keys_unsorted - ["dns"]) | length == 0)
            and (.dns | type == "object")
            and ((.dns | keys_unsorted -
                ["servers", "final", "optimistic", "timeout", "independent_cache"]) | length == 0)
            and (.dns.servers | type == "array")
            and all(.dns.servers[]; (udp or doh or fallback))
            and ((.dns.timeout // "5s") == "5s" or (.dns.timeout // "5s") == "10s")
            and (
              (tags1
               and ((.dns.servers[0].type // "udp") == "udp")
               and (.dns.servers[0].server == "1.1.1.1"
                    or .dns.servers[0].server == "8.8.8.8"))
              or (tags2
               and ((.dns.servers[0].type // "udp") == "udp")
               and ((.dns.servers[1].type // "udp") == "udp")
               and .dns.servers[0].server == "1.1.1.1"
               and .dns.servers[1].server == "8.8.8.8")
              or (tags2
               and (.dns.servers[0] | dohcf)
               and (.dns.servers[1] | dohgg))
              or (tags4
               and (.dns.servers[0] | dohcf)
               and (.dns.servers[1] | dohgg)
               and (.dns.servers[2] | dohq9)
               and .dns.servers[3].type == "fallback"
               and .dns.servers[3].servers == ["dns-1", "dns-2", "dns-3"]
               and .dns.servers[3].strategy == "sequential"
               and .dns.servers[3].timeout == "10s")
            )
        ' "$DNS_FILE" >/dev/null 2>&1; then
            if jq '
                .dns.servers = [
                  {
                    "type": "https",
                    "tag": "dns-1",
                    "server": "1.1.1.1",
                    "server_port": 443,
                    "path": "/dns-query",
                    "headers": {"Host": "cloudflare-dns.com"},
                    "tls": {"enabled": true, "server_name": "cloudflare-dns.com"}
                  },
                  {
                    "type": "https",
                    "tag": "dns-2",
                    "server": "8.8.8.8",
                    "server_port": 443,
                    "path": "/dns-query",
                    "headers": {"Host": "dns.google"},
                    "tls": {"enabled": true, "server_name": "dns.google"}
                  },
                  {
                    "type": "https",
                    "tag": "dns-3",
                    "server": "9.9.9.10",
                    "server_port": 443,
                    "path": "/dns-query",
                    "headers": {"Host": "dns10.quad9.net"},
                    "tls": {"enabled": true, "server_name": "dns10.quad9.net"}
                  },
                  {
                    "type": "fallback",
                    "tag": "dns-fallback",
                    "servers": ["dns-1", "dns-2", "dns-3"],
                    "strategy": "sequential",
                    "timeout": "10s"
                  }
                ]
                | .dns.final = "dns-fallback"
                | .dns.optimistic = (if .dns.optimistic == false then false else true end)
                | .dns.timeout = (if (.dns.timeout // "5s") == "5s" then "10s" else .dns.timeout end)
                | del(.dns.independent_cache)
            ' "$DNS_FILE" > "$DNS_FILE.tmp.$$" 2>/dev/null; then
                if cmp -s "$DNS_FILE.tmp.$$" "$DNS_FILE"; then
                    rm -f "$DNS_FILE.tmp.$$"
                else
                    mv -f "$DNS_FILE.tmp.$$" "$DNS_FILE"
                    chmod 600 "$DNS_FILE" 2>/dev/null || true
                    echo "[+] 服务端 DNS 已升级为 DoH 自动接管（Cloudflare -> Google -> Quad9）。"
                fi
            else
                rm -f "$DNS_FILE.tmp.$$"
            fi
        fi
        return 0
    fi

    cat > "$DNS_FILE.tmp.$$" <<'EOF'
{
  "dns": {
    "servers": [
      {
        "type": "https",
        "tag": "dns-1",
        "server": "1.1.1.1",
        "server_port": 443,
        "path": "/dns-query",
        "headers": {
          "Host": "cloudflare-dns.com"
        },
        "tls": {
          "enabled": true,
          "server_name": "cloudflare-dns.com"
        }
      },
      {
        "type": "https",
        "tag": "dns-2",
        "server": "8.8.8.8",
        "server_port": 443,
        "path": "/dns-query",
        "headers": {
          "Host": "dns.google"
        },
        "tls": {
          "enabled": true,
          "server_name": "dns.google"
        }
      },
      {
        "type": "https",
        "tag": "dns-3",
        "server": "9.9.9.10",
        "server_port": 443,
        "path": "/dns-query",
        "headers": {
          "Host": "dns10.quad9.net"
        },
        "tls": {
          "enabled": true,
          "server_name": "dns10.quad9.net"
        }
      },
      {
        "type": "fallback",
        "tag": "dns-fallback",
        "servers": [
          "dns-1",
          "dns-2",
          "dns-3"
        ],
        "strategy": "sequential",
        "timeout": "10s"
      }
    ],
    "final": "dns-fallback",
    "optimistic": true,
    "timeout": "10s"
  }
}
EOF
    mv -f "$DNS_FILE.tmp.$$" "$DNS_FILE" || { rm -f "$DNS_FILE.tmp.$$"; return 1; }
    chmod 600 "$DNS_FILE" 2>/dev/null || true
}

dns_config_valid() {
    [ -s "$BASE/dns.json" ] || return 1
    command_exists jq || return 1
    jq -e '.dns | type == "object" and (.servers | type == "array" and length > 0) and (.final | type == "string")' \
        "$BASE/dns.json" >/dev/null 2>&1
}

# ==========================================================
# UUID / Password / Reality
# ==========================================================

generate_uuid() {
    # 用内核随机源，避免拉起 sing-box 进程（小内存机器上会被 OOM 杀掉导致空值）
    if [ -r /proc/sys/kernel/random/uuid ]; then
        cat /proc/sys/kernel/random/uuid
    else
        "$BIN" generate uuid 2>/dev/null
    fi
}

generate_reality() {

    # sing-box 进程在小内存机器上可能被 OOM 杀掉导致空输出，重试兜底
    REALITY=""
    TRY=0

    while [ -z "$REALITY" ] && [ "$TRY" -lt 3 ]; do
        TRY=$((TRY+1))
        REALITY="$("$BIN" generate reality-keypair 2>/dev/null)"
        [ -n "$REALITY" ] || sleep 1
    done

    PRIVATE_KEY="$(
        printf '%s\n' "$REALITY" |
        sed -n 's/^PrivateKey: //p'
    )"

    PUBLIC_KEY="$(
        printf '%s\n' "$REALITY" |
        sed -n 's/^PublicKey: //p'
    )"

    if [ -r /dev/urandom ]; then
        SHORT_ID="$(od -An -N8 -tx1 /dev/urandom | tr -d ' \n')"
    else
        SHORT_ID="$("$BIN" generate rand 8 --hex 2>/dev/null)"
    fi

    [ -n "$PRIVATE_KEY" ] && [ -n "$PUBLIC_KEY" ] || {
        echo "Reality 密钥生成失败。"
        return 1
    }
}

generate_vless_encryption() {

    VLESS_PRIVATE_KEY=""
    VLESS_PUBLIC_KEY=""

    TRY=0

    while [ -z "$VLESS_PRIVATE_KEY" ] && [ "$TRY" -lt 3 ]; do
        TRY=$((TRY+1))
        VLESS_PAIR="$("$BIN" generate reality-keypair 2>/dev/null)"
        VLESS_PRIVATE_KEY="$(
            printf '%s\n' "$VLESS_PAIR" |
            sed -n 's/^PrivateKey: //p'
        )"
        VLESS_PUBLIC_KEY="$(
            printf '%s\n' "$VLESS_PAIR" |
            sed -n 's/^PublicKey: //p'
        )"
        [ -n "$VLESS_PRIVATE_KEY" ] && [ -n "$VLESS_PUBLIC_KEY" ] || {
            VLESS_PRIVATE_KEY=""
            VLESS_PUBLIC_KEY=""
            sleep 1
        }
    done

    [ -n "$VLESS_PRIVATE_KEY" ] && [ -n "$VLESS_PUBLIC_KEY" ] || {
        echo "VLESS Encryption 密钥生成失败。"
        return 1
    }

    VLESS_DECRYPTION="mlkem768x25519plus.native.600s.$VLESS_PRIVATE_KEY"
    VLESS_ENCRYPTION="mlkem768x25519plus.native.0rtt.$VLESS_PUBLIC_KEY"
}

# ==========================================================
# XHTTP（VLESS + XHTTP + REALITY + Vision + VLESS Encryption）
# ==========================================================

add_xhttp() {

    TAG="xhttp"
    FILE="$INBOUND_DIR/${TAG}.json"

    if [ -s "$FILE" ]; then
        echo "该配置已经存在。"
        return
    fi

    UUID="$(generate_uuid)"; [ -n "$UUID" ] || { echo "UUID 生成失败。"; return 1; }
    generate_reality || return 1
    generate_vless_encryption || return 1

    SNI="$REALITY_SNI"
    PORT="${1:-40444}"
    # XHTTP 配置：路径为 <UUID>-xh；同一节点的客户端必须使用相同路径
    XHTTP_PATH="${UUID}-xh"

    cat > "$FILE.tmp.$$" <<EOF
{
  "type": "vless",
  "tag": "$TAG",
  "listen": "::",
  "listen_port": $PORT,
  "users": [
    {
      "name": "user1",
      "uuid": "$UUID",
      "flow": "xtls-rprx-vision"
    }
  ],
  "decryption": "$VLESS_DECRYPTION",
  "tls": {
    "enabled": true,
    "server_name": "$SNI",
    "min_version": "1.3",
    "reality": {
      "enabled": true,
      "handshake": {
        "server": "$SNI",
        "server_port": 443
      },
      "private_key": "$PRIVATE_KEY",
      "short_id": [
        "$SHORT_ID"
      ]
    }
  },
  "transport": {
    "type": "xhttp",
    "mode": "auto",
    "path": "$XHTTP_PATH",
    "x_padding_bytes": "100-1000"
  }
}
EOF
    mv -f "$FILE.tmp.$$" "$FILE" || { rm -f "$FILE.tmp.$$"; return 1; }
    chmod 600 "$FILE" 2>/dev/null || true

    save_info "$TAG" \
        "UUID=$UUID" \
        "PUBLIC_KEY=$PUBLIC_KEY" \
        "SHORT_ID=$SHORT_ID" \
        "SNI=$SNI" \
        "PORT=$PORT" \
        "PATH=$XHTTP_PATH" \
        "MODE=auto" \
        "VLESS_DECRYPTION=$VLESS_DECRYPTION" \
        "VLESS_ENCRYPTION=$VLESS_ENCRYPTION"

    append_order "$(basename "$FILE")"

    echo "XHTTP 已添加。"
}

# ==========================================================
# Reality（VLESS + TCP + REALITY + Vision + VLESS Encryption）
# ==========================================================

add_vless_tcp() {

    TAG="vless-tcp-reality-enc"
    FILE="$INBOUND_DIR/${TAG}.json"

    if [ -s "$FILE" ]; then
        echo "该配置已经存在。"
        return
    fi

    UUID="$(generate_uuid)"; [ -n "$UUID" ] || { echo "UUID 生成失败。"; return 1; }
    generate_reality || return 1
    generate_vless_encryption || return 1

    SNI="$REALITY_SNI"
    PORT="${1:-40443}"

    cat > "$FILE.tmp.$$" <<EOF
{
  "type": "vless",
  "tag": "$TAG",
  "listen": "::",
  "listen_port": $PORT,
  "users": [
    {
      "name": "user1",
      "uuid": "$UUID",
      "flow": "xtls-rprx-vision"
    }
  ],
  "decryption": "$VLESS_DECRYPTION",
  "tls": {
    "enabled": true,
    "server_name": "$SNI",
    "min_version": "1.3",
    "reality": {
      "enabled": true,
      "handshake": {
        "server": "$SNI",
        "server_port": 443
      },
      "private_key": "$PRIVATE_KEY",
      "short_id": [
        "$SHORT_ID"
      ]
    }
  }
}
EOF
    mv -f "$FILE.tmp.$$" "$FILE" || { rm -f "$FILE.tmp.$$"; return 1; }
    chmod 600 "$FILE" 2>/dev/null || true

    save_info "$TAG" \
        "UUID=$UUID" \
        "PUBLIC_KEY=$PUBLIC_KEY" \
        "SHORT_ID=$SHORT_ID" \
        "SNI=$SNI" \
        "PORT=$PORT" \
        "VLESS_DECRYPTION=$VLESS_DECRYPTION" \
        "VLESS_ENCRYPTION=$VLESS_ENCRYPTION"

    append_order "$(basename "$FILE")"

    echo "Reality 已添加。"
}

# ==========================================================
# Snell（v6）
# ==========================================================

add_snell() {

    TAG="snell"
    FILE="$INBOUND_DIR/${TAG}.json"

    if [ -s "$FILE" ]; then
        echo "该配置已经存在。"
        return
    fi

    PSK="$(random_password)"; [ -n "$PSK" ] || { echo "PSK 生成失败。"; return 1; }
    PORT="${1:-40445}"

    cat > "$FILE.tmp.$$" <<EOF
{
  "type": "snell",
  "tag": "$TAG",
  "listen": "::",
  "listen_port": $PORT,
  "version": 6,
  "psk": "$PSK",
  "mode": "default"
}
EOF
    mv -f "$FILE.tmp.$$" "$FILE" || { rm -f "$FILE.tmp.$$"; return 1; }
    chmod 600 "$FILE" 2>/dev/null || true

    save_info "$TAG" \
        "PSK=$PSK" \
        "PORT=$PORT" \
        "MODE=default"

    append_order "$(basename "$FILE")"

    echo "Snell 已添加（已启用 default 流量塑形）。"
}

# ==========================================================
# AnyTLS
# ==========================================================

add_anytls() {

    TAG="anytls"
    FILE="$INBOUND_DIR/${TAG}.json"

    ensure_certificate || return 1

    PASSWORD="$(random_password)"; [ -n "$PASSWORD" ] || { echo "密码生成失败。"; return 1; }
    PORT="${1:-40446}"

    cat > "$FILE.tmp.$$" <<EOF
{
  "type": "anytls",
  "tag": "$TAG",
  "listen": "::",
  "listen_port": $PORT,
  "users": [
    {
      "name": "user1",
      "password": "$PASSWORD"
    }
  ],
  "padding_scheme": [
    "stop=2",
    "0=100-200",
    "1=100-200"
  ],
  "tls": {
    "enabled": true,
    "server_name": "$CERT_SNI",
    "alpn": [
      "h2",
      "http/1.1"
    ],
    "min_version": "1.2",
    "certificate_path": "$CERT_CRT",
    "key_path": "$CERT_KEY"
  }
}
EOF
    mv -f "$FILE.tmp.$$" "$FILE" || { rm -f "$FILE.tmp.$$"; return 1; }
    chmod 600 "$FILE" 2>/dev/null || true

    save_info "$TAG" \
        "PASSWORD=$PASSWORD" \
        "PORT=$PORT" \
        "SNI=$CERT_SNI"

    append_order "$(basename "$FILE")"

    echo "AnyTLS 已添加。"
}

# ==========================================================
# Hysteria2
# ==========================================================

add_hysteria2() {

    TAG="hysteria2"
    FILE="$INBOUND_DIR/${TAG}.json"

    ensure_certificate || return 1

    PASSWORD="$(random_password)"; [ -n "$PASSWORD" ] || { echo "密码生成失败。"; return 1; }
    OBFS_PASSWORD="$(random_password)"; [ -n "$OBFS_PASSWORD" ] || { echo "混淆密码生成失败。"; return 1; }
    PORT="${1:-40447}"

    if [ "${AUTO_INSTALL:-0}" = "1" ]; then
        UP=""
        DOWN=""
        echo "Hysteria2 带宽：不限制（自动）"
    else
        echo
        while :; do
            printf "上行 Mbps（留空=不限制）："
            IFS= read -r UP || UP=""
            UP="$(printf '%s' "$UP" | tr -d '[:space:]')"
            UP="$(normalize_uint "$UP")"
            case "$UP" in
                ''|*[!0-9]*) ;;
                *) break ;;
            esac
            [ -n "$UP" ] && echo "请输入数字 Mbps，或留空不限制。"
            [ -z "$UP" ] && break
        done

        while :; do
            printf "下行 Mbps（留空=不限制）："
            IFS= read -r DOWN || DOWN=""
            DOWN="$(printf '%s' "$DOWN" | tr -d '[:space:]')"
            DOWN="$(normalize_uint "$DOWN")"
            case "$DOWN" in
                ''|*[!0-9]*) ;;
                *) break ;;
            esac
            [ -n "$DOWN" ] && echo "请输入数字 Mbps，或留空不限制。"
            [ -z "$DOWN" ] && break
        done
    fi

    # 只填一项时不再静默丢弃；要求同时填写或同时留空。
    if { [ -n "$UP" ] && [ -z "$DOWN" ]; } || { [ -z "$UP" ] && [ -n "$DOWN" ]; }; then
        echo "[!] Hysteria2 上行/下行必须同时填写，或都留空不限制。" >&2
        return 1
    fi
    # 上下行都留空时不写带宽字段，让客户端使用 BBR 自动探测吞吐
    if [ -n "$UP" ] && [ -n "$DOWN" ]; then

        SPEED="
  \"up_mbps\": $UP,
  \"down_mbps\": $DOWN,"

    else
        SPEED=""
    fi

    cat > "$FILE.tmp.$$" <<EOF
{
  "type": "hysteria2",
  "tag": "$TAG",
  "listen": "::",
  "listen_port": $PORT,$SPEED
  "ignore_client_bandwidth": false,
  "bbr_profile": "standard",
  "users": [
    {
      "name": "user1",
      "password": "$PASSWORD"
    }
  ],
  "obfs": {
    "type": "salamander",
    "password": "$OBFS_PASSWORD"
  },
  "tls": {
    "enabled": true,
    "server_name": "$CERT_SNI",
    "alpn": [
      "h3"
    ],
    "min_version": "1.2",
    "certificate_path": "$CERT_CRT",
    "key_path": "$CERT_KEY"
  }
}
EOF

    # 修正无 SPEED 时可能产生的逗号问题
    sed -i 's/"listen_port": \([0-9]*\),  \{0,1\}/"listen_port": \1,/' "$FILE.tmp.$$"
    mv -f "$FILE.tmp.$$" "$FILE" || { rm -f "$FILE.tmp.$$"; return 1; }
    chmod 600 "$FILE" 2>/dev/null || true

    save_info "$TAG" \
        "PASSWORD=$PASSWORD" \
        "OBFS_PASSWORD=$OBFS_PASSWORD" \
        "PORT=$PORT" \
        "UP=$UP" \
        "DOWN=$DOWN"

    append_order "$(basename "$FILE")"

    echo "Hysteria2 已添加（已启用 Salamander 混淆）。"
}

# ==========================================================
# Save metadata
# ==========================================================

save_info() {

    TAG="$1"
    shift

    DIR="$BASE/info"
    mkdir -p "$DIR"

    FILE="$DIR/$TAG"

    : > "$FILE"

    while [ "$#" -gt 0 ]; do
        printf '%s\n' "$1" >> "$FILE"
        shift
    done

    chmod 600 "$FILE"
}

append_order() {

    ORDER="$BASE/order"

    [ -f "$ORDER" ] || : > "$ORDER"

    if ! grep -qxF "$1" "$ORDER"; then
        printf '%s\n' "$1" >> "$ORDER"
    fi
}

ensure_order() {

    ORDER="$BASE/order"
    TMPO="$BASE/order.tmp.$$"

    : > "$TMPO"

    if [ -f "$ORDER" ]; then

        while IFS= read -r FNAME; do

            [ -n "$FNAME" ] || continue

            [ -s "$INBOUND_DIR/$FNAME" ] || continue

            grep -qxF "$FNAME" "$TMPO" || printf '%s\n' "$FNAME" >> "$TMPO"

        done < "$ORDER"
    fi

    for F in "$INBOUND_DIR"/*.json; do

        [ -s "$F" ] || continue

        FNAME="$(basename "$F")"

        grep -qxF "$FNAME" "$TMPO" || printf '%s\n' "$FNAME" >> "$TMPO"
    done

    mv -f "$TMPO" "$ORDER"
}


# ==========================================================
# Rebuild config
# ==========================================================

# route.final 有效值校验（.49）：存量 route-final 可能指向已删除的自备
# 出站（outbounds.json 缺失/无此 tag），或在 lite 内核/无 WARP endpoints
# 时指向 wireguard-out；此时实际配置只能回退 direct。面板显示与 rebuild
# 共用本函数，保证显示与实际一致；rebuild 成功后把 route-final 重置为
# 有效值（reset_route_final_if_stale），面板只读显示不改文件。
route_final_raw() {
    sed -n '1p' "$BASE/route-final" 2>/dev/null | tr -d ' \r\n'
}

wireguard_final_supported() {
    kernel_lite_mode && return 1
    [ -s "$WARP_ENDPOINTS_FILE" ] || return 1
    jq -e '.endpoints[]? | select(.tag == "wireguard-out")' \
        "$WARP_ENDPOINTS_FILE" >/dev/null 2>&1
}

effective_route_final() {
    _ERF_RAW="$(route_final_raw)"
    case "$_ERF_RAW" in
        ''|direct)
            printf '%s' "direct"
            ;;
        *[!A-Za-z0-9_-]*)
            echo "[!] route-final 内容不合法（$_ERF_RAW），全局出站回退 direct。" >&2
            printf '%s' "direct"
            ;;
        wireguard-out)
            if wireguard_final_supported; then
                printf '%s' "wireguard-out"
            else
                echo "[!] 全局出站 wireguard-out 不可用（需完整内核且 WARP endpoints 存在），回退 direct。" >&2
                printf '%s' "direct"
            fi
            ;;
        *)
            if [ -f "$BASE/outbounds.json" ] &&
               jq -e --arg t "$_ERF_RAW" '.outbounds[]? | select(.tag == $t)' \
                   "$BASE/outbounds.json" >/dev/null 2>&1; then
                printf '%s' "$_ERF_RAW"
            else
                echo "[!] 全局出站 $_ERF_RAW 不存在（outbounds.json 缺失或无此出站），回退 direct。" >&2
                printf '%s' "direct"
            fi
            ;;
    esac
}

reset_route_final_if_stale() {
    _RRF_RAW="$(route_final_raw)"
    if [ -n "$_RRF_RAW" ] && [ "$_RRF_RAW" != "$1" ]; then
        printf '%s\n' "$1" > "$BASE/route-final" 2>/dev/null || true
        chmod 600 "$BASE/route-final" 2>/dev/null || true
        echo "[!] route-final 已由 $_RRF_RAW 重置为 $1（与实际 route.final 一致）。" >&2
    fi
}

# 含凭据文件权限修复（.49）：入站/链接/订阅/info 等统一 600，目录不变。
# 生成时各写文件处已 chmod，这里在 rebuild/更新时修复存量文件。
fix_credential_perms() {
    for _FCP in "$BASE/inbounds"/*.json "$BASE/links"/*.txt "$BASE/info"/* \
        "$BASE/subscription"/*/clash.yaml "$BASE/subscription"/*/v2ray \
        "$BASE/config.json" "$BASE/subscription.info" "$BASE/sub-token" \
        "$BASE/outbounds.json" "$BASE/route-final" "$WARP_ENDPOINTS_FILE"; do
        [ -f "$_FCP" ] && chmod 600 "$_FCP" 2>/dev/null || true
    done
    # 订阅目录 711：防本机其他用户 ls 出 token 目录名（httpd 以 root 读）
    [ -d "$BASE/subscription" ] && chmod 711 "$BASE/subscription" 2>/dev/null || true
    for _FCD in "$BASE/subscription"/*; do
        [ -d "$_FCD" ] && chmod 711 "$_FCD" 2>/dev/null || true
    done
}

warp_merge_enabled() {
    [ -s "$WARP_ENDPOINTS_FILE" ] && [ -s "$WARP_ROUTE_FILE" ] || return 1
    kernel_lite_mode && return 1
    # 空 endpoint/无规则不合并（.92）：进过 WARP 菜单留下的空文件
    # 不应让每次 rebuild 都带一个无用 endpoint；校验与合并同口径。
    jq -e '(.endpoints | type == "array" and length > 0)' "$WARP_ENDPOINTS_FILE" >/dev/null 2>&1 || return 1
    if jq -e '(.route.rules | type == "array" and length > 0)' "$WARP_ROUTE_FILE" >/dev/null 2>&1; then
        return 0
    fi
    [ "$(route_final_raw)" = "wireguard-out" ]
}

validate_rebuild_fragments() {
    _VRF_DIR="$1"
    # 这里故意用 -f 而非 -s（.91）：0 字节入站是无效片段，必须让
    # rebuild 失败并保留旧配置，不能静默丢节点；补齐路径才按 -s
    # 把空文件视为缺失重新生成。
    for _VRF_FILE in "$_VRF_DIR"/*.json; do
        [ -f "$_VRF_FILE" ] || continue
        case "$_VRF_FILE" in */vless-argo.json|*/vmess-argo.json) continue ;; esac
        if ! jq -e 'type == "object" and (.type | type == "string") and (.tag | type == "string")' "$_VRF_FILE" >/dev/null 2>&1; then
            echo "配置片段无效：$_VRF_FILE" >&2
            return 1
        fi
    done
    # 重复 tag/端口预检（.92）：合并后 check 才报且信息含糊，
    # 这里先明确指出，避免两入站抢同一端口发布后才发现。
    _VRF_TAGS=""
    _VRF_PORTS=""
    for _VRF_FILE in "$_VRF_DIR"/*.json; do
        [ -s "$_VRF_FILE" ] || continue
        case "$_VRF_FILE" in */vless-argo.json|*/vmess-argo.json) continue ;; esac
        _VRF_TAG="$(jq -r '.tag // empty' "$_VRF_FILE" 2>/dev/null)"
        _VRF_PORT="$(jq -r '.listen_port // empty' "$_VRF_FILE" 2>/dev/null)"
        case " $_VRF_TAGS " in *" $_VRF_TAG "*) echo "入站 tag 重复：$_VRF_TAG" >&2; return 1 ;; esac
        _VRF_TAGS="$_VRF_TAGS $_VRF_TAG"
        case "$_VRF_PORT" in ''|*[!0-9]*) echo "入站 $_VRF_TAG 端口不合法：${_VRF_PORT:-空}" >&2; return 1 ;; esac
        case " $_VRF_PORTS " in *" $_VRF_PORT "*) echo "入站端口重复：$_VRF_PORT" >&2; return 1 ;; esac
        _VRF_PORTS="$_VRF_PORTS $_VRF_PORT"
    done
    if [ -f "$BASE/dns.json" ] && ! jq -e 'type == "object" and (.dns | type == "object")' "$BASE/dns.json" >/dev/null 2>&1; then
        echo "dns.json 解析失败。" >&2
        return 1
    fi
    if warp_merge_enabled; then
        if ! jq -e 'type == "object" and (.endpoints | type == "array")' "$WARP_ENDPOINTS_FILE" >/dev/null 2>&1; then
            echo "warp-endpoints.json 解析失败。" >&2
            return 1
        fi
        if ! jq -e 'type == "object" and (.route | type == "object") and (.route.rules | type == "array")' "$WARP_ROUTE_FILE" >/dev/null 2>&1; then
            echo "warp-route.json 解析失败。" >&2
            return 1
        fi
    fi
    if [ -f "$BASE/outbounds.json" ] && ! jq -e 'type == "object" and (.outbounds | type == "array")' "$BASE/outbounds.json" >/dev/null 2>&1; then
        echo "outbounds.json 解析失败。" >&2
        return 1
    fi
    if [ -f "$BASE/route.json" ] && ! jq -e '.route | type == "object" and (.rules | type == "array" and length > 0) and (.final | type == "string")' "$BASE/route.json" >/dev/null 2>&1; then
        echo "route.json 解析失败。" >&2
        return 1
    fi
    return 0
}

_rebuild_config_locked() {

    mkdir -p "$INBOUND_DIR"

    fix_credential_perms

    ensure_default_dns

    ensure_order

    validate_rebuild_fragments "$INBOUND_DIR" || return 1

    TMP="$BASE/config.tmp.json"
    INLIST="$BASE/inbounds.list.json"

    # 存量守卫：.89 前的 Argo 入站即使清理失败也不进 config（不监听
    # 8001）。逐个收集非 Argo 入站到位置参数再合并（路径含空格也安全）；
    # 无可用入站（空目录/只剩 Argo）时与原来一样报错，不生成空配置。
    set --
    for _RB_F in "$INBOUND_DIR"/*.json; do
        [ -s "$_RB_F" ] || continue
        case "$_RB_F" in
            "$INBOUND_DIR/vless-argo.json"|"$INBOUND_DIR/vmess-argo.json") continue ;;
        esac
        set -- "$@" "$_RB_F"
    done

    if [ "$#" -gt 0 ]; then

        jq -s '.' "$@" > "$INLIST" 2>/dev/null || {
            echo "配置合并失败（inbounds 解析错误）。"
            return 1
        }

    else

        echo "配置合并失败（没有配置文件）。"
        return 1
    fi

    if [ -f "$BASE/dns.json" ]; then

        jq -n \
            --slurpfile dns "$BASE/dns.json" \
            --slurpfile in "$INLIST" \
            '{
                log: {
                    level: "warn",
                    output: "/dev/null",
                    timestamp: true
                },
                dns: $dns[0].dns,
                inbounds: $in[0],
                outbounds: [
                    {
                        type: "direct",
                        tag: "direct"
                    }
                ],
                route: {
                    rules: [
                        {
                            action: "resolve"
                        },
                        {
                            action: "reject",
                            ip_is_private: true
                        },
                        {
                            action: "reject",
                            ip_cidr: ["100.64.0.0/10", "192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "198.18.0.0/15", "240.0.0.0/4", "2001:db8::/32"]
                        }
                    ],
                    final: "direct"
                }
            }' > "$TMP" 2>/dev/null

    else

        jq -n \
            --slurpfile in "$INLIST" \
            '{
                log: {
                    level: "warn",
                    output: "/dev/null",
                    timestamp: true
                },
                inbounds: $in[0],
                outbounds: [
                    {
                        type: "direct",
                        tag: "direct"
                    }
                ],
                route: {
                    rules: [
                        {
                            action: "resolve"
                        },
                        {
                            action: "reject",
                            ip_is_private: true
                        },
                        {
                            action: "reject",
                            ip_cidr: ["100.64.0.0/10", "192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "198.18.0.0/15", "240.0.0.0/4", "2001:db8::/32"]
                        }
                    ],
                    final: "direct"
                }
            }' > "$TMP" 2>/dev/null
    fi

    rm -f "$INLIST"
    chmod 600 "$TMP" 2>/dev/null || true

    if [ ! -s "$TMP" ]; then
        echo "配置合并失败。"
        return 1
    fi

    # 回国流量屏蔽（route.json 由 block-cn.sh 维护，存在即合并）。合并时
    # 规范化规则头：resolve 首条（域名先解析，IP 类规则才命中）+ 私网/
    # 特殊段拒绝在前，存量旧 route.json 靠这里迁移，不必重开屏蔽。
    if [ -f "$BASE/route.json" ] && grep -q 'geoip-cn' "$BASE/route.json" 2>/dev/null && [ ! -s "$BASE/rule-set/geoip-cn.srs" ]; then
        # SRS 缺失不堵死 rebuild（.92）：跳过回国屏蔽合并并明确告警，
        # 其余配置照常发布；面板菜单 4 重新开启可补回规则集。
        echo "[!] geoip-cn.srs 缺失，本次重建跳过回国流量屏蔽（其余配置正常）；请在面板 [4] 重新开启补回。" >&2
    elif [ -f "$BASE/route.json" ]; then

        if ! jq -e '.route | type == "object" and (.rules | type == "array" and length > 0) and (.final | type == "string")' "$BASE/route.json" >/dev/null 2>&1; then
            rm -f "$TMP"
            echo "route.json 解析失败。"
            return 1
        fi

        if jq --slurpfile r "$BASE/route.json" '
            . + {route: ($r[0].route | .rules = (
                [{action: "resolve"},
                 {action: "reject", ip_is_private: true},
                 {action: "reject", ip_cidr: ["100.64.0.0/10", "192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "198.18.0.0/15", "240.0.0.0/4", "2001:db8::/32"]}]
                + ((.rules // []) | map(select(
                    # 只删与旧规则头完全同形的规则，用户自定义规则保留（.50）
                    (((keys | sort) != ["action"]) or (.action != "resolve"))
                    and (((keys | sort) != ["action", "ip_is_private"]) or (.action != "reject") or (.ip_is_private != true))
                    and (((keys | sort) != ["action", "ip_cidr"]) or (.action != "reject") or (.ip_cidr != ["100.64.0.0/10", "192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "198.18.0.0/15", "240.0.0.0/4", "2001:db8::/32"]))
                  )))
            ))}' "$TMP" > "$TMP.route" 2>/dev/null; then
            mv -f "$TMP.route" "$TMP"
        else
            rm -f "$TMP.route" "$TMP"
            echo "route.json 解析失败。"
            return 1
        fi
    fi

    # 默认启用持久 DNS 缓存，不依赖 WARP 是否启用（.80）。
    if jq --arg cache "$BASE/cache.db" '
        .experimental = ((.experimental // {}) |
            .cache_file = ((.cache_file // {}) |
                .enabled = true |
                .path = $cache |
                .store_dns = true |
                del(.store_rdrc, .rdrc_timeout)))
    ' "$TMP" > "$TMP.cache" 2>/dev/null; then
        mv -f "$TMP.cache" "$TMP"
    else
        rm -f "$TMP.cache" "$TMP"
        echo "DNS 缓存配置合并失败。"
        return 1
    fi

    if warp_merge_enabled; then

        if jq --slurpfile w "$WARP_ENDPOINTS_FILE" --arg cache "$BASE/cache.db" '
            . + {endpoints: ($w[0].endpoints // [])}
            | .experimental = ((.experimental // {}) |
                .cache_file = ((.cache_file // {}) |
                    .enabled = true |
                    .path = $cache |
                    .store_dns = true |
                    del(.store_rdrc, .rdrc_timeout)))
        ' "$TMP" > "$TMP.warp" 2>/dev/null; then
            mv -f "$TMP.warp" "$TMP"
        else
            rm -f "$TMP.warp" "$TMP"
            echo "WARP endpoints 解析失败。"
            return 1
        fi
    fi

    if warp_merge_enabled; then

        if jq --slurpfile w "$WARP_ROUTE_FILE" '
            . as $root
            | (($root.route.rules // []) | to_entries | map(select((.value.rule_set == "geoip-cn") or ((.value.rule_set | type) == "array" and (.value.rule_set | index("geoip-cn")) != null))) | last) as $gel
            | (if $gel == null then null else $gel.key end) as $gi
            | (($w[0].route.rules // []) | map(if (.rule_set | type) == "string" then .rule_set = [.rule_set] else . end)) as $wrraw
            | ((($root.route.rule_set // []) | map(.tag)) + (($w[0].route.rule_set // []) | map(.tag))) as $decl
            | ($wrraw | map(select((.rule_set == null) or ([.rule_set[]? | select(. as $t | ($decl | index($t)) == null)] | length == 0)))) as $wr
            | .route = ((.route // {}) |
                # 只声明已启用服务的规则集（.50）：未启用的不下载、不耦合启动
                .rule_set = ((.rule_set // []) + (($w[0].route.rule_set // []) |
                    map(select(.tag as $t |
                        ([$wr[]? | .rule_set[]?] | index($t)) != null))
                    # claude/gemini 旧第三方源迁移到同源 MetaCubeX（.50）
                    | map(if .url == "https://main.ssss.nyc.mn/claude.srs" then
                              .url = "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/sing/geo/geosite/anthropic.srs"
                          elif .url == "https://main.ssss.nyc.mn/gemini.srs" then
                              .url = "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/sing/geo/geosite/google-gemini.srs"
                          else . end)))) |
                .rules = (
                    ((.rules // []) | .[0:(if $gi == null then 3 else $gi + 1 end)])
                    + $wr
                    + ((.rules // []) | .[(if $gi == null then 3 else $gi + 1 end):])))
        ' "$TMP" > "$TMP.warp-route" 2>/dev/null; then
            mv -f "$TMP.warp-route" "$TMP"
        else
            rm -f "$TMP.warp-route" "$TMP"
            echo "WARP route 解析失败。"
            return 1
        fi
    fi

    # 自备落地出站（可选）：outbounds.json 里的 socks/http 出站并入
    # outbounds，route.final 取 effective_route_final 的有效值：
    # outbounds.json 缺失/出站不存在、或 wireguard-out 在 lite 内核/无
    # endpoints 时回退 direct 并重置 route-final（面板与实际一致）；
    # wireguard-out 有效时即使无 outbounds.json 也生效。
    # 不改写已有分流规则的 outbound（WARP 规则仍走 wireguard-out）。
    _FINAL="$(effective_route_final)"
    if [ -f "$BASE/outbounds.json" ]; then
        if jq --slurpfile o "$BASE/outbounds.json" --arg final "$_FINAL" '
            .outbounds = ((.outbounds // [])
                + (($o[0].outbounds // [])
                   | map(select(.tag != "direct" and .tag != "wireguard-out"))))
            | .route = ((.route // {}) |
                .final = (if ([$final] | inside(
                    ["direct", "wireguard-out"]
                    + [$o[0].outbounds[]?.tag])) then $final else "direct" end))
        ' "$TMP" > "$TMP.outbounds" 2>/dev/null; then
            mv -f "$TMP.outbounds" "$TMP"
        else
            rm -f "$TMP.outbounds" "$TMP"
            echo "自备出站配置解析失败。"
            return 1
        fi
    elif [ "$_FINAL" != "direct" ]; then
        if jq --arg final "$_FINAL" \
            '.route = ((.route // {}) | .final = $final)' \
            "$TMP" > "$TMP.outbounds" 2>/dev/null; then
            mv -f "$TMP.outbounds" "$TMP"
        else
            rm -f "$TMP.outbounds" "$TMP"
            echo "全局出站（route.final）写入失败。"
            return 1
        fi
    fi

    # sing-box 1.14 起 remote rule-set 的 download_detour 已弃用（1.16 移除），
    # 隐式默认 HTTP client 同样弃用。统一迁移为显式 http_clients +
    # route.default_http_client；direct 下载用无 detour 的 client，避免
    # “detour to an empty direct outbound” 被新内核拒绝。
    if jq -e '.route.rule_set[]? | select(.type == "remote")' "$TMP" >/dev/null 2>&1; then
        if jq '
            def client_tag($d):
                if $d == "direct" then "direct-download"
                else "download-via-" + $d end;
            .route.rule_set = ((.route.rule_set // []) | map(
                if .type == "remote" and (.download_detour // "") != "" then
                    .http_client = (.http_client // client_tag(.download_detour))
                    | del(.download_detour)
                elif .type == "remote" and (.http_client // "") == "" then
                    .http_client = "direct-download"
                else . end))
            | .http_clients = (((.http_clients // []) + [{tag: "direct-download"}]
                + ([.route.rule_set[]? | .http_client // empty
                    | select(type == "string" and startswith("download-via-"))]
                   | unique | map({tag: ., detour: .[13:]})))
                | unique_by(.tag))
            | .route.default_http_client = (.route.default_http_client // "direct-download")
        ' "$TMP" > "$TMP.http-client" 2>/dev/null; then
            mv -f "$TMP.http-client" "$TMP"
        else
            rm -f "$TMP.http-client" "$TMP"
            echo "rule-set http_client 迁移失败。"
            return 1
        fi
    fi

    if [ -f "$BASE/dns.json" ]; then
        _DNS_FINAL="$(jq -r '.dns.final // .dns.servers[0].tag // empty' "$BASE/dns.json" 2>/dev/null)"
        if [ -n "$_DNS_FINAL" ]; then
            if jq --arg resolver "$_DNS_FINAL" --slurpfile dns "$BASE/dns.json" \
                '.route = ((.route // {}) | .default_domain_resolver = (if (.default_domain_resolver as $r | $r != null and ([$dns[0].dns.servers[]?.tag] | index($r)) != null) then .default_domain_resolver else $resolver end))' \
                "$TMP" > "$TMP.resolver" 2>/dev/null; then
                mv -f "$TMP.resolver" "$TMP"
            else
                rm -f "$TMP.resolver" "$TMP"
                echo "DNS 路由配置合并失败。"
                return 1
            fi
        fi
    fi

    # 小内存机器上，check 会再起一个约 34MB 的 Go 进程；先停掉正在运行的 sing-box
    # 并在完成后由调用方 start_service 拉起，避免两个进程同时占用内存。
    # 维护锁先写入，即使服务当前已停止，也能挡住 cron watchdog 在校验期间拉起它。
    _SV_STOPPED=0
    if ! printf '%s\n' "$$" > "$BASE/.maintenance" 2>/dev/null; then
        rm -f "$TMP"
        echo "创建维护锁失败，已取消本次配置更新。"
        return 1
    fi
    if singbox_running; then
        if ! singbox_stop_for_check; then
            rm -f "$BASE/.maintenance" "$TMP"
            start_service >/dev/null 2>&1 || true
            echo "sing-box 未能正常停止，已保留原配置。"
            return 1
        fi
        _SV_STOPPED=1
    fi

    if command -v timeout >/dev/null 2>&1; then
        timeout 60 "$BIN" check -c "$TMP"
        _CHK_RC=$?
    else
        "$BIN" check -c "$TMP"
        _CHK_RC=$?
    fi
    if [ "$_CHK_RC" != "0" ]; then
        rm -f "$TMP"
        if [ "$_SV_STOPPED" = "1" ]; then
            start_service >/dev/null 2>&1 || true
        else
            rm -f "$BASE/.maintenance"
        fi
        echo "配置校验失败，已保留原配置。"
        return 1
    fi

    _CFG_BAK=""
    if [ -f "$CONFIG" ]; then
        _CFG_BAK="$BASE/.config.json.bak.$$"
        cp -p "$CONFIG" "$_CFG_BAK" 2>/dev/null || _CFG_BAK=""
    fi
    if ! mv "$TMP" "$CONFIG"; then
        rm -f "$TMP" "$_CFG_BAK"
        if [ "${_SV_STOPPED:-0}" = "1" ]; then start_service >/dev/null 2>&1 || true; else rm -f "$BASE/.maintenance"; fi
        echo "配置写入失败，已保留原配置。" >&2
        return 1
    fi
    if ! chmod 600 "$CONFIG"; then
        echo "配置权限设置失败，正在恢复原配置。" >&2
        if [ -n "$_CFG_BAK" ] && [ -f "$_CFG_BAK" ]; then
            cp -p "$_CFG_BAK" "$CONFIG" 2>/dev/null && rm -f "$_CFG_BAK" || echo "[!] 原配置恢复失败，备份保留在 $_CFG_BAK" >&2
        fi
        if [ "${_SV_STOPPED:-0}" = "1" ]; then start_service >/dev/null 2>&1 || true; else rm -f "$BASE/.maintenance"; fi
        return 1
    fi
    # 校验通过、配置落地后才重置 route-final（.50：失败不改状态）
    reset_route_final_if_stale "$_FINAL"

    if [ -x "$BASE/generate-links.sh" ]; then
        if ! "$BASE/generate-links.sh" >/dev/null; then
            echo "[!] 链接/订阅生成失败，正在恢复原配置。" >&2
            if [ -n "${_CFG_BAK:-}" ] && [ -f "$_CFG_BAK" ]; then
                if cp -p "$_CFG_BAK" "$CONFIG" 2>/dev/null; then
                    rm -f "$_CFG_BAK"
                else
                    echo "[!] 原配置恢复失败，备份保留在 $_CFG_BAK" >&2
                fi
            fi
            if [ "${_SV_STOPPED:-0}" = "1" ]; then
                start_service >/dev/null 2>&1 || true
            else
                rm -f "$BASE/.maintenance"
            fi
            return 1
        fi
    fi
    [ -n "${_CFG_BAK:-}" ] && rm -f "$_CFG_BAK"
    return 0
}

rebuild_lock_acquire() {
    _RBL_DIR="$BASE/.rebuild.lock"
    _RBL_TRIES=0
    _RBL_MY_START="$(awk '{print $22}' "/proc/$$/stat" 2>/dev/null || true)"
    while ! mkdir "$_RBL_DIR" 2>/dev/null; do
        _RBL_PID="$(cat "$_RBL_DIR/pid" 2>/dev/null | tr -d ' \r\n')"
        _RBL_SAVED="$(sed -n '1p' "$_RBL_DIR/start" 2>/dev/null | tr -d ' \r\n')"
        case "$_RBL_PID" in
            ''|*[!0-9]*)
                _RBL_TRIES=$((_RBL_TRIES + 1))
                if [ "$_RBL_TRIES" -ge 3 ]; then
                    _STALE_L="$_RBL_DIR.stale.$$"
                    if mv "$_RBL_DIR" "$_STALE_L" 2>/dev/null; then
                        if [ "$(cat "$_STALE_L/pid" 2>/dev/null | tr -d ' \r\n')" = "$_RBL_PID" ]; then
                            rm -rf "$_STALE_L"
                        else
                            mv "$_STALE_L" "$_RBL_DIR" 2>/dev/null || true
                            sleep 1
                        fi
                    fi
                    continue
                fi
                ;;
            *)
                if [ -n "$_RBL_SAVED" ]; then
                    _RBL_NOW="$(awk '{print $22}' "/proc/$_RBL_PID/stat" 2>/dev/null || true)"
                    if [ -z "$_RBL_NOW" ] || [ "$_RBL_NOW" != "$_RBL_SAVED" ]; then
                        _STALE_L="$_RBL_DIR.stale.$$"
                        if mv "$_RBL_DIR" "$_STALE_L" 2>/dev/null; then
                            if [ "$(cat "$_STALE_L/pid" 2>/dev/null | tr -d ' \r\n')" = "$_RBL_PID" ]; then
                                rm -rf "$_STALE_L"
                            else
                                mv "$_STALE_L" "$_RBL_DIR" 2>/dev/null || true
                                sleep 1
                            fi
                        fi
                        continue
                    fi
                elif ! kill -0 "$_RBL_PID" 2>/dev/null; then
                    _STALE_L="$_RBL_DIR.stale.$$"
                    if mv "$_RBL_DIR" "$_STALE_L" 2>/dev/null; then
                        if [ "$(cat "$_STALE_L/pid" 2>/dev/null | tr -d ' \r\n')" = "$_RBL_PID" ]; then
                            rm -rf "$_STALE_L"
                        else
                            mv "$_STALE_L" "$_RBL_DIR" 2>/dev/null || true
                            sleep 1
                        fi
                    fi
                    continue
                fi
                _RBL_TRIES=$((_RBL_TRIES + 1))
                ;;
        esac
        if [ "$_RBL_TRIES" -ge 30 ]; then
            echo "[!] 等待配置重建锁超时，本次保留旧配置。" >&2
            return 1
        fi
        sleep 1
    done
    printf '%s\n' "$$" > "$_RBL_DIR/pid" 2>/dev/null || true
    [ -n "$_RBL_MY_START" ] && printf '%s\n' "$_RBL_MY_START" > "$_RBL_DIR/start" 2>/dev/null || true
    return 0
}
rebuild_lock_release() {
    _RBL_REL_PID="$(cat "$BASE/.rebuild.lock/pid" 2>/dev/null | tr -d ' \r\n')"
    _RBL_REL_START="$(cat "$BASE/.rebuild.lock/start" 2>/dev/null | tr -d ' \r\n')"
    _RBL_MY_START="$(awk '{print $22}' "/proc/$$/stat" 2>/dev/null || true)"
    [ "$_RBL_REL_PID" = "$$" ] || return 0
    if [ -z "$_RBL_REL_START" ] || [ -z "$_RBL_MY_START" ] || [ "$_RBL_REL_START" = "$_RBL_MY_START" ]; then
        rm -rf "$BASE/.rebuild.lock"
    fi
}
rebuild_config() {
    rebuild_lock_acquire || return 1
    _rebuild_config_locked
    _RBRC=$?
    rebuild_lock_release
    return "$_RBRC"
}

# ==========================================================
# Local IP subscription
# ==========================================================

install_subscription_support() {

    mkdir -p "$SUB_DIR"

    _SUB_GEN_TMP="$BASE/generate-subscription.sh.tmp.$$"
    rm -f "$_SUB_GEN_TMP"
    cat > "$_SUB_GEN_TMP" <<'SUBEOF'
#!/bin/sh

BASE="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
LINK_DIR="$BASE/links"
SUB_DIR="$BASE/subscription"
TOKEN_FILE="$BASE/sub-token"
SERVER_IP_FILE="$BASE/server-ip"

# 证书来源（与主脚本/链接生成器共用 cert-source.conf / cert-name）
CERT_DIR="$BASE/cert"
CERT_DEFAULT_SNI="www.analog.com"
CERT_SNI="$CERT_DEFAULT_SNI"
CERT_CRT=""
CERT_KEY=""
CERT_INSECURE="1"
CERT_SRC_CONF="$BASE/cert-source.conf"
CERT_NAME_FILE="$BASE/cert-name"

cert_file_base() {
    printf '%s' "$1" | tr ':' '_'
}

cert_apply_name() {
    _BASE_NAME="$(cert_file_base "$CERT_SNI")"
    CERT_CRT="$CERT_DIR/$_BASE_NAME.crt"
    CERT_KEY="$CERT_DIR/$_BASE_NAME.key"
}

if [ -s "$CERT_NAME_FILE" ]; then
    _N="$(sed -n '1p' "$CERT_NAME_FILE" | sed 's/^[[:space:]]*//; s/[[:space:]]*$//')"
    [ -n "$_N" ] && CERT_SNI="$_N"
fi
cert_apply_name
[ -f "$CERT_SRC_CONF" ] && . "$CERT_SRC_CONF"
if [ ! -s "$CERT_CRT" ] || [ ! -s "$CERT_KEY" ]; then
    # 外部证书缺失保留原 SNI 回退自签（.92），不漂移到默认域名
    echo "[!] 外部证书文件缺失，已回退脚本自签并保留原 SNI $CERT_SNI。" >&2
    CERT_INSECURE="1"
    cert_apply_name
elif [ -f "$CERT_SRC_CONF" ] && command -v openssl >/dev/null 2>&1; then
    # 按当前证书重算 insecure（.92），不只信 conf 旧值
    _CI_ISS="$(openssl x509 -in "$CERT_CRT" -noout -issuer 2>/dev/null | sed 's/^issuer=//')"
    _CI_SUB="$(openssl x509 -in "$CERT_CRT" -noout -subject 2>/dev/null | sed 's/^subject=//')"
    _CI_CA=""
    for _CI_F in /etc/ssl/certs/ca-certificates.crt /etc/ssl/cert.pem /etc/pki/tls/certs/ca-bundle.crt; do
        [ -s "$_CI_F" ] && { _CI_CA="$_CI_F"; break; }
    done
    if [ -n "$_CI_ISS" ] && [ "$_CI_ISS" = "$_CI_SUB" ]; then
        CERT_INSECURE="1"
    elif [ -n "$_CI_CA" ] && openssl verify -CAfile "$_CI_CA" -untrusted "$CERT_CRT" "$CERT_CRT" >/dev/null 2>&1; then
        CERT_INSECURE="0"
    elif [ -n "$_CI_CA" ]; then
        CERT_INSECURE="1"
    fi
fi
if [ "$CERT_INSECURE" = "0" ]; then INS=false; else INS=true; fi
# Clash/Mihomo 自签节点同时写证书 pin；真证书续期后指纹会变，不写。
CERT_PIN=""
if [ "$CERT_INSECURE" = "1" ] && command -v openssl >/dev/null 2>&1 && [ -s "$CERT_CRT" ]; then
    CERT_PIN="$(openssl x509 -in "$CERT_CRT" -noout -fingerprint -sha256 2>/dev/null |
        awk -F= 'NR==1 { gsub(":", "", $2); print tolower($2) }')"
fi
https_cert_ok() {
    [ "${CERT_INSECURE:-1}" = "0" ] || return 1
    case "${CERT_SNI:-}" in ''|\*.*) return 1 ;; esac
    [ -s "$CERT_CRT" ] && [ -s "$CERT_KEY" ] || return 1
    command -v openssl >/dev/null 2>&1 || return 1
    _HCO_ISS="$(openssl x509 -in "$CERT_CRT" -noout -issuer 2>/dev/null | sed 's/^issuer=//')"
    _HCO_SUB="$(openssl x509 -in "$CERT_CRT" -noout -subject 2>/dev/null | sed 's/^subject=//')"
    [ -n "$_HCO_ISS" ] && [ -n "$_HCO_SUB" ] && [ "$_HCO_ISS" != "$_HCO_SUB" ] || return 1
    openssl x509 -in "$CERT_CRT" -noout -checkend 0 >/dev/null 2>&1 || return 1
    _HCO_CPUB="$(openssl x509 -in "$CERT_CRT" -noout -pubkey 2>/dev/null | openssl dgst -sha256 2>/dev/null | sed 's/.*= //')"
    _HCO_KPUB="$(openssl pkey -in "$CERT_KEY" -pubout 2>/dev/null | openssl dgst -sha256 2>/dev/null | sed 's/.*= //')"
    [ -n "$_HCO_CPUB" ] && [ "$_HCO_CPUB" = "$_HCO_KPUB" ] || return 1
    _HCO_CA=""
    for _HCO_F in "${SSL_CERT_FILE:-}" /etc/ssl/certs/ca-certificates.crt /etc/ssl/cert.pem /etc/pki/tls/certs/ca-bundle.crt; do
        [ -n "$_HCO_F" ] && [ -s "$_HCO_F" ] && { _HCO_CA="$_HCO_F"; break; }
    done
    [ -n "$_HCO_CA" ] || return 1
    _HCO_BLOCKS="$(grep -c 'BEGIN CERTIFICATE' "$CERT_CRT" 2>/dev/null)"
    case "$_HCO_BLOCKS" in ''|*[!0-9]*) _HCO_BLOCKS=1 ;; esac
    if [ "$_HCO_BLOCKS" -ge 2 ] && ! openssl s_server -help 2>&1 | grep -q -- '-cert_chain'; then
        return 1
    fi
    case "$CERT_SNI" in
        *:*) _HCO_KIND="ip" ;;
        *[!0-9.]*) _HCO_KIND="host" ;;
        *) _HCO_KIND="ip" ;;
    esac
    if [ "$_HCO_KIND" = "host" ]; then
        if [ "$_HCO_BLOCKS" -ge 2 ]; then
            openssl verify -CAfile "$_HCO_CA" -purpose sslserver -verify_hostname "$CERT_SNI" -untrusted "$CERT_CRT" "$CERT_CRT" >/dev/null 2>&1 || return 1
        else
            openssl verify -CAfile "$_HCO_CA" -purpose sslserver -verify_hostname "$CERT_SNI" "$CERT_CRT" >/dev/null 2>&1 || return 1
        fi
    else
        if [ "$_HCO_BLOCKS" -ge 2 ]; then
            openssl verify -CAfile "$_HCO_CA" -purpose sslserver -verify_ip "$CERT_SNI" -untrusted "$CERT_CRT" "$CERT_CRT" >/dev/null 2>&1 || return 1
        else
            openssl verify -CAfile "$_HCO_CA" -purpose sslserver -verify_ip "$CERT_SNI" "$CERT_CRT" >/dev/null 2>&1 || return 1
        fi
    fi
    return 0
}

# 只有通过完整链、serverAuth 和主机名校验的真证书才切 HTTPS；
# 自签证书客户端无法直接验证，继续使用 HTTP。
SUB_SCHEME="http"
SUB_HOST=""
if [ -f "$BASE/sub-https" ] && https_cert_ok; then
    case "$CERT_SNI" in
        *:* ) SUB_HOST="[$CERT_SNI]"; SUB_SCHEME="https" ;;
        * ) SUB_HOST="$CERT_SNI"; SUB_SCHEME="https" ;;
    esac
fi

# 订阅文件含节点凭据：新建文件默认 600（index.html/目录在下面显式放宽）
umask 077

# fail-closed（.49）：必填参数缺失或为 null 时跳过该节点并告警，
# 不把空值/null 拼进 Clash 节点或 v2ray 订阅；其他节点正常生成。
gen_missing() {
    case "${1:-}" in ''|null) return 0 ;; *) return 1 ;; esac
}
gen_skip() {
    echo "[!] 跳过节点 ${TAG:-?}（${REMARK:-?}）：$1 缺失或为 null，未生成 Clash 节点/订阅链接。" >&2
}
gen_warn_default() {
    echo "[!] 节点 ${TAG:-?}（${REMARK:-?}）：$1 缺失，已用默认值 $2（与服务端实际参数不一致时节点不可用）。" >&2
}
# YAML 双引号标量转义：防特殊字符密码/参数损坏整份订阅
ye() {
    printf '%s' "$1" | tr -d '\000-\037\177' | sed 's/\\/\\\\/g; s/"/\\"/g'
}
# 并发锁（.50）：与 generate-links 共用同一把锁，防面板 rebuild 与
# 多个入口同时刷新时互相删文件生成空订阅。links 调用本脚本时
# 生成器锁写 pid/start/token；同步子进程凭 token 跳过重复加锁。
GLOBAL_LOCK="$BASE/.global-operation.lock"
GLOBAL_LOCK_HELD=0
# 全局操作锁（.78 统一实现）：主脚本/面板/两生成器共用同一份文本。
# 持有者写 pid+start+token 并 export 令牌，同步子进程凭令牌复用；
# 后台守护拉起时清除令牌，不借血缘绕锁。stale 回收走 mv 核验，
# 回收后重新 mkdir 并补写 token/export。等待上限 SB_GLOBAL_LOCK_WAIT
# 秒（面板设 0 立即拒绝，其余默认 30）。
global_lock_release() {
    [ "$GLOBAL_LOCK_HELD" = "1" ] || return 0
    _GLR_PID="$(cat "$GLOBAL_LOCK/pid" 2>/dev/null | tr -d ' 
')"
    _GLR_START="$(cat "$GLOBAL_LOCK/start" 2>/dev/null | tr -d ' 
')"
    _GLR_MY="$(awk '{print $22}' "/proc/$$/stat" 2>/dev/null || true)"
    GLOBAL_LOCK_HELD=0
    if [ "$_GLR_PID" = "$$" ] && { [ -z "$_GLR_START" ] || [ "$_GLR_START" = "$_GLR_MY" ]; }; then
        rm -rf "$GLOBAL_LOCK" 2>/dev/null || true
        unset SB_GLOBAL_LOCK_TOKEN
    fi
}
global_lock_acquire() {
    _GL_MY_START="$(awk '{print $22}' "/proc/$$/stat" 2>/dev/null || true)"
    _GL_WAIT_MAX="${SB_GLOBAL_LOCK_WAIT:-30}"
    case "$_GL_WAIT_MAX" in ''|*[!0-9]*) _GL_WAIT_MAX=30 ;; esac
    _GL_WAITED=0
    _GL_EMPTY=0
    _GL_LOOP=0
    while :; do
        _GL_LOOP=$((_GL_LOOP + 1))
        [ "$_GL_LOOP" -gt 180 ] && return 1
        if mkdir "$GLOBAL_LOCK" 2>/dev/null; then
            _GL_TOKEN="$$:$_GL_MY_START"
            if ! printf '%s
' "$$" > "$GLOBAL_LOCK/pid" 2>/dev/null ||
               ! printf '%s
' "$_GL_MY_START" > "$GLOBAL_LOCK/start" 2>/dev/null ||
               ! printf '%s
' "$_GL_TOKEN" > "$GLOBAL_LOCK/token" 2>/dev/null; then
                rm -rf "$GLOBAL_LOCK" 2>/dev/null || true
                return 1
            fi
            SB_GLOBAL_LOCK_TOKEN="$_GL_TOKEN"; export SB_GLOBAL_LOCK_TOKEN
            GLOBAL_LOCK_HELD=1
            trap 'global_lock_release' EXIT
            trap 'exit 130' INT
            trap 'exit 143' TERM
            return 0
        fi
        _GL_PID="$(cat "$GLOBAL_LOCK/pid" 2>/dev/null | tr -d ' 
')"
        _GL_START="$(cat "$GLOBAL_LOCK/start" 2>/dev/null | tr -d ' 
')"
        _GL_TFILE="$(cat "$GLOBAL_LOCK/token" 2>/dev/null | tr -d ' 
')"
        if [ "$_GL_PID" = "$$" ] && [ -n "$_GL_MY_START" ] && [ "$_GL_START" = "$_GL_MY_START" ]; then
            SB_GLOBAL_LOCK_TOKEN="$$:$_GL_MY_START"; export SB_GLOBAL_LOCK_TOKEN
            GLOBAL_LOCK_HELD=1
            trap 'global_lock_release' EXIT
            trap 'exit 130' INT
            trap 'exit 143' TERM
            return 0
        fi
        if [ -n "${SB_GLOBAL_LOCK_TOKEN:-}" ] && [ -n "$_GL_TFILE" ] && [ "$_GL_TFILE" = "$SB_GLOBAL_LOCK_TOKEN" ]; then
            return 0
        fi
        case "$_GL_PID" in ''|*[!0-9]*) _GL_PID="" ;; esac
        if [ -n "$_GL_PID" ] && [ -n "$_GL_START" ] && [ -r "/proc/$_GL_PID/stat" ]; then
            _GL_CUR="$(awk '{print $22}' "/proc/$_GL_PID/stat" 2>/dev/null || true)"
            if [ -n "$_GL_CUR" ] && [ "$_GL_CUR" = "$_GL_START" ]; then
                _GL_EMPTY=0
                if [ "$_GL_WAITED" -ge "$_GL_WAIT_MAX" ]; then
                    echo "[!] 全局操作锁正被使用（PID $_GL_PID），请稍后重试。" >&2
                    return 1
                fi
                sleep 1
                _GL_WAITED=$((_GL_WAITED + 1))
                continue
            fi
        fi
        if [ -n "$_GL_PID" ] && [ -z "$_GL_START" ] && [ -r "/proc/$_GL_PID/stat" ]; then
            # pid 已写 start 未写且进程活着（.92）：是刚抢到锁的
            # 持有者，不能当 stale 回收活锁，等待即可。
            if [ "$_GL_WAITED" -ge "$_GL_WAIT_MAX" ]; then
                echo "[!] 全局操作锁正被使用（PID $_GL_PID），请稍后重试。" >&2
                return 1
            fi
            sleep 1
            _GL_WAITED=$((_GL_WAITED + 1))
            continue
        fi
        if [ -z "$_GL_PID" ] || [ -z "$_GL_START" ]; then
            _GL_EMPTY=$((_GL_EMPTY + 1))
            if [ "$_GL_EMPTY" -le 5 ]; then
                sleep 1
                continue
            fi
        fi
        _GL_PID2="$(cat "$GLOBAL_LOCK/pid" 2>/dev/null | tr -d ' 
')"
        _GL_START2="$(cat "$GLOBAL_LOCK/start" 2>/dev/null | tr -d ' 
')"
        if [ "$_GL_PID2" != "$_GL_PID" ] || [ "$_GL_START2" != "$_GL_START" ]; then
            sleep 1
            continue
        fi
        _GL_STALE="$GLOBAL_LOCK.stale.$$"
        rm -rf "$_GL_STALE" 2>/dev/null || true
        if mv "$GLOBAL_LOCK" "$_GL_STALE" 2>/dev/null; then
            _GL_MP="$(cat "$_GL_STALE/pid" 2>/dev/null | tr -d ' 
')"
            _GL_MS="$(cat "$_GL_STALE/start" 2>/dev/null | tr -d ' 
')"
            if [ "$_GL_MP" = "$_GL_PID" ] && [ "$_GL_MS" = "$_GL_START" ]; then
                rm -rf "$_GL_STALE" 2>/dev/null || true
                _GL_EMPTY=0
            else
                mv "$_GL_STALE" "$GLOBAL_LOCK" 2>/dev/null || true
                sleep 1
            fi
        else
            sleep 1
        fi
    done
}
GEN_LOCK_DIR="$BASE/.generate.lock"
GEN_LOCK_HELD=0
gen_lock_release() {
    if [ "$GEN_LOCK_HELD" = "1" ]; then
        GEN_LOCK_HELD=0
        _GL_RPID="$(cat "$GEN_LOCK_DIR/pid" 2>/dev/null | tr -d ' \r\n')"
        _GL_RTOK="$(cat "$GEN_LOCK_DIR/token" 2>/dev/null | tr -d ' \r\n')"
        if [ "$_GL_RPID" = "$$" ] && [ "$_GL_RTOK" = "${SB_GEN_LOCK_TOKEN:-}" ]; then
            rm -rf "$GEN_LOCK_DIR"
        fi
        unset SB_GEN_LOCK_TOKEN
    fi
    global_lock_release
}
gen_lock_acquire() {
    _GL_MY_START="$(awk '{print $22}' "/proc/$$/stat" 2>/dev/null || true)"
    if [ -n "${SB_GEN_LOCK_TOKEN:-}" ] && [ -f "$GEN_LOCK_DIR/token" ]; then
        _GL_TFILE="$(cat "$GEN_LOCK_DIR/token" 2>/dev/null | tr -d ' \r\n')"
        if [ "$_GL_TFILE" = "$SB_GEN_LOCK_TOKEN" ]; then
            _GL_TP="${_GL_TFILE%%:*}"
            _GL_TS="${_GL_TFILE#*:}"
            case "$_GL_TP" in
                ''|*[!0-9]*) ;;
                *)
                    if [ -r "/proc/$_GL_TP/stat" ]; then
                        _GL_TC="$(awk '{print $22}' "/proc/$_GL_TP/stat" 2>/dev/null || true)"
                        [ -n "$_GL_TC" ] && [ "$_GL_TC" = "$_GL_TS" ] && return 0
                    fi
                    ;;
            esac
        fi
    fi
    _GL_WAIT=0
    while ! mkdir "$GEN_LOCK_DIR" 2>/dev/null; do
        _GL_PID="$(cat "$GEN_LOCK_DIR/pid" 2>/dev/null | tr -d ' \r\n')"
        case "$_GL_PID" in
            ''|*[!0-9]*) ;;
            *)
                if [ -r "/proc/$_GL_PID/cmdline" ] &&
                   tr '\0' ' ' < "/proc/$_GL_PID/cmdline" 2>/dev/null | grep -Fq "generate-"; then
                    _GL_WAIT=$((_GL_WAIT + 1))
                    if [ "$_GL_WAIT" -gt 30 ]; then
                        echo "[!] 等待生成锁超时（pid $_GL_PID），本次生成放弃，保留旧订阅。" >&2
                        return 1
                    fi
                    sleep 1
                    continue
                fi
                ;;
        esac
        _GL_WAIT=$((_GL_WAIT + 1))
        if [ "$_GL_WAIT" -gt 5 ]; then
            # 清理前复核 pid 未变，避免删掉刚被新持有者重建的锁。
            _GL_NOW="$(cat "$GEN_LOCK_DIR/pid" 2>/dev/null | tr -d ' \r\n')"
            if { [ -n "$_GL_PID" ] && [ "$_GL_NOW" = "$_GL_PID" ]; } ||
               { [ -z "$_GL_PID" ] && [ -z "$_GL_NOW" ]; }; then
                _STALE_L="$GEN_LOCK_DIR.stale.$$"
                if mv "$GEN_LOCK_DIR" "$_STALE_L" 2>/dev/null; then
                    if [ "$(cat "$_STALE_L/pid" 2>/dev/null | tr -d ' \r\n')" = "$_GL_PID" ]; then
                        rm -rf "$_STALE_L"
                    else
                        mv "$_STALE_L" "$GEN_LOCK_DIR" 2>/dev/null || true
                        sleep 1
                    fi
                fi
            fi
            _GL_WAIT=0
        else
            sleep 1
        fi
    done
    _GL_TOKEN="$$:$_GL_MY_START"
    if ! printf '%s\n' "$$" > "$GEN_LOCK_DIR/pid" 2>/dev/null ||
       ! printf '%s\n' "$_GL_MY_START" > "$GEN_LOCK_DIR/start" 2>/dev/null ||
       ! printf '%s\n' "$_GL_TOKEN" > "$GEN_LOCK_DIR/token" 2>/dev/null; then
        rm -rf "$GEN_LOCK_DIR" 2>/dev/null || true
        return 1
    fi
    SB_GEN_LOCK_TOKEN="$_GL_TOKEN"; export SB_GEN_LOCK_TOKEN
    GEN_LOCK_HELD=1
    trap 'gen_lock_release' EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM
    return 0
}
global_lock_acquire || exit 1
gen_lock_acquire || exit 1
# 分享链接文件若是旧生成器留下的空/null 参数版本，不再转发进订阅
append_link() {
    [ -f "$LINK_DIR/$TAG.txt" ] || return 0
    if [ ! -s "$LINK_DIR/$TAG.txt" ] ||
       grep -Eq '(pbk|sid|sni|encryption)=(&|#|$)|=null(&|#|$)|://null@|://@' \
           "$LINK_DIR/$TAG.txt" 2>/dev/null; then
        echo "[!] 跳过节点 $TAG 的分享链接：链接文件为空或含空/null 参数（请重新生成链接）。" >&2
        return 0
    fi
    cat "$LINK_DIR/$TAG.txt" >> "$LINK_TMP"
}

ipv6_valid() {
    _IP6="${1:-}"
    case "$_IP6" in ''|*[!0-9A-Fa-f:.]*) return 1 ;; esac
    _IP6="$(printf '%s' "$_IP6" | tr 'A-F' 'a-f')"
    printf '%s
' "$_IP6" | awk -F: '
    {
        if (index($0, ":::") > 0) exit 1
        if (index($0, ".") > 0) exit 1
        n = split($0, parts, "::")
        if (n > 2) exit 1
        total = 0
        if (n == 2) {
            if (parts[1] != "") {
                m = split(parts[1], a, ":")
                for (i = 1; i <= m; i++) if (length(a[i]) < 1 || length(a[i]) > 4) exit 1
                total += m
            }
            if (parts[2] != "") {
                m = split(parts[2], b, ":")
                for (i = 1; i <= m; i++) if (length(b[i]) < 1 || length(b[i]) > 4) exit 1
                total += m
            }
            if (total >= 8) exit 1
        } else {
            m = split($0, a, ":")
            if (m != 8) exit 1
            for (i = 1; i <= m; i++) if (length(a[i]) < 1 || length(a[i]) > 4) exit 1
        }
        exit 0
    }'
}
ip_valid() {
    _IP_ORIG="${1:-}"
    case "$_IP_ORIG" in
        ''|*[!0-9A-Fa-f:.]*) return 1 ;;
    esac
    _OLD_IFS="$IFS"; IFS=.; set -- $_IP_ORIG; IFS="$_OLD_IFS"
    if [ "$#" -eq 1 ]; then
        _IP_L="$(printf '%s' "$1" | tr 'A-F' 'a-f')"
        case "$_IP_L" in
            ::|::1|fc*|fd*|fe8*|fe9*|fea*|feb*|ff*|2001:db8:*) return 1 ;;
            *:*) ipv6_valid "$_IP_L"; return $? ;;
            *) return 1 ;;
        esac
    fi
    [ "$#" -eq 4 ] || return 1
    for _O in "$@"; do
        [ -n "$_O" ] || return 1
        [ "$_O" -le 255 ] 2>/dev/null || return 1
    done
    printf '%s\n' "$_IP_ORIG" | awk -F. '{
        if ($1==0 || $1==10 || $1==127 || $1>=224) exit 1
        if ($1==100 && $2>=64 && $2<=127) exit 1
        if ($1==169 && $2==254) exit 1
        if ($1==172 && $2>=16 && $2<=31) exit 1
        if ($1==192 && $2==168) exit 1
        if ($1==192 && $2==0 && ($3==0 || $3==2)) exit 1
        if ($1==198 && ($2==18 || $2==19)) exit 1
        if ($1==198 && $2==51 && $3==100) exit 1
        if ($1==203 && $2==0 && $3==113) exit 1
        exit 0
    }' || return 1
    return 0
}
detect_public_ip() {
    for _U in https://api.ipify.org https://ipv4.icanhazip.com https://ipinfo.io/ip; do
        _A="$(curl -4 -fsSL --max-time 4 "$_U" 2>/dev/null | tr -d ' \r\n' || true)"
        ip_valid "$_A" && { printf '%s' "$_A"; return 0; }
    done
    for _U in https://api.ipify.org https://ipv6.icanhazip.com; do
        _A="$(curl -6 -fsSL --max-time 4 "$_U" 2>/dev/null | tr -d ' \r\n' || true)"
        ip_valid "$_A" && { printf '%s' "$_A"; return 0; }
    done
    return 1
}
IP="${SERVER_IP:-}"
if [ -n "$IP" ] && ! ip_valid "$IP"; then IP=""; fi
if [ -z "$IP" ] || [ "$IP" = "YOUR_SERVER_IP" ]; then
    if [ -s "$SERVER_IP_FILE" ]; then
        IP="$(sed -n '1p' "$SERVER_IP_FILE" 2>/dev/null | tr -d ' \r\n')"
        ip_valid "$IP" || IP=""
    fi
fi
if [ -z "$IP" ] || [ "$IP" = "YOUR_SERVER_IP" ]; then
    IP="$(detect_public_ip || true)"
    [ -n "$IP" ] || IP="YOUR_SERVER_IP"
    if [ "$IP" != "YOUR_SERVER_IP" ]; then
        printf '%s\n' "$IP" > "$SERVER_IP_FILE"
        chmod 644 "$SERVER_IP_FILE" 2>/dev/null || true
    fi
fi
if [ -z "$IP" ] || [ "$IP" = "YOUR_SERVER_IP" ]; then
    echo "[!] 无法确定服务器公网地址，保留旧订阅。" >&2
    exit 1
fi
case "$IP" in
    *:*) HOST="[$IP]" ;;
    *) HOST="$IP" ;;
esac
[ -n "$SUB_HOST" ] || SUB_HOST="$HOST"


MIN_PORT=""
FOUND=0
ALL_PORTS=""
for F in "$BASE/inbounds"/*.json; do
    [ -s "$F" ] || continue
    # 存量守卫：.89 前的 Argo 入站即使清理失败也不参与订阅端口计算
    case "$F" in "$BASE/inbounds/vless-argo.json"|"$BASE/inbounds/vmess-argo.json") continue ;; esac
    FOUND=1
    P="$(jq -r '.listen_port' "$F" 2>/dev/null)"
    case "$P" in
        ''|*[!0-9]*)
            # 任一入站端口损坏就中止（.92）：跳过它推导出的订阅端口
            # 可能与该节点实际端口顶撞，发布后订阅/节点必挂一个。
            echo "[!] 入站 $F 端口不合法（${P:-空}），订阅生成中止，保留旧订阅。" >&2
            exit 1
            ;;
    esac
    ALL_PORTS="$ALL_PORTS $P"
    if [ -z "$MIN_PORT" ] || [ "$P" -lt "$MIN_PORT" ]; then
        MIN_PORT="$P"
    fi
done

if [ "$FOUND" != "1" ] || [ -z "$MIN_PORT" ]; then
    echo "[!] 没有可用入站，订阅生成失败，保留旧订阅。" >&2
    exit 1
fi

SUB_PORT=$((MIN_PORT - 1))
case " $ALL_PORTS " in
    *" $SUB_PORT "*)
        echo "[!] 推导的订阅端口 $SUB_PORT 与节点端口冲突，保留旧订阅。" >&2
        exit 1
        ;;
esac
if [ "$SUB_PORT" -lt 1 ]; then
    echo "[!] 订阅端口计算结果不合法（$SUB_PORT），保留旧订阅。" >&2
    exit 1
fi

TOKEN=""
if [ -s "$TOKEN_FILE" ]; then
    # 存量 token 不强制轮换（避免订阅地址无故失效）；仅新生成时加长
    TOKEN="$(sed -n '1p' "$TOKEN_FILE" | tr -cd 'a-fA-F0-9')"
    [ "${#TOKEN}" = "32" ] || TOKEN=""
fi
if [ -z "$TOKEN" ]; then
    # 新 token 128bit（32 hex）
    TOKEN="$(od -An -N16 -tx1 /dev/urandom 2>/dev/null | tr -d ' \n')"
    case "$TOKEN" in *[!0-9a-fA-F]*|'') TOKEN="" ;; esac
    [ "${#TOKEN}" = "32" ] || TOKEN=""
    if [ -z "$TOKEN" ]; then
        TOKEN="$(head -c 16 /dev/urandom 2>/dev/null | od -An -tx1 2>/dev/null | tr -d ' \n')"
        case "$TOKEN" in *[!0-9a-fA-F]*|'') TOKEN="" ;; esac
        [ "${#TOKEN}" = "32" ] || TOKEN=""
    fi
    if [ -z "$TOKEN" ]; then
        echo "[!] 无法从 /dev/urandom 生成安全订阅 token，保留旧订阅。" >&2
        exit 1
    fi
    printf '%s\n' "$TOKEN" > "$TOKEN_FILE"
    chmod 600 "$TOKEN_FILE"
fi
chmod 600 "$TOKEN_FILE" 2>/dev/null || true

ENDPOINT_FINAL="$SUB_DIR/$TOKEN"
# 先在 Web 根外生成，至少一个节点成功才替换现行订阅；旧的
# .endpoint.tmp.* 是历史残留，顺手清理，避免被 HTTP 直接枚举。
ENDPOINT="$BASE/.sub-endpoint.tmp.$$"
rm -rf "$ENDPOINT" "$SUB_DIR"/.endpoint.tmp.*
mkdir -p "$ENDPOINT" "$SUB_DIR" || { echo "[!] 无法创建订阅临时目录，保留旧订阅。" >&2; exit 1; }
chmod 711 "$SUB_DIR"
chmod 700 "$ENDPOINT"
# 失败残留清理（.92）：含凭据的临时目录/文件退出时清掉，
# 发布成功后 ENDPOINT 已指向正式目录，靠 _SUB_PUBLISHED 区分。
_SUB_PUBLISHED=0
trap 'if [ "${_SUB_PUBLISHED:-0}" != "1" ]; then rm -rf "$ENDPOINT" 2>/dev/null; rm -f "$LINK_TMP" "$YAML_TMP" "$GROUP_TMP" "$VIDEO_GROUP_TMP" 2>/dev/null; fi; gen_lock_release' EXIT

LINK_TMP="$BASE/.sub-links.$$"
YAML_TMP="$BASE/.sub-clash.$$"
GROUP_TMP="$BASE/.sub-group.$$"
VIDEO_GROUP_TMP="$BASE/.sub-video-group.$$"
SEEN_NAMES=" "
: > "$LINK_TMP"
: > "$GROUP_TMP"
: > "$VIDEO_GROUP_TMP"

cat > "$YAML_TMP" <<'YAMLEOF'
port: 7890
# 默认只监听本机：局域网其他设备不能蹭代理/DNS。需要共享给局域网时，
# 把 allow-lan 改 true 并删掉 bind-address（订阅更新会覆盖本地修改）。
allow-lan: false
bind-address: "127.0.0.1"
mode: rule
log-level: info
unified-delay: true
# 订阅重载/客户端重启后保留选中节点与 fake-ip 映射，避免长缓存 App 打旧地址
profile:
  store-selected: true
  store-fake-ip: true

dns:
  enable: true
  listen: "127.0.0.1:1053"
  ipv6: true
  prefer-h3: false
  respect-rules: true
  use-system-hosts: false
  cache-algorithm: arc
  enhanced-mode: fake-ip
  fake-ip-range: 198.18.0.1/16

  fake-ip-filter:
    - "+.lan"
    - "+.local"
    - "+.msftconnecttest.com"
    - "+.msftncsi.com"
    - "localhost.ptlogin2.qq.com"
    - "localhost.sec.qq.com"
    - "+.in-addr.arpa"
    - "+.ip6.arpa"
    - "time.*.com"
    - "time.*.gov"
    - "pool.ntp.org"
    - "localhost.work.weixin.qq.com"

  default-nameserver:
    - 223.5.5.5
    - 119.29.29.29

  direct-nameserver:
    - "https://223.5.5.5/dns-query"
    - "https://doh.pub/dns-query"

  nameserver-policy:
    "geosite:cn,private":
      - "https://223.5.5.5/dns-query"
      - "https://doh.pub/dns-query"

  nameserver:
    - "https://1.1.1.1/dns-query"
    - "https://8.8.8.8/dns-query"

  proxy-server-nameserver:
    - "https://223.5.5.5/dns-query"
    - "https://doh.pub/dns-query"
proxies:
YAMLEOF

# 故障切换顺序固定为 Reality → XHTTP → Snell → AnyTLS → Hysteria2
INBOUND_FILES=""
for _ORDER_TAG in vless-tcp-reality-enc xhttp snell anytls hysteria2; do
    [ -s "$BASE/inbounds/$_ORDER_TAG.json" ] && INBOUND_FILES="$INBOUND_FILES $BASE/inbounds/$_ORDER_TAG.json"
done
for F in "$BASE/inbounds"/*.json; do
    [ -s "$F" ] || continue
    case "$F" in
        "$BASE/inbounds/vless-tcp-reality-enc.json"|"$BASE/inbounds/xhttp.json"|"$BASE/inbounds/snell.json"|"$BASE/inbounds/anytls.json"|"$BASE/inbounds/hysteria2.json") continue ;;
    esac
    INBOUND_FILES="$INBOUND_FILES $F"
done

GENERATED_TAGS=" "
EXPECTED_TAGS=" "
_EXPECTED_COUNT=0
for F in $INBOUND_FILES; do
    _ET="$(jq -r '.tag // empty' "$F" 2>/dev/null)"
    case "$_ET" in
        vless-argo|vmess-argo) ;;
        '') EXPECTED_TAGS="${EXPECTED_TAGS}__missing_tag__ "; _EXPECTED_COUNT=$((_EXPECTED_COUNT + 1)) ;;
        *) EXPECTED_TAGS="$EXPECTED_TAGS$_ET "; _EXPECTED_COUNT=$((_EXPECTED_COUNT + 1)) ;;
    esac
done
for F in $INBOUND_FILES; do
    [ -s "$F" ] || continue

    TYPE="$(jq -r '.type // empty' "$F" 2>/dev/null)"
    TAG="$(jq -r '.tag // empty' "$F" 2>/dev/null)"
    PORT="$(jq -r '.listen_port // empty' "$F" 2>/dev/null)"

    if gen_missing "$TYPE" || gen_missing "$TAG"; then
        echo "[!] 跳过入站文件 $F：type/tag 缺失或为 null。" >&2
        continue
    fi
    case "$TAG" in
        ''|.*|*[!A-Za-z0-9._-]*)
            echo "[!] 跳过入站文件 $F：tag 含路径或非法字符。" >&2
            continue
            ;;
    esac
    case "$PORT" in
        ''|*[!0-9]*)
            echo "[!] 跳过节点 $TAG：listen_port 缺失或非数字（${PORT:-空}）。" >&2
            continue
            ;;
    esac
    if [ "$PORT" -lt 1 ] || [ "$PORT" -gt 65535 ]; then
        echo "[!] 跳过节点 $TAG：listen_port 超出范围（$PORT）。" >&2
        continue
    fi
    # 存量守卫：.89 已移除 Argo，旧入站即使清理失败也不生成节点
    case "$TAG" in vless-argo|vmess-argo) continue ;; esac

    case "$TAG" in
        xhttp) NAME="XHTTP" ;;
        vless-tcp-reality-enc) NAME="Reality" ;;
        snell) NAME="Snell" ;;
        anytls) NAME="AnyTLS" ;;
        hysteria2) NAME="Hysteria2" ;;
        *) NAME="$TAG" ;;
    esac
    REMARK="$NAME"
    case "$SEEN_NAMES" in
        *" $REMARK "*)
            echo "[!] 跳过重名节点：$REMARK" >&2
            continue
            ;;
    esac

    case "$TYPE" in
        vless)
            # 客户端参数统一读入站 JSON（.49），缺失回退现有默认
            UUID="$(jq -r '.users[0].uuid // empty' "$F" 2>/dev/null)"
            SNI="$(jq -r '.tls.server_name // empty' "$F" 2>/dev/null)"
            PBK="$(sed -n 's/^PUBLIC_KEY=//p' "$BASE/info/$TAG" 2>/dev/null | head -n 1)"
            SID="$(jq -r '(.tls.reality.short_id | if type == "array" then .[0] else . end) // empty' "$F" 2>/dev/null)"
            FLOW="$(jq -r '.users[0].flow // empty' "$F" 2>/dev/null)"
            if gen_missing "$FLOW"; then FLOW="xtls-rprx-vision"; gen_warn_default "flow" "$FLOW"; fi
            VLESS_ENC=""
            if [ -f "$BASE/info/$TAG" ]; then
                VLESS_ENC="$(sed -n 's/^VLESS_ENCRYPTION=//p' "$BASE/info/$TAG" | head -n 1)"
            fi
            # 入站启用 decryption 时 Encryption 为必填，缺失/null 跳过节点；
            # 未启用（旧节点）时 encryption=none 本身就是正确值
            _DEC="$(jq -r '.decryption // empty' "$F" 2>/dev/null)"
            if [ -n "$_DEC" ] && [ "$_DEC" != "none" ]; then
                if gen_missing "$VLESS_ENC" || [ "$VLESS_ENC" = "none" ]; then
                    gen_skip "VLESS Encryption（入站已启用 decryption，但 info 中为缺失/none）"
                    continue
                fi
            else
                gen_missing "$VLESS_ENC" && VLESS_ENC="none"
            fi
            if [ "$(jq -r '.tls.reality.enabled // false' "$F" 2>/dev/null)" != "true" ]; then
                gen_skip "Reality（tls.reality.enabled 非 true）"
                continue
            fi
            _MISS=""
            gen_missing "$UUID" && _MISS="$_MISS UUID"
            gen_missing "$SNI" && _MISS="$_MISS SNI"
            gen_missing "$PBK" && _MISS="$_MISS Reality公钥PUBLIC_KEY"
            gen_missing "$SID" && _MISS="$_MISS Reality-short_id(SID)"
            if [ -n "$_MISS" ]; then
                gen_skip "$_MISS"
                continue
            fi
            append_link

            if [ "$(jq -r '.transport.type // empty' "$F")" = "xhttp" ]; then
                XHTTP_PATH="$(jq -r '.transport.path // empty' "$F")"
                if [ -z "$XHTTP_PATH" ]; then XHTTP_PATH="${UUID}-xh"; gen_warn_default "xhttp path" "$XHTTP_PATH"; fi
                XHTTP_MODE="$(jq -r '.transport.mode // empty' "$F" 2>/dev/null)"
                if gen_missing "$XHTTP_MODE"; then XHTTP_MODE="auto"; gen_warn_default "xhttp mode" "$XHTTP_MODE"; fi
                XHTTP_PADDING="$(jq -r '.transport.x_padding_bytes // empty' "$F" 2>/dev/null)"
                if gen_missing "$XHTTP_PADDING"; then XHTTP_PADDING="100-1000"; gen_warn_default "x-padding-bytes" "$XHTTP_PADDING"; fi

                cat >> "$YAML_TMP" <<EOF
  - name: "$(ye "$REMARK")"
    type: vless
    server: "$(ye "$IP")"
    port: $PORT
    uuid: "$(ye "$UUID")"
    udp: true
    tls: true
    network: xhttp
    servername: "$(ye "$SNI")"
    client-fingerprint: chrome
    flow: "$(ye "$FLOW")"
    reality-opts:
      public-key: "$(ye "$PBK")"
      short-id: "$(ye "$SID")"
      support-x25519mlkem768: true
    encryption: "$(ye "$VLESS_ENC")"
    xhttp-opts:
      path: "$(ye "$XHTTP_PATH")"
      mode: "$(ye "$XHTTP_MODE")"
      x-padding-bytes: "$(ye "$XHTTP_PADDING")"
EOF
            else
                cat >> "$YAML_TMP" <<EOF
  - name: "$(ye "$REMARK")"
    type: vless
    server: "$(ye "$IP")"
    port: $PORT
    uuid: "$(ye "$UUID")"
    udp: true
    tls: true
    network: tcp
    servername: "$(ye "$SNI")"
    client-fingerprint: chrome
    flow: "$(ye "$FLOW")"
    reality-opts:
      public-key: "$(ye "$PBK")"
      short-id: "$(ye "$SID")"
      support-x25519mlkem768: true
    encryption: "$(ye "$VLESS_ENC")"
EOF
            fi
            GENERATED_TAGS="$GENERATED_TAGS$TAG "
            printf '      - "%s"\n' "$(ye "$REMARK")" >> "$GROUP_TMP"
            SEEN_NAMES="$SEEN_NAMES$REMARK "
            ;;

        snell)
            PSK="$(jq -r '.psk // empty' "$F" 2>/dev/null)"
            if gen_missing "$PSK"; then
                gen_skip "Snell PSK"
                continue
            fi
            VER="$(jq -r '.version // empty' "$F" 2>/dev/null)"
            case "$VER" in
                ''|*[!0-9]*) VER=6; gen_warn_default "Snell version" "6" ;;
                0) gen_skip "Snell version 为 0"; continue ;;
            esac
            SNELL_MODE="$(jq -r '.mode // empty' "$F" 2>/dev/null)"
            if gen_missing "$SNELL_MODE"; then SNELL_MODE="default"; gen_warn_default "Snell mode" "$SNELL_MODE"; fi

            cat >> "$YAML_TMP" <<EOF
  - name: "$(ye "$REMARK")"
    type: snell
    server: "$(ye "$IP")"
    port: $PORT
    psk: "$(ye "$PSK")"
    version: $VER
    mode: "$(ye "$SNELL_MODE")"
    reuse: false
    udp: true
EOF
            GENERATED_TAGS="$GENERATED_TAGS$TAG "
            printf '      - "%s"\n' "$(ye "$REMARK")" >> "$GROUP_TMP"
            SEEN_NAMES="$SEEN_NAMES$REMARK "
            ;;

        anytls)
            PASS="$(jq -r '.users[0].password // empty' "$F" 2>/dev/null)"
            SNI="$(jq -r '.tls.server_name // empty' "$F" 2>/dev/null)"
            if gen_missing "$SNI"; then SNI="$CERT_SNI"; gen_warn_default "SNI" "$SNI"; fi
            if gen_missing "$PASS" || gen_missing "$SNI"; then
                gen_skip "AnyTLS 密码/SNI"
                continue
            fi
            append_link

            cat >> "$YAML_TMP" <<EOF
  - name: "$(ye "$REMARK")"
    type: anytls
    server: "$(ye "$IP")"
    port: $PORT
    password: "$(ye "$PASS")"
    sni: "$(ye "$SNI")"
    skip-cert-verify: $INS
    client-fingerprint: chrome
    udp: true
    idle-session-check-interval: 30
    idle-session-timeout: 30
    min-idle-session: 5
    alpn:
      - h2
      - http/1.1
EOF
            if [ -n "$CERT_PIN" ]; then
                printf '    fingerprint: "%s"\n' "$(ye "$CERT_PIN")" >> "$YAML_TMP"
            fi
            GENERATED_TAGS="$GENERATED_TAGS$TAG "
            printf '      - "%s"\n' "$(ye "$REMARK")" >> "$GROUP_TMP"
            SEEN_NAMES="$SEEN_NAMES$REMARK "
            ;;

        hysteria2)
            PASS="$(jq -r '.users[0].password // empty' "$F" 2>/dev/null)"
            SNI="$(jq -r '.tls.server_name // empty' "$F" 2>/dev/null)"
            if gen_missing "$SNI"; then SNI="$CERT_SNI"; gen_warn_default "SNI" "$SNI"; fi
            OBFS="$(jq -r '.obfs.password // empty' "$F" 2>/dev/null)"
            OBFS_TYPE="$(jq -r '.obfs.type // empty' "$F" 2>/dev/null)"
            if gen_missing "$PASS" || gen_missing "$SNI"; then
                gen_skip "Hysteria2 密码/SNI"
                continue
            fi
            if [ -n "$OBFS_TYPE" ] && gen_missing "$OBFS"; then
                gen_skip "Hysteria2 obfs 密码"
                continue
            fi
            # 带宽读入站 up_mbps/down_mbps（.49），缺失回退 info 旧值
            HY_UP="$(jq -r '.up_mbps // empty' "$F" 2>/dev/null)"
            HY_DOWN="$(jq -r '.down_mbps // empty' "$F" 2>/dev/null)"
            gen_missing "$HY_UP" && HY_UP="$(sed -n 's/^UP=//p' "$BASE/info/$TAG" 2>/dev/null)"
            gen_missing "$HY_DOWN" && HY_DOWN="$(sed -n 's/^DOWN=//p' "$BASE/info/$TAG" 2>/dev/null)"
            case "$HY_UP" in ''|*[!0-9]*) HY_UP="" ;; esac
            case "$HY_DOWN" in ''|*[!0-9]*) HY_DOWN="" ;; esac
            if [ "$HY_UP" = "0" ] || [ "$HY_DOWN" = "0" ]; then
                gen_skip "Hysteria2 带宽为 0"
                continue
            fi
            # 两项都留空是正常的“不限速”默认，不告警；只有只填了单向时才提示。
            case "${HY_UP:+up}${HY_DOWN:+down}" in
                up|down) gen_warn_default "Hysteria2 带宽 up/down" "不限速（不写 up/down）" ;;
            esac
            append_link

            cat >> "$YAML_TMP" <<EOF
  - name: "$(ye "$REMARK")"
    type: hysteria2
    server: "$(ye "$IP")"
    port: $PORT
    password: "$(ye "$PASS")"
    sni: "$(ye "$SNI")"
    skip-cert-verify: $INS
    alpn:
      - h3
EOF
            if [ -n "$HY_UP" ] && [ -n "$HY_DOWN" ]; then
                cat >> "$YAML_TMP" <<EOF
    up: $HY_UP
    down: $HY_DOWN
EOF
            fi
            cat >> "$YAML_TMP" <<EOF
    fast-open: true
EOF
            if [ -n "$CERT_PIN" ]; then
                printf '    fingerprint: "%s"\n' "$(ye "$CERT_PIN")" >> "$YAML_TMP"
            fi
            if [ -n "$OBFS" ]; then
                cat >> "$YAML_TMP" <<EOF
    obfs: salamander
    obfs-password: "$(ye "$OBFS")"
EOF
            fi
            GENERATED_TAGS="$GENERATED_TAGS$TAG "
            printf '      - "%s"\n' "$(ye "$REMARK")" >> "$GROUP_TMP"
            SEEN_NAMES="$SEEN_NAMES$REMARK "
            ;;

        *)
            gen_skip "未知/不支持的入站类型 $TYPE"
            ;;
    esac
done

if [ -s "$LINK_TMP" ]; then
    _V2_TMP="$ENDPOINT/.v2ray.b64.$$"
    if ! base64 < "$LINK_TMP" > "$_V2_TMP" 2>/dev/null || ! tr -d '\r\n' < "$_V2_TMP" > "$ENDPOINT/v2ray"; then
        rm -f "$_V2_TMP"
        echo "[!] 写入 v2ray 订阅失败，保留旧订阅。" >&2
        exit 1
    fi
    rm -f "$_V2_TMP"
fi

# 影音社交优先使用 Hysteria2
for _G in hysteria2 vless-tcp-reality-enc xhttp snell anytls; do
    # 只引用实际生成的节点，避免分组指向被 fail-closed 跳过的节点
    case "$GENERATED_TAGS" in *" $_G "*) ;; *) continue ;; esac
    case "$_G" in
        vless-tcp-reality-enc) _GN="Reality" ;;
        xhttp) _GN="XHTTP" ;;
        snell) _GN="Snell" ;;
        anytls) _GN="AnyTLS" ;;
        hysteria2) _GN="Hysteria2" ;;
        *) _GN="$_G" ;;
    esac
    printf '      - "%s"\n' "$(ye "$_GN")" >> "$VIDEO_GROUP_TMP"
done

# 故障切换组关闭 lazy，后台持续健康检查，间隔 60 秒；影音社交组开启 lazy，
# 访问时才检查，间隔 60 秒。两组节点基本重叠，避免双组常探耗电/探测流量
# max-failed-times 设为 3、timeout 8000 加迟滞（.88）：
# 单次探活抖动不切换，避免弱网/切网时反复横跳放大成间歇没网；连续失败
# 才按顺序切换，代价是真故障切换慢几十秒。不会因为延迟高低改选节点。
# 影音社交组不能为空（只有自定义 tag 节点时回退到全部节点），
# 否则 Mihomo 会拒绝整份订阅
if [ ! -s "$VIDEO_GROUP_TMP" ] && [ -s "$GROUP_TMP" ]; then
    cp -f "$GROUP_TMP" "$VIDEO_GROUP_TMP"
fi

if [ -s "$GROUP_TMP" ]; then
    cat >> "$YAML_TMP" <<'YAMLEOF'
proxy-groups:
  - name: "🛡️故障切换"
    type: fallback
    url: "http://www.gstatic.com/generate_204"
    interval: 60
    timeout: 8000
    max-failed-times: 3
    lazy: false
    proxies:
YAMLEOF
    cat "$GROUP_TMP" >> "$YAML_TMP"
    cat >> "$YAML_TMP" <<'YAMLEOF'
  - name: "🖥️影音社交"
    type: fallback
    url: "http://www.gstatic.com/generate_204"
    interval: 60
    timeout: 8000
    max-failed-times: 3
    lazy: true
    proxies:
YAMLEOF
    cat "$VIDEO_GROUP_TMP" >> "$YAML_TMP"
    cat >> "$YAML_TMP" <<'YAMLEOF'

# Anti-AD 广告规则集
rule-providers:
  anti-AD:
    type: http
    behavior: domain
    format: mrs
    interval: 86400
    url: "https://anti-ad.net/mihomo.mrs"
    path: ./ruleset/anti-AD.mrs

rules:
  # 本地与局域网
  - "GEOSITE,private,DIRECT"
  - "GEOIP,LAN,DIRECT,no-resolve"

  # 广告拦截
  - "GEOSITE,category-ads-all,REJECT"
  - "RULE-SET,anti-AD,REJECT"

  # 影音社交平台
  - "GEOSITE,instagram,🖥️影音社交"
  - "GEOSITE,telegram,🖥️影音社交"
  - "GEOSITE,tiktok,🖥️影音社交"
  - "GEOSITE,youtube,🖥️影音社交"
  - "GEOSITE,twitter,🖥️影音社交"

  # 国内直连
  - "GEOSITE,CN,DIRECT"
  - "GEOIP,CN,DIRECT,no-resolve"

  # 其他流量走故障切换
  - "MATCH,🛡️故障切换"
YAMLEOF
    if [ "$INS" = "true" ] && [ -z "$CERT_PIN" ]; then
        echo "[!] 警告：自签模式但证书 pin 计算失败，Clash 节点只有 skip-cert-verify、无 fingerprint，请检查 openssl 与证书文件。" >&2
    fi
    case "$IP" in
        *:*) ;;
        *) sed -i 's/^  ipv6: true/  ipv6: false/' "$YAML_TMP" 2>/dev/null || true ;;
    esac
    _GEN_COUNT="$(printf '%s' "$GENERATED_TAGS" | wc -w | tr -d ' ')"
    _GROUP_COUNT="$(wc -l < "$GROUP_TMP" 2>/dev/null | tr -d ' ')"
    if [ ! -s "$YAML_TMP" ] ||
       ! grep -q '^proxies:' "$YAML_TMP" 2>/dev/null ||
       ! grep -q '^proxy-groups:' "$YAML_TMP" 2>/dev/null ||
       ! tail -n 1 "$YAML_TMP" 2>/dev/null | grep -q 'MATCH,🛡️故障切换' ||
       [ "$_GEN_COUNT" != "$_GROUP_COUNT" ]; then
        echo "[!] clash.yaml 生成不完整，保留旧订阅。" >&2
        exit 1
    fi
    if ! mv "$YAML_TMP" "$ENDPOINT/clash.yaml"; then
        echo "[!] 写入 clash.yaml 失败，保留旧订阅。" >&2
        exit 1
    fi
fi

# 完整性（.92）：已有入站必须全部生成，缺一个就保留旧订阅并
# 返回非零，不再静默发布四节点。SB_ALLOW_PARTIAL_SUB=1 可放行。
_MISSING_TAGS=""
for _ET in $EXPECTED_TAGS; do
    case "$GENERATED_TAGS" in *" $_ET "*) ;; *) _MISSING_TAGS="$_MISSING_TAGS $_ET" ;; esac
done
_GENERATED_COUNT="$(printf '%s' "$GENERATED_TAGS" | wc -w | tr -d ' ')"
case "$_GENERATED_COUNT" in ''|*[!0-9]*) _GENERATED_COUNT=0 ;; esac
if [ "$_GENERATED_COUNT" -lt "$_EXPECTED_COUNT" ] && [ -z "$_MISSING_TAGS" ]; then
    _MISSING_TAGS=" (生成 $_GENERATED_COUNT/$_EXPECTED_COUNT，疑似重复 tag)"
fi
if [ -n "$_MISSING_TAGS" ] && [ "${SB_ALLOW_PARTIAL_SUB:-0}" != "1" ]; then
    echo "[!] 以下节点生成失败：$_MISSING_TAGS，保留旧订阅（修复后重试；确要发布不完整订阅设 SB_ALLOW_PARTIAL_SUB=1）。" >&2
    rm -rf "$ENDPOINT"
    rm -f "$LINK_TMP" "$YAML_TMP" "$GROUP_TMP" "$VIDEO_GROUP_TMP"
    exit 1
fi
if [ ! -s "$GROUP_TMP" ]; then
    echo "[!] 没有节点生成成功，订阅生成失败，保留旧订阅。" >&2
    rm -rf "$ENDPOINT"
    rm -f "$LINK_TMP" "$YAML_TMP" "$GROUP_TMP" "$VIDEO_GROUP_TMP"
    exit 1
fi
chmod 600 "$ENDPOINT"/* 2>/dev/null || true
# 旧订阅回滚（.91）：恢复成功才删备份；拷贝/端口恢复失败时保留备份
# 并报路径，绝不在回滚失败后删掉唯一旧版。$1=1 时一并恢复旧
# 订阅端口。无旧订阅时回滚即删除本次新端点。
_sub_rollback_old() {
    _SUB_RB_OK=1
    if [ "$_SUB_HAVE_OLD" = "1" ]; then
        if [ ! -d "$_SUB_BAK" ]; then
            _SUB_RB_OK=0
        elif ! rm -rf "$ENDPOINT_FINAL" || [ -e "$ENDPOINT_FINAL" ]; then
            _SUB_RB_OK=0
        elif cp -a "$_SUB_BAK" "$ENDPOINT_FINAL" 2>/dev/null && [ -d "$ENDPOINT_FINAL" ]; then
            # 用 cp 而非 mv：备份保留到端点与端口都恢复成功后才
            # 由下方统一清理；逐个核验备份文件都已落到端点。
            for _SUB_RB_F in "$_SUB_BAK"/*; do
                [ -f "$_SUB_RB_F" ] || continue
                [ -f "$ENDPOINT_FINAL/$(basename "$_SUB_RB_F")" ] || _SUB_RB_OK=0
            done
        else
            _SUB_RB_OK=0
        fi
    else
        rm -rf "$ENDPOINT_FINAL" 2>/dev/null || _SUB_RB_OK=0
        [ ! -e "$ENDPOINT_FINAL" ] || _SUB_RB_OK=0
    fi
    if [ "${1:-0}" = "1" ]; then
        if [ -n "$_SUB_OLD_PORT" ]; then
            printf '%s\n' "$_SUB_OLD_PORT" > "$BASE/sub-port" 2>/dev/null || _SUB_RB_OK=0
        else
            rm -f "$BASE/sub-port" 2>/dev/null || _SUB_RB_OK=0
            [ ! -e "$BASE/sub-port" ] || _SUB_RB_OK=0
        fi
    fi
    if [ "$_SUB_RB_OK" = "1" ]; then
        rm -rf "$_SUB_BAK"
        return 0
    fi
    if [ -d "$_SUB_BAK" ]; then
        echo "[!] 旧订阅恢复失败，备份保留在 $_SUB_BAK，请手动恢复到 $ENDPOINT_FINAL。" >&2
    else
        echo "[!] 旧订阅恢复失败且备份不存在（$_SUB_BAK），请重新生成订阅。" >&2
    fi
    return 1
}
# 逐个替换文件前先备份旧端点；中途失败时恢复完整旧版，避免新旧混合。
_SUB_BAK="$BASE/.sub-endpoint.bak.$$"
_SUB_HAVE_OLD=0
_SUB_OLD_PORT="$(cat "$BASE/sub-port" 2>/dev/null | tr -d ' \r\n' || true)"
rm -rf "$_SUB_BAK"
if [ -d "$ENDPOINT_FINAL" ]; then
    if ! cp -a "$ENDPOINT_FINAL" "$_SUB_BAK"; then
        echo "[!] 无法备份旧订阅，保留旧订阅。" >&2
        rm -rf "$ENDPOINT" "$_SUB_BAK"
        exit 1
    fi
    _SUB_HAVE_OLD=1
fi
# 不删除 token 目录本身：逐个原子替换订阅文件，避免替换窗口内端点整体消失。
mkdir -p "$ENDPOINT_FINAL" || {
    echo "[!] 无法创建订阅目录，保留旧订阅。" >&2
    rm -rf "$ENDPOINT" "$_SUB_BAK"
    exit 1
}
chmod 711 "$SUB_DIR" "$ENDPOINT_FINAL"
_SUB_NEW_LIST="$BASE/.sub-files.$$"
: > "$_SUB_NEW_LIST"
_SUB_REPLACE_FAILED=0
for _SUB_NEW in "$ENDPOINT"/*; do
    [ -f "$_SUB_NEW" ] || continue
    _SUB_NAME="$(basename "$_SUB_NEW")"
    case "$_SUB_NAME" in
        clash.yaml|v2ray) ;;
        *) continue ;;
    esac
    if ! mv -f "$_SUB_NEW" "$ENDPOINT_FINAL/$_SUB_NAME"; then
        _SUB_REPLACE_FAILED=1
        break
    fi
    printf '%s\n' "$_SUB_NAME" >> "$_SUB_NEW_LIST"
done
if [ "$_SUB_REPLACE_FAILED" = "1" ]; then
    rm -f "$_SUB_NEW_LIST"
    if _sub_rollback_old 0; then
        echo "[!] 订阅替换失败，已回滚旧订阅。" >&2
    else
        echo "[!] 订阅替换失败，且旧订阅回滚未完成（见上）。" >&2
    fi
    rm -rf "$ENDPOINT"
    exit 1
fi
for _SUB_OLD in "$ENDPOINT_FINAL"/*; do
    [ -f "$_SUB_OLD" ] || continue
    _SUB_OLD_NAME="$(basename "$_SUB_OLD")"
    grep -qxF "$_SUB_OLD_NAME" "$_SUB_NEW_LIST" 2>/dev/null || rm -f "$_SUB_OLD"
done
rm -f "$_SUB_NEW_LIST"
rm -rf "$ENDPOINT"
ENDPOINT="$ENDPOINT_FINAL"
printf '%s\n' '404 Not Found' > "$SUB_DIR/index.html"
chmod 711 "$SUB_DIR" "$ENDPOINT"
chmod 644 "$SUB_DIR/index.html"
_SUB_PORT_TMP="$BASE/sub-port.tmp.$$"
if ! printf '%s\n' "$SUB_PORT" > "$_SUB_PORT_TMP" || ! mv -f "$_SUB_PORT_TMP" "$BASE/sub-port"; then
    rm -f "$_SUB_PORT_TMP"
    if _sub_rollback_old 1; then
        echo "[!] 写入订阅端口失败，已回滚旧订阅。" >&2
    else
        echo "[!] 写入订阅端口失败，且旧订阅回滚未完成（见上）。" >&2
    fi
    exit 1
fi

_SUB_INFO_TMP="$BASE/subscription.info.tmp.$$"
if ! {
    printf '%s\n' "IP=$IP"
    printf '%s\n' "PORT=$SUB_PORT"
    printf '%s\n' "TOKEN=$TOKEN"
    [ -f "$ENDPOINT/v2ray" ] && printf '%s\n' "V2RAY_URL=$SUB_SCHEME://$SUB_HOST:$SUB_PORT/$TOKEN/v2ray"
    [ -f "$ENDPOINT/clash.yaml" ] && printf '%s\n' "CLASH_URL=$SUB_SCHEME://$SUB_HOST:$SUB_PORT/$TOKEN/clash.yaml"
} > "$_SUB_INFO_TMP"; then
    rm -f "$_SUB_INFO_TMP"
    if _sub_rollback_old 1; then
        echo "[!] 写入 subscription.info 失败，已回滚旧订阅。" >&2
    else
        echo "[!] 写入 subscription.info 失败，且旧订阅回滚未完成（见上）。" >&2
    fi
    exit 1
fi
if ! mv -f "$_SUB_INFO_TMP" "$BASE/subscription.info"; then
    rm -f "$_SUB_INFO_TMP"
    if _sub_rollback_old 1; then
        echo "[!] 替换 subscription.info 失败，已回滚旧订阅。" >&2
    else
        echo "[!] 替换 subscription.info 失败，且旧订阅回滚未完成（见上）。" >&2
    fi
    exit 1
fi
chmod 600 "$BASE/subscription.info" 2>/dev/null || true
rm -rf "$_SUB_BAK"
# 新端点与 info 均就绪后再清理旧 token 目录。
for _OLD_SUB in "$SUB_DIR"/*; do
    [ -d "$_OLD_SUB" ] || continue
    [ "$_OLD_SUB" = "$ENDPOINT_FINAL" ] && continue
    rm -rf "$_OLD_SUB"
done

# clash.yaml/v2ray 含节点凭据，600（httpd 以 root 运行可读，目录 711 防列举 token）
chmod 600 "$ENDPOINT"/* 2>/dev/null || true
rm -f "$LINK_TMP" "$YAML_TMP" "$GROUP_TMP" "$VIDEO_GROUP_TMP" "$BASE/.sub-out.$$"
_SUB_PUBLISHED=1

SUBEOF

    if [ ! -s "$_SUB_GEN_TMP" ] || ! sh -n "$_SUB_GEN_TMP" 2>/dev/null || ! chmod 755 "$_SUB_GEN_TMP" 2>/dev/null; then
        rm -f "$_SUB_GEN_TMP"
        echo "[!] 订阅生成器写入失败。" >&2
        return 1
    fi
    mv -f "$_SUB_GEN_TMP" "$BASE/generate-subscription.sh" || {
        rm -f "$_SUB_GEN_TMP"
        echo "[!] 订阅生成器替换失败。" >&2
        return 1
    }

    _SUB_SRV_TMP="$SUB_SCRIPT.tmp.$$"
    rm -f "$_SUB_SRV_TMP"
    cat > "$_SUB_SRV_TMP" <<'SERVEREOF'
#!/bin/sh

BASE="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
unset SB_GLOBAL_LOCK_TOKEN
SUB_DIR="$BASE/subscription"
PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:$PATH"
export PATH
CHILD=""
LOCK="$BASE/.subscription.lock"
PIDFILE="$BASE/.subscription-httpd.pid"
HTTPD_MODE=""
HTTPD_BIN=""

if command -v busybox >/dev/null 2>&1 && busybox --list 2>/dev/null | grep -qx httpd; then
    HTTPD_MODE="busybox"
elif [ -x /usr/sbin/httpd ]; then
    HTTPD_MODE="direct"
    HTTPD_BIN="/usr/sbin/httpd"
elif command -v httpd >/dev/null 2>&1; then
    HTTPD_MODE="direct"
    HTTPD_BIN="$(command -v httpd)"
fi

https_cert_ok() {
    [ "${CERT_INSECURE:-1}" = "0" ] || return 1
    case "${CERT_SNI:-}" in ''|\*.*) return 1 ;; esac
    [ -s "$CERT_CRT" ] && [ -s "$CERT_KEY" ] || return 1
    command -v openssl >/dev/null 2>&1 || return 1
    _HCO_ISS="$(openssl x509 -in "$CERT_CRT" -noout -issuer 2>/dev/null | sed 's/^issuer=//')"
    _HCO_SUB="$(openssl x509 -in "$CERT_CRT" -noout -subject 2>/dev/null | sed 's/^subject=//')"
    [ -n "$_HCO_ISS" ] && [ -n "$_HCO_SUB" ] && [ "$_HCO_ISS" != "$_HCO_SUB" ] || return 1
    openssl x509 -in "$CERT_CRT" -noout -checkend 0 >/dev/null 2>&1 || return 1
    _HCO_CPUB="$(openssl x509 -in "$CERT_CRT" -noout -pubkey 2>/dev/null | openssl dgst -sha256 2>/dev/null | sed 's/.*= //')"
    _HCO_KPUB="$(openssl pkey -in "$CERT_KEY" -pubout 2>/dev/null | openssl dgst -sha256 2>/dev/null | sed 's/.*= //')"
    [ -n "$_HCO_CPUB" ] && [ "$_HCO_CPUB" = "$_HCO_KPUB" ] || return 1
    _HCO_CA=""
    for _HCO_F in "${SSL_CERT_FILE:-}" /etc/ssl/certs/ca-certificates.crt /etc/ssl/cert.pem /etc/pki/tls/certs/ca-bundle.crt; do
        [ -n "$_HCO_F" ] && [ -s "$_HCO_F" ] && { _HCO_CA="$_HCO_F"; break; }
    done
    [ -n "$_HCO_CA" ] || return 1
    _HCO_BLOCKS="$(grep -c 'BEGIN CERTIFICATE' "$CERT_CRT" 2>/dev/null)"
    case "$_HCO_BLOCKS" in ''|*[!0-9]*) _HCO_BLOCKS=1 ;; esac
    if [ "$_HCO_BLOCKS" -ge 2 ] && ! openssl s_server -help 2>&1 | grep -q -- '-cert_chain'; then
        return 1
    fi
    case "$CERT_SNI" in
        *:*) _HCO_KIND="ip" ;;
        *[!0-9.]*) _HCO_KIND="host" ;;
        *) _HCO_KIND="ip" ;;
    esac
    if [ "$_HCO_KIND" = "host" ]; then
        if [ "$_HCO_BLOCKS" -ge 2 ]; then
            openssl verify -CAfile "$_HCO_CA" -purpose sslserver -verify_hostname "$CERT_SNI" -untrusted "$CERT_CRT" "$CERT_CRT" >/dev/null 2>&1 || return 1
        else
            openssl verify -CAfile "$_HCO_CA" -purpose sslserver -verify_hostname "$CERT_SNI" "$CERT_CRT" >/dev/null 2>&1 || return 1
        fi
    else
        if [ "$_HCO_BLOCKS" -ge 2 ]; then
            openssl verify -CAfile "$_HCO_CA" -purpose sslserver -verify_ip "$CERT_SNI" -untrusted "$CERT_CRT" "$CERT_CRT" >/dev/null 2>&1 || return 1
        else
            openssl verify -CAfile "$_HCO_CA" -purpose sslserver -verify_ip "$CERT_SNI" "$CERT_CRT" >/dev/null 2>&1 || return 1
        fi
    fi
    return 0
}

# 只有通过完整链、serverAuth 和主机名校验的真证书才启用 HTTPS。
TLS_MODE=0
CERT_DIR="$BASE/cert"
CERT_DEFAULT_SNI="www.analog.com"
CERT_SNI="$CERT_DEFAULT_SNI"
CERT_CRT=""
CERT_KEY=""
CERT_INSECURE="1"
CERT_SRC_CONF="$BASE/cert-source.conf"
CERT_NAME_FILE="$BASE/cert-name"
cert_file_base() {
    printf '%s' "$1" | tr ':' '_'
}
cert_apply_name() {
    _BASE_NAME="$(cert_file_base "$CERT_SNI")"
    CERT_CRT="$CERT_DIR/$_BASE_NAME.crt"
    CERT_KEY="$CERT_DIR/$_BASE_NAME.key"
}
if [ -s "$CERT_NAME_FILE" ]; then
    _N="$(sed -n '1p' "$CERT_NAME_FILE" | sed 's/^[[:space:]]*//; s/[[:space:]]*$//')"
    [ -n "$_N" ] && CERT_SNI="$_N"
fi
cert_apply_name
[ -f "$CERT_SRC_CONF" ] && . "$CERT_SRC_CONF"
if [ ! -s "$CERT_CRT" ] || [ ! -s "$CERT_KEY" ]; then
    # 外部证书缺失保留原 SNI 回退自签（.92），不漂移到默认域名
    echo "[!] 外部证书文件缺失，已回退脚本自签并保留原 SNI $CERT_SNI。" >&2
    CERT_INSECURE="1"
    cert_apply_name
elif [ -f "$CERT_SRC_CONF" ] && command -v openssl >/dev/null 2>&1; then
    # 按当前证书重算 insecure（.92），不只信 conf 旧值
    _CI_ISS="$(openssl x509 -in "$CERT_CRT" -noout -issuer 2>/dev/null | sed 's/^issuer=//')"
    _CI_SUB="$(openssl x509 -in "$CERT_CRT" -noout -subject 2>/dev/null | sed 's/^subject=//')"
    _CI_CA=""
    for _CI_F in /etc/ssl/certs/ca-certificates.crt /etc/ssl/cert.pem /etc/pki/tls/certs/ca-bundle.crt; do
        [ -s "$_CI_F" ] && { _CI_CA="$_CI_F"; break; }
    done
    if [ -n "$_CI_ISS" ] && [ "$_CI_ISS" = "$_CI_SUB" ]; then
        CERT_INSECURE="1"
    elif [ -n "$_CI_CA" ] && openssl verify -CAfile "$_CI_CA" -untrusted "$CERT_CRT" "$CERT_CRT" >/dev/null 2>&1; then
        CERT_INSECURE="0"
    elif [ -n "$_CI_CA" ]; then
        CERT_INSECURE="1"
    fi
fi
if [ -f "$BASE/sub-https" ] && https_cert_ok; then
    TLS_MODE=1
fi

cert_sig() {
    cat "$CERT_CRT" "$CERT_KEY" 2>/dev/null | openssl dgst -sha256 2>/dev/null | sed 's/.*= //'
}

sb_pid_is() {
    case "${1:-}" in ''|*[!0-9]*) return 1 ;; esac
    [ -r "/proc/$1/cmdline" ] || return 1
    tr '\0' ' ' < "/proc/$1/cmdline" 2>/dev/null | grep -Fq -- "$2"
}

cleanup() {
    [ -n "$CHILD" ] && kill -9 "$CHILD" 2>/dev/null
    rm -f "$PIDFILE"
    rm -f "$LOCK"
    exit 0
}

# 原子锁：先写临时 pid，再用 ln 创建锁文件，避免并发 serve-subscription 双启动。
_LOCK_TMP="$LOCK.$$"
printf '%s\n' "$$" > "$_LOCK_TMP" 2>/dev/null || exit 1
_LOCK_TRY=0
while ! ln "$_LOCK_TMP" "$LOCK" 2>/dev/null; do
    _LOCK_PID="$(cat "$LOCK" 2>/dev/null | tr -d ' \r\n')"
    if [ -n "$_LOCK_PID" ] && sb_pid_is "$_LOCK_PID" "serve-subscription.sh"; then
        rm -f "$_LOCK_TMP"
        exit 0
    fi
    _LOCK_TRY=$((_LOCK_TRY + 1))
    if [ "$_LOCK_TRY" -ge 5 ]; then
        _LOCK_PID2="$(cat "$LOCK" 2>/dev/null | tr -d ' \r\n')"
        if [ "$_LOCK_PID2" = "$_LOCK_PID" ]; then rm -f "$LOCK"; fi
        _LOCK_TRY=0
    fi
    sleep 1
done
rm -f "$_LOCK_TMP"

if [ -s "$PIDFILE" ]; then
    _OLD_HTTPD="$(cat "$PIDFILE" 2>/dev/null | tr -d ' \r\n')"
    if sb_pid_is "$_OLD_HTTPD" "httpd" || sb_pid_is "$_OLD_HTTPD" "openssl"; then
        kill -9 "$_OLD_HTTPD" 2>/dev/null || true
    fi
    rm -f "$PIDFILE"
fi

trap cleanup TERM INT
_CERT_SIG=""
[ "$TLS_MODE" = "1" ] && _CERT_SIG="$(cert_sig)"

# 失败退避 + 有限重试（.49）：httpd 缺失/反复退出时指数退避
# （2/4/8/16/30s 上限），连续失败 5 次退出，不再无限循环刷日志；
# systemd 单元另有 StartLimit，cron watchdog 最多每分钟拉起一次。
FAILS=0
BACKOFF=2
MAX_FAILS=5

note_failure() {
    FAILS=$((FAILS + 1))
    echo "[!] 订阅 HTTP 服务失败（$1），第 $FAILS/$MAX_FAILS 次。" >&2
    if [ "$FAILS" -ge "$MAX_FAILS" ]; then
        echo "[!] 订阅 HTTP 服务连续失败 $MAX_FAILS 次，退出；修复后重启 sing-box-sub 服务或在面板更新脚本可恢复。" >&2
        rm -f "$PIDFILE" "$LOCK"
        exit 1
    fi
    sleep "$BACKOFF"
    BACKOFF=$((BACKOFF * 2))
    [ "$BACKOFF" -gt 30 ] && BACKOFF=30
}

_TLS_CHECK_TICK=0
while :; do
    if [ ! -s "$BASE/sub-port" ] || [ ! -d "$BASE/subscription" ]; then
        # 订阅尚未生成：退避等待，不计失败次数
        sleep "$BACKOFF"
        BACKOFF=$((BACKOFF * 2))
        [ "$BACKOFF" -gt 30 ] && BACKOFF=30
        continue
    fi
    # 文件就绪后退避重置，首次真失败不直接睡满
    [ "$FAILS" -eq 0 ] && BACKOFF=2
    _TLS_NOW=0
    if [ -f "$BASE/sub-https" ] && https_cert_ok; then _TLS_NOW=1; fi
    if [ "$_TLS_NOW" != "$TLS_MODE" ]; then
        TLS_MODE="$_TLS_NOW"
        if [ -x "$BASE/generate-subscription.sh" ]; then
            "$BASE/generate-subscription.sh" >/dev/null 2>&1 || true
        fi
    fi
    PORT="$(cat "$BASE/sub-port" 2>/dev/null | tr -d ' \r\n')"
    case "$PORT" in
        ''|*[!0-9]*)
            note_failure "sub-port 内容不合法"
            continue
            ;;
    esac
    if [ "$TLS_MODE" != "1" ] && [ -z "$HTTPD_MODE" ]; then
        note_failure "未找到 busybox httpd/httpd"
        continue
    fi
    _VIP="$(sed -n '1p' "$BASE/server-ip" 2>/dev/null | tr -d ' \r\n')"
    case "$_VIP" in
        *:*) BIND="[::]:$PORT" ;;
        *) BIND="$PORT" ;;
    esac
    if [ "$TLS_MODE" = "1" ]; then
        _SS_CERTS="$(grep -c 'BEGIN CERTIFICATE' "$CERT_CRT" 2>/dev/null)"
        case "$_SS_CERTS" in ''|*[!0-9]*) _SS_CERTS=1 ;; esac
        if [ "$_SS_CERTS" -ge 2 ] && openssl s_server -help 2>&1 | grep -q -- '-cert_chain'; then
            _SS_CHAIN="$BASE/.subscription-chain.pem"
            awk '/-----BEGIN CERTIFICATE-----/{n++} n>=2{print}' "$CERT_CRT" > "$_SS_CHAIN" 2>/dev/null || true
            if [ -s "$_SS_CHAIN" ]; then
                chmod 600 "$_SS_CHAIN" 2>/dev/null || true
                ( cd "$SUB_DIR" && exec openssl s_server -quiet -tls1_2 -accept "$BIND" -cert "$CERT_CRT" -key "$CERT_KEY" -cert_chain "$_SS_CHAIN" -WWW ) &
            else
                rm -f "$_SS_CHAIN"
                echo "[!] 无法提取中间证书链，HTTPS 启动失败。" >&2
                note_failure "证书链提取失败"
                continue
            fi
        else
            ( cd "$SUB_DIR" && exec openssl s_server -quiet -tls1_2 -accept "$BIND" -cert "$CERT_CRT" -key "$CERT_KEY" -WWW ) &
        fi
    elif [ "$HTTPD_MODE" = "busybox" ]; then
        busybox httpd -f -p "$BIND" -h "$BASE/subscription" &
    else
        "$HTTPD_BIN" -f -p "$BIND" -h "$BASE/subscription" &
    fi
    CHILD=$!
    echo "$CHILD" > "$PIDFILE"
    [ "$TLS_MODE" = "1" ] && _CERT_SIG="$(cert_sig)"
    _START_TS="$(date +%s 2>/dev/null || echo 0)"
    _PORT_CHANGED=0
    while kill -0 "$CHILD" 2>/dev/null; do
        CURRENT="$(cat "$BASE/sub-port" 2>/dev/null | tr -d ' \r\n')"
        if [ "$CURRENT" != "$PORT" ]; then
            kill "$CHILD" 2>/dev/null
            _PORT_CHANGED=1
            break
        fi
        if [ "$TLS_MODE" = "1" ]; then
            _CUR_CERT_SIG="$(cert_sig)"
            if [ -n "$_CERT_SIG" ] && [ -n "$_CUR_CERT_SIG" ] && [ "$_CUR_CERT_SIG" != "$_CERT_SIG" ]; then
                kill "$CHILD" 2>/dev/null
                _PORT_CHANGED=1
                break
            fi
        fi
        _TLS_CHECK_TICK=$((_TLS_CHECK_TICK + 1))
        if [ "$_TLS_CHECK_TICK" -ge 5 ]; then
            _TLS_CHECK_TICK=0
            _TLS_RECHECK=0
            if [ -f "$BASE/sub-https" ] && https_cert_ok; then _TLS_RECHECK=1; fi
            if [ "$_TLS_RECHECK" != "$TLS_MODE" ]; then
                kill "$CHILD" 2>/dev/null
                _PORT_CHANGED=1
                break
            fi
        fi
        sleep 2
    done
    wait "$CHILD" 2>/dev/null
    CHILD=""
    rm -f "$PIDFILE"
    if [ "$_PORT_CHANGED" = "1" ]; then
        FAILS=0
        BACKOFF=2
        continue
    fi
    _END_TS="$(date +%s 2>/dev/null || echo 0)"
    case "$_START_TS" in ''|*[!0-9]*) _START_TS=0 ;; esac
    case "$_END_TS" in ''|*[!0-9]*) _END_TS=0 ;; esac
    # 稳定运行满 60s 后退出视为新故障，失败计数清零
    if [ "$_START_TS" -gt 0 ] && [ $((_END_TS - _START_TS)) -ge 60 ]; then
        FAILS=0
        BACKOFF=2
    fi
    note_failure "httpd 已退出"
done
SERVEREOF

    if [ ! -s "$_SUB_SRV_TMP" ] || ! sh -n "$_SUB_SRV_TMP" 2>/dev/null || ! chmod 755 "$_SUB_SRV_TMP" 2>/dev/null; then
        rm -f "$_SUB_SRV_TMP"
        echo "[!] 订阅服务脚本写入失败。" >&2
        return 1
    fi
    mv -f "$_SUB_SRV_TMP" "$SUB_SCRIPT" || {
        rm -f "$_SUB_SRV_TMP"
        echo "[!] 订阅服务脚本替换失败。" >&2
        return 1
    }
    chmod 711 "$SUB_DIR"
}

start_subscription_server() {
    if [ "$OS_ID" = "alpine" ] || ! systemd_running; then
        [ -x "$SUB_SCRIPT" ] || { echo "[!] 订阅服务脚本缺失：$SUB_SCRIPT" >&2; return 1; }
        sb_kill_pidfile "$SUB_LOCK" "serve-subscription.sh" -9
        sb_kill_subscription_child
        sleep 1
        nohup "$SUB_SCRIPT" >/dev/null 2>&1 &
    else
        systemctl reset-failed sing-box-sub >/dev/null 2>&1 || true
        systemctl restart sing-box-sub >/dev/null 2>&1 || {
            echo "[!] systemctl restart sing-box-sub 失败。" >&2
            return 1
        }
    fi
    _SSS_WAIT=0
    while ! subscription_running && [ "$_SSS_WAIT" -lt 5 ]; do
        sleep 1
        _SSS_WAIT=$((_SSS_WAIT + 1))
    done
    if ! subscription_running; then
        echo "[!] 订阅服务启动后未运行（端口被占或脚本错误）。" >&2
        return 1
    fi
    return 0
}


show_subscription_info() {
    [ -f "$SUB_INFO" ] || return 0
    echo
    echo "===== 本地 IP 订阅 ====="
    sed -n 's|^CLASH_URL=|Clash/Mihomo本地IP订阅地址：|p' "$SUB_INFO"
    sed -n 's|^V2RAY_URL=|v2ray本地IP订阅地址：|p' "$SUB_INFO"
    sed -n 's|^PORT=|订阅端口：|p' "$SUB_INFO"
    _P="$(sed -n 's/^PORT=//p' "$SUB_INFO" 2>/dev/null)"
    [ -n "$_P" ] && printf '  提示：外部导入需在防火墙/NAT 放行 TCP %s\n' "$_P"
    printf '  客户端：Clash/Mihomo 需 >= 1.19.34（Snell v6 / XHTTP / VLESS Encryption）；v2rayN 需使用 Xray-core 25.9.5+\n'
    printf '  提示：Hysteria2 走 UDP，防火墙/NAT 还需放行其 UDP 端口（见节点信息）。\n'
}

# ==========================================================
# Service
# ==========================================================

# ACME pin dirty 重试（.78）：续期后链接/pin 刷新失败时由 reloadcmd
# 写 dirty 标记（内容为代次时间戳），本 helper 由 systemd timer 或
# 非 systemd 的 SUB_WATCHDOG cron 每分钟调用，带退避重试 generate-links。
# 成功后仅当标记内容未变才清除，避免清掉重试期间新写入的标记。
install_cert_pin_retry() {
    _CPR_TMP="$BASE/cert-pin-retry.sh.tmp.$$"
    rm -f "$_CPR_TMP"
    cat > "$_CPR_TMP" <<CPR_EOF
#!/bin/sh
BASE=$BASE
unset SB_GLOBAL_LOCK_TOKEN
DIRTY="\$BASE/.cert-pin-dirty"
STATE="\$BASE/.cert-pin-dirty.state"
LOCK="\$BASE/.cert-pin-retry.lock"
[ -f "\$DIRTY" ] || { rm -f "\$STATE"; exit 0; }
pgrep -f ^$BIN >/dev/null 2>&1 || exit 0
[ -x "\$BASE/generate-links.sh" ] || exit 0
if ! mkdir "\$LOCK" 2>/dev/null; then
    _LP="\$(cat "\$LOCK/pid" 2>/dev/null | tr -d ' \\r\\n')"
    case "\$_LP" in ''|*[!0-9]*) _LP="" ;; esac
    # 身份校验（.90）：pid 存活不够，cmdline 须匹配本 helper，
    # 否则视为 pid 已被复用、锁 stale，回收后继续重试。
    if [ -n "\$_LP" ] && [ -r "/proc/\$_LP/cmdline" ] &&
       tr '\\0' ' ' < "/proc/\$_LP/cmdline" 2>/dev/null | grep -Fq "cert-pin-retry"; then
        exit 0
    fi
    if [ -z "\$_LP" ]; then
        sleep 2
        _LP="\$(cat "\$LOCK/pid" 2>/dev/null | tr -d ' \\r\\n')"
        case "\$_LP" in ''|*[!0-9]*) rm -rf "\$LOCK" 2>/dev/null || true; mkdir "\$LOCK" 2>/dev/null || exit 0; _LP="stale-cleared" ;; esac
        [ "\$_LP" = "stale-cleared" ] || exit 0
        _LP=""
    fi
    if [ -n "\$_LP" ] && [ "\$(cat "\$LOCK/pid" 2>/dev/null | tr -d ' \\r\\n')" != "\$_LP" ]; then exit 0; fi
    rm -rf "\$LOCK" 2>/dev/null || true
    mkdir "\$LOCK" 2>/dev/null || exit 0
fi
printf '%s\\n' "\$\$" > "\$LOCK/pid" 2>/dev/null || true
trap 'rm -rf "\$LOCK" 2>/dev/null || true' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
_ATT=0
_NEXT=0
if [ -f "\$STATE" ]; then
    _ATT="\$(sed -n 's/^ATTEMPTS=//p' "\$STATE" 2>/dev/null | head -n 1 | tr -d ' \\r\\n')"
    _NEXT="\$(sed -n 's/^NEXT=//p' "\$STATE" 2>/dev/null | head -n 1 | tr -d ' \\r\\n')"
fi
case "\$_ATT" in ''|*[!0-9]*) _ATT=0 ;; esac
case "\$_NEXT" in ''|*[!0-9]*) _NEXT=0 ;; esac
_NOW="\$(date +%s 2>/dev/null)"
case "\$_NOW" in ''|*[!0-9]*) _NOW=0 ;; esac
[ "\$_NOW" -lt "\$_NEXT" ] && exit 0
_GEN="\$(cat "\$DIRTY" 2>/dev/null)"
if "\$BASE/generate-links.sh" >/dev/null 2>&1; then
    if [ "\$(cat "\$DIRTY" 2>/dev/null)" = "\$_GEN" ]; then
        rm -f "\$DIRTY" "\$STATE"
    fi
    exit 0
fi
_ATT=\$((_ATT + 1))
case "\$_ATT" in
    1) _DELAY=1 ;;
    2) _DELAY=2 ;;
    3) _DELAY=4 ;;
    4) _DELAY=8 ;;
    5) _DELAY=16 ;;
    6) _DELAY=32 ;;
    *) _DELAY=60 ;;
esac
printf 'ATTEMPTS=%s\\nNEXT=%s\\n' "\$_ATT" "\$((_NOW + _DELAY * 60))" > "\$STATE.tmp.\$\$" 2>/dev/null &&
    mv -f "\$STATE.tmp.\$\$" "\$STATE" 2>/dev/null || rm -f "\$STATE.tmp.\$\$"
exit 0
CPR_EOF
    if [ ! -s "$_CPR_TMP" ] || ! sh -n "$_CPR_TMP" 2>/dev/null || ! chmod 755 "$_CPR_TMP" 2>/dev/null; then
        rm -f "$_CPR_TMP"
        echo "[!] 无法安装证书 pin 重试脚本。" >&2
        return 1
    fi
    mv -f "$_CPR_TMP" "$BASE/cert-pin-retry.sh" || {
        rm -f "$_CPR_TMP"
        echo "[!] 无法替换证书 pin 重试脚本。" >&2
        return 1
    }
}

install_cron_autostart() {

    _ICA_WITH_REBOOT="${1:-1}"
    command_exists crontab || return 1

    CRON_LINE="@reboot $BASE/sing-box-start.sh > /dev/null 2>&1 & sleep 2; echo \$(cat $BASE/oom-score 2>/dev/null || echo $SB_OOM_ADJ) > /proc/\$(pgrep -f ^$BIN | head -1)/oom_score_adj 2>/dev/null"
    WATCHDOG="* * * * * MP=\$(cat $BASE/.maintenance 2>/dev/null); if [ -n \"\$MP\" ] && [ -n \"\$(find $BASE/.maintenance -mmin -30 2>/dev/null)\" ] && grep -qaE 'sb.sh|sing-box-manager|block-cn' /proc/\$MP/cmdline 2>/dev/null; then :; elif pgrep -f ^$BIN >/dev/null 2>&1; then :; else { $BASE/sing-box-start.sh > /dev/null 2>&1 & sleep 2; echo \$(cat $BASE/oom-score 2>/dev/null || echo $SB_OOM_ADJ) > /proc/\$(pgrep -f ^$BIN | head -1)/oom_score_adj 2>/dev/null; }; fi"
    SUB_CRON="@reboot $SUB_SCRIPT > /dev/null 2>&1 &"
    SUB_WATCHDOG="* * * * * MP=\$(cat $BASE/.maintenance 2>/dev/null); if [ -n \"\$MP\" ] && [ -n \"\$(find $BASE/.maintenance -mmin -30 2>/dev/null)\" ] && grep -qaE 'sb.sh|sing-box-manager|block-cn' /proc/\$MP/cmdline 2>/dev/null; then :; elif pgrep -f $SUB_SCRIPT >/dev/null 2>&1; then :; else { $SUB_SCRIPT > /dev/null 2>&1 & }; fi; [ -x $BASE/cert-pin-retry.sh ] && $BASE/cert-pin-retry.sh >/dev/null 2>&1"

    _ICA_CUR="$BASE/.crontab.cur.$$"
    sb_cron_read "$_ICA_CUR" || { rm -f "$_ICA_CUR"; return 1; }
    (
        grep -vE "GOMEMLIMIT=[0-9]+MiB $BIN" "$_ICA_CUR" | grep -vF -- "$BASE/sing-box-start.sh" | grep -vF -- "${SUB_SCRIPT:-__sb_no_match__}" || true
        if [ "$_ICA_WITH_REBOOT" = "1" ]; then
            printf '%s\n' "$CRON_LINE" "$SUB_CRON"
        fi
        printf '%s\n' "$WATCHDOG" "$SUB_WATCHDOG"
    ) | crontab -
    _ICA_RC=$?
    rm -f "$_ICA_CUR"
    [ "$_ICA_RC" = "0" ] || return 1
}

install_service() {

    # 自启安装失败聚合（.91）：已尝试的关键步骤（unit 写入、
    # daemon-reload、systemctl enable、rc-update、crontab 写入）
    # 失败返回非零，组件更新据此不升版本号。能力缺失的降级
    # （无 crontab / 无 systemd 且无 crontab）保持原警告不算失败，
    # 避免这类机器永远无法完成更新。
    _IS_OK=1
    sb_memory_tier
    install_subscription_support || return 1
    install_cert_pin_retry || return 1

    # 运行时读取内存档位：升降配后不必重装 systemd/cron/local.d。
    _START_TMP="$BASE/sing-box-start.sh.tmp.$$"
    rm -f "$_START_TMP"
    cat > "$_START_TMP" <<'SBSTART'
#!/bin/sh
BASE=/etc/sing-box
unset SB_GLOBAL_LOCK_TOKEN
# 单例（.92）：已有 sing-box 在跑就不重复拉起（watchdog/local.d/
# cron 并发时防双进程抢端口）。维护锁持有者重启路径先停旧进程，
# 不受影响。
if pgrep -f '^/usr/local/bin/sing-box run' >/dev/null 2>&1; then
    exit 0
fi
# 开机按当前可用内存和内核类型重新分档，避免升降配后沿用旧值。
_MT_KB="$(awk '/^MemTotal:/ {print $2; exit}' /proc/meminfo 2>/dev/null)"
case "$_MT_KB" in ''|*[!0-9]*) _MT_KB="" ;; esac
_MT_CGROOT=/sys/fs/cgroup
_MT_FILES="$_MT_CGROOT/memory.max $_MT_CGROOT/memory/memory.limit_in_bytes"
if [ -r /proc/self/cgroup ]; then
    _MT_P="$(awk -F: '$1=="0" && $2=="" {print $3; exit}' /proc/self/cgroup 2>/dev/null)"
    case "$_MT_P" in
        /*)
            while :; do
                _MT_FILES="$_MT_FILES $_MT_CGROOT${_MT_P%/}/memory.max"
                [ "$_MT_P" = "/" ] && break
                _MT_P="${_MT_P%/*}"; [ -n "$_MT_P" ] || _MT_P="/"
            done
            ;;
    esac
    _MT_P="$(awk -F: '$2 ~ /(^|,)memory(,|$)/ {print $3; exit}' /proc/self/cgroup 2>/dev/null)"
    case "$_MT_P" in
        /*)
            while :; do
                _MT_FILES="$_MT_FILES $_MT_CGROOT/memory${_MT_P%/}/memory.limit_in_bytes"
                [ "$_MT_P" = "/" ] && break
                _MT_P="${_MT_P%/*}"; [ -n "$_MT_P" ] || _MT_P="/"
            done
            ;;
    esac
fi
for _MT_F in $_MT_FILES; do
    [ -r "$_MT_F" ] || continue
    _MT_V="$(tr -d ' \r\n' < "$_MT_F" 2>/dev/null)"
    case "$_MT_V" in ''|max|*[!0-9]*) continue ;; esac
    [ "${#_MT_V}" -gt 12 ] && continue
    _MT_CG=$((_MT_V / 1024))
    if [ -z "$_MT_KB" ] || [ "$_MT_CG" -lt "$_MT_KB" ]; then _MT_KB="$_MT_CG"; fi
done
if [ -z "$_MT_KB" ] || [ "$_MT_KB" -lt $((112 * 1024)) ]; then
    GOMEMLIMIT="24MiB"; _OOM="800"
elif [ "$_MT_KB" -lt $((224 * 1024)) ]; then
    GOMEMLIMIT="48MiB"; _OOM="-200"
else
    GOMEMLIMIT="96MiB"; _OOM="-200"
fi
case "$(sed -n '1p' "$BASE/kernel-flavor" 2>/dev/null | tr -d ' \r\n'):$(sed -n '1p' "$BASE/kernel-gvisor" 2>/dev/null | tr -d ' \r\n')" in
    extended-lite:*|lite:*|extended:0) GOMEMLIMIT="24MiB" ;;
esac
export GOMEMLIMIT
printf '%s\n' "$GOMEMLIMIT" > "$BASE/gomemlimit" 2>/dev/null || true
printf '%s\n' "$_OOM" > "$BASE/oom-score" 2>/dev/null || true
echo "$_OOM" > /proc/self/oom_score_adj 2>/dev/null || true
exec /usr/local/bin/sing-box run -c "$BASE/config.json"
SBSTART
    if [ ! -s "$_START_TMP" ] || ! sh -n "$_START_TMP" 2>/dev/null || ! chmod 755 "$_START_TMP" 2>/dev/null; then
        rm -f "$_START_TMP"
        echo "[!] 无法安装 sing-box 启动包装器。" >&2
        return 1
    fi
    mv -f "$_START_TMP" "$BASE/sing-box-start.sh" || {
        rm -f "$_START_TMP"
        echo "[!] 无法替换 sing-box 启动包装器。" >&2
        return 1
    }
    [ -x "$BASE/sing-box-start.sh" ] || {
        echo "[!] 无法安装 sing-box 启动包装器。" >&2
        return 1
    }

    if [ "$OS_ID" = "alpine" ]; then

        # Alpine 64MB 内存下 OpenRC 容易出问题，改用 crontab 开机自启（参考部署指南 2.5）
        rm -f /etc/init.d/sing-box
        rm -f /etc/systemd/system/sing-box.service /etc/systemd/system/sing-box-sub.service /etc/systemd/system/sing-box-cert-pin-retry.service /etc/systemd/system/sing-box-cert-pin-retry.timer
        rm -f /etc/systemd/system/multi-user.target.wants/sing-box.service /etc/systemd/system/multi-user.target.wants/sing-box-sub.service /etc/systemd/system/timers.target.wants/sing-box-cert-pin-retry.timer

        _ALPINE_USE_LOCAL=0
        if [ -x /etc/init.d/local ] && command_exists rc-update; then
            _ALPINE_USE_LOCAL=1
        fi
        if install_cron_autostart "$([ "$_ALPINE_USE_LOCAL" = "1" ] && echo 0 || echo 1)"; then
            if [ "$_ALPINE_USE_LOCAL" = "1" ]; then
                echo "[+] 已配置 crontab watchdog；开机由 /etc/local.d 启动。"
            else
                echo "[+] 已配置 crontab 开机自启。"
            fi
        elif command_exists crontab; then
            echo "[!] crontab 开机自启写入失败。" >&2
            _IS_OK=0
        elif [ "$_ALPINE_USE_LOCAL" = "1" ]; then
            echo "[!] 未找到 crontab，watchdog 未配置；开机由 /etc/local.d 启动。"
        else
            echo "[!] 未找到 crontab 且无 local 服务，无开机自启，安装判失败。" >&2
            _IS_OK=0
        fi

        # Alpine 容器常无 crond 服务且未运行——不拉起的话 crontab 全部失效
        if command_exists crond && ! pgrep -x crond >/dev/null 2>&1; then
            crond 2>/dev/null || true
        fi

        # 开机自启不依赖 crond：local 服务开机执行（拉起 crond + sing-box）
        mkdir -p /etc/local.d

        _LOCALD_TMP="/etc/local.d/sing-box.start.tmp.$$"
        rm -f "$_LOCALD_TMP"
        cat > "$_LOCALD_TMP" <<SDEOF
#!/bin/sh
if command -v crond >/dev/null 2>&1 && ! pgrep -x crond >/dev/null 2>&1; then
    crond 2>/dev/null
fi
$BASE/sing-box-start.sh > /dev/null 2>&1 &
if [ -x $SUB_SCRIPT ]; then
    $SUB_SCRIPT > /dev/null 2>&1 &
fi
sleep 2
echo \$(cat $BASE/oom-score 2>/dev/null || echo $SB_OOM_ADJ) > /proc/\$(pgrep -f ^$BIN | head -1)/oom_score_adj 2>/dev/null
SDEOF

        if [ ! -s "$_LOCALD_TMP" ] || ! sh -n "$_LOCALD_TMP" 2>/dev/null || ! chmod 755 "$_LOCALD_TMP" 2>/dev/null; then
            rm -f "$_LOCALD_TMP"
            echo "[!] Alpine local.d 启动脚本写入失败。" >&2
            return 1
        fi
        mv -f "$_LOCALD_TMP" /etc/local.d/sing-box.start || {
            rm -f "$_LOCALD_TMP"
            echo "[!] Alpine local.d 启动脚本替换失败。" >&2
            return 1
        }

        # local.d 只有 local 服务被启用才会执行；crontab 依赖 crond 运行——都加入开机。
        # init 脚本存在但 rc-update 启用失败算自启安装失败；init
        # 脚本不存在（无 crond 的容器）不判失败。
        if [ -x /etc/init.d/local ]; then
            rc-update add local default >/dev/null 2>&1 || {
                echo "[!] rc-update 启用 local 服务失败，local.d 开机自启未生效。" >&2
                _IS_OK=0
            }
        fi
        if [ -x /etc/init.d/crond ]; then
            rc-update add crond default >/dev/null 2>&1 || {
                echo "[!] rc-update 启用 crond 服务失败，crontab 开机自启未生效。" >&2
                _IS_OK=0
            }
        fi
        [ "$_IS_OK" = "1" ] || return 1
        return 0

    elif systemd_running; then

        cat > /etc/systemd/system/.sing-box.service.tmp.$$ <<EOF || { echo "[!] 写入 systemd unit 失败：sing-box.service。" >&2; return 1; }
[Unit]
Description=sing-box proxy service
After=network-online.target
Wants=network-online.target
# .88: 关 StartLimit 限速，避免反复 OOM 后被锁死永久断网；RestartSec 退避仍在
StartLimitIntervalSec=0

[Service]
Type=simple
ExecStart=$BASE/sing-box-start.sh
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
EOF
        mv -f /etc/systemd/system/.sing-box.service.tmp.$$ /etc/systemd/system/sing-box.service || { echo "[!] systemd unit 替换失败：sing-box.service" >&2; return 1; }

        systemctl daemon-reload || {
            echo "[!] systemctl daemon-reload 失败。" >&2
            return 1
        }
        cat > /etc/systemd/system/.sing-box-sub.service.tmp.$$ <<EOF || { echo "[!] 写入 systemd unit 失败：sing-box-sub.service。" >&2; return 1; }
[Unit]
Description=sing-box subscription HTTP server
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=$SUB_SCRIPT
Restart=always
RestartSec=10

[Install]
WantedBy=multi-user.target
EOF
        mv -f /etc/systemd/system/.sing-box-sub.service.tmp.$$ /etc/systemd/system/sing-box-sub.service || { echo "[!] systemd unit 替换失败：sing-box-sub.service" >&2; return 1; }

        cat > /etc/systemd/system/.sing-box-cert-pin-retry.service.tmp.$$ <<EOF || { echo "[!] 写入 systemd unit 失败：sing-box-cert-pin-retry.service。" >&2; return 1; }
[Unit]
Description=sing-box certificate pin link retry
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
ExecStart=$BASE/cert-pin-retry.sh
EOF
        mv -f /etc/systemd/system/.sing-box-cert-pin-retry.service.tmp.$$ /etc/systemd/system/sing-box-cert-pin-retry.service || { echo "[!] systemd unit 替换失败：sing-box-cert-pin-retry.service" >&2; return 1; }

        cat > /etc/systemd/system/.sing-box-cert-pin-retry.timer.tmp.$$ <<EOF || { echo "[!] 写入 systemd unit 失败：sing-box-cert-pin-retry.timer。" >&2; return 1; }
[Unit]
Description=Retry sing-box certificate pin link refresh

[Timer]
OnBootSec=2min
OnUnitActiveSec=1min
Unit=sing-box-cert-pin-retry.service

[Install]
WantedBy=timers.target
EOF
        mv -f /etc/systemd/system/.sing-box-cert-pin-retry.timer.tmp.$$ /etc/systemd/system/sing-box-cert-pin-retry.timer || { echo "[!] systemd unit 替换失败：sing-box-cert-pin-retry.timer" >&2; return 1; }

        systemctl daemon-reload || {
            echo "[!] systemctl daemon-reload 失败。" >&2
            return 1
        }
        systemctl enable sing-box sing-box-sub >/dev/null 2>&1 || {
            echo "[!] systemctl enable sing-box/sing-box-sub 失败，开机自启未生效。" >&2
            return 1
        }
        systemctl enable --now sing-box-cert-pin-retry.timer >/dev/null 2>&1 || {
            echo "[!] systemctl enable sing-box-cert-pin-retry.timer 失败。" >&2
            return 1
        }
        if command_exists crontab; then
            _IS_CUR="$BASE/.crontab.cur.$$"
            if sb_cron_read "$_IS_CUR"; then
                grep -vE "GOMEMLIMIT=[0-9]+MiB $BIN" "$_IS_CUR" | grep -vF -- "$BASE/sing-box-start.sh" | grep -vF -- "${SUB_SCRIPT:-__sb_no_match__}" | grep -vF -- "$BASE/cert-pin-retry.sh" | crontab - 2>/dev/null || {
                    echo "[!] 清理旧 crontab 自启条目失败。" >&2
                    _IS_OK=0
                }
            else
                _IS_OK=0
            fi
            rm -f "$_IS_CUR"
        fi
    else

        # 无 systemd 时清掉残留的 systemd 入口，避免以后 systemd 启动后与 cron 重复拉起服务
        rm -f /etc/systemd/system/sing-box.service /etc/systemd/system/sing-box-sub.service /etc/systemd/system/sing-box-cert-pin-retry.service /etc/systemd/system/sing-box-cert-pin-retry.timer
        rm -f /etc/systemd/system/multi-user.target.wants/sing-box.service /etc/systemd/system/multi-user.target.wants/sing-box-sub.service /etc/systemd/system/timers.target.wants/sing-box-cert-pin-retry.timer

        if install_cron_autostart; then
            if command_exists crond && ! pgrep -x crond >/dev/null 2>&1; then
                crond 2>/dev/null || true
            fi
            echo "[+] 未检测到运行中的 systemd，已配置 crontab 开机自启（依赖 cron 守护进程）。"
        elif command_exists crontab; then
            echo "[!] 未检测到运行中的 systemd，且 crontab 开机自启写入失败。" >&2
            _IS_OK=0
        else
            echo "[!] 未检测到运行中的 systemd，且没有 crontab；无开机自启，安装判失败（装 cron 后重跑）。" >&2
            _IS_OK=0
        fi
    fi
    [ "$_IS_OK" = "1" ] || return 1
    return 0
}

start_service() {

    _SS_SUB_FAIL=0
    if [ "$OS_ID" = "alpine" ] || ! systemd_running; then
        kill $(pgrep -f ^$BIN) 2>/dev/null || true
        # 等旧进程真退出再拉起：启动包装器有单例检查，旧进程未死
        # 时拉起会被单例挡掉、随后旧进程退出造成无服务假成功。
        _SS_WAIT=0
        while singbox_running && [ "$_SS_WAIT" -lt 10 ]; do
            sleep 1; _SS_WAIT=$((_SS_WAIT + 1))
        done
        if [ -x "$BASE/sing-box-start.sh" ]; then
            nohup "$BASE/sing-box-start.sh" > /dev/null 2>&1 &
        else
            GOMEMLIMIT=$SB_GOMEMLIMIT nohup "$BIN" run -c "$CONFIG" > /dev/null 2>&1 &
        fi
        start_subscription_server || _SS_SUB_FAIL=1
        sleep 1
    else
        systemctl reset-failed sing-box sing-box-sub >/dev/null 2>&1 || true
        systemctl restart sing-box || {
            echo "[!] systemctl restart sing-box 失败。" >&2
            rm -f "$BASE/.maintenance"
            return 1
        }
        start_subscription_server || _SS_SUB_FAIL=1
    fi
    sb_apply_oom_adj
    rm -f "$BASE/.maintenance"
    # 存活复查（.50）：启动后进程不在就明确报错并返回非零
    sleep 1
    if ! singbox_running; then
        echo "[!] sing-box 启动后未运行（配置错误或端口被占？），请检查配置与端口占用。" >&2
        return 1
    fi
    if [ "${_SS_SUB_FAIL:-0}" = "1" ] || ! subscription_running; then
        echo "[!] 订阅服务未运行，服务启动判失败。" >&2
        return 1
    fi
    return 0
}


# ==========================================================
# Run multi selection (e.g. 1,3 / 1，3)
# ==========================================================

run_selection() {

    SELECTION="$1"

    RAW="$(printf '%s' "$SELECTION" | sed 's/，/,/g' | tr ',' ' ')"
    WANT_ALL=0
    for ITEM in $RAW; do
        [ "$ITEM" = "6" ] && WANT_ALL=1
    done
    [ "$WANT_ALL" = "1" ] && RAW="1 2 3 4 5"

    ITEMS=""
    for ITEM in $RAW; do
        [ -n "$ITEM" ] || continue

        case "$ITEM" in
            1) F="$INBOUND_DIR/vless-tcp-reality-enc.json"; N="Reality" ;;
            2) F="$INBOUND_DIR/xhttp.json"; N="XHTTP" ;;
            3) F="$INBOUND_DIR/snell.json"; N="Snell" ;;
            4) F="$INBOUND_DIR/anytls.json"; N="AnyTLS" ;;
            5) F="$INBOUND_DIR/hysteria2.json"; N="Hysteria2" ;;
            *) echo "无效选项：$ITEM（已跳过）"; continue ;;
        esac

        case " $ITEMS " in
            *" $ITEM "*) continue ;;
        esac

        if [ -s "$F" ]; then
            echo "$N 已存在，跳过。"
            continue
        fi
        if [ -f "$F" ]; then
            echo "$N 配置文件为空（0 字节），视为缺失，重新生成。"
        fi

        ITEMS="$ITEMS $ITEM"
    done

    [ -n "$ITEMS" ] || return 0

    COUNT=0
    for ITEM in $ITEMS; do
        COUNT=$((COUNT + 1))
    done

    DEFAULT_PORT="$(next_inbound_port)"
    [ -n "$DEFAULT_PORT" ] || {
        echo "现有端口已到 65535，无法继续分配。"
        return 1
    }

    while :; do
        echo
        if [ "$COUNT" -gt 1 ]; then
            printf "起始端口 [%s]（后续协议依次 +1）：" "$DEFAULT_PORT"
        else
            printf "端口 [%s]：" "$DEFAULT_PORT"
        fi
        if ! IFS= read -r BASE_PORT; then
            echo
            echo "端口输入失败：端口步骤需要交互终端，安装已中止。" >&2
            return 1
        fi
        [ -n "$BASE_PORT" ] || BASE_PORT="$DEFAULT_PORT"
        BASE_PORT="$(normalize_uint "$BASE_PORT")"

        valid_port "$BASE_PORT" || {
            echo "端口必须是 1-65535 的数字。"
            continue
        }

        LAST_PORT=$((BASE_PORT + COUNT - 1))
        if [ "$LAST_PORT" -gt 65535 ]; then
            echo "连续端口超过 65535，请减小起始端口。"
            continue
        fi

        CONFLICT=0
        P="$BASE_PORT"
        while [ "$P" -le "$LAST_PORT" ]; do
            if inbound_has_port "$P"; then
                echo "端口 $P 已被现有节点占用。"
                CONFLICT=1
                break
            fi
            if port_in_use "$P"; then
                echo "端口 $P 已被本机其他进程监听占用，请换一个起始端口。"
                CONFLICT=1
                break
            fi
            P=$((P + 1))
        done
        [ "$CONFLICT" = "0" ] || continue

        MIN_PORT="$BASE_PORT"
        for F in "$INBOUND_DIR"/*.json; do
            [ -s "$F" ] || continue
            case "$F" in "$INBOUND_DIR/vless-argo.json"|"$INBOUND_DIR/vmess-argo.json") continue ;; esac
            P="$(jq -r '.listen_port' "$F" 2>/dev/null)"
            case "$P" in
                ''|*[!0-9]*) continue ;;
            esac
            [ "$P" -lt "$MIN_PORT" ] && MIN_PORT="$P"
        done

        SUB_PORT=$((MIN_PORT - 1))
        if [ "$SUB_PORT" -lt 1 ]; then
            echo "订阅端口会变成 $SUB_PORT，请把最小端口设为 2 以上。"
            continue
        fi
        if inbound_has_port "$SUB_PORT"; then
            echo "订阅端口 $SUB_PORT 已被现有节点占用。"
            continue
        fi
        if [ "$SUB_PORT" -ge "$BASE_PORT" ] && [ "$SUB_PORT" -le "$LAST_PORT" ]; then
            echo "订阅端口 $SUB_PORT 与本次分配的端口冲突。"
            continue
        fi
        _OLD_SUB_PORT="$(sed -n '1p' "$SUB_PORT_FILE" 2>/dev/null | tr -d ' \r\n')"
        if [ "$SUB_PORT" != "$_OLD_SUB_PORT" ] && port_in_use "$SUB_PORT"; then
            echo "订阅端口 $SUB_PORT 已被本机其他进程监听占用，请把起始端口整体挪开。"
            continue
        fi

        break
    done

    P="$BASE_PORT"
    _ADD_FAILED=""
    for ITEM in $ITEMS; do
        case "$ITEM" in
            1) _AF="vless-tcp-reality-enc"; _AN="Reality"; add_vless_tcp "$P" ;;
            2) _AF="xhttp"; _AN="XHTTP"; add_xhttp "$P" ;;
            3) _AF="snell"; _AN="Snell"; add_snell "$P" ;;
            4) _AF="anytls"; _AN="AnyTLS"; add_anytls "$P" ;;
            5) _AF="hysteria2"; _AN="Hysteria2"; add_hysteria2 "$P" ;;
        esac
        _ARC=$?
        # 补齐/安装逐个核验（.90）：生成失败或入站文件缺失/为空都算失败，
        # 不再吞掉返回值照常发布缺节点的订阅。
        if [ "$_ARC" -ne 0 ] || [ ! -s "$INBOUND_DIR/$_AF.json" ]; then
            echo "[!] $_AN 协议配置生成失败（端口 $P）。" >&2
            _ADD_FAILED="$_ADD_FAILED $_AN"
        fi
        P=$((P + 1))
    done

    if [ -n "$_ADD_FAILED" ]; then
        echo "[!] 以下协议未生成：$_ADD_FAILED，已中止，未发布/启动缺节点配置；已生成的保留，修复后重新补齐即可。" >&2
        return 1
    fi

    echo "本次节点端口：$BASE_PORT-$((BASE_PORT + COUNT - 1))，订阅端口：$SUB_PORT"
}

# ==========================================================
# Add configuration
# ==========================================================

add_config_menu() {

    ui_title "安装sing-box"

    apply_protocol_defaults || echo "[!] 协议默认参数/迁移未全部完成，继续补齐；如后续失败请修复后重试。" >&2

    NODE_COUNT=0
    for _F in "$INBOUND_DIR"/*.json; do
        [ -s "$_F" ] || continue
        case "$_F" in "$INBOUND_DIR/vless-argo.json"|"$INBOUND_DIR/vmess-argo.json") continue ;; esac
        NODE_COUNT=$((NODE_COUNT + 1))
    done

    printf '%b\n' "  内核: ${C_CYAN}$(kernel_display_name)${C_RESET}  |  当前节点: ${NODE_COUNT}"
    printf '%b\n' "  协议: ${C_CYAN}Reality / XHTTP / Snell / AnyTLS / Hysteria2${C_RESET}"
    echo

    _NEED=0
    for _T in vless-tcp-reality-enc xhttp snell anytls hysteria2; do
        [ -s "$INBOUND_DIR/$_T.json" ] || _NEED=1
    done
    if [ "$_NEED" = "0" ]; then
        echo "  五个核心协议均已存在，无需补齐。"
        return 0
    fi

    echo "  将安装/补齐全部五个核心协议（已存在的自动跳过）。"
    echo

    run_selection 6 || return 1

    _MISSING=""
    for _T in vless-tcp-reality-enc xhttp snell anytls hysteria2; do
        [ -s "$INBOUND_DIR/$_T.json" ] || _MISSING="$_MISSING $_T"
    done
    if [ -n "$_MISSING" ]; then
        echo "[!] 补齐后仍缺协议配置：$_MISSING，已中止发布/启动，现有服务保持原配置。" >&2
        return 1
    fi

    if rebuild_config; then
        start_service
    else
        echo "配置未完全应用，服务已重新拉起，请检查日志。"
        return 1
    fi
}

# ==========================================================
# Share links
# ==========================================================

is_ipv4_address() {
    case "$1" in
        ''|*[!0-9.]*|.*|*.|*..*) return 1 ;;
    esac
    _OLD_IFS="$IFS"
    IFS=.
    set -- $1
    IFS="$_OLD_IFS"
    [ "$#" -eq 4 ] || return 1
    for _OCT in "$@"; do
        [ -n "$_OCT" ] || return 1
        [ "$_OCT" -le 255 ] 2>/dev/null || return 1
    done
    return 0
}

ipv6_valid() {
    _IP6="${1:-}"
    case "$_IP6" in ''|*[!0-9A-Fa-f:.]*) return 1 ;; esac
    _IP6="$(printf '%s' "$_IP6" | tr 'A-F' 'a-f')"
    printf '%s\n' "$_IP6" | awk -F: '
    {
        if (index($0, ":::") > 0) exit 1
        if (index($0, ".") > 0) exit 1
        n = split($0, parts, "::")
        if (n > 2) exit 1
        total = 0
        if (n == 2) {
            if (parts[1] != "") {
                m = split(parts[1], a, ":")
                for (i = 1; i <= m; i++) if (length(a[i]) < 1 || length(a[i]) > 4) exit 1
                total += m
            }
            if (parts[2] != "") {
                m = split(parts[2], b, ":")
                for (i = 1; i <= m; i++) if (length(b[i]) < 1 || length(b[i]) > 4) exit 1
                total += m
            }
            if (total >= 8) exit 1
        } else {
            m = split($0, a, ":")
            if (m != 8) exit 1
            for (i = 1; i <= m; i++) if (length(a[i]) < 1 || length(a[i]) > 4) exit 1
        }
        exit 0
    }'
}


is_ipv6_address() {
    case "$1" in
        ''|*[!0-9A-Fa-f:.]*) return 1 ;;
        *:*) ipv6_valid "$1" ;;
        *) return 1 ;;
    esac
}

detect_public_ipv4() {
    for _U in \
        https://api.ipify.org \
        https://ipv4.icanhazip.com \
        https://ipinfo.io/ip; do
        _A="$(curl -4 -fsSL --max-time 5 "$_U" 2>/dev/null | tr -d ' \r\n' || true)"
        if is_ipv4_address "$_A"; then
            printf '%s' "$_A"
            return 0
        fi
    done
    return 1
}

detect_public_ipv6() {
    for _U in \
        https://api.ipify.org \
        https://ipv6.icanhazip.com \
        https://ipinfo.io/ip; do
        _A="$(curl -6 -fsSL --max-time 5 "$_U" 2>/dev/null | tr -d ' \r\n' || true)"
        if is_ipv6_address "$_A"; then
            printf '%s' "$_A"
            return 0
        fi
    done
    return 1
}

init_client_address() {
    if [ -s "$SERVER_IP_FILE" ]; then
        return 0
    fi

    _V4=""
    _V6=""
    if command -v ip >/dev/null 2>&1; then
        ip -4 addr show scope global 2>/dev/null | grep -q 'inet ' && _V4="$(detect_public_ipv4 || true)"
        ip -6 addr show scope global 2>/dev/null | grep -q 'inet6' && _V6="$(detect_public_ipv6 || true)"
    else
        _V4="$(detect_public_ipv4 || true)"
        _V6="$(detect_public_ipv6 || true)"
    fi

    _PICK=""
    if [ -n "$_V4" ]; then
        _PICK="$_V4"
    elif [ -n "$_V6" ]; then
        _PICK="$_V6"
    fi

    if [ -z "$_PICK" ]; then
        if [ "${AUTO_INSTALL:-0}" = "1" ]; then
            echo "  未检测到公网地址，自动安装暂不填写（稍后可在管理面板 [3→2] 设置）"
        else
            printf '%b' "  ${C_BRIGHT_YELLOW}未检测到公网地址，请输入客户端 IP（直接回车跳过）：${C_RESET}"
            read _PICK
        fi
    fi

    _PICK="$(printf '%s' "$_PICK" | tr -d ' \r\n')"
    if [ -n "$_PICK" ] && ! is_ipv4_address "$_PICK" && ! is_ipv6_address "$_PICK"; then
        echo "  地址格式无效，已留空；稍后可在管理面板 [3→2] 选择检测到的地址，或把公网 IP 写入 /etc/sing-box/server-ip 后重新生成链接。"
        _PICK=""
    fi

    if [ -n "$_PICK" ] && command -v ip >/dev/null 2>&1 &&
       ! ip addr show 2>/dev/null | grep -Fq " $_PICK/"; then
        echo "  提示：检测到的公网地址 $_PICK 不在本机网卡上（NAT 环境），订阅用的是出口地址；若 NAT 入口地址不同，请把入口 IP 写入 $SERVER_IP_FILE 后重新生成。"
    fi
    if [ -n "$_PICK" ]; then
        printf '%s\n' "$_PICK" > "$SERVER_IP_FILE"
        chmod 644 "$SERVER_IP_FILE" 2>/dev/null || true
        printf '%b\n' "  本地IPV4地址：${C_CYAN}${_V4:-无IPV4}${C_RESET}   本地IPV6地址：${C_CYAN}${_V6:-无IPV6}${C_RESET}"
    fi
}

list_link_files_in_protocol_order() {
    for _LINK_TAG in vless-tcp-reality-enc xhttp snell anytls hysteria2; do
        [ -f "$LINK_DIR/$_LINK_TAG.txt" ] && printf '%s\n' "$LINK_DIR/$_LINK_TAG.txt"
    done

    for _LINK_FILE in "$LINK_DIR"/*.txt; do
        [ -f "$_LINK_FILE" ] || continue
        case "$_LINK_FILE" in
            "$LINK_DIR/vless-tcp-reality-enc.txt"|"$LINK_DIR/xhttp.txt"|"$LINK_DIR/snell.txt"|"$LINK_DIR/anytls.txt"|"$LINK_DIR/hysteria2.txt"|"$LINK_DIR/vless-argo.txt"|"$LINK_DIR/vmess-argo.txt") continue ;;
        esac
        printf '%s\n' "$_LINK_FILE"
    done
    return 0
}

link_file_display_name() {
    case "$(basename "$1")" in
        vless-tcp-reality-enc.txt) printf '%s\n' "Reality" ;;
        xhttp.txt) printf '%s\n' "XHTTP" ;;
        snell.txt) printf '%s\n' "Snell" ;;
        anytls.txt) printf '%s\n' "AnyTLS" ;;
        hysteria2.txt) printf '%s\n' "Hysteria2" ;;
        *) basename "$1" ;;
    esac
}

show_links() {

    if [ ! -x "$BASE/generate-links.sh" ]; then
        install_link_generator >/dev/null 2>&1 || true
    fi

    if [ -x "$BASE/generate-links.sh" ]; then
        "$BASE/generate-links.sh"
    else
        echo "[!] 缺少 $BASE/generate-links.sh，无法生成分享链接。"
        return 1
    fi

    echo
    echo "=========================================="
    echo " 分享信息"
    echo "=========================================="

    list_link_files_in_protocol_order | while IFS= read -r FILE; do

        [ -f "$FILE" ] || continue

        echo
        echo "----- $(link_file_display_name "$FILE") -----"
        cat "$FILE"
        echo
    done

    show_subscription_info

    if [ "$CERT_INSECURE" = "0" ]; then

        echo
        echo "===== TLS 证书 ====="
        echo "使用已有证书：$CERT_CRT"
        echo "SNI：$CERT_SNI（客户端按系统根证书校验）"

    elif [ -f "$CERT_CRT" ]; then

        echo
        echo "===== TLS 固定证书（可选，替代跳过证书验证）====="
        echo "v2rayN：节点设置 → 固定证书 → 获取证书（或粘贴下方 PEM）"
        echo "设置后会自动禁用跳过证书验证，SNI 保持 $CERT_SNI 不变："
        echo
        cat "$CERT_CRT"
    fi
}

# ==========================================================
# 回国流量屏蔽开关（独立助手，主脚本与面板共用）
# ==========================================================

install_block_cn_helper() {

    mkdir -p "$BASE/rule-set" 2>/dev/null || true

    _BC_TMP="$BASE/block-cn.sh.tmp.$$"
    rm -f "$_BC_TMP"
    cat > "$_BC_TMP" <<'BLOCKCN'
#!/bin/sh
# 回国流量屏蔽开关：目标为中国大陆 IP 的出口流量直接丢弃（reject）
#
# 用法：block-cn.sh on|off|update|cron-update|status|menu
#
# 状态即文件：/etc/sing-box/route.json 存在 = 开启，删除 = 关闭。
# 规则集：/etc/sing-box/rule-set/geoip-cn.srs（SagerNet/sing-geoip）

BASE="${BLOCK_CN_BASE:-/etc/sing-box}"
RULE_DIR="$BASE/rule-set"
SRS="$RULE_DIR/geoip-cn.srs"
SRS_BAK="$SRS.bak"
ROUTE="$BASE/route.json"
DNS_FILE="$BASE/dns.json"
BIN="${BLOCK_CN_BIN:-/usr/local/bin/sing-box}"
LOCK_DIR="$BASE/.block-cn.lock"
LOCK_HELD=0
SRS_MAX_BYTES=5242880
BLOCK_CN_UNCHANGED=0
umask 077
if [ -t 1 ]; then
    C_RESET='\033[0m'
    C_RED='\033[31m'
    C_BLUE='\033[94m'
    C_BRIGHT_GREEN='\033[92m'
    C_BRIGHT_MAGENTA='\033[95m'
    C_ORANGE='\033[38;5;208m'
else
    C_RESET=""
    C_RED=""
    C_BLUE=""
    C_BRIGHT_GREEN=""
    C_BRIGHT_MAGENTA=""
    C_ORANGE=""
fi

# 原子拷贝（.91）：同目录 tmp + mv 替换，失败清 tmp 且原文件
# 不被截断。用于 geoip-cn.srs 备份/回滚，权限统一 600。
block_cn_atomic_copy() {
    _BCAC_TMP="$2.tmp.$$"
    rm -f "$_BCAC_TMP" 2>/dev/null || return 1
    if ! cp -f "$1" "$_BCAC_TMP" 2>/dev/null; then
        rm -f "$_BCAC_TMP"
        return 1
    fi
    if ! chmod 600 "$_BCAC_TMP" 2>/dev/null; then
        rm -f "$_BCAC_TMP"
        return 1
    fi
    if ! mv -f "$_BCAC_TMP" "$2" 2>/dev/null; then
        rm -f "$_BCAC_TMP"
        return 1
    fi
    return 0
}


# 并发锁（mkdir 原子性）：锁目录含 pid，pid 已退出视为 stale 清理；
# pid 文件暂缺（持有者刚 mkdir 未写入）时等几秒再判无主。status 不锁，
# on/off/update/cron-update/menu 均走锁，退出（含信号）时清理。
block_cn_lock_release() {
    [ "$LOCK_HELD" = "1" ] || return 0
    LOCK_HELD=0
    if [ "$(cat "$LOCK_DIR/pid" 2>/dev/null | tr -d ' \r\n')" = "$$" ]; then
        rm -rf "$LOCK_DIR"
    fi
}

block_cn_lock_acquire() {
    mkdir -p "$BASE" 2>/dev/null || return 1
    _LK_WAIT=0
    while ! mkdir "$LOCK_DIR" 2>/dev/null; do
        _LK_PID="$(cat "$LOCK_DIR/pid" 2>/dev/null | tr -d ' \r\n')"
        case "$_LK_PID" in
            ''|*[!0-9]*)
                _LK_WAIT=$((_LK_WAIT + 1))
                if [ "$_LK_WAIT" -lt 5 ]; then
                    sleep 1
                    continue
                fi
                echo "[!] 清理无主 block-cn 锁：$LOCK_DIR" >&2
                _STALE_L="$LOCK_DIR.stale.$$"
                if mv "$LOCK_DIR" "$_STALE_L" 2>/dev/null; then
                    if [ "$(cat "$_STALE_L/pid" 2>/dev/null | tr -d ' \r\n')" = "$_LK_PID" ]; then
                        rm -rf "$_STALE_L"
                    else
                        mv "$_STALE_L" "$LOCK_DIR" 2>/dev/null || true
                        sleep 1
                    fi
                fi
                _LK_WAIT=0
                continue
                ;;
        esac
        # PID 身份校验（.50）：pid 被复用时锁视为 stale，不永久假活
        if [ -r "/proc/$_LK_PID/cmdline" ] &&
           tr '\0' ' ' < "/proc/$_LK_PID/cmdline" 2>/dev/null | grep -Fq "block-cn"; then
            echo "[!] block-cn 正在运行（pid $_LK_PID），本次跳过。" >&2
            return 1
        fi
        # 清理前复核 pid 未变，缩小与新持有者竞态的窗口
        if [ "$(cat "$LOCK_DIR/pid" 2>/dev/null | tr -d ' \r\n')" = "$_LK_PID" ]; then
            echo "[!] 清理 stale block-cn 锁（pid $_LK_PID 已退出）。" >&2
            _STALE_L="$LOCK_DIR.stale.$$"
            if mv "$LOCK_DIR" "$_STALE_L" 2>/dev/null; then
                if [ "$(cat "$_STALE_L/pid" 2>/dev/null | tr -d ' \r\n')" = "$_LK_PID" ]; then
                    rm -rf "$_STALE_L"
                else
                    mv "$_STALE_L" "$LOCK_DIR" 2>/dev/null || true
                    sleep 1
                fi
            fi
        fi
    done
    if ! printf '%s\n' "$$" > "$LOCK_DIR/pid" 2>/dev/null; then
        rmdir "$LOCK_DIR" 2>/dev/null || true
        return 1
    fi
    LOCK_HELD=1
    trap 'block_cn_lock_release' EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM
    return 0
}

# 拉起 sing-box 后补写 OOM adj（读 oom-score 落盘，写法同 watchdog）。
block_cn_apply_oom_adj() {
    _OA="$(cat "$BASE/oom-score" 2>/dev/null | tr -d ' \r\n')"
    case "$_OA" in -*) _OAN="${_OA#-}" ;; *) _OAN="$_OA" ;; esac
    case "$_OAN" in ''|*[!0-9]*) _OA=800 ;; esac
    _OPID="$(pgrep -f "^$BIN" 2>/dev/null | head -n 1)"
    if [ -n "$_OPID" ]; then
        echo "$_OA" > "/proc/$_OPID/oom_score_adj" 2>/dev/null || true
    fi
}

# 无 systemd 时拉起并复查存活：sleep 后 pgrep 仍在才算成功。
block_cn_start_singbox() {
    GOMEMLIMIT="$(cat "$BASE/gomemlimit" 2>/dev/null || echo 24MiB)" nohup "$BIN" run -c "$BASE/config.json" >/dev/null 2>&1 &
    sleep 2
    pgrep -f "^$BIN" >/dev/null 2>&1 || return 1
    block_cn_apply_oom_adj
    return 0
}

CN_RESTART_HINT="（重启服务后生效）"
[ "${SB_BLOCK_CN_AUTO_RESTART:-0}" = "1" ] && CN_RESTART_HINT=""

# 常见国内公共 DNS：配成这些时 DNS 查询本身仍会回国（不经过 route 规则）
CN_DNS_RE='223\.5\.5\.5|223\.6\.6\.6|119\.29\.29\.29|114\.114\.114\.114|180\.76\.76\.76|1\.12\.12\.12|119\.28\.28\.28|117\.50\.10\.10'

block_cn_urls() {

    if [ -n "${BLOCK_CN_URL:-}" ]; then
        printf '%s\n' "$BLOCK_CN_URL"
        return
    fi

    printf '%s\n' \
        "https://raw.githubusercontent.com/SagerNet/sing-geoip/rule-set/geoip-cn.srs" \
        "https://cdn.jsdelivr.net/gh/SagerNet/sing-geoip@rule-set/geoip-cn.srs"
}

# 校验新规则集：魔数+大小之外，内核存在时再用内核实际加载一遍
# （rule-set match 会完整解析二进制规则集，截断/损坏文件直接报错）。
# 内核不存在（如首次安装顺序）时降级为魔数+大小，不阻断首次开启。
# 校验进程带内存分档值，避免 64MB 机器上与运行中的 sing-box 抢内存。
block_cn_validate() {

    # .srs 是二进制格式，前三字节固定为 SRS
    [ "$(dd if="$1" bs=1 count=3 2>/dev/null)" = "SRS" ] || return 1

    SIZE="$(wc -c < "$1" 2>/dev/null | tr -d ' ')"

    [ -n "$SIZE" ] && [ "$SIZE" -gt 1024 ] && [ "$SIZE" -le "$SRS_MAX_BYTES" ] || return 1

    if [ -x "$BIN" ]; then
        # 校验进程 oom_score_adj=900（高于 sing-box 的分档值），内存
        # 紧张时优先被杀，保运行中的 sing-box；子 shell 内 exec 不丢设置。
        (
            echo 900 > /proc/self/oom_score_adj 2>/dev/null || true
            export GOMEMLIMIT="$(cat "$BASE/gomemlimit" 2>/dev/null || echo 24MiB)"
            exec "$BIN" rule-set match -f binary "$1" 223.5.5.5
        ) >/dev/null 2>&1 || return 1
    fi

    return 0
}

block_cn_download() {

    BLOCK_CN_UNCHANGED=0
    mkdir -p "$RULE_DIR" 2>/dev/null || return 1

    TMPD="$RULE_DIR/.geoip-cn.srs.tmp.$$"

    for U in $(block_cn_urls); do

        rm -f "$TMPD"

        if command -v curl >/dev/null 2>&1; then
            curl -fsSL --max-time 30 --max-filesize "$SRS_MAX_BYTES" -o "$TMPD" "$U" 2>/dev/null || { rm -f "$TMPD"; continue; }
        else
            wget -q -T 30 -O "$TMPD" "$U" 2>/dev/null || { rm -f "$TMPD"; continue; }
        fi

        # 下载大小上限 5MB：curl 已用 --max-filesize，wget/无长度响应靠这里兜底
        _DL_SIZE="$(wc -c < "$TMPD" 2>/dev/null | tr -d ' ')"
        case "$_DL_SIZE" in ''|*[!0-9]*) _DL_SIZE=0 ;; esac
        if [ "$_DL_SIZE" -gt "$SRS_MAX_BYTES" ]; then
            echo "[!] 新规则集超过大小上限（$_DL_SIZE > $SRS_MAX_BYTES 字节，$U），保留现有规则集，尝试下一个源。"
            rm -f "$TMPD"
            continue
        fi

        if ! block_cn_validate "$TMPD"; then
            echo "[!] 新规则集校验失败（$U），保留现有规则集，尝试下一个源。"
            rm -f "$TMPD"
            continue
        fi

        # 内容未变时保留原文件与旧备份，不触发替换或重启。
        _BC_NEW_HASH="$(sha256sum "$TMPD" 2>/dev/null | awk '{print $1}')"
        _BC_OLD_HASH="$(sha256sum "$SRS" 2>/dev/null | awk '{print $1}')"
        if [ -n "$_BC_NEW_HASH" ] && [ "$_BC_NEW_HASH" = "$_BC_OLD_HASH" ]; then
            rm -f "$TMPD"
            BLOCK_CN_UNCHANGED=1
            return 0
        fi

        # 校验通过才替换；现行文件留一份备份，重启失败时可回滚。
        # 备份失败则中止替换，避免换上新文件后无回滚点。
        if [ -s "$SRS" ]; then
            block_cn_atomic_copy "$SRS" "$SRS_BAK" || {
                echo "[!] 备份现有规则集失败，已中止替换。"
                rm -f "$TMPD"
                return 1
            }
        fi

        mv -f "$TMPD" "$SRS" || { rm -f "$TMPD"; return 1; }

        return 0
    done

    rm -f "$TMPD"

    return 1
}

block_cn_write_route() {

    cat > "$ROUTE.tmp.$$" <<ROUTEEOF
{
  "route": {
    "rules": [
      {
        "action": "resolve"
      },
      {
        "action": "reject",
        "ip_is_private": true
      },
      {
        "action": "reject",
        "ip_cidr": ["100.64.0.0/10", "192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "198.18.0.0/15", "240.0.0.0/4", "2001:db8::/32"]
      },
      {
        "action": "reject",
        "rule_set": "geoip-cn"
      }
    ],
    "rule_set": [
      {
        "type": "local",
        "tag": "geoip-cn",
        "format": "binary",
        "path": "$SRS"
      }
    ],
    "final": "direct"
  }
}
ROUTEEOF
    mv -f "$ROUTE.tmp.$$" "$ROUTE" || { rm -f "$ROUTE.tmp.$$"; return 1; }
}

block_cn_status() {

    if [ -f "$ROUTE" ]; then

        echo "回国流量屏蔽：已开启（目标为大陆 IP 的出口流量直接拒绝）"

        if [ -s "$SRS" ]; then
            echo "  规则集：$SRS"
            echo "          更新时间 $(date -r "$SRS" '+%Y-%m-%d %H:%M' 2>/dev/null || echo 未知)，$(wc -c < "$SRS" 2>/dev/null | tr -d ' ') 字节"
            [ -s "$SRS_BAK" ] && echo "          备份：$SRS_BAK（更新/重启失败时自动回滚）"
        else
            echo "  [!] 规则集缺失：$SRS（配置将无法通过校验，建议关闭后重新开启）"
        fi

    else

        echo "回国流量屏蔽：已关闭（大陆目标照常直连）"

    fi

    if [ -f "$DNS_FILE" ] && grep -Eq "$CN_DNS_RE" "$DNS_FILE" 2>/dev/null; then
        echo "  [!] 当前 DNS 是国内地址，DNS 查询本身仍会回国（不经过 route 规则），默认双 DNS 为 1.1.1.1 / 8.8.8.8"
    fi
}

block_cn_backup_route() {
    [ -f "$ROUTE" ] || return 0
    if ! block_cn_atomic_copy "$ROUTE" "$ROUTE.bak" 2>/dev/null; then
        echo "[!] 无法备份 route.json，已中止修改。" >&2
        return 1
    fi
    return 0
}

block_cn_off() {
    block_cn_backup_route || return 1
    if ! rm -f "$ROUTE"; then
        echo "[!] 无法删除 route.json。" >&2
        return 1
    fi
    echo "已关闭${CN_RESTART_HINT}。"
}

block_cn_on() {

    if [ ! -s "$SRS" ]; then

        echo "下载国内 IP 规则集..."

        block_cn_download || {
            echo "规则集下载失败（可用 BLOCK_CN_URL 指定镜像后重试）。"
            return 1
        }
    else
        # 已有规则集也尝试刷新到最新；失败时保留旧文件，不影响开启。
        echo "更新国内 IP 规则集..."
        block_cn_download || echo "[!] 规则集更新失败，继续使用现有文件。"
    fi

    # 覆盖 route.json 前备份（.50）：含用户自定义规则时可找回
    if [ -f "$ROUTE" ] && ! grep -q 'geoip-cn' "$ROUTE" 2>/dev/null; then
        echo "[!] 现有 route.json 不含 geoip-cn（可能有自定义规则），开启将整表覆盖，旧文件备份为 route.json.bak。"
    fi
    block_cn_backup_route || return 1
    block_cn_write_route || return 1

    echo "已开启${CN_RESTART_HINT}。"

    return 0
}

block_cn_menu() {

    block_cn_status

    echo
    printf '%b\n' "${C_BRIGHT_GREEN}1. 开启${C_RESET}"
    printf '%b\n' "${C_ORANGE}2. 关闭${C_RESET}"
    printf '%b\n' "${C_BLUE}3. 更新规则集${C_RESET}"
    printf '%b\n' "${C_RED}0. 返回${C_RESET}"
    echo
    printf '%b' "${C_BRIGHT_MAGENTA}请选择：${C_RESET}"
    read CN_MENU

    case "$CN_MENU" in
        1)
            block_cn_on || return 1
            ;;
        2)
            block_cn_off || return 1
            ;;
        3)
            block_cn_download || { echo "规则集下载失败。"; return 1; }
            echo "规则集已更新${CN_RESTART_HINT}。"
            ;;
        *)
            return 2
            ;;
    esac
}

# 全局操作锁被面板/更新持有时返回 0（.90）：pid+启动时间双校验，
# pid 被复用不误判。cron 据此跳过本轮，与面板更新互斥。
block_cn_global_lock_held() {
    _GLD="$BASE/.global-operation.lock"
    [ -d "$_GLD" ] || return 1
    _GPID="$(cat "$_GLD/pid" 2>/dev/null | tr -d ' \r\n')"
    case "$_GPID" in ''|*[!0-9]*) return 1 ;; esac
    [ "$_GPID" = "$$" ] && return 1
    _GSTART="$(cat "$_GLD/start" 2>/dev/null | tr -d ' \r\n')"
    [ -r "/proc/$_GPID/stat" ] || return 1
    _GCUR="$(awk '{print $22}' "/proc/$_GPID/stat" 2>/dev/null || true)"
    [ -n "$_GSTART" ] && [ "$_GCUR" = "$_GSTART" ]
}

# 每周 cron 刷新：仅开启状态执行；维护锁存在时跳过，避免与更新脚本/
# 配置校验的停机窗口冲突。下载/校验失败不重启、保留旧规则集；
# 更新成功才重启使新规则集生效，重启失败用备份回滚并再次拉起。
block_cn_cron_update() {
    [ -f "$ROUTE" ] || return 0
    # 锚定北京时间周一 04 点（.88）：cron 每小时唤醒，脚本内用 epoch+8h
    # 算北京时间（不依赖 tzdata/机器时区），非窗口直接退出。避免 UTC
    # 机器在北京时间午间刷新重启 sing-box 造成白天短断。
    _BJ_EPOCH=$(( $(date +%s) + 28800 ))
    _BJ_DOW=$(( (_BJ_EPOCH / 86400 + 3) % 7 + 1 ))
    _BJ_HOUR=$(( (_BJ_EPOCH % 86400) / 3600 ))
    # 错过窗口补跑（.92）：上次成功刷新超过 8 天（或无记录且规则集
    # 超过 8 天未更新）时，任意整点唤醒都补跑，不再等下周一。
    _BC_STAMP="$BASE/.geoip-last-update"
    _BC_LAST="$(cat "$_BC_STAMP" 2>/dev/null | tr -d ' \r\n')"
    case "$_BC_LAST" in ''|*[!0-9]*) _BC_LAST=0 ;; esac
    _BC_NOW="$(date +%s)"
    if { [ "$_BJ_DOW" -ne 1 ] || [ "$_BJ_HOUR" -ne 4 ]; }; then
        if [ "$_BC_LAST" -gt 0 ] && [ $((_BC_NOW - _BC_LAST)) -lt 691200 ]; then
            return 0
        fi
        # 无 stamp 的存量机：规则集本身未满 8 天就不补跑（补写
        # stamp），避免升级后立刻多一次下载+重启、失败时每小时重试。
        if [ "$_BC_LAST" -eq 0 ] && [ -s "$SRS" ] &&
           [ -n "$(find "$SRS" -mtime -8 2>/dev/null)" ]; then
            date +%s > "$_BC_STAMP" 2>/dev/null || true
            return 0
        fi
    fi
    if [ -s "$BASE/.maintenance" ]; then
        _MPID="$(cat "$BASE/.maintenance" 2>/dev/null | tr -d ' \r\n')"
        case "$_MPID" in
            ''|*[!0-9]*) ;;
            *)
                if [ -r "/proc/$_MPID/cmdline" ] &&
                   tr '\0' ' ' < "/proc/$_MPID/cmdline" 2>/dev/null |
                   grep -Eq 'sb\.sh|sing-box-manager|block-cn|acme'; then
                    return 0
                fi
                ;;
        esac
    fi
    if block_cn_global_lock_held; then
        echo "面板/更新正在进行，跳过本周 geoip 刷新。"
        return 0
    fi
    block_cn_download || return 1
    if [ "$BLOCK_CN_UNCHANGED" = "1" ]; then
        date +%s > "$BASE/.geoip-last-update" 2>/dev/null || true
        echo "国内 IP 规则集未变化，跳过服务重启。"
        return 0
    fi
    # 下载期间面板可能刚持锁：重启前复查，持锁则不重启，
    # 新规则集已落盘，下次服务重启自然生效。
    if block_cn_global_lock_held; then
        echo "面板/更新正在进行，规则集已更新但跳过重启，下次重启生效。"
        return 0
    fi
    if command -v systemctl >/dev/null 2>&1 &&
       systemctl is-active --quiet sing-box 2>/dev/null; then
        # 重启后 sleep 复查 is-active，仍不活跃才用备份回滚再重启
        systemctl restart sing-box >/dev/null 2>&1 || true
        _CU_OK=0
        for _CU_I in 1 2 3; do
            sleep 1
            if systemctl is-active --quiet sing-box 2>/dev/null; then
                _CU_OK=1
                break
            fi
        done
        if [ "$_CU_OK" = "1" ]; then
            date +%s > "$BASE/.geoip-last-update" 2>/dev/null || true
            block_cn_apply_oom_adj
            return 0
        fi
        if [ -s "$SRS_BAK" ]; then
            block_cn_atomic_copy "$SRS_BAK" "$SRS" || echo "[!] 规则集回滚失败，备份保留在 $SRS_BAK，请手动恢复。" >&2
            systemctl restart sing-box >/dev/null 2>&1 || true
            sleep 2
            systemctl is-active --quiet sing-box 2>/dev/null && block_cn_apply_oom_adj
        fi
        return 1
    elif command -v pgrep >/dev/null 2>&1 && pgrep -f "^$BIN" >/dev/null 2>&1; then
        printf '%s\n' "$$" > "$BASE/.maintenance" 2>/dev/null || true
        kill $(pgrep -f "^$BIN") 2>/dev/null || true
        sleep 1
        if ! block_cn_start_singbox && [ -s "$SRS_BAK" ]; then
            block_cn_atomic_copy "$SRS_BAK" "$SRS" || echo "[!] 规则集回滚失败，备份保留在 $SRS_BAK，请手动恢复。" >&2
            block_cn_start_singbox || true
        fi
        rm -f "$BASE/.maintenance"
    fi
    return 0
}
case "${1:-status}" in
    status)
        block_cn_status
        exit $?
        ;;
    on|off|update|cron-update|menu)
        ;;
    *)
        echo "用法：$0 on|off|update|cron-update|status|menu"
        exit 2
        ;;
esac

# 手动操作也查全局锁（.92）：面板/更新持锁时拒绝并发改 route，
# 但面板自己调用时带 token 放行。cron-update 内部已有跳过逻辑。
if [ "$1" != "cron-update" ] && block_cn_global_lock_held; then
    _BC_TOK="$(cat "$BASE/.global-operation.lock/token" 2>/dev/null | tr -d ' \r\n')"
    if [ -z "${SB_GLOBAL_LOCK_TOKEN:-}" ] || [ "$SB_GLOBAL_LOCK_TOKEN" != "$_BC_TOK" ]; then
        echo "[!] 面板/更新正在进行，请稍后再操作回国流量屏蔽。" >&2
        exit 1
    fi
fi

block_cn_lock_acquire || exit 1

case "$1" in
    cron-update)
        block_cn_cron_update
        _RC=$?
        ;;
    on)
        block_cn_on
        _RC=$?
        ;;
    off)
        block_cn_off
        _RC=$?
        ;;
    update)
        if block_cn_download; then
            echo "规则集已更新。"
            _RC=0
        else
            echo "规则集下载失败。"
            _RC=1
        fi
        ;;
    menu)
        block_cn_menu
        _RC=$?
        ;;
esac

block_cn_lock_release
exit "$_RC"
BLOCKCN

    if [ ! -s "$_BC_TMP" ] || ! sh -n "$_BC_TMP" 2>/dev/null || ! chmod 755 "$_BC_TMP" 2>/dev/null; then
        rm -f "$_BC_TMP"
        echo "[!] 回国屏蔽脚本写入失败。" >&2
        return 1
    fi
    mv -f "$_BC_TMP" "$BASE/block-cn.sh" || {
        rm -f "$_BC_TMP"
        echo "[!] 回国屏蔽脚本替换失败。" >&2
        return 1
    }

    # geoip-cn 每周刷新（北京时间周一 04:17，.88）：cron 每小时唤醒，
    # block-cn.sh 内按北京时间判断窗口，不依赖机器时区/tzdata。
    # 无 crontab 的机器跳过，仍可在面板手动更新。
    if command_exists crontab; then
        _BC_CUR="$BASE/.crontab.cur.$$"
        if sb_cron_read "$_BC_CUR"; then
            (
                grep -vF "block-cn.sh cron-update" "$_BC_CUR" || true
                printf '%s\n' "17 * * * * sh $BASE/block-cn.sh cron-update > /dev/null 2>&1"
            ) | crontab - 2>/dev/null || echo "[!] geoip 每周刷新 cron 写入失败，请手动在面板更新规则集。" >&2
        fi
        rm -f "$_BC_CUR"
    else
        echo "[!] 未找到 crontab，geoip-cn 规则集不会自动每周刷新；请装 cron 或定期在面板 [4→3] 手动更新。" >&2
    fi

    # 同级时机迁移存量 acme reloadcmd（运行时读 gomemlimit/oom-score）
    migrate_acme_reloadcmd 2>/dev/null || true
}

# ==========================================================
# 存量 Argo 清理（.89 起移除 Argo 隧道）
# ==========================================================
# 只清理旧版 Argo 的精确路径 / unit / cron / local.d 条目与严格匹配
# 的进程（本机 $BASE/argo 二进制、$BASE/argo-ctl.sh），不按进程名泛杀
# 用户自备的 cloudflared。任一步失败都不阻断主更新：本函数恒返回 0，
# 调用方亦以 || true 兜底。入站删除后由随后的 rebuild 重新生成
# 五节点订阅与链接。
cleanup_legacy_argo() {
    _CLA_BIN="$BASE/argo"
    _CLA_CTL="$BASE/argo-ctl.sh"
    # 检测清单与删除清单对齐：任一残留（文件/软链/临时文件/备份目录/
    # cron/local.d 行/进程）单独存在也要清理，不能只剩一项就漏掉。
    _CLA_FOUND=0
    for _CLA_F in \
        "$_CLA_BIN" "$_CLA_CTL" \
        "$BASE/argo-mode" "$BASE/argo-domain" "$BASE/argo-fixed-domain" \
        "$BASE/argo-token" "$BASE/argo-cfip" "$BASE/argo-cfport" \
        "$BASE/argo-tunnel.yml" "$BASE/argo-tunnel.json" \
        "$BASE/argo.pid" "$BASE/argo.log" "$BASE/argo-version" \
        "$BASE/argo-probe-status" \
        "$INBOUND_DIR/vless-argo.json" "$INBOUND_DIR/vmess-argo.json" \
        "$INBOUND_DIR/vmess-argo.json.bak" \
        "$INBOUND_DIR/vless-argo.json.tmp" \
        "$LINK_DIR/vless-argo.txt" "$LINK_DIR/vmess-argo.txt" \
        "$BASE/info/vless-argo" "$BASE/info/vmess-argo" \
        /etc/systemd/system/sing-box-argo.service \
        /etc/systemd/system/multi-user.target.wants/sing-box-argo.service; do
        if [ -e "$_CLA_F" ] || [ -L "$_CLA_F" ]; then
            _CLA_FOUND=1
            break
        fi
    done
    if [ "$_CLA_FOUND" != "1" ]; then
        for _CLA_TMP in "$BASE"/.argo-download.* "$BASE"/.argo-auth.* \
            "$BASE"/argo-ctl.sh.tmp.* "$BASE"/argo-probe-status.tmp.* \
            "$BASE"/.argo-backup.*; do
            if [ -e "$_CLA_TMP" ] || [ -L "$_CLA_TMP" ]; then
                _CLA_FOUND=1
                break
            fi
        done
    fi
    if [ "$_CLA_FOUND" != "1" ] && command -v crontab >/dev/null 2>&1 && \
       crontab -l 2>/dev/null | grep -Fq -- "$_CLA_CTL"; then
        _CLA_FOUND=1
    fi
    if [ "$_CLA_FOUND" != "1" ] && [ -f /etc/local.d/sing-box.start ] && \
       grep -Fq -- "$_CLA_CTL start" /etc/local.d/sing-box.start 2>/dev/null; then
        _CLA_FOUND=1
    fi
    # 文件都删了但进程还在（隧道二进制/旧 helper 监督进程）也要清理
    if [ "$_CLA_FOUND" != "1" ] && command -v pgrep >/dev/null 2>&1 && \
       { pgrep -f "^((/bin/)?(sh|ash|bash) )?$_CLA_BIN tunnel( |$)" >/dev/null 2>&1 || \
         pgrep -f "^((/bin/)?(sh|ash|bash) )?$_CLA_CTL( |$)" >/dev/null 2>&1; }; then
        _CLA_FOUND=1
    fi
    [ "$_CLA_FOUND" = "1" ] || return 0

    echo "[+] 检测到旧版 Argo 隧道组件，正在停用并清理（.89 起已移除）..."

    # 先用旧 helper 停隧道（有 timeout 时限时 15s，防旧脚本卡住拖死
    # 更新；无 timeout 时不限时），再逐项兜底
    if [ -x "$_CLA_CTL" ]; then
        if command -v timeout >/dev/null 2>&1; then
            timeout 15 sh "$_CLA_CTL" stop >/dev/null 2>&1 || true
        else
            sh "$_CLA_CTL" stop >/dev/null 2>&1 || true
        fi
    fi
    if systemd_running; then
        systemctl stop sing-box-argo >/dev/null 2>&1 || true
        systemctl disable sing-box-argo >/dev/null 2>&1 || true
    fi
    rm -f /etc/systemd/system/sing-box-argo.service \
        /etc/systemd/system/multi-user.target.wants/sing-box-argo.service 2>/dev/null || true
    if systemd_running; then
        systemctl daemon-reload >/dev/null 2>&1 || true
    fi

    # cron / local.d 只删含本机 argo-ctl.sh 精确路径的行
    if command -v crontab >/dev/null 2>&1 && \
       crontab -l 2>/dev/null | grep -Fq -- "$_CLA_CTL"; then
        _CLA_CUR="$BASE/.crontab.cur.$$"
        if sb_cron_read "$_CLA_CUR"; then
            grep -vF -- "$_CLA_CTL" "$_CLA_CUR" | crontab - 2>/dev/null || true
        fi
        rm -f "$_CLA_CUR"
    fi
    if [ -f /etc/local.d/sing-box.start ] && \
       grep -Fq -- "$_CLA_CTL start" /etc/local.d/sing-box.start 2>/dev/null; then
        _CLA_AL_TMP="/etc/local.d/sing-box.start.sb.$$"
        grep -vF -- "$_CLA_CTL start" /etc/local.d/sing-box.start > "$_CLA_AL_TMP" 2>/dev/null || true
        if [ -f "$_CLA_AL_TMP" ]; then
            cat "$_CLA_AL_TMP" > /etc/local.d/sing-box.start 2>/dev/null || true
        fi
        rm -f "$_CLA_AL_TMP"
    fi

    # 进程：pid 文件先验身份；pkill 只匹配以本机二进制/helper 路径
    # 开头的隧道/监督进程，不按进程名泛杀用户自备的 cloudflared
    _CLA_PID="$(cat "$BASE/argo.pid" 2>/dev/null | tr -d ' \r\n')"
    if [ -n "$_CLA_PID" ] && { sb_pid_is "$_CLA_PID" "argo-ctl" || sb_pid_is "$_CLA_PID" "$_CLA_BIN tunnel"; }; then
        kill "$_CLA_PID" 2>/dev/null || true
    fi
    if command -v pkill >/dev/null 2>&1; then
        pkill -f "^((/bin/)?(sh|ash|bash) )?$_CLA_BIN tunnel( |$)" >/dev/null 2>&1 || true
        pkill -f "^((/bin/)?(sh|ash|bash) )?$_CLA_CTL( |$)" >/dev/null 2>&1 || true
        sleep 2
        # TERM 后仍存活再 KILL（.92），不留占端口的残留隧道进程
        pkill -9 -f "^((/bin/)?(sh|ash|bash) )?$_CLA_BIN tunnel( |$)" >/dev/null 2>&1 || true
        pkill -9 -f "^((/bin/)?(sh|ash|bash) )?$_CLA_CTL( |$)" >/dev/null 2>&1 || true
    fi

    # 文件：逐个精确路径删除，不用通配扫 $BASE（临时文件除外且前缀精确）
    rm -f \
        "$_CLA_BIN" "$_CLA_CTL" \
        "$BASE/argo-mode" "$BASE/argo-domain" "$BASE/argo-fixed-domain" \
        "$BASE/argo-token" "$BASE/argo-cfip" "$BASE/argo-cfport" \
        "$BASE/argo-tunnel.yml" "$BASE/argo-tunnel.json" \
        "$BASE/argo.pid" "$BASE/argo.log" "$BASE/argo-version" \
        "$BASE/argo-probe-status" \
        "$INBOUND_DIR/vless-argo.json" "$INBOUND_DIR/vmess-argo.json" \
        "$INBOUND_DIR/vmess-argo.json.bak" \
        "$INBOUND_DIR/vless-argo.json.tmp" \
        "$LINK_DIR/vless-argo.txt" "$LINK_DIR/vmess-argo.txt" \
        "$BASE/info/vless-argo" "$BASE/info/vmess-argo" 2>/dev/null || true
    for _CLA_TMP in "$BASE"/.argo-download.* "$BASE"/.argo-auth.* \
        "$BASE"/argo-ctl.sh.tmp.* "$BASE"/argo-probe-status.tmp.*; do
        if [ -f "$_CLA_TMP" ] || [ -L "$_CLA_TMP" ]; then
            rm -f "$_CLA_TMP" 2>/dev/null || true
        fi
    done
    for _CLA_BK in "$BASE"/.argo-backup.*; do
        if [ -d "$_CLA_BK" ] && [ ! -L "$_CLA_BK" ]; then
            rm -rf -- "$_CLA_BK" 2>/dev/null || true
        elif [ -e "$_CLA_BK" ] || [ -L "$_CLA_BK" ]; then
            rm -f -- "$_CLA_BK" 2>/dev/null || true
        fi
    done

    # order 里去掉旧入站行（ensure_order 本也会丢弃缺失文件，这里先清干净）
    if [ -f "$BASE/order" ] && grep -Eqx 'vless-argo\.json|vmess-argo\.json' "$BASE/order" 2>/dev/null; then
        _CLA_ORD_TMP="$BASE/order.tmp.$$"
        grep -Evx 'vless-argo\.json|vmess-argo\.json' "$BASE/order" > "$_CLA_ORD_TMP" 2>/dev/null || true
        mv -f "$_CLA_ORD_TMP" "$BASE/order" 2>/dev/null || rm -f "$_CLA_ORD_TMP"
    fi

    echo "[+] 旧版 Argo 组件已清理，订阅将重新生成为五节点。"
    return 0
}

# ==========================================================
# Install management command
# ==========================================================

legacy_cert_path_used() {
    _LC_PATH="$1"
    for _LC_FILE in "$BASE/cert-source.conf" "$BASE/config.json" "$BASE/inbounds"/*.json; do
        [ -f "$_LC_FILE" ] || continue
        grep -Fq "$_LC_PATH" "$_LC_FILE" 2>/dev/null && return 0
    done
    for _LC_LINK in "$BASE/cert"/*; do
        [ -L "$_LC_LINK" ] || continue
        _LC_TARGET="$(readlink -f "$_LC_LINK" 2>/dev/null || readlink "$_LC_LINK" 2>/dev/null || true)"
        case "$_LC_TARGET" in
            "$_LC_PATH"|"$_LC_PATH"/*) return 0 ;;
        esac
    done
    return 1
}

cleanup_legacy_panel() {
    # 批量删除旧面板入口、旧证书临时文件和旧版本遗留文件
    rm -f \
        /usr/local/bin/lsb \
        /usr/local/bin/singbox \
        /usr/local/bin/install-singbox.sh \
        /usr/local/bin/sing-box-edit-config \
        /tmp/sb-cert.sh \
        /tmp/get-acme.sh \
        /tmp/.sb-cert-issue-marker \
        /tmp/.sb-cert-new.crt \
        /tmp/.sb-cert-new.key

    # 更新脚本会下载到 /usr/local/bin/sb.sh.new.$$（旧版）或
    # /usr/local/bin/sb.sh.update.$$（新版）后运行 --update-components；
    # 不能删除正在执行或父进程仍在等待的临时脚本，否则组件更新完成后
    # 主脚本无法 mv 替换（.51 反馈的更新循环失败）。
    for _LC_NEW in /usr/local/bin/sb.sh.new.* /usr/local/bin/sb.sh.update.*; do
        [ -f "$_LC_NEW" ] || continue
        [ "$_LC_NEW" = "$0" ] && continue
        _LC_NPID="${_LC_NEW##*.}"
        case "$_LC_NPID" in
            ''|*[!0-9]*) ;;
            *) kill -0 "$_LC_NPID" 2>/dev/null && continue ;;
        esac
        rm -f "$_LC_NEW"
    done

    if [ -e /root/sb-cert-backup ] && ! legacy_cert_path_used /root/sb-cert-backup; then
        rm -rf /root/sb-cert-backup
    fi
    if [ -e "$BASE/acme-yg" ] && ! legacy_cert_path_used "$BASE/acme-yg"; then
        rm -rf "$BASE/acme-yg"
    fi
}

# 版本比较（点分数字）：$1 < $2 时返回 0
sb_version_lt() {
    awk -v a="$1" -v b="$2" 'BEGIN {
        na = split(a, A, "."); nb = split(b, B, ".")
        n = (na > nb ? na : nb)
        for (i = 1; i <= n; i++) {
            xa = (i <= na ? A[i] : "0"); sub(/[^0-9].*/, "", xa)
            yb = (i <= nb ? B[i] : "0"); sub(/[^0-9].*/, "", yb)
            x = xa + 0; y = yb + 0
            if (x < y) exit 0
            if (x > y) exit 1
        }
        exit 1
    }'
}

download_install_script() {
    _MARKER="${1:-}"
    _DL="/usr/local/bin/sb.sh.new.$$"

    if ! sb_download_capped "https://raw.githubusercontent.com/${DEPLOY_REPO}/main/sb-core.sh?_=$(date +%s)" "$_DL" 2097152; then
        rm -f "$_DL"
        return 1
    fi
    if ! sh -n "$_DL"; then
        rm -f "$_DL"
        return 1
    fi
    if [ -n "$_MARKER" ] && ! grep -q -- "$_MARKER" "$_DL"; then
        rm -f "$_DL"
        return 1
    fi
    if ! grep -q 'SB_CORE_SCRIPT' "$_DL"; then
        rm -f "$_DL"
        return 1
    fi
    _DL_SV="$(sed -n 's/^SCRIPT_VERSION="\([^"]*\)".*/\1/p' "$_DL" 2>/dev/null | head -n 1)"
    if [ -z "$_DL_SV" ]; then
        rm -f "$_DL"
        echo "下载到的脚本版本为空，已拒绝。" >&2
        return 1
    fi
    _CUR_SV="$(sed -n 's/^SCRIPT_VERSION="\([^"]*\)".*/\1/p' /usr/local/bin/sb.sh 2>/dev/null | head -n 1)"
    case "$_CUR_SV" in
        [0-9]*.[0-9]*)
            if [ -n "$_DL_SV" ] && sb_version_lt "$_DL_SV" "$_CUR_SV"; then
                rm -f "$_DL"
                echo "下载到的脚本版本 $_DL_SV 低于当前 $_CUR_SV，已拒绝降级。" >&2
                return 1
            fi
            ;;
    esac
    _DL_BK=""
    if [ -f /usr/local/bin/sb.sh ]; then
        _DL_BK="/usr/local/bin/sb.sh.bak.$$"
        if ! cp -p /usr/local/bin/sb.sh "$_DL_BK" 2>/dev/null; then
            rm -f "$_DL"
            echo "[!] 无法备份当前安装脚本，已取消替换。" >&2
            return 1
        fi
    fi
    if ! chmod +x "$_DL" || ! mv -f "$_DL" /usr/local/bin/sb.sh; then
        rm -f "$_DL"
        if [ -n "$_DL_BK" ] && [ -f "$_DL_BK" ]; then
            if ! cp -p "$_DL_BK" /usr/local/bin/sb.sh 2>/dev/null; then
                echo "[!] 安装脚本替换失败且回滚失败，旧脚本备份保留在 $_DL_BK" >&2
                return 1
            fi
            chmod 755 /usr/local/bin/sb.sh 2>/dev/null || true
            rm -f "$_DL_BK"
        fi
        echo "安装脚本替换失败，已恢复旧脚本。" >&2
        return 1
    fi
    [ -n "$_DL_BK" ] && rm -f "$_DL_BK"
    return 0
}
install_manager() {

    cleanup_legacy_panel

    _SB_ENTRY_TMP="/usr/local/bin/sb.tmp.$$"
    rm -f "$_SB_ENTRY_TMP"
    cat > "$_SB_ENTRY_TMP" <<'EOF'
#!/bin/sh

exec /usr/local/bin/sing-box-manager
EOF

    if ! sh -n "$_SB_ENTRY_TMP" 2>/dev/null || ! chmod 755 "$_SB_ENTRY_TMP" 2>/dev/null || ! mv -f "$_SB_ENTRY_TMP" /usr/local/bin/sb; then
        rm -f "$_SB_ENTRY_TMP"
        echo "[!] sb 入口脚本替换失败。" >&2
        return 1
    fi


    _MGR_TMP="/usr/local/bin/sing-box-manager.tmp.$$"
    rm -f "$_MGR_TMP"
    cat > "$_MGR_TMP" <<'EOF'
#!/bin/sh

BASE="/etc/sing-box"
BIN="/usr/local/bin/sing-box"
DEPLOY_REPO="__DEPLOY_REPO__"
KERNEL_REPO="__KERNEL_REPO__"
KERNEL_REPO_LITE="__KERNEL_REPO_LITE__"
PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:$PATH"
export PATH
# 仅供卸载时清理 .89 前的存量 Argo 残留
ARGO_CTL="$BASE/argo-ctl.sh"
SUB_SCRIPT="$BASE/serve-subscription.sh"
LINK_DIR="$BASE/links"
SUB_DIR="$BASE/subscription"
SUB_INFO="$BASE/subscription.info"
SUB_PORT_FILE="$BASE/sub-port"
SUB_TOKEN_FILE="$BASE/sub-token"
SUB_HTTPS_MARK="$BASE/sub-https"
umask 077
if [ "$(id -u)" != "0" ]; then
    echo "请使用 root 运行。"
    exit 1
fi
WARP_ENDPOINTS_FILE="$BASE/warp-endpoints.json"
WARP_ROUTE_FILE="$BASE/warp-route.json"

# 下载完整性校验：使用 GitHub Release API 返回的 asset digest（sha256:...），
# 或上游发布的 sha256sum.txt。校验不过一律拒绝使用下载文件，避免被篡改的
# 二进制以 root 身份运行。低内存机器上 sha256sum 为流式计算，内存占用可忽略。
sha256_file() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$1" 2>/dev/null | awk '{print $1}'
    elif command -v shasum >/dev/null 2>&1; then
        shasum -a 256 "$1" 2>/dev/null | awk '{print $1}'
    elif command -v openssl >/dev/null 2>&1; then
        openssl dgst -sha256 "$1" 2>/dev/null | sed 's/.*= //'
    else
        return 1
    fi
}

verify_sha256() {
    _VS_FILE="$1"
    _VS_EXPECTED="$(printf '%s' "${2:-}" | sed 's/^sha256://' | tr 'A-F' 'a-f')"
    case "$_VS_EXPECTED" in
        ''|*[!0-9a-f]*)
            echo "[!] 缺少有效的 SHA-256 校验值，已拒绝使用下载文件：$_VS_FILE" >&2
            return 1
            ;;
    esac
    if [ "${#_VS_EXPECTED}" -ne 64 ]; then
        echo "[!] SHA-256 校验值长度异常，已拒绝使用下载文件：$_VS_FILE" >&2
        return 1
    fi
    _VS_ACTUAL="$(sha256_file "$_VS_FILE")"
    _VS_ACTUAL="$(printf '%s' "$_VS_ACTUAL" | tr 'A-F' 'a-f')"
    if [ -z "$_VS_ACTUAL" ]; then
        echo "[!] 无法计算 SHA-256（需要 sha256sum / shasum / openssl），已拒绝使用下载文件。" >&2
        return 1
    fi
    if [ "$_VS_ACTUAL" != "$_VS_EXPECTED" ]; then
        echo "[!] SHA-256 校验失败：$_VS_FILE" >&2
        echo "    期望：$_VS_EXPECTED" >&2
        echo "    实际：$_VS_ACTUAL" >&2
        return 1
    fi
    echo "[+] SHA-256 校验通过：$(basename "$_VS_FILE")"
    return 0
}

kernel_binary_has_gvisor() {
    [ -x "$BIN" ] && [ -r "$BIN" ] || return 2
    LC_ALL=C grep -q -- 'with_gvisor,' "$BIN" 2>/dev/null
    return $?
}

kernel_flavor() {
    _KF=""
    if [ -r "$BASE/kernel-flavor" ]; then
        IFS= read -r _KF < "$BASE/kernel-flavor" || _KF=""
    fi
    case "$_KF" in
        extended-lite|lite)
            printf '%s' "extended-lite"
            return 0
            ;;
    esac

    # 旧版 lite 内核也写 extended；一次性扫描构建标签并缓存，避免反复启动
    # sing-box version 造成 64MB 机器 OOM。
    _KG=""
    if [ -r "$BASE/kernel-gvisor" ]; then
        IFS= read -r _KG < "$BASE/kernel-gvisor" || _KG=""
    fi
    case "$_KG" in
        0|1) ;;
        *)
            kernel_binary_has_gvisor
            _KGRC=$?
            case "$_KGRC" in
                0) _KG=1 ;;
                1) _KG=0 ;;
                *) _KG=1 ;;
            esac
            if [ "$_KGRC" -le 1 ]; then
                printf '%s\n' "$_KG" > "$BASE/kernel-gvisor" 2>/dev/null || true
            fi
            ;;
    esac

    if [ "$_KG" = "0" ]; then
        if [ "$_KF" != "extended-lite" ]; then
            printf '%s\n' "extended-lite" > "$BASE/kernel-flavor" 2>/dev/null || true
        fi
        printf '%s' "extended-lite"
    else
        printf '%s' "extended"
    fi
}

kernel_repo_for_flavor() {
    case "${1:-$(kernel_flavor)}" in
        extended-lite|lite) printf '%s' "$KERNEL_REPO_LITE" ;;
        *) printf '%s' "$KERNEL_REPO" ;;
    esac
}

kernel_display_name() {
    case "${1:-$(kernel_flavor)}" in
        extended-lite|lite) printf '%s' "sing-box-extended-lite" ;;
        *) printf '%s' "sing-box-extended" ;;
    esac
}

load_cert_source() {
    CERT_SNI="$CERT_DEFAULT_SNI"

    if [ -s "$CERT_NAME_FILE" ]; then
        _N="$(sed -n '1p' "$CERT_NAME_FILE" | sed 's/^[[:space:]]*//; s/[[:space:]]*$//')"
        [ -n "$_N" ] && CERT_SNI="$_N"
    fi

    CERT_INSECURE="1"
    cert_apply_name

    [ -f "$CERT_SRC_CONF" ] || return 0
    . "$CERT_SRC_CONF"

    if [ ! -s "$CERT_CRT" ] || [ ! -s "$CERT_KEY" ]; then
        echo "[!] 外部证书文件缺失，已回退脚本自签并保留原 SNI $CERT_SNI。" >&2
        CERT_INSECURE="1"
        cert_apply_name
    elif command -v openssl >/dev/null 2>&1; then
        _CI_ISS="$(openssl x509 -in "$CERT_CRT" -noout -issuer 2>/dev/null | sed 's/^issuer=//')"
        _CI_SUB="$(openssl x509 -in "$CERT_CRT" -noout -subject 2>/dev/null | sed 's/^subject=//')"
        _CI_CA=""
        for _CI_F in /etc/ssl/certs/ca-certificates.crt /etc/ssl/cert.pem /etc/pki/tls/certs/ca-bundle.crt; do
            [ -s "$_CI_F" ] && { _CI_CA="$_CI_F"; break; }
        done
        if [ -n "$_CI_ISS" ] && [ "$_CI_ISS" = "$_CI_SUB" ]; then
            CERT_INSECURE="1"
        elif [ -n "$_CI_CA" ] && openssl verify -CAfile "$_CI_CA" -untrusted "$CERT_CRT" "$CERT_CRT" >/dev/null 2>&1; then
            CERT_INSECURE="0"
        elif [ -n "$_CI_CA" ]; then
            CERT_INSECURE="1"
        fi
    fi
}

systemd_running() {
    [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1
}

singbox_running() {
    if pgrep -f ^$BIN >/dev/null 2>&1; then
        return 0
    fi
    systemd_running && systemctl is-active --quiet sing-box 2>/dev/null
}

# PID 身份校验（.50）：kill/判活前核对 /proc/<pid>/cmdline 含期望特征，
# 防重启后 PID 被复用时误杀无关进程、锁永久假活。cmdline 不可读视为不匹配。
sb_pid_is() {
    case "${1:-}" in ''|*[!0-9]*) return 1 ;; esac
    [ -n "${2:-}" ] || return 1
    [ -r "/proc/$1/cmdline" ] || return 1
    tr '\0' ' ' < "/proc/$1/cmdline" 2>/dev/null | grep -Fq -- "$2"
}

# 按 pid 文件杀进程：身份不符（PID 已复用）则不杀，只清文件。
sb_kill_pidfile() {
    _KP_PID="$(cat "$1" 2>/dev/null | tr -d ' \r\n')"
    if [ -n "$_KP_PID" ] && sb_pid_is "$_KP_PID" "$2"; then
        kill "${3:--9}" "$_KP_PID" 2>/dev/null || true
    fi
    rm -f "$1"
}

# 端口实际占用检测（.50）：读 /proc/net/{tcp,tcp6,udp,udp6} 本地端口，
# 不依赖 ss/netstat（Alpine/BusyBox 兼容）；/proc 不可用时降级 ss。
port_in_use() {
    case "${1:-}" in ''|*[!0-9]*) return 1 ;; esac
    _PU_HEX="$(printf '%04X' "$1" 2>/dev/null)"
    [ -n "$_PU_HEX" ] || return 1
    for _PU_F in /proc/net/tcp /proc/net/tcp6; do
        [ -r "$_PU_F" ] || continue
        awk -v h=":$_PU_HEX" '$2 ~ (h "$") && $4 == "0A" { found=1 } END { exit(found ? 0 : 1) }' "$_PU_F" 2>/dev/null && return 0
    done
    for _PU_F in /proc/net/udp /proc/net/udp6; do
        [ -r "$_PU_F" ] || continue
        awk -v h=":$_PU_HEX" '$2 ~ (h "$") { found=1 } END { exit(found ? 0 : 1) }' "$_PU_F" 2>/dev/null && return 0
    done
    if [ ! -r /proc/net/tcp ] && command -v ss >/dev/null 2>&1; then
        ss -lntu 2>/dev/null | grep -Eq "[:.]$1[[:space:]]" && return 0
    fi
    return 1
}

detect_virtualization() {
    _PVIRT=""

    if command -v systemd-detect-virt >/dev/null 2>&1; then
        _PVIRT="$(systemd-detect-virt 2>/dev/null | head -n 1)"
    elif command -v virt-what >/dev/null 2>&1; then
        _PVIRT="$(virt-what 2>/dev/null | head -n 1)"
    fi

    if [ -z "$_PVIRT" ] && [ -s /run/systemd/container ]; then
        _PVIRT="$(sed -n '1p' /run/systemd/container 2>/dev/null)"
    fi

    if [ -z "$_PVIRT" ] && [ -r /proc/1/environ ]; then
        _PVIRT="$(tr '\0' '\n' < /proc/1/environ 2>/dev/null | sed -n 's/^container=//p' | head -n 1)"
    fi

    if [ -z "$_PVIRT" ] && [ -r /proc/1/cgroup ]; then
        case "$(cat /proc/1/cgroup 2>/dev/null)" in
            *lxc*) _PVIRT="lxc" ;;
            *docker*) _PVIRT="docker" ;;
            *kubepods*) _PVIRT="kubernetes" ;;
            *podman*) _PVIRT="podman" ;;
            *openvz*) _PVIRT="openvz" ;;
        esac
    fi

    if [ -z "$_PVIRT" ] && [ -r /sys/class/dmi/id/product_name ]; then
        case "$(cat /sys/class/dmi/id/product_name 2>/dev/null)" in
            *VirtualBox*) _PVIRT="oracle" ;;
            *VMware*) _PVIRT="vmware" ;;
            *KVM*|*QEMU*|*Virtual*) _PVIRT="kvm" ;;
        esac
    fi

    [ -n "$_PVIRT" ] || _PVIRT="unknown"
    printf '%s' "$_PVIRT"
}

if [ -t 1 ]; then
    C_RESET='\033[0m'
    C_CYAN='\033[36m'
    C_PURPLE='\033[35m'
    C_GREEN='\033[32m'
    C_YELLOW='\033[33m'
    C_RED='\033[31m'
    C_BRIGHT_GREEN='\033[92m'
    C_BLUE='\033[94m'
    C_BRIGHT_MAGENTA='\033[95m'
    C_ORANGE='\033[38;5;208m'
    C_BRIGHT_RED='\033[91m'
    C_BRIGHT_YELLOW='\033[93m'
    C_BRIGHT_CYAN='\033[96m'
    C_PINK='\033[38;5;213m'
    C_VIOLET='\033[38;5;141m'
    C_MINT='\033[38;5;121m'
    C_CORAL='\033[38;5;203m'
    C_GOLD='\033[38;5;220m'
    C_PEACH='\033[38;5;215m'
else
    C_RESET=""
    C_CYAN=""
    C_PURPLE=""
    C_GREEN=""
    C_YELLOW=""
    C_RED=""
    C_BRIGHT_GREEN=""
    C_BLUE=""
    C_BRIGHT_MAGENTA=""
    C_ORANGE=""
    C_BRIGHT_RED=""
    C_BRIGHT_YELLOW=""
    C_BRIGHT_CYAN=""
    C_PINK=""
    C_VIOLET=""
    C_MINT=""
    C_CORAL=""
    C_GOLD=""
    C_PEACH=""
fi

ui_title() {
    printf '\n'
    printf '%b\n' "  ${C_BRIGHT_CYAN}================================================${C_RESET}"
    printf '%b\n' "  ${C_GOLD}             $1${C_RESET}"
    printf '%b\n' "  ${C_BRIGHT_MAGENTA}================================================${C_RESET}"
    printf '\n'
}

menu_line() {
    _ML_COLOR="$1"
    _ML_NUM="$2"
    _ML_TEXT="$3"
    _ML_GAP=" "
    [ "${#_ML_NUM}" -eq 1 ] && _ML_GAP="  "
    printf '%b\n' "${_ML_COLOR}${_ML_NUM}.${_ML_GAP}${_ML_TEXT}${C_RESET}"
}

# 证书来源（与主脚本共用 cert-source.conf / cert-name）
CERT_DIR="$BASE/cert"
CERT_DEFAULT_SNI="www.analog.com"
CERT_SNI="$CERT_DEFAULT_SNI"
CERT_CRT=""
CERT_KEY=""
CERT_INSECURE="1"
CERT_SRC_CONF="$BASE/cert-source.conf"
CERT_NAME_FILE="$BASE/cert-name"

cert_file_base() {
    printf '%s' "$1" | tr ':' '_'
}

cert_apply_name() {
    _BASE_NAME="$(cert_file_base "$CERT_SNI")"
    CERT_CRT="$CERT_DIR/$_BASE_NAME.crt"
    CERT_KEY="$CERT_DIR/$_BASE_NAME.key"
}

load_cert_source

# 内存分档：按有效内存（MemTotal 与 cgroup 上限取小）给 sing-box 定
# GOMEMLIMIT 与 OOM 优先级。64MB 档保持原样（24MiB/800，优先保系统）；
# 128MB 起放宽堆上限减少 GC 抖动，OOM 时优先保主力 sing-box、让
# 次要进程先被杀。结果落盘供 block-cn 等子脚本读取。
sb_memory_tier() {
    _MT_KB=""
    _MT_MEMINFO="${SB_MEMINFO_FILE:-/proc/meminfo}"
    if [ -r "$_MT_MEMINFO" ]; then
        _MT_KB="$(awk '/^MemTotal:/ {print $2; exit}' "$_MT_MEMINFO" 2>/dev/null)"
    fi
    case "$_MT_KB" in ''|*[!0-9]*) _MT_KB="" ;; esac

    _MT_CGROOT="${SB_CGROUP_ROOT:-/sys/fs/cgroup}"
    _MT_FILES="$_MT_CGROOT/memory.max $_MT_CGROOT/memory/memory.limit_in_bytes"
    _MT_CGFILE="${SB_PROC_CGROUP_FILE:-/proc/self/cgroup}"
    if [ -r "$_MT_CGFILE" ]; then
        _MT_P="$(awk -F: '$1=="0" && $2=="" {print $3; exit}' "$_MT_CGFILE" 2>/dev/null)"
        case "$_MT_P" in
            /*)
                while :; do
                    _MT_FILES="$_MT_FILES $_MT_CGROOT${_MT_P%/}/memory.max"
                    [ "$_MT_P" = "/" ] && break
                    _MT_P="${_MT_P%/*}"; [ -n "$_MT_P" ] || _MT_P="/"
                done
                ;;
        esac
        _MT_P="$(awk -F: '$2 ~ /(^|,)memory(,|$)/ {print $3; exit}' "$_MT_CGFILE" 2>/dev/null)"
        case "$_MT_P" in
            /*)
                while :; do
                    _MT_FILES="$_MT_FILES $_MT_CGROOT/memory${_MT_P%/}/memory.limit_in_bytes"
                    [ "$_MT_P" = "/" ] && break
                    _MT_P="${_MT_P%/*}"; [ -n "$_MT_P" ] || _MT_P="/"
                done
                ;;
        esac
    fi
    for _MT_F in $_MT_FILES; do
        [ -r "$_MT_F" ] || continue
        _MT_V="$(tr -d ' \r\n' < "$_MT_F" 2>/dev/null)"
        case "$_MT_V" in ''|max|*[!0-9]*) continue ;; esac
        # v1 无限制时是天文数字，超过 1TB 视为无限制，避免算术溢出
        [ "${#_MT_V}" -gt 12 ] && continue
        _MT_CGKB=$((_MT_V / 1024))
        if [ -z "$_MT_KB" ] || [ "$_MT_CGKB" -lt "$_MT_KB" ]; then
            _MT_KB="$_MT_CGKB"
        fi
    done

    # 阈值按名义内存下界（MemTotal 扣保留）：112/224 MiB。
    # 分档封顶 256MB 档（以 NAT 机为主）：256MB 及以上统一 96MiB。
    if [ -z "$_MT_KB" ] || [ "$_MT_KB" -lt $((112 * 1024)) ]; then
        SB_GOMEMLIMIT="24MiB"; SB_OOM_ADJ="800"
    elif [ "$_MT_KB" -lt $((224 * 1024)) ]; then
        SB_GOMEMLIMIT="48MiB"; SB_OOM_ADJ="-200"
    else
        SB_GOMEMLIMIT="96MiB"; SB_OOM_ADJ="-200"
    fi
    # lite 内核必须与低堆上限配对，避免 OpenVZ/边界 cgroup 下选到
    # 裁剪内核却继承高 GOMEMLIMIT；旧版 lite 的 kernel-gvisor=0 也识别。
    _MT_FLAVOR="$(sed -n '1p' "$BASE/kernel-flavor" 2>/dev/null | tr -d ' \r\n')"
    _MT_GVISOR="$(sed -n '1p' "$BASE/kernel-gvisor" 2>/dev/null | tr -d ' \r\n')"
    case "$_MT_FLAVOR:$_MT_GVISOR" in
        extended-lite:*|lite:*|extended:0) SB_GOMEMLIMIT="24MiB" ;;
    esac
    export GOMEMLIMIT="$SB_GOMEMLIMIT"
    if [ -n "${BASE:-}" ] && [ -d "$BASE" ]; then
        printf '%s\n' "$SB_GOMEMLIMIT" > "$BASE/gomemlimit" 2>/dev/null || true
        printf '%s\n' "$SB_OOM_ADJ" > "$BASE/oom-score" 2>/dev/null || true
    fi
}
sb_memory_tier

# 拉起 sing-box 后补写 OOM adj：读落盘 oom-score，写法同 watchdog。
sb_apply_oom_adj() {
    sleep 1
    _OA="$(cat "$BASE/oom-score" 2>/dev/null | tr -d ' \r\n')"
    case "$_OA" in -*) _OAN="${_OA#-}" ;; *) _OAN="$_OA" ;; esac
    case "$_OAN" in ''|*[!0-9]*) _OA="${SB_OOM_ADJ:-800}" ;; esac
    _OPID="$(pgrep -f "^$BIN" 2>/dev/null | head -n 1)"
    if [ -n "$_OPID" ]; then
        echo "$_OA" > "/proc/$_OPID/oom_score_adj" 2>/dev/null || true
    fi
}

# 原子拷贝（.91）：同目录 tmp + mv 替换。原地 cp 在失败/断电时
# 会截断目标文件；先写临时文件，成功才 rename，失败清 tmp 且
# 原文件不动。仅用于 geoip-cn.srs 备份/回滚，权限统一 600。
sb_atomic_copy() {
    _SAC_TMP="$2.tmp.$$"
    rm -f "$_SAC_TMP" 2>/dev/null || return 1
    if ! cp -f "$1" "$_SAC_TMP" 2>/dev/null; then
        rm -f "$_SAC_TMP"
        return 1
    fi
    if ! chmod 600 "$_SAC_TMP" 2>/dev/null; then
        rm -f "$_SAC_TMP"
        return 1
    fi
    sync "$_SAC_TMP" 2>/dev/null || true
    if ! mv -f "$_SAC_TMP" "$2" 2>/dev/null; then
        rm -f "$_SAC_TMP"
        return 1
    fi
    return 0
}

# geoip-cn.srs 指纹/回滚（与主脚本一致）：菜单 4 换 SRS 后 rebuild
# 校验失败时，仅文件确实变化且有备份才回滚。
sb_srs_fingerprint() {
    _SF="$BASE/rule-set/geoip-cn.srs"
    if [ ! -f "$_SF" ]; then
        printf '%s' "none"
        return 0
    fi
    _SH="$(sha256_file "$_SF" 2>/dev/null)"
    if [ -n "$_SH" ]; then
        printf '%s' "$_SH"
    else
        wc -c < "$_SF" 2>/dev/null | tr -d ' \r\n'
    fi
}

sb_srs_rollback_if_changed() {
    [ "$(sb_srs_fingerprint)" != "$1" ] || return 1
    [ -s "$BASE/rule-set/geoip-cn.srs.bak" ] || return 1
    sb_atomic_copy "$BASE/rule-set/geoip-cn.srs.bak" "$BASE/rule-set/geoip-cn.srs" || return 1
    echo "[!] 已用 geoip-cn.srs.bak 回滚规则集。"
    return 0
}

# 卸载时清理本脚本的 acme 状态：只删域名配置引用 $BASE（证书路径或
# reloadcmd 指向 sing-box）的域名目录；无其他域名残留时才删整个
# ~/.acme.sh 并去掉其续期 cron，用户自备的其他证书不动。
# SB_ACME_HOME 设置时只扫该目录（测试/自定义 acme home）。
uninstall_acme_state() {
    if [ -n "${SB_ACME_HOME:-}" ]; then
        _UA_HOMES="$SB_ACME_HOME"
    else
        _UA_HOMES="${HOME:-/root}/.acme.sh /root/.acme.sh"
    fi
    _UA_SEEN=""
    for _UA_HOME in $_UA_HOMES; do
        [ -d "$_UA_HOME" ] || continue
        case " $_UA_SEEN " in *" $_UA_HOME "*) continue ;; esac
        _UA_SEEN="$_UA_SEEN $_UA_HOME"
        _UA_OURS=0
        _UA_LEFT=0
        for _UA_CONF in "$_UA_HOME"/*/*.conf; do
            [ -f "$_UA_CONF" ] || continue
            if grep -Eq "Le_RealFullChainPath=.*$BASE/acme|Le_ReloadCmd=.*$BASE/\.maintenance" "$_UA_CONF" 2>/dev/null; then
                _UA_OURS=1
                rm -rf "$(dirname "$_UA_CONF")"
            else
                _UA_LEFT=1
            fi
        done
        if [ "$_UA_OURS" = "1" ] && [ "$_UA_LEFT" = "0" ]; then
            rm -rf "$_UA_HOME"
            if command -v crontab >/dev/null 2>&1; then
                _UA_CUR="$BASE/.crontab.cur.$$"
                if sb_cron_read "$_UA_CUR"; then
                    grep -vF -- "${_UA_HOME:-__sb_no_match__}" "$_UA_CUR" | crontab - 2>/dev/null || true
                fi
                rm -f "$_UA_CUR"
            fi
        fi
    done
}

pause() {
    echo
    printf '%b' "${C_BRIGHT_CYAN}按 Enter 继续...${C_RESET}"
    read x
}

ask_yes_no() {

    printf '%b' "${C_BRIGHT_YELLOW}$1 [y/N]: ${C_RESET}"
    read ANSWER

    case "$ANSWER" in
        [yY]|[yY][eE][sS]) return 0 ;;
        *) return 1 ;;
    esac
}

work_dir() {
    # /tmp 在小内存机器上是 tmpfs（内存盘），大文件放进去会触发 OOM 杀掉 SSH 会话
    for d in /var/tmp /root /usr/local/src; do
        mkdir -p "$d" 2>/dev/null || continue
        case "$(df -P "$d" 2>/dev/null | tail -n 1 | awk '{print $1}')" in
            tmpfs*) ;;
            *)
                echo "$d/$1"
                return 0
                ;;
        esac
    done

    echo "/root/$1"
}

# 带大小上限的下载（.50）：curl 用 --max-filesize 硬限；wget 无硬限，
# 下载后查大小超限即删。防异常响应塞爆小磁盘。
sb_download_capped() {
    _DC_URL="$1"; _DC_OUT="$2"; _DC_CAP="$3"
    if command -v curl >/dev/null 2>&1; then
        curl -fL --connect-timeout 15 --max-time 300 --max-filesize "$_DC_CAP" \
            --limit-rate 2m "$_DC_URL" -o "$_DC_OUT"
        _DC_RC=$?
        [ "$_DC_RC" = "0" ] && return 0
        # curl 失败再试 wget（.92）：部分 NAT/镜像环境只有其一能通。
        # 超限（curl 63）不重试，避免 wget 无硬限把大文件拉满磁盘。
        rm -f "$_DC_OUT"
        [ "$_DC_RC" = "63" ] && return 1
        command -v wget >/dev/null 2>&1 || return 1
        echo "[!] curl 下载失败，改用 wget 重试。" >&2
    fi
    wget -q -T 300 --limit-rate=2m "$_DC_URL" -O "$_DC_OUT" || return 1
    _DC_SIZE="$(wc -c < "$_DC_OUT" 2>/dev/null | tr -d ' ')"
    case "$_DC_SIZE" in ''|*[!0-9]*) _DC_SIZE=0 ;; esac
    if [ "$_DC_SIZE" -gt "$_DC_CAP" ]; then
        rm -f "$_DC_OUT"
        echo "[!] 下载文件超过大小上限（$_DC_SIZE > $_DC_CAP 字节），已拒绝。" >&2
        return 1
    fi
    return 0
}






sb_cron_read() {
    _SCR_ERR="$1.err.$$"
    if crontab -l > "$1" 2> "$_SCR_ERR"; then
        rm -f "$_SCR_ERR"
        return 0
    fi
    if grep -qiE 'no crontab|no such file or directory' "$_SCR_ERR" 2>/dev/null; then
        : > "$1"
        rm -f "$_SCR_ERR"
        return 0
    fi
    echo "[!] 读取现有 crontab 失败，已中止 crontab 修改，避免清空其他条目。" >&2
    rm -f "$_SCR_ERR"
    return 1
}

service_stop() {

    if systemd_running; then
        systemctl stop sing-box || return 1
        systemctl stop sing-box-sub >/dev/null 2>&1 || true
    else
        kill $(pgrep -f ^$BIN) 2>/dev/null || true
        # PID 身份校验后再杀，防 PID 复用误杀（.50）
        sb_kill_pidfile "$BASE/.subscription.lock" "serve-subscription.sh" -9
        sb_kill_subscription_child
    fi
    _SST_WAIT=0
    while singbox_running && [ "$_SST_WAIT" -lt 10 ]; do
        sleep 1
        _SST_WAIT=$((_SST_WAIT + 1))
    done
    if singbox_running; then
        echo "[!] sing-box 未能停止。" >&2
        return 1
    fi
    return 0
}

sb_kill_subscription_child() {
    _KSC_PID="$(cat "$BASE/.subscription-httpd.pid" 2>/dev/null | tr -d ' \r\n')"
    if [ -n "$_KSC_PID" ]; then
        if sb_pid_is "$_KSC_PID" "httpd" || sb_pid_is "$_KSC_PID" "openssl"; then
            kill -9 "$_KSC_PID" 2>/dev/null || true
        fi
    fi
    rm -f "$BASE/.subscription-httpd.pid"
}

# 订阅服务存活：systemd 看 unit，非 systemd 看 wrapper 进程身份
subscription_running() {
    if systemd_running; then
        systemctl is-active --quiet sing-box-sub 2>/dev/null
        return $?
    fi
    _SR_PID="$(cat "$BASE/.subscription.lock" 2>/dev/null | tr -d ' \r\n')"
    sb_pid_is "$_SR_PID" "serve-subscription.sh"
}

service_restart() {

    if systemd_running; then
        # reset-failed 清除 StartLimit 锁定，保证面板重启能救活服务（.50）
        systemctl reset-failed sing-box sing-box-sub >/dev/null 2>&1 || true
        systemctl restart sing-box || { echo "[!] systemctl restart sing-box 失败。" >&2; return 1; }
        systemctl restart sing-box-sub >/dev/null 2>&1 || echo "[!] systemctl restart sing-box-sub 失败。" >&2
    else
        kill $(pgrep -f ^$BIN) 2>/dev/null || true
        sb_kill_pidfile "$BASE/.subscription.lock" "serve-subscription.sh" -9
        sb_kill_subscription_child
        _SR_WAIT=0
        while singbox_running && [ "$_SR_WAIT" -lt 10 ]; do
            sleep 1; _SR_WAIT=$((_SR_WAIT + 1))
        done
        if [ -x "$BASE/sing-box-start.sh" ]; then
            nohup "$BASE/sing-box-start.sh" > /dev/null 2>&1 &
        else
            GOMEMLIMIT=$SB_GOMEMLIMIT nohup /usr/local/bin/sing-box run -c /etc/sing-box/config.json > /dev/null 2>&1 &
        fi
        if [ -x "$BASE/serve-subscription.sh" ]; then
            nohup "$BASE/serve-subscription.sh" >/dev/null 2>&1 &
        fi
    fi
    sb_apply_oom_adj
    rm -f "$BASE/.maintenance"
    # 存活复查（.50）：重启后进程不在就明确报错，不再假报成功
    sleep 1
    if ! singbox_running; then
        echo "[!] sing-box 重启后未运行（配置错误或端口被占？），请检查配置与端口占用。" >&2
        return 1
    fi
    if ! subscription_running; then
        echo "[!] 订阅服务重启后未运行（订阅端口被占？），端口释放后会自动恢复。" >&2
        return 1
    fi
    return 0
}

ensure_order() {

    ORDER="$BASE/order"
    TMPO="$BASE/order.tmp.$$"

    : > "$TMPO"

    if [ -f "$ORDER" ]; then

        while IFS= read -r FNAME; do

            [ -n "$FNAME" ] || continue

            [ -s "$BASE/inbounds/$FNAME" ] || continue

            grep -qxF "$FNAME" "$TMPO" || printf '%s\n' "$FNAME" >> "$TMPO"

        done < "$ORDER"
    fi

    for F in "$BASE/inbounds"/*.json; do

        [ -s "$F" ] || continue

        FNAME="$(basename "$F")"

        grep -qxF "$FNAME" "$TMPO" || printf '%s\n' "$FNAME" >> "$TMPO"
    done

    mv -f "$TMPO" "$ORDER"
}


# route.final 有效值校验（.49）：存量 route-final 可能指向已删除的自备
# 出站（outbounds.json 缺失/无此 tag），或在 lite 内核/无 WARP endpoints
# 时指向 wireguard-out；此时实际配置只能回退 direct。面板显示与 rebuild
# 共用本函数，保证显示与实际一致；rebuild 成功后把 route-final 重置为
# 有效值（reset_route_final_if_stale），面板只读显示不改文件。
route_final_raw() {
    sed -n '1p' "$BASE/route-final" 2>/dev/null | tr -d ' \r\n'
}

wireguard_final_supported() {
    [ "$(kernel_flavor)" = "extended-lite" ] && return 1
    [ -s "$WARP_ENDPOINTS_FILE" ] || return 1
    jq -e '.endpoints[]? | select(.tag == "wireguard-out")' \
        "$WARP_ENDPOINTS_FILE" >/dev/null 2>&1
}

effective_route_final() {
    _ERF_RAW="$(route_final_raw)"
    case "$_ERF_RAW" in
        ''|direct)
            printf '%s' "direct"
            ;;
        *[!A-Za-z0-9_-]*)
            echo "[!] route-final 内容不合法（$_ERF_RAW），全局出站回退 direct。" >&2
            printf '%s' "direct"
            ;;
        wireguard-out)
            if wireguard_final_supported; then
                printf '%s' "wireguard-out"
            else
                echo "[!] 全局出站 wireguard-out 不可用（需完整内核且 WARP endpoints 存在），回退 direct。" >&2
                printf '%s' "direct"
            fi
            ;;
        *)
            if [ -f "$BASE/outbounds.json" ] &&
               jq -e --arg t "$_ERF_RAW" '.outbounds[]? | select(.tag == $t)' \
                   "$BASE/outbounds.json" >/dev/null 2>&1; then
                printf '%s' "$_ERF_RAW"
            else
                echo "[!] 全局出站 $_ERF_RAW 不存在（outbounds.json 缺失或无此出站），回退 direct。" >&2
                printf '%s' "direct"
            fi
            ;;
    esac
}

reset_route_final_if_stale() {
    _RRF_RAW="$(route_final_raw)"
    if [ -n "$_RRF_RAW" ] && [ "$_RRF_RAW" != "$1" ]; then
        printf '%s\n' "$1" > "$BASE/route-final" 2>/dev/null || true
        chmod 600 "$BASE/route-final" 2>/dev/null || true
        echo "[!] route-final 已由 $_RRF_RAW 重置为 $1（与实际 route.final 一致）。" >&2
    fi
}

# 含凭据文件权限修复（.49）：入站/链接/订阅/info 等统一 600，目录不变。
# 生成时各写文件处已 chmod，这里在 rebuild/更新时修复存量文件。
fix_credential_perms() {
    for _FCP in "$BASE/inbounds"/*.json "$BASE/links"/*.txt "$BASE/info"/* \
        "$BASE/subscription"/*/clash.yaml "$BASE/subscription"/*/v2ray \
        "$BASE/config.json" "$BASE/subscription.info" "$BASE/sub-token" \
        "$BASE/outbounds.json" "$BASE/route-final" "$WARP_ENDPOINTS_FILE"; do
        [ -f "$_FCP" ] && chmod 600 "$_FCP" 2>/dev/null || true
    done
    # 订阅目录 711：防本机其他用户 ls 出 token 目录名（httpd 以 root 读）
    [ -d "$BASE/subscription" ] && chmod 711 "$BASE/subscription" 2>/dev/null || true
    for _FCD in "$BASE/subscription"/*; do
        [ -d "$_FCD" ] && chmod 711 "$_FCD" 2>/dev/null || true
    done
}

warp_merge_enabled() {
    [ -s "$WARP_ENDPOINTS_FILE" ] && [ -s "$WARP_ROUTE_FILE" ] || return 1
    [ "$(kernel_flavor)" = "extended-lite" ] && return 1
    jq -e '(.endpoints | type == "array" and length > 0)' "$WARP_ENDPOINTS_FILE" >/dev/null 2>&1 || return 1
    if jq -e '(.route.rules | type == "array" and length > 0)' "$WARP_ROUTE_FILE" >/dev/null 2>&1; then
        return 0
    fi
    [ "$(route_final_raw)" = "wireguard-out" ]
}

validate_rebuild_fragments() {
    _VRF_DIR="$1"
    # 这里故意用 -f 而非 -s（.91）：0 字节入站是无效片段，必须让
    # rebuild 失败并保留旧配置，不能静默丢节点；补齐路径才按 -s
    # 把空文件视为缺失重新生成。
    for _VRF_FILE in "$_VRF_DIR"/*.json; do
        [ -f "$_VRF_FILE" ] || continue
        case "$_VRF_FILE" in */vless-argo.json|*/vmess-argo.json) continue ;; esac
        if ! jq -e 'type == "object" and (.type | type == "string") and (.tag | type == "string")' "$_VRF_FILE" >/dev/null 2>&1; then
            echo "配置片段无效：$_VRF_FILE" >&2
            return 1
        fi
    done
    # 重复 tag/端口预检（.92）：合并后 check 才报且信息含糊，
    # 这里先明确指出，避免两入站抢同一端口发布后才发现。
    _VRF_TAGS=""
    _VRF_PORTS=""
    for _VRF_FILE in "$_VRF_DIR"/*.json; do
        [ -s "$_VRF_FILE" ] || continue
        case "$_VRF_FILE" in */vless-argo.json|*/vmess-argo.json) continue ;; esac
        _VRF_TAG="$(jq -r '.tag // empty' "$_VRF_FILE" 2>/dev/null)"
        _VRF_PORT="$(jq -r '.listen_port // empty' "$_VRF_FILE" 2>/dev/null)"
        case " $_VRF_TAGS " in *" $_VRF_TAG "*) echo "入站 tag 重复：$_VRF_TAG" >&2; return 1 ;; esac
        _VRF_TAGS="$_VRF_TAGS $_VRF_TAG"
        case "$_VRF_PORT" in ''|*[!0-9]*) echo "入站 $_VRF_TAG 端口不合法：${_VRF_PORT:-空}" >&2; return 1 ;; esac
        case " $_VRF_PORTS " in *" $_VRF_PORT "*) echo "入站端口重复：$_VRF_PORT" >&2; return 1 ;; esac
        _VRF_PORTS="$_VRF_PORTS $_VRF_PORT"
    done
    if [ -f "$BASE/dns.json" ] && ! jq -e 'type == "object" and (.dns | type == "object")' "$BASE/dns.json" >/dev/null 2>&1; then
        echo "dns.json 解析失败。" >&2
        return 1
    fi
    if warp_merge_enabled; then
        if ! jq -e 'type == "object" and (.endpoints | type == "array")' "$WARP_ENDPOINTS_FILE" >/dev/null 2>&1; then
            echo "warp-endpoints.json 解析失败。" >&2
            return 1
        fi
        if ! jq -e 'type == "object" and (.route | type == "object") and (.route.rules | type == "array")' "$WARP_ROUTE_FILE" >/dev/null 2>&1; then
            echo "warp-route.json 解析失败。" >&2
            return 1
        fi
    fi
    if [ -f "$BASE/outbounds.json" ] && ! jq -e 'type == "object" and (.outbounds | type == "array")' "$BASE/outbounds.json" >/dev/null 2>&1; then
        echo "outbounds.json 解析失败。" >&2
        return 1
    fi
    if [ -f "$BASE/route.json" ] && ! jq -e '.route | type == "object" and (.rules | type == "array" and length > 0) and (.final | type == "string")' "$BASE/route.json" >/dev/null 2>&1; then
        echo "route.json 解析失败。" >&2
        return 1
    fi
    return 0
}

_rebuild_locked() {

    fix_credential_perms

    # dns.json 缺失时补默认 DoH（.92，与主脚本 ensure_default_dns
    # 同口径）：旧版面板直接取消重建，与主脚本行为分叉，用户在
    # 面板改任何东西都失败。写失败才取消。
    if [ ! -s "$BASE/dns.json" ]; then
        if ! jq -n '{dns:{servers:[{type:"https",tag:"dns-1",server:"1.1.1.1",server_port:443,path:"/dns-query",headers:{Host:"cloudflare-dns.com"},tls:{enabled:true,server_name:"cloudflare-dns.com"}},{type:"https",tag:"dns-2",server:"8.8.8.8",server_port:443,path:"/dns-query",headers:{Host:"dns.google"},tls:{enabled:true,server_name:"dns.google"}},{type:"https",tag:"dns-3",server:"9.9.9.10",server_port:443,path:"/dns-query",headers:{Host:"dns10.quad9.net"},tls:{enabled:true,server_name:"dns10.quad9.net"}},{type:"fallback",tag:"dns-fallback",servers:["dns-1","dns-2","dns-3"],strategy:"sequential",timeout:"10s"}],final:"dns-fallback",optimistic:true,timeout:"10s"}}' > "$BASE/dns.json.tmp.$$" 2>/dev/null ||
           ! mv -f "$BASE/dns.json.tmp.$$" "$BASE/dns.json"; then
            rm -f "$BASE/dns.json.tmp.$$"
            echo "缺少 $BASE/dns.json 且补默认 DNS 失败，已取消配置重建。"
            return 1
        fi
        chmod 600 "$BASE/dns.json" 2>/dev/null || true
        echo "[+] dns.json 缺失，已补默认 DoH 配置。"
    fi

    ensure_order

    validate_rebuild_fragments "$BASE/inbounds" || return 1

    INLIST="$BASE/inbounds.list.json"

    # 存量守卫：同主脚本，残留 Argo 入站不进 config；无可用入站时报错。
    set --
    for _RB_F in "$BASE/inbounds"/*.json; do
        [ -s "$_RB_F" ] || continue
        case "$_RB_F" in
            "$BASE/inbounds/vless-argo.json"|"$BASE/inbounds/vmess-argo.json") continue ;;
        esac
        set -- "$@" "$_RB_F"
    done

    if [ "$#" -gt 0 ]; then

        jq -s '.' "$@" > "$INLIST" 2>/dev/null || {
            echo "配置合并失败（inbounds 解析错误）。"
            return 1
        }

    else

        echo "配置合并失败（没有配置文件）。"
        return 1
    fi

    if [ -f "$BASE/dns.json" ]; then

        jq -n \
            --slurpfile dns "$BASE/dns.json" \
            --slurpfile in "$INLIST" \
            '{
                log: {
                    level: "warn",
                    output: "/dev/null",
                    timestamp: true
                },
                dns: $dns[0].dns,
                inbounds: $in[0],
                outbounds: [
                    {
                        type: "direct",
                        tag: "direct"
                    }
                ],
                route: {
                    rules: [
                        {
                            action: "resolve"
                        },
                        {
                            action: "reject",
                            ip_is_private: true
                        },
                        {
                            action: "reject",
                            ip_cidr: ["100.64.0.0/10", "192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "198.18.0.0/15", "240.0.0.0/4", "2001:db8::/32"]
                        }
                    ],
                    final: "direct"
                }
            }' > "$BASE/config.tmp.json"

    else

        jq -n \
            --slurpfile in "$INLIST" \
            '{
                log: {
                    level: "warn",
                    output: "/dev/null",
                    timestamp: true
                },
                inbounds: $in[0],
                outbounds: [
                    {
                        type: "direct",
                        tag: "direct"
                    }
                ],
                route: {
                    rules: [
                        {
                            action: "resolve"
                        },
                        {
                            action: "reject",
                            ip_is_private: true
                        },
                        {
                            action: "reject",
                            ip_cidr: ["100.64.0.0/10", "192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "198.18.0.0/15", "240.0.0.0/4", "2001:db8::/32"]
                        }
                    ],
                    final: "direct"
                }
            }' > "$BASE/config.tmp.json"
    fi

    rm -f "$INLIST"
    chmod 600 "$BASE/config.tmp.json" 2>/dev/null || true

    if [ ! -s "$BASE/config.tmp.json" ]; then
        echo "配置合并失败。"
        return 1
    fi

    # 回国流量屏蔽（route.json 由 block-cn.sh 维护，存在即合并）。合并时
    # 规范化规则头：resolve 首条（域名先解析，IP 类规则才命中）+ 私网/
    # 特殊段拒绝在前，存量旧 route.json 靠这里迁移，不必重开屏蔽。
    if [ -f "$BASE/route.json" ] && grep -q 'geoip-cn' "$BASE/route.json" 2>/dev/null && [ ! -s "$BASE/rule-set/geoip-cn.srs" ]; then
        echo "[!] geoip-cn.srs 缺失，本次重建跳过回国流量屏蔽（其余配置正常）；请在面板 [4] 重新开启补回。" >&2
    elif [ -f "$BASE/route.json" ]; then

        if ! jq -e '.route | type == "object" and (.rules | type == "array" and length > 0) and (.final | type == "string")' "$BASE/route.json" >/dev/null 2>&1; then
            rm -f "$BASE/config.tmp.json"
            echo "route.json 解析失败。"
            return 1
        fi

        if jq --slurpfile r "$BASE/route.json" '
            . + {route: ($r[0].route | .rules = (
                [{action: "resolve"},
                 {action: "reject", ip_is_private: true},
                 {action: "reject", ip_cidr: ["100.64.0.0/10", "192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "198.18.0.0/15", "240.0.0.0/4", "2001:db8::/32"]}]
                + ((.rules // []) | map(select(
                    # 只删与旧规则头完全同形的规则，用户自定义规则保留（.50）
                    (((keys | sort) != ["action"]) or (.action != "resolve"))
                    and (((keys | sort) != ["action", "ip_is_private"]) or (.action != "reject") or (.ip_is_private != true))
                    and (((keys | sort) != ["action", "ip_cidr"]) or (.action != "reject") or (.ip_cidr != ["100.64.0.0/10", "192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "198.18.0.0/15", "240.0.0.0/4", "2001:db8::/32"]))
                  )))
            ))}' "$BASE/config.tmp.json" > "$BASE/config.tmp.route.json" 2>/dev/null; then
            mv -f "$BASE/config.tmp.route.json" "$BASE/config.tmp.json"
        else
            rm -f "$BASE/config.tmp.route.json" "$BASE/config.tmp.json"
            echo "route.json 解析失败。"
            return 1
        fi
    fi

    # 默认启用持久 DNS 缓存，不依赖 WARP 是否启用（.80）。
    if jq --arg cache "$BASE/cache.db" '
        .experimental = ((.experimental // {}) |
            .cache_file = ((.cache_file // {}) |
                .enabled = true |
                .path = $cache |
                .store_dns = true |
                del(.store_rdrc, .rdrc_timeout)))
    ' "$BASE/config.tmp.json" > "$BASE/config.tmp.cache.json" 2>/dev/null; then
        mv -f "$BASE/config.tmp.cache.json" "$BASE/config.tmp.json"
    else
        rm -f "$BASE/config.tmp.cache.json" "$BASE/config.tmp.json"
        echo "DNS 缓存配置合并失败。"
        return 1
    fi

    if warp_merge_enabled; then

        if jq --slurpfile w "$WARP_ENDPOINTS_FILE" --arg cache "$BASE/cache.db" '
            . + {endpoints: ($w[0].endpoints // [])}
            | .experimental = ((.experimental // {}) |
                .cache_file = ((.cache_file // {}) |
                    .enabled = true |
                    .path = $cache |
                    .store_dns = true |
                    del(.store_rdrc, .rdrc_timeout)))
        ' "$BASE/config.tmp.json" > "$BASE/config.tmp.warp.json" 2>/dev/null; then
            mv -f "$BASE/config.tmp.warp.json" "$BASE/config.tmp.json"
        else
            rm -f "$BASE/config.tmp.warp.json" "$BASE/config.tmp.json"
            echo "WARP endpoints 解析失败。"
            return 1
        fi
    fi

    if warp_merge_enabled; then

        if jq --slurpfile w "$WARP_ROUTE_FILE" '
            . as $root
            | (($root.route.rules // []) | to_entries | map(select((.value.rule_set == "geoip-cn") or ((.value.rule_set | type) == "array" and (.value.rule_set | index("geoip-cn")) != null))) | last) as $gel
            | (if $gel == null then null else $gel.key end) as $gi
            | (($w[0].route.rules // []) | map(if (.rule_set | type) == "string" then .rule_set = [.rule_set] else . end)) as $wrraw
            | ((($root.route.rule_set // []) | map(.tag)) + (($w[0].route.rule_set // []) | map(.tag))) as $decl
            | ($wrraw | map(select((.rule_set == null) or ([.rule_set[]? | select(. as $t | ($decl | index($t)) == null)] | length == 0)))) as $wr
            | .route = ((.route // {}) |
                # 只声明已启用服务的规则集（.50）：未启用的不下载、不耦合启动
                .rule_set = ((.rule_set // []) + (($w[0].route.rule_set // []) |
                    map(select(.tag as $t |
                        ([$wr[]? | .rule_set[]?] | index($t)) != null))
                    # claude/gemini 旧第三方源迁移到同源 MetaCubeX（.50）
                    | map(if .url == "https://main.ssss.nyc.mn/claude.srs" then
                              .url = "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/sing/geo/geosite/anthropic.srs"
                          elif .url == "https://main.ssss.nyc.mn/gemini.srs" then
                              .url = "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/sing/geo/geosite/google-gemini.srs"
                          else . end)))) |
                .rules = (
                    ((.rules // []) | .[0:(if $gi == null then 3 else $gi + 1 end)])
                    + $wr
                    + ((.rules // []) | .[(if $gi == null then 3 else $gi + 1 end):])))
        ' "$BASE/config.tmp.json" > "$BASE/config.tmp.warp-route.json" 2>/dev/null; then
            mv -f "$BASE/config.tmp.warp-route.json" "$BASE/config.tmp.json"
        else
            rm -f "$BASE/config.tmp.warp-route.json" "$BASE/config.tmp.json"
            echo "WARP route 解析失败。"
            return 1
        fi
    fi

    # 自备落地出站（可选）：outbounds.json 里的 socks/http 出站并入
    # outbounds，route.final 取 effective_route_final 的有效值：
    # outbounds.json 缺失/出站不存在、或 wireguard-out 在 lite 内核/无
    # endpoints 时回退 direct 并重置 route-final（面板与实际一致）；
    # wireguard-out 有效时即使无 outbounds.json 也生效。
    # 不改写已有分流规则的 outbound（WARP 规则仍走 wireguard-out）。
    _FINAL="$(effective_route_final)"
    if [ -f "$BASE/outbounds.json" ]; then
        if jq --slurpfile o "$BASE/outbounds.json" --arg final "$_FINAL" '
            .outbounds = ((.outbounds // [])
                + (($o[0].outbounds // [])
                   | map(select(.tag != "direct" and .tag != "wireguard-out"))))
            | .route = ((.route // {}) |
                .final = (if ([$final] | inside(
                    ["direct", "wireguard-out"]
                    + [$o[0].outbounds[]?.tag])) then $final else "direct" end))
        ' "$BASE/config.tmp.json" > "$BASE/config.tmp.outbounds.json" 2>/dev/null; then
            mv -f "$BASE/config.tmp.outbounds.json" "$BASE/config.tmp.json"
        else
            rm -f "$BASE/config.tmp.outbounds.json" "$BASE/config.tmp.json"
            echo "自备出站配置解析失败。"
            return 1
        fi
    elif [ "$_FINAL" != "direct" ]; then
        if jq --arg final "$_FINAL" \
            '.route = ((.route // {}) | .final = $final)' \
            "$BASE/config.tmp.json" > "$BASE/config.tmp.outbounds.json" 2>/dev/null; then
            mv -f "$BASE/config.tmp.outbounds.json" "$BASE/config.tmp.json"
        else
            rm -f "$BASE/config.tmp.outbounds.json" "$BASE/config.tmp.json"
            echo "全局出站（route.final）写入失败。"
            return 1
        fi
    fi

    # sing-box 1.14 起 remote rule-set 的 download_detour 已弃用（1.16 移除），
    # 隐式默认 HTTP client 同样弃用。统一迁移为显式 http_clients +
    # route.default_http_client；direct 下载用无 detour 的 client，避免
    # “detour to an empty direct outbound” 被新内核拒绝。
    if jq -e '.route.rule_set[]? | select(.type == "remote")' "$BASE/config.tmp.json" >/dev/null 2>&1; then
        if jq '
            def client_tag($d):
                if $d == "direct" then "direct-download"
                else "download-via-" + $d end;
            .route.rule_set = ((.route.rule_set // []) | map(
                if .type == "remote" and (.download_detour // "") != "" then
                    .http_client = (.http_client // client_tag(.download_detour))
                    | del(.download_detour)
                elif .type == "remote" and (.http_client // "") == "" then
                    .http_client = "direct-download"
                else . end))
            | .http_clients = (((.http_clients // []) + [{tag: "direct-download"}]
                + ([.route.rule_set[]? | .http_client // empty
                    | select(type == "string" and startswith("download-via-"))]
                   | unique | map({tag: ., detour: .[13:]})))
                | unique_by(.tag))
            | .route.default_http_client = (.route.default_http_client // "direct-download")
        ' "$BASE/config.tmp.json" > "$BASE/config.tmp.http-client.json" 2>/dev/null; then
            mv -f "$BASE/config.tmp.http-client.json" "$BASE/config.tmp.json"
        else
            rm -f "$BASE/config.tmp.http-client.json" "$BASE/config.tmp.json"
            echo "rule-set http_client 迁移失败。"
            return 1
        fi
    fi

    if [ -f "$BASE/dns.json" ]; then
        _DNS_FINAL="$(jq -r '.dns.final // .dns.servers[0].tag // empty' "$BASE/dns.json" 2>/dev/null)"
        if [ -n "$_DNS_FINAL" ]; then
            if jq --arg resolver "$_DNS_FINAL" --slurpfile dns "$BASE/dns.json" \
                '.route = ((.route // {}) | .default_domain_resolver = (if (.default_domain_resolver as $r | $r != null and ([$dns[0].dns.servers[]?.tag] | index($r)) != null) then .default_domain_resolver else $resolver end))' \
                "$BASE/config.tmp.json" > "$BASE/config.tmp.resolver.json" 2>/dev/null; then
                mv -f "$BASE/config.tmp.resolver.json" "$BASE/config.tmp.json"
            else
                rm -f "$BASE/config.tmp.resolver.json" "$BASE/config.tmp.json"
                echo "DNS 路由配置合并失败。"
                return 1
            fi
        fi
    fi

    # 与主脚本一致：check 前停掉服务，避免小内存机器同时运行两个 sing-box 进程；
    # 服务原本已停止时也写锁，防止 cron watchdog 在校验期间把它拉起来。
    _MGR_STOPPED=0
    if ! printf '%s\n' "$$" > "$BASE/.maintenance" 2>/dev/null; then
        rm -f "$BASE/config.tmp.json"
        echo "创建维护锁失败，已取消本次配置更新。"
        return 1
    fi
    if singbox_running; then
        service_stop >/dev/null 2>&1 || true
        _MGR_WAIT=0
        while singbox_running && [ "$_MGR_WAIT" -lt 10 ]; do
            sleep 1
            _MGR_WAIT=$((_MGR_WAIT + 1))
        done
        if singbox_running; then
            service_restart >/dev/null 2>&1 || true
            rm -f "$BASE/config.tmp.json"
            echo "sing-box 未能正常停止，已保留原配置。"
            return 1
        fi
        _MGR_STOPPED=1
    fi

    if command -v timeout >/dev/null 2>&1; then
        timeout 60 "$BIN" check -c "$BASE/config.tmp.json"
        _CHK_RC=$?
    else
        "$BIN" check -c "$BASE/config.tmp.json"
        _CHK_RC=$?
    fi
    if [ "$_CHK_RC" != "0" ]; then
        rm -f "$BASE/config.tmp.json"
        if [ "$_MGR_STOPPED" = "1" ]; then
            service_restart >/dev/null 2>&1 || true
        else
            rm -f "$BASE/.maintenance"
        fi
        echo "配置校验失败，已保留原配置。"
        return 1
    fi

    _CFG_BAK=""
    if [ -f "$BASE/config.json" ]; then
        _CFG_BAK="$BASE/.config.json.bak.$$"
        cp -p "$BASE/config.json" "$_CFG_BAK" 2>/dev/null || _CFG_BAK=""
    fi
    if ! mv "$BASE/config.tmp.json" "$BASE/config.json"; then
        rm -f "$BASE/config.tmp.json" "$_CFG_BAK"
        if [ "${_MGR_STOPPED:-0}" = "1" ]; then service_restart >/dev/null 2>&1 || true; else rm -f "$BASE/.maintenance"; fi
        echo "配置写入失败，已保留原配置。" >&2
        return 1
    fi
    if ! chmod 600 "$BASE/config.json"; then
        echo "配置权限设置失败，正在恢复原配置。" >&2
        if [ -n "$_CFG_BAK" ] && [ -f "$_CFG_BAK" ]; then
            cp -p "$_CFG_BAK" "$BASE/config.json" 2>/dev/null && rm -f "$_CFG_BAK" || echo "[!] 原配置恢复失败，备份保留在 $_CFG_BAK" >&2
        fi
        if [ "${_MGR_STOPPED:-0}" = "1" ]; then service_restart >/dev/null 2>&1 || true; else rm -f "$BASE/.maintenance"; fi
        return 1
    fi
    reset_route_final_if_stale "$_FINAL"

    if [ -x "$BASE/generate-links.sh" ]; then
        if ! "$BASE/generate-links.sh" >/dev/null; then
            echo "[!] 链接/订阅生成失败，正在恢复原配置。" >&2
            if [ -n "${_CFG_BAK:-}" ] && [ -f "$_CFG_BAK" ]; then
                cp -p "$_CFG_BAK" "$BASE/config.json" 2>/dev/null && rm -f "$_CFG_BAK" || echo "[!] 原配置恢复失败，备份保留在 $_CFG_BAK" >&2
            fi
            if [ "${_MGR_STOPPED:-0}" = "1" ]; then
                service_restart >/dev/null 2>&1 || true
            else
                rm -f "$BASE/.maintenance"
            fi
            return 1
        fi
    fi
    [ -n "${_CFG_BAK:-}" ] && rm -f "$_CFG_BAK"
    return 0
}




rebuild_lock_acquire() {
    _RBL_DIR="$BASE/.rebuild.lock"
    _RBL_TRIES=0
    _RBL_MY_START="$(awk '{print $22}' "/proc/$$/stat" 2>/dev/null || true)"
    while ! mkdir "$_RBL_DIR" 2>/dev/null; do
        _RBL_PID="$(cat "$_RBL_DIR/pid" 2>/dev/null | tr -d ' \r\n')"
        _RBL_SAVED="$(sed -n '1p' "$_RBL_DIR/start" 2>/dev/null | tr -d ' \r\n')"
        case "$_RBL_PID" in
            ''|*[!0-9]*)
                _RBL_TRIES=$((_RBL_TRIES + 1))
                if [ "$_RBL_TRIES" -ge 3 ]; then
                    _STALE_L="$_RBL_DIR.stale.$$"
                    if mv "$_RBL_DIR" "$_STALE_L" 2>/dev/null; then
                        if [ "$(cat "$_STALE_L/pid" 2>/dev/null | tr -d ' \r\n')" = "$_RBL_PID" ]; then
                            rm -rf "$_STALE_L"
                        else
                            mv "$_STALE_L" "$_RBL_DIR" 2>/dev/null || true
                            sleep 1
                        fi
                    fi
                    continue
                fi
                ;;
            *)
                if [ -n "$_RBL_SAVED" ]; then
                    _RBL_NOW="$(awk '{print $22}' "/proc/$_RBL_PID/stat" 2>/dev/null || true)"
                    if [ -z "$_RBL_NOW" ] || [ "$_RBL_NOW" != "$_RBL_SAVED" ]; then
                        _STALE_L="$_RBL_DIR.stale.$$"
                        if mv "$_RBL_DIR" "$_STALE_L" 2>/dev/null; then
                            if [ "$(cat "$_STALE_L/pid" 2>/dev/null | tr -d ' \r\n')" = "$_RBL_PID" ]; then
                                rm -rf "$_STALE_L"
                            else
                                mv "$_STALE_L" "$_RBL_DIR" 2>/dev/null || true
                                sleep 1
                            fi
                        fi
                        continue
                    fi
                elif ! kill -0 "$_RBL_PID" 2>/dev/null; then
                    _STALE_L="$_RBL_DIR.stale.$$"
                    if mv "$_RBL_DIR" "$_STALE_L" 2>/dev/null; then
                        if [ "$(cat "$_STALE_L/pid" 2>/dev/null | tr -d ' \r\n')" = "$_RBL_PID" ]; then
                            rm -rf "$_STALE_L"
                        else
                            mv "$_STALE_L" "$_RBL_DIR" 2>/dev/null || true
                            sleep 1
                        fi
                    fi
                    continue
                fi
                _RBL_TRIES=$((_RBL_TRIES + 1))
                ;;
        esac
        if [ "$_RBL_TRIES" -ge 30 ]; then
            echo "[!] 等待配置重建锁超时，本次保留旧配置。" >&2
            return 1
        fi
        sleep 1
    done
    printf '%s\n' "$$" > "$_RBL_DIR/pid" 2>/dev/null || true
    [ -n "$_RBL_MY_START" ] && printf '%s\n' "$_RBL_MY_START" > "$_RBL_DIR/start" 2>/dev/null || true
    return 0
}
rebuild_lock_release() {
    _RBL_REL_PID="$(cat "$BASE/.rebuild.lock/pid" 2>/dev/null | tr -d ' \r\n')"
    _RBL_REL_START="$(cat "$BASE/.rebuild.lock/start" 2>/dev/null | tr -d ' \r\n')"
    _RBL_MY_START="$(awk '{print $22}' "/proc/$$/stat" 2>/dev/null || true)"
    [ "$_RBL_REL_PID" = "$$" ] || return 0
    if [ -z "$_RBL_REL_START" ] || [ -z "$_RBL_MY_START" ] || [ "$_RBL_REL_START" = "$_RBL_MY_START" ]; then
        rm -rf "$BASE/.rebuild.lock"
    fi
}
rebuild() {
    rebuild_lock_acquire || return 1
    _rebuild_locked
    _RBRC=$?
    rebuild_lock_release
    return "$_RBRC"
}


normalize_uint() {
    _NU="${1:-}"
    case "$_NU" in
        ''|*[!0-9]*) printf '%s' "$_NU"; return 0 ;;
    esac
    _NU="$(printf '%s' "$_NU" | sed 's/^0*//')"
    [ -n "$_NU" ] || _NU=0
    printf '%s' "$_NU"
}
is_ipv4_address() {
    case "$1" in
        ''|*[!0-9.]*|.*|*.|*..*) return 1 ;;
    esac
    _OLD_IFS="$IFS"
    IFS=.
    set -- $1
    IFS="$_OLD_IFS"
    [ "$#" -eq 4 ] || return 1
    for _OCT in "$@"; do
        [ -n "$_OCT" ] || return 1
        [ "$_OCT" -le 255 ] 2>/dev/null || return 1
    done
    return 0
}

ipv6_valid() {
    _IP6="${1:-}"
    case "$_IP6" in ''|*[!0-9A-Fa-f:.]*) return 1 ;; esac
    _IP6="$(printf '%s' "$_IP6" | tr 'A-F' 'a-f')"
    printf '%s\n' "$_IP6" | awk -F: '
    {
        if (index($0, ":::") > 0) exit 1
        if (index($0, ".") > 0) exit 1
        n = split($0, parts, "::")
        if (n > 2) exit 1
        total = 0
        if (n == 2) {
            if (parts[1] != "") {
                m = split(parts[1], a, ":")
                for (i = 1; i <= m; i++) if (length(a[i]) < 1 || length(a[i]) > 4) exit 1
                total += m
            }
            if (parts[2] != "") {
                m = split(parts[2], b, ":")
                for (i = 1; i <= m; i++) if (length(b[i]) < 1 || length(b[i]) > 4) exit 1
                total += m
            }
            if (total >= 8) exit 1
        } else {
            m = split($0, a, ":")
            if (m != 8) exit 1
            for (i = 1; i <= m; i++) if (length(a[i]) < 1 || length(a[i]) > 4) exit 1
        }
        exit 0
    }'
}
public_ip_valid() {
    _PIP="${1:-}"
    case "$_PIP" in
        *:*)
            ipv6_valid "$_PIP" || return 1
            _PL="$(printf '%s' "$_PIP" | tr 'A-F' 'a-f')"
            case "$_PL" in
                ::|::1|fc*|fd*|fe8*|fe9*|fea*|feb*|ff*|2001:db8:*) return 1 ;;
            esac
            return 0
            ;;
    esac
    is_ipv4_address "$_PIP" || return 1
    printf '%s\n' "$_PIP" | awk -F. '{
        if ($1==0 || $1==10 || $1==127 || $1>=224) exit 1
        if ($1==100 && $2>=64 && $2<=127) exit 1
        if ($1==169 && $2==254) exit 1
        if ($1==172 && $2>=16 && $2<=31) exit 1
        if ($1==192 && $2==168) exit 1
        if ($1==192 && $2==0 && ($3==0 || $3==2)) exit 1
        if ($1==198 && ($2==18 || $2==19)) exit 1
        if ($1==198 && $2==51 && $3==100) exit 1
        if ($1==203 && $2==0 && $3==113) exit 1
        exit 0
    }' || return 1
    return 0
}

client_detect_ipv4() {
    for _U in https://api.ipify.org https://ipv4.icanhazip.com https://ipinfo.io/ip; do
        _A="$(curl -4 -fsSL --max-time 5 "$_U" 2>/dev/null | tr -d ' \r\n' || true)"
        public_ip_valid "$_A" || continue
        printf '%s' "$_A"
        return 0
    done
    return 1
}

client_detect_ipv6() {
    for _U in https://api.ipify.org https://ipv6.icanhazip.com https://ipinfo.io/ip; do
        _A="$(curl -6 -fsSL --max-time 5 "$_U" 2>/dev/null | tr -d ' \r\n' || true)"
        public_ip_valid "$_A" || continue
        printf '%s' "$_A"
        return 0
    done
    return 1
}

# ISO 3166-1 alpha-2 country code -> common English name (tzdata iso3166.tab)
panel_country_name() {
    case "$1" in
        AD) printf '%s' "Andorra" ;;
        AE) printf '%s' "United Arab Emirates" ;;
        AF) printf '%s' "Afghanistan" ;;
        AG) printf '%s' "Antigua & Barbuda" ;;
        AI) printf '%s' "Anguilla" ;;
        AL) printf '%s' "Albania" ;;
        AM) printf '%s' "Armenia" ;;
        AO) printf '%s' "Angola" ;;
        AQ) printf '%s' "Antarctica" ;;
        AR) printf '%s' "Argentina" ;;
        AS) printf '%s' "Samoa (American)" ;;
        AT) printf '%s' "Austria" ;;
        AU) printf '%s' "Australia" ;;
        AW) printf '%s' "Aruba" ;;
        AX) printf '%s' "Åland Islands" ;;
        AZ) printf '%s' "Azerbaijan" ;;
        BA) printf '%s' "Bosnia & Herzegovina" ;;
        BB) printf '%s' "Barbados" ;;
        BD) printf '%s' "Bangladesh" ;;
        BE) printf '%s' "Belgium" ;;
        BF) printf '%s' "Burkina Faso" ;;
        BG) printf '%s' "Bulgaria" ;;
        BH) printf '%s' "Bahrain" ;;
        BI) printf '%s' "Burundi" ;;
        BJ) printf '%s' "Benin" ;;
        BL) printf '%s' "St Barthelemy" ;;
        BM) printf '%s' "Bermuda" ;;
        BN) printf '%s' "Brunei" ;;
        BO) printf '%s' "Bolivia" ;;
        BQ) printf '%s' "Caribbean NL" ;;
        BR) printf '%s' "Brazil" ;;
        BS) printf '%s' "Bahamas" ;;
        BT) printf '%s' "Bhutan" ;;
        BV) printf '%s' "Bouvet Island" ;;
        BW) printf '%s' "Botswana" ;;
        BY) printf '%s' "Belarus" ;;
        BZ) printf '%s' "Belize" ;;
        CA) printf '%s' "Canada" ;;
        CC) printf '%s' "Cocos (Keeling) Islands" ;;
        CD) printf '%s' "Democratic Republic of the Congo" ;;
        CF) printf '%s' "Central African Rep." ;;
        CG) printf '%s' "Republic of the Congo" ;;
        CH) printf '%s' "Switzerland" ;;
        CI) printf '%s' "Côte d'Ivoire" ;;
        CK) printf '%s' "Cook Islands" ;;
        CL) printf '%s' "Chile" ;;
        CM) printf '%s' "Cameroon" ;;
        CN) printf '%s' "China" ;;
        CO) printf '%s' "Colombia" ;;
        CR) printf '%s' "Costa Rica" ;;
        CU) printf '%s' "Cuba" ;;
        CV) printf '%s' "Cape Verde" ;;
        CW) printf '%s' "Curaçao" ;;
        CX) printf '%s' "Christmas Island" ;;
        CY) printf '%s' "Cyprus" ;;
        CZ) printf '%s' "Czech Republic" ;;
        DE) printf '%s' "Germany" ;;
        DJ) printf '%s' "Djibouti" ;;
        DK) printf '%s' "Denmark" ;;
        DM) printf '%s' "Dominica" ;;
        DO) printf '%s' "Dominican Republic" ;;
        DZ) printf '%s' "Algeria" ;;
        EC) printf '%s' "Ecuador" ;;
        EE) printf '%s' "Estonia" ;;
        EG) printf '%s' "Egypt" ;;
        EH) printf '%s' "Western Sahara" ;;
        ER) printf '%s' "Eritrea" ;;
        ES) printf '%s' "Spain" ;;
        ET) printf '%s' "Ethiopia" ;;
        FI) printf '%s' "Finland" ;;
        FJ) printf '%s' "Fiji" ;;
        FK) printf '%s' "Falkland Islands" ;;
        FM) printf '%s' "Micronesia" ;;
        FO) printf '%s' "Faroe Islands" ;;
        FR) printf '%s' "France" ;;
        GA) printf '%s' "Gabon" ;;
        GB) printf '%s' "United Kingdom" ;;
        GD) printf '%s' "Grenada" ;;
        GE) printf '%s' "Georgia" ;;
        GF) printf '%s' "French Guiana" ;;
        GG) printf '%s' "Guernsey" ;;
        GH) printf '%s' "Ghana" ;;
        GI) printf '%s' "Gibraltar" ;;
        GL) printf '%s' "Greenland" ;;
        GM) printf '%s' "Gambia" ;;
        GN) printf '%s' "Guinea" ;;
        GP) printf '%s' "Guadeloupe" ;;
        GQ) printf '%s' "Equatorial Guinea" ;;
        GR) printf '%s' "Greece" ;;
        GS) printf '%s' "South Georgia & the South Sandwich Islands" ;;
        GT) printf '%s' "Guatemala" ;;
        GU) printf '%s' "Guam" ;;
        GW) printf '%s' "Guinea-Bissau" ;;
        GY) printf '%s' "Guyana" ;;
        HK) printf '%s' "Hong Kong" ;;
        HM) printf '%s' "Heard Island & McDonald Islands" ;;
        HN) printf '%s' "Honduras" ;;
        HR) printf '%s' "Croatia" ;;
        HT) printf '%s' "Haiti" ;;
        HU) printf '%s' "Hungary" ;;
        ID) printf '%s' "Indonesia" ;;
        IE) printf '%s' "Ireland" ;;
        IL) printf '%s' "Israel" ;;
        IM) printf '%s' "Isle of Man" ;;
        IN) printf '%s' "India" ;;
        IO) printf '%s' "British Indian Ocean Territory" ;;
        IQ) printf '%s' "Iraq" ;;
        IR) printf '%s' "Iran" ;;
        IS) printf '%s' "Iceland" ;;
        IT) printf '%s' "Italy" ;;
        JE) printf '%s' "Jersey" ;;
        JM) printf '%s' "Jamaica" ;;
        JO) printf '%s' "Jordan" ;;
        JP) printf '%s' "Japan" ;;
        KE) printf '%s' "Kenya" ;;
        KG) printf '%s' "Kyrgyzstan" ;;
        KH) printf '%s' "Cambodia" ;;
        KI) printf '%s' "Kiribati" ;;
        KM) printf '%s' "Comoros" ;;
        KN) printf '%s' "St Kitts & Nevis" ;;
        KP) printf '%s' "North Korea" ;;
        KR) printf '%s' "South Korea" ;;
        KW) printf '%s' "Kuwait" ;;
        KY) printf '%s' "Cayman Islands" ;;
        KZ) printf '%s' "Kazakhstan" ;;
        LA) printf '%s' "Laos" ;;
        LB) printf '%s' "Lebanon" ;;
        LC) printf '%s' "St Lucia" ;;
        LI) printf '%s' "Liechtenstein" ;;
        LK) printf '%s' "Sri Lanka" ;;
        LR) printf '%s' "Liberia" ;;
        LS) printf '%s' "Lesotho" ;;
        LT) printf '%s' "Lithuania" ;;
        LU) printf '%s' "Luxembourg" ;;
        LV) printf '%s' "Latvia" ;;
        LY) printf '%s' "Libya" ;;
        MA) printf '%s' "Morocco" ;;
        MC) printf '%s' "Monaco" ;;
        MD) printf '%s' "Moldova" ;;
        ME) printf '%s' "Montenegro" ;;
        MF) printf '%s' "St Martin (French)" ;;
        MG) printf '%s' "Madagascar" ;;
        MH) printf '%s' "Marshall Islands" ;;
        MK) printf '%s' "North Macedonia" ;;
        ML) printf '%s' "Mali" ;;
        MM) printf '%s' "Myanmar (Burma)" ;;
        MN) printf '%s' "Mongolia" ;;
        MO) printf '%s' "Macau" ;;
        MP) printf '%s' "Northern Mariana Islands" ;;
        MQ) printf '%s' "Martinique" ;;
        MR) printf '%s' "Mauritania" ;;
        MS) printf '%s' "Montserrat" ;;
        MT) printf '%s' "Malta" ;;
        MU) printf '%s' "Mauritius" ;;
        MV) printf '%s' "Maldives" ;;
        MW) printf '%s' "Malawi" ;;
        MX) printf '%s' "Mexico" ;;
        MY) printf '%s' "Malaysia" ;;
        MZ) printf '%s' "Mozambique" ;;
        NA) printf '%s' "Namibia" ;;
        NC) printf '%s' "New Caledonia" ;;
        NE) printf '%s' "Niger" ;;
        NF) printf '%s' "Norfolk Island" ;;
        NG) printf '%s' "Nigeria" ;;
        NI) printf '%s' "Nicaragua" ;;
        NL) printf '%s' "Netherlands" ;;
        NO) printf '%s' "Norway" ;;
        NP) printf '%s' "Nepal" ;;
        NR) printf '%s' "Nauru" ;;
        NU) printf '%s' "Niue" ;;
        NZ) printf '%s' "New Zealand" ;;
        OM) printf '%s' "Oman" ;;
        PA) printf '%s' "Panama" ;;
        PE) printf '%s' "Peru" ;;
        PF) printf '%s' "French Polynesia" ;;
        PG) printf '%s' "Papua New Guinea" ;;
        PH) printf '%s' "Philippines" ;;
        PK) printf '%s' "Pakistan" ;;
        PL) printf '%s' "Poland" ;;
        PM) printf '%s' "St Pierre & Miquelon" ;;
        PN) printf '%s' "Pitcairn" ;;
        PR) printf '%s' "Puerto Rico" ;;
        PS) printf '%s' "Palestine" ;;
        PT) printf '%s' "Portugal" ;;
        PW) printf '%s' "Palau" ;;
        PY) printf '%s' "Paraguay" ;;
        QA) printf '%s' "Qatar" ;;
        RE) printf '%s' "Réunion" ;;
        RO) printf '%s' "Romania" ;;
        RS) printf '%s' "Serbia" ;;
        RU) printf '%s' "Russia" ;;
        RW) printf '%s' "Rwanda" ;;
        SA) printf '%s' "Saudi Arabia" ;;
        SB) printf '%s' "Solomon Islands" ;;
        SC) printf '%s' "Seychelles" ;;
        SD) printf '%s' "Sudan" ;;
        SE) printf '%s' "Sweden" ;;
        SG) printf '%s' "Singapore" ;;
        SH) printf '%s' "St Helena" ;;
        SI) printf '%s' "Slovenia" ;;
        SJ) printf '%s' "Svalbard & Jan Mayen" ;;
        SK) printf '%s' "Slovakia" ;;
        SL) printf '%s' "Sierra Leone" ;;
        SM) printf '%s' "San Marino" ;;
        SN) printf '%s' "Senegal" ;;
        SO) printf '%s' "Somalia" ;;
        SR) printf '%s' "Suriname" ;;
        SS) printf '%s' "South Sudan" ;;
        ST) printf '%s' "Sao Tome & Principe" ;;
        SV) printf '%s' "El Salvador" ;;
        SX) printf '%s' "St Maarten (Dutch)" ;;
        SY) printf '%s' "Syria" ;;
        SZ) printf '%s' "Eswatini" ;;
        TC) printf '%s' "Turks & Caicos Is" ;;
        TD) printf '%s' "Chad" ;;
        TF) printf '%s' "French S. Terr." ;;
        TG) printf '%s' "Togo" ;;
        TH) printf '%s' "Thailand" ;;
        TJ) printf '%s' "Tajikistan" ;;
        TK) printf '%s' "Tokelau" ;;
        TL) printf '%s' "East Timor" ;;
        TM) printf '%s' "Turkmenistan" ;;
        TN) printf '%s' "Tunisia" ;;
        TO) printf '%s' "Tonga" ;;
        TR) printf '%s' "Turkey" ;;
        TT) printf '%s' "Trinidad & Tobago" ;;
        TV) printf '%s' "Tuvalu" ;;
        TW) printf '%s' "Taiwan" ;;
        TZ) printf '%s' "Tanzania" ;;
        UA) printf '%s' "Ukraine" ;;
        UG) printf '%s' "Uganda" ;;
        UM) printf '%s' "US minor outlying islands" ;;
        US) printf '%s' "United States" ;;
        UY) printf '%s' "Uruguay" ;;
        UZ) printf '%s' "Uzbekistan" ;;
        VA) printf '%s' "Vatican City" ;;
        VC) printf '%s' "St Vincent" ;;
        VE) printf '%s' "Venezuela" ;;
        VG) printf '%s' "Virgin Islands (UK)" ;;
        VI) printf '%s' "Virgin Islands (US)" ;;
        VN) printf '%s' "Vietnam" ;;
        VU) printf '%s' "Vanuatu" ;;
        WF) printf '%s' "Wallis & Futuna" ;;
        WS) printf '%s' "Samoa (western)" ;;
        YE) printf '%s' "Yemen" ;;
        YT) printf '%s' "Mayotte" ;;
        ZA) printf '%s' "South Africa" ;;
        ZM) printf '%s' "Zambia" ;;
        ZW) printf '%s' "Zimbabwe" ;;
        UK) printf '%s' "United Kingdom" ;;
        *) printf '%s' "$1" ;;
    esac
}

panel_normalize_location() {
    _PNL_LOC="$1"
    _PNL_COUNTRY="${_PNL_LOC%%,*}"
    case "$_PNL_COUNTRY" in
        [A-Z][A-Z])
            _PNL_FULL="$(panel_country_name "$_PNL_COUNTRY")"
            printf '%s%s' "$_PNL_FULL" "${_PNL_LOC#"$_PNL_COUNTRY"}"
            ;;
        *) printf '%s' "$_PNL_LOC" ;;
    esac
}

panel_location_fields() {
    _PLF_LOC="$1"
    case "$_PLF_LOC" in
        ''|未知) printf '0'; return 0 ;;
    esac
    _PLF_N=1
    _PLF_REST="$_PLF_LOC"
    while :; do
        case "$_PLF_REST" in
            *,*) _PLF_N=$((_PLF_N + 1)); _PLF_REST="${_PLF_REST#*,}" ;;
            *) break ;;
        esac
    done
    printf '%s' "$_PLF_N"
}

panel_location() {
    _PN_FAMILY="$1"
    _PN_BEST=""
    _PN_BEST_FIELDS=0

    for _PN_URL in \
        "https://ipwho.is/" \
        "http://ip-api.com/json/?fields=status,country,regionName,city"; do
        _PN_JSON="$(curl -"$_PN_FAMILY" -fsSL --max-time 5 "$_PN_URL" 2>/dev/null || true)"
        [ -n "$_PN_JSON" ] || continue
        _PN_LOC="$(printf '%s' "$_PN_JSON" | jq -r '
            if (.success == false) or (.status == "fail") or (.error == true) then empty
            else
                [(.country_name // .country // empty),
                 (.region // .regionName // .region_name // empty),
                 (.city // empty)]
                | map(select(. != null and . != ""))
                | if length > 0 then join(", ") else empty end
            end
        ' 2>/dev/null)"
        _PN_LOC="$(panel_normalize_location "$_PN_LOC")"
        [ -n "$_PN_LOC" ] || continue
        _PN_FIELDS="$(panel_location_fields "$_PN_LOC")"
        if [ "$_PN_FIELDS" -gt "$_PN_BEST_FIELDS" ]; then
            _PN_BEST="$_PN_LOC"
            _PN_BEST_FIELDS="$_PN_FIELDS"
        fi
        [ "$_PN_FIELDS" -ge 3 ] && { printf '%s' "$_PN_BEST"; return 0; }
    done

    _PN_LOC="$(curl -"$_PN_FAMILY" -fsSL --max-time 5 https://ip.fm 2>/dev/null | sed -n 's/^Location: //p' | head -n 1)"
    _PN_LOC="$(panel_normalize_location "$_PN_LOC")"
    if [ -n "$_PN_LOC" ]; then
        _PN_FIELDS="$(panel_location_fields "$_PN_LOC")"
        [ "$_PN_FIELDS" -gt "$_PN_BEST_FIELDS" ] && _PN_BEST="$_PN_LOC"
    fi

    [ -n "$_PN_BEST" ] || return 1
    printf '%s' "$_PN_BEST"
    return 0
}

load_panel_netinfo() {
    _PN_FAST="${1:-}"
    PANEL_IPV4=""
    PANEL_IPV6=""
    PANEL_LOCATION=""

    if [ "$_PN_FAST" != "fast" ]; then
        PANEL_IPV4="$(client_detect_ipv4 2>/dev/null || true)"
        PANEL_IPV6="$(client_detect_ipv6 2>/dev/null || true)"
    fi

    _PN_SAVED_IP="$(sed -n '1p' "$BASE/server-ip" 2>/dev/null | tr -d ' \r\n')"
    if [ -n "$_PN_SAVED_IP" ] && client_ip_valid "$_PN_SAVED_IP"; then
        case "$_PN_SAVED_IP" in
            *:*) [ -n "$PANEL_IPV6" ] || PANEL_IPV6="$_PN_SAVED_IP" ;;
            *) [ -n "$PANEL_IPV4" ] || PANEL_IPV4="$_PN_SAVED_IP" ;;
        esac
    fi

    if [ "$_PN_FAST" != "fast" ]; then
        if [ -z "$PANEL_IPV4" ] && [ -n "$PANEL_IPV6" ]; then
            PANEL_LOCATION="$(panel_location 6 2>/dev/null || true)"
            if [ -z "$PANEL_LOCATION" ]; then
                PANEL_LOCATION="$(panel_location 4 2>/dev/null || true)"
            fi
        else
            PANEL_LOCATION="$(panel_location 4 2>/dev/null || true)"
            if [ -z "$PANEL_LOCATION" ]; then
                PANEL_LOCATION="$(panel_location 6 2>/dev/null || true)"
            fi
        fi
    fi
    if [ -z "$PANEL_LOCATION" ]; then
        _PN_LOCATION="$(sed -n 's/^LOCATION=//p' "$BASE/server-info" 2>/dev/null | head -n 1 | tr -d '\r')"
        if [ -n "$_PN_LOCATION" ]; then
            PANEL_LOCATION="$(panel_normalize_location "$_PN_LOCATION")"
        else
            _PN_COUNTRY="$(sed -n 's/^COUNTRY=//p' "$BASE/server-info" 2>/dev/null | head -n 1 | tr -d ' \r\n')"
            PANEL_LOCATION="$(panel_normalize_location "$_PN_COUNTRY")"
        fi
    fi
    [ -n "$PANEL_LOCATION" ] || PANEL_LOCATION="未知"
}

load_panel_netinfo_cache() {
    [ -s "$BASE/.panel-netinfo" ] || return 0
    PANEL_IPV4=""
    PANEL_IPV6=""
    PANEL_LOCATION=""
    {
        IFS= read -r PANEL_IPV4 || true
        IFS= read -r PANEL_IPV6 || true
        IFS= read -r PANEL_LOCATION || true
        client_ip_valid "${PANEL_IPV4:-}" || PANEL_IPV4=""
        client_ip_valid "${PANEL_IPV6:-}" || PANEL_IPV6=""
    } < "$BASE/.panel-netinfo"
    PANEL_LOCATION="$(panel_normalize_location "${PANEL_LOCATION:-}")"

    _PN_LOCATION="$(sed -n 's/^LOCATION=//p' "$BASE/server-info" 2>/dev/null | head -n 1 | tr -d '\r')"
    if [ -n "$_PN_LOCATION" ]; then
        _PN_LOCATION="$(panel_normalize_location "$_PN_LOCATION")"
        _PN_CACHE_FIELDS="$(panel_location_fields "${PANEL_LOCATION:-}")"
        _PN_SERVER_FIELDS="$(panel_location_fields "$_PN_LOCATION")"
        if [ "$_PN_SERVER_FIELDS" -gt "$_PN_CACHE_FIELDS" ]; then
            PANEL_LOCATION="$_PN_LOCATION"
        fi
    fi
}

save_panel_netinfo_cache() {
    _PNC_OLD_V4=""
    _PNC_OLD_V6=""
    _PNC_OLD_LOC=""
    if [ -s "$BASE/.panel-netinfo" ]; then
        {
            IFS= read -r _PNC_OLD_V4 || true
            IFS= read -r _PNC_OLD_V6 || true
            IFS= read -r _PNC_OLD_LOC || true
        } < "$BASE/.panel-netinfo"
    fi

    _PNC_V4="${PANEL_IPV4:-}"
    _PNC_V6="${PANEL_IPV6:-}"
    [ -n "$_PNC_V4" ] || _PNC_V4="$_PNC_OLD_V4"
    [ -n "$_PNC_V6" ] || _PNC_V6="$_PNC_OLD_V6"

    _PNC_LOC="$(panel_normalize_location "${PANEL_LOCATION:-}")"
    _PNC_OLD_LOC="$(panel_normalize_location "$_PNC_OLD_LOC")"
    case "$_PNC_LOC" in
        ''|未知) _PNC_LOC="$_PNC_OLD_LOC" ;;
    esac
    if [ -n "$_PNC_OLD_LOC" ] && [ "$_PNC_OLD_LOC" != "未知" ]; then
        _PNC_NEW_FIELDS="$(panel_location_fields "$_PNC_LOC")"
        _PNC_OLD_FIELDS="$(panel_location_fields "$_PNC_OLD_LOC")"
        if [ "$_PNC_NEW_FIELDS" -lt "$_PNC_OLD_FIELDS" ]; then
            _PNC_LOC="$_PNC_OLD_LOC"
        fi
    fi

    _PNC_TMP="$(mktemp "$BASE/.panel-netinfo.XXXXXX" 2>/dev/null || true)"
    [ -n "$_PNC_TMP" ] || _PNC_TMP="$BASE/.panel-netinfo.$$"
    {
        printf '%s\n' "$_PNC_V4"
        printf '%s\n' "$_PNC_V6"
        printf '%s\n' "$_PNC_LOC"
    } > "$_PNC_TMP" 2>/dev/null &&
        mv -f "$_PNC_TMP" "$BASE/.panel-netinfo" 2>/dev/null ||
        rm -f "$_PNC_TMP" 2>/dev/null || true
}

refresh_panel_netinfo_bg() {
    # 低内存模式不启动后台联网探测（curl/ip 等额外进程），保留本地缓存信息。
    [ "$(kernel_flavor)" = "extended-lite" ] && return 0
    # 单例（.92）：双面板/反复进入不叠加后台探测写同一缓存
    if ! mkdir "$BASE/.netinfo-refresh.lock" 2>/dev/null; then
        # 残留锁（进程被杀）超过 10 分钟回收一次，不永久停刷新
        [ -n "$(find "$BASE/.netinfo-refresh.lock" -maxdepth 0 -mmin +10 2>/dev/null)" ] || return 0
        rmdir "$BASE/.netinfo-refresh.lock" 2>/dev/null || return 0
        mkdir "$BASE/.netinfo-refresh.lock" 2>/dev/null || return 0
    fi
    (
        trap 'rmdir "$BASE/.netinfo-refresh.lock" 2>/dev/null || true' EXIT
        load_panel_netinfo
        save_panel_netinfo_cache
    ) </dev/null >/dev/null 2>&1 &
}

client_ip_valid() {
    public_ip_valid "$1"
}

client_address_menu() {
    _CUR="$(sed -n '1p' "$BASE/server-ip" 2>/dev/null | tr -d ' \r\n')"
    [ -n "$_CUR" ] || _CUR="未设置"

    _V4="$(client_detect_ipv4 2>/dev/null || true)"
    _V6="$(client_detect_ipv6 2>/dev/null || true)"
    [ -n "$_V4" ] || _V4="$PANEL_IPV4"
    [ -n "$_V6" ] || _V6="$PANEL_IPV6"
    public_ip_valid "$_V4" || _V4=""
    public_ip_valid "$_V6" || _V6=""

    ui_title "V4/V6订阅切换"
    printf '%b\n' "  ${C_GOLD}当前地址:${C_RESET} ${C_BRIGHT_YELLOW}${_CUR}${C_RESET}"
    printf '%b\n' "  ${C_BRIGHT_GREEN}检测 IPv4:${C_RESET} ${C_MINT}${_V4:-未检测到}${C_RESET}"
    printf '%b\n' "  ${C_BLUE}检测 IPv6:${C_RESET} ${C_BRIGHT_CYAN}${_V6:-未检测到}${C_RESET}"
    echo
    printf '%b\n' "    ${C_BRIGHT_GREEN}[1] 使用 IPv4${C_RESET}"
    printf '%b\n' "    ${C_BLUE}[2] 使用 IPv6${C_RESET}"
    printf '%b\n' "    ${C_RED}[0] 返回${C_RESET}"
    echo
    printf '%b' "  ${C_BRIGHT_MAGENTA}请输入选项 [0-2]：${C_RESET}"
    read _C

    _NEW=""
    case "$_C" in
        1)
            _NEW="$_V4"
            if [ -z "$_NEW" ]; then
                echo "未检测到 IPv4。"
                return
            fi
            ;;
        2)
            _NEW="$_V6"
            if [ -z "$_NEW" ]; then
                echo "未检测到 IPv6。"
                return
            fi
            ;;
        0|'') return ;;
        *)
            echo "无效选项。"
            return
            ;;
    esac

    if ! public_ip_valid "$_NEW"; then
        echo "地址格式无效或不是公网地址。"
        return
    fi

    _OLD_IP="$(sed -n '1p' "$BASE/server-ip" 2>/dev/null | tr -d ' \r\n')"
    _OLD_IP_HAD=0
    [ -n "$_OLD_IP" ] && _OLD_IP_HAD=1
    _IP_TMP="$BASE/server-ip.tmp.$$"
    if ! printf '%s\n' "$_NEW" > "$_IP_TMP" || ! mv -f "$_IP_TMP" "$BASE/server-ip"; then
        rm -f "$_IP_TMP"
        echo "[!] 写入服务器地址失败，已保留旧地址。" >&2
        return 1
    fi

    echo
    echo "正在重新生成链接和订阅..."
    if ! "$BASE/generate-links.sh" >/dev/null; then
        if [ "$_OLD_IP_HAD" = "1" ]; then printf '%s\n' "$_OLD_IP" > "$BASE/server-ip" 2>/dev/null || true; else rm -f "$BASE/server-ip" 2>/dev/null || true; fi
        echo "[!] 链接/订阅生成失败，已恢复旧地址，服务未切换。" >&2
        return 1
    fi
    if ! service_restart >/dev/null 2>&1; then
        if [ "$_OLD_IP_HAD" = "1" ]; then printf '%s\n' "$_OLD_IP" > "$BASE/server-ip" 2>/dev/null || true; else rm -f "$BASE/server-ip" 2>/dev/null || true; fi
        "$BASE/generate-links.sh" >/dev/null 2>&1 || true
        service_restart >/dev/null 2>&1 || true
        echo "[!] 服务重启失败，已恢复旧地址。" >&2
        return 1
    fi
    echo "客户端地址已切换为：$_NEW"
    echo "分享链接和订阅已经按新地址重新生成。"
    echo "请回到 [3] 订阅│节点信息 查看新的订阅地址。"
}

list_link_files_in_protocol_order() {
    for _LINK_TAG in vless-tcp-reality-enc xhttp snell anytls hysteria2; do
        [ -f "$BASE/links/$_LINK_TAG.txt" ] && printf '%s\n' "$BASE/links/$_LINK_TAG.txt"
    done

    for _LINK_FILE in "$BASE/links"/*.txt; do
        [ -f "$_LINK_FILE" ] || continue
        case "$_LINK_FILE" in
            "$BASE/links/vless-tcp-reality-enc.txt"|"$BASE/links/xhttp.txt"|"$BASE/links/snell.txt"|"$BASE/links/anytls.txt"|"$BASE/links/hysteria2.txt"|"$BASE/links/vless-argo.txt"|"$BASE/links/vmess-argo.txt") continue ;;
        esac
        printf '%s\n' "$_LINK_FILE"
    done
    return 0
}

link_file_display_name() {
    case "$(basename "$1")" in
        vless-tcp-reality-enc.txt) printf '%s\n' "Reality" ;;
        xhttp.txt) printf '%s\n' "XHTTP" ;;
        snell.txt) printf '%s\n' "Snell" ;;
        anytls.txt) printf '%s\n' "AnyTLS" ;;
        hysteria2.txt) printf '%s\n' "Hysteria2" ;;
        *) basename "$1" ;;
    esac
}

show_links() {

    "$BASE/generate-links.sh"

    echo

    list_link_files_in_protocol_order | while IFS= read -r FILE; do

        [ -f "$FILE" ] || continue

        echo
        echo "===== $(link_file_display_name "$FILE") ====="
        cat "$FILE"
    done

    if [ -f "$BASE/subscription.info" ]; then
        echo
        echo "===== 本地 IP 订阅 ====="
        sed -n 's|^CLASH_URL=|Clash/Mihomo本地IP订阅地址：|p' "$BASE/subscription.info"
        sed -n 's|^V2RAY_URL=|v2ray本地IP订阅地址：|p' "$BASE/subscription.info"
        sed -n 's|^PORT=|订阅端口：|p' "$BASE/subscription.info"
        _P="$(sed -n 's/^PORT=//p' "$BASE/subscription.info" 2>/dev/null)"
        [ -n "$_P" ] && printf '  提示：外部导入需在防火墙/NAT 放行 TCP %s\n' "$_P"
        printf '  客户端：Clash/Mihomo 需 >= 1.19.34（Snell v6 / XHTTP / VLESS Encryption）；v2rayN 需使用 Xray-core 25.9.5+\n'
    printf '  提示：Hysteria2 走 UDP，防火墙/NAT 还需放行其 UDP 端口（见节点信息）。\n'
    fi

    if [ "$CERT_INSECURE" = "0" ]; then

        echo
        echo "===== TLS 证书 ====="
        echo "使用已有证书：$CERT_CRT"
        echo "SNI：$CERT_SNI（客户端按系统根证书校验）"

    elif [ -f "$CERT_CRT" ]; then

        echo
        echo "===== TLS 固定证书（可选，替代跳过证书验证）====="
        echo "v2rayN：节点设置 → 固定证书 → 获取证书（或粘贴下方 PEM）"
        echo "设置后会自动禁用跳过证书验证，SNI 保持 $CERT_SNI 不变："
        echo
        cat "$CERT_CRT"
    fi
}

warp_normalize_rule_sets() {
    [ -s "$WARP_ROUTE_FILE" ] || return 0
    _WN_ROUTE="$BASE/route.json"
    [ -s "$_WN_ROUTE" ] || _WN_ROUTE=/dev/null
    if jq --slurpfile r "$_WN_ROUTE" '
        (((.route.rule_set // []) | map(.tag)) + (if ($r | length) > 0 then (($r[0].route.rule_set // []) | map(.tag)) else [] end)) as $decl
        | .route.rules = ((.route.rules // []) |
            map(if (.rule_set | type) == "string" then .rule_set = [.rule_set] else . end) |
            map(select((.rule_set == null) or
                ([.rule_set[]? | select(. as $t | ($decl | index($t)) == null)] | length == 0))) |
            (reduce .[] as $r ({seen: [], out: []};
                ([$r.rule_set // [], $r.outbound // ""] | tojson) as $k
                | if (.seen | index($k)) then . else .seen += [$k] | .out += [$r] end) | .out))
    ' "$WARP_ROUTE_FILE" > "$WARP_ROUTE_FILE.tmp.$$" 2>/dev/null; then
        if ! cmp -s "$WARP_ROUTE_FILE.tmp.$$" "$WARP_ROUTE_FILE"; then
            mv -f "$WARP_ROUTE_FILE.tmp.$$" "$WARP_ROUTE_FILE"
            chmod 600 "$WARP_ROUTE_FILE" 2>/dev/null || true
            echo "[+] 已规范化 WARP rule_set 并移除引用未声明 tag 的规则。"
        else
            rm -f "$WARP_ROUTE_FILE.tmp.$$"
        fi
        return 0
    fi
    rm -f "$WARP_ROUTE_FILE.tmp.$$"
    echo "[!] WARP rule_set 规范化失败。" >&2
    return 1
}

warp_ensure_files() {
    if [ ! -s "$WARP_ENDPOINTS_FILE" ] || ! jq -e '.endpoints[]? | select(.type == "warp")' "$WARP_ENDPOINTS_FILE" >/dev/null 2>&1; then
        cat > "$WARP_ENDPOINTS_FILE" <<'WARPENDPOINT'
{
  "endpoints": [
    {
      "type": "warp",
      "tag": "wireguard-out"
    }
  ]
}
WARPENDPOINT
        chmod 600 "$WARP_ENDPOINTS_FILE" 2>/dev/null || true
    fi

    if [ ! -s "$WARP_ROUTE_FILE" ]; then
        cat > "$WARP_ROUTE_FILE" <<'WARPROUTE'
{
  "route": {
    "rule_set": [
      {"tag":"gemini","type":"remote","format":"binary","url":"https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/sing/geo/geosite/google-gemini.srs","http_client":"direct-download","update_interval":"1d"},
      {"tag":"claude","type":"remote","format":"binary","url":"https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/sing/geo/geosite/anthropic.srs","http_client":"direct-download","update_interval":"1d"},
      {"tag":"openai","type":"remote","format":"binary","url":"https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/sing/geo-lite/geosite/openai.srs","http_client":"direct-download","update_interval":"1d"},
      {"tag":"tiktok","type":"remote","format":"binary","url":"https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/sing/geo-lite/geosite/tiktok.srs","http_client":"direct-download","update_interval":"1d"},
      {"tag":"twitter","type":"remote","format":"binary","url":"https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/sing/geo-lite/geosite/twitter.srs","http_client":"direct-download","update_interval":"1d"},
      {"tag":"google","type":"remote","format":"binary","url":"https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/sing/geo-lite/geosite/google.srs","http_client":"direct-download","update_interval":"1d"},
      {"tag":"telegram","type":"remote","format":"binary","url":"https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/sing/geo-lite/geosite/telegram.srs","http_client":"direct-download","update_interval":"1d"},
      {"tag":"youtube","type":"remote","format":"binary","url":"https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/sing/geo-lite/geosite/youtube.srs","http_client":"direct-download","update_interval":"1d"},
      {"tag":"netflix","type":"remote","format":"binary","url":"https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/sing/geo-lite/geosite/netflix.srs","http_client":"direct-download","update_interval":"1d"}
    ],
    "rules": []
  }
}
WARPROUTE
        chmod 600 "$WARP_ROUTE_FILE" 2>/dev/null || true
    fi

    # claude/gemini 规则源迁移（.50）：第三方个人域名 -> 同源
    # MetaCubeX/meta-rules-dat（geo 版才有 anthropic/google-gemini）。
    # 覆盖前先 .bak。
    if grep -q 'main\.ssss\.nyc\.mn' "$WARP_ROUTE_FILE" 2>/dev/null; then
        cp -f "$WARP_ROUTE_FILE" "$WARP_ROUTE_FILE.bak" 2>/dev/null || true
        if jq '
            .route.rule_set = ((.route.rule_set // []) | map(
                if .url == "https://main.ssss.nyc.mn/claude.srs" then
                    .url = "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/sing/geo/geosite/anthropic.srs"
                elif .url == "https://main.ssss.nyc.mn/gemini.srs" then
                    .url = "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/sing/geo/geosite/google-gemini.srs"
                else . end))
        ' "$WARP_ROUTE_FILE" > "$WARP_ROUTE_FILE.tmp.$$" 2>/dev/null; then
            mv -f "$WARP_ROUTE_FILE.tmp.$$" "$WARP_ROUTE_FILE"
            chmod 600 "$WARP_ROUTE_FILE" 2>/dev/null || true
            echo "[+] WARP claude/gemini 规则源已迁移到 MetaCubeX（旧文件备份为 warp-route.json.bak）。"
        else
            rm -f "$WARP_ROUTE_FILE.tmp.$$"
        fi
    fi

    # 旧版 warp-route.json 使用已弃用的 download_detour（sing-box 1.14 弃用、
    # 1.16 移除）；迁移为 http_client，rebuild 时还会再做一次兜底转换。
    if jq -e '.route.rule_set[]? | select(.download_detour != null)' "$WARP_ROUTE_FILE" >/dev/null 2>&1; then
        if jq '
            .route.rule_set = ((.route.rule_set // []) | map(
                if .type == "remote" and (.download_detour // "") != "" then
                    .http_client = (.http_client //
                        (if .download_detour == "direct" then "direct-download"
                         else "download-via-" + .download_detour end))
                    | del(.download_detour)
                else . end))
        ' "$WARP_ROUTE_FILE" > "$WARP_ROUTE_FILE.tmp.$$" 2>/dev/null; then
            mv -f "$WARP_ROUTE_FILE.tmp.$$" "$WARP_ROUTE_FILE"
            chmod 600 "$WARP_ROUTE_FILE" 2>/dev/null || true
            echo "[+] WARP 规则集已迁移到 http_client（原 download_detour 已弃用）。"
        else
            rm -f "$WARP_ROUTE_FILE.tmp.$$"
        fi
    fi

    jq -e '(.endpoints | type == "array") and ([.endpoints[]? | select(.tag == "wireguard-out")] | length == 1)' "$WARP_ENDPOINTS_FILE" >/dev/null 2>&1 || {
        echo "WARP endpoints 配置无效（需恰好一个 wireguard-out）。"
        return 1
    }
    jq -e '(.route.rules | type == "array") and ([.route.rule_set[]?.tag] | length == (unique | length))' "$WARP_ROUTE_FILE" >/dev/null 2>&1 || {
        echo "WARP route 配置无效（rules 非数组或 rule_set tag 重复）。"
        return 1
    }
    return 0
}

# 状态事务（.50）：改状态文件前备份，apply 失败恢复原文件，
# 面板显示与实际运行配置保持一致，不再下次 rebuild 突然生效。
state_backup() {
    _SBK_DIR="$BASE/.state-backup.$$"
    rm -rf "$_SBK_DIR"
    mkdir -p "$_SBK_DIR" || return 1
    for _SBK_F in "$@"; do
        if [ -f "$_SBK_F" ]; then
            cp -p "$_SBK_F" "$_SBK_DIR/$(basename "$_SBK_F")" 2>/dev/null || return 1
        else
            if ! : > "$_SBK_DIR/$(basename "$_SBK_F").absent"; then
                echo "[!] 状态备份失败：无法记录缺失文件 $(basename "$_SBK_F")。" >&2
                rm -rf "$_SBK_DIR"
                return 1
            fi
        fi
    done
    # 状态回滚必须连同已重建的 config.json、links 与 subscription 一起恢复。
    if [ -f "$BASE/config.json" ]; then
        if ! cp -p "$BASE/config.json" "$_SBK_DIR/config.json" 2>/dev/null; then
            echo "[!] 状态备份失败：无法复制 config.json。" >&2
            rm -rf "$_SBK_DIR"
            return 1
        fi
    fi
    if [ -d "$LINK_DIR" ]; then
        if ! cp -a "$LINK_DIR" "$_SBK_DIR/links" 2>/dev/null; then
            echo "[!] 状态备份失败：无法复制 links。" >&2
            rm -rf "$_SBK_DIR"
            return 1
        fi
    elif ! : > "$_SBK_DIR/links.absent"; then
        rm -rf "$_SBK_DIR"
        return 1
    fi
    if [ -d "$SUB_DIR" ]; then
        if ! cp -a "$SUB_DIR" "$_SBK_DIR/subscription" 2>/dev/null; then
            echo "[!] 状态备份失败：无法复制 subscription。" >&2
            rm -rf "$_SBK_DIR"
            return 1
        fi
    elif ! : > "$_SBK_DIR/subscription.absent"; then
        rm -rf "$_SBK_DIR"
        return 1
    fi
    for _SBI in "$SUB_INFO" "$SUB_PORT_FILE" "$SUB_TOKEN_FILE" "$SUB_HTTPS_MARK"; do
        if [ -f "$_SBI" ]; then
            if ! cp -p "$_SBI" "$_SBK_DIR/$(basename "$_SBI")" 2>/dev/null; then
                echo "[!] 状态备份失败：无法复制 $(basename "$_SBI")。" >&2
                rm -rf "$_SBK_DIR"
                return 1
            fi
        elif ! : > "$_SBK_DIR/$(basename "$_SBI").absent"; then
            rm -rf "$_SBK_DIR"
            return 1
        fi
    done
    printf '%s' "$_SBK_DIR"
}
state_restore() {
    _SR_DIR="$1"; shift
    _SR_FAIL=0
    for _SR_F in "$@"; do
        if [ -f "$_SR_DIR/$(basename "$_SR_F")" ]; then
            cp -p "$_SR_DIR/$(basename "$_SR_F")" "$_SR_F" 2>/dev/null || _SR_FAIL=1
        elif [ -f "$_SR_DIR/$(basename "$_SR_F").absent" ]; then
            rm -f "$_SR_F" 2>/dev/null || _SR_FAIL=1
        fi
    done
    if [ -f "$_SR_DIR/config.json" ]; then
        cp -p "$_SR_DIR/config.json" "$BASE/config.json" 2>/dev/null || _SR_FAIL=1
        chmod 600 "$BASE/config.json" 2>/dev/null || true
        service_restart >/dev/null 2>&1 || _SR_FAIL=1
    fi
    for _SR_PAIR in "links:$LINK_DIR" "subscription:$SUB_DIR"; do
        _SR_SRC="$_SR_DIR/${_SR_PAIR%%:*}"
        _SR_DST="${_SR_PAIR#*:}"
        if [ -d "$_SR_SRC" ]; then
            _SR_STAGE="$_SR_DST.sb-restore.$$"
            rm -rf "$_SR_STAGE"
            if cp -a "$_SR_SRC" "$_SR_STAGE" 2>/dev/null; then
                rm -rf "$_SR_DST" && mv "$_SR_STAGE" "$_SR_DST" || _SR_FAIL=1
            else
                rm -rf "$_SR_STAGE"
                _SR_FAIL=1
            fi
        elif [ -f "$_SR_SRC.absent" ]; then
            rm -rf "$_SR_DST" || _SR_FAIL=1
        fi
    done
    for _SRI in "$SUB_INFO" "$SUB_PORT_FILE" "$SUB_TOKEN_FILE" "$SUB_HTTPS_MARK"; do
        if [ -f "$_SR_DIR/$(basename "$_SRI")" ]; then
            cp -p "$_SR_DIR/$(basename "$_SRI")" "$_SRI" 2>/dev/null || _SR_FAIL=1
        elif [ -f "$_SR_DIR/$(basename "$_SRI").absent" ]; then
            rm -f "$_SRI" 2>/dev/null || _SR_FAIL=1
        fi
    done
    if [ "$_SR_FAIL" != "0" ]; then
        echo "[!] 状态恢复不完整，备份保留在 $_SR_DIR，请手动检查。" >&2
        return 1
    fi
    rm -rf "$_SR_DIR"
    return 0
}
state_discard() {
    rm -rf "$1"
}

warp_apply() {
    if rebuild && service_restart; then
        echo "WARP 分流已应用。"
        return 0
    fi
    echo "配置校验/重启失败，已保留原配置。"
    return 1
}

warp_kernel_supported() {
    # 不在面板刷新时启动 sing-box version（完整内核进程峰值约 60MB，64MB 机器会 OOM）。
    # 内核类型已缓存到 kernel-flavor（旧版 lite 会在 kernel_flavor 中自动迁移）：
    # 只有完整扩展内核包含 gVisor/WARP。
    [ "$(kernel_flavor)" = "extended" ]
}

warp_add_service() {
    clear 2>/dev/null || true
    echo ""
    printf '%b\n' "${C_VIOLET}选择要分流的服务：${C_RESET}"
    echo ""
    printf '%b\n' "${C_BRIGHT_GREEN}1. OpenAI${C_RESET}"
    printf '%b\n' "${C_PEACH}2. Claude${C_RESET}"
    printf '%b\n' "${C_BLUE}3. Gemini${C_RESET}"
    printf '%b\n' "${C_GOLD}4. Google${C_RESET}"
    printf '%b\n' "${C_PINK}5. TikTok${C_RESET}"
    printf '%b\n' "${C_BRIGHT_CYAN}6. Twitter${C_RESET}"
    printf '%b\n' "${C_CORAL}7. YouTube${C_RESET}"
    printf '%b\n' "${C_BRIGHT_RED}8. Netflix${C_RESET}"
    printf '%b\n' "${C_MINT}9. Telegram${C_RESET}"
    printf '%b\n' "${C_RED}0. 返回${C_RESET}"
    echo ""
    printf '%b' "${C_BRIGHT_MAGENTA}请输入选择(0-9): ${C_RESET}"
    read _WCHOICE

    case "$_WCHOICE" in
        1) _WTAG="openai" ;;
        2) _WTAG="claude" ;;
        3) _WTAG="gemini" ;;
        4) _WTAG="google" ;;
        5) _WTAG="tiktok" ;;
        6) _WTAG="twitter" ;;
        7) _WTAG="youtube" ;;
        8) _WTAG="netflix" ;;
        9) _WTAG="telegram" ;;
        0) return 0 ;;
        *)
            echo "无效选项。"
            pause
            return 0
            ;;
    esac

    warp_ensure_files || {
        pause
        return 0
    }

    if jq -e --arg tag "$_WTAG" \
        '.route.rules[]? | select(.rule_set != null) | .rule_set[]? | select(. == $tag)' \
        "$WARP_ROUTE_FILE" >/dev/null 2>&1; then
        echo "规则集 '${_WTAG}' 已启用。"
        pause
        return 0
    fi

    _WBK="$(state_backup "$WARP_ROUTE_FILE" "$WARP_ENDPOINTS_FILE")" || { pause; return 0; }
    if jq --arg tag "$_WTAG" \
        '.route.rules = ((.route.rules // []) + [{"rule_set": [$tag], "outbound": "wireguard-out"}])' \
        "$WARP_ROUTE_FILE" > "$WARP_ROUTE_FILE.tmp.$$" 2>/dev/null; then
        mv -f "$WARP_ROUTE_FILE.tmp.$$" "$WARP_ROUTE_FILE"
    else
        rm -f "$WARP_ROUTE_FILE.tmp.$$"
        state_discard "$_WBK"
        echo "写入 WARP 规则失败。"
        pause
        return 0
    fi

    if warp_apply; then
        state_discard "$_WBK"
    else
        if state_restore "$_WBK" "$WARP_ROUTE_FILE" "$WARP_ENDPOINTS_FILE"; then
            echo "已回滚 WARP 状态（服务 $_WTAG 未启用）。"
        else
            echo "[!] WARP 状态回滚不完整，请检查手动备份。" >&2
        fi
    fi
    pause
}

warp_delete_service() {
    clear 2>/dev/null || true

    if [ ! -s "$WARP_ROUTE_FILE" ]; then
        echo "当前没有启用的 WARP 分流规则。"
        pause
        return 0
    fi

    _WLIST="$(jq -r '[.route.rules[]? | select(.rule_set != null) | .rule_set[]?] | unique | to_entries[] | "\(.key + 1). \(.value)"' "$WARP_ROUTE_FILE" 2>/dev/null)"
    if [ -z "$_WLIST" ]; then
        echo "当前没有启用的 WARP 分流规则。"
        pause
        return 0
    fi

    echo ""
    printf '%b\n' "${C_GOLD}当前已启用的分流规则集：${C_RESET}"
    printf '%b\n' "${C_BRIGHT_CYAN}${_WLIST}${C_RESET}"
    echo ""
    printf '%b' "${C_BRIGHT_MAGENTA}输入要删除的规则名称或序号: ${C_RESET}"
    read _WDEL
    _WDEL="$(printf '%s' "$_WDEL" | tr -d ' \r\n')"

    case "$_WDEL" in
        '')
            return 0
            ;;
        *[!0-9]*)
            _WTAG="$_WDEL"
            ;;
        *)
            if [ "$_WDEL" -lt 1 ]; then
                echo "无效的规则序号。"
                pause
                return 0
            fi
            _WTAG="$(jq -r --argjson idx "$_WDEL" \
                '[.route.rules[]? | select(.rule_set != null) | .rule_set[]?] | unique | .[($idx - 1)] // empty' \
                "$WARP_ROUTE_FILE" 2>/dev/null)"
            ;;
    esac

    if [ -z "$_WTAG" ]; then
        echo "无效的规则名称或序号。"
        pause
        return 0
    fi

    if ! jq -e --arg tag "$_WTAG" \
        '.route.rules[]? | select(.rule_set != null) | .rule_set[]? | select(. == $tag)' \
        "$WARP_ROUTE_FILE" >/dev/null 2>&1; then
        echo "规则集 '${_WTAG}' 不存在。"
        pause
        return 0
    fi

    _WBK="$(state_backup "$WARP_ROUTE_FILE" "$WARP_ENDPOINTS_FILE")" || { pause; return 0; }
    if jq --arg tag "$_WTAG" '
        .route.rules = [
            .route.rules[]? |
            if .rule_set != null then .rule_set = [.rule_set[]? | select(. != $tag)] else . end
        ] |
        .route.rules = [.route.rules[]? | select((.rule_set == null) or ((.rule_set | length) > 0))]
    ' "$WARP_ROUTE_FILE" > "$WARP_ROUTE_FILE.tmp.$$" 2>/dev/null; then
        mv -f "$WARP_ROUTE_FILE.tmp.$$" "$WARP_ROUTE_FILE"
    else
        rm -f "$WARP_ROUTE_FILE.tmp.$$"
        state_discard "$_WBK"
        echo "写入 WARP 规则失败。"
        pause
        return 0
    fi

    # 删除最后一个 WARP 规则且 route-final 不使用 WARP 时，释放 endpoint。
    _W_REMAIN="$(jq -r '[.route.rules[]? | select((.outbound // "") == "wireguard-out" or .rule_set != null)] | length' "$WARP_ROUTE_FILE" 2>/dev/null)"
    case "$_W_REMAIN" in ''|*[!0-9]*) _W_REMAIN=1 ;; esac
    if [ "$_W_REMAIN" = "0" ] && [ "$(route_final_raw)" != "wireguard-out" ]; then
        rm -f "$WARP_ENDPOINTS_FILE"
    fi

    if warp_apply; then
        state_discard "$_WBK"
    else
        if state_restore "$_WBK" "$WARP_ROUTE_FILE" "$WARP_ENDPOINTS_FILE"; then
            echo "已回滚 WARP 状态（删除未生效）。"
        else
            echo "[!] WARP 状态回滚不完整，请检查手动备份。" >&2
        fi
    fi
    pause
}

# 自备落地出站（socks5/http）：存 $BASE/outbounds.json（600，含凭据），
# 全局出站选择存 $BASE/route-final；rebuild 时并入配置。默认无文件，
# 行为与旧版一致；不改写 WARP 分流规则的 outbound。
OUTBOUNDS_FILE="$BASE/outbounds.json"
ROUTE_FINAL_FILE="$BASE/route-final"

outbounds_ensure() {
    if [ ! -s "$OUTBOUNDS_FILE" ] ||
       ! jq -e '.outbounds | type == "array"' "$OUTBOUNDS_FILE" >/dev/null 2>&1; then
        printf '%s\n' '{"outbounds":[]}' > "$OUTBOUNDS_FILE"
        chmod 600 "$OUTBOUNDS_FILE" 2>/dev/null || true
    fi
}

outbound_add() {
    outbounds_ensure
    echo
    echo "添加自备落地出站（socks5 / http）"
    printf "类型 [socks/http，默认 socks]: "
    IFS= read -r _OTYPE
    case "$_OTYPE" in
        http) ;;
        *) _OTYPE="socks" ;;
    esac
    printf "名称 tag（字母数字-_）: "
    IFS= read -r _OTAG
    case "$_OTAG" in
        ''|*[!A-Za-z0-9_-]*|direct|wireguard-out)
            echo "名称不合法或与保留 tag 冲突。"
            pause
            return 0
            ;;
    esac
    if jq -e --arg t "$_OTAG" '.outbounds[]? | select(.tag == $t)' \
        "$OUTBOUNDS_FILE" >/dev/null 2>&1; then
        echo "该名称已存在。"
        pause
        return 0
    fi
    printf "服务器地址（域名/IP）: "
    IFS= read -r _OSERVER
    case "$_OSERVER" in
        ''|*[[:space:]]*) echo "服务器地址不合法。"; pause; return 0 ;;
    esac
    printf "端口: "
    IFS= read -r _OPORT
    _OPORT="$(normalize_uint "$_OPORT")"
    case "$_OPORT" in
        ''|*[!0-9]*) echo "端口不合法。"; pause; return 0 ;;
    esac
    if [ "$_OPORT" -lt 1 ] || [ "$_OPORT" -gt 65535 ]; then
        echo "端口不合法。"
        pause
        return 0
    fi
    printf "用户名（无则留空）: "
    IFS= read -r _OUSER
    _OPASS=""
    if [ -n "$_OUSER" ]; then
        printf "密码: "
        IFS= read -r _OPASS
    fi
    _OBK="$(state_backup "$OUTBOUNDS_FILE")" || { pause; return 0; }
    if jq --arg type "$_OTYPE" --arg tag "$_OTAG" \
          --arg server "$_OSERVER" --argjson port "$_OPORT" \
          --arg user "$_OUSER" --arg pass "$_OPASS" '
        .outbounds += [({type: $type, tag: $tag, server: $server,
                         server_port: $port}
                        + (if $user != "" then
                               {username: $user, password: $pass}
                           else {} end))]
    ' "$OUTBOUNDS_FILE" > "$OUTBOUNDS_FILE.tmp.$$" 2>/dev/null; then
        mv -f "$OUTBOUNDS_FILE.tmp.$$" "$OUTBOUNDS_FILE"
        chmod 600 "$OUTBOUNDS_FILE" 2>/dev/null || true
        if warp_apply; then
            state_discard "$_OBK"
            echo "[+] 已添加出站 $_OTAG（在本菜单选 5 可设为全局出站）。"
        else
            if state_restore "$_OBK" "$OUTBOUNDS_FILE"; then
                echo "已回滚出站状态（$_OTAG 未添加）。"
            else
                echo "[!] 出站状态回滚不完整，请检查手动备份。" >&2
            fi
        fi
    else
        rm -f "$OUTBOUNDS_FILE.tmp.$$"
        state_discard "$_OBK"
        echo "写入出站配置失败。"
    fi
    pause
}

outbound_delete() {
    outbounds_ensure
    _OLIST="$(jq -r '.outbounds[]?.tag' "$OUTBOUNDS_FILE" 2>/dev/null)"
    if [ -z "$_OLIST" ]; then
        echo "当前没有自备出站。"
        pause
        return 0
    fi
    printf '%b\n' "${C_GOLD}当前自备出站：${C_RESET}"
    printf '%b' "${C_MINT}"
    printf '%s\n' "$_OLIST" | sed 's/^/ - /'
    printf '%b' "${C_RESET}"
    printf '%b' "${C_BRIGHT_MAGENTA}输入要删除的名称: ${C_RESET}"
    IFS= read -r _OTAG
    _OBK="$(state_backup "$OUTBOUNDS_FILE" "$ROUTE_FINAL_FILE")" || { pause; return 0; }
    if jq --arg t "$_OTAG" \
        '.outbounds = [.outbounds[]? | select(.tag != $t)]' \
        "$OUTBOUNDS_FILE" > "$OUTBOUNDS_FILE.tmp.$$" 2>/dev/null; then
        mv -f "$OUTBOUNDS_FILE.tmp.$$" "$OUTBOUNDS_FILE"
        chmod 600 "$OUTBOUNDS_FILE" 2>/dev/null || true
        _OTAG_WAS_FINAL=0
        if [ "$(sed -n '1p' "$ROUTE_FINAL_FILE" 2>/dev/null)" = "$_OTAG" ]; then
            printf '%s\n' "direct" > "$ROUTE_FINAL_FILE"
            chmod 600 "$ROUTE_FINAL_FILE" 2>/dev/null || true
            _OTAG_WAS_FINAL=1
        fi
        if warp_apply; then
            state_discard "$_OBK"
            [ "$_OTAG_WAS_FINAL" = "1" ] && echo "全局出站已恢复直连。"
            echo "[+] 已删除出站 $_OTAG。"
        else
            if state_restore "$_OBK" "$OUTBOUNDS_FILE" "$ROUTE_FINAL_FILE"; then
                echo "已回滚出站状态（删除未生效）。"
            else
                echo "[!] 出站状态回滚不完整，请检查手动备份。" >&2
            fi
        fi
    else
        rm -f "$OUTBOUNDS_FILE.tmp.$$"
        state_discard "$_OBK"
        echo "删除失败。"
    fi
    pause
}

outbound_set_final() {
    outbounds_ensure
    _CUR_RAW="$(route_final_raw)"
    _CUR="$(effective_route_final 2>/dev/null)"
    echo
    printf '%b\n' "${C_GOLD}当前全局出站（route.final）：${C_RESET}${C_BRIGHT_YELLOW}$_CUR${C_RESET}"
    if [ -n "$_CUR_RAW" ] && [ "$_CUR_RAW" != "$_CUR" ]; then
        echo "（route-final 中存的是 $_CUR_RAW，但当前不可用，实际为 $_CUR；rebuild 时会重置）"
    fi
    printf '%b\n' "${C_BRIGHT_CYAN}可选：direct（直连）/ wireguard-out（WARP，需完整内核）/ 自备出站名称${C_RESET}"
    printf '%b' "${C_MINT}"
    jq -r '.outbounds[]?.tag' "$OUTBOUNDS_FILE" 2>/dev/null | sed 's/^/ - /'
    printf '%b' "${C_RESET}"
    printf '%b' "${C_BRIGHT_MAGENTA}输入全局出站名称: ${C_RESET}"
    IFS= read -r _FINAL
    case "$_FINAL" in
        direct) ;;
        wireguard-out)
            # fail-closed：lite 内核无 gVisor/WARP，或 endpoints 不存在时
            # 拒绝设置，避免 route.final 指向不存在的出站导致配置失效。
            if [ "$(kernel_flavor)" = "extended-lite" ]; then
                echo "当前为低内存（lite）内核，不含 WARP，无法把全局出站设为 wireguard-out；请先在主菜单 [7] → 切换内核 → 完整模式。"
                pause
                return 0
            fi
            if ! wireguard_final_supported; then
                echo "WARP endpoints 不存在（$WARP_ENDPOINTS_FILE 无 wireguard-out），无法设为全局出站；请先在本菜单 [1] 启用任一 WARP 分流服务生成 endpoints。"
                pause
                return 0
            fi
            ;;
        *)
            if ! jq -e --arg t "$_FINAL" \
                '.outbounds[]? | select(.tag == $t)' \
                "$OUTBOUNDS_FILE" >/dev/null 2>&1; then
                echo "该出站不存在。"
                pause
                return 0
            fi
            ;;
    esac
    _OBK="$(state_backup "$ROUTE_FINAL_FILE")" || { pause; return 0; }
    printf '%s\n' "$_FINAL" > "$ROUTE_FINAL_FILE"
    chmod 600 "$ROUTE_FINAL_FILE" 2>/dev/null || true
    if warp_apply; then
        state_discard "$_OBK"
        echo "[+] 全局出站已设为 $_FINAL（WARP 分流规则不受影响）。"
    else
        if state_restore "$_OBK" "$ROUTE_FINAL_FILE"; then
            echo "已回滚全局出站状态。"
        else
            echo "[!] 全局出站状态回滚不完整，请检查手动备份。" >&2
        fi
    fi
    pause
}


warp_manage() {
    warp_normalize_rule_sets >/dev/null 2>&1 || true
    while :; do
        [ -t 1 ] && clear 2>/dev/null || true
        warp_normalize_rule_sets || pause

        printf '%b\n' "${C_BRIGHT_MAGENTA}=== 分流管理（WARP / 自备出站） ===${C_RESET}"
        echo
        if warp_kernel_supported; then
            printf '%b\n' "${C_GOLD}当前已启用的 WARP 分流规则集：${C_RESET}"
            if [ -s "$WARP_ROUTE_FILE" ]; then
                _WENABLED="$(jq -r '[.route.rules[]? | select(.rule_set != null) | .rule_set[]?] | unique[]' "$WARP_ROUTE_FILE" 2>/dev/null)"
                if [ -n "$_WENABLED" ]; then
                    printf '%b' "${C_MINT}"
                    printf '%s\n' "$_WENABLED" | sed 's/^/ - /'
                    printf '%b' "${C_RESET}"
                else
                    printf '%b\n' "  ${C_CORAL}无${C_RESET}"
                fi
            else
                printf '%b\n' "  ${C_CORAL}无${C_RESET}"
            fi
        else
            echo "当前内核不支持 WARP（低内存裁剪版不含 gVisor）；自备出站仍可使用。"
        fi
        _FINAL_RAW="$(route_final_raw)"
        _FINAL_NOW="$(effective_route_final 2>/dev/null)"
        printf '%b\n' "${C_BLUE}全局出站（route.final）：${C_RESET}${C_BRIGHT_YELLOW}$_FINAL_NOW${C_RESET}"
        if [ -n "$_FINAL_RAW" ] && [ "$_FINAL_RAW" != "$_FINAL_NOW" ]; then
            echo "（route-final 中存的是 $_FINAL_RAW，但当前不可用，实际为 $_FINAL_NOW；rebuild 时会重置）"
        fi
        if [ -s "$BASE/outbounds.json" ]; then
            _OB_NOW="$(jq -r '[.outbounds[]?.tag] | join(", ")' "$BASE/outbounds.json" 2>/dev/null)"
            [ -n "$_OB_NOW" ] && echo "自备出站：$_OB_NOW"
        fi
        echo
        printf '%b\n' "${C_BRIGHT_GREEN}1. 设置分流服务 (WARP)${C_RESET}"
        printf '%b\n' "${C_CORAL}2. 删除分流服务${C_RESET}"
        printf '%b\n' "${C_BLUE}3. 添加自备落地出站 (socks5/http)${C_RESET}"
        printf '%b\n' "${C_ORANGE}4. 删除自备落地出站${C_RESET}"
        printf '%b\n' "${C_BRIGHT_MAGENTA}5. 设置全局出站${C_RESET}"
        printf '%b\n' "${C_RED}0. 返回主菜单${C_RESET}"
        printf '%b\n' "${C_PINK}===============${C_RESET}"
        printf '%b' "${C_PURPLE}请输入选择(0-5): ${C_RESET}"
        if ! IFS= read -r _WMENU; then
            echo
            return 0
        fi

        case "$_WMENU" in
            1|2)
                if ! warp_kernel_supported; then
                    echo "当前内核不支持 WARP，请返回主菜单选择 7 → 切换内核 → 完整模式。"
                    pause
                elif [ "$_WMENU" = "1" ]; then
                    warp_add_service
                else
                    warp_delete_service
                fi
                ;;
            3) outbound_add ;;
            4) outbound_delete ;;
            5) outbound_set_final ;;
            0)
                return 0
                ;;
            *)
                echo "无效选项。"
                pause
                ;;
        esac
    done
}

check_updates() {

    HINT="$BASE/update-hint"
    LAST="$BASE/.last-update-check"

    NOW="$(date +%s 2>/dev/null || echo 0)"

    if [ -f "$LAST" ] && [ "$NOW" -gt 0 ]; then
        OLD="$(cat "$LAST" 2>/dev/null || echo 0)"
        if [ "$NOW" -lt $((OLD + 21600)) ]; then
            cat "$HINT" 2>/dev/null
            return
        fi
    fi

    : > "$HINT"

    CURRENT_K="$(cat "$BASE/sing-box-version" 2>/dev/null)"
    if [ -z "$CURRENT_K" ] && ! singbox_running; then
        CURRENT_K="$("$BIN" version 2>/dev/null | head -n 1 | awk '{print $3}')"
    fi

    _KREPO="$(kernel_repo_for_flavor "$(kernel_flavor)")"
    LATEST_K="$(curl -fsSL --max-time 5 -H "Accept: application/vnd.github+json" -H "X-GitHub-Api-Version: 2022-11-28" "https://api.github.com/repos/${_KREPO}/releases/latest" 2>/dev/null | jq -r 'select(.draft == false and .prerelease == false) | .tag_name // empty' 2>/dev/null)"
    LATEST_K="${LATEST_K#v}"

    if [ -n "$LATEST_K" ] && [ -n "$CURRENT_K" ] && sb_version_lt "$CURRENT_K" "$LATEST_K"; then
        echo "[!] $(kernel_display_name) 内核有新版本：$CURRENT_K -> $LATEST_K（选 7→1 更新内核）" >> "$HINT"
    fi

    REMOTE_SV="$(curl -fsSL --max-time 5 --max-filesize 2097152 -H "Accept: application/vnd.github.raw" -H "Cache-Control: no-cache" "https://api.github.com/repos/${DEPLOY_REPO}/contents/sb-core.sh?ref=main&_=$(date +%s)" 2>/dev/null | sed -n 's/^SCRIPT_VERSION="\([^"]*\)".*/\1/p' | head -n 1)"

    LOCAL_SV="$(cat "$BASE/script-version" 2>/dev/null)"

    if [ -n "$REMOTE_SV" ] && [ -n "$LOCAL_SV" ] && sb_version_lt "$LOCAL_SV" "$REMOTE_SV"; then
        echo "[!] 脚本有新版本：$LOCAL_SV -> $REMOTE_SV（选 7→3 更新脚本）" >> "$HINT"
    fi

    printf '%s\n' "$NOW" > "$LAST"

    cat "$HINT" 2>/dev/null
}

download_install_script() {
    _MARKER="${1:-}"
    _DL="/usr/local/bin/sb.sh.new.$$"

    if ! sb_download_capped "https://raw.githubusercontent.com/${DEPLOY_REPO}/main/sb-core.sh?_=$(date +%s)" "$_DL" 2097152; then
        rm -f "$_DL"
        return 1
    fi
    if ! sh -n "$_DL"; then
        rm -f "$_DL"
        return 1
    fi
    if [ -n "$_MARKER" ] && ! grep -q -- "$_MARKER" "$_DL"; then
        rm -f "$_DL"
        return 1
    fi
    if ! grep -q 'SB_CORE_SCRIPT' "$_DL"; then
        rm -f "$_DL"
        return 1
    fi
    _DL_SV="$(sed -n 's/^SCRIPT_VERSION="\([^"]*\)".*/\1/p' "$_DL" 2>/dev/null | head -n 1)"
    if [ -z "$_DL_SV" ]; then
        rm -f "$_DL"
        echo "下载到的脚本版本为空，已拒绝。" >&2
        return 1
    fi
    _CUR_SV="$(sed -n 's/^SCRIPT_VERSION="\([^"]*\)".*/\1/p' /usr/local/bin/sb.sh 2>/dev/null | head -n 1)"
    case "$_CUR_SV" in
        [0-9]*.[0-9]*)
            if [ -n "$_DL_SV" ] && sb_version_lt "$_DL_SV" "$_CUR_SV"; then
                rm -f "$_DL"
                echo "下载到的脚本版本 $_DL_SV 低于当前 $_CUR_SV，已拒绝降级。" >&2
                return 1
            fi
            ;;
    esac
    _DL_BK=""
    if [ -f /usr/local/bin/sb.sh ]; then
        _DL_BK="/usr/local/bin/sb.sh.bak.$$"
        if ! cp -p /usr/local/bin/sb.sh "$_DL_BK" 2>/dev/null; then
            rm -f "$_DL"
            echo "[!] 无法备份当前安装脚本，已取消替换。" >&2
            return 1
        fi
    fi
    if ! chmod +x "$_DL" || ! mv -f "$_DL" /usr/local/bin/sb.sh; then
        rm -f "$_DL"
        if [ -n "$_DL_BK" ] && [ -f "$_DL_BK" ]; then
            if ! cp -p "$_DL_BK" /usr/local/bin/sb.sh 2>/dev/null; then
                echo "[!] 安装脚本替换失败且回滚失败，旧脚本备份保留在 $_DL_BK" >&2
                return 1
            fi
            chmod 755 /usr/local/bin/sb.sh 2>/dev/null || true
            rm -f "$_DL_BK"
        fi
        echo "安装脚本替换失败，已恢复旧脚本。" >&2
        return 1
    fi
    [ -n "$_DL_BK" ] && rm -f "$_DL_BK"
    return 0
}


update_kernel() {

    _TARGET_FLAVOR="${1:-$(kernel_flavor)}"
    case "$_TARGET_FLAVOR" in
        extended-lite|lite)
            _TARGET_FLAVOR="extended-lite"
            _KREPO="$KERNEL_REPO_LITE"
            _KLABEL="sing-box-extended-lite"
            _KFILEPREFIX="sing-box-extended-lite"
            ;;
        *)
            _TARGET_FLAVOR="extended"
            _KREPO="$KERNEL_REPO"
            _KLABEL="sing-box-extended"
            _KFILEPREFIX="sing-box"
            ;;
    esac

    echo
    echo "检查最新 stable ${_KLABEL}..."

    _KJSON="$(curl -fsSL --max-time 15 --retry 2 --retry-delay 2 \
        -H "Accept: application/vnd.github+json" \
        -H "X-GitHub-Api-Version: 2022-11-28" \
        "https://api.github.com/repos/${_KREPO}/releases/latest" 2>/dev/null || true)"
    LTAG="$(printf '%s\n' "$_KJSON" | jq -r '.tag_name // empty' 2>/dev/null)"
    V="${LTAG#v}"

    if [ -z "$V" ] || [ "$V" = "null" ]; then
        echo "获取最新版本失败（网络问题或 GitHub API 限流，未认证 60 次/小时/IP）。"
        return 1
    fi
    if ! printf '%s\n' "$_KJSON" | jq -e '.draft == false and .prerelease == false' >/dev/null 2>&1; then
        echo "上游最新 release 不是正式版（draft/prerelease），已中止：$LTAG"
        return 1
    fi
    case "$V" in
        ''|*[!0-9A-Za-z.-]*)
            echo "上游内核版本号异常，已中止：$LTAG"
            return 1
            ;;
    esac
    _K_CUR_VER="$(cat "$BASE/sing-box-version" 2>/dev/null | tr -d ' \r\n')"
    case "$_K_CUR_VER" in v*) _K_CUR_VER="${_K_CUR_VER#v}" ;; esac
    if [ "$(kernel_flavor 2>/dev/null || true)" = "$_TARGET_FLAVOR" ] &&
       [ -n "$_K_CUR_VER" ] && sb_version_lt "$V" "$_K_CUR_VER"; then
        echo "上游 stable ${_KLABEL} $V 低于当前版本 $_K_CUR_VER，已拒绝降级。"
        return 1
    fi

    if [ "$(kernel_flavor 2>/dev/null || true)" = "$_TARGET_FLAVOR" ] &&
       [ -n "$_K_CUR_VER" ] && [ "$V" = "$_K_CUR_VER" ] && [ -x "$BIN" ]; then
        echo "当前已是最新 ${_KLABEL} $V，不停机重启。"
        return 0
    fi

    ARCH="$(uname -m)"

    case "$ARCH" in
        x86_64|amd64) SB_ARCH="amd64" ;;
        aarch64|arm64) SB_ARCH="arm64" ;;
        armv7l|armv7) SB_ARCH="armv7" ;;
        *) echo "不支持的架构：$ARCH"; return 1 ;;
    esac

    FILE="${_KFILEPREFIX}-${V}-linux-${SB_ARCH}.tar.gz"
    URL="$(printf '%s\n' "$_KJSON" | jq -r --arg f "$FILE" \
        '.assets[]? | select(.name == $f) | .browser_download_url // empty' 2>/dev/null | head -n 1)"
    DIGEST="$(printf '%s\n' "$_KJSON" | jq -r --arg f "$FILE" \
        '.assets[]? | select(.name == $f) | .digest // empty' 2>/dev/null | head -n 1)"

    if [ -z "$URL" ] || [ -z "$DIGEST" ]; then
        echo "上游 release $LTAG 中没有适用于 linux-${SB_ARCH} 的文件或其 SHA-256 digest：$FILE"
        echo "已中止，当前内核未改动。"
        return 1
    fi

    echo "[+] $URL"

    TMP="$(work_dir singbox-update).$$"
    ARCHIVE="$TMP/$FILE"

    OK=""
    TRY=0

    while [ -z "$OK" ] && [ "$TRY" -lt 3 ]; do
        TRY=$((TRY+1))

        rm -rf "$TMP"
        mkdir -p "$TMP"

        if sb_download_capped "$URL" "$ARCHIVE" 134217728 \
           && verify_sha256 "$ARCHIVE" "$DIGEST" \
           && ! tar -tzf "$ARCHIVE" 2>/dev/null | grep -Eq '(^/|(^|/)\.\.(/|$))' \
           && tar -xzf "$ARCHIVE" -C "$TMP"; then
            OK=1
        else
            echo "下载、校验或解压失败，重试 $TRY/3 ..."
            sleep 3
        fi
    done

    [ -n "$OK" ] || {
        echo "下载、校验或解压失败，当前内核未改动。"
        rm -rf "$TMP"
        return 1
    }

    SB="$(find "$TMP" -type f -name sing-box | head -n 1)"

    [ -n "$SB" ] || {
        echo "解压失败。"
        rm -rf "$TMP"
        return 1
    }
    if [ ! -x "$SB" ] || ! "$SB" version >/dev/null 2>&1; then
        echo "新内核不可执行或版本检查失败，已中止更新，当前内核未改动。"
        rm -rf "$TMP"
        return 1
    fi

    _PREV_BIN=""
    if [ -x "$BIN" ]; then
        _PREV_BIN="$BASE/.kernel-previous.$$"
        if ! cp -p "$BIN" "$_PREV_BIN"; then
            echo "无法备份当前内核，已中止更新。"
            rm -rf "$TMP"
            return 1
        fi
    fi

    # 重启失败时恢复旧内核、旧配置与旧 metadata。
    _PREV_CFG="$BASE/.kernel-previous-config.$$"
    _PREV_CFG_OK=0
    if [ -f "$BASE/config.json" ]; then
        if cp -p "$BASE/config.json" "$_PREV_CFG" 2>/dev/null; then
            _PREV_CFG_OK=1
        else
            echo "无法备份当前配置，已中止内核更新。"
            rm -rf "$TMP"
            rm -f "$_PREV_BIN"
            return 1
        fi
    fi
    _PREV_VER="$(cat "$BASE/sing-box-version" 2>/dev/null || true)"
    _PREV_FLAVOR="$(cat "$BASE/kernel-flavor" 2>/dev/null || true)"
    _PREV_GVISOR="$(cat "$BASE/kernel-gvisor" 2>/dev/null || true)"

    # 维护锁先写再停服务（.92），watchdog 不在替换窗口拉起旧/残缺内核
    printf '%s\n' "$$" > "$BASE/.maintenance" 2>/dev/null || true
    if ! service_stop; then
        rm -f "$BASE/.maintenance"
        rm -rf "$TMP"
        rm -f "$_PREV_BIN" "$_PREV_CFG"
        echo "服务未能停止，已中止内核更新，当前内核未改动。"
        return 1
    fi

    _BIN_NEW="$BIN.new.$$"
    rm -f "$_BIN_NEW"
    if ! cp -f "$SB" "$_BIN_NEW" 2>/dev/null || ! chmod 755 "$_BIN_NEW" || ! mv -f "$_BIN_NEW" "$BIN"; then
        rm -f "$_BIN_NEW"
        # 替换失败（.90）：先用备份恢复旧内核再重启，恢复成功才清备份；
        # 跨文件系统拷贝中断时 BIN 可能残缺，不能删掉唯一回滚点。
        echo "内核替换失败，正在恢复旧内核。"
        rm -rf "$TMP"
        if [ -n "$_PREV_BIN" ] && [ -f "$_PREV_BIN" ]; then
            if cp -f "$_PREV_BIN" "$BIN" 2>/dev/null; then
                chown 0:0 "$BIN" 2>/dev/null || true
                chmod 755 "$BIN"
                rm -f "$_PREV_BIN" "$_PREV_CFG"
                echo "已恢复旧内核。"
            else
                echo "[!] 旧内核恢复失败，备份保留在 $_PREV_BIN，请手动恢复。" >&2
                rm -f "$_PREV_CFG"
            fi
        else
            rm -f "$_PREV_CFG"
        fi
        service_restart >/dev/null 2>&1 || true
        return 1
    fi
    chown 0:0 "$BIN" 2>/dev/null || true
    chmod 755 "$BIN"

    rm -rf "$TMP"

    if ! rebuild; then
        # rebuild 失败（.91）：失败可能发生在新配置已落盘之后
        # （chmod/链接生成阶段），只恢复旧内核会留下新旧错配。
        # 旧内核与旧配置同时恢复；用 cp 到同目录 tmp 再 mv，
        # 备份保留到恢复（含重启）全部成功才清理，任一失败保留
        # 对应备份并报路径，本次不重启、待手动恢复。
        # 此阶段新内核 metadata 尚未写入，无需恢复版本/flavor。
        echo "[!] 配置重建失败，正在恢复旧内核与旧配置。" >&2
        service_stop >/dev/null 2>&1 || true
        _KR_OK=1
        if [ -n "$_PREV_BIN" ] && [ -f "$_PREV_BIN" ]; then
            _KR_BIN_TMP="$BIN.restore.$$"
            if cp -p "$_PREV_BIN" "$_KR_BIN_TMP" 2>/dev/null &&
               chmod 755 "$_KR_BIN_TMP" 2>/dev/null &&
               mv -f "$_KR_BIN_TMP" "$BIN" 2>/dev/null; then
                chown 0:0 "$BIN" 2>/dev/null || true
            else
                rm -f "$_KR_BIN_TMP"
                echo "[!] 旧内核恢复失败，备份保留在 $_PREV_BIN，请手动恢复到 $BIN。" >&2
                _KR_OK=0
            fi
        else
            echo "[!] 没有可恢复的旧内核备份。" >&2
            _KR_OK=0
        fi
        if [ "$_PREV_CFG_OK" = "1" ] && [ -f "$_PREV_CFG" ]; then
            _KR_CFG_TMP="$BASE/.config.json.restore.$$"
            if cp -p "$_PREV_CFG" "$_KR_CFG_TMP" 2>/dev/null &&
               chmod 600 "$_KR_CFG_TMP" 2>/dev/null &&
               mv -f "$_KR_CFG_TMP" "$BASE/config.json" 2>/dev/null; then
                :
            else
                rm -f "$_KR_CFG_TMP"
                echo "[!] 旧配置恢复失败，备份保留在 $_PREV_CFG，请手动恢复到 $BASE/config.json。" >&2
                _KR_OK=0
            fi
        elif [ "$_PREV_CFG_OK" = "1" ]; then
            echo "[!] 旧配置备份不存在：$_PREV_CFG" >&2
            _KR_OK=0
        else
            # 更新前无 config.json：删掉 rebuild 可能刚落盘的新
            # 配置，恢复到更新前的无配置状态，也不重启服务。
            rm -f "$BASE/config.json" 2>/dev/null || _KR_OK=0
            [ ! -e "$BASE/config.json" ] || _KR_OK=0
        fi
        if [ "$_KR_OK" = "1" ] && [ "$_PREV_CFG_OK" = "1" ]; then
            if ! service_restart >/dev/null 2>&1; then
                echo "[!] 旧内核与旧配置已恢复，但服务仍未能启动，请检查 $BASE/config.json。" >&2
                _KR_OK=0
            fi
        fi
        if [ "$_KR_OK" = "1" ]; then
            rm -f "$_PREV_BIN" "$_PREV_CFG"
            echo "配置重建失败，已恢复旧内核与旧配置。"
        else
            echo "[!] 回滚未完全成功，备份未清理（内核：${_PREV_BIN:-无}，配置：$_PREV_CFG），本次未重启服务，请手动恢复后重启。" >&2
        fi
        return 1
    fi

    # 先落新内核 metadata，再按新 flavor 重算分档，最后重启；
    # lite 内核不会继续继承 48/96MiB 的旧 GOMEMLIMIT。
    _META_OK=1
    printf '%s\n' "$V" > "$BASE/sing-box-version" || _META_OK=0
    printf '%s\n' "$_TARGET_FLAVOR" > "$BASE/kernel-flavor" || _META_OK=0
    if [ "$_TARGET_FLAVOR" = "extended" ]; then
        printf '%s\n' 1 > "$BASE/kernel-gvisor" 2>/dev/null || _META_OK=0
    else
        printf '%s\n' 0 > "$BASE/kernel-gvisor" 2>/dev/null || _META_OK=0
    fi
    grep -qxF "$V" "$BASE/sing-box-version" 2>/dev/null || _META_OK=0
    grep -qxF "$_TARGET_FLAVOR" "$BASE/kernel-flavor" 2>/dev/null || _META_OK=0
    [ "$_META_OK" = "1" ] || echo "[!] 内核 metadata 写入/核验失败，重启后请核对版本文件。" >&2
    sb_memory_tier
    if ! service_restart; then
        echo "[!] 新内核启动失败，正在回滚旧内核、旧配置与旧内存分档..." >&2
        service_stop >/dev/null 2>&1 || true
        _KRB_OK=1
        if [ -n "$_PREV_BIN" ] && [ -f "$_PREV_BIN" ]; then
            cp -p "$_PREV_BIN" "$BIN" 2>/dev/null || _KRB_OK=0
            chown 0:0 "$BIN" 2>/dev/null || true
            chmod 755 "$BIN" 2>/dev/null || true
        else
            _KRB_OK=0
        fi
        if [ -n "$_PREV_VER" ]; then printf '%s\n' "$_PREV_VER" > "$BASE/sing-box-version"; else rm -f "$BASE/sing-box-version"; fi
        if [ -n "$_PREV_FLAVOR" ]; then printf '%s\n' "$_PREV_FLAVOR" > "$BASE/kernel-flavor"; else rm -f "$BASE/kernel-flavor"; fi
        if [ -n "$_PREV_GVISOR" ]; then printf '%s\n' "$_PREV_GVISOR" > "$BASE/kernel-gvisor"; else rm -f "$BASE/kernel-gvisor"; fi
        if [ "$_PREV_CFG_OK" = "1" ] && [ -f "$_PREV_CFG" ]; then
            cp -p "$_PREV_CFG" "$BASE/config.json" 2>/dev/null || _KRB_OK=0
            chmod 600 "$BASE/config.json" 2>/dev/null || true
        fi
        sb_memory_tier
        if [ "$_KRB_OK" = "1" ] && service_restart >/dev/null 2>&1; then
            echo "[+] 已回滚旧内核并恢复旧服务。" >&2
            rm -f "$_PREV_BIN" "$_PREV_CFG"
        else
            echo "[!] 旧内核回滚未完全成功，备份保留：内核 ${_PREV_BIN:-无}，配置 $_PREV_CFG，请手动恢复。" >&2
        fi
        rm -f "$BASE/.maintenance"
        return 1
    fi
    rm -f "$_PREV_BIN" "$_PREV_CFG"

    rm -f "$BASE/update-hint" "$BASE/.last-update-check"

    echo
    echo "$_KLABEL 已更新到 $V（$_TARGET_FLAVOR）"
    return 0
}

switch_kernel() {

    _CUR_FLAVOR="$(kernel_flavor)"

    echo
    echo "当前内核：$(kernel_display_name "$_CUR_FLAVOR")（$_CUR_FLAVOR）"
    echo
    printf '%b\n' "${C_BRIGHT_CYAN}1. 低内存模式（sing-box-extended-lite，保留五协议，不含 WARP）${C_RESET}"
    printf '%b\n' "${C_BRIGHT_GREEN}2. 完整模式（sing-box-extended，含 gVisor / WARP）${C_RESET}"
    printf '%b\n' "${C_RED}0. 返回${C_RESET}"
    if [ "$_CUR_FLAVOR" = "extended-lite" ]; then
        _KS_DEFAULT=1
    else
        _KS_DEFAULT=2
    fi
    printf '%b' "${C_BRIGHT_MAGENTA}请输入选择(0-2)，回车默认 ${_KS_DEFAULT}: ${C_RESET}"
    IFS= read -r _KSWITCH || return 0
    _KSWITCH="$(printf '%s' "$_KSWITCH" | tr -d '[:space:]')"
    [ -n "$_KSWITCH" ] || _KSWITCH="$_KS_DEFAULT"

    case "$_KSWITCH" in
        1) _TARGET_FLAVOR="extended-lite" ;;
        2) _TARGET_FLAVOR="extended" ;;
        0) return 0 ;;
        *) echo "无效选项。"; return 0 ;;
    esac

    _WARP_BACKUP_DIR=""
    _FINAL_BACKUP=""
    if [ "$_TARGET_FLAVOR" = "extended-lite" ]; then
        # lite 内核无 WARP：全局出站若为 wireguard-out 必须重置为 direct，
        # 否则新内核配置 route.final 指向不存在的 endpoint。先备份，
        # 切换失败时与 WARP 配置一并恢复。
        if [ "$(route_final_raw)" = "wireguard-out" ]; then
            _WARP_BACKUP_DIR="$BASE/.kernel-switch.$$"
            if ! mkdir -p "$_WARP_BACKUP_DIR" 2>/dev/null ||
               ! cp -f "$BASE/route-final" "$_WARP_BACKUP_DIR/route-final" 2>/dev/null; then
                echo "[!] 无法备份全局出站状态，已中止切换。" >&2
                rm -rf "$_WARP_BACKUP_DIR" 2>/dev/null || true
                return 1
            fi
            printf '%s\n' "direct" > "$BASE/route-final"
            chmod 600 "$BASE/route-final" 2>/dev/null || true
            _FINAL_BACKUP=1
            echo "低内存（lite）内核不支持 WARP，全局出站（route.final）将由 wireguard-out 重置为 direct。"
        fi
        if [ -f "$WARP_ENDPOINTS_FILE" ] || [ -f "$WARP_ROUTE_FILE" ]; then
            echo
            echo "低内存裁剪内核不含 gVisor，无法运行 WARP endpoint。"
            if ask_yes_no "移除现有 WARP 配置并继续切换？"; then
                [ -n "$_WARP_BACKUP_DIR" ] || _WARP_BACKUP_DIR="$BASE/.kernel-switch.$$"
                mkdir -p "$_WARP_BACKUP_DIR"
                [ -f "$WARP_ENDPOINTS_FILE" ] && mv -f "$WARP_ENDPOINTS_FILE" "$_WARP_BACKUP_DIR/warp-endpoints.json"
                [ -f "$WARP_ROUTE_FILE" ] && mv -f "$WARP_ROUTE_FILE" "$_WARP_BACKUP_DIR/warp-route.json"
                echo "切换成功后将移除 WARP 配置。"
            else
                if [ -n "$_FINAL_BACKUP" ] && [ -f "$_WARP_BACKUP_DIR/route-final" ]; then
                    mv -f "$_WARP_BACKUP_DIR/route-final" "$BASE/route-final"
                    chmod 600 "$BASE/route-final" 2>/dev/null || true
                fi
                [ -n "$_WARP_BACKUP_DIR" ] && rm -rf "$_WARP_BACKUP_DIR"
                echo "已取消切换。"
                return 0
            fi
        fi
    fi

    echo
    if update_kernel "$_TARGET_FLAVOR"; then
        [ -n "$_WARP_BACKUP_DIR" ] && rm -rf "$_WARP_BACKUP_DIR"
        return 0
    else
        if [ -n "$_WARP_BACKUP_DIR" ] && [ -d "$_WARP_BACKUP_DIR" ]; then
            [ -f "$_WARP_BACKUP_DIR/warp-endpoints.json" ] && mv -f "$_WARP_BACKUP_DIR/warp-endpoints.json" "$WARP_ENDPOINTS_FILE"
            [ -f "$_WARP_BACKUP_DIR/warp-route.json" ] && mv -f "$_WARP_BACKUP_DIR/warp-route.json" "$WARP_ROUTE_FILE"
            if [ -n "$_FINAL_BACKUP" ] && [ -f "$_WARP_BACKUP_DIR/route-final" ]; then
                mv -f "$_WARP_BACKUP_DIR/route-final" "$BASE/route-final"
                chmod 600 "$BASE/route-final" 2>/dev/null || true
            fi
            rm -rf "$_WARP_BACKUP_DIR"
        fi
        echo "内核更新失败，当前配置未变。"
        return 1
    fi
}

# 版本比较（点分数字）：$1 < $2 时返回 0
sb_version_lt() {
    awk -v a="$1" -v b="$2" 'BEGIN {
        na = split(a, A, "."); nb = split(b, B, ".")
        n = (na > nb ? na : nb)
        for (i = 1; i <= n; i++) {
            xa = (i <= na ? A[i] : "0"); sub(/[^0-9].*/, "", xa)
            yb = (i <= nb ? B[i] : "0"); sub(/[^0-9].*/, "", yb)
            x = xa + 0; y = yb + 0
            if (x < y) exit 0
            if (x > y) exit 1
        }
        exit 1
    }'
}

update_script() {

    echo
    echo "=========================================="
    echo " 更新脚本"
    echo "=========================================="

    OLD_SV="$(cat "$BASE/script-version" 2>/dev/null)"
    [ -n "$OLD_SV" ] || OLD_SV="$(sed -n 's/^SCRIPT_VERSION="\([^"]*\)".*/\1/p' /usr/local/bin/sb.sh 2>/dev/null | head -n 1)"
    [ -n "$OLD_SV" ] || OLD_SV="未知"

    check_updates

    echo "下载最新脚本..."
    # 不再使用会被 cleanup_legacy_panel 清理的 sb.sh.new.* 名称。
    NEW_SCRIPT="/usr/local/bin/sb.sh.update.$$"
    if ! sb_download_capped "https://raw.githubusercontent.com/${DEPLOY_REPO}/main/sb-core.sh?_=$(date +%s)" "$NEW_SCRIPT" 2097152; then
        rm -f "$NEW_SCRIPT"
        echo "下载失败，保留当前版本 $OLD_SV。"
        return 1
    fi
    chmod +x "$NEW_SCRIPT"

    # 先验证后替换（.50）：语法、关键标记、版本防降级全部通过才动现行脚本
    if ! sh -n "$NEW_SCRIPT"; then
        rm -f "$NEW_SCRIPT"
        echo "新脚本语法校验失败，保留当前版本 $OLD_SV。"
        return 1
    fi
    DL_SV="$(sed -n 's/^SCRIPT_VERSION="\([^"]*\)".*/\1/p' "$NEW_SCRIPT" 2>/dev/null | head -n 1)"
    if [ -z "$DL_SV" ]; then
        rm -f "$NEW_SCRIPT"
        echo "新脚本版本读取失败，保留当前版本 $OLD_SV。"
        return 1
    fi
    if ! grep -q -- '--update-components' "$NEW_SCRIPT" || ! grep -q 'SB_CORE_SCRIPT' "$NEW_SCRIPT"; then
        rm -f "$NEW_SCRIPT"
        echo "新脚本缺少关键标记，保留当前版本 $OLD_SV。"
        return 1
    fi
    case "$OLD_SV" in
        [0-9]*.[0-9]*)
            if sb_version_lt "$DL_SV" "$OLD_SV"; then
                rm -f "$NEW_SCRIPT"
                echo "下载到的版本 $DL_SV 低于当前 $OLD_SV，已拒绝降级。"
                return 1
            fi
            ;;
    esac

    if [ "$DL_SV" = "$OLD_SV" ]; then
        rm -f "$NEW_SCRIPT"
        echo "当前已是最新脚本版本：$OLD_SV（不停机刷新组件）。"
        return 0
    fi

    # 备份旧版脚本与版本号，组件更新失败时整体回滚；备份失败即中止。
    _UP_BK="/usr/local/bin/sb.sh.bak.$$"
    _UP_VER_BK=""
    if [ -f /usr/local/bin/sb.sh ]; then
        if ! cp -p /usr/local/bin/sb.sh "$_UP_BK" 2>/dev/null; then
            rm -f "$NEW_SCRIPT"
            echo "[!] 无法备份当前脚本，已取消更新。" >&2
            return 1
        fi
    else
        _UP_BK=""
    fi
    if [ -f "$BASE/script-version" ]; then
        _UP_VER_BK="$BASE/.script-version.bak.$$"
        if ! cp -p "$BASE/script-version" "$_UP_VER_BK" 2>/dev/null; then
            rm -f "$NEW_SCRIPT" "$_UP_BK"
            echo "[!] 无法备份当前脚本版本，已取消更新。" >&2
            return 1
        fi
    fi

    if ! sh "$NEW_SCRIPT" --update-components; then
        echo "组件更新失败，正在回滚到旧版 $OLD_SV..."
        _UP_RESTORE_OK=1
        if [ -n "$_UP_BK" ] && [ -f "$_UP_BK" ]; then
            if ! cp -p "$_UP_BK" /usr/local/bin/sb.sh 2>/dev/null; then
                _UP_RESTORE_OK=0
            else
                chmod 755 /usr/local/bin/sb.sh 2>/dev/null || _UP_RESTORE_OK=0
                sh /usr/local/bin/sb.sh --update-components >/dev/null 2>&1 || _UP_RESTORE_OK=0
            fi
        else
            _UP_RESTORE_OK=0
        fi
        if [ -n "$_UP_VER_BK" ] && [ -f "$_UP_VER_BK" ]; then
            if ! cp -p "$_UP_VER_BK" "$BASE/script-version" 2>/dev/null; then
                _UP_RESTORE_OK=0
            fi
        fi
        rm -f "$NEW_SCRIPT"
        if [ "$_UP_RESTORE_OK" = "1" ]; then
            rm -f "$_UP_BK" "$_UP_VER_BK"
            echo "已回滚，当前仍为 $OLD_SV。"
        else
            echo "[!] 回滚不完整，保留旧脚本备份：${_UP_BK:-无}，版本备份：${_UP_VER_BK:-无}" >&2
        fi
        return 1
    fi

    # 组件更新成功后才替换主脚本；失败时保留备份供后续恢复
    if ! mv -f "$NEW_SCRIPT" /usr/local/bin/sb.sh; then
        rm -f "$NEW_SCRIPT"
        echo "[!] 脚本替换失败（组件已更新到 $DL_SV），保留脚本备份：$_UP_BK，版本备份：${_UP_VER_BK:-无}" >&2
        return 1
    fi
    chmod 755 /usr/local/bin/sb.sh 2>/dev/null || true

    NEW_SV="$(cat "$BASE/script-version" 2>/dev/null)"
    if [ -z "$NEW_SV" ] || [ "$NEW_SV" != "$DL_SV" ]; then
        echo "版本校验失败：下载 $DL_SV，安装后 ${NEW_SV:-未知}，正在回滚。" >&2
        _VR_OK=1
        if [ -n "$_UP_BK" ] && [ -f "$_UP_BK" ]; then
            if ! cp -p "$_UP_BK" /usr/local/bin/sb.sh 2>/dev/null; then
                _VR_OK=0
            else
                chmod 755 /usr/local/bin/sb.sh 2>/dev/null || _VR_OK=0
                sh /usr/local/bin/sb.sh --update-components >/dev/null 2>&1 || _VR_OK=0
            fi
        else
            _VR_OK=0
        fi
        if [ -n "$_UP_VER_BK" ] && [ -f "$_UP_VER_BK" ]; then
            if ! cp -p "$_UP_VER_BK" "$BASE/script-version" 2>/dev/null; then
                _VR_OK=0
            fi
        fi
        rm -f "$NEW_SCRIPT"
        if [ "$_VR_OK" = "1" ]; then
            rm -f "$_UP_BK" "$_UP_VER_BK"
            echo "已回滚到旧版 $OLD_SV。"
        else
            echo "[!] 版本校验失败且回滚不完整，保留旧脚本备份：${_UP_BK:-无}，版本备份：${_UP_VER_BK:-无}" >&2
        fi
        return 1
    fi
    rm -f "$_UP_BK" "$_UP_VER_BK"

    if [ "$OLD_SV" = "$NEW_SV" ]; then
        echo "当前已是最新脚本版本：$NEW_SV（组件已刷新）"
    else
        echo "脚本版本：$OLD_SV -> $NEW_SV"
    fi
    echo "面板即将自动重启..."
    sleep 1
    global_lock_release
    exec /usr/local/bin/sing-box-manager
}

kernel_script_menu() {
    while :; do
        _KSM_CUR="$(kernel_flavor)"
        _KSM_NAME="$(kernel_display_name "$_KSM_CUR")"

        ui_title "内核 / 脚本管理"
        printf '%b\n' "当前内核：${C_CYAN}${_KSM_NAME}${C_RESET}（${_KSM_CUR}）"
        echo
        menu_line "$C_BRIGHT_CYAN" 1 "更新内核（保持当前模式）"
        menu_line "$C_GOLD" 2 "切换内核（低内存 / 完整）"
        menu_line "$C_VIOLET" 3 "更新脚本"
        echo
        menu_line "$C_RED" 0 "返回"
        echo
        printf '%b' "${C_PURPLE}请输入选择(0-3): ${C_RESET}"
        if ! IFS= read -r _KSM_CHOICE; then
            echo
            return 0
        fi
        _KSM_CHOICE="$(printf '%s' "$_KSM_CHOICE" | tr -d '[:space:]')"
        [ -n "$_KSM_CHOICE" ] || continue

        case "$_KSM_CHOICE" in
            1)
                update_kernel
                pause
                ;;
            2)
                switch_kernel
                pause
                ;;
            3)
                update_script
                pause
                ;;
            0)
                return 0
                ;;
            *)
                echo "无效选项。"
                pause
                ;;
        esac
    done
}

rotate_subscription_token() {
    _RST_NEW="$(od -An -N16 -tx1 /dev/urandom 2>/dev/null | tr -d ' \n')"
    case "$_RST_NEW" in *[!0-9a-fA-F]*|'') _RST_NEW="" ;; esac
    if [ "${#_RST_NEW}" != "32" ]; then
        echo "[!] 无法生成新的订阅 token。"
        return 1
    fi
    [ -x "$BASE/generate-links.sh" ] || {
        echo "[!] 缺少 generate-links.sh，无法轮换订阅 token。"
        return 1
    }
    _RST_OLD="$(sed -n '1p' "$BASE/sub-token" 2>/dev/null | tr -d ' \r\n')"
    printf '%s\n' "$_RST_NEW" > "$BASE/sub-token" || {
        echo "[!] 写入新 token 失败。"
        return 1
    }
    chmod 600 "$BASE/sub-token" 2>/dev/null || true
    if ! "$BASE/generate-links.sh" >/dev/null; then
        _RST_RB=0
        if [ -n "$_RST_OLD" ] &&
           printf '%s\n' "$_RST_OLD" > "$BASE/sub-token" 2>/dev/null; then
            chmod 600 "$BASE/sub-token" 2>/dev/null || true
            "$BASE/generate-links.sh" >/dev/null 2>&1 && _RST_RB=1
        fi
        if [ "$_RST_RB" = "1" ]; then
            echo "[!] 订阅重新生成失败，已恢复旧 token。"
        else
            echo "[!] 订阅重新生成失败且旧 token 回滚未完成，当前 token 文件与订阅可能不一致，请重新生成订阅。" >&2
        fi
        return 1
    fi
    echo "[+] 订阅 token 已轮换，旧订阅地址已失效。"
    if [ -f "$BASE/subscription.info" ]; then
        sed -n -e 's|^CLASH_URL=|Clash/Mihomo本地IP订阅地址：|p' \
               -e 's|^V2RAY_URL=|v2ray本地IP订阅地址：|p' \
               -e 's|^PORT=|订阅端口：|p' "$BASE/subscription.info"
    fi
}

subscription_https_probe() {
    _SHP_URL="$(sed -n 's/^CLASH_URL=//p' "$BASE/subscription.info" 2>/dev/null | head -n 1)"
    case "$_SHP_URL" in https://*) ;; *) return 1 ;; esac
    _SHP_REST="${_SHP_URL#https://}"
    _SHP_AUTH="${_SHP_REST%%/*}"
    _SHP_PORT="${_SHP_AUTH##*:}"
    _SHP_HOST="${_SHP_AUTH%:*}"
    case "$_SHP_HOST" in
        \[*\]) _SHP_HOST="${_SHP_HOST#\[}"; _SHP_HOST="${_SHP_HOST%]}" ;;
    esac
    case "$_SHP_PORT" in ''|*[!0-9]*) return 1 ;; esac
    command -v curl >/dev/null 2>&1 || return 1
    _SHP_VIP="$(sed -n '1p' "$BASE/server-ip" 2>/dev/null | tr -d ' \r\n')"
    case "$_SHP_VIP" in
        *:*) _SHP_PROBE_IP="[::1]" ;;
        *) _SHP_PROBE_IP="127.0.0.1" ;;
    esac
    _SHP_RESOLVE=""
    case "$_SHP_HOST" in
        *:*) _SHP_RESOLVE="$_SHP_HOST:$_SHP_PORT:[::1]" ;;
        *) _SHP_RESOLVE="$_SHP_HOST:$_SHP_PORT:$_SHP_PROBE_IP" ;;
    esac
    _SHP_PROBE_URL="https://$_SHP_AUTH/index.html"
    _SHP_TRY=0
    while [ "$_SHP_TRY" -lt 5 ]; do
        if [ -n "$_SHP_RESOLVE" ]; then
            if curl -g -fsS --max-time 3 --resolve "$_SHP_RESOLVE" -o /dev/null "$_SHP_PROBE_URL" 2>/dev/null; then
                return 0
            fi
        else
            if curl -fsS --max-time 3 -o /dev/null "$_SHP_PROBE_URL" 2>/dev/null; then
                return 0
            fi
        fi
        _SHP_TRY=$((_SHP_TRY + 1))
        sleep 1
    done
    return 1
}

toggle_subscription_https() {
    _TS_MARK="$BASE/sub-https"
    _TS_WAS=0
    [ -f "$_TS_MARK" ] && _TS_WAS=1

    if [ "$_TS_WAS" = "1" ]; then
        rm -f "$_TS_MARK" || { echo "[!] 无法删除 HTTPS 标记，未修改。" >&2; return 1; }
    else
        : > "$_TS_MARK" || { echo "[!] 无法创建 HTTPS 标记，未修改。" >&2; return 1; }
        chmod 600 "$_TS_MARK" 2>/dev/null || true
    fi

    if ! "$BASE/generate-links.sh" >/dev/null 2>&1; then
        if [ "$_TS_WAS" = "1" ]; then : > "$_TS_MARK" 2>/dev/null || true; else rm -f "$_TS_MARK"; fi
        "$BASE/generate-links.sh" >/dev/null 2>&1 || true
        echo "[!] 订阅生成失败，已恢复原 HTTPS 状态。" >&2
        return 1
    fi
    if ! service_restart >/dev/null 2>&1; then
        if [ "$_TS_WAS" = "1" ]; then : > "$_TS_MARK" 2>/dev/null || true; else rm -f "$_TS_MARK"; fi
        "$BASE/generate-links.sh" >/dev/null 2>&1 || true
        service_restart >/dev/null 2>&1 || true
        echo "[!] 服务重启失败，已恢复原 HTTPS 状态。" >&2
        return 1
    fi

    if [ "$_TS_WAS" = "0" ]; then
        _TS_SCHEME="$(sed -n 's|^CLASH_URL=\([a-zA-Z][a-zA-Z0-9+.-]*\)://.*|\1|p' "$BASE/subscription.info" 2>/dev/null | head -n 1)"
        if [ "$_TS_SCHEME" != "https" ]; then
            rm -f "$_TS_MARK"
            "$BASE/generate-links.sh" >/dev/null 2>&1 || true
            service_restart >/dev/null 2>&1 || true
            echo "[!] 证书未通过 HTTPS 校验（需受信任链、serverAuth、完整 SAN 覆盖且未过期），未启用 HTTPS。" >&2
            return 1
        fi
        if ! subscription_https_probe; then
            rm -f "$_TS_MARK"
            "$BASE/generate-links.sh" >/dev/null 2>&1 || true
            service_restart >/dev/null 2>&1 || true
            echo "[!] HTTPS 服务探活失败，已回滚到 HTTP。" >&2
            return 1
        fi
        echo "[+] 已启用订阅 HTTPS（URL 使用证书域名）。旧 HTTP 地址失效，请重新导入订阅。"
    else
        echo "[+] 已关闭订阅 HTTPS。旧 HTTPS 地址失效，请重新导入订阅。"
    fi
}

node_subscription_menu() {
    while :; do
        ui_title "订阅│节点信息"
        echo
        menu_line "$C_BRIGHT_GREEN" 1 "订阅│节点信息"
        menu_line "$C_BLUE" 2 "V4/V6订阅切换"
        menu_line "$C_BRIGHT_MAGENTA" 3 "轮换订阅 token"
        menu_line "$C_ORANGE" 4 "切换订阅 HTTPS"
        echo
        menu_line "$C_RED" 0 "返回"
        echo
        printf '%b' "${C_PURPLE}请输入选择(0-4): ${C_RESET}"
        if ! IFS= read -r _NSM_CHOICE; then
            echo
            return 0
        fi
        _NSM_CHOICE="$(printf '%s' "$_NSM_CHOICE" | tr -d '[:space:]')"
        [ -n "$_NSM_CHOICE" ] || continue

        case "$_NSM_CHOICE" in
            1)
                show_links
                pause
                ;;
            2)
                client_address_menu
                pause
                ;;
            3)
                rotate_subscription_token
                pause
                ;;
            4)
                toggle_subscription_https
                pause
                ;;
            0)
                return 0
                ;;
            *)
                echo "无效选项。"
                pause
                ;;
        esac
    done
}

# 管理面板全局操作锁：阻止两个交互面板同时修改配置。面板不等待、
# 不继承父进程令牌（嵌套面板应被拒绝，子进程由本面板 acquire 后 export）。
if [ "${1:-}" = "--refresh-script" ]; then
    SB_GLOBAL_LOCK_WAIT=30
else
    SB_GLOBAL_LOCK_WAIT=0
    unset SB_GLOBAL_LOCK_TOKEN
fi
GLOBAL_LOCK="$BASE/.global-operation.lock"
GLOBAL_LOCK_HELD=0
# 全局操作锁（.78 统一实现）：主脚本/面板/两生成器共用同一份文本。
# 持有者写 pid+start+token 并 export 令牌，同步子进程凭令牌复用；
# 后台守护拉起时清除令牌，不借血缘绕锁。stale 回收走 mv 核验，
# 回收后重新 mkdir 并补写 token/export。等待上限 SB_GLOBAL_LOCK_WAIT
# 秒（面板设 0 立即拒绝，其余默认 30）。
global_lock_release() {
    [ "$GLOBAL_LOCK_HELD" = "1" ] || return 0
    _GLR_PID="$(cat "$GLOBAL_LOCK/pid" 2>/dev/null | tr -d ' 
')"
    _GLR_START="$(cat "$GLOBAL_LOCK/start" 2>/dev/null | tr -d ' 
')"
    _GLR_MY="$(awk '{print $22}' "/proc/$$/stat" 2>/dev/null || true)"
    GLOBAL_LOCK_HELD=0
    if [ "$_GLR_PID" = "$$" ] && { [ -z "$_GLR_START" ] || [ "$_GLR_START" = "$_GLR_MY" ]; }; then
        rm -rf "$GLOBAL_LOCK" 2>/dev/null || true
        unset SB_GLOBAL_LOCK_TOKEN
    fi
}
global_lock_acquire() {
    _GL_MY_START="$(awk '{print $22}' "/proc/$$/stat" 2>/dev/null || true)"
    _GL_WAIT_MAX="${SB_GLOBAL_LOCK_WAIT:-30}"
    case "$_GL_WAIT_MAX" in ''|*[!0-9]*) _GL_WAIT_MAX=30 ;; esac
    _GL_WAITED=0
    _GL_EMPTY=0
    _GL_LOOP=0
    while :; do
        _GL_LOOP=$((_GL_LOOP + 1))
        [ "$_GL_LOOP" -gt 180 ] && return 1
        if mkdir "$GLOBAL_LOCK" 2>/dev/null; then
            _GL_TOKEN="$$:$_GL_MY_START"
            if ! printf '%s
' "$$" > "$GLOBAL_LOCK/pid" 2>/dev/null ||
               ! printf '%s
' "$_GL_MY_START" > "$GLOBAL_LOCK/start" 2>/dev/null ||
               ! printf '%s
' "$_GL_TOKEN" > "$GLOBAL_LOCK/token" 2>/dev/null; then
                rm -rf "$GLOBAL_LOCK" 2>/dev/null || true
                return 1
            fi
            SB_GLOBAL_LOCK_TOKEN="$_GL_TOKEN"; export SB_GLOBAL_LOCK_TOKEN
            GLOBAL_LOCK_HELD=1
            trap 'global_lock_release' EXIT
            trap 'exit 130' INT
            trap 'exit 143' TERM
            return 0
        fi
        _GL_PID="$(cat "$GLOBAL_LOCK/pid" 2>/dev/null | tr -d ' 
')"
        _GL_START="$(cat "$GLOBAL_LOCK/start" 2>/dev/null | tr -d ' 
')"
        _GL_TFILE="$(cat "$GLOBAL_LOCK/token" 2>/dev/null | tr -d ' 
')"
        if [ "$_GL_PID" = "$$" ] && [ -n "$_GL_MY_START" ] && [ "$_GL_START" = "$_GL_MY_START" ]; then
            SB_GLOBAL_LOCK_TOKEN="$$:$_GL_MY_START"; export SB_GLOBAL_LOCK_TOKEN
            GLOBAL_LOCK_HELD=1
            trap 'global_lock_release' EXIT
            trap 'exit 130' INT
            trap 'exit 143' TERM
            return 0
        fi
        if [ -n "${SB_GLOBAL_LOCK_TOKEN:-}" ] && [ -n "$_GL_TFILE" ] && [ "$_GL_TFILE" = "$SB_GLOBAL_LOCK_TOKEN" ]; then
            return 0
        fi
        case "$_GL_PID" in ''|*[!0-9]*) _GL_PID="" ;; esac
        if [ -n "$_GL_PID" ] && [ -n "$_GL_START" ] && [ -r "/proc/$_GL_PID/stat" ]; then
            _GL_CUR="$(awk '{print $22}' "/proc/$_GL_PID/stat" 2>/dev/null || true)"
            if [ -n "$_GL_CUR" ] && [ "$_GL_CUR" = "$_GL_START" ]; then
                _GL_EMPTY=0
                if [ "$_GL_WAITED" -ge "$_GL_WAIT_MAX" ]; then
                    echo "[!] 全局操作锁正被使用（PID $_GL_PID），请稍后重试。" >&2
                    return 1
                fi
                sleep 1
                _GL_WAITED=$((_GL_WAITED + 1))
                continue
            fi
        fi
        if [ -n "$_GL_PID" ] && [ -z "$_GL_START" ] && [ -r "/proc/$_GL_PID/stat" ]; then
            # pid 已写 start 未写且进程活着（.92）：是刚抢到锁的
            # 持有者，不能当 stale 回收活锁，等待即可。
            if [ "$_GL_WAITED" -ge "$_GL_WAIT_MAX" ]; then
                echo "[!] 全局操作锁正被使用（PID $_GL_PID），请稍后重试。" >&2
                return 1
            fi
            sleep 1
            _GL_WAITED=$((_GL_WAITED + 1))
            continue
        fi
        if [ -z "$_GL_PID" ] || [ -z "$_GL_START" ]; then
            _GL_EMPTY=$((_GL_EMPTY + 1))
            if [ "$_GL_EMPTY" -le 5 ]; then
                sleep 1
                continue
            fi
        fi
        _GL_PID2="$(cat "$GLOBAL_LOCK/pid" 2>/dev/null | tr -d ' 
')"
        _GL_START2="$(cat "$GLOBAL_LOCK/start" 2>/dev/null | tr -d ' 
')"
        if [ "$_GL_PID2" != "$_GL_PID" ] || [ "$_GL_START2" != "$_GL_START" ]; then
            sleep 1
            continue
        fi
        _GL_STALE="$GLOBAL_LOCK.stale.$$"
        rm -rf "$_GL_STALE" 2>/dev/null || true
        if mv "$GLOBAL_LOCK" "$_GL_STALE" 2>/dev/null; then
            _GL_MP="$(cat "$_GL_STALE/pid" 2>/dev/null | tr -d ' 
')"
            _GL_MS="$(cat "$_GL_STALE/start" 2>/dev/null | tr -d ' 
')"
            if [ "$_GL_MP" = "$_GL_PID" ] && [ "$_GL_MS" = "$_GL_START" ]; then
                rm -rf "$_GL_STALE" 2>/dev/null || true
                _GL_EMPTY=0
            else
                mv "$_GL_STALE" "$GLOBAL_LOCK" 2>/dev/null || true
                sleep 1
            fi
        else
            sleep 1
        fi
    done
}

if [ "${1:-}" = "--refresh-script" ]; then
    if [ "$#" -ne 1 ]; then
        echo "参数 --refresh-script 不接受额外参数。" >&2
        exit 2
    fi
    global_lock_acquire || exit 1
    download_install_script
    exit $?
fi

# 首屏先用本地/缓存信息，网络检测放后台，避免进入菜单前等待
load_panel_netinfo_cache
if [ ! -s "$BASE/.panel-netinfo" ]; then
    load_panel_netinfo fast
    save_panel_netinfo_cache
fi
refresh_panel_netinfo_bg

OS_LABEL="$(sed -n 's/^PRETTY_NAME="\(.*\)"/\1/p' /etc/os-release 2>/dev/null | head -n 1)"
[ -n "$OS_LABEL" ] || OS_LABEL="$(uname -s 2>/dev/null)"
[ -n "$OS_LABEL" ] || OS_LABEL="Linux"

PANEL_VIRT="$(detect_virtualization 2>/dev/null)"
[ -n "$PANEL_VIRT" ] || PANEL_VIRT="unknown"

trap 'global_lock_release' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

while :; do
    global_lock_release
    load_panel_netinfo_cache
    [ -t 1 ] && clear 2>/dev/null || true

    if [ ! -s "$BASE/sing-box-version" ] && ! singbox_running; then
        _VER="$( ( "$BIN" version 2>/dev/null | head -n 1 | awk '{print $3}' ) 2>/dev/null )"
        [ -n "$_VER" ] && printf '%s\n' "$_VER" > "$BASE/sing-box-version"
    fi

    NODE_COUNT=0
    for _F in "$BASE/inbounds"/*.json; do
        [ -s "$_F" ] || continue
        case "$_F" in "$BASE/inbounds/vless-argo.json"|"$BASE/inbounds/vmess-argo.json") continue ;; esac
        NODE_COUNT=$((NODE_COUNT + 1))
    done

    if [ -f "$BASE/route.json" ]; then
        BLOCK_STATE="${C_GREEN}已开启${C_RESET}"
    else
        BLOCK_STATE="${C_YELLOW}已关闭${C_RESET}"
    fi

    WARP_COUNT=0
    if [ -s "$WARP_ROUTE_FILE" ]; then
        WARP_COUNT="$(jq -r '[.route.rules[]? | select(.rule_set != null) | .rule_set[]?] | unique | length' "$WARP_ROUTE_FILE" 2>/dev/null)"
        case "$WARP_COUNT" in
            ''|*[!0-9]*) WARP_COUNT=0 ;;
        esac
    fi
    if [ -x "$BIN" ] && ! warp_kernel_supported; then
        WARP_STATE="${C_YELLOW}内核不支持${C_RESET}"
    elif [ "$WARP_COUNT" -gt 0 ]; then
        WARP_STATE="${C_GREEN}${WARP_COUNT} 项${C_RESET}"
    else
        WARP_STATE="${C_YELLOW}未启用${C_RESET}"
    fi

    _PANEL_FLAVOR="$(kernel_flavor)"
    PANEL_KERNEL="$(kernel_display_name "$_PANEL_FLAVOR")"
    if [ "$_PANEL_FLAVOR" = "extended-lite" ]; then
        PANEL_KERNEL_MODE="低内存模式"
    else
        PANEL_KERNEL_MODE="完整模式"
    fi

    printf '%b\n' "${C_BRIGHT_MAGENTA}=== sing-box 管理面板 ===${C_RESET}"
    echo
    printf '%b\n' "${C_BRIGHT_GREEN}系统:${C_RESET} ${C_BRIGHT_CYAN}${OS_LABEL}${C_RESET}  |  ${C_ORANGE}虚拟化:${C_RESET} ${C_PEACH}${PANEL_VIRT}${C_RESET}"
    printf '%b\n' "${C_BLUE}内核:${C_RESET} ${C_BRIGHT_CYAN}${PANEL_KERNEL}${C_RESET}  |  ${C_BRIGHT_MAGENTA}模式:${C_RESET} ${C_PINK}${PANEL_KERNEL_MODE}${C_RESET}"
    printf '%b\n' "${C_GOLD}本地IPV4地址:${C_RESET} ${C_BRIGHT_CYAN}${PANEL_IPV4:-无IPV4}${C_RESET}    ${C_VIOLET}本地IPV6地址:${C_RESET} ${C_MINT}${PANEL_IPV6:-无IPV6}${C_RESET}"
    printf '%b\n' "${C_CORAL}服务器地区:${C_RESET} ${C_BRIGHT_YELLOW}${PANEL_LOCATION:-未知}${C_RESET}"
    printf '%b\n' "${C_BRIGHT_GREEN}回国流量屏蔽:${C_RESET} ${BLOCK_STATE}  |  ${C_BLUE}节点:${C_RESET} ${C_GOLD}${NODE_COUNT}${C_RESET}"
    printf '%b\n' "${C_BRIGHT_MAGENTA}WARP分流:${C_RESET} ${WARP_STATE}"
    echo
    menu_line "$C_BRIGHT_GREEN" 1 "安装sing-box"
    menu_line "$C_CORAL" 2 "卸载sing-box"
    printf '%b\n' "${C_BRIGHT_CYAN}===============${C_RESET}"
    menu_line "$C_BLUE" 3 "订阅│节点信息"
    printf '%b\n' "${C_BRIGHT_MAGENTA}===============${C_RESET}"
    menu_line "$C_ORANGE" 4 "回国流量屏蔽"
    menu_line "$C_BRIGHT_MAGENTA" 5 "WARP分流管理"
    printf '%b\n' "${C_BRIGHT_GREEN}===============${C_RESET}"
    menu_line "$C_GOLD" 6 "证书管理"
    menu_line "$C_VIOLET" 7 "内核/脚本管理"
    printf '%b\n' "${C_GOLD}===============${C_RESET}"
    menu_line "$C_RED" 0 "退出脚本"
    printf '%b\n' "${C_BLUE}===============${C_RESET}"
    printf '%b' "${C_PURPLE}请输入选择(0-7): ${C_RESET}"
    if ! IFS= read -r MENU; then
        echo
        exit 0
    fi
    MENU="$(printf '%s' "$MENU" | tr -d '[:space:]')"
    [ -n "$MENU" ] || continue

    if [ ! -f "$BASE/config.json" ] || [ ! -x "$BIN" ]; then
        case "$MENU" in
            1|2|0) ;;
            *)
                echo
                printf '%b\n' "${C_RED}sing-box 尚未安装，请先选择 1. 安装sing-box。${C_RESET}"
                pause
                continue
                ;;
        esac
    fi

    global_lock_acquire || { pause; continue; }

    case "$MENU" in

        1)
            if [ -f "$BASE/config.json" ] && [ -x "$BIN" ]; then
                # 已安装时沿用安装/补齐流程
                if [ ! -x /usr/local/bin/sb.sh ] || ! grep -q -- '--add-config' /usr/local/bin/sb.sh; then
                    echo "下载安装脚本..."
                    if ! download_install_script --add-config; then
                        echo "下载或校验脚本失败，请检查网络。"
                        pause
                        continue
                    fi
                fi
                if sh /usr/local/bin/sb.sh --add-config; then
                    continue
                fi
            else
                # 首次进入面板：选择此项后才开始完整安装
                if [ ! -x /usr/local/bin/sb.sh ] || ! grep -q -- '--install' /usr/local/bin/sb.sh; then
                    echo "下载安装脚本..."
                    if ! download_install_script --install; then
                        echo "下载或校验脚本失败，请检查网络。"
                        pause
                        continue
                    fi
                fi
                if sh /usr/local/bin/sb.sh --install; then
                    refresh_panel_netinfo_bg
                    continue
                fi
            fi
            pause
            ;;

        4)
            _CN_SRS_BEFORE="$(sb_srs_fingerprint)"
            SB_BLOCK_CN_AUTO_RESTART=1 sh "$BASE/block-cn.sh" menu
            CN_RC=$?

            if [ "$CN_RC" = "0" ]; then
                if rebuild && service_restart; then
                    echo "已应用。"
                elif sb_srs_rollback_if_changed "$_CN_SRS_BEFORE"; then
                    echo "配置校验失败，已回滚规则集，重新校验..."
                    if rebuild && service_restart; then
                        echo "已用旧规则集恢复。"
                    else
                        echo "回滚后仍校验失败，已保留原配置。"
                        echo "可执行 sh $BASE/block-cn.sh off 回退后重试。"
                    fi
                else
                    echo "配置校验失败，已保留原配置。"
                    echo "可执行 sh $BASE/block-cn.sh off 回退后重试。"
                fi
            fi

            pause
            ;;

        3)
            node_subscription_menu
            ;;

        5)
            warp_manage
            ;;

        6)
            if [ ! -x /usr/local/bin/sb.sh ] || ! grep -q -- '--cert' /usr/local/bin/sb.sh; then
                echo "下载安装脚本..."
                if ! download_install_script --cert; then
                    echo "下载或校验脚本失败，请检查网络。"
                    pause
                    continue
                fi
            fi
            sh /usr/local/bin/sb.sh --cert

            # 重新加载证书配置（可能已切换证书目录 / 改了自签域名）
            load_cert_source

            pause
            ;;

        7)
            kernel_script_menu
            ;;

        2)
            echo
            if ask_yes_no "确认卸载？"; then
                if [ -x "$ARGO_CTL" ]; then
                    sh "$ARGO_CTL" stop >/dev/null 2>&1 || true
                fi
                if command -v pkill >/dev/null 2>&1; then
                    pkill -f "^$BASE/argo tunnel" >/dev/null 2>&1 || true
                fi
                if ! service_stop; then
                    echo "[!] 服务未能停止，已中止卸载（未删除任何文件）。" >&2
                    pause
                    continue
                fi
                # 卸载窗口先写维护锁并移除 watchdog，防止 cron 在删二进制/配置期间拉起服务。
                printf '%s\n' "$$" > "$BASE/.maintenance" 2>/dev/null || true
                _UN_CUR="/tmp/.sb-crontab.cur.$$"
                if command -v crontab >/dev/null 2>&1 && sb_cron_read "$_UN_CUR"; then
                    grep -vE "GOMEMLIMIT=[0-9]+MiB $BIN" "$_UN_CUR" | grep -vF -- "$BASE/sing-box-start.sh" | grep -vF -- "${SUB_SCRIPT:-__sb_no_match__}" | grep -vF -- "${ARGO_CTL:-__sb_no_match__}" | grep -vF "block-cn.sh" | grep -vF -- "$BASE/cert-pin-retry.sh" | crontab - 2>/dev/null || true
                fi
                rm -f "$_UN_CUR"
                if systemd_running; then
                    systemctl disable sing-box sing-box-sub sing-box-argo sing-box-cert-pin-retry.timer 2>/dev/null || true
                fi
                rm -f /etc/systemd/system/sing-box.service /etc/systemd/system/sing-box-sub.service /etc/systemd/system/sing-box-argo.service /etc/systemd/system/sing-box-cert-pin-retry.service /etc/systemd/system/sing-box-cert-pin-retry.timer
                rm -f /etc/systemd/system/multi-user.target.wants/sing-box.service /etc/systemd/system/multi-user.target.wants/sing-box-sub.service /etc/systemd/system/multi-user.target.wants/sing-box-argo.service /etc/systemd/system/timers.target.wants/sing-box-cert-pin-retry.timer
                if systemd_running; then systemctl daemon-reload >/dev/null 2>&1 || true; fi
                rm -f /etc/init.d/sing-box /etc/local.d/sing-box.start
                uninstall_acme_state
                rm -f /usr/local/bin/sing-box
                rm -f /usr/local/bin/lsb
                rm -f /usr/local/bin/singbox
                rm -f /usr/local/bin/sb
                rm -f /usr/local/bin/sb.sh
                rm -f /usr/local/bin/sb.sh.new.* /usr/local/bin/sb.sh.update.*
                rm -f /usr/local/bin/install-singbox.sh
                rm -f /usr/local/bin/sing-box-edit-config
                rm -f /usr/local/bin/sing-box-manager
                rm -f /tmp/sb-cert.sh
                rm -f /tmp/get-acme.sh /tmp/.sb-cert-issue-marker /tmp/.sb-cert-new.crt /tmp/.sb-cert-new.key
                rm -rf /root/sb-cert-backup
                rm -rf "$BASE"
                for _SB_BK in "$BASE".backup.*; do
                    [ -e "$_SB_BK" ] && rm -rf -- "$_SB_BK"
                done
                uninstall_acme_state

                if systemd_running; then
                    systemctl disable sing-box sing-box-sub sing-box-argo sing-box-cert-pin-retry.timer 2>/dev/null || true
                fi
                rm -f /etc/systemd/system/sing-box.service
                rm -f /etc/systemd/system/sing-box-sub.service
                rm -f /etc/systemd/system/sing-box-argo.service
                rm -f /etc/systemd/system/sing-box-cert-pin-retry.service
                rm -f /etc/systemd/system/sing-box-cert-pin-retry.timer
                rm -f /etc/systemd/system/multi-user.target.wants/sing-box.service
                rm -f /etc/systemd/system/multi-user.target.wants/sing-box-sub.service
                rm -f /etc/systemd/system/multi-user.target.wants/sing-box-argo.service
                rm -f /etc/systemd/system/timers.target.wants/sing-box-cert-pin-retry.timer
                if systemd_running; then
                    systemctl daemon-reload
                fi
                rm -f /etc/init.d/sing-box
                rm -f /etc/local.d/sing-box.start
                if pgrep -f "^$BIN" >/dev/null 2>&1 || [ -e "$BASE" ] || [ -e /usr/local/bin/sing-box ]; then
                    echo "[!] 卸载后仍有残留（进程或文件），请手动检查：$BASE /usr/local/bin/sing-box" >&2
                else
                    echo "[+] 已卸载，服务与文件均已清理。"
                fi
                _UN_CUR="/tmp/.sb-crontab.cur.$$"
                if command -v crontab >/dev/null 2>&1 && sb_cron_read "$_UN_CUR"; then
                    grep -vE "GOMEMLIMIT=[0-9]+MiB $BIN" "$_UN_CUR" | grep -vF -- "$BASE/sing-box-start.sh" | grep -vF -- "${SUB_SCRIPT:-__sb_no_match__}" | grep -vF -- "${ARGO_CTL:-__sb_no_match__}" | grep -vF "block-cn.sh" | grep -vF -- "$BASE/cert-pin-retry.sh" | crontab - 2>/dev/null || true
                fi
                rm -f "$_UN_CUR"

                exit 0
            fi
            ;;

        0)
            exit 0
            ;;

    esac
done
EOF

    if [ ! -s "$_MGR_TMP" ]; then
        rm -f "$_MGR_TMP"
        echo "[!] 管理器脚本写入失败。" >&2
        return 1
    fi
    sed -i "s|^DEPLOY_REPO=.*|DEPLOY_REPO=\"$DEPLOY_REPO\"|" "$_MGR_TMP"
    sed -i "s|^KERNEL_REPO=.*|KERNEL_REPO=\"$KERNEL_REPO\"|" "$_MGR_TMP"
    sed -i "s|^KERNEL_REPO_LITE=.*|KERNEL_REPO_LITE=\"$KERNEL_REPO_LITE\"|" "$_MGR_TMP"
    if ! sh -n "$_MGR_TMP" 2>/dev/null || ! chmod 755 "$_MGR_TMP" 2>/dev/null || ! mv -f "$_MGR_TMP" /usr/local/bin/sing-box-manager; then
        rm -f "$_MGR_TMP"
        echo "[!] 管理器脚本替换失败。" >&2
        return 1
    fi

    install_block_cn_helper || return 1

    # --update-components 时延后落版本号：全部成功后才写（.50）
    if [ "${SB_DEFER_VERSION:-0}" != "1" ]; then
        printf '%s\n' "$SCRIPT_VERSION" > "$BASE/script-version"
    fi
}

# ==========================================================
# Generate links helper
# ==========================================================

install_link_generator() {

    _LINK_TMP="$BASE/generate-links.sh.tmp.$$"
    rm -f "$_LINK_TMP"
    cat > "$_LINK_TMP" <<'EOF'
#!/bin/sh

BASE="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
LINK_DIR="$BASE/links"
SERVER_IP_FILE="$BASE/server-ip"

# 证书来源（与主脚本共用 cert-source.conf / cert-name）
CERT_DIR="$BASE/cert"
CERT_DEFAULT_SNI="www.analog.com"
CERT_SNI="$CERT_DEFAULT_SNI"
CERT_CRT=""
CERT_KEY=""
CERT_INSECURE="1"
CERT_SRC_CONF="$BASE/cert-source.conf"
CERT_NAME_FILE="$BASE/cert-name"

cert_file_base() {
    printf '%s' "$1" | tr ':' '_'
}

cert_apply_name() {
    _BASE_NAME="$(cert_file_base "$CERT_SNI")"
    CERT_CRT="$CERT_DIR/$_BASE_NAME.crt"
    CERT_KEY="$CERT_DIR/$_BASE_NAME.key"
}

if [ -s "$CERT_NAME_FILE" ]; then
    _N="$(sed -n '1p' "$CERT_NAME_FILE" | sed 's/^[[:space:]]*//; s/[[:space:]]*$//')"
    [ -n "$_N" ] && CERT_SNI="$_N"
fi

cert_apply_name

[ -f "$CERT_SRC_CONF" ] && . "$CERT_SRC_CONF"

if [ ! -s "$CERT_CRT" ] || [ ! -s "$CERT_KEY" ]; then
    # 外部证书缺失保留原 SNI 回退自签（.92），不漂移到默认域名
    echo "[!] 外部证书文件缺失，已回退脚本自签并保留原 SNI $CERT_SNI。" >&2
    CERT_INSECURE="1"
    cert_apply_name
elif [ -f "$CERT_SRC_CONF" ] && command -v openssl >/dev/null 2>&1; then
    # 按当前证书重算 insecure（.92），不只信 conf 旧值
    _CI_ISS="$(openssl x509 -in "$CERT_CRT" -noout -issuer 2>/dev/null | sed 's/^issuer=//')"
    _CI_SUB="$(openssl x509 -in "$CERT_CRT" -noout -subject 2>/dev/null | sed 's/^subject=//')"
    _CI_CA=""
    for _CI_F in /etc/ssl/certs/ca-certificates.crt /etc/ssl/cert.pem /etc/pki/tls/certs/ca-bundle.crt; do
        [ -s "$_CI_F" ] && { _CI_CA="$_CI_F"; break; }
    done
    if [ -n "$_CI_ISS" ] && [ "$_CI_ISS" = "$_CI_SUB" ]; then
        CERT_INSECURE="1"
    elif [ -n "$_CI_CA" ] && openssl verify -CAfile "$_CI_CA" -untrusted "$CERT_CRT" "$CERT_CRT" >/dev/null 2>&1; then
        CERT_INSECURE="0"
    elif [ -n "$_CI_CA" ]; then
        CERT_INSECURE="1"
    fi
fi

mkdir -p "$LINK_DIR"

# 链接文件含节点凭据：新建文件默认 600（server-ip 下面显式 644）
umask 077

# fail-closed（.49）：必填参数缺失或为 null 时跳过该节点并告警，
# 不把空值/null 拼进分享链接；其他节点正常生成。
gen_missing() {
    case "${1:-}" in ''|null) return 0 ;; *) return 1 ;; esac
}
gen_skip() {
    echo "[!] 跳过节点 ${TAG:-?}（${REMARK:-?}）：$1 缺失或为 null，未生成分享链接。" >&2
}
gen_warn_default() {
    echo "[!] 节点 ${TAG:-?}（${REMARK:-?}）：$1 缺失，已用默认值 $2（与服务端实际参数不一致时节点不可用）。" >&2
}
# URL 百分号编码（保留 unreserved A-Za-z0-9-._~）：防特殊字符密码破坏链接
url_encode() {
    printf '%s' "$1" | od -An -tx1 -v 2>/dev/null | tr -d ' \n' | awk '{
        hex = toupper($0); out = ""
        for (i = 1; i <= length(hex); i += 2) {
            h = substr(hex, i, 2)
            if ((h >= "30" && h <= "39") || (h >= "41" && h <= "5A") ||
                (h >= "61" && h <= "7A") || h == "2D" || h == "2E" ||
                h == "5F" || h == "7E") {
                d = (index("0123456789ABCDEF", substr(h,1,1)) - 1) * 16 + (index("0123456789ABCDEF", substr(h,2,1)) - 1)
                out = out sprintf("%c", d)
            } else {
                out = out "%" h
            }
        }
        print out
    }'
}
# YAML/JSON 双引号标量转义（Snell 配置片段用）
ye() {
    printf '%s' "$1" | tr -d '\000-\037\177' | sed 's/\\/\\\\/g; s/"/\\"/g'
}
# 并发锁（.50）：与 generate-subscription 共用，防同时刷新互相删文件
GLOBAL_LOCK="$BASE/.global-operation.lock"
GLOBAL_LOCK_HELD=0
# 全局操作锁（.78 统一实现）：主脚本/面板/两生成器共用同一份文本。
# 持有者写 pid+start+token 并 export 令牌，同步子进程凭令牌复用；
# 后台守护拉起时清除令牌，不借血缘绕锁。stale 回收走 mv 核验，
# 回收后重新 mkdir 并补写 token/export。等待上限 SB_GLOBAL_LOCK_WAIT
# 秒（面板设 0 立即拒绝，其余默认 30）。
global_lock_release() {
    [ "$GLOBAL_LOCK_HELD" = "1" ] || return 0
    _GLR_PID="$(cat "$GLOBAL_LOCK/pid" 2>/dev/null | tr -d ' 
')"
    _GLR_START="$(cat "$GLOBAL_LOCK/start" 2>/dev/null | tr -d ' 
')"
    _GLR_MY="$(awk '{print $22}' "/proc/$$/stat" 2>/dev/null || true)"
    GLOBAL_LOCK_HELD=0
    if [ "$_GLR_PID" = "$$" ] && { [ -z "$_GLR_START" ] || [ "$_GLR_START" = "$_GLR_MY" ]; }; then
        rm -rf "$GLOBAL_LOCK" 2>/dev/null || true
        unset SB_GLOBAL_LOCK_TOKEN
    fi
}
global_lock_acquire() {
    _GL_MY_START="$(awk '{print $22}' "/proc/$$/stat" 2>/dev/null || true)"
    _GL_WAIT_MAX="${SB_GLOBAL_LOCK_WAIT:-30}"
    case "$_GL_WAIT_MAX" in ''|*[!0-9]*) _GL_WAIT_MAX=30 ;; esac
    _GL_WAITED=0
    _GL_EMPTY=0
    _GL_LOOP=0
    while :; do
        _GL_LOOP=$((_GL_LOOP + 1))
        [ "$_GL_LOOP" -gt 180 ] && return 1
        if mkdir "$GLOBAL_LOCK" 2>/dev/null; then
            _GL_TOKEN="$$:$_GL_MY_START"
            if ! printf '%s
' "$$" > "$GLOBAL_LOCK/pid" 2>/dev/null ||
               ! printf '%s
' "$_GL_MY_START" > "$GLOBAL_LOCK/start" 2>/dev/null ||
               ! printf '%s
' "$_GL_TOKEN" > "$GLOBAL_LOCK/token" 2>/dev/null; then
                rm -rf "$GLOBAL_LOCK" 2>/dev/null || true
                return 1
            fi
            SB_GLOBAL_LOCK_TOKEN="$_GL_TOKEN"; export SB_GLOBAL_LOCK_TOKEN
            GLOBAL_LOCK_HELD=1
            trap 'global_lock_release' EXIT
            trap 'exit 130' INT
            trap 'exit 143' TERM
            return 0
        fi
        _GL_PID="$(cat "$GLOBAL_LOCK/pid" 2>/dev/null | tr -d ' 
')"
        _GL_START="$(cat "$GLOBAL_LOCK/start" 2>/dev/null | tr -d ' 
')"
        _GL_TFILE="$(cat "$GLOBAL_LOCK/token" 2>/dev/null | tr -d ' 
')"
        if [ "$_GL_PID" = "$$" ] && [ -n "$_GL_MY_START" ] && [ "$_GL_START" = "$_GL_MY_START" ]; then
            SB_GLOBAL_LOCK_TOKEN="$$:$_GL_MY_START"; export SB_GLOBAL_LOCK_TOKEN
            GLOBAL_LOCK_HELD=1
            trap 'global_lock_release' EXIT
            trap 'exit 130' INT
            trap 'exit 143' TERM
            return 0
        fi
        if [ -n "${SB_GLOBAL_LOCK_TOKEN:-}" ] && [ -n "$_GL_TFILE" ] && [ "$_GL_TFILE" = "$SB_GLOBAL_LOCK_TOKEN" ]; then
            return 0
        fi
        case "$_GL_PID" in ''|*[!0-9]*) _GL_PID="" ;; esac
        if [ -n "$_GL_PID" ] && [ -n "$_GL_START" ] && [ -r "/proc/$_GL_PID/stat" ]; then
            _GL_CUR="$(awk '{print $22}' "/proc/$_GL_PID/stat" 2>/dev/null || true)"
            if [ -n "$_GL_CUR" ] && [ "$_GL_CUR" = "$_GL_START" ]; then
                _GL_EMPTY=0
                if [ "$_GL_WAITED" -ge "$_GL_WAIT_MAX" ]; then
                    echo "[!] 全局操作锁正被使用（PID $_GL_PID），请稍后重试。" >&2
                    return 1
                fi
                sleep 1
                _GL_WAITED=$((_GL_WAITED + 1))
                continue
            fi
        fi
        if [ -n "$_GL_PID" ] && [ -z "$_GL_START" ] && [ -r "/proc/$_GL_PID/stat" ]; then
            # pid 已写 start 未写且进程活着（.92）：是刚抢到锁的
            # 持有者，不能当 stale 回收活锁，等待即可。
            if [ "$_GL_WAITED" -ge "$_GL_WAIT_MAX" ]; then
                echo "[!] 全局操作锁正被使用（PID $_GL_PID），请稍后重试。" >&2
                return 1
            fi
            sleep 1
            _GL_WAITED=$((_GL_WAITED + 1))
            continue
        fi
        if [ -z "$_GL_PID" ] || [ -z "$_GL_START" ]; then
            _GL_EMPTY=$((_GL_EMPTY + 1))
            if [ "$_GL_EMPTY" -le 5 ]; then
                sleep 1
                continue
            fi
        fi
        _GL_PID2="$(cat "$GLOBAL_LOCK/pid" 2>/dev/null | tr -d ' 
')"
        _GL_START2="$(cat "$GLOBAL_LOCK/start" 2>/dev/null | tr -d ' 
')"
        if [ "$_GL_PID2" != "$_GL_PID" ] || [ "$_GL_START2" != "$_GL_START" ]; then
            sleep 1
            continue
        fi
        _GL_STALE="$GLOBAL_LOCK.stale.$$"
        rm -rf "$_GL_STALE" 2>/dev/null || true
        if mv "$GLOBAL_LOCK" "$_GL_STALE" 2>/dev/null; then
            _GL_MP="$(cat "$_GL_STALE/pid" 2>/dev/null | tr -d ' 
')"
            _GL_MS="$(cat "$_GL_STALE/start" 2>/dev/null | tr -d ' 
')"
            if [ "$_GL_MP" = "$_GL_PID" ] && [ "$_GL_MS" = "$_GL_START" ]; then
                rm -rf "$_GL_STALE" 2>/dev/null || true
                _GL_EMPTY=0
            else
                mv "$_GL_STALE" "$GLOBAL_LOCK" 2>/dev/null || true
                sleep 1
            fi
        else
            sleep 1
        fi
    done
}
GEN_LOCK_DIR="$BASE/.generate.lock"
GEN_LOCK_HELD=0
gen_lock_release() {
    if [ "$GEN_LOCK_HELD" = "1" ]; then
        GEN_LOCK_HELD=0
        _GL_RPID="$(cat "$GEN_LOCK_DIR/pid" 2>/dev/null | tr -d ' \r\n')"
        _GL_RTOK="$(cat "$GEN_LOCK_DIR/token" 2>/dev/null | tr -d ' \r\n')"
        if [ "$_GL_RPID" = "$$" ] && [ "$_GL_RTOK" = "${SB_GEN_LOCK_TOKEN:-}" ]; then
            rm -rf "$GEN_LOCK_DIR"
        fi
        unset SB_GEN_LOCK_TOKEN
    fi
    global_lock_release
}
gen_lock_acquire() {
    _GL_MY_START="$(awk '{print $22}' "/proc/$$/stat" 2>/dev/null || true)"
    if [ -n "${SB_GEN_LOCK_TOKEN:-}" ] && [ -f "$GEN_LOCK_DIR/token" ]; then
        _GL_TFILE="$(cat "$GEN_LOCK_DIR/token" 2>/dev/null | tr -d ' \r\n')"
        if [ "$_GL_TFILE" = "$SB_GEN_LOCK_TOKEN" ]; then
            _GL_TP="${_GL_TFILE%%:*}"
            _GL_TS="${_GL_TFILE#*:}"
            case "$_GL_TP" in
                ''|*[!0-9]*) ;;
                *)
                    if [ -r "/proc/$_GL_TP/stat" ]; then
                        _GL_TC="$(awk '{print $22}' "/proc/$_GL_TP/stat" 2>/dev/null || true)"
                        [ -n "$_GL_TC" ] && [ "$_GL_TC" = "$_GL_TS" ] && return 0
                    fi
                    ;;
            esac
        fi
    fi
    _GL_WAIT=0
    while ! mkdir "$GEN_LOCK_DIR" 2>/dev/null; do
        _GL_PID="$(cat "$GEN_LOCK_DIR/pid" 2>/dev/null | tr -d ' \r\n')"
        case "$_GL_PID" in
            ''|*[!0-9]*) ;;
            *)
                if [ -r "/proc/$_GL_PID/cmdline" ] &&
                   tr '\0' ' ' < "/proc/$_GL_PID/cmdline" 2>/dev/null | grep -Fq "generate-"; then
                    _GL_WAIT=$((_GL_WAIT + 1))
                    if [ "$_GL_WAIT" -gt 30 ]; then
                        echo "[!] 等待生成锁超时（pid $_GL_PID），本次生成放弃，保留旧链接。" >&2
                        return 1
                    fi
                    sleep 1
                    continue
                fi
                ;;
        esac
        _GL_WAIT=$((_GL_WAIT + 1))
        if [ "$_GL_WAIT" -gt 5 ]; then
            # 清理前复核 pid 未变，避免删掉刚被新持有者重建的锁。
            _GL_NOW="$(cat "$GEN_LOCK_DIR/pid" 2>/dev/null | tr -d ' \r\n')"
            if { [ -n "$_GL_PID" ] && [ "$_GL_NOW" = "$_GL_PID" ]; } ||
               { [ -z "$_GL_PID" ] && [ -z "$_GL_NOW" ]; }; then
                _STALE_L="$GEN_LOCK_DIR.stale.$$"
                if mv "$GEN_LOCK_DIR" "$_STALE_L" 2>/dev/null; then
                    if [ "$(cat "$_STALE_L/pid" 2>/dev/null | tr -d ' \r\n')" = "$_GL_PID" ]; then
                        rm -rf "$_STALE_L"
                    else
                        mv "$_STALE_L" "$GEN_LOCK_DIR" 2>/dev/null || true
                        sleep 1
                    fi
                fi
            fi
            _GL_WAIT=0
        else
            sleep 1
        fi
    done
    _GL_TOKEN="$$:$_GL_MY_START"
    if ! printf '%s\n' "$$" > "$GEN_LOCK_DIR/pid" 2>/dev/null ||
       ! printf '%s\n' "$_GL_MY_START" > "$GEN_LOCK_DIR/start" 2>/dev/null ||
       ! printf '%s\n' "$_GL_TOKEN" > "$GEN_LOCK_DIR/token" 2>/dev/null; then
        rm -rf "$GEN_LOCK_DIR" 2>/dev/null || true
        return 1
    fi
    SB_GEN_LOCK_TOKEN="$_GL_TOKEN"; export SB_GEN_LOCK_TOKEN
    GEN_LOCK_HELD=1
    trap 'gen_lock_release' EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM
    return 0
}
global_lock_acquire || exit 1
gen_lock_acquire || exit 1

ipv6_valid() {
    _IP6="${1:-}"
    case "$_IP6" in ''|*[!0-9A-Fa-f:.]*) return 1 ;; esac
    _IP6="$(printf '%s' "$_IP6" | tr 'A-F' 'a-f')"
    printf '%s
' "$_IP6" | awk -F: '
    {
        if (index($0, ":::") > 0) exit 1
        if (index($0, ".") > 0) exit 1
        n = split($0, parts, "::")
        if (n > 2) exit 1
        total = 0
        if (n == 2) {
            if (parts[1] != "") {
                m = split(parts[1], a, ":")
                for (i = 1; i <= m; i++) if (length(a[i]) < 1 || length(a[i]) > 4) exit 1
                total += m
            }
            if (parts[2] != "") {
                m = split(parts[2], b, ":")
                for (i = 1; i <= m; i++) if (length(b[i]) < 1 || length(b[i]) > 4) exit 1
                total += m
            }
            if (total >= 8) exit 1
        } else {
            m = split($0, a, ":")
            if (m != 8) exit 1
            for (i = 1; i <= m; i++) if (length(a[i]) < 1 || length(a[i]) > 4) exit 1
        }
        exit 0
    }'
}
ip_valid() {
    _IP_ORIG="${1:-}"
    case "$_IP_ORIG" in
        ''|*[!0-9A-Fa-f:.]*) return 1 ;;
    esac
    _OLD_IFS="$IFS"; IFS=.; set -- $_IP_ORIG; IFS="$_OLD_IFS"
    if [ "$#" -eq 1 ]; then
        _IP_L="$(printf '%s' "$1" | tr 'A-F' 'a-f')"
        case "$_IP_L" in
            ::|::1|fc*|fd*|fe8*|fe9*|fea*|feb*|ff*|2001:db8:*) return 1 ;;
            *:*) ipv6_valid "$_IP_L"; return $? ;;
            *) return 1 ;;
        esac
    fi
    [ "$#" -eq 4 ] || return 1
    for _O in "$@"; do
        [ -n "$_O" ] || return 1
        [ "$_O" -le 255 ] 2>/dev/null || return 1
    done
    printf '%s\n' "$_IP_ORIG" | awk -F. '{
        if ($1==0 || $1==10 || $1==127 || $1>=224) exit 1
        if ($1==100 && $2>=64 && $2<=127) exit 1
        if ($1==169 && $2==254) exit 1
        if ($1==172 && $2>=16 && $2<=31) exit 1
        if ($1==192 && $2==168) exit 1
        if ($1==192 && $2==0 && ($3==0 || $3==2)) exit 1
        if ($1==198 && ($2==18 || $2==19)) exit 1
        if ($1==198 && $2==51 && $3==100) exit 1
        if ($1==203 && $2==0 && $3==113) exit 1
        exit 0
    }' || return 1
    return 0
}
detect_public_ip() {
    for _U in https://api.ipify.org https://ipv4.icanhazip.com https://ipinfo.io/ip; do
        _A="$(curl -4 -fsSL --max-time 4 "$_U" 2>/dev/null | tr -d ' \r\n' || true)"
        ip_valid "$_A" && { printf '%s' "$_A"; return 0; }
    done
    for _U in https://api.ipify.org https://ipv6.icanhazip.com; do
        _A="$(curl -6 -fsSL --max-time 4 "$_U" 2>/dev/null | tr -d ' \r\n' || true)"
        ip_valid "$_A" && { printf '%s' "$_A"; return 0; }
    done
    return 1
}
IP=""
if [ -s "$SERVER_IP_FILE" ]; then
    IP="$(sed -n '1p' "$SERVER_IP_FILE" 2>/dev/null | tr -d ' \r\n')"
    ip_valid "$IP" || IP=""
fi
if [ -z "$IP" ]; then
    IP="$(detect_public_ip || true)"
    [ -n "$IP" ] || IP="YOUR_SERVER_IP"
    if [ "$IP" != "YOUR_SERVER_IP" ]; then
        printf '%s\n' "$IP" > "$SERVER_IP_FILE"
        chmod 644 "$SERVER_IP_FILE" 2>/dev/null || true
    fi
fi
if [ -z "$IP" ] || [ "$IP" = "YOUR_SERVER_IP" ]; then
    echo "[!] 无法确定服务器公网地址，保留旧链接。" >&2
    exit 1
fi
case "$IP" in
    *:*) HOST="[$IP]" ;;
    *) HOST="$IP" ;;
esac

# 原子生成（.50）：先写临时目录，至少一个节点成功才整体替换；
# 全失败保留旧链接并返回非零。
LINK_DIR_FINAL="$LINK_DIR"
LINK_DIR="$BASE/.links.tmp.$$"
rm -rf "$LINK_DIR"
mkdir -p "$LINK_DIR" || { echo "[!] 无法创建链接临时目录，保留旧链接。" >&2; exit 1; }

TLS_INSECURE=""
TLS_INSECURE_TAIL=""

# pinSHA256 只用于自签证书：真证书续期后指纹变化，写进链接会让
# Hy2 在续期后失效（Clash 无 pin 不受影响，形成隐蔽分叉）。
CERT_PIN=""
if [ "$CERT_INSECURE" = "1" ]; then
    CERT_PIN="$(openssl x509 -in "$CERT_CRT" -noout -fingerprint -sha256 2>/dev/null | awk -F= 'NR==1 { gsub(":", "", $2); print tolower($2) }')"
fi
# 有 pin 时不再写 insecure（.92）：pin 与跳过验证并存时部分
# 客户端优先跳过验证，pin 形同虚设；无 pin 的自签才写 insecure。
if [ "$CERT_INSECURE" = "1" ] && [ -z "$CERT_PIN" ]; then
    TLS_INSECURE="insecure=1&allowInsecure=1&"
    TLS_INSECURE_TAIL="&insecure=1&allowInsecure=1"
fi
# AnyTLS/Hy2 在自签模式下依赖 pin；pin 计算失败时不能先发布“成功”链接。
if [ "$CERT_INSECURE" = "1" ] && [ -z "$CERT_PIN" ]; then
    _PIN_REQUIRED=0
    for _PIN_FILE in "$BASE/inbounds"/*.json; do
        [ -s "$_PIN_FILE" ] || continue
        case "$(jq -r '.type // empty' "$_PIN_FILE" 2>/dev/null)" in
            anytls|hysteria2) _PIN_REQUIRED=1; break ;;
        esac
    done
    if [ "$_PIN_REQUIRED" = "1" ]; then
        echo "[!] 无法计算证书 pin，保留旧链接。" >&2
        rm -rf "$LINK_DIR"
        exit 1
    fi
fi

for FILE in "$BASE/inbounds"/*.json; do

    if [ -f "$FILE" ] && [ ! -s "$FILE" ]; then
        echo "[!] 跳过空入站文件 $FILE（0 字节，视为缺失；请在面板补齐协议）。" >&2
        continue
    fi
    [ -s "$FILE" ] || continue

    TYPE="$(jq -r '.type // empty' "$FILE" 2>/dev/null)"
    TAG="$(jq -r '.tag // empty' "$FILE" 2>/dev/null)"
    PORT="$(jq -r '.listen_port // empty' "$FILE" 2>/dev/null)"

    if gen_missing "$TYPE" || gen_missing "$TAG"; then
        echo "[!] 跳过入站文件 $FILE：type/tag 缺失或为 null。" >&2
        continue
    fi
    case "$TAG" in
        ''|.*|*[!A-Za-z0-9._-]*)
            echo "[!] 跳过入站文件 $FILE：tag 含路径或非法字符。" >&2
            continue
            ;;
    esac
    case "$PORT" in
        ''|*[!0-9]*)
            echo "[!] 跳过节点 $TAG：listen_port 缺失或非数字（${PORT:-空}）。" >&2
            continue
            ;;
    esac
    if [ "$PORT" -lt 1 ] || [ "$PORT" -gt 65535 ]; then
        echo "[!] 跳过节点 $TAG：listen_port 超出范围（$PORT）。" >&2
        continue
    fi
    # 存量守卫：.89 已移除 Argo，旧入站即使清理失败也不生成节点
    case "$TAG" in vless-argo|vmess-argo) continue ;; esac

    case "$TAG" in
        xhttp) NAME="XHTTP" ;;
        vless-tcp-reality-enc) NAME="Reality" ;;
        snell) NAME="Snell" ;;
        anytls) NAME="AnyTLS" ;;
        hysteria2) NAME="Hysteria2" ;;
        *) NAME="$TAG" ;;
    esac

    REMARK="$NAME"

    case "$TYPE" in

    vless)

        UUID="$(jq -r '.users[0].uuid // empty' "$FILE" 2>/dev/null)"

        if jq -e '.tls.reality.enabled == true' "$FILE" >/dev/null 2>&1; then

            # 客户端参数统一读入站 JSON（.49），缺失回退现有默认
            SNI="$(jq -r '.tls.server_name // empty' "$FILE" 2>/dev/null)"
            SID="$(jq -r '(.tls.reality.short_id | if type == "array" then .[0] else . end) // empty' "$FILE" 2>/dev/null)"
            FLOW="$(jq -r '.users[0].flow // empty' "$FILE" 2>/dev/null)"
            if gen_missing "$FLOW"; then FLOW="xtls-rprx-vision"; gen_warn_default "flow" "$FLOW"; fi
            XHTTP_PATH="$(jq -r '.transport.path // empty' "$FILE")"
            XHTTP_MODE="$(jq -r '.transport.mode // empty' "$FILE" 2>/dev/null)"
            if [ "$(jq -r '.transport.type // empty' "$FILE")" = "xhttp" ]; then
                if gen_missing "$XHTTP_MODE"; then XHTTP_MODE="auto"; gen_warn_default "xhttp mode" "$XHTTP_MODE"; fi
                if [ -z "$XHTTP_PATH" ]; then XHTTP_PATH="${UUID}-xh"; gen_warn_default "xhttp path" "$XHTTP_PATH"; fi
            fi

            INFOFILE="$BASE/info/$TAG"

            PBK=""

            if [ -f "$INFOFILE" ]; then
                PBK="$(sed -n 's/^PUBLIC_KEY=//p' "$INFOFILE" | head -n 1)"
            fi
            VLESS_ENC=""
            [ -f "$INFOFILE" ] && VLESS_ENC="$(sed -n 's/^VLESS_ENCRYPTION=//p' "$INFOFILE" | head -n 1)"
            # 入站启用 decryption 时 Encryption 为必填，缺失/null 跳过节点；
            # 未启用（旧节点）时 encryption=none 本身就是正确值
            _DEC="$(jq -r '.decryption // empty' "$FILE" 2>/dev/null)"
            if [ -n "$_DEC" ] && [ "$_DEC" != "none" ] &&
               { gen_missing "$VLESS_ENC" || [ "$VLESS_ENC" = "none" ]; }; then
                gen_skip "VLESS Encryption（入站已启用 decryption，但 info 中为缺失/none）"
            else
                gen_missing "$VLESS_ENC" && VLESS_ENC="none"
                _MISS=""
                gen_missing "$UUID" && _MISS="$_MISS UUID"
                gen_missing "$SNI" && _MISS="$_MISS SNI"
                gen_missing "$PBK" && _MISS="$_MISS Reality公钥PUBLIC_KEY"
                gen_missing "$SID" && _MISS="$_MISS Reality-short_id(SID)"
                if [ -n "$_MISS" ]; then
                    gen_skip "$_MISS"
                elif [ "$(jq -r '.transport.type // empty' "$FILE")" = "xhttp" ]; then

                PATH_ENC="$(url_encode "$XHTTP_PATH")"
                XHTTP_PADDING="$(jq -r '.transport.x_padding_bytes // "100-1000"' "$FILE" 2>/dev/null)"
                PADDING_ENC="$(url_encode "$XHTTP_PADDING")"

                printf '%s\n' \
                    "vless://${UUID}@${HOST}:${PORT}?encryption=${VLESS_ENC}&flow=${FLOW}&security=reality&sni=$(url_encode "$SNI")&fp=chrome&pbk=${PBK}&sid=${SID}&support-x25519mlkem768=true&type=xhttp&path=${PATH_ENC}&mode=${XHTTP_MODE}&x-padding-bytes=${PADDING_ENC}#${REMARK}" \
                    > "$LINK_DIR/$TAG.txt"

            else

                printf '%s\n' \
                    "vless://${UUID}@${HOST}:${PORT}?encryption=${VLESS_ENC}&flow=${FLOW}&security=reality&sni=$(url_encode "$SNI")&fp=chrome&pbk=${PBK}&sid=${SID}&support-x25519mlkem768=true&type=tcp&headerType=none#${REMARK}" \
                        > "$LINK_DIR/$TAG.txt"
                fi
            fi
        else
            gen_skip "Reality（tls.reality.enabled 非 true）"
        fi
        ;;

    snell)

        PSK="$(jq -r '.psk // empty' "$FILE" 2>/dev/null)"
        SNELL_MODE="$(jq -r '.mode // empty' "$FILE" 2>/dev/null)"
        if gen_missing "$SNELL_MODE"; then SNELL_MODE="default"; gen_warn_default "Snell mode" "$SNELL_MODE"; fi
        SNELL_VER="$(jq -r '.version // empty' "$FILE" 2>/dev/null)"
        case "$SNELL_VER" in
            ''|*[!0-9]*) SNELL_VER=6; gen_warn_default "Snell version" "6" ;;
        esac
        if [ "$SNELL_VER" = "0" ]; then
            gen_skip "Snell version 为 0"
        elif gen_missing "$PSK"; then
            gen_skip "Snell PSK"
        else

        cat > "$LINK_DIR/$TAG.txt" <<SNELLEOF
# Snell v6 没有通用 URI，请使用下面任一客户端配置
# sing-box 出站 JSON：
{
  "type": "snell",
  "tag": "snell-out",
  "server": "$IP",
  "server_port": $PORT,
  "version": $SNELL_VER,
  "psk": "$(ye "$PSK")",
  "mode": "$(ye "$SNELL_MODE")",
  "reuse": false
}
# Mihomo / Clash.Meta（需支持 Snell v6 的版本）：
proxies:
  - name: "$(ye "$REMARK")"
    type: snell
    server: "$IP"
    port: $PORT
    psk: "$(ye "$PSK")"
    version: $SNELL_VER
    mode: "$(ye "$SNELL_MODE")"
    reuse: false
SNELLEOF
        fi
        ;;

    anytls)

        PASSWORD="$(jq -r '.users[0].password // empty' "$FILE" 2>/dev/null)"

        SNI="$(jq -r '.tls.server_name // empty' "$FILE" 2>/dev/null)"
        if gen_missing "$SNI"; then SNI="$CERT_SNI"; gen_warn_default "SNI" "$SNI"; fi

        if gen_missing "$PASSWORD" || gen_missing "$SNI"; then
            gen_skip "AnyTLS 密码/SNI"
        else
            PASSWORD_ENC="$(url_encode "$PASSWORD")"
            PIN_QUERY=""
            [ -n "$CERT_PIN" ] && PIN_QUERY="&pinSHA256=$CERT_PIN"
            printf '%s\n' \
                "anytls://${PASSWORD_ENC}@${HOST}:${PORT}?${TLS_INSECURE}security=tls&sni=$(url_encode "$SNI")&fp=chrome&type=tcp&headerType=none${PIN_QUERY}#${REMARK}" \
                > "$LINK_DIR/$TAG.txt"
        fi
        ;;

    hysteria2)

        PASSWORD="$(jq -r '.users[0].password // empty' "$FILE" 2>/dev/null)"
        OBFS_PASSWORD="$(jq -r '.obfs.password // empty' "$FILE" 2>/dev/null)"
        OBFS_TYPE="$(jq -r '.obfs.type // empty' "$FILE" 2>/dev/null)"

        SNI="$(jq -r '.tls.server_name // empty' "$FILE" 2>/dev/null)"
        if gen_missing "$SNI"; then SNI="$CERT_SNI"; gen_warn_default "SNI" "$SNI"; fi

        if gen_missing "$PASSWORD" || gen_missing "$SNI"; then
            gen_skip "Hysteria2 密码/SNI"
        elif [ -n "$OBFS_TYPE" ] && gen_missing "$OBFS_PASSWORD"; then
            gen_skip "Hysteria2 obfs 密码"
        else
            PASSWORD_ENC="$(url_encode "$PASSWORD")"
            OBFS_ENC="$(url_encode "$OBFS_PASSWORD")"
            if [ -n "$OBFS_PASSWORD" ] && ! gen_missing "$OBFS_PASSWORD"; then
                OBFS_QUERY="&obfs=salamander&obfs-password=${OBFS_ENC}"
            else
                OBFS_QUERY=""
            fi

            # 带宽读入站 up_mbps/down_mbps（.49），缺失回退 info 旧值；
            # 两者都有才写进链接（与 Clash up/down 一致）
            HY_UP="$(jq -r '.up_mbps // empty' "$FILE" 2>/dev/null)"
            HY_DOWN="$(jq -r '.down_mbps // empty' "$FILE" 2>/dev/null)"
            gen_missing "$HY_UP" && HY_UP="$(sed -n 's/^UP=//p' "$BASE/info/$TAG" 2>/dev/null)"
            gen_missing "$HY_DOWN" && HY_DOWN="$(sed -n 's/^DOWN=//p' "$BASE/info/$TAG" 2>/dev/null)"
            case "$HY_UP" in ''|*[!0-9]*) HY_UP="" ;; esac
            case "$HY_DOWN" in ''|*[!0-9]*) HY_DOWN="" ;; esac
            _HY_SKIP=0
            if [ "$HY_UP" = "0" ] || [ "$HY_DOWN" = "0" ]; then
                gen_skip "Hysteria2 带宽为 0"
                _HY_SKIP=1
            else
                # 两项都留空是正常的“不限速”默认，不告警；只填了单向才提示。
                case "${HY_UP:+up}${HY_DOWN:+down}" in
                    up|down) gen_warn_default "Hysteria2 带宽 up/down" "不限速" ;;
                esac
            fi
            BW_QUERY=""
            if [ -n "$HY_UP" ] && [ -n "$HY_DOWN" ]; then
                BW_QUERY="&upmbps=${HY_UP}&downmbps=${HY_DOWN}"
            fi

            PIN_QUERY=""
            [ -n "$CERT_PIN" ] && PIN_QUERY="&pinSHA256=$CERT_PIN"

            if [ "$_HY_SKIP" = "0" ]; then
                printf '%s\n' \
                    "hysteria2://${PASSWORD_ENC}@${HOST}:${PORT}/?alpn=h3&sni=$(url_encode "$SNI")${TLS_INSECURE_TAIL}${OBFS_QUERY}${BW_QUERY}${PIN_QUERY}#${REMARK}" \
                    > "$LINK_DIR/$TAG.txt"
            fi
        fi
        ;;

    *)
        gen_skip "未知/不支持的入站类型 $TYPE"
        ;;
    esac
done

# 链接含凭据，600（umask 已保证新建文件 600，这里兜底修复）
_EXPECTED=0
for _EF in "$BASE/inbounds"/*.json; do
    [ -s "$_EF" ] || continue
    case "$_EF" in "$BASE/inbounds/vless-argo.json"|"$BASE/inbounds/vmess-argo.json") continue ;; esac
    _EXPECTED=$((_EXPECTED + 1))
done
_GEN_OK=0
for _LF in "$LINK_DIR"/*.txt; do
    if [ -f "$_LF" ] && [ -s "$_LF" ]; then
        chmod 600 "$_LF" 2>/dev/null || true
        _GEN_OK=$((_GEN_OK + 1))
    fi
done
if [ "$_GEN_OK" -eq 0 ]; then
    echo "[!] 没有节点生成成功，链接生成失败，保留旧链接与旧订阅。" >&2
    rm -rf "$LINK_DIR"
    exit 1
fi
if [ "$_GEN_OK" -lt "$_EXPECTED" ] && [ "${SB_ALLOW_PARTIAL_SUB:-0}" != "1" ]; then
    echo "[!] 链接只生成 $_GEN_OK/$_EXPECTED 个节点，保留旧链接与旧订阅（确要发布不完整设 SB_ALLOW_PARTIAL_SUB=1）。" >&2
    rm -rf "$LINK_DIR"
    exit 1
fi
_LINK_OLD="$BASE/.links.old.$$"
rm -rf "$_LINK_OLD"
if [ -d "$LINK_DIR_FINAL" ]; then
    mv "$LINK_DIR_FINAL" "$_LINK_OLD" || { rm -rf "$LINK_DIR"; echo "[!] 链接替换失败，保留旧链接。" >&2; exit 1; }
fi
if ! mv "$LINK_DIR" "$LINK_DIR_FINAL"; then
    [ -d "$_LINK_OLD" ] && mv "$_LINK_OLD" "$LINK_DIR_FINAL" 2>/dev/null || true
    echo "[!] 链接替换失败，已恢复旧链接。" >&2
    exit 1
fi
LINK_DIR="$LINK_DIR_FINAL"

if [ -x "$BASE/generate-subscription.sh" ]; then
    if ! SERVER_IP="$IP" "$BASE/generate-subscription.sh" >/dev/null; then
        # 订阅失败连链接一起回滚（.92），不留新链接+旧订阅分叉
        if [ -d "$_LINK_OLD" ]; then
            rm -rf "$LINK_DIR_FINAL"
            mv "$_LINK_OLD" "$LINK_DIR_FINAL" 2>/dev/null || echo "[!] 旧链接恢复失败，备份保留在 $_LINK_OLD" >&2
        fi
        echo "[!] 订阅生成失败，已保留旧订阅与旧链接。" >&2
        exit 1
    fi
fi
rm -rf "$_LINK_OLD"
EOF

    if [ ! -s "$_LINK_TMP" ] || ! sh -n "$_LINK_TMP" 2>/dev/null || ! chmod 755 "$_LINK_TMP" 2>/dev/null; then
        rm -f "$_LINK_TMP"
        echo "[!] 链接生成器写入失败。" >&2
        return 1
    fi
    mv -f "$_LINK_TMP" "$BASE/generate-links.sh" || {
        rm -f "$_LINK_TMP"
        echo "[!] 链接生成器替换失败。" >&2
        return 1
    }

    install_subscription_support || return 1
}

# ==========================================================
# Auto detect exit country
# ==========================================================

country_location_from_json() {
    jq -r '
        if (.success == false) or (.status == "fail") or (.error == true) then empty
        else
            [(.country_name // .country // empty),
             (.region // .regionName // .region_name // empty),
             (.city // empty)]
            | map(select(. != null and . != ""))
            | if length > 0 then join(", ") else empty end
        end
    ' 2>/dev/null
}

country_probe() {
    _CP_URL="$1"
    _CP_FIELD="$2"
    _CP_JSON="$(curl -fsSL --max-time 5 "$_CP_URL" 2>/dev/null || true)"
    [ -n "$_CP_JSON" ] || return 1
    _CP_COUNTRY="$(printf '%s' "$_CP_JSON" | jq -r "$_CP_FIELD // empty" 2>/dev/null)"
    [ -n "$_CP_COUNTRY" ] || return 1
    COUNTRY="$_CP_COUNTRY"
    COUNTRY_LOCATION="$(printf '%s' "$_CP_JSON" | country_location_from_json | tr -d '\r\n')"
    return 0
}

detect_country() {

    COUNTRY=""
    COUNTRY_LOCATION=""
    COUNTRY_FALLBACK=0

    echo
    echo "=========================================="
    echo " 出口国家检测"
    echo "=========================================="
    echo

    country_probe "https://ipinfo.io/json" '.country' || true

    if [ -z "$COUNTRY" ]; then
        country_probe "https://ipwho.is/" '.country_code' || true
    fi

    if [ -z "$COUNTRY" ]; then
        country_probe "https://ifconfig.co/json" '.country_iso_code' || true
    fi

    if [ -z "$COUNTRY" ]; then
        country_probe "https://api.country.is/" '.country' || true
    fi

    COUNTRY="$(printf '%s' "$COUNTRY" | tr -cd 'A-Za-z' | tr 'a-z' 'A-Z')"

    if [ -z "$COUNTRY" ]; then

        if [ "${AUTO_INSTALL:-0}" = "1" ]; then
            echo "[!] 出口国家自动识别失败，自动安装使用默认值：US；回国流量屏蔽将关闭"
        else
            echo "[!] 自动识别失败，请手动输入出口国家简称。"
            printf "出口国家简称 [US]: "
            read COUNTRY_INPUT

            [ -n "$COUNTRY_INPUT" ] && COUNTRY="$COUNTRY_INPUT"

            COUNTRY="$(printf '%s' "$COUNTRY" | tr 'a-z' 'A-Z')"
        fi
    fi

    if [ -z "$COUNTRY" ]; then
        COUNTRY="US"
        COUNTRY_FALLBACK=1
    fi

    echo "出口国家：$COUNTRY"
}

# ==========================================================
# Initial setup
# ==========================================================

initial_setup() {

    global_lock_acquire || return 1
    mkdir -p \
        "$INBOUND_DIR" \
        "$LINK_DIR" \
        "$CERT_DIR" \
        "$BASE/info"

    cleanup_legacy_argo || true
    load_cert_source

    detect_os

    clear 2>/dev/null || true
    ui_title "sing-box 一键部署"
    printf '%b\n' "  系统: ${C_CYAN}${OS_NAME}${C_RESET}  |  架构: ${C_CYAN}${ARCH}${C_RESET}"
    printf '%b\n' "  内核: ${C_CYAN}sing-box-extended / sing-box-extended-lite${C_RESET}（按内存自动选择；低于128MB用裁剪版，128MB及以上用完整版）"
    printf '%b\n' "  协议: Reality / XHTTP / Snell / AnyTLS / Hysteria2"
    printf '%b\n' "  订阅: ${C_CYAN}Clash/Mihomo、v2ray${C_RESET}"
    if [ "${AUTO_INSTALL:-0}" = "1" ]; then
        printf '%b\n' "  ${C_CYAN}自动安装：使用默认配置（自签证书、默认 SNI、Hysteria2 不限速）${C_RESET}"
        printf '%b\n' "  需要新增协议时，只有端口需要手动输入；回国流量屏蔽自动选择"
        if [ "${AUTO_INSTALL_FORCED:-0}" = "1" ]; then
            printf '%b\n' "  如需逐项确认，请去掉 SB_AUTO_INSTALL=1，并设置 SB_INTERACTIVE=1 后重跑"
        else
            printf '%b\n' "  如需逐项确认，请设置 SB_INTERACTIVE=1 后重跑"
        fi
    fi
    printf '\n'

    install_dependencies || {
        echo
        echo "依赖不齐，已中止安装。装好上面的依赖后重新运行本脚本即可。"
        exit 1
    }
    select_kernel_flavor
    install_singbox
    enable_bbr

    install_service || {
        echo "[!] 服务/自启配置安装失败，已中止安装；修复后重新运行即可。" >&2
        exit 1
    }
    install_link_generator || { echo "[!] 链接生成器安装失败，已中止安装。" >&2; exit 1; }
    install_manager || { echo "[!] 管理面板安装失败，已中止安装。" >&2; exit 1; }

    ui_title "节点备注设置"
    echo "节点备注为纯协议名：Reality / XHTTP / Snell / AnyTLS / Hysteria2"
    echo

    detect_country

    printf 'COUNTRY=%s\n' "$COUNTRY" > "$INFO"
    if [ -n "${COUNTRY_LOCATION:-}" ]; then
        printf 'LOCATION=%s\n' "$COUNTRY_LOCATION" >> "$INFO"
    fi
    echo "出口国家（仅状态显示）：$COUNTRY"

    init_client_address

    select_cert_source || { echo "[!] 证书来源设置未完成，已中止安装。" >&2; exit 1; }

    ui_title "回国流量屏蔽"
    echo "开启后：服务端识别到目标为中国大陆 IP 时直接丢弃，"
    echo "        避免服务器 IP 因回国流量被判定为代理/滥用而遭到 QoS。"
    echo "        境内 VPS（免流节点）请选 N；客户端全局模式下国内 App 将不可用。"
    echo

    if [ "$COUNTRY" = "CN" ]; then
        echo "        [!] 检测到出口在中国大陆，开启后境内目标全部不可达。"
        echo
    fi

    if [ "${AUTO_INSTALL:-0}" = "1" ]; then
        if [ "$COUNTRY" = "CN" ] || [ "${COUNTRY_FALLBACK:-0}" = "1" ]; then
            _BLOCK_CN_ON=0
        else
            _BLOCK_CN_ON=1
        fi
        if [ "$_BLOCK_CN_ON" = "1" ]; then
            echo "自动安装：回国流量屏蔽开启"
        else
            echo "自动安装：回国流量屏蔽关闭"
        fi
    elif ask_yes_no_yes "开启回国流量屏蔽"; then
        _BLOCK_CN_ON=1
    else
        _BLOCK_CN_ON=0
    fi

    if [ "$_BLOCK_CN_ON" = "1" ]; then
        if SB_BLOCK_CN_AUTO_RESTART=1 sh "$BASE/block-cn.sh" on; then
            echo "回国流量屏蔽：已开启"
        else
            echo "回国流量屏蔽：未开启（规则集下载失败，可稍后在管理面板「回国流量屏蔽」重试）"
        fi
    else
        sh "$BASE/block-cn.sh" off >/dev/null 2>&1 || true
        echo "回国流量屏蔽：已关闭"
    fi

    ui_title "初始节点配置"

    if [ -f "$BASE/route.json" ]; then
        BLOCK_UI="${C_GREEN}已开启${C_RESET}"
    else
        BLOCK_UI="${C_YELLOW}已关闭${C_RESET}"
    fi

    printf '%b\n' "  内核: ${C_CYAN}$(kernel_display_name)${C_RESET}  |  国家: ${C_CYAN}${COUNTRY}${C_RESET}"
    printf '%b\n' "  证书: ${C_CYAN}${CERT_SNI}${C_RESET}  |  回国流量屏蔽: ${BLOCK_UI}"
    printf '%b\n' "  协议: ${C_CYAN}Reality / XHTTP / Snell / AnyTLS / Hysteria2${C_RESET}"
    echo
    echo "  正在安装全部五个核心协议..."
    echo

    run_selection 6 || exit 1

    if ! ls "$INBOUND_DIR"/*.json >/dev/null 2>&1; then
        echo
        echo "没有生成协议配置，安装中止。"
        exit 1
    fi
    _MISSING_PROTOCOLS=""
    for _MP in vless-tcp-reality-enc xhttp snell anytls hysteria2; do
        [ -s "$INBOUND_DIR/$_MP.json" ] || _MISSING_PROTOCOLS="$_MISSING_PROTOCOLS $_MP"
    done
    if [ -n "$_MISSING_PROTOCOLS" ]; then
        echo "缺少协议配置：$_MISSING_PROTOCOLS，安装中止。" >&2
        exit 1
    fi

    rebuild_config || exit 1

    if ! start_service; then
        echo "[!] sing-box 启动失败，安装未完成（配置已生成，请检查端口占用后在面板重试）。" >&2
        exit 1
    fi

    # start_service 已加载 rebuild_config 生成的最终配置（route.json 在重建前写入）；
    # 这里只保留状态提示，避免安装末尾重复重启造成额外停机。
    if [ -f "$BASE/route.json" ]; then
        echo "服务已重启，回国流量屏蔽已生效。"
    fi

    ui_title "安装完成"

    echo
    echo "节点信息（客户端导入）："
    echo

    list_link_files_in_protocol_order | while IFS= read -r FILE; do

        [ -f "$FILE" ] || continue

        echo "----- $(link_file_display_name "$FILE") -----"
        cat "$FILE"
        echo
    done

    show_subscription_info

    if [ "$CERT_INSECURE" = "0" ]; then
        echo "===== TLS 证书 ====="
        echo "使用已有证书：$CERT_CRT"
        echo "SNI：$CERT_SNI（客户端按系统根证书校验，无需跳过验证）"
        echo
    elif [ -f "$CERT_CRT" ]; then
        echo "===== TLS 固定证书（可选，替代跳过证书验证）====="
        echo "v2rayN：节点设置 → 固定证书 → 粘贴下方 PEM（自动禁用跳过验证）"
        echo
        cat "$CERT_CRT"
        echo
    fi

    echo "管理面板："
    echo
    echo "    sb"
    echo

    echo "配置目录："
    echo
    echo "    $BASE"
    echo

    if [ -f "$CERT_CRT" ] && [ -f "$CERT_KEY" ]; then

        echo "证书："
        echo
        echo "    $CERT_CRT"
        echo

        echo "私钥："
        echo
        echo "    $CERT_KEY"
        echo
    fi
}

# ==========================================================
# Main
# ==========================================================

main() {

    case "${1:-}" in
        --refresh-script|--update-components|--cert|--install|--add-config)
            if [ "$#" -ne 1 ]; then
                echo "参数 ${1} 不接受额外参数。" >&2
                exit 2
            fi
            ;;
        --set-cert-dir)
            if [ "$#" -gt 2 ]; then
                echo "参数 --set-cert-dir 最多接受一个证书目录。" >&2
                exit 2
            fi
            ;;
        --auto-install|"")
            if [ "$#" -gt 1 ]; then
                echo "参数 ${1:-（无参数）} 不接受额外参数。" >&2
                exit 2
            fi
            ;;
        *)
            echo "未知参数：$1" >&2
            exit 2
            ;;
    esac

    if [ "${1:-}" = "--refresh-script" ]; then
        global_lock_acquire || exit 1
        download_install_script
        exit $?
    fi

    if [ "${1:-}" = "--update-components" ]; then
        global_lock_acquire || exit 1
        SB_DEFER_VERSION=1
        export SB_DEFER_VERSION
        detect_os
        install_dependencies || {
            echo "依赖安装失败，已中止组件更新。"
            exit 1
        }
        _UP_OK=1
        # .89 迁移：先停用并清理存量 Argo（失败不阻断更新），随后的
        # rebuild 会把订阅/链接重新生成为五节点
        cleanup_legacy_argo || true
        _UP_HAS_INBOUND=0
        for _UP_IF in "$INBOUND_DIR"/*.json; do
            [ -s "$_UP_IF" ] || continue
            case "$_UP_IF" in
                "$INBOUND_DIR/vless-argo.json"|"$INBOUND_DIR/vmess-argo.json") continue ;;
            esac
            _UP_HAS_INBOUND=1
            break
        done
        # 升降配重判（.92）：内存档位变化导致目标内核类型与当前
        # 不一致时，先换内核再更新组件，不再一直沿用旧类型。
        select_kernel_flavor
        if [ "$KERNEL_FLAVOR" != "$(kernel_flavor_current)" ]; then
            echo "[!] 内存档位变化：内核类型 $(kernel_flavor_current) -> $KERNEL_FLAVOR，正在切换。"
            install_singbox || _UP_OK=0
        fi
        install_service || { echo "[!] 服务配置更新失败。" >&2; _UP_OK=0; }
        install_link_generator || { echo "[!] 链接生成器更新失败。" >&2; _UP_OK=0; }
        install_manager || { echo "[!] 管理器更新失败。" >&2; _UP_OK=0; }
        if [ "$_UP_OK" != "1" ]; then
            echo "组件更新在安装阶段失败，已中止后续迁移/重建，避免混合状态；版本号未更新，修复后重试。" >&2
            exit 1
        fi
        SB_ROTATE_CERT=1 apply_protocol_defaults || { echo "[!] 协议默认参数/迁移更新失败。" >&2; _UP_OK=0; }
        ensure_default_dns || { echo "[!] 默认 DNS 配置更新失败。" >&2; _UP_OK=0; }
        if ! dns_config_valid; then
            echo "[!] DNS 配置校验失败。" >&2
            _UP_OK=0
        fi

        # 先更新规则集，再重建配置并启动服务，避免重启后才更新导致仍需二次重启
        _CN_SRS_BEFORE="$(sb_srs_fingerprint)"
        if [ -f "$BASE/route.json" ]; then
            if sh "$BASE/block-cn.sh" update >/dev/null 2>&1; then
                echo "回国流量屏蔽规则集已更新。"
            else
                echo "[!] 回国流量屏蔽规则集更新失败，保留旧规则继续更新。" >&2
            fi
        fi

        fix_credential_perms || { echo "[!] 凭据文件权限修复失败。" >&2; _UP_OK=0; }
        if [ "$_UP_HAS_INBOUND" = "1" ]; then
            if rebuild_config; then
                start_service || _UP_OK=0
            elif sb_srs_rollback_if_changed "$_CN_SRS_BEFORE"; then
                echo "配置校验失败，已回滚规则集，重新校验..."
                if rebuild_config; then
                    start_service || _UP_OK=0
                else
                    _UP_OK=0
                fi
            else
                _UP_OK=0
            fi
        else
            _UP_OK=0
            echo "[!] 未发现入站配置，组件更新未完成。" >&2
        fi
        start_subscription_server
        _UP_SUB_WAIT=0
        while ! subscription_running && [ "$_UP_SUB_WAIT" -lt 5 ]; do
            sleep 1
            _UP_SUB_WAIT=$((_UP_SUB_WAIT + 1))
        done
        if ! subscription_running; then
            echo "[!] 订阅服务未运行，组件更新未完成。" >&2
            _UP_OK=0
        fi
        if [ "$_UP_OK" != "1" ]; then
            echo "组件更新未全部成功（见上），版本号未更新；已完成的部分保留，修复后重新更新即可重试。" >&2
            exit 1
        fi
        if ! printf '%s\n' "$SCRIPT_VERSION" > "$BASE/script-version" ||
           ! grep -qxF "$SCRIPT_VERSION" "$BASE/script-version" 2>/dev/null; then
            echo "[!] 无法写入组件版本号。" >&2
            exit 1
        fi
        rm -f "$BASE/update-hint" "$BASE/.last-update-check"

        echo "组件已更新。"
        exit 0
    fi

    if [ "${1:-}" = "--cert" ]; then
        global_lock_acquire || exit 1
        detect_os
        load_cert_source
        cert_menu
        show_links
        exit $?
    fi

    if [ "${1:-}" = "--set-cert-dir" ]; then
        global_lock_acquire || exit 1
        detect_os
        load_cert_source
        set_cert_dir "${2:-}" || exit 1
        exit 0
    fi

    if [ "${1:-}" = "--add-config" ]; then
        global_lock_acquire || exit 1
        detect_os
        add_config_menu
        show_links
        exit $?
    fi

    if [ "${1:-}" = "--install" ]; then
        if [ -f "$BASE/config.json" ]; then
            global_lock_acquire || exit 1
            _AUTO_BACKUP="${BASE}.backup.$(date +%Y%m%d-%H%M%S).$$"
            if cp -a "$BASE" "$_AUTO_BACKUP" 2>/dev/null; then
                rm -f "$_AUTO_BACKUP/argo" "$_AUTO_BACKUP/cache.db" "$_AUTO_BACKUP/argo.log" "$_AUTO_BACKUP/.apt-install.log"
                rm -rf "$_AUTO_BACKUP/.global-operation.lock"
                echo "已备份现有配置：$_AUTO_BACKUP"
                prune_auto_backups
            else
                echo "[!] 备份现有配置失败，已中止安装。" >&2
                exit 1
            fi
        fi
        initial_setup
        exit $?
    fi

    _FORCE_AUTO=0
    case "${SB_AUTO_INSTALL:-0}" in
        1|true|TRUE|yes|YES) _FORCE_AUTO=1 ;;
    esac
    if [ "${1:-}" = "--auto-install" ]; then
        _FORCE_AUTO=1
    fi

    # 无参首次安装默认自动；SB_AUTO_INSTALL=1 强制自动安装/补齐；
    # 未强制且已安装时刷新并进入管理面板
    if [ "$_FORCE_AUTO" = "1" ] || [ ! -f "$BASE/config.json" ] || [ ! -x "$BIN" ]; then
        AUTO_INSTALL=1
        if [ "$_FORCE_AUTO" = "1" ]; then
            AUTO_INSTALL_FORCED=1
        else
            case "${SB_INTERACTIVE:-0}" in
                0|"") ;;
                *) AUTO_INSTALL=0 ;;
            esac
        fi

        # 入口写操作纳入全局锁（.91）：备份与 initial_setup 都在
        # 锁内，与面板更新互斥。initial_setup 内同 pid 再次
        # acquire 会复用本锁，不自锁；退出时 trap 释放。
        if [ -d "$GLOBAL_LOCK" ]; then
            echo "检测到其他操作正在进行，等待其完成..."
        fi
        global_lock_acquire || exit 1

        if [ -f "$BASE/config.json" ]; then
            _AUTO_BACKUP="${BASE}.backup.$(date +%Y%m%d-%H%M%S).$$"
            if cp -a "$BASE" "$_AUTO_BACKUP" 2>/dev/null; then
                # 备份排除大文件（cloudflared/cache/日志），小磁盘不爆（.50）
                rm -f "$_AUTO_BACKUP/argo" "$_AUTO_BACKUP/cache.db" \
                    "$_AUTO_BACKUP/argo.log" "$_AUTO_BACKUP/.apt-install.log"
                rm -rf "$_AUTO_BACKUP/.global-operation.lock"
                touch "$_AUTO_BACKUP" 2>/dev/null || true
                echo "已备份现有配置：$_AUTO_BACKUP"
                prune_auto_backups
            else
                echo "[!] 备份现有配置失败，已中止自动安装。" >&2
                exit 1
            fi
        fi

        initial_setup
        _INSTALL_RC=$?
        if [ "$_INSTALL_RC" -eq 0 ] && [ -x /usr/local/bin/sing-box-manager ]; then
            _SB_SV="$(sed -n 's/^SCRIPT_VERSION="\([^"]*\)".*/\1/p' /usr/local/bin/sb.sh 2>/dev/null | head -n 1)"
            if [ "$_SB_SV" != "$SCRIPT_VERSION" ]; then
                # 同步刷新（.92）：后台刷新会与随后进入的面板抢全局锁，
                # 且失败静默；这里持锁同步做完并报结果。
                /usr/local/bin/sing-box-manager --refresh-script || echo "[!] 安装脚本刷新失败，面板更新脚本时可重试。" >&2
            fi
        fi
        exit "$_INSTALL_RC"
    fi

    clear 2>/dev/null || true

    # 入口写操作纳入全局锁（.91）：刷新管理面板与面板更新互斥，
    # 面板正更新时这里等待（上限同全局锁默认）或明确报错，不再
    # 锁外替换面板文件。单人重跑时锁空闲，直接通过。
    if [ -d "$GLOBAL_LOCK" ]; then
        echo "检测到其他操作正在进行，等待其完成..."
    fi
    global_lock_acquire || exit 1

    # 每次通过一键命令进入时都刷新管理面板，避免旧版面板继续生效
    mkdir -p "$INBOUND_DIR" "$LINK_DIR" "$CERT_DIR" "$BASE/info"
    install_manager || { echo "管理面板刷新失败。" >&2; exit 1; }

    # 旧安装脚本也必须替换，避免面板继续调用旧版 sb.sh
    _SB_SV="$(sed -n 's/^SCRIPT_VERSION="\([^"]*\)".*/\1/p' /usr/local/bin/sb.sh 2>/dev/null | head -n 1)"
    if [ "$_SB_SV" != "$SCRIPT_VERSION" ] && [ -x /usr/local/bin/sing-box-manager ]; then
        /usr/local/bin/sing-box-manager --refresh-script || echo "[!] 安装脚本刷新失败，面板更新脚本时可重试。" >&2
    fi

    # 交接（.91）：进面板前释放入口锁并恢复默认 trap，面板按
    # 自己的节奏 acquire（不等待、拒绝并发），避免入口持锁导致
    # 面板操作被自己的父进程锁拒绝（自锁）。
    global_lock_release
    trap - EXIT INT TERM

    if [ -x /usr/local/bin/sb ]; then
        /usr/local/bin/sb
        exit $?
    fi

    echo "管理面板安装失败。"
    exit 1
}

main "$@"
