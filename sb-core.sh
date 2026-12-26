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
#   Vless-tcp-reality-enc（VLESS + TCP + REALITY + Vision + VLESS Encryption）
#   Vless-xhttp-reality-enc（VLESS + XHTTP + REALITY + Vision + VLESS Encryption）
#   Snell v6（流量塑形混淆）
#   AnyTLS（TLS + 填充方案）
#   Hysteria2（TLS + Salamander QUIC 混淆）
#   VMess-WS（Argo 隧道，经 Cloudflare Tunnel 回源）
#
# Features:
#   - Auto detect architecture
#   - 双内核：按内存自动选择（低于128MB用 sing-box-extended-lite，128MB及以上用完整版）
#   - UUID / Reality KeyPair / ShortID
#   - 100-year self-signed certificate (domain / IP configurable)
#   - 支持指定已有证书目录（自动扫描 fullchain.pem / privkey.pem）
#   - BBR auto enable
#   - Default dual DNS 1.1.1.1 + 8.8.8.8
#   - Interactive configuration
#   - Multi-config management
#   - Vless-tcp-reality-enc / Vless-xhttp-reality-enc / AnyTLS / Hysteria2 links + Snell 客户端配置
#   - Argo tunnel（VMess-WS）management via cloudflared
#   - WARP split routing via wireguard endpoint
#   - systemd / crontab（Alpine）
#   - sb management panel
# ==========================================================

set -u

# Keep in sync with SCRIPT_VERSION in sb.sh for older manager update checks.
SCRIPT_VERSION="2026.12.22.40"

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
SUB_LOCK="$BASE/.subscription.lock"
SUB_PID_FILE="$BASE/.subscription-httpd.pid"
SERVER_IP_FILE="$BASE/server-ip"

ARGO_BIN="$BASE/argo"
ARGO_CTL="$BASE/argo-ctl.sh"
ARGO_MODE_FILE="$BASE/argo-mode"
ARGO_INBOUND_FILE="$INBOUND_DIR/vmess-argo.json"
ARGO_TAG="vmess-argo"
ARGO_WS_PATH="/vmess-argo"
ARGO_PORT="${ARGO_PORT:-8001}"

WARP_ENDPOINTS_FILE="$BASE/warp-endpoints.json"
WARP_ROUTE_FILE="$BASE/warp-route.json"

if [ -t 1 ]; then
    C_RESET='\033[0m'
    C_CYAN='\033[36m'
    C_PURPLE='\033[35m'
    C_GREEN='\033[32m'
    C_YELLOW='\033[33m'
    C_RED='\033[31m'
else
    C_RESET=""
    C_CYAN=""
    C_PURPLE=""
    C_GREEN=""
    C_YELLOW=""
    C_RED=""
fi

ui_title() {
    printf '\n'
    printf '%b\n' "  ${C_CYAN}================================================${C_RESET}"
    printf '%b\n' "  ${C_CYAN}             $1${C_RESET}"
    printf '%b\n' "  ${C_CYAN}================================================${C_RESET}"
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
ACME_CERT_DIR="$BASE/acme"
CERT_SERVICE="https://ssl.641666.xyz/generate"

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

# base64url（无 padding）：URL 里传域名/IP 用
cert_b64url() {
    printf '%s' "$1" | base64 | tr -d '\r\n=' | tr '+/' '-_'
}

# 记住用户选的证书域名，下次运行沿用
cert_save_name() {
    printf '%s\n' "$CERT_SNI" > "$CERT_NAME_FILE"
    chmod 600 "$CERT_NAME_FILE" 2>/dev/null || true
}

load_cert_source() {

    # 1) 默认：脚本自签，域名取 cert-name（缺省 www.analog.com）
    CERT_SNI="$CERT_DEFAULT_SNI"

    if [ -s "$CERT_NAME_FILE" ]; then
        _N="$(sed -n '1p' "$CERT_NAME_FILE" | sed 's/^[[:space:]]*//; s/[[:space:]]*$//')"
        [ -n "$_N" ] && CERT_SNI="$_N"
    fi

    CERT_INSECURE="1"
    CERT_EXTERNAL="0"
    cert_apply_name

    # 2) 外部证书目录优先
    [ -f "$CERT_SRC_CONF" ] || return 0

    . "$CERT_SRC_CONF"

    # 外部证书被移走时回退自签，避免配置指向不存在的文件
    if [ ! -s "$CERT_CRT" ] || [ ! -s "$CERT_KEY" ]; then
        CERT_SNI="$CERT_DEFAULT_SNI"
        CERT_INSECURE="1"
        CERT_EXTERNAL="0"
        cert_apply_name
    else
        CERT_EXTERNAL="1"
    fi
}

load_cert_source

if [ "$(id -u)" != "0" ]; then
    echo "请使用 root 运行。"
    exit 1
fi

# 限制 Go 堆内存，避免小内存机器上 sing-box 启动/运行时触发 OOM
export GOMEMLIMIT=24MiB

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

valid_port() {
    case "${1:-}" in
        ''|*[!0-9]*) return 1 ;;
    esac
    [ "$1" -ge 1 ] && [ "$1" -le 65535 ]
}

inbound_has_port() {
    for _F in "$INBOUND_DIR"/*.json; do
        [ -f "$_F" ] || continue
        [ "$(jq -r '.listen_port' "$_F" 2>/dev/null)" = "$1" ] && return 0
    done
    return 1
}

next_inbound_port() {
    _MAX=0
    for _F in "$INBOUND_DIR"/*.json; do
        [ -f "$_F" ] || continue
        [ "$_F" = "$ARGO_INBOUND_FILE" ] && continue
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
    printf "按 Enter 继续..."
    read x
}

command_exists() {
    command -v "$1" >/dev/null 2>&1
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
    for _DC in curl wget tar gzip jq openssl busybox; do
        command_exists "$_DC" || return 1
    done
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

    printf "%s [y/N]: " "$1"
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

rate_opt() {
    # 下载/解压限速，压住脏页生成速率，避免小内存机器触发 OOM
    echo "--limit-rate=2m"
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

    if dependencies_ready; then
        return 0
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
    for c in curl wget tar gzip jq openssl busybox; do
        command_exists "$c" || MISSING="${MISSING:+$MISSING }$c"
    done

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
install_jq_static() {

    case "$SB_ARCH" in
        amd64) JQ_ARCH="amd64" ;;
        arm64) JQ_ARCH="arm64" ;;
        armv7) JQ_ARCH="armhf" ;;
        *) return 1 ;;
    esac

    echo "[+] 软件源不可用，尝试下载 jq 静态二进制..."

    curl -fsSL --max-time 60 \
        "https://github.com/jqlang/jq/releases/latest/download/jq-linux-$JQ_ARCH" \
        -o /usr/local/bin/jq 2>/dev/null || return 1

    chmod 755 /usr/local/bin/jq

    if /usr/local/bin/jq --version >/dev/null 2>&1; then
        echo "[+] jq 已安装到 /usr/local/bin/jq（$(/usr/local/bin/jq --version)）"
        return 0
    fi

    rm -f /usr/local/bin/jq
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

    _ENV_FLAVOR=""
    case "${SB_KERNEL:-}" in
        lite|extended-lite|low|1) _ENV_FLAVOR="extended-lite" ;;
        full|extended|official|complete|2) _ENV_FLAVOR="extended" ;;
        "") ;;
        *) echo "[!] 未识别的 SB_KERNEL=${SB_KERNEL}，将按系统内存自动选择。" ;;
    esac

    if [ -n "$_ENV_FLAVOR" ]; then
        KERNEL_FLAVOR="$_ENV_FLAVOR"
        _KERNEL_REASON="已通过 SB_KERNEL 指定"
    else
        KERNEL_FLAVOR="$(detect_memory_mode)"
        _KERNEL_REASON="已按系统内存自动识别"
    fi
    case "$KERNEL_FLAVOR" in
        extended-lite|extended) ;;
        *) KERNEL_FLAVOR="extended-lite" ;;
    esac

    ui_title "内核准备"
    printf '%b\n' "  ${_KERNEL_REASON}: ${C_CYAN}$(kernel_display_name "$KERNEL_FLAVOR")${C_RESET}"
    if [ "$KERNEL_FLAVOR" = "extended-lite" ]; then
        echo "  低内存模式：保留当前五协议；Argo 组件安装但不自动启动；不含 WARP"
    else
        echo "  完整模式：含 gVisor / WARP，自动启动 Argo"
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
    JSON="$(curl -fsSL "$API" 2>/dev/null || true)"
    LTAG="$(printf '%s\n' "$JSON" | jq -r '.tag_name // empty' 2>/dev/null)"

    if [ -z "$LTAG" ] || [ "$LTAG" = "null" ]; then
        echo "获取 ${_KLABEL} 最新版本失败。"
        echo "请检查网络后重试。"
        exit 1
    fi

    VERSION="${LTAG#v}"
    FILE="${_KFILEPREFIX}-${VERSION}-linux-${SB_ARCH}.tar.gz"
    URL="https://github.com/${_KREPO}/releases/download/${LTAG}/${FILE}"

    echo "内核版本：$VERSION"
    echo "内核类型：$FLAVOR"

    TMP="$(work_dir singbox-install)"

    echo "[+] $URL"

    OK=""
    TRY=0

    while [ -z "$OK" ] && [ "$TRY" -lt 3 ]; do
        TRY=$((TRY+1))

        rm -rf "$TMP"
        mkdir -p "$TMP"

        if wget -q --show-progress $(rate_opt) "$URL" -O- | tar -xzf - -C "$TMP"; then
            OK=1
        else
            echo "下载或解压失败，重试 $TRY/3 ..."
            sleep 3
        fi
    done

    [ -n "$OK" ] || {
        echo "下载或解压失败。"
        rm -rf "$TMP"
        exit 1
    }

    SB="$(find "$TMP" -type f -name sing-box | head -n 1)"

    [ -n "$SB" ] || {
        echo "sing-box 二进制不存在。"
        exit 1
    }

    mv "$SB" "$BIN"
    chown 0:0 "$BIN" 2>/dev/null || true
    chmod 755 "$BIN"

    rm -rf "$TMP"

    printf '%s\n' "$VERSION" > "$BASE/sing-box-version"

    printf '%s\n' "$FLAVOR" > "$BASE/kernel-flavor"
    if [ "$FLAVOR" = "extended" ]; then
        printf '%s\n' 1 > "$BASE/kernel-gvisor" 2>/dev/null || true
    else
        printf '%s\n' 0 > "$BASE/kernel-gvisor" 2>/dev/null || true
    fi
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

    echo
    printf "请输入统一伪装域名 (SNI) [默认: %s]: " "$CERT_SNI"
    read CERT_INPUT

    CERT_INPUT="$(printf '%s' "$CERT_INPUT" | sed 's/^[[:space:]]*//; s/[[:space:]]*$//')"

    [ -n "$CERT_INPUT" ] || return 0

    if ! cert_valid_name "$CERT_INPUT"; then
        echo
        echo "[!] 域名格式不合法：$CERT_INPUT"
        echo "    域名需含至少两段（如 example.com），IP 需为标准写法。"
        return 1
    fi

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

    # 优先使用证书服务（Cloudflare Worker 生成，无需安装 openssl）
    # 域名经 base64url 编码后放在 d 参数，服务端会校验格式
    CERT_ENC="$(cert_b64url "$CERT_SNI")"

    CERT_JSON="$(curl -fsSL --max-time 30 "$CERT_SERVICE?d=$CERT_ENC" 2>/dev/null || true)"

    if [ -n "$CERT_JSON" ]; then
        printf '%s' "$CERT_JSON" | jq -r '.certificate_pem // empty' > "$CRT" 2>/dev/null
        printf '%s' "$CERT_JSON" | jq -r '.private_key_pem // empty' > "$KEY" 2>/dev/null

        # 服务端拒绝时返回 {"error": "..."}，把原因带给用户
        if [ ! -s "$CRT" ] || [ ! -s "$KEY" ]; then
            CERT_ERR="$(printf '%s' "$CERT_JSON" | jq -r '.error // empty' 2>/dev/null)"
            [ -n "$CERT_ERR" ] && echo "[!] 证书服务拒绝：$CERT_ERR"
            rm -f "$CRT" "$KEY"
        fi
    fi

    if [ ! -s "$KEY" ] || [ ! -s "$CRT" ]; then

        echo "[+] 证书服务不可用，回退 openssl 本地生成。"

        command_exists openssl || {
            if [ "$OS_ID" = "alpine" ]; then
                apk add openssl >/dev/null 2>&1
            else
                DEBIAN_FRONTEND=noninteractive apt-get install -y openssl >/dev/null 2>&1
            fi
        }

        command_exists openssl || {
            echo "证书服务不可用且 openssl 安装失败。"
            return 1
        }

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
keyUsage = critical,digitalSignature,keyEncipherment
extendedKeyUsage = serverAuth

[alt_names]
$SAN_LINE
EOF

        openssl req \
            -x509 \
            -nodes \
            -newkey rsa:2048 \
            -sha256 \
            -days 36500 \
            -keyout "$KEY" \
            -out "$CRT" \
            -config "$CERT_DIR/openssl.cnf" \
            >/dev/null 2>&1
    fi

    if [ ! -s "$KEY" ] || [ ! -s "$CRT" ]; then
        echo "证书生成失败。"
        return 1
    fi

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

# 在目录中递归查找同目录下的 fullchain.pem + privkey.pem
# 输出：证书路径|私钥路径
cert_scan_dir() {

    DIR="$1"

    [ -d "$DIR" ] || return 1

    LIST="$BASE/.cert-scan.$$"

    find "$DIR" -maxdepth 6 -type f \
        \( -name fullchain.pem -o -name privkey.pem \) \
        2>/dev/null > "$LIST"

    FIRST_CRT=""
    FIRST_KEY=""

    while IFS= read -r F; do

        case "$F" in
            */fullchain.pem)
                D="$(dirname "$F")"
                if [ -s "$D/privkey.pem" ]; then
                    rm -f "$LIST"
                    printf '%s|%s\n' "$F" "$D/privkey.pem"
                    return 0
                fi
                [ -n "$FIRST_CRT" ] || FIRST_CRT="$F"
                ;;
            */privkey.pem)
                [ -n "$FIRST_KEY" ] || FIRST_KEY="$F"
                ;;
        esac

    done < "$LIST"

    rm -f "$LIST"

    if [ -n "$FIRST_CRT" ] && [ -n "$FIRST_KEY" ]; then
        printf '%s|%s\n' "$FIRST_CRT" "$FIRST_KEY"
        return 0
    fi

    return 1
}

# 从证书中取域名（优先 SAN，其次 CN）
cert_sni_from_crt() {

    [ -s "$1" ] || return 1
    command_exists openssl || return 1

    SNI="$(openssl x509 -in "$1" -noout -ext subjectAltName 2>/dev/null |
        tr ', ' '\n\n' |
        sed -n 's/^DNS://p' |
        head -n 1)"

    if [ -z "$SNI" ]; then
        SNI="$(openssl x509 -in "$1" -noout -subject 2>/dev/null |
            sed -n 's/.*CN *= *//p' |
            sed 's/,.*//' |
            head -n 1)"
    fi

    [ -n "$SNI" ] || return 1

    printf '%s' "$SNI"
}

write_cert_source() {

    mkdir -p "$BASE"

    {
        printf "CERT_CRT='%s'\n" "$CERT_CRT"
        printf "CERT_KEY='%s'\n" "$CERT_KEY"
        printf "CERT_SNI='%s'\n" "$CERT_SNI"
        printf "CERT_INSECURE='%s'\n" "$CERT_INSECURE"
    } > "$CERT_SRC_CONF"

    chmod 600 "$CERT_SRC_CONF"
}

cert_using_external() {

    [ "${CERT_EXTERNAL:-0}" = "1" ]
}

# 把当前证书路径/SNI 同步到已有节点（REALITY 同步 SNI 与握手目标）
apply_cert_paths() {

    CHANGED=""

    for F in "$INBOUND_DIR"/*.json; do

        [ -f "$F" ] || continue

        jq -e '.tls != null' "$F" >/dev/null 2>&1 || continue

        TMPF="$F.cert.tmp"

        if jq --arg crt "$CERT_CRT" \
              --arg key "$CERT_KEY" \
              --arg sni "$CERT_SNI" \
              'if .tls.reality.enabled == true then
                 .tls.server_name = $sni
                 | .tls.reality.handshake.server = $sni
               else
                 .tls.certificate_path = $crt
                 | .tls.key_path = $key
                 | .tls.server_name = $sni
               end' \
              "$F" > "$TMPF" 2>/dev/null; then
            mv "$TMPF" "$F"
            CHANGED=1
        else
            rm -f "$TMPF"
        fi

    done

    [ -n "$CHANGED" ] || return 0

    for INF in "$BASE/info"/*; do
        [ -f "$INF" ] || continue
        grep -q '^SNI=' "$INF" 2>/dev/null || continue
        sed -i "s|^SNI=.*|SNI=$CERT_SNI|" "$INF"
    done

    echo "[+] 已刷新现有节点的证书路径、SNI 和订阅配置。"

    if rebuild_config; then
        start_service >/dev/null 2>&1 || true
    fi
}

# 指定已有证书目录（自动扫描 fullchain.pem / privkey.pem）
set_cert_dir() {

    DIR="$1"

    [ -n "$DIR" ] || return 1
    [ -d "$DIR" ] || {
        echo "目录不存在：$DIR"
        return 1
    }

    FOUND="$(cert_scan_dir "$DIR")"

    [ -n "$FOUND" ] || {
        echo "在 $DIR 中没有找到 fullchain.pem 与 privkey.pem（已递归扫描 6 层）。"
        return 1
    }

    NEW_CRT="${FOUND%%|*}"
    NEW_KEY="${FOUND#*|}"

    NEW_SNI="$(cert_sni_from_crt "$NEW_CRT")"
    NEW_SNI="$(printf '%s' "$NEW_SNI" | sed 's/^[[:space:]]*//; s/[[:space:]]*$//')"

    if [ -z "$NEW_SNI" ] || ! cert_valid_name "$NEW_SNI"; then
        if [ -n "$NEW_SNI" ]; then
            echo "[!] 证书中的域名/SNI 不合法：$NEW_SNI"
        else
            echo "[!] 无法从证书解析域名（证书无 CN/SAN）或未安装 openssl。"
        fi
        if [ "${AUTO_INSTALL:-0}" = "1" ]; then
            echo "自动安装无法确认外部证书的 SNI，已取消。"
            return 1
        fi
        printf "请输入统一伪装域名 (SNI) [默认: %s]: " "$CERT_DEFAULT_SNI"
        IFS= read -r NEW_SNI || return 1
        NEW_SNI="$(printf '%s' "$NEW_SNI" | sed 's/^[[:space:]]*//; s/[[:space:]]*$//')"
    fi

    [ -n "$NEW_SNI" ] || NEW_SNI="$CERT_DEFAULT_SNI"
    if ! cert_valid_name "$NEW_SNI"; then
        echo "[!] SNI 不合法：$NEW_SNI"
        return 1
    fi

    CERT_CRT="$NEW_CRT"
    CERT_KEY="$NEW_KEY"
    CERT_SNI="$NEW_SNI"
    CERT_INSECURE="0"
    CERT_EXTERNAL="1"

    # 自签证书（issuer == subject）仍需客户端跳过验证
    ISS="$(openssl x509 -in "$CERT_CRT" -noout -issuer 2>/dev/null | sed 's/^issuer=//')"
    SUB="$(openssl x509 -in "$CERT_CRT" -noout -subject 2>/dev/null | sed 's/^subject=//')"
    if [ -n "$ISS" ] && [ "$ISS" = "$SUB" ]; then
        CERT_INSECURE="1"
    fi

    write_cert_source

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

    rm -f "$CERT_SRC_CONF"

    load_cert_source

    ask_cert_domain || return 1

    generate_certificate || return 1

    apply_cert_paths

    echo "[+] 已切回脚本自签证书（SNI $CERT_SNI）。"
}

# 下载并运行仓库里的证书申请脚本，再把申请结果接入当前节点。
# SB_CERT_FROM_MENU=1 让包装器只负责申请，应用证书在当前进程内完成。
apply_real_cert_acme() {
    echo "下载证书申请脚本..."
    CERT_TOOL="/tmp/sb-acme.sh"

    if ! curl -fsSL --max-time 20 -H "Accept: application/vnd.github.raw" \
        "https://api.github.com/repos/${DEPLOY_REPO}/contents/acme.sh" -o "$CERT_TOOL"; then
        echo "下载失败，请检查网络。"
        return 1
    fi

    ACME_CERT_DIR="$ACME_CERT_DIR" SB_CERT_FROM_MENU=1 sh "$CERT_TOOL"
    rm -f "$CERT_TOOL"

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
        echo "当前：已有证书目录"
        echo "  证书：$CERT_CRT"
        echo "  私钥：$CERT_KEY"
        echo "  域名：$CERT_SNI"
    else
        echo "当前：脚本自签证书（$CERT_SNI，客户端跳过验证或固定 PEM）"
    fi

    echo "  【证书操作】"
    printf '%b\n' "    ${C_GREEN}[1]${C_RESET} 申请真实证书（acme.sh）"
    printf '%b\n' "    ${C_GREEN}[2]${C_RESET} 指定已有证书目录（自动扫描 fullchain.pem / privkey.pem）"
    printf '%b\n' "    ${C_GREEN}[3]${C_RESET} 重新生成自签证书（可自定义域名 / IP）"
    printf '%b\n' "    ${C_YELLOW}[0]${C_RESET} 返回"
    echo
    printf "  请输入选项 [0-3]："
    read C

    case "$C" in

        1)
            apply_real_cert_acme
            ;;

        2)
            printf "证书目录（如 /etc/nginx/cert）："
            read DIR
            [ -n "$DIR" ] || {
                echo "未输入。"
                return
            }
            set_cert_dir "$DIR"
            ;;

        3)
            cert_use_selfsigned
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
    echo "  【证书来源】"
    printf '%b\n' "    ${C_GREEN}[1]${C_RESET} 脚本自签证书（默认，100 年，域名可自定义，客户端跳过验证或固定 PEM）"
    printf '%b\n' "    ${C_GREEN}[2]${C_RESET} 使用已有证书目录（递归查找 fullchain.pem + privkey.pem）"
    printf '%b\n' "    ${C_GREEN}[3]${C_RESET} 申请真实证书（80 端口 / DNS API 验证）"
    echo
    printf "  请输入选项 [1]："
    read C

    case "$C" in
        2)
            printf "证书目录（如 /etc/nginx/cert）："
            read DIR

            if [ -n "$DIR" ]; then
                set_cert_dir "$DIR" || echo "已保持脚本自签证书。"
            fi
            ;;
        3)
            if ! apply_real_cert_acme; then
                echo "真实证书申请未完成，继续使用脚本自签证书。"
                ask_cert_domain
            fi
            ;;
        *)
            # 默认自签：允许指定域名 / IP
            ask_cert_domain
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

            cat > /etc/sysctl.d/99-sing-box-bbr.conf <<EOF
net.core.default_qdisc=fq
net.ipv4.tcp_congestion_control=bbr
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
    [ -f "$_VE_FILE" ] || return 0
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
        echo "[!] 未确认内核支持 VLESS Encryption（需要 1.14 及以上），$_VE_TAG 保持原有配置；请先在面板 [9] 更新/切换内核。"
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
    [ -f "$_VP_FILE" ] || return 0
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

apply_protocol_defaults() {
    _F="$BASE/inbounds/anytls.json"
    if [ -f "$_F" ] && command_exists jq; then
        if jq '.padding_scheme = ["stop=2", "0=100-200", "1=100-200"] | .tls.alpn = ["h2", "http/1.1"]' "$_F" > "$_F.opt" 2>/dev/null; then
            mv -f "$_F.opt" "$_F"
            chmod 600 "$_F" 2>/dev/null || true
        else
            rm -f "$_F.opt"
        fi
    fi

    ensure_vless_encryption_for_tag xhttp
    ensure_vless_encryption_for_tag vless-tcp-reality-enc
    apply_vless_reality_profile xhttp
    apply_vless_reality_profile vless-tcp-reality-enc
    return 0
}

ensure_default_dns() {

    DNS_FILE="$BASE/dns.json"

    if [ -s "$DNS_FILE" ]; then
        # 仅迁移完整匹配的旧版单 DNS 默认配置；含规则、额外字段或自定义标签的配置一律保留
        if command_exists jq && jq -e '
            (. | type == "object")
            and ((keys_unsorted - ["dns"]) | length == 0)
            and (.dns | type == "object")
            and ((.dns | keys_unsorted - ["servers", "final"]) | length == 0)
            and (.dns.servers | type == "array")
            and (.dns.servers | length == 1)
            and (.dns.servers[0] | type == "object")
            and ((.dns.servers[0] | keys_unsorted - ["type", "tag", "server"]) | length == 0)
            and (.dns.servers[0].type == "udp")
            and ((.dns.servers[0].tag // "dns-1") == "dns-1")
            and ((.dns.servers[0].server == "1.1.1.1") or (.dns.servers[0].server == "8.8.8.8"))
            and ((.dns.final // "dns-1") == "dns-1")
        ' "$DNS_FILE" >/dev/null 2>&1; then
            :
        else
            return 0
        fi
    fi

    cat > "$DNS_FILE" <<'EOF'
{
  "dns": {
    "servers": [
      {
        "type": "udp",
        "tag": "dns-1",
        "server": "1.1.1.1"
      },
      {
        "type": "udp",
        "tag": "dns-2",
        "server": "8.8.8.8"
      }
    ],
    "final": "dns-1"
  }
}
EOF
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
# Vless-xhttp-reality-enc（VLESS + XHTTP + REALITY + Vision + VLESS Encryption）
# ==========================================================

add_xhttp() {

    TAG="xhttp"
    FILE="$INBOUND_DIR/${TAG}.json"

    if [ -f "$FILE" ]; then
        echo "该配置已经存在。"
        return
    fi

    UUID="$(generate_uuid)"; [ -n "$UUID" ] || { echo "UUID 生成失败。"; return 1; }
    generate_reality || return 1
    generate_vless_encryption || return 1

    SNI="$CERT_SNI"
    PORT="${1:-40444}"
    # XHTTP 配置：路径为 <UUID>-xh；同一节点的客户端必须使用相同路径
    XHTTP_PATH="${UUID}-xh"

    cat > "$FILE" <<EOF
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

    echo "Vless-xhttp-reality-enc 已添加。"
}

# ==========================================================
# Vless-tcp-reality-enc（VLESS + TCP + REALITY + Vision + VLESS Encryption）
# ==========================================================

add_vless_tcp() {

    TAG="vless-tcp-reality-enc"
    FILE="$INBOUND_DIR/${TAG}.json"

    if [ -f "$FILE" ]; then
        echo "该配置已经存在。"
        return
    fi

    UUID="$(generate_uuid)"; [ -n "$UUID" ] || { echo "UUID 生成失败。"; return 1; }
    generate_reality || return 1
    generate_vless_encryption || return 1

    SNI="$CERT_SNI"
    PORT="${1:-40443}"

    cat > "$FILE" <<EOF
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

    save_info "$TAG" \
        "UUID=$UUID" \
        "PUBLIC_KEY=$PUBLIC_KEY" \
        "SHORT_ID=$SHORT_ID" \
        "SNI=$SNI" \
        "PORT=$PORT" \
        "VLESS_DECRYPTION=$VLESS_DECRYPTION" \
        "VLESS_ENCRYPTION=$VLESS_ENCRYPTION"

    append_order "$(basename "$FILE")"

    echo "Vless-tcp-reality-enc 已添加。"
}

# ==========================================================
# Snell v6
# ==========================================================

add_snell() {

    TAG="snell"
    FILE="$INBOUND_DIR/${TAG}.json"

    if [ -f "$FILE" ]; then
        echo "该配置已经存在。"
        return
    fi

    PSK="$(random_password)"; [ -n "$PSK" ] || { echo "PSK 生成失败。"; return 1; }
    PORT="${1:-40445}"

    cat > "$FILE" <<EOF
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

    save_info "$TAG" \
        "PSK=$PSK" \
        "PORT=$PORT" \
        "MODE=default"

    append_order "$(basename "$FILE")"

    echo "Snell v6 已添加（已启用 default 流量塑形）。"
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

    cat > "$FILE" <<EOF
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
            case "$DOWN" in
                ''|*[!0-9]*) ;;
                *) break ;;
            esac
            [ -n "$DOWN" ] && echo "请输入数字 Mbps，或留空不限制。"
            [ -z "$DOWN" ] && break
        done
    fi

    # 上下行都留空时不写带宽字段，让客户端使用 BBR 自动探测吞吐
    if [ -n "$UP" ] && [ -n "$DOWN" ]; then

        SPEED="
  \"up_mbps\": $UP,
  \"down_mbps\": $DOWN,"

    else
        SPEED=""
    fi

    cat > "$FILE" <<EOF
{
  "type": "hysteria2",
  "tag": "$TAG",
  "listen": "::",
  "listen_port": $PORT,$SPEED
  "ignore_client_bandwidth": false,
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
    sed -i 's/"listen_port": \([0-9]*\),  \{0,1\}/"listen_port": \1,/' "$FILE"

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
    TMPO="$BASE/order.tmp"

    : > "$TMPO"

    if [ -f "$ORDER" ]; then

        while IFS= read -r FNAME; do

            [ -n "$FNAME" ] || continue

            [ -f "$INBOUND_DIR/$FNAME" ] || continue

            grep -qxF "$FNAME" "$TMPO" || printf '%s\n' "$FNAME" >> "$TMPO"

        done < "$ORDER"
    fi

    for F in "$INBOUND_DIR"/*.json; do

        [ -f "$F" ] || continue

        FNAME="$(basename "$F")"

        grep -qxF "$FNAME" "$TMPO" || printf '%s\n' "$FNAME" >> "$TMPO"
    done

    mv "$TMPO" "$ORDER"
}


# ==========================================================
# Rebuild config
# ==========================================================

rebuild_config() {

    mkdir -p "$INBOUND_DIR"

    ensure_default_dns

    ensure_order

    TMP="$BASE/config.tmp.json"
    INLIST="$BASE/inbounds.list.json"

    if ls "$INBOUND_DIR"/*.json >/dev/null 2>&1; then

        jq -s '.' "$INBOUND_DIR"/*.json > "$INLIST" 2>/dev/null || {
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
                            action: "reject",
                            ip_is_private: true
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
                            action: "reject",
                            ip_is_private: true
                        }
                    ],
                    final: "direct"
                }
            }' > "$TMP" 2>/dev/null
    fi

    rm -f "$INLIST"

    if [ ! -s "$TMP" ]; then
        echo "配置合并失败。"
        return 1
    fi

    # 回国流量屏蔽（route.json 由 block-cn.sh 维护，存在即合并）
    if [ -f "$BASE/route.json" ]; then

        if ! jq -e '.route | type == "object" and (.rules | type == "array" and length > 0) and (.final | type == "string")' "$BASE/route.json" >/dev/null 2>&1; then
            rm -f "$TMP"
            echo "route.json 解析失败。"
            return 1
        fi

        if jq --slurpfile r "$BASE/route.json" '. + {route: $r[0].route}' "$TMP" > "$TMP.route" 2>/dev/null; then
            mv -f "$TMP.route" "$TMP"
        else
            rm -f "$TMP.route" "$TMP"
            echo "route.json 解析失败。"
            return 1
        fi
    fi

    if [ -f "$WARP_ENDPOINTS_FILE" ]; then

        if jq --slurpfile w "$WARP_ENDPOINTS_FILE" --arg cache "$BASE/cache.db" '
            . + {endpoints: ($w[0].endpoints // [])}
            | .experimental = ((.experimental // {}) |
                .cache_file = ((.cache_file // {}) |
                    .enabled = true |
                    .path = $cache))
        ' "$TMP" > "$TMP.warp" 2>/dev/null; then
            mv -f "$TMP.warp" "$TMP"
        else
            rm -f "$TMP.warp" "$TMP"
            echo "WARP endpoints 解析失败。"
            return 1
        fi
    fi

    if [ -f "$WARP_ROUTE_FILE" ]; then

        if jq --slurpfile w "$WARP_ROUTE_FILE" '
            .route = ((.route // {}) |
                .rule_set = ((.rule_set // []) + ($w[0].route.rule_set // [])) |
                .rules = ((.rules // []) + ($w[0].route.rules // [])))
        ' "$TMP" > "$TMP.warp-route" 2>/dev/null; then
            mv -f "$TMP.warp-route" "$TMP"
        else
            rm -f "$TMP.warp-route" "$TMP"
            echo "WARP route 解析失败。"
            return 1
        fi
    fi

    if [ -f "$BASE/dns.json" ]; then
        _DNS_FINAL="$(jq -r '.dns.final // .dns.servers[0].tag // empty' "$BASE/dns.json" 2>/dev/null)"
        if [ -n "$_DNS_FINAL" ]; then
            if jq --arg resolver "$_DNS_FINAL" \
                '.route = ((.route // {}) | .default_domain_resolver = (.default_domain_resolver // $resolver))' \
                "$TMP" > "$TMP.resolver" 2>/dev/null; then
                mv -f "$TMP.resolver" "$TMP"
            else
                rm -f "$TMP.resolver" "$TMP"
                echo "DNS 路由配置合并失败。"
                return 1
            fi
        fi
    fi

    chmod 600 "$TMP" 2>/dev/null || true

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

    if ! "$BIN" check -c "$TMP"; then
        rm -f "$TMP"
        if [ "$_SV_STOPPED" = "1" ]; then
            start_service >/dev/null 2>&1 || true
        else
            rm -f "$BASE/.maintenance"
        fi
        echo "配置校验失败，已保留原配置。"
        return 1
    fi

    mv "$TMP" "$CONFIG"

    chmod 600 "$CONFIG"

    if [ -x "$BASE/generate-links.sh" ]; then
        "$BASE/generate-links.sh" >/dev/null 2>&1 || true
    fi
}

# ==========================================================
# Local IP subscription
# ==========================================================

install_subscription_support() {

    mkdir -p "$SUB_DIR"

    cat > "$BASE/generate-subscription.sh" <<'SUBEOF'
#!/bin/sh

BASE="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
LINK_DIR="$BASE/links"
SUB_DIR="$BASE/subscription"
TOKEN_FILE="$BASE/sub-token"
SERVER_IP_FILE="$BASE/server-ip"
ARGO_DOMAIN_FILE="$BASE/argo-domain"

CERT_INSECURE="1"
[ -f "$BASE/cert-source.conf" ] && . "$BASE/cert-source.conf"
if [ "$CERT_INSECURE" = "0" ]; then INS=false; else INS=true; fi

COUNTRY="US"
if [ -f "$BASE/server-info" ]; then
    COUNTRY="$(sed -n 's/^COUNTRY=//p' "$BASE/server-info")"
fi
[ -n "$COUNTRY" ] || COUNTRY="US"

IP="${SERVER_IP:-}"
if [ -z "$IP" ] || [ "$IP" = "YOUR_SERVER_IP" ]; then
    if [ -s "$SERVER_IP_FILE" ]; then
        IP="$(sed -n '1p' "$SERVER_IP_FILE" 2>/dev/null | tr -d ' \r\n')"
    fi
fi
if [ -z "$IP" ] || [ "$IP" = "YOUR_SERVER_IP" ]; then
    IP="$(curl -4 -fsSL --max-time 4 https://api.ipify.org 2>/dev/null | tr -d ' \r\n' || true)"
    [ -n "$IP" ] || IP="$(curl -4 -fsSL --max-time 4 https://ipv4.icanhazip.com 2>/dev/null | tr -d ' \r\n' || true)"
    [ -n "$IP" ] || IP="$(curl -4 -fsSL --max-time 4 https://ipinfo.io/ip 2>/dev/null | tr -d ' \r\n' || true)"
    [ -n "$IP" ] || IP="$(curl -6 -fsSL --max-time 4 https://api.ipify.org 2>/dev/null | tr -d ' \r\n' || true)"
    [ -n "$IP" ] || IP="$(curl -6 -fsSL --max-time 4 https://ipv6.icanhazip.com 2>/dev/null | tr -d ' \r\n' || true)"
    [ -n "$IP" ] || IP="$(hostname -I 2>/dev/null | awk '{print $1}')"
    [ -n "$IP" ] || IP="YOUR_SERVER_IP"
    if [ "$IP" != "YOUR_SERVER_IP" ]; then
        printf '%s\n' "$IP" > "$SERVER_IP_FILE"
        chmod 644 "$SERVER_IP_FILE" 2>/dev/null || true
    fi
fi
case "$IP" in
    *:*) HOST="[$IP]" ;;
    *) HOST="$IP" ;;
esac

rm -f "$BASE/sub-port" "$BASE/subscription.info"

MIN_PORT=""
FOUND=0
for F in "$BASE/inbounds"/*.json; do
    [ -f "$F" ] || continue
    FOUND=1
    [ "$F" = "$BASE/inbounds/vmess-argo.json" ] && continue
    P="$(jq -r '.listen_port' "$F" 2>/dev/null)"
    case "$P" in
        ''|*[!0-9]*) continue ;;
    esac
    if [ -z "$MIN_PORT" ] || [ "$P" -lt "$MIN_PORT" ]; then
        MIN_PORT="$P"
    fi
done

if [ "$FOUND" != "1" ] || [ -z "$MIN_PORT" ]; then
    rm -rf "$SUB_DIR"/*
    exit 0
fi

SUB_PORT=$((MIN_PORT - 1))
[ "$SUB_PORT" -ge 1 ] || exit 0
printf '%s\n' "$SUB_PORT" > "$BASE/sub-port"

TOKEN=""
if [ -s "$TOKEN_FILE" ]; then
    TOKEN="$(sed -n '1p' "$TOKEN_FILE" | tr -cd 'a-fA-F0-9')"
fi
if [ -z "$TOKEN" ]; then
    TOKEN="$(od -An -N8 -tx1 /dev/urandom 2>/dev/null | tr -d ' \n')"
    case "$TOKEN" in
        *[!0-9a-fA-F]*|'') TOKEN="$(date +%s%N 2>/dev/null | tr -cd '0-9' | tail -c 16)" ;;
    esac
    [ -n "$TOKEN" ] || TOKEN="$(date +%s)"
    printf '%s\n' "$TOKEN" > "$TOKEN_FILE"
    chmod 600 "$TOKEN_FILE"
fi

ENDPOINT="$SUB_DIR/$TOKEN"
rm -rf "$ENDPOINT"
mkdir -p "$ENDPOINT"
printf '%s\n' '404 Not Found' > "$SUB_DIR/index.html"
chmod 755 "$SUB_DIR" "$ENDPOINT"
chmod 644 "$SUB_DIR/index.html"

LINK_TMP="$BASE/.sub-links.$$"
YAML_TMP="$BASE/.sub-clash.$$"
GROUP_TMP="$BASE/.sub-group.$$"
VIDEO_GROUP_TMP="$BASE/.sub-video-group.$$"
: > "$LINK_TMP"
: > "$GROUP_TMP"
: > "$VIDEO_GROUP_TMP"

cat > "$YAML_TMP" <<'YAMLEOF'
port: 7890
allow-lan: true
mode: rule
log-level: info
unified-delay: true

dns:
  enable: true
  listen: "0.0.0.0:1053"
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

# 故障切换顺序固定为 Vless-tcp-reality-enc → Vless-xhttp-reality-enc → Snell v6 → AnyTLS → Hysteria2 → VMess-Argo
INBOUND_FILES=""
for _ORDER_TAG in vless-tcp-reality-enc xhttp snell anytls hysteria2 vmess-argo; do
    [ -f "$BASE/inbounds/$_ORDER_TAG.json" ] && INBOUND_FILES="$INBOUND_FILES $BASE/inbounds/$_ORDER_TAG.json"
done
for F in "$BASE/inbounds"/*.json; do
    [ -f "$F" ] || continue
    case "$F" in
        "$BASE/inbounds/vless-tcp-reality-enc.json"|"$BASE/inbounds/xhttp.json"|"$BASE/inbounds/snell.json"|"$BASE/inbounds/anytls.json"|"$BASE/inbounds/hysteria2.json"|"$BASE/inbounds/vmess-argo.json") continue ;;
    esac
    INBOUND_FILES="$INBOUND_FILES $F"
done

for F in $INBOUND_FILES; do
    [ -f "$F" ] || continue

    TYPE="$(jq -r '.type' "$F")"
    TAG="$(jq -r '.tag' "$F")"
    PORT="$(jq -r '.listen_port' "$F")"

    case "$TAG" in
        xhttp) NAME="Vless-xhttp-reality-enc" ;;
        vless-tcp-reality-enc) NAME="Vless-tcp-reality-enc" ;;
        snell) NAME="snell" ;;
        anytls) NAME="anytls" ;;
        hysteria2) NAME="hysteria2" ;;
        vmess-argo) NAME="VMess-Argo" ;;
        *) NAME="$TAG" ;;
    esac
    REMARK="${COUNTRY}-${NAME}"

    case "$TYPE" in
        vless)
            VLESS_ENC=""
            if [ -f "$BASE/info/$TAG" ]; then
                VLESS_ENC="$(sed -n 's/^VLESS_ENCRYPTION=//p' "$BASE/info/$TAG" | head -n 1)"
            fi
            [ -n "$VLESS_ENC" ] || VLESS_ENC="none"

            [ -f "$LINK_DIR/$TAG.txt" ] && cat "$LINK_DIR/$TAG.txt" >> "$LINK_TMP"

            UUID="$(jq -r '.users[0].uuid' "$F")"
            SNI="$(jq -r '.tls.server_name' "$F")"
            PBK="$(sed -n 's/^PUBLIC_KEY=//p' "$BASE/info/$TAG" 2>/dev/null)"
            SID="$(jq -r '.tls.reality.short_id[0]' "$F")"

            if [ "$(jq -r '.transport.type // empty' "$F")" = "xhttp" ]; then
                XHTTP_PATH="$(jq -r '.transport.path // empty' "$F")"
                [ -n "$XHTTP_PATH" ] || XHTTP_PATH="${UUID}-xh"
                XHTTP_MODE="auto"

                cat >> "$YAML_TMP" <<EOF
  - name: "$REMARK"
    type: vless
    server: "$IP"
    port: $PORT
    uuid: "$UUID"
    udp: true
    tls: true
    network: xhttp
    servername: "$SNI"
    client-fingerprint: chrome
    flow: xtls-rprx-vision
    reality-opts:
      public-key: "$PBK"
      short-id: "$SID"
      support-x25519mlkem768: true
    encryption: "$VLESS_ENC"
    xhttp-opts:
      path: "$XHTTP_PATH"
      mode: "$XHTTP_MODE"
EOF
            else
                cat >> "$YAML_TMP" <<EOF
  - name: "$REMARK"
    type: vless
    server: "$IP"
    port: $PORT
    uuid: "$UUID"
    udp: true
    tls: true
    network: tcp
    servername: "$SNI"
    client-fingerprint: chrome
    flow: xtls-rprx-vision
    reality-opts:
      public-key: "$PBK"
      short-id: "$SID"
      support-x25519mlkem768: true
    encryption: "$VLESS_ENC"
EOF
            fi
            printf '      - "%s"\n' "$REMARK" >> "$GROUP_TMP"
            ;;

        snell)
            PSK="$(jq -r '.psk' "$F")"
            VER="$(jq -r '.version' "$F")"
            SNELL_MODE="$(jq -r '.mode // "default"' "$F")"

            cat >> "$YAML_TMP" <<EOF
  - name: "$REMARK"
    type: snell
    server: "$IP"
    port: $PORT
    psk: "$PSK"
    version: $VER
    mode: "$SNELL_MODE"
    reuse: false
    udp: true
EOF
            printf '      - "%s"\n' "$REMARK" >> "$GROUP_TMP"
            ;;

        anytls)
            [ -f "$LINK_DIR/$TAG.txt" ] && cat "$LINK_DIR/$TAG.txt" >> "$LINK_TMP"
            PASS="$(jq -r '.users[0].password' "$F")"
            SNI="$(jq -r '.tls.server_name' "$F")"

            cat >> "$YAML_TMP" <<EOF
  - name: "$REMARK"
    type: anytls
    server: "$IP"
    port: $PORT
    password: "$PASS"
    sni: "$SNI"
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
            printf '      - "%s"\n' "$REMARK" >> "$GROUP_TMP"
            ;;

        hysteria2)
            [ -f "$LINK_DIR/$TAG.txt" ] && cat "$LINK_DIR/$TAG.txt" >> "$LINK_TMP"
            PASS="$(jq -r '.users[0].password' "$F")"
            SNI="$(jq -r '.tls.server_name' "$F")"
            OBFS="$(jq -r '.obfs.password // empty' "$F")"
            HY_UP="$(sed -n 's/^UP=//p' "$BASE/info/$TAG" 2>/dev/null)"
            HY_DOWN="$(sed -n 's/^DOWN=//p' "$BASE/info/$TAG" 2>/dev/null)"
            case "$HY_UP" in ''|*[!0-9]*) HY_UP="" ;; esac
            case "$HY_DOWN" in ''|*[!0-9]*) HY_DOWN="" ;; esac

            cat >> "$YAML_TMP" <<EOF
  - name: "$REMARK"
    type: hysteria2
    server: "$IP"
    port: $PORT
    password: "$PASS"
    sni: "$SNI"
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
            if [ -n "$OBFS" ]; then
                cat >> "$YAML_TMP" <<EOF
    obfs: salamander
    obfs-password: "$OBFS"
EOF
            fi
            printf '      - "%s"\n' "$REMARK" >> "$GROUP_TMP"
            ;;

        vmess)
            [ -f "$LINK_DIR/$TAG.txt" ] && cat "$LINK_DIR/$TAG.txt" >> "$LINK_TMP"
            ARGO_DOMAIN="$(sed -n '1p' "$ARGO_DOMAIN_FILE" 2>/dev/null | tr -d ' \r\n')"
            [ -n "$ARGO_DOMAIN" ] || continue
            UUID="$(jq -r '.users[0].uuid' "$F")"

            cat >> "$YAML_TMP" <<EOF
  - name: "$REMARK"
    type: vmess
    server: "$ARGO_DOMAIN"
    port: 443
    uuid: "$UUID"
    alterId: 0
    cipher: auto
    udp: true
    tls: true
    servername: "$ARGO_DOMAIN"
    skip-cert-verify: false
    network: ws
    ws-opts:
      path: "/vmess-argo?ed=2560"
      headers:
        Host: "$ARGO_DOMAIN"
EOF
            printf '      - "%s"\n' "$REMARK" >> "$GROUP_TMP"
            ;;
    esac
done

if [ -s "$LINK_TMP" ]; then
    base64 < "$LINK_TMP" | tr -d '\r\n' > "$ENDPOINT/v2ray"
fi

# 影音社交优先使用 Hysteria2
for _G in hysteria2 vless-tcp-reality-enc xhttp snell anytls; do
    [ -f "$BASE/inbounds/$_G.json" ] || continue
    case "$_G" in
        vless-tcp-reality-enc) _GN="Vless-tcp-reality-enc" ;;
        xhttp) _GN="Vless-xhttp-reality-enc" ;;
        *) _GN="$_G" ;;
    esac
    printf '      - "%s-%s"\n' "$COUNTRY" "$_GN" >> "$VIDEO_GROUP_TMP"
done

# Argo 域名可用时把 VMess-Argo 作为影音社交分组的后备节点
if [ -f "$BASE/inbounds/vmess-argo.json" ] &&
   [ -n "$(sed -n '1p' "$ARGO_DOMAIN_FILE" 2>/dev/null | tr -d ' \r\n')" ] &&
   [ "$(jq -r '.type // empty' "$BASE/inbounds/vmess-argo.json" 2>/dev/null)" = "vmess" ]; then
    _VIDEO_ARGO_TAG="$(jq -r '.tag' "$BASE/inbounds/vmess-argo.json" 2>/dev/null)"
    case "$_VIDEO_ARGO_TAG" in
        vmess-argo) _VIDEO_ARGO_NAME="VMess-Argo" ;;
        *) _VIDEO_ARGO_NAME="$_VIDEO_ARGO_TAG" ;;
    esac
    printf '      - "%s-%s"\n' "$COUNTRY" "$_VIDEO_ARGO_NAME" >> "$VIDEO_GROUP_TMP"
fi

# fallback 组关闭 lazy，后台持续测速；max-failed-times 设为 1，真实连接失败后
# 会快速触发健康检查并按顺序切换。只有故障不通才换，不会因为延迟高低改选节点。
if [ -s "$GROUP_TMP" ]; then
    cat >> "$YAML_TMP" <<'YAMLEOF'
proxy-groups:
  - name: "🛡️故障切换"
    type: fallback
    url: "http://www.gstatic.com/generate_204"
    interval: 5
    timeout: 5000
    max-failed-times: 1
    lazy: false
    proxies:
YAMLEOF
    cat "$GROUP_TMP" >> "$YAML_TMP"
    cat >> "$YAML_TMP" <<'YAMLEOF'
  - name: "🖥️影音社交"
    type: fallback
    url: "http://www.gstatic.com/generate_204"
    interval: 5
    timeout: 5000
    max-failed-times: 1
    lazy: false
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
    mv "$YAML_TMP" "$ENDPOINT/clash.yaml"
fi

{
    printf '%s\n' "IP=$IP"
    printf '%s\n' "PORT=$SUB_PORT"
    printf '%s\n' "TOKEN=$TOKEN"
    [ -f "$ENDPOINT/v2ray" ] && printf '%s\n' "V2RAY_URL=http://$HOST:$SUB_PORT/$TOKEN/v2ray"
    [ -f "$ENDPOINT/clash.yaml" ] && printf '%s\n' "CLASH_URL=http://$HOST:$SUB_PORT/$TOKEN/clash.yaml"
} > "$BASE/subscription.info"

chmod 644 "$ENDPOINT"/* 2>/dev/null || true
rm -f "$LINK_TMP" "$YAML_TMP" "$GROUP_TMP" "$VIDEO_GROUP_TMP" "$BASE/.sub-out.$$"

SUBEOF

    chmod 755 "$BASE/generate-subscription.sh"

    cat > "$SUB_SCRIPT" <<'SERVEREOF'
#!/bin/sh

BASE="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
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

cleanup() {
    [ -n "$CHILD" ] && kill -9 "$CHILD" 2>/dev/null
    rm -f "$PIDFILE"
    rm -f "$LOCK"
    exit 0
}

if [ -s "$LOCK" ] && kill -0 "$(cat "$LOCK")" 2>/dev/null; then
    exit 0
fi
echo $$ > "$LOCK"

if [ -s "$PIDFILE" ]; then
    kill -9 "$(cat "$PIDFILE")" 2>/dev/null || true
    rm -f "$PIDFILE"
fi

trap cleanup TERM INT

while :; do
    if [ -s "$BASE/sub-port" ] && [ -d "$BASE/subscription" ]; then
        PORT="$(cat "$BASE/sub-port")"
        _VIP="$(sed -n '1p' "$BASE/server-ip" 2>/dev/null | tr -d ' \r\n')"
        case "$_VIP" in
            *:*) BIND="[::]:$PORT" ;;
            *) BIND="$PORT" ;;
        esac
        if [ "$HTTPD_MODE" = "busybox" ]; then
            busybox httpd -f -p "$BIND" -h "$BASE/subscription" &
        elif [ "$HTTPD_MODE" = "direct" ]; then
            "$HTTPD_BIN" -f -p "$BIND" -h "$BASE/subscription" &
        else
            sleep 2
            continue
        fi
        CHILD=$!
        echo "$CHILD" > "$PIDFILE"
        while kill -0 "$CHILD" 2>/dev/null; do
            CURRENT="$(cat "$BASE/sub-port" 2>/dev/null)"
            if [ "$CURRENT" != "$PORT" ]; then
                kill "$CHILD" 2>/dev/null
                break
            fi
            sleep 2
        done
        CHILD=""
        rm -f "$PIDFILE"
        sleep 1
    fi
    sleep 2
done
SERVEREOF

    chmod 755 "$SUB_SCRIPT"
    chmod 755 "$SUB_DIR"
}

start_subscription_server() {
    if [ "$OS_ID" = "alpine" ] || ! systemd_running; then
        if [ -x "$SUB_SCRIPT" ]; then
            W="$(cat "$SUB_LOCK" 2>/dev/null)"
            [ -n "$W" ] && kill -9 "$W" 2>/dev/null || true
            P="$(cat "$SUB_PID_FILE" 2>/dev/null)"
            [ -n "$P" ] && kill -9 "$P" 2>/dev/null || true
            rm -f "$SUB_LOCK" "$SUB_PID_FILE"
            sleep 1
            nohup "$SUB_SCRIPT" >/dev/null 2>&1 &
        fi
    else
        systemctl restart sing-box-sub >/dev/null 2>&1 || true
    fi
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
}

# ==========================================================
# Service
# ==========================================================

install_cron_autostart() {

    command_exists crontab || return 1

    CRON_LINE="@reboot GOMEMLIMIT=24MiB $BIN run -c $CONFIG > /dev/null 2>&1 &"
    WATCHDOG="* * * * * if [ -s $BASE/.maintenance ] && kill -0 \"\$(cat $BASE/.maintenance 2>/dev/null)\" 2>/dev/null; then :; elif pgrep -f ^$BIN >/dev/null 2>&1; then :; else { GOMEMLIMIT=24MiB $BIN run -c $CONFIG > /dev/null 2>&1 & sleep 2; echo 800 > /proc/\$(pgrep -f ^$BIN | head -1)/oom_score_adj 2>/dev/null; }; fi"
    SUB_CRON="@reboot $SUB_SCRIPT > /dev/null 2>&1 &"
    SUB_WATCHDOG="* * * * * if [ -s $BASE/.maintenance ] && kill -0 \"\$(cat $BASE/.maintenance 2>/dev/null)\" 2>/dev/null; then :; elif pgrep -f $SUB_SCRIPT >/dev/null 2>&1; then :; else { $SUB_SCRIPT > /dev/null 2>&1 & }; fi"

    (
        crontab -l 2>/dev/null | grep -v "GOMEMLIMIT=24MiB $BIN" | grep -v "$SUB_SCRIPT" || true
        printf '%s\n' "$CRON_LINE" "$WATCHDOG" "$SUB_CRON" "$SUB_WATCHDOG"
    ) | crontab - || return 1
}

install_service() {

    install_subscription_support

    if [ "$OS_ID" = "alpine" ]; then

        # Alpine 64MB 内存下 OpenRC 容易出问题，改用 crontab 开机自启（参考部署指南 2.5）
        rm -f /etc/init.d/sing-box
        rm -f /etc/systemd/system/sing-box.service /etc/systemd/system/sing-box-sub.service
        rm -f /etc/systemd/system/multi-user.target.wants/sing-box.service /etc/systemd/system/multi-user.target.wants/sing-box-sub.service

        if install_cron_autostart; then
            echo "[+] 已配置 crontab 开机自启："
            crontab -l 2>/dev/null | grep '@reboot.*sing-box run' || true
        else
            echo "[!] 未找到 crontab，crontab 开机自启未配置。"
        fi

        # Alpine 容器常无 crond 服务且未运行——不拉起的话 crontab 全部失效
        if command_exists crond && ! pgrep -x crond >/dev/null 2>&1; then
            crond 2>/dev/null || true
        fi

        # 开机自启不依赖 crond：local 服务开机执行（拉起 crond + sing-box）
        mkdir -p /etc/local.d

        cat > /etc/local.d/sing-box.start <<SDEOF
#!/bin/sh
if command -v crond >/dev/null 2>&1 && ! pgrep -x crond >/dev/null 2>&1; then
    crond 2>/dev/null
fi
GOMEMLIMIT=24MiB $BIN run -c $CONFIG > /dev/null 2>&1 &
if [ -x $SUB_SCRIPT ]; then
    $SUB_SCRIPT > /dev/null 2>&1 &
fi
sleep 2
echo 800 > /proc/\$(pgrep -f ^$BIN | head -1)/oom_score_adj 2>/dev/null
SDEOF

        chmod +x /etc/local.d/sing-box.start

        # local.d 只有 local 服务被启用才会执行；crontab 依赖 crond 运行——都加入开机
        [ -x /etc/init.d/local ] && rc-update add local default >/dev/null 2>&1
        [ -x /etc/init.d/crond ] && rc-update add crond default >/dev/null 2>&1

    elif systemd_running; then

        cat > /etc/systemd/system/sing-box.service <<'EOF'
[Unit]
Description=sing-box proxy service
After=network.target

[Service]
Type=simple
Environment=GOMEMLIMIT=24MiB
OOMScoreAdjust=800
ExecStart=/usr/local/bin/sing-box run -c /etc/sing-box/config.json
Restart=on-failure
RestartSec=5

[Install]
WantedBy=multi-user.target
EOF

        systemctl daemon-reload
        cat > /etc/systemd/system/sing-box-sub.service <<EOF
[Unit]
Description=sing-box subscription HTTP server
After=network.target

[Service]
Type=simple
ExecStart=$SUB_SCRIPT
Restart=on-failure
RestartSec=5

[Install]
WantedBy=multi-user.target
EOF

        systemctl daemon-reload
        systemctl enable sing-box sing-box-sub >/dev/null 2>&1
        if command_exists crontab; then
            crontab -l 2>/dev/null | grep -v "GOMEMLIMIT=24MiB $BIN" | grep -v "$SUB_SCRIPT" | crontab - 2>/dev/null || true
        fi
    else

        # 无 systemd 时清掉残留的 systemd 入口，避免以后 systemd 启动后与 cron 重复拉起服务
        rm -f /etc/systemd/system/sing-box.service /etc/systemd/system/sing-box-sub.service
        rm -f /etc/systemd/system/multi-user.target.wants/sing-box.service /etc/systemd/system/multi-user.target.wants/sing-box-sub.service

        if install_cron_autostart; then
            if command_exists crond && ! pgrep -x crond >/dev/null 2>&1; then
                crond 2>/dev/null || true
            fi
            echo "[+] 未检测到运行中的 systemd，已配置 crontab 开机自启（依赖 cron 守护进程）。"
        else
            echo "[!] 未检测到运行中的 systemd，且没有 crontab；当前会话会直接启动服务，重启后需手工拉起。"
        fi
    fi
}

start_service() {

    if [ "$OS_ID" = "alpine" ] || ! systemd_running; then
        kill $(pgrep -f ^$BIN) 2>/dev/null || true
        sleep 1
        GOMEMLIMIT=24MiB nohup "$BIN" run -c "$CONFIG" > /dev/null 2>&1 &
        start_subscription_server
        sleep 1
    else
        systemctl restart sing-box
        systemctl restart sing-box-sub >/dev/null 2>&1 || true
    fi
    rm -f "$BASE/.maintenance"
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
            1) F="$INBOUND_DIR/vless-tcp-reality-enc.json"; N="Vless-tcp-reality-enc" ;;
            2) F="$INBOUND_DIR/xhttp.json"; N="Vless-xhttp-reality-enc" ;;
            3) F="$INBOUND_DIR/snell.json"; N="Snell v6" ;;
            4) F="$INBOUND_DIR/anytls.json"; N="AnyTLS" ;;
            5) F="$INBOUND_DIR/hysteria2.json"; N="Hysteria2" ;;
            *) echo "无效选项：$ITEM（已跳过）"; continue ;;
        esac

        case " $ITEMS " in
            *" $ITEM "*) continue ;;
        esac

        if [ -f "$F" ]; then
            echo "$N 已存在，跳过。"
            continue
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
            P=$((P + 1))
        done
        [ "$CONFLICT" = "0" ] || continue

        MIN_PORT="$BASE_PORT"
        for F in "$INBOUND_DIR"/*.json; do
            [ -f "$F" ] || continue
            [ "$F" = "$ARGO_INBOUND_FILE" ] && continue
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

        break
    done

    P="$BASE_PORT"
    for ITEM in $ITEMS; do
        case "$ITEM" in
            1) add_vless_tcp "$P" ;;
            2) add_xhttp "$P" ;;
            3) add_snell "$P" ;;
            4) add_anytls "$P" ;;
            5) add_hysteria2 "$P" ;;
        esac
        P=$((P + 1))
    done

    echo "本次节点端口：$BASE_PORT-$((BASE_PORT + COUNT - 1))，订阅端口：$SUB_PORT"
}

# ==========================================================
# Add configuration
# ==========================================================

add_config_menu() {

    ui_title "安装sing-box"

    apply_protocol_defaults

    NODE_COUNT=0
    for _F in "$INBOUND_DIR"/*.json; do
        [ -f "$_F" ] && NODE_COUNT=$((NODE_COUNT + 1))
    done

    printf '%b\n' "  内核: ${C_CYAN}$(kernel_display_name)${C_RESET}  |  当前节点: ${NODE_COUNT}"
    printf '%b\n' "  协议: ${C_CYAN}Vless-tcp-reality-enc / Vless-xhttp-reality-enc / Snell v6 / AnyTLS / Hysteria2${C_RESET}"
    echo

    _NEED=0
    for _T in vless-tcp-reality-enc xhttp snell anytls hysteria2; do
        [ -f "$INBOUND_DIR/$_T.json" ] || _NEED=1
    done
    if [ "$_NEED" = "0" ]; then
        echo "  五个核心协议均已存在，无需补齐。"
        return 0
    fi

    echo "  将安装/补齐全部五个核心协议（已存在的自动跳过）。"
    echo

    run_selection 6 || return 1

    if rebuild_config; then
        start_service
    else
        echo "配置未生效，服务保持原状。"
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

is_ipv6_address() {
    case "$1" in
        ''|*[!0-9A-Fa-f:.]*) return 1 ;;
        *:*) return 0 ;;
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
            echo "  未检测到公网地址，自动安装暂不填写（稍后可在管理面板 [4] 设置）"
        else
            printf "  未检测到公网地址，请输入客户端 IP（直接回车跳过）："
            read _PICK
        fi
    fi

    _PICK="$(printf '%s' "$_PICK" | tr -d ' \r\n')"
    if [ -n "$_PICK" ] && ! is_ipv4_address "$_PICK" && ! is_ipv6_address "$_PICK"; then
        echo "  地址格式无效，已留空；稍后可在管理面板 [4] 选择检测到的地址，或把公网 IP 写入 /etc/sing-box/server-ip 后重新生成链接。"
        _PICK=""
    fi

    if [ -n "$_PICK" ]; then
        printf '%s\n' "$_PICK" > "$SERVER_IP_FILE"
        chmod 644 "$SERVER_IP_FILE" 2>/dev/null || true
        printf '%b\n' "  本地IPV4地址：${C_CYAN}${_V4:-无IPV4}${C_RESET}   本地IPV6地址：${C_CYAN}${_V6:-无IPV6}${C_RESET}"
    fi
}

list_link_files_in_protocol_order() {
    for _LINK_TAG in vless-tcp-reality-enc xhttp snell anytls hysteria2 vmess-argo; do
        [ -f "$LINK_DIR/$_LINK_TAG.txt" ] && printf '%s\n' "$LINK_DIR/$_LINK_TAG.txt"
    done

    for _LINK_FILE in "$LINK_DIR"/*.txt; do
        [ -f "$_LINK_FILE" ] || continue
        case "$_LINK_FILE" in
            "$LINK_DIR/vless-tcp-reality-enc.txt"|"$LINK_DIR/xhttp.txt"|"$LINK_DIR/snell.txt"|"$LINK_DIR/anytls.txt"|"$LINK_DIR/hysteria2.txt"|"$LINK_DIR/vmess-argo.txt") continue ;;
        esac
        printf '%s\n' "$_LINK_FILE"
    done
    return 0
}

link_file_display_name() {
    case "$(basename "$1")" in
        vless-tcp-reality-enc.txt) printf '%s\n' "Vless-tcp-reality-enc" ;;
        xhttp.txt) printf '%s\n' "Vless-xhttp-reality-enc" ;;
        snell.txt) printf '%s\n' "Snell v6" ;;
        anytls.txt) printf '%s\n' "AnyTLS" ;;
        hysteria2.txt) printf '%s\n' "Hysteria2" ;;
        vmess-argo.txt) printf '%s\n' "VMess-Argo" ;;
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

    cat > "$BASE/block-cn.sh" <<'BLOCKCN'
#!/bin/sh
# 回国流量屏蔽开关：目标为中国大陆 IP 的出口流量直接丢弃（reject）
#
# 用法：block-cn.sh on|off|update|status|menu
#
# 状态即文件：/etc/sing-box/route.json 存在 = 开启，删除 = 关闭。
# 规则集：/etc/sing-box/rule-set/geoip-cn.srs（SagerNet/sing-geoip）

BASE="${BLOCK_CN_BASE:-/etc/sing-box}"
RULE_DIR="$BASE/rule-set"
SRS="$RULE_DIR/geoip-cn.srs"
ROUTE="$BASE/route.json"
DNS_FILE="$BASE/dns.json"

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

block_cn_download() {

    mkdir -p "$RULE_DIR" 2>/dev/null || return 1

    TMPD="$RULE_DIR/.geoip-cn.srs.tmp"

    for U in $(block_cn_urls); do

        rm -f "$TMPD"

        if command -v curl >/dev/null 2>&1; then
            curl -fsSL --max-time 30 -o "$TMPD" "$U" 2>/dev/null || { rm -f "$TMPD"; continue; }
        else
            wget -q -O "$TMPD" "$U" 2>/dev/null || { rm -f "$TMPD"; continue; }
        fi

        # .srs 是二进制格式，前三字节固定为 SRS
        [ "$(dd if="$TMPD" bs=1 count=3 2>/dev/null)" = "SRS" ] || { rm -f "$TMPD"; continue; }

        SIZE="$(wc -c < "$TMPD" 2>/dev/null | tr -d ' ')"

        [ -n "$SIZE" ] && [ "$SIZE" -gt 1024 ] || { rm -f "$TMPD"; continue; }

        mv -f "$TMPD" "$SRS" || { rm -f "$TMPD"; return 1; }

        return 0
    done

    rm -f "$TMPD"

    return 1
}

block_cn_write_route() {

    cat > "$ROUTE" <<ROUTEEOF
{
  "route": {
    "rules": [
      {
        "action": "reject",
        "ip_is_private": true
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
}

block_cn_status() {

    if [ -f "$ROUTE" ]; then

        echo "回国流量屏蔽：已开启（目标为大陆 IP 的出口流量直接拒绝）"

        if [ -s "$SRS" ]; then
            echo "  规则集：$SRS"
            echo "          更新时间 $(date -r "$SRS" '+%Y-%m-%d %H:%M' 2>/dev/null || echo 未知)，$(wc -c < "$SRS" 2>/dev/null | tr -d ' ') 字节"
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

block_cn_on() {

    if [ ! -s "$SRS" ]; then

        echo "下载国内 IP 规则集..."

        block_cn_download || {
            echo "规则集下载失败（可用 BLOCK_CN_URL 指定镜像后重试）。"
            return 1
        }
    fi

    block_cn_write_route || return 1

    echo "已开启${CN_RESTART_HINT}。"

    return 0
}

block_cn_menu() {

    block_cn_status

    echo
    echo "1. 开启"
    echo "2. 关闭"
    echo "3. 更新规则集"
    echo "0. 返回"
    echo
    printf "请选择："
    read CN_MENU

    case "$CN_MENU" in
        1)
            block_cn_on || return 1
            ;;
        2)
            rm -f "$ROUTE"
            echo "已关闭${CN_RESTART_HINT}。"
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

case "${1:-status}" in
    on)
        block_cn_on
        ;;
    off)
        rm -f "$ROUTE"
        echo "已关闭。"
        ;;
    update)
        if block_cn_download; then
            echo "规则集已更新。"
        else
            echo "规则集下载失败。"
            exit 1
        fi
        ;;
    status)
        block_cn_status
        ;;
    menu)
        block_cn_menu
        ;;
    *)
        echo "用法：$0 on|off|update|status|menu"
        exit 2
        ;;
esac
BLOCKCN

    chmod 755 "$BASE/block-cn.sh"
}

# ==========================================================
# Argo tunnel (Cloudflare Tunnel) support
# ==========================================================

install_argo_binary() {
    if [ -x "$ARGO_BIN" ]; then
        return 0
    fi

    _CF_ARCH=""
    case "${SB_ARCH:-}" in
        amd64) _CF_ARCH="amd64" ;;
        arm64) _CF_ARCH="arm64" ;;
        armv7) _CF_ARCH="arm" ;;
        *)
            case "$(uname -m)" in
                x86_64|amd64) _CF_ARCH="amd64" ;;
                aarch64|arm64) _CF_ARCH="arm64" ;;
                armv7l|armv7|armv6l) _CF_ARCH="arm" ;;
                *) echo "Argo 不支持当前架构：$(uname -m)"; return 1 ;;
            esac
            ;;
    esac

    _ARGO_URL="https://github.com/cloudflare/cloudflared/releases/latest/download/cloudflared-linux-${_CF_ARCH}"
    _ARGO_TMP="$BASE/.argo-download.$$"
    rm -f "$_ARGO_TMP"

    echo "下载 Argo 隧道组件（cloudflared）..."

    if command_exists curl; then
        curl -fL --connect-timeout 15 --max-time 180 "$_ARGO_URL" -o "$_ARGO_TMP" || {
            rm -f "$_ARGO_TMP"
            echo "Argo 组件下载失败。"
            return 1
        }
    elif command_exists wget; then
        wget -q -O "$_ARGO_TMP" "$_ARGO_URL" || {
            rm -f "$_ARGO_TMP"
            echo "Argo 组件下载失败。"
            return 1
        }
    else
        echo "缺少 curl/wget，无法下载 Argo 组件。"
        return 1
    fi

    if [ ! -s "$_ARGO_TMP" ] || ! chmod 755 "$_ARGO_TMP" 2>/dev/null; then
        rm -f "$_ARGO_TMP"
        echo "Argo 组件文件无效。"
        return 1
    fi

    if ! "$_ARGO_TMP" --version >/dev/null 2>&1; then
        rm -f "$_ARGO_TMP"
        echo "Argo 组件校验失败。"
        return 1
    fi

    if ! mv -f "$_ARGO_TMP" "$ARGO_BIN"; then
        rm -f "$_ARGO_TMP"
        echo "Argo 组件安装失败。"
        return 1
    fi
    chmod 755 "$ARGO_BIN" 2>/dev/null || true
    return 0
}

ensure_argo_inbound() {
    if [ -s "$ARGO_INBOUND_FILE" ]; then
        return 0
    fi

    [ -x "$BIN" ] || return 1

    _UUID=""
    for _F in "$INBOUND_DIR"/*.json; do
        [ -f "$_F" ] || continue
        _UUID="$(jq -r 'select(.type == "vless") | .users[0].uuid // empty' "$_F" 2>/dev/null | head -n 1)"
        [ -n "$_UUID" ] && break
    done
    [ -n "$_UUID" ] || _UUID="$(generate_uuid)"

    _PORT="$ARGO_PORT"
    case "$_PORT" in
        ''|*[!0-9]*) _PORT=8001 ;;
    esac
    if [ "$_PORT" -lt 1 ] || [ "$_PORT" -gt 65535 ]; then
        _PORT=8001
    fi

    _MIN_NODE_PORT=""
    for _F in "$INBOUND_DIR"/*.json; do
        [ -f "$_F" ] || continue
        _T="$(jq -r '.tag // empty' "$_F" 2>/dev/null)"
        [ "$_T" = "$ARGO_TAG" ] && continue
        _P="$(jq -r '.listen_port // empty' "$_F" 2>/dev/null)"
        case "$_P" in
            ''|*[!0-9]*) continue ;;
        esac
        if [ -z "$_MIN_NODE_PORT" ] || [ "$_P" -lt "$_MIN_NODE_PORT" ]; then
            _MIN_NODE_PORT="$_P"
        fi
    done
    if [ -n "$_MIN_NODE_PORT" ] && [ "$_PORT" -eq $((_MIN_NODE_PORT - 1)) ]; then
        _PORT=$((_PORT + 1))
    fi
    if [ -s "$SUB_PORT_FILE" ]; then
        _OLD_SUB_PORT="$(sed -n '1p' "$SUB_PORT_FILE" 2>/dev/null | tr -d ' \r\n')"
        case "$_OLD_SUB_PORT" in
            ''|*[!0-9]*) : ;;
            *)
                [ "$_PORT" -eq "$_OLD_SUB_PORT" ] && _PORT=$((_PORT + 1))
                ;;
        esac
    fi

    while inbound_has_port "$_PORT"; do
        _PORT=$((_PORT + 1))
        if [ "$_PORT" -gt 65535 ]; then
            echo "无法找到 Argo 隧道可用端口。"
            return 1
        fi
    done

    if ! jq -n \
        --arg tag "$ARGO_TAG" \
        --argjson port "$_PORT" \
        --arg uuid "$_UUID" \
        --arg path "$ARGO_WS_PATH" \
        '{
            type: "vmess",
            tag: $tag,
            listen: "127.0.0.1",
            listen_port: $port,
            users: [
                {uuid: $uuid}
            ],
            transport: {
                type: "ws",
                path: $path,
                early_data_header_name: "Sec-WebSocket-Protocol"
            }
        }' > "$ARGO_INBOUND_FILE" 2>/dev/null; then
        rm -f "$ARGO_INBOUND_FILE"
        return 1
    fi

    chmod 600 "$ARGO_INBOUND_FILE" 2>/dev/null || true
    return 0
}

install_argo_helper() {
    cat > "$ARGO_CTL" <<'ARGOCTL'
#!/bin/sh

BASE="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
ARGO="$BASE/argo"
LOG="$BASE/argo.log"
MODE_FILE="$BASE/argo-mode"
DOMAIN_FILE="$BASE/argo-domain"
TOKEN_FILE="$BASE/argo-token"
TUNNEL_YML="$BASE/argo-tunnel.yml"
TUNNEL_JSON="$BASE/argo-tunnel.json"
PIDFILE="$BASE/argo.pid"
INBOUND="$BASE/inbounds/vmess-argo.json"
UNIT="/etc/systemd/system/sing-box-argo.service"
PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:$PATH"
export PATH
ARGOCTL_VERSION="__ARGOCTL_VERSION__"

if [ -t 1 ]; then
    C_RESET='\033[0m'
    C_CYAN='\033[36m'
    C_GREEN='\033[32m'
    C_YELLOW='\033[33m'
    C_RED='\033[31m'
    C_PURPLE='\033[35m'
else
    C_RESET=""
    C_CYAN=""
    C_GREEN=""
    C_YELLOW=""
    C_RED=""
    C_PURPLE=""
fi

ui_title() {
    printf '\n'
    printf '%b\n' "  ${C_CYAN}================================================${C_RESET}"
    printf '%b\n' "  ${C_CYAN}             $1${C_RESET}"
    printf '%b\n' "  ${C_CYAN}================================================${C_RESET}"
    printf '\n'
}

pause() {
    echo
    printf "按 Enter 继续..."
    read _X
}

argo_mode() {
    _M="$(sed -n '1p' "$MODE_FILE" 2>/dev/null | tr -d ' \r\n')"
    case "$_M" in
        token|json|quick) printf '%s' "$_M" ;;
        *) printf '%s' "quick" ;;
    esac
}

argo_mode_label() {
    case "$(argo_mode)" in
        token) printf '%s' "固定隧道 (token)" ;;
        json) printf '%s' "固定隧道 (JSON)" ;;
        *) printf '%s' "临时隧道（自动扫描）" ;;
    esac
}

argo_port() {
    _P="$(jq -r '.listen_port // empty' "$INBOUND" 2>/dev/null | head -n 1)"
    case "$_P" in
        ''|*[!0-9]*) _P=8001 ;;
    esac
    printf '%s' "$_P"
}

systemd_ready() {
    [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1 && [ -f "$UNIT" ]
}

argo_running() {
    if systemd_ready; then
        systemctl is-active --quiet sing-box-argo
        return $?
    fi

    _PID="$(cat "$PIDFILE" 2>/dev/null | tr -d ' \r\n')"
    if [ -n "$_PID" ] && kill -0 "$_PID" 2>/dev/null; then
        return 0
    fi

    if command -v pgrep >/dev/null 2>&1; then
        pgrep -f "^$ARGO tunnel" >/dev/null 2>&1 && return 0
    fi
    return 1
}

argo_status_text() {
    if [ ! -x "$ARGO" ]; then
        printf '%s' "未安装"
        return 2
    fi
    if argo_running; then
        printf '%s' "运行中"
        return 0
    fi
    printf '%s' "已停止"
    return 1
}

argo_domain_text() {
    _D="$(sed -n '1p' "$DOMAIN_FILE" 2>/dev/null | tr -d ' \r\n')"
    if [ -n "$_D" ]; then
        printf '%s' "$_D"
    elif [ "$(argo_mode)" = "quick" ] && argo_running; then
        printf '%s' "扫描中"
    else
        printf '%s' "未获取"
    fi
}

quick_domain_from_log() {
    sed -n 's|.*https://\([^/]*trycloudflare\.com\).*|\1|p' "$LOG" 2>/dev/null |
        head -n 1 | tr -d '\r\n'
}

quick_wait_ready() {
    _QD=""
    _QW_END=$(( $(date +%s) + 30 ))
    while [ "$_QSTOP" -eq 0 ] && [ "$(date +%s)" -lt "$_QW_END" ]; do
        if [ -n "$_QCHILD" ] && ! kill -0 "$_QCHILD" 2>/dev/null; then
            return 1
        fi
        _QD="$(quick_domain_from_log)"
        if [ -n "$_QD" ] && grep -qi 'Registered tunnel connection' "$LOG" 2>/dev/null; then
            return 0
        fi
        sleep 1
    done
    _QD=""
    return 1
}

run_quick_supervisor() {
    _PORT="$(argo_port)"
    _QSTOP=0
    _QCHILD=""
    _QFAILS=0
    _QPROTO_INDEX=1
    trap '_QSTOP=1; [ -n "${_QCHILD:-}" ] && kill "$_QCHILD" 2>/dev/null || true' HUP INT TERM

    while [ "$_QSTOP" -eq 0 ]; do
        rm -f "$DOMAIN_FILE"
        : > "$LOG" 2>/dev/null || true

        case "$_QPROTO_INDEX" in
            1) _QPROTO=auto ;;
            2) _QPROTO=http2 ;;
            *) _QPROTO=quic ;;
        esac

        "$ARGO" tunnel --url "http://127.0.0.1:$_PORT" --no-autoupdate --edge-ip-version auto --protocol "$_QPROTO" >> "$LOG" 2>&1 &
        _QCHILD=$!

        if quick_wait_ready; then
            printf '%s\n' "$_QD" > "$DOMAIN_FILE"
            chmod 644 "$DOMAIN_FILE" 2>/dev/null || true
            if [ -x "$BASE/generate-links.sh" ]; then
                "$BASE/generate-links.sh" >/dev/null 2>&1 || true
            fi
            _QFAILS=0
            wait "$_QCHILD" 2>/dev/null
            _QCHILD=""
            [ "$_QSTOP" -eq 0 ] && sleep 1
        else
            kill "$_QCHILD" 2>/dev/null || true
            wait "$_QCHILD" 2>/dev/null || true
            _QCHILD=""
            _QFAILS=$((_QFAILS + 1))
            case "$_QPROTO_INDEX" in
                1) _QPROTO_INDEX=2 ;;
                2) _QPROTO_INDEX=3 ;;
                *) _QPROTO_INDEX=1 ;;
            esac
            if [ "$_QSTOP" -eq 0 ]; then
                if [ "$_QFAILS" -ge 5 ]; then
                    sleep 10
                    _QFAILS=0
                else
                    sleep 2
                fi
            fi
        fi
    done

    if [ -n "$_QCHILD" ]; then
        kill "$_QCHILD" 2>/dev/null || true
        wait "$_QCHILD" 2>/dev/null || true
    fi
    return 0
}

run_argo() {
    if [ ! -x "$ARGO" ]; then
        echo "Argo 未安装：$ARGO" >&2
        exit 127
    fi

    case "$(argo_mode)" in
        token)
            _TOKEN="$(sed -n '1p' "$TOKEN_FILE" 2>/dev/null | tr -d ' \r\n')"
            if [ -z "$_TOKEN" ]; then
                echo "缺少 Argo token" >&2
                exit 1
            fi
            exec "$ARGO" tunnel --edge-ip-version auto --no-autoupdate --protocol http2 run --token "$_TOKEN" > "$LOG" 2>&1
            ;;
        json)
            if [ ! -s "$TUNNEL_YML" ]; then
                echo "缺少 Argo tunnel.yml" >&2
                exit 1
            fi
            exec "$ARGO" tunnel --edge-ip-version auto --config "$TUNNEL_YML" run > "$LOG" 2>&1
            ;;
        *)
            run_quick_supervisor
            ;;
    esac
}

refresh_argo() {
    _MODE="$(argo_mode)"
    _D=""

    if [ "$_MODE" = "quick" ]; then
        _D="$(quick_domain_from_log)"
        if [ -z "$_D" ] || ! grep -qi 'Registered tunnel connection' "$LOG" 2>/dev/null; then
            echo "Argo 临时隧道正在自动扫描可用域名，请稍候。" >&2
            _D=""
            return 1
        fi
        printf '%s\n' "$_D" > "$DOMAIN_FILE"
        chmod 644 "$DOMAIN_FILE" 2>/dev/null || true
    else
        _D="$(sed -n '1p' "$DOMAIN_FILE" 2>/dev/null | tr -d ' \r\n')"
        if [ -z "$_D" ]; then
            echo "缺少 Argo 固定隧道域名。" >&2
            return 1
        fi
    fi

    if [ -x "$BASE/generate-links.sh" ]; then
        "$BASE/generate-links.sh" >/dev/null 2>&1 || true
    fi

    printf '%s\n' "$_D"
    return 0
}

argo_start_process() {
    if systemd_ready; then
        systemctl start sing-box-argo
        return $?
    fi

    rm -f "$PIDFILE"
    nohup sh "$0" run </dev/null >/dev/null 2>&1 &
    echo $! > "$PIDFILE"
    return 0
}

start_argo() {
    if [ ! -x "$ARGO" ]; then
        echo "Argo 未安装，请先更新脚本或重新安装。"
        return 2
    fi

    if [ "$(argo_mode)" = "quick" ]; then
        if argo_running; then
            if refresh_argo; then
                return 0
            fi
            stop_argo
        fi

        echo "正在自动扫描可用的 Argo 临时隧道..."
        rm -f "$DOMAIN_FILE"
        argo_start_process || return 1

        _i=0
        while [ "$_i" -lt 20 ]; do
            if [ -s "$DOMAIN_FILE" ]; then
                refresh_argo
                return $?
            fi
            if ! argo_running; then
                echo "Argo 临时隧道自动扫描进程已退出。" >&2
                return 1
            fi
            sleep 2
            _i=$((_i + 1))
        done

        echo "Argo 临时隧道仍在自动扫描可用域名，稍后会自动更新。" >&2
        return 1
    fi

    if argo_running; then
        refresh_argo
        return $?
    fi

    argo_start_process || return 1
    refresh_argo
}

stop_argo() {
    if systemd_ready; then
        systemctl stop sing-box-argo >/dev/null 2>&1 || true
    else
        _PID="$(cat "$PIDFILE" 2>/dev/null | tr -d ' \r\n')"
        if [ -n "$_PID" ]; then
            kill "$_PID" 2>/dev/null || true
        fi
        if command -v pkill >/dev/null 2>&1; then
            pkill -f "^$ARGO tunnel" >/dev/null 2>&1 || true
        fi
        _i=0
        while [ -n "$_PID" ] && kill -0 "$_PID" 2>/dev/null && [ "$_i" -lt 5 ]; do
            sleep 1
            _i=$((_i + 1))
        done
    fi
    rm -f "$PIDFILE"
}

restart_argo() {
    stop_argo
    start_argo
}

valid_domain() {
    case "$1" in
        ''|*[!A-Za-z0-9.-]*|.*|*.) return 1 ;;
        *.*) return 0 ;;
        *) return 1 ;;
    esac
}

valid_token() {
    case "$1" in
        ''|*[[:space:]]*) return 1 ;;
        *) return 0 ;;
    esac
}

set_quick() {
    stop_argo
    printf '%s\n' "quick" > "$MODE_FILE"
    rm -f "$TOKEN_FILE" "$TUNNEL_YML" "$TUNNEL_JSON" "$DOMAIN_FILE"
    start_argo
}

set_token() {
    _D="$1"
    _T="$2"

    valid_domain "$_D" || { echo "域名格式不正确。"; return 1; }
    valid_token "$_T" || { echo "token 格式不正确。"; return 1; }

    stop_argo
    printf '%s\n' "token" > "$MODE_FILE"
    printf '%s\n' "$_D" > "$DOMAIN_FILE"
    printf '%s\n' "$_T" > "$TOKEN_FILE"
    chmod 600 "$TOKEN_FILE" 2>/dev/null || true
    rm -f "$TUNNEL_YML" "$TUNNEL_JSON"
    start_argo
}

set_json() {
    _D="$1"
    _F="$2"

    valid_domain "$_D" || { echo "域名格式不正确。"; return 1; }
    if [ ! -s "$_F" ] || ! jq -e '.TunnelSecret and (.TunnelID // .TunnelId // .tunnel_id)' "$_F" >/dev/null 2>&1; then
        echo "Argo JSON 格式不正确，需包含 TunnelSecret 和 TunnelID。"
        return 1
    fi

    _TID="$(jq -r '.TunnelID // .TunnelId // .tunnel_id' "$_F" 2>/dev/null | head -n 1)"
    [ -n "$_TID" ] || { echo "无法读取 TunnelID。"; return 1; }

    stop_argo
    cp -f "$_F" "$TUNNEL_JSON" || { echo "保存 Argo 凭据失败。"; return 1; }
    chmod 600 "$TUNNEL_JSON" 2>/dev/null || true

    _PORT="$(argo_port)"
    cat > "$TUNNEL_YML" <<EOF
tunnel: $_TID
credentials-file: $TUNNEL_JSON
protocol: http2

ingress:
  - hostname: $_D
    service: http://127.0.0.1:$_PORT
    originRequest:
      noTLSVerify: true
  - service: http_status:404
EOF

    printf '%s\n' "json" > "$MODE_FILE"
    printf '%s\n' "$_D" > "$DOMAIN_FILE"
    rm -f "$TOKEN_FILE"
    start_argo
}

argo_menu() {
    while :; do
        [ -t 1 ] && clear 2>/dev/null || true

        _STATUS="$(argo_status_text)"
        _MODE_LABEL="$(argo_mode_label)"
        _DOMAIN_NOW="$(argo_domain_text)"

        ui_title "Argo 隧道管理"
        printf '%b\n' "  Argo 状态: ${C_CYAN}${_STATUS}${C_RESET}"
        printf '%b\n' "  当前模式: ${C_CYAN}${_MODE_LABEL}${C_RESET}"
        printf '%b\n' "  当前域名: ${C_CYAN}${_DOMAIN_NOW}${C_RESET}"
        echo
        printf '%b\n' "${C_GREEN}1. 启动Argo服务${C_RESET}"
        printf '%b\n' "${C_GREEN}2. 停止Argo服务${C_RESET}"
        printf '%b\n' "${C_GREEN}3. 重启Argo服务${C_RESET}"
        printf '%b\n' "${C_GREEN}4. 添加Argo固定隧道${C_RESET}"
        printf '%b\n' "${C_GREEN}5. 切换回Argo临时隧道${C_RESET}"
        printf '%b\n' "${C_GREEN}6. 自动扫描可用的Argo临时域名${C_RESET}"
        printf '%b\n' "${C_PURPLE}0. 返回主菜单${C_RESET}"
        printf '%b\n' "==============="
        printf '%b' "${C_PURPLE}请输入选择(0-6): ${C_RESET}"
        if ! IFS= read -r _CHOICE; then
            echo
            return 0
        fi

        case "$_CHOICE" in
            1)
                start_argo
                pause
                ;;
            2)
                stop_argo
                echo "Argo 服务已停止。"
                pause
                ;;
            3)
                restart_argo
                pause
                ;;
            4)
                echo
                echo "固定隧道支持 token 或 JSON，端口 $(argo_port)。"
                printf "请输入你的 Argo 域名: "
                IFS= read -r _NEW_DOMAIN
                printf "请输入你的 Argo 密钥 (token 或 JSON): "
                IFS= read -r _NEW_AUTH

                case "$_NEW_AUTH" in
                    *TunnelSecret*)
                        _AUTH_FILE="$BASE/.argo-auth.$$"
                        printf '%s\n' "$_NEW_AUTH" > "$_AUTH_FILE"
                        set_json "$_NEW_DOMAIN" "$_AUTH_FILE"
                        rm -f "$_AUTH_FILE"
                        ;;
                    *)
                        set_token "$_NEW_DOMAIN" "$_NEW_AUTH"
                        ;;
                esac
                pause
                ;;
            5)
                set_quick
                pause
                ;;
            6)
                if [ "$(argo_mode)" = "quick" ]; then
                    restart_argo
                else
                    echo "当前使用固定隧道，无法获取临时域名。"
                fi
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

case "${1:-}" in
    run)
        run_argo
        ;;
    start)
        start_argo
        ;;
    stop)
        stop_argo
        ;;
    restart)
        restart_argo
        ;;
    refresh)
        if [ "$(argo_mode)" = "quick" ]; then
            start_argo
        else
            refresh_argo
        fi
        ;;
    set-quick)
        set_quick
        ;;
    set-token)
        set_token "${2:-}" "${3:-}"
        ;;
    set-json)
        set_json "${2:-}" "${3:-}"
        ;;
    status)
        argo_status_text
        exit $?
        ;;
    menu)
        argo_menu
        ;;
    *)
        echo "用法: $0 run|start|stop|restart|refresh|set-quick|set-token|set-json|status|menu"
        exit 2
        ;;
esac
ARGOCTL
    sed -i "s|^ARGOCTL_VERSION=.*|ARGOCTL_VERSION=\"$SCRIPT_VERSION\"|" "$ARGO_CTL"
    chmod 755 "$ARGO_CTL"
    [ -s "$ARGO_MODE_FILE" ] || printf '%s\n' quick > "$ARGO_MODE_FILE"
}

install_argo_autostart() {
    _ARGO_AUTOSTART=1
    kernel_lite_mode && _ARGO_AUTOSTART=0

    if systemd_running; then
        cat > /etc/systemd/system/sing-box-argo.service <<EOF
[Unit]
Description=sing-box Argo tunnel
After=network-online.target sing-box.service
Wants=network-online.target

[Service]
Type=simple
ExecStart=$ARGO_CTL run
Restart=on-failure
RestartSec=5

[Install]
WantedBy=multi-user.target
EOF
        systemctl daemon-reload
        if [ "$_ARGO_AUTOSTART" = "1" ]; then
            systemctl enable sing-box-argo >/dev/null 2>&1 || true
        else
            systemctl disable sing-box-argo >/dev/null 2>&1 || true
        fi

        if command_exists crontab; then
            crontab -l 2>/dev/null | grep -v "$ARGO_CTL" | crontab - 2>/dev/null || true
        fi
    else
        rm -f /etc/systemd/system/sing-box-argo.service
        rm -f /etc/systemd/system/multi-user.target.wants/sing-box-argo.service

        if [ "$_ARGO_AUTOSTART" = "1" ]; then
            if command_exists crontab; then
                (
                    crontab -l 2>/dev/null | grep -v "$ARGO_CTL" || true
                    printf '%s\n' "@reboot $ARGO_CTL start > /dev/null 2>&1"
                ) | crontab - 2>/dev/null || true
            fi

            if [ "${OS_ID:-}" = "alpine" ] && [ -x /etc/local.d/sing-box.start ]; then
                if ! grep -Fq "$ARGO_CTL start" /etc/local.d/sing-box.start 2>/dev/null; then
                    printf '\nif [ -x %s ]; then %s start > /dev/null 2>&1 & fi\n' "$ARGO_CTL" "$ARGO_CTL" >> /etc/local.d/sing-box.start
                fi
            fi
        else
            if command_exists crontab; then
                crontab -l 2>/dev/null | grep -v "$ARGO_CTL" | crontab - 2>/dev/null || true
            fi
            if [ -f /etc/local.d/sing-box.start ] && grep -Fq "$ARGO_CTL start" /etc/local.d/sing-box.start 2>/dev/null; then
                _ARGO_AL_TMP="/etc/local.d/sing-box.start.sb.$$"
                grep -vF "$ARGO_CTL start" /etc/local.d/sing-box.start > "$_ARGO_AL_TMP" 2>/dev/null || true
                if [ -f "$_ARGO_AL_TMP" ]; then
                    cat "$_ARGO_AL_TMP" > /etc/local.d/sing-box.start
                fi
                rm -f "$_ARGO_AL_TMP"
            fi
        fi
    fi
}

install_argo_support() {
    [ -x "$BIN" ] || return 1
    install_argo_helper || return 1
    install_argo_binary || return 1
    ensure_argo_inbound || return 1
    install_argo_autostart || true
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
        /usr/local/bin/sb.sh.new.* \
        /tmp/sb-cert.sh \
        /tmp/get-acme.sh \
        /tmp/.sb-cert-issue-marker \
        /tmp/.sb-cert-new.crt \
        /tmp/.sb-cert-new.key

    if [ -e /root/sb-cert-backup ] && ! legacy_cert_path_used /root/sb-cert-backup; then
        rm -rf /root/sb-cert-backup
    fi
    if [ -e "$BASE/acme-yg" ] && ! legacy_cert_path_used "$BASE/acme-yg"; then
        rm -rf "$BASE/acme-yg"
    fi
}

install_manager() {

    cleanup_legacy_panel

    cat > /usr/local/bin/sb <<'EOF'
#!/bin/sh

exec /usr/local/bin/sing-box-manager
EOF

    chmod 755 /usr/local/bin/sb


    cat > /usr/local/bin/sing-box-manager <<'EOF'
#!/bin/sh

BASE="/etc/sing-box"
BIN="/usr/local/bin/sing-box"
DEPLOY_REPO="__DEPLOY_REPO__"
KERNEL_REPO="__KERNEL_REPO__"
KERNEL_REPO_LITE="__KERNEL_REPO_LITE__"
PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:$PATH"
export PATH
ARGO_CTL="$BASE/argo-ctl.sh"
WARP_ENDPOINTS_FILE="$BASE/warp-endpoints.json"
WARP_ROUTE_FILE="$BASE/warp-route.json"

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

disable_argo_autostart() {
    if [ -x "$ARGO_CTL" ]; then
        sh "$ARGO_CTL" stop >/dev/null 2>&1 || true
    fi
    if systemd_running; then
        systemctl disable sing-box-argo >/dev/null 2>&1 || true
    fi
    if command -v crontab >/dev/null 2>&1; then
        crontab -l 2>/dev/null | grep -v "$ARGO_CTL" | crontab - 2>/dev/null || true
    fi
    if [ -f /etc/local.d/sing-box.start ] && grep -Fq "$ARGO_CTL start" /etc/local.d/sing-box.start 2>/dev/null; then
        _ARGO_AL_TMP="/etc/local.d/sing-box.start.sb.$$"
        grep -vF "$ARGO_CTL start" /etc/local.d/sing-box.start > "$_ARGO_AL_TMP" 2>/dev/null || true
        if [ -f "$_ARGO_AL_TMP" ]; then
            cat "$_ARGO_AL_TMP" > /etc/local.d/sing-box.start
        fi
        rm -f "$_ARGO_AL_TMP"
    fi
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
        CERT_SNI="$CERT_DEFAULT_SNI"
        CERT_INSECURE="1"
        cert_apply_name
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
else
    C_RESET=""
    C_CYAN=""
    C_PURPLE=""
    C_GREEN=""
    C_YELLOW=""
    C_RED=""
fi

ui_title() {
    printf '\n'
    printf '%b\n' "  ${C_CYAN}================================================${C_RESET}"
    printf '%b\n' "  ${C_CYAN}             $1${C_RESET}"
    printf '%b\n' "  ${C_CYAN}================================================${C_RESET}"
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

# 限制 Go 堆内存，避免小内存机器上 sing-box 启动/运行时触发 OOM
export GOMEMLIMIT=24MiB

pause() {
    echo
    printf "按 Enter 继续..."
    read x
}

ask_yes_no() {

    printf "%s [y/N]: " "$1"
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

rate_opt() {
    # 下载/解压限速，压住脏页生成速率，避免小内存机器触发 OOM
    echo "--limit-rate=2m"
}





service_stop() {

    if systemd_running; then
        systemctl stop sing-box
        systemctl stop sing-box-sub >/dev/null 2>&1 || true
    else
        kill $(pgrep -f ^$BIN) 2>/dev/null || true
        W="$(cat "$BASE/.subscription.lock" 2>/dev/null)"
        [ -n "$W" ] && kill -9 "$W" 2>/dev/null || true
        P="$(cat "$BASE/.subscription-httpd.pid" 2>/dev/null)"
        [ -n "$P" ] && kill -9 "$P" 2>/dev/null || true
        rm -f "$BASE/.subscription.lock" "$BASE/.subscription-httpd.pid"
    fi
}

service_restart() {

    if systemd_running; then
        systemctl restart sing-box
        systemctl restart sing-box-sub >/dev/null 2>&1 || true
    else
        kill $(pgrep -f ^$BIN) 2>/dev/null || true
        W="$(cat "$BASE/.subscription.lock" 2>/dev/null)"
        [ -n "$W" ] && kill -9 "$W" 2>/dev/null || true
        P="$(cat "$BASE/.subscription-httpd.pid" 2>/dev/null)"
        [ -n "$P" ] && kill -9 "$P" 2>/dev/null || true
        rm -f "$BASE/.subscription.lock" "$BASE/.subscription-httpd.pid"
        sleep 1
        GOMEMLIMIT=24MiB nohup /usr/local/bin/sing-box run -c /etc/sing-box/config.json > /dev/null 2>&1 &
        if [ -x "$BASE/serve-subscription.sh" ]; then
            nohup "$BASE/serve-subscription.sh" >/dev/null 2>&1 &
        fi
    fi
    rm -f "$BASE/.maintenance"
}

ensure_default_dns() {

    DNS_FILE="$BASE/dns.json"

    if [ -s "$DNS_FILE" ]; then
        # 与主脚本一致：仅迁移完整匹配的旧版单 DNS 默认配置
        if command -v jq >/dev/null 2>&1 && jq -e '
            (. | type == "object")
            and ((keys_unsorted - ["dns"]) | length == 0)
            and (.dns | type == "object")
            and ((.dns | keys_unsorted - ["servers", "final"]) | length == 0)
            and (.dns.servers | type == "array")
            and (.dns.servers | length == 1)
            and (.dns.servers[0] | type == "object")
            and ((.dns.servers[0] | keys_unsorted - ["type", "tag", "server"]) | length == 0)
            and (.dns.servers[0].type == "udp")
            and ((.dns.servers[0].tag // "dns-1") == "dns-1")
            and ((.dns.servers[0].server == "1.1.1.1") or (.dns.servers[0].server == "8.8.8.8"))
            and ((.dns.final // "dns-1") == "dns-1")
        ' "$DNS_FILE" >/dev/null 2>&1; then
            :
        else
            return 0
        fi
    fi

    cat > "$DNS_FILE" <<'DNSDEFAULT'
{
  "dns": {
    "servers": [
      {
        "type": "udp",
        "tag": "dns-1",
        "server": "1.1.1.1"
      },
      {
        "type": "udp",
        "tag": "dns-2",
        "server": "8.8.8.8"
      }
    ],
    "final": "dns-1"
  }
}
DNSDEFAULT
}

ensure_order() {

    ORDER="$BASE/order"
    TMPO="$BASE/order.tmp"

    : > "$TMPO"

    if [ -f "$ORDER" ]; then

        while IFS= read -r FNAME; do

            [ -n "$FNAME" ] || continue

            [ -f "$BASE/inbounds/$FNAME" ] || continue

            grep -qxF "$FNAME" "$TMPO" || printf '%s\n' "$FNAME" >> "$TMPO"

        done < "$ORDER"
    fi

    for F in "$BASE/inbounds"/*.json; do

        [ -f "$F" ] || continue

        FNAME="$(basename "$F")"

        grep -qxF "$FNAME" "$TMPO" || printf '%s\n' "$FNAME" >> "$TMPO"
    done

    mv "$TMPO" "$ORDER"
}

rebuild() {

    ensure_default_dns

    ensure_order

    INLIST="$BASE/inbounds.list.json"

    if ls "$BASE/inbounds"/*.json >/dev/null 2>&1; then

        jq -s '.' "$BASE/inbounds"/*.json > "$INLIST" 2>/dev/null || {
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
                            action: "reject",
                            ip_is_private: true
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
                            action: "reject",
                            ip_is_private: true
                        }
                    ],
                    final: "direct"
                }
            }' > "$BASE/config.tmp.json"
    fi

    rm -f "$INLIST"

    if [ ! -s "$BASE/config.tmp.json" ]; then
        echo "配置合并失败。"
        return 1
    fi

    # 回国流量屏蔽（route.json 由 block-cn.sh 维护，存在即合并）
    if [ -f "$BASE/route.json" ]; then

        if ! jq -e '.route | type == "object" and (.rules | type == "array" and length > 0) and (.final | type == "string")' "$BASE/route.json" >/dev/null 2>&1; then
            rm -f "$BASE/config.tmp.json"
            echo "route.json 解析失败。"
            return 1
        fi

        if jq --slurpfile r "$BASE/route.json" '. + {route: $r[0].route}' "$BASE/config.tmp.json" > "$BASE/config.tmp.route.json" 2>/dev/null; then
            mv -f "$BASE/config.tmp.route.json" "$BASE/config.tmp.json"
        else
            rm -f "$BASE/config.tmp.route.json" "$BASE/config.tmp.json"
            echo "route.json 解析失败。"
            return 1
        fi
    fi

    if [ -f "$WARP_ENDPOINTS_FILE" ]; then

        if jq --slurpfile w "$WARP_ENDPOINTS_FILE" --arg cache "$BASE/cache.db" '
            . + {endpoints: ($w[0].endpoints // [])}
            | .experimental = ((.experimental // {}) |
                .cache_file = ((.cache_file // {}) |
                    .enabled = true |
                    .path = $cache))
        ' "$BASE/config.tmp.json" > "$BASE/config.tmp.warp.json" 2>/dev/null; then
            mv -f "$BASE/config.tmp.warp.json" "$BASE/config.tmp.json"
        else
            rm -f "$BASE/config.tmp.warp.json" "$BASE/config.tmp.json"
            echo "WARP endpoints 解析失败。"
            return 1
        fi
    fi

    if [ -f "$WARP_ROUTE_FILE" ]; then

        if jq --slurpfile w "$WARP_ROUTE_FILE" '
            .route = ((.route // {}) |
                .rule_set = ((.rule_set // []) + ($w[0].route.rule_set // [])) |
                .rules = ((.rules // []) + ($w[0].route.rules // [])))
        ' "$BASE/config.tmp.json" > "$BASE/config.tmp.warp-route.json" 2>/dev/null; then
            mv -f "$BASE/config.tmp.warp-route.json" "$BASE/config.tmp.json"
        else
            rm -f "$BASE/config.tmp.warp-route.json" "$BASE/config.tmp.json"
            echo "WARP route 解析失败。"
            return 1
        fi
    fi

    if [ -f "$BASE/dns.json" ]; then
        _DNS_FINAL="$(jq -r '.dns.final // .dns.servers[0].tag // empty' "$BASE/dns.json" 2>/dev/null)"
        if [ -n "$_DNS_FINAL" ]; then
            if jq --arg resolver "$_DNS_FINAL" \
                '.route = ((.route // {}) | .default_domain_resolver = (.default_domain_resolver // $resolver))' \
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

    chmod 600 "$BASE/config.tmp.json" 2>/dev/null || true

    if ! "$BIN" check -c "$BASE/config.tmp.json"; then
        rm -f "$BASE/config.tmp.json"
        if [ "$_MGR_STOPPED" = "1" ]; then
            service_restart >/dev/null 2>&1 || true
        else
            rm -f "$BASE/.maintenance"
        fi
        echo "配置校验失败，已保留原配置。"
        return 1
    fi

    mv "$BASE/config.tmp.json" "$BASE/config.json"
    chmod 600 "$BASE/config.json" 2>/dev/null || true

    if [ -x "$BASE/generate-links.sh" ]; then
        "$BASE/generate-links.sh" >/dev/null 2>&1 || true
    fi
}




client_detect_ipv4() {
    for _U in https://api.ipify.org https://ipv4.icanhazip.com https://ipinfo.io/ip; do
        _A="$(curl -4 -fsSL --max-time 5 "$_U" 2>/dev/null | tr -d ' \r\n' || true)"
        case "$_A" in
            ''|*[!0-9.]*) continue ;;
        esac
        printf '%s' "$_A"
        return 0
    done
    return 1
}

client_detect_ipv6() {
    for _U in https://api.ipify.org https://ipv6.icanhazip.com https://ipinfo.io/ip; do
        _A="$(curl -6 -fsSL --max-time 5 "$_U" 2>/dev/null | tr -d ' \r\n' || true)"
        case "$_A" in
            ''|*[!0-9A-Fa-f:.]*) continue ;;
            *:*) ;;
            *) continue ;;
        esac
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

    if command -v ip >/dev/null 2>&1; then
        if [ -z "$PANEL_IPV4" ]; then
            PANEL_IPV4="$(ip -4 -o addr show scope global 2>/dev/null | awk '{print $4}' | head -n 1 | cut -d/ -f1)"
        fi
        if [ -z "$PANEL_IPV6" ]; then
            PANEL_IPV6="$(ip -6 -o addr show scope global 2>/dev/null | awk '{print $4}' | head -n 1 | cut -d/ -f1)"
        fi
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
    (
        load_panel_netinfo
        save_panel_netinfo_cache
    ) </dev/null >/dev/null 2>&1 &
}

client_ip_valid() {
    case "$1" in
        ''|*[!0-9A-Fa-f:.]*) return 1 ;;
        *:*|*.*) return 0 ;;
        *) return 1 ;;
    esac
}

client_address_menu() {
    _CUR="$(sed -n '1p' "$BASE/server-ip" 2>/dev/null | tr -d ' \r\n')"
    [ -n "$_CUR" ] || _CUR="未设置"

    _V4="$(client_detect_ipv4 2>/dev/null || true)"
    _V6="$(client_detect_ipv6 2>/dev/null || true)"
    [ -n "$_V4" ] || _V4="$PANEL_IPV4"
    [ -n "$_V6" ] || _V6="$PANEL_IPV6"

    ui_title "V4/V6订阅切换"
    printf '%b\n' "  当前地址: ${C_CYAN}${_CUR}${C_RESET}"
    printf '%b\n' "  检测 IPv4: ${C_CYAN}${_V4:-未检测到}${C_RESET}"
    printf '%b\n' "  检测 IPv6: ${C_CYAN}${_V6:-未检测到}${C_RESET}"
    echo
    printf '%b\n' "    ${C_GREEN}[1]${C_RESET} 使用 IPv4"
    printf '%b\n' "    ${C_GREEN}[2]${C_RESET} 使用 IPv6"
    printf '%b\n' "    ${C_YELLOW}[0]${C_RESET} 返回"
    echo
    printf "  请输入选项 [0-2]："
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

    if ! client_ip_valid "$_NEW"; then
        echo "地址格式无效。"
        return
    fi

    printf '%s\n' "$_NEW" > "$BASE/server-ip"
    chmod 644 "$BASE/server-ip" 2>/dev/null || true

    echo
    echo "正在重新生成链接和订阅..."
    "$BASE/generate-links.sh" >/dev/null 2>&1 || true
    service_restart
    echo "客户端地址已切换为：$_NEW"
    echo "分享链接和订阅已经按新地址重新生成。"
    echo "请回到 [3] 节点信息｜订阅 查看新的订阅地址。"
}

list_link_files_in_protocol_order() {
    for _LINK_TAG in vless-tcp-reality-enc xhttp snell anytls hysteria2 vmess-argo; do
        [ -f "$BASE/links/$_LINK_TAG.txt" ] && printf '%s\n' "$BASE/links/$_LINK_TAG.txt"
    done

    for _LINK_FILE in "$BASE/links"/*.txt; do
        [ -f "$_LINK_FILE" ] || continue
        case "$_LINK_FILE" in
            "$BASE/links/vless-tcp-reality-enc.txt"|"$BASE/links/xhttp.txt"|"$BASE/links/snell.txt"|"$BASE/links/anytls.txt"|"$BASE/links/hysteria2.txt"|"$BASE/links/vmess-argo.txt") continue ;;
        esac
        printf '%s\n' "$_LINK_FILE"
    done
    return 0
}

link_file_display_name() {
    case "$(basename "$1")" in
        vless-tcp-reality-enc.txt) printf '%s\n' "Vless-tcp-reality-enc" ;;
        xhttp.txt) printf '%s\n' "Vless-xhttp-reality-enc" ;;
        snell.txt) printf '%s\n' "Snell v6" ;;
        anytls.txt) printf '%s\n' "AnyTLS" ;;
        hysteria2.txt) printf '%s\n' "Hysteria2" ;;
        vmess-argo.txt) printf '%s\n' "VMess-Argo" ;;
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
      {"tag":"gemini","type":"remote","format":"binary","url":"https://main.ssss.nyc.mn/gemini.srs","download_detour":"direct"},
      {"tag":"claude","type":"remote","format":"binary","url":"https://main.ssss.nyc.mn/claude.srs","download_detour":"direct"},
      {"tag":"openai","type":"remote","format":"binary","url":"https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/sing/geo-lite/geosite/openai.srs","download_detour":"direct"},
      {"tag":"tiktok","type":"remote","format":"binary","url":"https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/sing/geo-lite/geosite/tiktok.srs","download_detour":"direct"},
      {"tag":"twitter","type":"remote","format":"binary","url":"https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/sing/geo-lite/geosite/twitter.srs","download_detour":"direct"},
      {"tag":"google","type":"remote","format":"binary","url":"https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/sing/geo-lite/geosite/google.srs","download_detour":"direct"},
      {"tag":"telegram","type":"remote","format":"binary","url":"https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/sing/geo-lite/geosite/telegram.srs","download_detour":"direct"},
      {"tag":"youtube","type":"remote","format":"binary","url":"https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/sing/geo-lite/geosite/youtube.srs","download_detour":"direct"},
      {"tag":"netflix","type":"remote","format":"binary","url":"https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/sing/geo-lite/geosite/netflix.srs","download_detour":"direct"}
    ],
    "rules": []
  }
}
WARPROUTE
        chmod 600 "$WARP_ROUTE_FILE" 2>/dev/null || true
    fi

    jq -e '.endpoints | type == "array"' "$WARP_ENDPOINTS_FILE" >/dev/null 2>&1 || {
        echo "WARP endpoints 配置无效。"
        return 1
    }
    jq -e '.route.rules | type == "array"' "$WARP_ROUTE_FILE" >/dev/null 2>&1 || {
        echo "WARP route 配置无效。"
        return 1
    }
    return 0
}

warp_apply() {
    if rebuild && service_restart; then
        echo "WARP 分流已应用。"
        return 0
    fi
    echo "配置校验失败，已保留原配置。"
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
    echo "选择要分流的服务："
    echo ""
    echo "1. OpenAI"
    echo "2. Claude"
    echo "3. Gemini"
    echo "4. Google"
    echo "5. TikTok"
    echo "6. Twitter"
    echo "7. YouTube"
    echo "8. Netflix"
    echo "9. Telegram"
    echo "0. 返回"
    echo ""
    printf "请输入选择(0-9): "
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

    if jq --arg tag "$_WTAG" \
        '.route.rules = ((.route.rules // []) + [{"rule_set": [$tag], "outbound": "wireguard-out"}])' \
        "$WARP_ROUTE_FILE" > "$WARP_ROUTE_FILE.tmp" 2>/dev/null; then
        mv -f "$WARP_ROUTE_FILE.tmp" "$WARP_ROUTE_FILE"
    else
        rm -f "$WARP_ROUTE_FILE.tmp"
        echo "写入 WARP 规则失败。"
        pause
        return 0
    fi

    warp_apply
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
    echo "当前已启用的分流规则集："
    echo "$_WLIST"
    echo ""
    printf "输入要删除的规则名称或序号: "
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

    if jq --arg tag "$_WTAG" '
        .route.rules = [
            .route.rules[]? |
            if .rule_set != null then .rule_set = [.rule_set[]? | select(. != $tag)] else . end
        ] |
        .route.rules = [.route.rules[]? | select((.rule_set == null) or ((.rule_set | length) > 0))]
    ' "$WARP_ROUTE_FILE" > "$WARP_ROUTE_FILE.tmp" 2>/dev/null; then
        mv -f "$WARP_ROUTE_FILE.tmp" "$WARP_ROUTE_FILE"
    else
        rm -f "$WARP_ROUTE_FILE.tmp"
        echo "写入 WARP 规则失败。"
        pause
        return 0
    fi

    warp_apply
    pause
}

warp_manage() {
    if ! warp_kernel_supported; then
        [ -t 1 ] && clear 2>/dev/null || true
        printf '%b\n' "${C_PURPLE}=== WARP 分流管理 ===${C_RESET}"
        echo
        echo "当前内核不支持 WARP（低内存裁剪版不含 gVisor）。"
        echo "请返回主菜单选择 9，切换为完整模式（sing-box-extended）后重试。"
        pause
        return 0
    fi

    while :; do
        [ -t 1 ] && clear 2>/dev/null || true

        printf '%b\n' "${C_PURPLE}=== WARP 分流管理 ===${C_RESET}"
        echo
        echo "当前已启用的分流规则集："
        if [ -s "$WARP_ROUTE_FILE" ]; then
            _WENABLED="$(jq -r '[.route.rules[]? | select(.rule_set != null) | .rule_set[]?] | unique[]' "$WARP_ROUTE_FILE" 2>/dev/null)"
            if [ -n "$_WENABLED" ]; then
                printf '%s\n' "$_WENABLED" | sed 's/^/ - /'
            else
                echo "  无"
            fi
        else
            echo "  无"
        fi
        echo
        printf '%b\n' "${C_GREEN}1. 设置分流服务 (WARP)${C_RESET}"
        printf '%b\n' "${C_GREEN}2. 删除分流服务${C_RESET}"
        printf '%b\n' "${C_PURPLE}0. 返回主菜单${C_RESET}"
        printf '%b\n' "==============="
        printf '%b' "${C_PURPLE}请输入选择(0-2): ${C_RESET}"
        if ! IFS= read -r _WMENU; then
            echo
            return 0
        fi

        case "$_WMENU" in
            1)
                warp_add_service
                ;;
            2)
                warp_delete_service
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
    LATEST_K="$(curl -fsSL --max-time 5 "https://api.github.com/repos/${_KREPO}/releases/latest" 2>/dev/null | jq -r .tag_name 2>/dev/null | tr -d 'v')"

    if [ -n "$LATEST_K" ] && [ -n "$CURRENT_K" ] && [ "$LATEST_K" != "$CURRENT_K" ]; then
        echo "[!] $(kernel_display_name) 内核有新版本：$CURRENT_K -> $LATEST_K（选 9 更新/切换内核）" >> "$HINT"
    fi

    REMOTE_SV="$(curl -fsSL --max-time 5 -H "Accept: application/vnd.github.raw" -H "Cache-Control: no-cache" "https://api.github.com/repos/${DEPLOY_REPO}/contents/sb-core.sh?ref=main&_=$(date +%s)" 2>/dev/null | sed -n 's/^SCRIPT_VERSION="\([^"]*\)".*/\1/p' | head -n 1)"

    LOCAL_SV="$(cat "$BASE/script-version" 2>/dev/null)"

    if [ -n "$REMOTE_SV" ] && [ -n "$LOCAL_SV" ] && [ "$REMOTE_SV" != "$LOCAL_SV" ]; then
        echo "[!] 脚本有新版本：$LOCAL_SV -> $REMOTE_SV（选 10 更新脚本）" >> "$HINT"
    fi

    printf '%s\n' "$NOW" > "$LAST"

    cat "$HINT" 2>/dev/null
}

download_install_script() {
    _MARKER="$1"
    _DL="/usr/local/bin/sb.sh.new.$$"

    if ! curl -fsSL --max-time 30 --retry 2 --retry-delay 2 -H "Accept: application/vnd.github.raw" -H "Cache-Control: no-cache" "https://api.github.com/repos/${DEPLOY_REPO}/contents/sb-core.sh?ref=main&_=$(date +%s)" -o "$_DL"; then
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
    if ! chmod +x "$_DL" || ! mv -f "$_DL" /usr/local/bin/sb.sh; then
        rm -f "$_DL"
        return 1
    fi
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

    LTAG="$(curl -fsSL --max-time 10 "https://api.github.com/repos/${_KREPO}/releases/latest" 2>/dev/null | jq -r .tag_name 2>/dev/null)"
    V="${LTAG#v}"

    [ -n "$V" ] || {
        echo "获取最新版本失败。"
        return 1
    }

    ARCH="$(uname -m)"

    case "$ARCH" in
        x86_64|amd64) SB_ARCH="amd64" ;;
        aarch64|arm64) SB_ARCH="arm64" ;;
        armv7l|armv7) SB_ARCH="armv7" ;;
        *) echo "不支持的架构：$ARCH"; return 1 ;;
    esac

    FILE="${_KFILEPREFIX}-${V}-linux-${SB_ARCH}.tar.gz"
    URL="https://github.com/${_KREPO}/releases/download/${LTAG}/${FILE}"

    echo "[+] $URL"

    TMP="$(work_dir singbox-update)"

    OK=""
    TRY=0

    while [ -z "$OK" ] && [ "$TRY" -lt 3 ]; do
        TRY=$((TRY+1))

        rm -rf "$TMP"
        mkdir -p "$TMP"

        if wget -q --show-progress $(rate_opt) "$URL" -O- | tar -xzf - -C "$TMP"; then
            OK=1
        else
            echo "下载或解压失败，重试 $TRY/3 ..."
            sleep 3
        fi
    done

    [ -n "$OK" ] || {
        echo "下载或解压失败。"
        rm -rf "$TMP"
        return 1
    }

    SB="$(find "$TMP" -type f -name sing-box | head -n 1)"

    [ -n "$SB" ] || {
        echo "解压失败。"
        rm -rf "$TMP"
        return 1
    }

    _PREV_BIN=""
    if [ -x "$BIN" ]; then
        _PREV_BIN="$BASE/.kernel-previous.$$"
        if ! cp -p "$BIN" "$_PREV_BIN"; then
            echo "无法备份当前内核，已中止更新。"
            rm -rf "$TMP"
            return 1
        fi
    fi

    service_stop 2>/dev/null || true

    if ! mv -f "$SB" "$BIN"; then
        echo "内核替换失败。"
        rm -rf "$TMP"
        rm -f "$_PREV_BIN"
        service_restart >/dev/null 2>&1 || true
        return 1
    fi
    chown 0:0 "$BIN" 2>/dev/null || true
    chmod 755 "$BIN"

    rm -rf "$TMP"

    if ! rebuild; then
        if [ -n "$_PREV_BIN" ] && [ -f "$_PREV_BIN" ]; then
            mv -f "$_PREV_BIN" "$BIN"
            chown 0:0 "$BIN" 2>/dev/null || true
            chmod 755 "$BIN"
            service_restart >/dev/null 2>&1 || true
            echo "配置校验失败，已恢复旧内核。"
        else
            echo "配置校验失败，且没有可恢复的旧内核。"
        fi
        rm -f "$_PREV_BIN"
        return 1
    fi

    service_restart
    rm -f "$_PREV_BIN"

    rm -f "$BASE/update-hint" "$BASE/.last-update-check"

    printf '%s\n' "$V" > "$BASE/sing-box-version"
    printf '%s\n' "$_TARGET_FLAVOR" > "$BASE/kernel-flavor"
    if [ "$_TARGET_FLAVOR" = "extended" ]; then
        printf '%s\n' 1 > "$BASE/kernel-gvisor" 2>/dev/null || true
    else
        printf '%s\n' 0 > "$BASE/kernel-gvisor" 2>/dev/null || true
    fi

    echo
    echo "$_KLABEL 已更新到 $V（$_TARGET_FLAVOR）"
    return 0
}

switch_kernel() {

    _CUR_FLAVOR="$(kernel_flavor)"

    echo
    echo "当前内核：$(kernel_display_name "$_CUR_FLAVOR")（$_CUR_FLAVOR）"
    echo
    echo "1. 低内存模式（sing-box-extended-lite，保留五协议，不含 WARP；会停止 Argo 并关闭自启）"
    echo "2. 完整模式（sing-box-extended，含 gVisor / WARP）"
    echo "0. 返回"
    if [ "$_CUR_FLAVOR" = "extended-lite" ]; then
        _KS_DEFAULT=1
    else
        _KS_DEFAULT=2
    fi
    printf '请输入选择(0-2)，回车默认 %s: ' "$_KS_DEFAULT"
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
    if [ "$_TARGET_FLAVOR" = "extended-lite" ]; then
        if [ -f "$WARP_ENDPOINTS_FILE" ] || [ -f "$WARP_ROUTE_FILE" ]; then
            echo
            echo "低内存裁剪内核不含 gVisor，无法运行 WARP endpoint。"
            if ask_yes_no "移除现有 WARP 配置并继续切换？"; then
                _WARP_BACKUP_DIR="$BASE/.kernel-switch.$$"
                mkdir -p "$_WARP_BACKUP_DIR"
                [ -f "$WARP_ENDPOINTS_FILE" ] && mv -f "$WARP_ENDPOINTS_FILE" "$_WARP_BACKUP_DIR/warp-endpoints.json"
                [ -f "$WARP_ROUTE_FILE" ] && mv -f "$WARP_ROUTE_FILE" "$_WARP_BACKUP_DIR/warp-route.json"
                echo "切换成功后将移除 WARP 配置。"
            else
                echo "已取消切换。"
                return 0
            fi
        fi
    fi

    echo
    if update_kernel "$_TARGET_FLAVOR"; then
        [ -n "$_WARP_BACKUP_DIR" ] && rm -rf "$_WARP_BACKUP_DIR"
        if [ "$_TARGET_FLAVOR" = "extended-lite" ]; then
            disable_argo_autostart
            echo "低内存模式：Argo 已停止并关闭开机自启（需要时可在菜单 5 手动启动）。"
        fi
        return 0
    else
        if [ -n "$_WARP_BACKUP_DIR" ] && [ -d "$_WARP_BACKUP_DIR" ]; then
            [ -f "$_WARP_BACKUP_DIR/warp-endpoints.json" ] && mv -f "$_WARP_BACKUP_DIR/warp-endpoints.json" "$WARP_ENDPOINTS_FILE"
            [ -f "$_WARP_BACKUP_DIR/warp-route.json" ] && mv -f "$_WARP_BACKUP_DIR/warp-route.json" "$WARP_ROUTE_FILE"
            rm -rf "$_WARP_BACKUP_DIR"
        fi
        echo "内核更新失败，当前配置未变。"
        return 1
    fi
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
    NEW_SCRIPT="/usr/local/bin/sb.sh.new.$$"
    if ! curl -fsSL --max-time 30 --retry 2 --retry-delay 2 -H "Accept: application/vnd.github.raw" -H "Cache-Control: no-cache" "https://api.github.com/repos/${DEPLOY_REPO}/contents/sb-core.sh?ref=main&_=$(date +%s)" -o "$NEW_SCRIPT"; then
        rm -f "$NEW_SCRIPT"
        echo "下载失败。"
        return
    fi
    chmod +x "$NEW_SCRIPT"

    if ! sh -n "$NEW_SCRIPT"; then
        rm -f "$NEW_SCRIPT"
        echo "新脚本语法校验失败。"
        return
    fi

    DL_SV="$(sed -n 's/^SCRIPT_VERSION="\([^"]*\)".*/\1/p' "$NEW_SCRIPT" 2>/dev/null | head -n 1)"
    if [ -z "$DL_SV" ]; then
        rm -f "$NEW_SCRIPT"
        echo "新脚本版本读取失败。"
        return
    fi
    if ! grep -q -- '--update-components' "$NEW_SCRIPT"; then
        rm -f "$NEW_SCRIPT"
        echo "新脚本缺少组件更新入口。"
        return
    fi
    if ! mv -f "$NEW_SCRIPT" /usr/local/bin/sb.sh; then
        rm -f "$NEW_SCRIPT"
        echo "脚本替换失败。"
        return
    fi

    if ! sh /usr/local/bin/sb.sh --update-components; then
        echo "组件更新失败，保留当前面板。"
        return
    fi

    NEW_SV="$(cat "$BASE/script-version" 2>/dev/null)"
    if [ -z "$NEW_SV" ] || [ "$NEW_SV" != "$DL_SV" ]; then
        echo "版本校验失败：下载 $DL_SV，安装后 ${NEW_SV:-未知}。"
        return
    fi

    if [ "$OLD_SV" = "$NEW_SV" ]; then
        echo "当前已是最新脚本版本：$NEW_SV（组件已刷新）"
    else
        echo "脚本版本：$OLD_SV -> $NEW_SV"
    fi
    echo "面板即将自动重启..."
    sleep 1
    exec /usr/local/bin/sing-box-manager
}

if [ "${1:-}" = "--refresh-script" ]; then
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

while :; do

    load_panel_netinfo_cache
    [ -t 1 ] && clear 2>/dev/null || true

    if [ ! -s "$BASE/sing-box-version" ] && ! singbox_running; then
        _VER="$( ( "$BIN" version 2>/dev/null | head -n 1 | awk '{print $3}' ) 2>/dev/null )"
        [ -n "$_VER" ] && printf '%s\n' "$_VER" > "$BASE/sing-box-version"
    fi

    NODE_COUNT=0
    for _F in "$BASE/inbounds"/*.json; do
        [ -f "$_F" ] && NODE_COUNT=$((NODE_COUNT + 1))
    done

    if [ -f "$BASE/route.json" ]; then
        BLOCK_STATE="${C_GREEN}已开启${C_RESET}"
    else
        BLOCK_STATE="${C_YELLOW}已关闭${C_RESET}"
    fi

    if [ -x "$ARGO_CTL" ]; then
        ARGO_STATUS="$("$ARGO_CTL" status 2>/dev/null | tr -d '\r\n')"
    else
        ARGO_STATUS="未安装"
    fi
    [ -n "$ARGO_STATUS" ] || ARGO_STATUS="未知"
    case "$ARGO_STATUS" in
        运行中) ARGO_STATUS="${C_GREEN}${ARGO_STATUS}${C_RESET}" ;;
        已停止) ARGO_STATUS="${C_YELLOW}${ARGO_STATUS}${C_RESET}" ;;
        *) ARGO_STATUS="${C_RED}${ARGO_STATUS}${C_RESET}" ;;
    esac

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

    printf '%b\n' "${C_PURPLE}=== sing-box 管理面板 ===${C_RESET}"
    echo
    printf '%b\n' "系统: ${C_CYAN}${OS_LABEL}${C_RESET}  |  虚拟化: ${C_CYAN}${PANEL_VIRT}${C_RESET}"
    printf '%b\n' "内核: ${C_CYAN}${PANEL_KERNEL}${C_RESET}  |  模式: ${C_CYAN}${PANEL_KERNEL_MODE}${C_RESET}"
    printf '%b\n' "本地IPV4地址: ${C_CYAN}${PANEL_IPV4:-无IPV4}${C_RESET}    本地IPV6地址: ${C_CYAN}${PANEL_IPV6:-无IPV6}${C_RESET}"
    printf '%b\n' "服务器地区: ${C_CYAN}${PANEL_LOCATION:-未知}${C_RESET}"
    printf '%b\n' "回国流量屏蔽: ${BLOCK_STATE}  |  节点: ${NODE_COUNT}"
    printf '%b\n' "Argo状态: ${ARGO_STATUS}  |  WARP分流: ${WARP_STATE}"
    echo
    menu_line "$C_GREEN" 1 "安装sing-box"
    menu_line "$C_RED" 2 "卸载sing-box"
    printf '%b\n' "==============="
    menu_line "$C_GREEN" 3 "节点信息｜订阅"
    menu_line "$C_GREEN" 4 "V4/V6订阅切换"
    printf '%b\n' "==============="
    menu_line "$C_GREEN" 5 "Argo隧道管理"
    menu_line "$C_GREEN" 6 "回国流量屏蔽"
    menu_line "$C_GREEN" 7 "WARP分流管理"
    printf '%b\n' "==============="
    menu_line "$C_GREEN" 8 "证书管理"
    menu_line "$C_GREEN" 9 "更新/切换内核"
    menu_line "$C_GREEN" 10 "更新脚本"
    printf '%b\n' "==============="
    menu_line "$C_RED" 0 "退出脚本"
    printf '%b\n' "==========="
    printf '%b' "${C_PURPLE}请输入选择(0-10): ${C_RESET}"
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

        3)
            show_links
            pause
            ;;

        5)
            if [ -x "$ARGO_CTL" ]; then
                sh "$ARGO_CTL" menu
            else
                echo "Argo 隧道管理组件不存在，请先更新脚本。"
                pause
            fi
            ;;

        6)
            SB_BLOCK_CN_AUTO_RESTART=1 sh "$BASE/block-cn.sh" menu
            CN_RC=$?

            if [ "$CN_RC" = "0" ]; then
                if rebuild && service_restart; then
                    echo "已应用。"
                else
                    echo "配置校验失败，已保留原配置。"
                    echo "可执行 sh $BASE/block-cn.sh off 回退后重试。"
                fi
            fi

            pause
            ;;

        7)
            warp_manage
            ;;

        8)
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

        9)
            switch_kernel
            pause
            ;;

        10)
            update_script
            pause
            ;;

        2)
            echo
            if ask_yes_no "确认卸载？"; then
                if [ -x "$ARGO_CTL" ]; then
                    sh "$ARGO_CTL" stop >/dev/null 2>&1 || true
                fi
                service_stop 2>/dev/null || true
                rm -f /usr/local/bin/sing-box
                rm -f /usr/local/bin/lsb
                rm -f /usr/local/bin/singbox
                rm -f /usr/local/bin/sb
                rm -f /usr/local/bin/sb.sh
                rm -f /usr/local/bin/sb.sh.new.*
                rm -f /usr/local/bin/install-singbox.sh
                rm -f /usr/local/bin/sing-box-edit-config
                rm -f /usr/local/bin/sing-box-manager
                rm -f /tmp/sb-cert.sh
                rm -f /tmp/get-acme.sh /tmp/.sb-cert-issue-marker /tmp/.sb-cert-new.crt /tmp/.sb-cert-new.key
                rm -rf /root/sb-cert-backup
                rm -rf "$BASE"

                if systemd_running; then
                    systemctl disable sing-box sing-box-sub sing-box-argo 2>/dev/null || true
                fi
                rm -f /etc/systemd/system/sing-box.service
                rm -f /etc/systemd/system/sing-box-sub.service
                rm -f /etc/systemd/system/sing-box-argo.service
                rm -f /etc/systemd/system/multi-user.target.wants/sing-box.service
                rm -f /etc/systemd/system/multi-user.target.wants/sing-box-sub.service
                rm -f /etc/systemd/system/multi-user.target.wants/sing-box-argo.service
                if systemd_running; then
                    systemctl daemon-reload
                fi
                rm -f /etc/init.d/sing-box
                rm -f /etc/local.d/sing-box.start
                crontab -l 2>/dev/null | grep -v "GOMEMLIMIT=24MiB $BIN" | grep -v "$SUB_SCRIPT" | grep -v "$ARGO_CTL" | crontab - 2>/dev/null || true

                exit 0
            fi
            ;;

        4)
            client_address_menu
            pause
            ;;

        0)
            exit 0
            ;;

    esac
done
EOF

    sed -i "s|^DEPLOY_REPO=.*|DEPLOY_REPO=\"$DEPLOY_REPO\"|" /usr/local/bin/sing-box-manager
    sed -i "s|^KERNEL_REPO=.*|KERNEL_REPO=\"$KERNEL_REPO\"|" /usr/local/bin/sing-box-manager
    sed -i "s|^KERNEL_REPO_LITE=.*|KERNEL_REPO_LITE=\"$KERNEL_REPO_LITE\"|" /usr/local/bin/sing-box-manager
    chmod 755 /usr/local/bin/sing-box-manager

    install_block_cn_helper

    printf '%s\n' "$SCRIPT_VERSION" > "$BASE/script-version"
}

# ==========================================================
# Generate links helper
# ==========================================================

install_link_generator() {

    cat > "$BASE/generate-links.sh" <<'EOF'
#!/bin/sh

BASE="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
LINK_DIR="$BASE/links"
INFO="$BASE/server-info"
SERVER_IP_FILE="$BASE/server-ip"
ARGO_DOMAIN_FILE="$BASE/argo-domain"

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
    CERT_SNI="$CERT_DEFAULT_SNI"
    CERT_INSECURE="1"
    cert_apply_name
fi

mkdir -p "$LINK_DIR"

IP=""
if [ -s "$SERVER_IP_FILE" ]; then
    IP="$(sed -n '1p' "$SERVER_IP_FILE" 2>/dev/null | tr -d ' \r\n')"
fi
if [ -z "$IP" ]; then
    IP="$(curl -4 -fsSL --max-time 4 https://api.ipify.org 2>/dev/null | tr -d ' \r\n' || true)"
    [ -n "$IP" ] || IP="$(curl -4 -fsSL --max-time 4 https://ipv4.icanhazip.com 2>/dev/null | tr -d ' \r\n' || true)"
    [ -n "$IP" ] || IP="$(curl -4 -fsSL --max-time 4 https://ipinfo.io/ip 2>/dev/null | tr -d ' \r\n' || true)"
    [ -n "$IP" ] || IP="$(curl -6 -fsSL --max-time 4 https://api.ipify.org 2>/dev/null | tr -d ' \r\n' || true)"
    [ -n "$IP" ] || IP="$(curl -6 -fsSL --max-time 4 https://ipv6.icanhazip.com 2>/dev/null | tr -d ' \r\n' || true)"
    [ -n "$IP" ] || IP="$(hostname -I 2>/dev/null | awk '{print $1}')"
    [ -n "$IP" ] || IP="YOUR_SERVER_IP"
    if [ "$IP" != "YOUR_SERVER_IP" ]; then
        printf '%s\n' "$IP" > "$SERVER_IP_FILE"
        chmod 644 "$SERVER_IP_FILE" 2>/dev/null || true
    fi
fi
case "$IP" in
    *:*) HOST="[$IP]" ;;
    *) HOST="$IP" ;;
esac

COUNTRY="US"

if [ -f "$INFO" ]; then
    COUNTRY="$(sed -n 's/^COUNTRY=//p' "$INFO")"
fi

rm -f "$LINK_DIR"/*.txt

if [ "$CERT_INSECURE" = "1" ]; then
    TLS_INSECURE="insecure=1&"
    TLS_INSECURE_TAIL="&insecure=1"
else
    TLS_INSECURE=""
    TLS_INSECURE_TAIL=""
fi

CERT_PIN="$(openssl x509 -in "$CERT_CRT" -noout -fingerprint -sha256 2>/dev/null | awk -F= 'NR==1 { gsub(":", "", $2); print tolower($2) }')"

for FILE in "$BASE/inbounds"/*.json; do

    [ -f "$FILE" ] || continue

    TYPE="$(jq -r '.type' "$FILE")"
    TAG="$(jq -r '.tag' "$FILE")"
    PORT="$(jq -r '.listen_port' "$FILE")"

    case "$TAG" in
        xhttp) NAME="Vless-xhttp-reality-enc" ;;
        vless-tcp-reality-enc) NAME="Vless-tcp-reality-enc" ;;
        snell) NAME="snell" ;;
        anytls) NAME="anytls" ;;
        hysteria2) NAME="hysteria2" ;;
        vmess-argo) NAME="VMess-Argo" ;;
        *) NAME="$TAG" ;;
    esac

    REMARK="${COUNTRY}-${NAME}"

    case "$TYPE" in

    vless)

        UUID="$(jq -r '.users[0].uuid' "$FILE")"

        if jq -e '.tls.reality.enabled == true' "$FILE" >/dev/null 2>&1; then

            SNI="$(jq -r '.tls.server_name' "$FILE")"
            SID="$(jq -r '.tls.reality.short_id[0]' "$FILE")"
            XHTTP_PATH="$(jq -r '.transport.path // empty' "$FILE")"
            XHTTP_MODE="auto"
            [ -n "$XHTTP_PATH" ] || XHTTP_PATH="${UUID}-xh"

            INFOFILE="$BASE/info/$TAG"

            PBK=""

            if [ -f "$INFOFILE" ]; then
                PBK="$(sed -n 's/^PUBLIC_KEY=//p' "$INFOFILE")"
            fi
            VLESS_ENC=""
            [ -f "$INFOFILE" ] && VLESS_ENC="$(sed -n 's/^VLESS_ENCRYPTION=//p' "$INFOFILE" | head -n 1)"
            [ -n "$VLESS_ENC" ] || VLESS_ENC="none"

            if [ "$(jq -r '.transport.type // empty' "$FILE")" = "xhttp" ]; then

                PATH_ENC="$(printf '%s' "$XHTTP_PATH" | sed 's|/|%2F|g; s|?|%3F|g; s|&|%26|g; s|=|%3D|g')"

                printf '%s\n' \
                    "vless://${UUID}@${HOST}:${PORT}?encryption=${VLESS_ENC}&flow=xtls-rprx-vision&security=reality&sni=${SNI}&fp=chrome&pbk=${PBK}&sid=${SID}&support-x25519mlkem768=true&type=xhttp&path=${PATH_ENC}&mode=${XHTTP_MODE}#${REMARK}" \
                    > "$LINK_DIR/$TAG.txt"

            else

                printf '%s\n' \
                    "vless://${UUID}@${HOST}:${PORT}?encryption=${VLESS_ENC}&flow=xtls-rprx-vision&security=reality&sni=${SNI}&fp=chrome&pbk=${PBK}&sid=${SID}&support-x25519mlkem768=true&type=tcp&headerType=none#${REMARK}" \
                    > "$LINK_DIR/$TAG.txt"
            fi
        fi
        ;;

    vmess)

        UUID="$(jq -r '.users[0].uuid' "$FILE")"
        ARGO_DOMAIN="$(sed -n '1p' "$ARGO_DOMAIN_FILE" 2>/dev/null | tr -d ' \r\n')"
        [ -n "$ARGO_DOMAIN" ] || continue

        VMESS_JSON="$(jq -cn \
            --arg v "2" \
            --arg ps "$REMARK" \
            --arg add "$ARGO_DOMAIN" \
            --arg port "443" \
            --arg id "$UUID" \
            --arg aid "0" \
            --arg scy "auto" \
            --arg net "ws" \
            --arg type "none" \
            --arg host "$ARGO_DOMAIN" \
            --arg path "/vmess-argo?ed=2560" \
            --arg tls "tls" \
            --arg sni "$ARGO_DOMAIN" \
            --arg alpn "" \
            --arg fp "firefox" \
            --arg allowInsecure "false" \
            '{v:$v,ps:$ps,add:$add,port:$port,id:$id,aid:$aid,scy:$scy,net:$net,type:$type,host:$host,path:$path,tls:$tls,sni:$sni,alpn:$alpn,fp:$fp,allowInsecure:$allowInsecure}')" || continue

        VMESS_B64="$(printf '%s' "$VMESS_JSON" | base64 | tr -d '\r\n')"
        printf 'vmess://%s\n' "$VMESS_B64" > "$LINK_DIR/$TAG.txt"
        ;;

    snell)

        PSK="$(jq -r '.psk' "$FILE")"
        SNELL_MODE="$(jq -r '.mode // "default"' "$FILE")"

        cat > "$LINK_DIR/$TAG.txt" <<SNELLEOF
# Snell v6 没有通用 URI，请使用下面任一客户端配置
# sing-box 出站 JSON：
{
  "type": "snell",
  "tag": "snell-out",
  "server": "$IP",
  "server_port": $PORT,
  "version": 6,
  "psk": "$PSK",
  "mode": "$SNELL_MODE",
  "reuse": false
}
# Mihomo / Clash.Meta（需支持 Snell v6 的版本）：
proxies:
  - name: "$REMARK"
    type: snell
    server: "$IP"
    port: $PORT
    psk: "$PSK"
    version: 6
    mode: "$SNELL_MODE"
    reuse: false
SNELLEOF
        ;;

    anytls)

        PASSWORD="$(jq -r '.users[0].password' "$FILE")"

        PASSWORD_ENC="$(printf '%s' "$PASSWORD" | sed 's/+/%2B/g; s|/|%2F|g; s/=/%3D/g')"

        SNI="$(jq -r '.tls.server_name // empty' "$FILE")"
        [ -n "$SNI" ] || SNI="$CERT_SNI"

        printf '%s\n' \
            "anytls://${PASSWORD_ENC}@${HOST}:${PORT}?${TLS_INSECURE}security=tls&sni=${SNI}&fp=chrome&type=tcp&headerType=none#${REMARK}" \
            > "$LINK_DIR/$TAG.txt"
        ;;

    hysteria2)

        PASSWORD="$(jq -r '.users[0].password' "$FILE")"
        OBFS_PASSWORD="$(jq -r '.obfs.password // empty' "$FILE")"

        PASSWORD_ENC="$(printf '%s' "$PASSWORD" | sed 's/+/%2B/g; s|/|%2F|g; s/=/%3D/g')"
        OBFS_ENC="$(printf '%s' "$OBFS_PASSWORD" | sed 's/+/%2B/g; s|/|%2F|g; s/=/%3D/g')"
        SNI="$(jq -r '.tls.server_name // empty' "$FILE")"
        [ -n "$SNI" ] || SNI="$CERT_SNI"

        if [ -n "$OBFS_PASSWORD" ]; then
            OBFS_QUERY="&obfs=salamander&obfs-password=${OBFS_ENC}"
        else
            OBFS_QUERY=""
        fi

        PIN_QUERY=""
        [ -n "$CERT_PIN" ] && PIN_QUERY="&pinSHA256=$CERT_PIN"

        printf '%s\n' \
            "hysteria2://${PASSWORD_ENC}@${HOST}:${PORT}/?alpn=h3&sni=${SNI}${TLS_INSECURE_TAIL}${OBFS_QUERY}${PIN_QUERY}#${REMARK}" \
            > "$LINK_DIR/$TAG.txt"
        ;;

    esac
done

if [ -x "$BASE/generate-subscription.sh" ]; then
    SERVER_IP="$IP" "$BASE/generate-subscription.sh" >/dev/null 2>&1 || true
fi
EOF

    chmod 755 "$BASE/generate-links.sh"

    install_subscription_support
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

    mkdir -p \
        "$INBOUND_DIR" \
        "$LINK_DIR" \
        "$CERT_DIR" \
        "$BASE/info"

    load_cert_source

    detect_os

    clear 2>/dev/null || true
    ui_title "sing-box 一键部署"
    printf '%b\n' "  系统: ${C_CYAN}${OS_NAME}${C_RESET}  |  架构: ${C_CYAN}${ARCH}${C_RESET}"
    printf '%b\n' "  内核: ${C_CYAN}sing-box-extended / sing-box-extended-lite${C_RESET}（按内存自动选择；低于128MB用裁剪版，128MB及以上用完整版）"
    printf '%b\n' "  协议: Vless-tcp-reality-enc / Vless-xhttp-reality-enc / Snell v6 / AnyTLS / Hysteria2"
    printf '%b\n' "  Argo: ${C_CYAN}VMess-WS（Cloudflare Tunnel）${C_RESET}"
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

    install_service
    install_link_generator
    install_manager

    ui_title "节点备注设置"
    echo "备注格式：出口国家简称-协议名，如 DE-Vless-tcp-reality-enc、US-Vless-xhttp-reality-enc、SG-hysteria2"
    echo

    detect_country

    printf 'COUNTRY=%s\n' "$COUNTRY" > "$INFO"
    if [ -n "${COUNTRY_LOCATION:-}" ]; then
        printf 'LOCATION=%s\n' "$COUNTRY_LOCATION" >> "$INFO"
    fi
    echo "节点备注国家：$COUNTRY"

    init_client_address

    select_cert_source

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
    printf '%b\n' "  协议: ${C_CYAN}Vless-tcp-reality-enc / Vless-xhttp-reality-enc / Snell v6 / AnyTLS / Hysteria2${C_RESET}"
    echo
    echo "  正在安装全部五个核心协议..."
    echo

    run_selection 6 || exit 1

    if ! ls "$INBOUND_DIR"/*.json >/dev/null 2>&1; then
        echo
        echo "没有生成协议配置，安装中止。"
        exit 1
    fi

    if install_argo_support; then
        echo "Argo 隧道组件已准备。"
        if kernel_lite_mode; then
            echo "低内存模式：Argo 不自动启动（需约 35MB 额外内存，可在菜单 5 手动启动）。"
        fi
    else
        echo "[!] Argo 隧道准备失败，可在更新脚本后重试。"
    fi

    rebuild_config || exit 1

    start_service

    if [ -x "$ARGO_CTL" ] && [ -x "$ARGO_BIN" ] && ! kernel_lite_mode; then
        "$ARGO_CTL" start >/dev/null 2>&1 || true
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

    if [ "${1:-}" = "--update-components" ]; then
        detect_os
        install_dependencies || {
            echo "依赖安装失败，已中止组件更新。"
            exit 1
        }
        install_service
        install_link_generator
        install_manager
        if [ -x "$BIN" ]; then
            install_argo_support || echo "[!] Argo 隧道准备失败。"
        fi
        apply_protocol_defaults
        ensure_default_dns

        # 先更新规则集，再重建配置并启动服务，避免重启后才更新导致仍需二次重启
        if [ -f "$BASE/route.json" ] && sh "$BASE/block-cn.sh" update >/dev/null 2>&1; then
            echo "回国流量屏蔽规则集已更新。"
        fi

        if ls "$INBOUND_DIR"/*.json >/dev/null 2>&1; then
            rebuild_config && start_service
        fi
        start_subscription_server
        if [ -x "$ARGO_CTL" ] && [ -x "$ARGO_BIN" ] && ! kernel_lite_mode; then
            "$ARGO_CTL" restart >/dev/null 2>&1 || true
        fi
        printf '%s\n' "$SCRIPT_VERSION" > "$BASE/script-version"
        rm -f "$BASE/update-hint" "$BASE/.last-update-check"

        echo "组件已更新。"
        exit 0
    fi

    if [ "${1:-}" = "--cert" ]; then
        detect_os
        load_cert_source
        cert_menu
        show_links
        exit $?
    fi

    if [ "${1:-}" = "--set-cert-dir" ]; then
        detect_os
        load_cert_source
        set_cert_dir "${2:-}" || exit 1
        exit 0
    fi

    if [ "${1:-}" = "--add-config" ]; then
        detect_os
        add_config_menu
        show_links
        exit $?
    fi

    if [ "${1:-}" = "--install" ]; then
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

        if [ "$_FORCE_AUTO" = "1" ] && [ -f "$BASE/config.json" ]; then
            _AUTO_BACKUP="${BASE}.backup.$(date +%Y%m%d-%H%M%S).$$"
            if cp -a "$BASE" "$_AUTO_BACKUP" 2>/dev/null; then
                echo "已备份现有配置：$_AUTO_BACKUP"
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
                nohup /usr/local/bin/sing-box-manager --refresh-script </dev/null >/dev/null 2>&1 &
            fi
        fi
        exit "$_INSTALL_RC"
    fi

    clear 2>/dev/null || true

    # 每次通过一键命令进入时都刷新管理面板，避免旧版面板继续生效
    mkdir -p "$INBOUND_DIR" "$LINK_DIR" "$CERT_DIR" "$BASE/info"
    install_manager

    # 旧安装脚本也必须替换，避免面板继续调用旧版 sb.sh
    _SB_SV="$(sed -n 's/^SCRIPT_VERSION="\([^"]*\)".*/\1/p' /usr/local/bin/sb.sh 2>/dev/null | head -n 1)"
    if [ "$_SB_SV" != "$SCRIPT_VERSION" ] && [ -x /usr/local/bin/sing-box-manager ]; then
        (
            /usr/local/bin/sing-box-manager --refresh-script
        ) </dev/null >/dev/null 2>&1 &
    fi

    # Argo 自动扫描逻辑在独立 helper 里，版本变化时更新并后台重启运行中的临时隧道
    if [ -f "$ARGO_CTL" ] && [ -x "$ARGO_BIN" ]; then
        _ARGO_SV="$(sed -n 's/^ARGOCTL_VERSION="\([^"]*\)".*/\1/p' "$ARGO_CTL" 2>/dev/null | head -n 1)"
        if [ "$_ARGO_SV" != "$SCRIPT_VERSION" ]; then
            install_argo_helper >/dev/null 2>&1 || true
            _ARGO_MODE="$(sed -n '1p' "$ARGO_MODE_FILE" 2>/dev/null | tr -d ' \r\n')"
            [ -n "$_ARGO_MODE" ] || _ARGO_MODE=quick
            if [ "$_ARGO_MODE" = "quick" ] && sh "$ARGO_CTL" status >/dev/null 2>&1; then
                nohup sh "$ARGO_CTL" restart </dev/null >/dev/null 2>&1 &
            fi
        fi
    fi

    if [ -x /usr/local/bin/sb ]; then
        /usr/local/bin/sb
        exit $?
    fi

    echo "管理面板安装失败。"
    exit 1
}

main "$@"
