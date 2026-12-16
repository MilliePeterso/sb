#!/bin/sh

# ==========================================================
# sing-box Multi-Protocol Server Installer
#
# Supported:
#   Alpine Linux
#   Debian
#   Ubuntu
#
# Protocol:
#   VLESS + XHTTP + REALITY（XHTTP 填充混淆）
#   Snell v6（流量塑形混淆）
#   AnyTLS（TLS + 填充方案）
#   Hysteria2（TLS + Salamander QUIC 混淆）
#
# Features:
#   - Auto detect architecture
#   - 使用支持 XHTTP 的 sing-box-extended-lite 内核（含 Snell v6）
#   - UUID / Reality KeyPair / ShortID
#   - 100-year self-signed certificate (domain / IP configurable)
#   - 支持指定已有证书目录（自动扫描 fullchain.pem / privkey.pem）
#   - BBR auto enable
#   - Default dual DNS 1.1.1.1 + 8.8.8.8
#   - Interactive configuration
#   - Multi-config management
#   - XHTTP / AnyTLS / Hysteria2 links + Snell 客户端配置
#   - systemd / crontab（Alpine）
#   - sb management panel
# ==========================================================

set -u

SCRIPT_VERSION="2026.12.16.19"

KERNEL_REPO="MANCrimSon/sing-box-extended-lite"
DEPLOY_REPO="${DEPLOY_REPO:-peter1629/sb}"

BIN="/usr/local/bin/sing-box"
BASE="/etc/sing-box"
INBOUND_DIR="$BASE/inbounds"
LINK_DIR="$BASE/links"
CONFIG="$BASE/config.json"
INFO="$BASE/server-info"
COUNTRY="US"
SUB_DIR="$BASE/subscription"
SUB_SCRIPT="$BASE/serve-subscription.sh"
SUB_INFO="$BASE/subscription.info"
SUB_PORT_FILE="$BASE/sub-port"
SUB_LOCK="$BASE/.subscription.lock"
SUB_PID_FILE="$BASE/.subscription-httpd.pid"
SERVER_IP_FILE="$BASE/server-ip"

if [ -t 1 ]; then
    C_RESET='\033[0m'
    C_CYAN='\033[36m'
    C_GREEN='\033[32m'
    C_YELLOW='\033[33m'
    C_RED='\033[31m'
else
    C_RESET=""
    C_CYAN=""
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
CERT_DEFAULT_SNI="www.bing.com"
CERT_SNI="$CERT_DEFAULT_SNI"
CERT_CRT=""
CERT_KEY=""
CERT_INSECURE="1"
CERT_SRC_CONF="$BASE/cert-source.conf"
CERT_NAME_FILE="$BASE/cert-name"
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

    # 1) 默认：脚本自签，域名取 cert-name（缺省 www.bing.com）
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

# 随机端口：同一秒内多次调用必须不同。
# 旧的 awk 'BEGIN{srand()}' 以秒为种子，同一秒内多次调用返回同一个端口，
# 一次安装四个协议时多个节点会撞在同一端口，服务起不来。
# 这里改用 /dev/urandom，并把已分配端口记到文件（command substitution 是子 shell，
# 变量传不出来），再额外避开系统里已在监听的端口。
random_port() {

    _STATE="${BASE:-/tmp}/.allocated-ports"
    _TRY=0

    while [ "$_TRY" -lt 40 ]; do

        _TRY=$((_TRY + 1))

        _P=""

        if [ -r /dev/urandom ]; then
            _D1="$(tr -dc '2345' < /dev/urandom 2>/dev/null | head -c 1)"
            _REST="$(tr -dc '0-9' < /dev/urandom 2>/dev/null | head -c 4)"
            case "$_D1$_REST" in
                [2-5][0-9][0-9][0-9][0-9]) _P="$_D1$_REST" ;;
            esac
        fi

        # urandom 不可用时退化为确定性但可区分的值
        [ -n "$_P" ] || _P=$((20000 + ($$ * _TRY * 7919) % 40000))

        # 本次运行已分配过
        if [ -f "$_STATE" ] && grep -qx "$_P" "$_STATE" 2>/dev/null; then
            continue
        fi

        # 系统里已有监听
        if command_exists ss; then
            ss -tln 2>/dev/null | grep -qE "[:.]${_P}[[:space:]]" && continue
            ss -uln 2>/dev/null | grep -qE "[:.]${_P}[[:space:]]" && continue
        fi

        mkdir -p "$(dirname "$_STATE")" 2>/dev/null || true
        printf '%s\n' "$_P" >> "$_STATE" 2>/dev/null || true

        printf '%s\n' "$_P"
        return 0
    done

    printf '%s\n' "$_P"
}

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
    # 项目默认目标是 64MB 小内存 Alpine NAT 机，不做机器探测（NAT 机内存
    # 读数不准）。限速压住解压脏页的生成速率，避免触发 OOM
    echo "--limit-rate=2m"
}

# 内核类型：extended（sing-box-extended-lite，支持 XHTTP）
kernel_version() {

    V="$(cat "$BASE/sing-box-version" 2>/dev/null)"

    if [ -z "$V" ] && [ -x "$BIN" ]; then
        V="$("$BIN" version 2>/dev/null | head -n 1 | awk '{print $3}')"
    fi

    printf '%s' "$V"
}

kernel_flavor() {

    F="$(cat "$BASE/kernel-flavor" 2>/dev/null)"

    case "$F" in
        extended)
            printf '%s' "$F"
            return
            ;;
    esac

    # 旧版脚本留下的 lite / official 内核不支持 XHTTP，更新内核后切换
    printf '%s' "extended"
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
    for c in curl tar gzip jq openssl busybox; do
        command_exists "$c" || MISSING="${MISSING:+$MISSING }$c"
    done

    # Alpine 的 httpd 在 busybox-extras 包里；Debian 用 busybox 的 httpd applet
    if ! command_exists httpd && [ ! -x /usr/sbin/httpd ]; then
        if ! command_exists busybox || ! busybox --list 2>/dev/null | grep -qx httpd; then
            MISSING="${MISSING:+$MISSING }busybox-extras"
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
        echo "可手动安装后重跑：apt-get install -y $MISSING"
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

# 所有协议都依赖 extended-lite 内核（官方内核不支持 XHTTP）
select_kernel_flavor() {

    ui_title "内核准备"
    printf '%b\n' "  将安装: ${C_CYAN}sing-box-extended-lite${C_RESET}"
    printf '%b\n' "  支持: VLESS + XHTTP + REALITY / Snell v6"
    printf '%b\n' "  说明: 官方 sing-box 不支持 XHTTP，因此不提供官方内核选项"
    echo
    SB_KERNEL="extended"
}

install_singbox() {

    echo
    echo "=========================================="
    echo " 下载最新 stable sing-box-extended-lite"
    echo "=========================================="

    API="https://api.github.com/repos/${KERNEL_REPO}/releases/latest"
    JSON="$(curl -fsSL "$API" 2>/dev/null || true)"
    LTAG="$(printf '%s\n' "$JSON" | jq -r '.tag_name // empty' 2>/dev/null)"

    if [ -z "$LTAG" ] || [ "$LTAG" = "null" ]; then
        echo "获取 sing-box-extended-lite 最新版本失败。"
        echo "请检查网络后重试。"
        exit 1
    fi

    VERSION="${LTAG#v}"
    FILE="sing-box-extended-lite-linux-${SB_ARCH}.tar.gz"
    URL="https://github.com/${KERNEL_REPO}/releases/download/${LTAG}/${FILE}"

    echo "内核版本：$VERSION"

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

    printf '%s\n' extended > "$BASE/kernel-flavor"

    echo
    "$BIN" version
}

# ==========================================================
# Generate 100-year self-signed certificate (domain configurable)
# ==========================================================

# 询问证书域名 / IP，回车沿用当前值
ask_cert_domain() {

    echo
    echo "=========================================="
    echo " 证书域名"
    echo "=========================================="
    echo
    echo "支持：普通域名（example.com）、IPv4、IPv6"
    echo "证书由 ssl.641666.xyz 生成：100 年、自签、CN 与 SAN 均为该域名/IP。"
    echo
    printf "证书域名/IP [%s]: " "$CERT_SNI"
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
C = US
ST = Washington
L = Redmond
O = Microsoft
OU = Web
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

# 把当前证书路径/SNI 同步到已有节点
apply_cert_paths() {

    CHANGED=""

    for F in "$INBOUND_DIR"/*.json; do

        [ -f "$F" ] || continue

        # REALITY 节点不使用证书文件
        jq -e '.tls != null and (.tls.reality.enabled != true)' "$F" >/dev/null 2>&1 || continue

        TMPF="$F.cert.tmp"

        if jq --arg crt "$CERT_CRT" \
              --arg key "$CERT_KEY" \
              --arg sni "$CERT_SNI" \
              '.tls.certificate_path = $crt
               | .tls.key_path = $key
               | .tls.server_name = $sni' \
              "$F" > "$TMPF" 2>/dev/null; then
            mv "$TMPF" "$F"
            CHANGED=1
        else
            rm -f "$TMPF"
        fi

    done

    [ -n "$CHANGED" ] || return 0

    echo "[+] 已刷新现有节点的证书路径。"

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

    if [ -z "$NEW_SNI" ]; then
        echo "[!] 无法从证书解析域名（证书无 CN/SAN）或未安装 openssl。"
        printf "请输入证书域名（SNI）: "
        read NEW_SNI
    fi

    [ -n "$NEW_SNI" ] || NEW_SNI="$CERT_DEFAULT_SNI"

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
            if cert_using_external; then
                echo
                echo "当前使用外部证书目录，acme 安装的证书不会生效。"
                echo "如需使用 acme，请先选 3 恢复自签证书。"
                return
            fi

            echo "下载证书申请脚本..."
            CERT_TOOL="/tmp/sb-cert.sh"

            if curl -fsSL --max-time 20 -H "Accept: application/vnd.github.raw" "https://api.github.com/repos/${DEPLOY_REPO}/contents/cert.sh" -o "$CERT_TOOL"; then
                sh "$CERT_TOOL"
                rm -f "$CERT_TOOL"
            else
                echo "下载失败，请检查网络。"
            fi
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

    ui_title "TLS 证书"
    echo "  【证书来源】"
    printf '%b\n' "    ${C_GREEN}[1]${C_RESET} 脚本自签证书（默认，100 年，域名可自定义，客户端跳过验证或固定 PEM）"
    printf '%b\n' "    ${C_GREEN}[2]${C_RESET} 使用已有证书目录（递归查找 fullchain.pem + privkey.pem）"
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

ensure_default_dns() {

    DNS_FILE="$BASE/dns.json"

    if [ -s "$DNS_FILE" ]; then
        # 旧版单 DNS 默认 1.1.1.1 / 8.8.8.8 自动升级为双 DNS；其他自定义配置保留
        if command_exists jq && jq -e '.dns.servers | type == "array" and length == 1 and (.[0].server == "1.1.1.1" or .[0].server == "8.8.8.8")' "$DNS_FILE" >/dev/null 2>&1; then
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

# ==========================================================
# Common TLS
# ==========================================================

write_standard_tls() {

    cat <<EOF
"tls": {
  "enabled": true,
  "server_name": "$CERT_SNI",
  "min_version": "1.2",
  "certificate_path": "$CERT_CRT",
  "key_path": "$CERT_KEY"
}
EOF
}

# ==========================================================
# VLESS + XHTTP + REALITY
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

    SNI="itunes.apple.com"
    PORT="${1:-40443}"
    # 随机路径，避免固定特征；同一节点的客户端必须使用相同路径
    XHTTP_PATH="/$(generate_uuid | tr -d '-' | cut -c1-16)"

    echo
    printf "SNI [itunes.apple.com]: "
    read X

    [ -n "$X" ] && SNI="$X"

    cat > "$FILE" <<EOF
{
  "type": "vless",
  "tag": "$TAG",
  "listen": "::",
  "listen_port": $PORT,
  "users": [
    {
      "name": "user1",
      "uuid": "$UUID"
    }
  ],
  "tls": {
    "enabled": true,
    "server_name": "$SNI",
    "alpn": [
      "h2"
    ],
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
    "host": "$SNI",
    "path": "$XHTTP_PATH",
    "x_padding_bytes": "100-1000",
    "x_padding_obfs_mode": true,
    "x_padding_key": "x_padding",
    "x_padding_header": "X-Cache",
    "x_padding_placement": "header",
    "x_padding_method": "tokenish"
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
        "MODE=auto"

    append_order "$(basename "$FILE")"

    echo "VLESS + XHTTP + REALITY 已添加。"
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
    PORT="${1:-42443}"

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
    PORT="${1:-$(random_port)}"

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
    "stop=8",
    "0=30-30",
    "1=100-400",
    "2=400-500,c,500-1000,c,500-1000,c,500-1000,c,500-1000",
    "3=9-9,500-1000",
    "4=500-1000",
    "5=500-1000",
    "6=500-1000",
    "7=500-1000"
  ],
  "tls": {
    "enabled": true,
    "server_name": "$CERT_SNI",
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
    PORT="${1:-$(random_port)}"

    echo
    printf "上行 Mbps，留空=不限制："
    read UP

    printf "下行 Mbps，留空=不限制："
    read DOWN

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

find_tag_by_number() {

    n=0

    if [ -f "$BASE/order" ]; then

        while IFS= read -r FNAME; do

            [ -n "$FNAME" ] || continue

            FILE="$INBOUND_DIR/$FNAME"

            [ -f "$FILE" ] || continue

            n=$((n+1))

            if [ "$n" = "$1" ]; then
                jq -r '.tag' "$FILE"
                return 0
            fi

        done < "$BASE/order"
    fi

    for FILE in "$INBOUND_DIR"/*.json; do

        [ -f "$FILE" ] || continue

        FNAME="$(basename "$FILE")"

        if [ -f "$BASE/order" ] && grep -qxF "$FNAME" "$BASE/order"; then
            continue
        fi

        n=$((n+1))

        if [ "$n" = "$1" ]; then
            jq -r '.tag' "$FILE"
            return 0
        fi
    done

    return 1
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
                ]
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
                ]
            }' > "$TMP" 2>/dev/null
    fi

    rm -f "$INLIST"

    if [ ! -s "$TMP" ]; then
        echo "配置合并失败。"
        return 1
    fi

    # 回国流量屏蔽（route.json 由 block-cn.sh 维护，存在即合并）
    if [ -f "$BASE/route.json" ]; then

        if jq --slurpfile r "$BASE/route.json" '. + {route: $r[0].route}' "$TMP" > "$TMP.route" 2>/dev/null; then
            mv -f "$TMP.route" "$TMP"
        else
            rm -f "$TMP.route" "$TMP"
            echo "route.json 解析失败。"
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

    if ! "$BIN" check -c "$TMP"; then
        rm -f "$TMP"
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
mixed-port: 7890
allow-lan: false
mode: rule
log-level: info
rule-providers:
  anti-AD:
    type: http
    behavior: domain
    format: yaml
    url: "https://anti-ad.net/clash.yaml"
    path: "./anti-AD.yaml"
    interval: 86400
    proxy: "DIRECT"
proxies:
YAMLEOF

# 故障切换顺序固定为 xhttp → snell → anytls → hysteria2
INBOUND_FILES=""
for _ORDER_TAG in xhttp snell anytls hysteria2; do
    [ -f "$BASE/inbounds/$_ORDER_TAG.json" ] && INBOUND_FILES="$INBOUND_FILES $BASE/inbounds/$_ORDER_TAG.json"
done
for F in "$BASE/inbounds"/*.json; do
    [ -f "$F" ] || continue
    case "$F" in
        "$BASE/inbounds/xhttp.json"|"$BASE/inbounds/snell.json"|"$BASE/inbounds/anytls.json"|"$BASE/inbounds/hysteria2.json") continue ;;
    esac
    INBOUND_FILES="$INBOUND_FILES $F"
done

for F in $INBOUND_FILES; do
    [ -f "$F" ] || continue

    TYPE="$(jq -r '.type' "$F")"
    TAG="$(jq -r '.tag' "$F")"
    PORT="$(jq -r '.listen_port' "$F")"

    case "$TAG" in
        xhttp) NAME="xhttp" ;;
        snell) NAME="snell" ;;
        anytls) NAME="anytls" ;;
        hysteria2) NAME="hysteria2" ;;
        *) NAME="$TAG" ;;
    esac
    REMARK="${COUNTRY}-${NAME}"

    case "$TYPE" in
        vless)
            if [ "$(jq -r '.transport.type // empty' "$F")" = "xhttp" ]; then
                [ -f "$LINK_DIR/$TAG.txt" ] && cat "$LINK_DIR/$TAG.txt" >> "$LINK_TMP"

                UUID="$(jq -r '.users[0].uuid' "$F")"
                SNI="$(jq -r '.tls.server_name' "$F")"
                PBK="$(sed -n 's/^PUBLIC_KEY=//p' "$BASE/info/$TAG" 2>/dev/null)"
                SID="$(jq -r '.tls.reality.short_id[0]' "$F")"
                XHTTP_PATH="$(jq -r '.transport.path // "/xhttp"' "$F")"
                XHTTP_MODE="$(jq -r '.transport.mode // "auto"' "$F")"
                PAD_BYTES="$(jq -r '.transport.x_padding_bytes // "100-1000"' "$F")"
                PAD_OBFS="$(jq -r '.transport.x_padding_obfs_mode // false' "$F")"
                PAD_KEY="$(jq -r '.transport.x_padding_key // "x_padding"' "$F")"
                PAD_HEADER="$(jq -r '.transport.x_padding_header // "X-Padding"' "$F")"
                PAD_PLACEMENT="$(jq -r '.transport.x_padding_placement // "header"' "$F")"
                PAD_METHOD="$(jq -r '.transport.x_padding_method // "repeat-x"' "$F")"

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
    alpn: [h2]
    client-fingerprint: chrome
    reality-opts:
      public-key: "$PBK"
      short-id: "$SID"
    xhttp-opts:
      path: "$XHTTP_PATH"
      host: "$SNI"
      mode: "$XHTTP_MODE"
      x-padding-bytes: "$PAD_BYTES"
      x-padding-obfs-mode: $PAD_OBFS
      x-padding-key: "$PAD_KEY"
      x-padding-header: "$PAD_HEADER"
      x-padding-placement: "$PAD_PLACEMENT"
      x-padding-method: "$PAD_METHOD"
EOF
                printf '      - "%s"\n' "$REMARK" >> "$GROUP_TMP"
            fi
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
EOF
            printf '      - "%s"\n' "$REMARK" >> "$GROUP_TMP"
            ;;

        hysteria2)
            [ -f "$LINK_DIR/$TAG.txt" ] && cat "$LINK_DIR/$TAG.txt" >> "$LINK_TMP"
            PASS="$(jq -r '.users[0].password' "$F")"
            SNI="$(jq -r '.tls.server_name' "$F")"
            OBFS="$(jq -r '.obfs.password // empty' "$F")"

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
            if [ -n "$OBFS" ]; then
                cat >> "$YAML_TMP" <<EOF
    obfs: salamander
    obfs-password: "$OBFS"
EOF
            fi
            printf '      - "%s"\n' "$REMARK" >> "$GROUP_TMP"
            ;;
    esac
done

if [ -s "$LINK_TMP" ]; then
    base64 < "$LINK_TMP" | tr -d '\r\n' > "$ENDPOINT/v2ray"
fi

# 影音社交优先使用 Hysteria2，其余协议沿用原顺序
for _G in hysteria2 xhttp snell anytls; do
    [ -f "$BASE/inbounds/$_G.json" ] || continue
    printf '      - "%s-%s"\n' "$COUNTRY" "$_G" >> "$VIDEO_GROUP_TMP"
done

if [ -s "$GROUP_TMP" ]; then
    cat >> "$YAML_TMP" <<'YAMLEOF'
proxy-groups:
  - name: "🛡️故障切换"
    type: fallback
    url: "http://www.gstatic.com/generate_204"
    interval: 300
    timeout: 5000
    lazy: true
    proxies:
YAMLEOF
    cat "$GROUP_TMP" >> "$YAML_TMP"
    cat >> "$YAML_TMP" <<'YAMLEOF'
  - name: "📺影音社交"
    type: fallback
    url: "http://www.gstatic.com/generate_204"
    interval: 300
    timeout: 5000
    lazy: true
    proxies:
YAMLEOF
    cat "$VIDEO_GROUP_TMP" >> "$YAML_TMP"
    cat >> "$YAML_TMP" <<'YAMLEOF'
  - name: "🚫广告拦截"
    type: select
    proxies:
      - "REJECT"
      - "DIRECT"
rules:
  - "RULE-SET,anti-AD,🚫广告拦截"
  - "DOMAIN-SUFFIX,youtube.com,📺影音社交"
  - "DOMAIN-SUFFIX,youtu.be,📺影音社交"
  - "DOMAIN-SUFFIX,googlevideo.com,📺影音社交"
  - "DOMAIN-SUFFIX,youtubei.googleapis.com,📺影音社交"
  - "DOMAIN-SUFFIX,youtube.googleapis.com,📺影音社交"
  - "DOMAIN-SUFFIX,ytimg.com,📺影音社交"
  - "DOMAIN-SUFFIX,youtube-nocookie.com,📺影音社交"
  - "DOMAIN-SUFFIX,yt3.ggpht.com,📺影音社交"
  - "DOMAIN-SUFFIX,netflix.com,📺影音社交"
  - "DOMAIN-SUFFIX,netflix.net,📺影音社交"
  - "DOMAIN-SUFFIX,nflxvideo.net,📺影音社交"
  - "DOMAIN-SUFFIX,nflximg.net,📺影音社交"
  - "DOMAIN-SUFFIX,nflxext.com,📺影音社交"
  - "DOMAIN-SUFFIX,nflxso.net,📺影音社交"
  - "DOMAIN-SUFFIX,disneyplus.com,📺影音社交"
  - "DOMAIN-SUFFIX,disney-plus.net,📺影音社交"
  - "DOMAIN-SUFFIX,bamgrid.com,📺影音社交"
  - "DOMAIN-SUFFIX,dssott.com,📺影音社交"
  - "DOMAIN-SUFFIX,hbo.com,📺影音社交"
  - "DOMAIN-SUFFIX,hbomax.com,📺影音社交"
  - "DOMAIN-SUFFIX,max.com,📺影音社交"
  - "DOMAIN-SUFFIX,discomax.com,📺影音社交"
  - "DOMAIN-SUFFIX,primevideo.com,📺影音社交"
  - "DOMAIN-SUFFIX,amazonvideo.com,📺影音社交"
  - "DOMAIN-SUFFIX,aiv-cdn.net,📺影音社交"
  - "DOMAIN-SUFFIX,aiv-delivery.net,📺影音社交"
  - "DOMAIN-SUFFIX,hulu.com,📺影音社交"
  - "DOMAIN-SUFFIX,hulustream.com,📺影音社交"
  - "DOMAIN-SUFFIX,tv.apple.com,📺影音社交"
  - "DOMAIN-SUFFIX,music.apple.com,📺影音社交"
  - "DOMAIN-SUFFIX,vimeo.com,📺影音社交"
  - "DOMAIN-SUFFIX,vimeocdn.com,📺影音社交"
  - "DOMAIN-SUFFIX,dailymotion.com,📺影音社交"
  - "DOMAIN-SUFFIX,dmcdn.net,📺影音社交"
  - "DOMAIN-SUFFIX,twitch.tv,📺影音社交"
  - "DOMAIN-SUFFIX,ttvnw.net,📺影音社交"
  - "DOMAIN-SUFFIX,jtvnw.net,📺影音社交"
  - "DOMAIN-SUFFIX,tiktok.com,📺影音社交"
  - "DOMAIN-SUFFIX,tiktokv.com,📺影音社交"
  - "DOMAIN-SUFFIX,tiktokcdn.com,📺影音社交"
  - "DOMAIN-SUFFIX,tiktokcdn-us.com,📺影音社交"
  - "DOMAIN-SUFFIX,byteoversea.com,📺影音社交"
  - "DOMAIN-SUFFIX,ibytedtos.com,📺影音社交"
  - "DOMAIN-SUFFIX,muscdn.com,📺影音社交"
  - "DOMAIN-SUFFIX,spotify.com,📺影音社交"
  - "DOMAIN-SUFFIX,scdn.co,📺影音社交"
  - "DOMAIN-SUFFIX,spotifycdn.com,📺影音社交"
  - "DOMAIN-SUFFIX,soundcloud.com,📺影音社交"
  - "DOMAIN-SUFFIX,sndcdn.com,📺影音社交"
  - "DOMAIN-SUFFIX,tidal.com,📺影音社交"
  - "DOMAIN-SUFFIX,deezer.com,📺影音社交"
  - "DOMAIN-SUFFIX,pandora.com,📺影音社交"
  - "DOMAIN-SUFFIX,crunchyroll.com,📺影音社交"
  - "DOMAIN-SUFFIX,vrv.co,📺影音社交"
  - "DOMAIN-SUFFIX,paramountplus.com,📺影音社交"
  - "DOMAIN-SUFFIX,cbsivideo.com,📺影音社交"
  - "DOMAIN-SUFFIX,peacocktv.com,📺影音社交"
  - "DOMAIN-SUFFIX,instagram.com,📺影音社交"
  - "DOMAIN-SUFFIX,cdninstagram.com,📺影音社交"
  - "DOMAIN-SUFFIX,ig.me,📺影音社交"
  - "DOMAIN-SUFFIX,facebook.com,📺影音社交"
  - "DOMAIN-SUFFIX,fbcdn.net,📺影音社交"
  - "DOMAIN-SUFFIX,fb.me,📺影音社交"
  - "DOMAIN-SUFFIX,fbsbx.com,📺影音社交"
  - "DOMAIN-SUFFIX,messenger.com,📺影音社交"
  - "DOMAIN-SUFFIX,x.com,📺影音社交"
  - "DOMAIN-SUFFIX,twitter.com,📺影音社交"
  - "DOMAIN-SUFFIX,twimg.com,📺影音社交"
  - "DOMAIN-SUFFIX,t.co,📺影音社交"
  - "DOMAIN-SUFFIX,threads.net,📺影音社交"
  - "DOMAIN-SUFFIX,threads.com,📺影音社交"
  - "DOMAIN-SUFFIX,reddit.com,📺影音社交"
  - "DOMAIN-SUFFIX,redd.it,📺影音社交"
  - "DOMAIN-SUFFIX,redditmedia.com,📺影音社交"
  - "DOMAIN-SUFFIX,redditstatic.com,📺影音社交"
  - "DOMAIN-SUFFIX,pinterest.com,📺影音社交"
  - "DOMAIN-SUFFIX,pinimg.com,📺影音社交"
  - "DOMAIN-SUFFIX,snapchat.com,📺影音社交"
  - "DOMAIN-SUFFIX,sc-cdn.net,📺影音社交"
  - "DOMAIN-SUFFIX,linkedin.com,📺影音社交"
  - "DOMAIN-SUFFIX,licdn.com,📺影音社交"
  - "DOMAIN-SUFFIX,tumblr.com,📺影音社交"
  - "DOMAIN-SUFFIX,vk.com,📺影音社交"
  - "DOMAIN-SUFFIX,userapi.com,📺影音社交"
  - "DOMAIN-SUFFIX,vk-cdn.net,📺影音社交"
  - "DOMAIN-SUFFIX,telegram.org,📺影音社交"
  - "DOMAIN-SUFFIX,telegram.me,📺影音社交"
  - "DOMAIN-SUFFIX,t.me,📺影音社交"
  - "DOMAIN-SUFFIX,tdesktop.com,📺影音社交"
  - "DOMAIN-SUFFIX,telegram-cdn.org,📺影音社交"
  - "DOMAIN-SUFFIX,whatsapp.com,📺影音社交"
  - "DOMAIN-SUFFIX,whatsapp.net,📺影音社交"
  - "DOMAIN-SUFFIX,wa.me,📺影音社交"
  - "DOMAIN-SUFFIX,discord.com,📺影音社交"
  - "DOMAIN-SUFFIX,discord.gg,📺影音社交"
  - "DOMAIN-SUFFIX,discordapp.com,📺影音社交"
  - "DOMAIN-SUFFIX,discordcdn.com,📺影音社交"
  - "DOMAIN-SUFFIX,discord.media,📺影音社交"
  - "DOMAIN-SUFFIX,signal.org,📺影音社交"
  - "DOMAIN-SUFFIX,whispersystems.org,📺影音社交"
  - "DOMAIN-SUFFIX,line.me,📺影音社交"
  - "DOMAIN-SUFFIX,line-apps.com,📺影音社交"
  - "DOMAIN-SUFFIX,line-scdn.net,📺影音社交"
  - "DOMAIN-SUFFIX,viber.com,📺影音社交"
  - "DOMAIN-SUFFIX,skype.com,📺影音社交"
  - "DOMAIN-SUFFIX,zoom.us,📺影音社交"
  - "DOMAIN-SUFFIX,zoom.com,📺影音社交"
  - "DOMAIN-SUFFIX,meet.google.com,📺影音社交"
  - "DOMAIN-SUFFIX,bsky.app,📺影音社交"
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
    if [ "$OS_ID" = "alpine" ]; then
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

stop_subscription_server() {
    if [ "$OS_ID" = "alpine" ]; then
        W="$(cat "$SUB_LOCK" 2>/dev/null)"
        [ -n "$W" ] && kill -9 "$W" 2>/dev/null || true
        P="$(cat "$SUB_PID_FILE" 2>/dev/null)"
        [ -n "$P" ] && kill -9 "$P" 2>/dev/null || true
        rm -f "$SUB_LOCK" "$SUB_PID_FILE"
    else
        systemctl stop sing-box-sub >/dev/null 2>&1 || true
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
}

# ==========================================================
# Service
# ==========================================================

install_service() {

    install_subscription_support

    if [ "$OS_ID" = "alpine" ]; then

        # Alpine 64MB 内存下 OpenRC 容易出问题，改用 crontab 开机自启（参考部署指南 2.5）
        rm -f /etc/init.d/sing-box

        CRON_LINE="@reboot GOMEMLIMIT=24MiB $BIN run -c $CONFIG > /dev/null 2>&1 &"
        WATCHDOG="* * * * * pgrep -f ^$BIN >/dev/null 2>&1 || { GOMEMLIMIT=24MiB $BIN run -c $CONFIG > /dev/null 2>&1 & sleep 2; echo 800 > /proc/\$(pgrep -f ^$BIN | head -1)/oom_score_adj 2>/dev/null; }"
        SUB_CRON="@reboot $SUB_SCRIPT > /dev/null 2>&1 &"
        SUB_WATCHDOG="* * * * * pgrep -f $SUB_SCRIPT >/dev/null 2>&1 || { $SUB_SCRIPT > /dev/null 2>&1 & }"

        (
            crontab -l 2>/dev/null | grep -v 'GOMEMLIMIT' | grep -v 'pgrep' | grep -v 'serve-subscription' || true
            printf '%s\n' "$CRON_LINE" "$WATCHDOG" "$SUB_CRON" "$SUB_WATCHDOG"
        ) | crontab -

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

        echo "[+] 已配置 crontab 开机自启："
        crontab -l 2>/dev/null | grep '@reboot.*sing-box run' || true

    else

        cat > /etc/systemd/system/sing-box.service <<'EOF'
[Unit]
Description=sing-box proxy service
After=network.target

[Service]
Type=simple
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
    fi
}

start_service() {

    if [ "$OS_ID" = "alpine" ]; then
        kill $(pgrep -f ^$BIN) 2>/dev/null 2>/dev/null || true
        sleep 1
        GOMEMLIMIT=24MiB nohup "$BIN" run -c "$CONFIG" > /dev/null 2>&1 &
        start_subscription_server
        sleep 1
    else
        systemctl restart sing-box
        systemctl restart sing-box-sub >/dev/null 2>&1 || true
    fi
}

stop_service() {

    if [ "$OS_ID" = "alpine" ]; then
        kill $(pgrep -f ^$BIN) 2>/dev/null 2>/dev/null || true
        stop_subscription_server
    else
        systemctl stop sing-box
        systemctl stop sing-box-sub >/dev/null 2>&1 || true
    fi
}

service_status() {

    if [ "$OS_ID" = "alpine" ]; then
        if pgrep -f ^$BIN >/dev/null 2>&1; then
            echo "sing-box 运行中："
            ps w 2>/dev/null | grep '[s]ing-box'
        else
            echo "sing-box 未运行。"
        fi
        W="$(cat "$SUB_LOCK" 2>/dev/null)"
        if [ -n "$W" ] && kill -0 "$W" 2>/dev/null; then
            echo "订阅服务运行中（端口 $(cat "$SUB_PORT_FILE" 2>/dev/null || echo ?)）"
        else
            echo "订阅服务未运行。"
        fi
    else
        systemctl status sing-box --no-pager
        systemctl status sing-box-sub --no-pager 2>/dev/null || true
    fi
}

# ==========================================================
# Show configs
# ==========================================================

list_configs() {

    echo
    echo "=========================================="
    echo " 当前配置"
    echo "=========================================="

    found=0
    n=0

    if [ -f "$BASE/order" ]; then

        while IFS= read -r FNAME; do

            [ -n "$FNAME" ] || continue

            FILE="$INBOUND_DIR/$FNAME"

            [ -f "$FILE" ] || continue

            found=1
            n=$((n+1))

            TAG="$(jq -r '.tag' "$FILE")"
            TYPE="$(jq -r '.type' "$FILE")"
            PORT="$(jq -r '.listen_port' "$FILE")"

            printf "%d.%s | %s | port=%s\n" \
                "$n" "$TAG" "$TYPE" "$PORT"

        done < "$BASE/order"
    fi

    for FILE in "$INBOUND_DIR"/*.json; do

        [ -f "$FILE" ] || continue

        FNAME="$(basename "$FILE")"

        if [ -f "$BASE/order" ] && grep -qxF "$FNAME" "$BASE/order"; then
            continue
        fi

        found=1
        n=$((n+1))

        TAG="$(jq -r '.tag' "$FILE")"
        TYPE="$(jq -r '.type' "$FILE")"
        PORT="$(jq -r '.listen_port' "$FILE")"

        printf "%d.%s | %s | port=%s\n" \
            "$n" "$TAG" "$TYPE" "$PORT"
    done

    [ "$found" = "1" ] || echo "暂无配置。"
}

# ==========================================================
# Run multi selection (e.g. 1,3 / 1，3)
# ==========================================================

run_selection() {

    SELECTION="$1"

    RAW="$(printf '%s' "$SELECTION" | sed 's/，/,/g' | tr ',' ' ')"
    WANT_ALL=0
    for ITEM in $RAW; do
        [ "$ITEM" = "5" ] && WANT_ALL=1
    done
    [ "$WANT_ALL" = "1" ] && RAW="1 2 3 4"

    ITEMS=""
    for ITEM in $RAW; do
        [ -n "$ITEM" ] || continue

        case "$ITEM" in
            1) F="$INBOUND_DIR/xhttp.json"; N="XHTTP" ;;
            2) F="$INBOUND_DIR/snell.json"; N="Snell v6" ;;
            3) F="$INBOUND_DIR/anytls.json"; N="AnyTLS" ;;
            4) F="$INBOUND_DIR/hysteria2.json"; N="Hysteria2" ;;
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
        read BASE_PORT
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
            1) add_xhttp "$P" ;;
            2) add_snell "$P" ;;
            3) add_anytls "$P" ;;
            4) add_hysteria2 "$P" ;;
        esac
        P=$((P + 1))
    done

    echo "本次节点端口：$BASE_PORT-$((BASE_PORT + COUNT - 1))，订阅端口：$SUB_PORT"
}

# ==========================================================
# Add configuration
# ==========================================================

add_config_menu() {

    ui_title "添加配置"

    NODE_COUNT=0
    for _F in "$INBOUND_DIR"/*.json; do
        [ -f "$_F" ] && NODE_COUNT=$((NODE_COUNT + 1))
    done

    printf '%b\n' "  内核: ${C_CYAN}sing-box-extended-lite${C_RESET}  |  当前节点: ${NODE_COUNT}"
    printf '%b\n' "  协议: ${C_CYAN}XHTTP / Snell v6 / AnyTLS / Hysteria2${C_RESET}"
    echo

    _NEED=0
    for _T in xhttp snell anytls hysteria2; do
        [ -f "$INBOUND_DIR/$_T.json" ] || _NEED=1
    done
    if [ "$_NEED" = "0" ]; then
        echo "  四个协议均已存在，无需添加。"
        return 0
    fi

    echo "  将添加全部四个协议（已存在的自动跳过）。"
    echo

    run_selection 5 || return 1

    if rebuild_config; then
        start_service
    else
        echo "配置未生效，服务保持原状。"
    fi
}

# ==========================================================
# Delete configuration
# ==========================================================

delete_config() {

    list_configs

    echo
    printf "输入编号或 Tag："
    read INPUT

    [ -n "$INPUT" ] || return

    case "$INPUT" in
        ''|*[!0-9]*) TAG="$INPUT" ;;
        *) TAG="$(find_tag_by_number "$INPUT")" ;;
    esac

    [ -n "$TAG" ] || {
        echo "没有找到该配置。"
        return
    }

    for FILE in "$INBOUND_DIR"/*.json; do

        [ -f "$FILE" ] || continue

        CURRENT="$(jq -r '.tag' "$FILE")"

        if [ "$CURRENT" = "$TAG" ]; then

            rm -f "$FILE"
            rm -f "$BASE/info/$TAG"

            if [ -f "$BASE/order" ]; then
                sed -i "\|^$(basename "$FILE")$|d" "$BASE/order"
            fi

            echo "已删除：$TAG"

            rebuild_config
            start_service

            return
        fi
    done

    echo "没有找到该配置。"
}

# ==========================================================
# View configuration
# ==========================================================


# ==========================================================
# Edit configuration
# ==========================================================

edit_config() {

    list_configs

    echo
    printf "输入编号或 Tag："
    read INPUT

    [ -n "$INPUT" ] || return

    case "$INPUT" in
        ''|*[!0-9]*) TAG="$INPUT" ;;
        *) TAG="$(find_tag_by_number "$INPUT")" ;;
    esac

    [ -n "$TAG" ] || {
        echo "没有找到。"
        return
    }

    FOUND=""

    for FILE in "$INBOUND_DIR"/*.json; do

        [ -f "$FILE" ] || continue

        if [ "$(jq -r '.tag' "$FILE")" = "$TAG" ]; then
            FOUND=1
            break
        fi
    done

    if [ -z "$FOUND" ]; then
        echo "没有找到。"
        return
    fi

    if [ -x /usr/local/bin/sing-box-edit-config ]; then
        /usr/local/bin/sing-box-edit-config "$TAG"
    else
        echo "交互编辑器未安装，请重新运行安装脚本，或使用 vi 直接编辑。"
        for FILE in "$INBOUND_DIR"/*.json; do
            [ -f "$FILE" ] || continue
            if [ "$(jq -r '.tag' "$FILE")" = "$TAG" ]; then
                vi "$FILE"
                break
            fi
        done
    fi

    rebuild_config
    start_service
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

host_for_url() {
    case "$1" in
        *:*) printf '[%s]' "$1" ;;
        *) printf '%s' "$1" ;;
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

detect_public_ip_auto() {
    if command -v ip >/dev/null 2>&1 && ip -4 addr show scope global 2>/dev/null | grep -q 'inet '; then
        _A="$(detect_public_ipv4 || true)"
        [ -n "$_A" ] && {
            printf '%s' "$_A"
            return 0
        }
    fi
    if command -v ip >/dev/null 2>&1 && ip -6 addr show scope global 2>/dev/null | grep -q 'inet6'; then
        _A="$(detect_public_ipv6 || true)"
        [ -n "$_A" ] && {
            printf '%s' "$_A"
            return 0
        }
    fi
    _A="$(detect_public_ipv4 || true)"
    [ -n "$_A" ] && {
        printf '%s' "$_A"
        return 0
    }
    detect_public_ipv6 || true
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
    if [ -n "$_V4" ] && [ -n "$_V6" ]; then
        ui_title "V4/V6订阅切换"
        printf '%b\n' "  检测到 IPv4: ${C_CYAN}${_V4}${C_RESET}"
        printf '%b\n' "  检测到 IPv6: ${C_CYAN}${_V6}${C_RESET}"
        echo
        printf '%b\n' "    ${C_GREEN}[1]${C_RESET} 使用 IPv4"
        printf '%b\n' "    ${C_GREEN}[2]${C_RESET} 使用 IPv6"
        echo
        printf "  请输入选项 [1]："
        read _C
        case "$_C" in
            2) _PICK="$_V6" ;;
            *) _PICK="$_V4" ;;
        esac
    elif [ -n "$_V4" ]; then
        _PICK="$_V4"
    elif [ -n "$_V6" ]; then
        _PICK="$_V6"
    fi

    if [ -z "$_PICK" ]; then
        printf "  未检测到公网地址，请输入客户端 IP（直接回车跳过）："
        read _PICK
    fi

    _PICK="$(printf '%s' "$_PICK" | tr -d ' \r\n')"
    if [ -n "$_PICK" ] && ! is_ipv4_address "$_PICK" && ! is_ipv6_address "$_PICK"; then
        echo "  地址格式无效，已留空，可稍后在管理面板 [11] V4/V6订阅切换 设置。"
        _PICK=""
    fi

    if [ -n "$_PICK" ]; then
        printf '%s\n' "$_PICK" > "$SERVER_IP_FILE"
        chmod 644 "$SERVER_IP_FILE" 2>/dev/null || true
        printf '%b\n' "  客户端地址: ${C_CYAN}${_PICK}${C_RESET}"
    fi
}

get_ip() {

    IP=""
    if [ -s "$SERVER_IP_FILE" ]; then
        IP="$(sed -n '1p' "$SERVER_IP_FILE" 2>/dev/null | tr -d ' \r\n')"
    fi

    if [ -z "$IP" ]; then
        IP="$(detect_public_ip_auto || true)"
        [ -n "$IP" ] || IP="$(hostname -I 2>/dev/null | awk '{print $1}')"
        [ -n "$IP" ] || IP="YOUR_SERVER_IP"
        if [ "$IP" != "YOUR_SERVER_IP" ]; then
            printf '%s\n' "$IP" > "$SERVER_IP_FILE"
            chmod 644 "$SERVER_IP_FILE" 2>/dev/null || true
        fi
    fi

    HOST="$(host_for_url "$IP")"
}

generate_links() {

    mkdir -p "$LINK_DIR"

    get_ip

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

    for FILE in "$INBOUND_DIR"/*.json; do

        [ -f "$FILE" ] || continue

        TYPE="$(jq -r '.type' "$FILE")"
        TAG="$(jq -r '.tag' "$FILE")"
        PORT="$(jq -r '.listen_port' "$FILE")"

        case "$TAG" in
            xhttp) NAME="xhttp" ;;
            snell) NAME="snell" ;;
            anytls) NAME="anytls" ;;
            hysteria2) NAME="hysteria2" ;;
            *) NAME="$TAG" ;;
        esac

        REMARK="${COUNTRY}-${NAME}"

        case "$TYPE" in

        vless)

            UUID="$(jq -r '.users[0].uuid' "$FILE")"
            SNI="$(jq -r '.tls.server_name' "$FILE")"
            XHTTP_PATH="$(jq -r '.transport.path' "$FILE")"
            XHTTP_MODE="$(jq -r '.transport.mode // "auto"' "$FILE")"

            if jq -e '.tls.reality.enabled == true' "$FILE" >/dev/null 2>&1; then

                SID="$(jq -r '.tls.reality.short_id[0]' "$FILE")"

                INFOFILE="$BASE/info/$TAG"

                if [ -f "$INFOFILE" ]; then
                    PBK="$(sed -n 's/^PUBLIC_KEY=//p' "$INFOFILE")"
                else
                    PBK=""
                fi

                if [ "$TYPE" = "vless" ] && [ "$(jq -r '.transport.type // empty' "$FILE")" = "xhttp" ]; then

                    PATH_ENC="$(printf '%s' "$XHTTP_PATH" | sed 's|/|%2F|g; s|?|%3F|g; s|&|%26|g; s|=|%3D|g')"

                    # XHTTP 额外混淆参数通过 v2rayN 的 extra（base64url JSON）传递
                    EXTRA_JSON="$(jq -cn \
                        --arg mode "$XHTTP_MODE" \
                        '{
                          mode: $mode,
                          x_padding_bytes: "100-1000",
                          x_padding_obfs_mode: true,
                          x_padding_key: "x_padding",
                          x_padding_header: "X-Cache",
                          x_padding_placement: "header",
                          x_padding_method: "tokenish"
                        }')"
                    EXTRA_ENC="$(cert_b64url "$EXTRA_JSON")"

                    LINK="vless://${UUID}@${HOST}:${PORT}?encryption=none&security=reality&sni=${SNI}&fp=chrome&pbk=${PBK}&sid=${SID}&type=xhttp&host=${SNI}&path=${PATH_ENC}&mode=${XHTTP_MODE}&x_padding_bytes=100-1000&alpn=h2&extra=${EXTRA_ENC}#${REMARK}"

                else

                    LINK="vless://${UUID}@${HOST}:${PORT}?encryption=none&security=reality&sni=${SNI}&fp=chrome&pbk=${PBK}&sid=${SID}&type=tcp&headerType=none#${REMARK}"
                fi

                echo "$LINK" > "$LINK_DIR/$TAG.txt"
            fi
            ;;

        snell)

            PSK="$(jq -r '.psk' "$FILE")"
            SNELL_MODE="$(jq -r '.mode // "default"' "$FILE")"

            cat > "$LINK_DIR/$TAG.txt" <<EOF
# Snell v6 没有通用 URI，请使用下面任一客户端配置
# sing-box 出站 JSON：
{
  "type": "snell",
  "tag": "snell-out",
  "server": "$IP",
  "server_port": $PORT,
  "version": 6,
  "psk": "$PSK",
  "mode": "$SNELL_MODE"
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
EOF
            ;;

        anytls)

            PASSWORD="$(jq -r '.users[0].password' "$FILE")"

            PASSWORD_ENC="$(printf '%s' "$PASSWORD" | sed 's/+/%2B/g; s|/|%2F|g; s/=/%3D/g')"

            SNI="$(jq -r '.tls.server_name // empty' "$FILE")"
            [ -n "$SNI" ] || SNI="$CERT_SNI"

            echo "anytls://${PASSWORD_ENC}@${HOST}:${PORT}?${TLS_INSECURE}security=tls&sni=${SNI}&fp=chrome&type=tcp&headerType=none#${REMARK}" \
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

            echo "hysteria2://${PASSWORD_ENC}@${HOST}:${PORT}/?sni=${SNI}${TLS_INSECURE_TAIL}${OBFS_QUERY}#${REMARK}" \
                > "$LINK_DIR/$TAG.txt"
            ;;

        esac
    done

    if [ -x "$BASE/generate-subscription.sh" ]; then
        SERVER_IP="$IP" "$BASE/generate-subscription.sh" >/dev/null 2>&1 || true
    fi
}

show_links() {

    generate_links

    echo
    echo "=========================================="
    echo " 分享信息"
    echo "=========================================="

    for FILE in "$LINK_DIR"/*.txt; do

        [ -f "$FILE" ] || continue

        echo
        echo "----- $(basename "$FILE") -----"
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
# Update
# ==========================================================

update_singbox() {

    echo
    echo "更新 sing-box..."

    stop_service || true

    install_singbox

    rebuild_config

    start_service

    echo
    echo "更新完成。"
}

# ==========================================================
# Uninstall
# ==========================================================

uninstall_all() {

    echo
    echo "=========================================="
    echo " 卸载"
    echo "=========================================="

    ask_yes_no "确认卸载？" || {
        echo "取消。"
        return
    }

    stop_service || true

    if [ "$OS_ID" = "alpine" ]; then
        rm -f /etc/init.d/sing-box
        crontab -l 2>/dev/null | grep -v 'GOMEMLIMIT' | grep -v 'pgrep' | grep -v 'serve-subscription' | crontab - 2>/dev/null || true
    else
        systemctl disable sing-box sing-box-sub >/dev/null 2>&1 || true
        rm -f /etc/systemd/system/sing-box.service
        rm -f /etc/systemd/system/sing-box-sub.service
        systemctl daemon-reload
    fi

    rm -f "$BIN"
    rm -rf "$BASE"
    rm -f /usr/local/bin/lsb
    rm -f /usr/local/bin/singbox
    rm -f /usr/local/bin/sb
    rm -f /usr/local/bin/sb.sh
    rm -f /usr/local/bin/install-singbox.sh
    rm -f /usr/local/bin/sing-box-manager
    rm -f /usr/local/bin/sing-box-edit-config

    echo
    echo "sing-box 已卸载。"
    exit 0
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

    echo "已开启（重启服务后生效）。"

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
            echo "已关闭（重启服务后生效）。"
            ;;
        3)
            block_cn_download || { echo "规则集下载失败。"; return 1; }
            echo "规则集已更新（重启服务后生效）。"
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
# Install management command
# ==========================================================

install_manager() {

    # 清理旧命令入口，只保留 sb
    rm -f /usr/local/bin/lsb
    rm -f /usr/local/bin/singbox
    rm -f /usr/local/bin/install-singbox.sh

    cat > /usr/local/bin/sb <<'EOF'
#!/bin/sh

exec /usr/local/bin/sing-box-manager
EOF

    chmod 755 /usr/local/bin/sb

    cat > /usr/local/bin/sing-box-edit-config <<'EOF'
#!/bin/sh

BASE="/etc/sing-box"
INBOUND_DIR="$BASE/inbounds"

TAG="$1"

[ -n "$TAG" ] || exit 1

FILE=""

for F in "$INBOUND_DIR"/*.json; do

    [ -f "$F" ] || continue

    if [ "$(jq -r '.tag' "$F")" = "$TAG" ]; then
        FILE="$F"
        break
    fi
done

[ -n "$FILE" ] || {
    echo "没有找到该配置。"
    exit 1
}

set_info() {

    KEY="${2%%=*}"
    INFOFILE="$BASE/info/$1"

    mkdir -p "$BASE/info"

    if [ -f "$INFOFILE" ] && grep -q "^$KEY=" "$INFOFILE"; then
        sed -i "s|^$KEY=.*|$2|" "$INFOFILE"
    else
        printf '%s\n' "$2" >> "$INFOFILE"
    fi
}

read_required() {

    REQ=""

    while :; do
        printf "%s" "$1"
        read REQ
        [ -n "$REQ" ] && return 0
        echo "输入不能为空，请重新输入。"
    done
}

read_port() {

    REQ=""

    while :; do
        printf "%s" "$1"
        read REQ
        case "$REQ" in
            ''|*[!0-9]*) echo "端口必须是数字，请重新输入。" ;;
            *) return 0 ;;
        esac
    done
}

read_shortid() {

    REQ=""

    while :; do
        printf "%s" "$1"
        read REQ
        case "$REQ" in
            ''|*[!0-9a-fA-F]*) echo "ShortID 必须是十六进制字符，请重新输入。" ;;
            *) return 0 ;;
        esac
    done
}

TYPE="$(jq -r '.type' "$FILE")"

while :; do

    echo
    echo "=========================================="
    echo " 修改配置：$TAG（$TYPE）"
    echo "=========================================="

    PORT="$(jq -r '.listen_port' "$FILE")"
    UUID="$(jq -r '.users[0].uuid // empty' "$FILE")"
    PASS="$(jq -r '.users[0].password // .password // empty' "$FILE")"
    PSK="$(jq -r '.psk // empty' "$FILE")"
    SNI="$(jq -r '.tls.server_name // empty' "$FILE")"
    PRIV="$(jq -r '.tls.reality.private_key // empty' "$FILE")"
    SID="$(jq -r '.tls.reality.short_id | if type == "array" then .[0] else . end' "$FILE")"

    echo
    echo "  端口      : $PORT"
    [ -n "$UUID" ] && echo "  UUID      : $UUID"
    [ -n "$PASS" ] && echo "  密码      : $PASS"
    [ -n "$PSK" ] && echo "  PSK       : $PSK"
    [ -n "$SNI" ] && echo "  SNI       : $SNI"
    [ -n "$PRIV" ] && echo "  PrivateKey: $PRIV"
    [ -n "$SID" ] && echo "  ShortID   : $SID"

    echo
    echo "可修改字段："
    echo "1. 端口"

    if [ "$TYPE" = "vless" ]; then
        echo "2. UUID"
    fi

    case "$TYPE" in
        anytls|hysteria2)
            echo "3. 密码"
            ;;
        snell)
            echo "3. PSK"
            ;;
    esac

    case "$TYPE" in
        vless|anytls|hysteria2)
            echo "4. SNI"
            ;;
    esac

    if [ "$TYPE" = "vless" ]; then
        echo "5. REALITY 私钥 + 公钥"
        echo "6. ShortID"
    fi

    echo "0. 完成并应用"
    echo
    printf "请选择 [0]: "
    read CH

    case "$CH" in

        1)
            read_port "新端口 [$PORT]: "
            NEW="$REQ"
            jq --arg v "$NEW" '.listen_port = ($v | tonumber)' "$FILE" > "$FILE.tmp" 2>/dev/null || continue
            mv "$FILE.tmp" "$FILE"
            set_info "$TAG" "PORT=$NEW"
            ;;

        2)
            if [ "$TYPE" = "vless" ]; then
                read_required "新 UUID [$UUID]: "
                NEW="$REQ"
                jq --arg v "$NEW" '.users[0].uuid = $v' "$FILE" > "$FILE.tmp" 2>/dev/null || continue
                mv "$FILE.tmp" "$FILE"
                set_info "$TAG" "UUID=$NEW"
            fi
            ;;

        3)
            case "$TYPE" in
                anytls|hysteria2)
                    read_required "新密码 [$PASS]: "
                    NEW="$REQ"
                    jq --arg v "$NEW" '.users[0].password = $v' "$FILE" > "$FILE.tmp" 2>/dev/null || continue
                    mv "$FILE.tmp" "$FILE"
                    set_info "$TAG" "PASSWORD=$NEW"
                    ;;
                snell)
                    read_required "新 PSK [$PSK]: "
                    NEW="$REQ"
                    jq --arg v "$NEW" '.psk = $v' "$FILE" > "$FILE.tmp" 2>/dev/null || continue
                    mv "$FILE.tmp" "$FILE"
                    set_info "$TAG" "PSK=$NEW"
                    ;;
            esac
            ;;

        4)
            case "$TYPE" in
                vless|anytls|hysteria2)
                    read_required "新 SNI [$SNI]: "
                    NEW="$REQ"
                    jq --arg v "$NEW" '
                        .tls.server_name = $v |
                        if .tls.reality then .tls.reality.handshake.server = $v else . end
                    ' "$FILE" > "$FILE.tmp" 2>/dev/null || continue
                    mv "$FILE.tmp" "$FILE"
                    set_info "$TAG" "SNI=$NEW"
                    ;;
            esac
            ;;

        5)
            if [ "$TYPE" = "vless" ]; then
                echo
                echo "提示：先用 sing-box generate reality-keypair 生成新密钥对，"
                echo "然后分别输入私钥和公钥。"
                echo
                read_required "新 PrivateKey："
                NEWPK="$REQ"
                read_required "对应的 PublicKey："
                NEWPBK="$REQ"
                jq --arg v "$NEWPK" '.tls.reality.private_key = $v' "$FILE" > "$FILE.tmp" 2>/dev/null || continue
                mv "$FILE.tmp" "$FILE"
                set_info "$TAG" "PUBLIC_KEY=$NEWPBK"
            fi
            ;;

        6)
            if [ "$TYPE" = "vless" ]; then
                read_shortid "新 ShortID [$SID]: "
                NEW="$REQ"
                jq --arg v "$NEW" '.tls.reality.short_id = [$v]' "$FILE" > "$FILE.tmp" 2>/dev/null || continue
                mv "$FILE.tmp" "$FILE"
                set_info "$TAG" "SHORT_ID=$NEW"
            fi
            ;;

        0|"")
            break
            ;;

        *)
            echo "无效选项。"
            ;;
    esac
done

echo
echo "配置已更新：$TAG"
exit 0
EOF

    chmod 755 /usr/local/bin/sing-box-edit-config

    cat > /usr/local/bin/sing-box-manager <<'EOF'
#!/bin/sh

BASE="/etc/sing-box"
BIN="/usr/local/bin/sing-box"
DEPLOY_REPO="__DEPLOY_REPO__"
PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:$PATH"
export PATH

if [ -t 1 ]; then
    C_RESET='\033[0m'
    C_CYAN='\033[36m'
    C_GREEN='\033[32m'
    C_YELLOW='\033[33m'
    C_RED='\033[31m'
else
    C_RESET=""
    C_CYAN=""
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

# 证书来源（与主脚本共用 cert-source.conf / cert-name）
CERT_DIR="$BASE/cert"
CERT_DEFAULT_SNI="www.bing.com"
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

# 限制 Go 堆内存，避免小内存机器上 sing-box 启动/运行时触发 OOM
export GOMEMLIMIT=24MiB

# 随机端口：同一秒内多次调用必须不同。
# 旧的 awk 'BEGIN{srand()}' 以秒为种子，同一秒内多次调用返回同一个端口，
# 一次安装四个协议时多个节点会撞在同一端口，服务起不来。
# 这里改用 /dev/urandom，并把已分配端口记到文件（command substitution 是子 shell，
# 变量传不出来），再额外避开系统里已在监听的端口。
random_port() {

    _STATE="${BASE:-/tmp}/.allocated-ports"
    _TRY=0

    while [ "$_TRY" -lt 40 ]; do

        _TRY=$((_TRY + 1))

        _P=""

        if [ -r /dev/urandom ]; then
            _D1="$(tr -dc '2345' < /dev/urandom 2>/dev/null | head -c 1)"
            _REST="$(tr -dc '0-9' < /dev/urandom 2>/dev/null | head -c 4)"
            case "$_D1$_REST" in
                [2-5][0-9][0-9][0-9][0-9]) _P="$_D1$_REST" ;;
            esac
        fi

        # urandom 不可用时退化为确定性但可区分的值
        [ -n "$_P" ] || _P=$((20000 + ($$ * _TRY * 7919) % 40000))

        # 本次运行已分配过
        if [ -f "$_STATE" ] && grep -qx "$_P" "$_STATE" 2>/dev/null; then
            continue
        fi

        # 系统里已有监听
        if command_exists ss; then
            ss -tln 2>/dev/null | grep -qE "[:.]${_P}[[:space:]]" && continue
            ss -uln 2>/dev/null | grep -qE "[:.]${_P}[[:space:]]" && continue
        fi

        mkdir -p "$(dirname "$_STATE")" 2>/dev/null || true
        printf '%s\n' "$_P" >> "$_STATE" 2>/dev/null || true

        printf '%s\n' "$_P"
        return 0
    done

    printf '%s\n' "$_P"
}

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
    # 项目默认目标是 64MB 小内存 Alpine NAT 机，不做机器探测（NAT 机内存
    # 读数不准）。限速压住解压脏页的生成速率，避免触发 OOM
    echo "--limit-rate=2m"
}

# 内核类型：extended（sing-box-extended-lite，支持 XHTTP）
kernel_version() {

    V="$(cat "$BASE/sing-box-version" 2>/dev/null)"

    if [ -z "$V" ] && [ -x "$BIN" ]; then
        V="$("$BIN" version 2>/dev/null | head -n 1 | awk '{print $3}')"
    fi

    printf '%s' "$V"
}

kernel_flavor() {

    F="$(cat "$BASE/kernel-flavor" 2>/dev/null)"

    case "$F" in
        extended)
            printf '%s' "$F"
            return
            ;;
    esac

    printf '%s' "extended"
}

list_configs() {

    echo
    echo "当前配置："

    found=0
    n=0

    if [ -f "$BASE/order" ]; then

        while IFS= read -r FNAME; do

            [ -n "$FNAME" ] || continue

            FILE="$BASE/inbounds/$FNAME"

            [ -f "$FILE" ] || continue

            found=1
            n=$((n+1))

            jq -r --arg n "$n" '"\($n).\(.tag) | \(.type) | port=\(.listen_port)"' "$FILE"

        done < "$BASE/order"
    fi

    for FILE in "$BASE/inbounds"/*.json; do

        [ -f "$FILE" ] || continue

        FNAME="$(basename "$FILE")"

        if [ -f "$BASE/order" ] && grep -qxF "$FNAME" "$BASE/order"; then
            continue
        fi

        found=1
        n=$((n+1))

        jq -r --arg n "$n" '"\($n).\(.tag) | \(.type) | port=\(.listen_port)"' "$FILE"
    done

    [ "$found" = "1" ] || echo "  暂无"
}

find_tag_by_number() {

    n=0

    if [ -f "$BASE/order" ]; then

        while IFS= read -r FNAME; do

            [ -n "$FNAME" ] || continue

            FILE="$BASE/inbounds/$FNAME"

            [ -f "$FILE" ] || continue

            n=$((n+1))

            if [ "$n" = "$1" ]; then
                jq -r '.tag' "$FILE"
                return 0
            fi

        done < "$BASE/order"
    fi

    for FILE in "$BASE/inbounds"/*.json; do

        [ -f "$FILE" ] || continue

        FNAME="$(basename "$FILE")"

        if [ -f "$BASE/order" ] && grep -qxF "$FNAME" "$BASE/order"; then
            continue
        fi

        n=$((n+1))

        if [ "$n" = "$1" ]; then
            jq -r '.tag' "$FILE"
            return 0
        fi
    done

    return 1
}

service_start() {

    if command -v systemctl >/dev/null 2>&1; then
        systemctl start sing-box
        systemctl start sing-box-sub >/dev/null 2>&1 || true
    else
        GOMEMLIMIT=24MiB nohup /usr/local/bin/sing-box run -c /etc/sing-box/config.json > /dev/null 2>&1 &
        if [ -x "$BASE/serve-subscription.sh" ]; then
            W="$(cat "$BASE/.subscription.lock" 2>/dev/null)"
            [ -n "$W" ] && kill -9 "$W" 2>/dev/null || true
            P="$(cat "$BASE/.subscription-httpd.pid" 2>/dev/null)"
            [ -n "$P" ] && kill -9 "$P" 2>/dev/null || true
            rm -f "$BASE/.subscription.lock" "$BASE/.subscription-httpd.pid"
            sleep 1
            nohup "$BASE/serve-subscription.sh" >/dev/null 2>&1 &
        fi
    fi
}

service_stop() {

    if command -v systemctl >/dev/null 2>&1; then
        systemctl stop sing-box
        systemctl stop sing-box-sub >/dev/null 2>&1 || true
    else
        kill $(pgrep -f ^$BIN) 2>/dev/null 2>/dev/null || true
        W="$(cat "$BASE/.subscription.lock" 2>/dev/null)"
        [ -n "$W" ] && kill -9 "$W" 2>/dev/null || true
        P="$(cat "$BASE/.subscription-httpd.pid" 2>/dev/null)"
        [ -n "$P" ] && kill -9 "$P" 2>/dev/null || true
        rm -f "$BASE/.subscription.lock" "$BASE/.subscription-httpd.pid"
    fi
}

service_restart() {

    if command -v systemctl >/dev/null 2>&1; then
        systemctl restart sing-box
        systemctl restart sing-box-sub >/dev/null 2>&1 || true
    else
        kill $(pgrep -f ^$BIN) 2>/dev/null 2>/dev/null || true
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
}

service_status() {

    if command -v systemctl >/dev/null 2>&1; then
        systemctl status sing-box --no-pager
        systemctl status sing-box-sub --no-pager 2>/dev/null || true
    else
        if pgrep -f ^$BIN >/dev/null 2>&1; then
            echo "sing-box 运行中："
            ps w 2>/dev/null | grep '[s]ing-box'
        else
            echo "sing-box 未运行。"
        fi
        W="$(cat "$BASE/.subscription.lock" 2>/dev/null)"
        if [ -n "$W" ] && kill -0 "$W" 2>/dev/null; then
            echo "订阅服务运行中（端口 $(cat "$BASE/sub-port" 2>/dev/null || echo ?)）"
        else
            echo "订阅服务未运行。"
        fi
    fi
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
                ]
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
                ]
            }' > "$BASE/config.tmp.json"
    fi

    rm -f "$INLIST"

    # 回国流量屏蔽（route.json 由 block-cn.sh 维护，存在即合并）
    if [ -f "$BASE/route.json" ]; then

        if jq --slurpfile r "$BASE/route.json" '. + {route: $r[0].route}' "$BASE/config.tmp.json" > "$BASE/config.tmp.route.json" 2>/dev/null; then
            mv -f "$BASE/config.tmp.route.json" "$BASE/config.tmp.json"
        else
            rm -f "$BASE/config.tmp.route.json" "$BASE/config.tmp.json"
            echo "route.json 解析失败。"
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

    if ! "$BIN" check -c "$BASE/config.tmp.json"; then
        rm -f "$BASE/config.tmp.json"
        echo "配置校验失败，已保留原配置。"
        return 1
    fi

    mv "$BASE/config.tmp.json" "$BASE/config.json"

    if [ -x "$BASE/generate-links.sh" ]; then
        "$BASE/generate-links.sh" >/dev/null 2>&1 || true
    fi
}


delete_config() {

    list_configs

    echo
    printf "输入编号或 Tag："
    read INPUT

    [ -n "$INPUT" ] || return

    case "$INPUT" in
        ''|*[!0-9]*) TAG="$INPUT" ;;
        *) TAG="$(find_tag_by_number "$INPUT")" ;;
    esac

    [ -n "$TAG" ] || {
        echo "不存在。"
        return
    }

    FILE=""

    for F in "$BASE/inbounds"/*.json; do
        [ -f "$F" ] || continue
        if [ "$(jq -r '.tag' "$F")" = "$TAG" ]; then
            FILE="$F"
            break
        fi
    done

    if [ -f "$FILE" ]; then

        rm -f "$FILE"
        rm -f "$BASE/info/$TAG"
        rm -f "$BASE/links/$TAG.txt"

        FNAME="$(basename "$FILE")"

        if [ -f "$BASE/order" ]; then
            sed -i "\|^$FNAME$|d" "$BASE/order"
        fi

        rebuild
        service_restart

        echo "删除成功。"

    else
        echo "不存在。"
    fi
}

edit_config() {

    list_configs

    echo
    printf "输入编号或 Tag："
    read INPUT

    [ -n "$INPUT" ] || return

    case "$INPUT" in
        ''|*[!0-9]*) TAG="$INPUT" ;;
        *) TAG="$(find_tag_by_number "$INPUT")" ;;
    esac

    [ -n "$TAG" ] || {
        echo "没有找到。"
        return
    }

    if [ -x /usr/local/bin/sing-box-edit-config ]; then

        /usr/local/bin/sing-box-edit-config "$TAG" && {
            rebuild
            service_restart
        }

    else

        FILE=""

        for F in "$BASE/inbounds"/*.json; do
            [ -f "$F" ] || continue
            if [ "$(jq -r '.tag' "$F")" = "$TAG" ]; then
                FILE="$F"
                break
            fi
        done

        if [ -n "$FILE" ]; then
            vi "$FILE"
            rebuild
            service_restart
        else
            echo "不存在。"
        fi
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

    _V4=""
    _V6=""
    if command -v ip >/dev/null 2>&1; then
        ip -4 addr show scope global 2>/dev/null | grep -q 'inet ' && _V4="$(client_detect_ipv4 || true)"
        ip -6 addr show scope global 2>/dev/null | grep -q 'inet6' && _V6="$(client_detect_ipv6 || true)"
    else
        _V4="$(client_detect_ipv4 || true)"
        _V6="$(client_detect_ipv6 || true)"
    fi

    ui_title "V4/V6订阅切换"
    printf '%b\n' "  当前地址: ${C_CYAN}${_CUR}${C_RESET}"
    printf '%b\n' "  检测 IPv4: ${C_CYAN}${_V4:-未检测到}${C_RESET}"
    printf '%b\n' "  检测 IPv6: ${C_CYAN}${_V6:-未检测到}${C_RESET}"
    echo
    printf '%b\n' "    ${C_GREEN}[1]${C_RESET} 使用 IPv4"
    printf '%b\n' "    ${C_GREEN}[2]${C_RESET} 使用 IPv6"
    printf '%b\n' "    ${C_GREEN}[3]${C_RESET} 手动输入"
    printf '%b\n' "    ${C_YELLOW}[0]${C_RESET} 返回"
    echo
    printf "  请输入选项 [0-3]："
    read _C

    _NEW=""
    case "$_C" in
        1)
            _NEW="$_V4"
            if [ -z "$_NEW" ]; then
                echo "未检测到 IPv4，请选择手动输入。"
                return
            fi
            ;;
        2)
            _NEW="$_V6"
            if [ -z "$_NEW" ]; then
                echo "未检测到 IPv6，请选择手动输入。"
                return
            fi
            ;;
        3)
            printf "  请输入客户端 IP："
            read _NEW
            ;;
        0|'') return ;;
        *)
            echo "无效选项。"
            return
            ;;
    esac

    _NEW="$(printf '%s' "$_NEW" | tr -d ' \r\n' | sed 's/^\[//; s/\]$//')"
    if ! client_ip_valid "$_NEW"; then
        echo "地址格式无效。请输入 IPv4 或 IPv6 地址。"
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
    echo "请回到 [5] 查看新的订阅地址。"
}

show_links() {

    "$BASE/generate-links.sh"

    echo

    for FILE in "$BASE/links"/*.txt; do

        [ -f "$FILE" ] || continue

        echo
        echo "===== $(basename "$FILE") ====="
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
    [ -n "$CURRENT_K" ] || CURRENT_K="$("$BIN" version 2>/dev/null | head -n 1 | awk '{print $3}')"

    LATEST_K="$(curl -fsSL --max-time 5 "https://api.github.com/repos/MANCrimSon/sing-box-extended-lite/releases/latest" 2>/dev/null | jq -r .tag_name 2>/dev/null | tr -d 'v')"

    if [ -n "$LATEST_K" ] && [ -n "$CURRENT_K" ] && [ "$LATEST_K" != "$CURRENT_K" ]; then
        echo "[!] sing-box 内核有新版本：$CURRENT_K -> $LATEST_K（选 8 更新内核）" >> "$HINT"
    fi

    REMOTE_SV="$(curl -fsSL --max-time 5 -H "Accept: application/vnd.github.raw" "https://api.github.com/repos/${DEPLOY_REPO}/contents/sb.sh" 2>/dev/null | sed -n 's/^SCRIPT_VERSION="\([^"]*\)".*/\1/p' | head -n 1)"

    LOCAL_SV="$(cat "$BASE/script-version" 2>/dev/null)"

    if [ -n "$REMOTE_SV" ] && [ -n "$LOCAL_SV" ] && [ "$REMOTE_SV" != "$LOCAL_SV" ]; then
        echo "[!] 脚本有新版本：$LOCAL_SV -> $REMOTE_SV（选 9 更新脚本）" >> "$HINT"
    fi

    printf '%s\n' "$NOW" > "$LAST"

    cat "$HINT" 2>/dev/null
}

update_kernel() {

    echo
    echo "检查最新 stable sing-box-extended-lite..."

    LTAG="$(curl -fsSL --max-time 10 "https://api.github.com/repos/MANCrimSon/sing-box-extended-lite/releases/latest" 2>/dev/null | jq -r .tag_name 2>/dev/null)"
    V="${LTAG#v}"

    [ -n "$V" ] || {
        echo "获取最新版本失败。"
        return
    }

    ARCH="$(uname -m)"

    case "$ARCH" in
        x86_64|amd64) SB_ARCH="amd64" ;;
        aarch64|arm64) SB_ARCH="arm64" ;;
        armv7l|armv7) SB_ARCH="armv7" ;;
        *) echo "不支持的架构：$ARCH"; return ;;
    esac

    FILE="sing-box-extended-lite-linux-${SB_ARCH}.tar.gz"
    URL="https://github.com/MANCrimSon/sing-box-extended-lite/releases/download/${LTAG}/${FILE}"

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
        return
    }

    SB="$(find "$TMP" -type f -name sing-box | head -n 1)"

    [ -n "$SB" ] || {
        echo "解压失败。"
        rm -rf "$TMP"
        return
    }

    service_stop 2>/dev/null || true

    mv "$SB" "$BIN"
    chown 0:0 "$BIN" 2>/dev/null || true
    chmod 755 "$BIN"

    rm -rf "$TMP"

    rebuild

    service_restart

    rm -f "$BASE/update-hint" "$BASE/.last-update-check"

    printf '%s\n' "$V" > "$BASE/sing-box-version"
    printf '%s\n' extended > "$BASE/kernel-flavor"

    echo
    echo "sing-box 已更新到 $V（extended-lite）"
}

switch_kernel() {

    update_kernel
}

update_script() {

    echo
    echo "=========================================="
    echo " 更新脚本"
    echo "=========================================="

    check_updates

    echo "下载最新脚本..."
    curl -fsSL --max-time 20 -H "Accept: application/vnd.github.raw" "https://api.github.com/repos/${DEPLOY_REPO}/contents/sb.sh" -o /usr/local/bin/sb.sh || {
        echo "下载失败。"
        return
    }
    chmod +x /usr/local/bin/sb.sh
    sh /usr/local/bin/sb.sh --update-components
    echo "脚本已更新，面板即将自动重启..."
    sleep 1
    exec /usr/local/bin/sing-box-manager
}

while :; do

    [ -t 1 ] && clear 2>/dev/null || true

    VER="$(cat "$BASE/sing-box-version" 2>/dev/null)"
    if [ -z "$VER" ]; then
        VER="$( ( "$BIN" version 2>/dev/null | head -n 1 | awk '{print $3}' ) 2>/dev/null )"
        if [ -n "$VER" ]; then
            printf '%s\n' "$VER" > "$BASE/sing-box-version"
        fi
    fi
    [ -n "$VER" ] || VER="unknown"

    NODE_COUNT=0
    for _F in "$BASE/inbounds"/*.json; do
        [ -f "$_F" ] && NODE_COUNT=$((NODE_COUNT + 1))
    done

    CLIENT_ADDR="$(sed -n '1p' "$BASE/server-ip" 2>/dev/null | tr -d ' \r\n')"
    [ -n "$CLIENT_ADDR" ] || CLIENT_ADDR="未设置"

    OS_LABEL="$(sed -n 's/^PRETTY_NAME="\(.*\)"/\1/p' /etc/os-release 2>/dev/null | head -n 1)"
    [ -n "$OS_LABEL" ] || OS_LABEL="$(uname -s 2>/dev/null)"
    [ -n "$OS_LABEL" ] || OS_LABEL="Linux"

    if command -v systemctl >/dev/null 2>&1; then
        INIT_MODE="systemd"
        if systemctl is-active --quiet sing-box 2>/dev/null; then
            SVC_STATE="${C_GREEN}● 运行中${C_RESET}"
        else
            SVC_STATE="${C_RED}○ 已停止${C_RESET}"
        fi
    else
        INIT_MODE="direct"
        if pgrep -f "^$BIN" >/dev/null 2>&1; then
            SVC_STATE="${C_GREEN}● 运行中${C_RESET}"
        else
            SVC_STATE="${C_RED}○ 已停止${C_RESET}"
        fi
    fi

    SUB_WRAPPER="$(cat "$BASE/.subscription.lock" 2>/dev/null)"
    SUB_PORT_SHOW="$(cat "$BASE/sub-port" 2>/dev/null)"
    SUB_LISTENING=0
    if [ -n "$SUB_PORT_SHOW" ] && command -v ss >/dev/null 2>&1; then
        ss -ltn 2>/dev/null | grep -qE "[:.]${SUB_PORT_SHOW}[[:space:]]" && SUB_LISTENING=1
    fi
    if [ "$SUB_LISTENING" = "1" ]; then
        if [ -n "$SUB_PORT_SHOW" ]; then
            SUB_STATE="${C_GREEN}● 运行中${C_RESET}（端口 $SUB_PORT_SHOW）"
        else
            SUB_STATE="${C_GREEN}● 运行中${C_RESET}"
        fi
    elif [ -n "$SUB_WRAPPER" ] && kill -0 "$SUB_WRAPPER" 2>/dev/null; then
        SUB_STATE="${C_YELLOW}● 未监听${C_RESET}"
    else
        SUB_STATE="${C_RED}○ 未运行${C_RESET}"
    fi

    if [ -f "$BASE/route.json" ]; then
        BLOCK_STATE="${C_GREEN}已开启${C_RESET}"
    else
        BLOCK_STATE="${C_YELLOW}已关闭${C_RESET}"
    fi

    echo
    printf '%b\n' "  ${C_CYAN}================================================${C_RESET}"
    printf '%b\n' "  ${C_CYAN}             sing-box 管理面板${C_RESET}"
    printf '%b\n' "  ${C_CYAN}================================================${C_RESET}"
    echo
    printf '%b\n' "  系统: ${C_CYAN}${OS_LABEL}${C_RESET}  |  模式: ${C_CYAN}${INIT_MODE}${C_RESET}"
    printf '%b\n' "  sing-box ${C_CYAN}${VER}${C_RESET}: ${SVC_STATE}"
    printf '%b\n' "  客户端地址: ${C_CYAN}${CLIENT_ADDR}${C_RESET}  |  节点: ${NODE_COUNT}"
    printf '%b\n' "  订阅服务: ${SUB_STATE}  |  回国流量屏蔽: ${BLOCK_STATE}"
    echo
    printf '%b\n' "  ${C_CYAN}【节点管理】${C_RESET}"
    printf '%b\n' "    ${C_GREEN}[1]${C_RESET} 添加配置          ${C_GREEN}[2]${C_RESET} 更改配置"
    printf '%b\n' "    ${C_GREEN}[3]${C_RESET} 删除配置          ${C_GREEN}[4]${C_RESET} 分享链接 / 订阅"
    echo
    printf '%b\n' "  ${C_CYAN}【服务与网络】${C_RESET}"
    printf '%b\n' "    ${C_GREEN}[5]${C_RESET} 服务状态          ${C_GREEN}[6]${C_RESET} 回国流量屏蔽"
    echo
    printf '%b\n' "  ${C_CYAN}【配置与更新】${C_RESET}"
    printf '%b\n' "    ${C_GREEN}[7]${C_RESET} 证书管理         ${C_GREEN}[8]${C_RESET} 更新内核"
    printf '%b\n' "    ${C_GREEN}[9]${C_RESET} 更新脚本"
    echo
    printf '%b\n' "  ${C_CYAN}【系统】${C_RESET}"
    printf '%b\n' "    ${C_RED}[10]${C_RESET} 卸载          ${C_GREEN}[11]${C_RESET} V4/V6订阅切换"
    echo
    printf '%b\n' "  ${C_CYAN}────────────────────────────────────────────────${C_RESET}"
    printf '%b\n' "    ${C_YELLOW}[0]${C_RESET} 退出"
    echo
    printf '%b' "  请输入选项 [0-11]："
    read MENU

    case "$MENU" in

        1)
            if [ ! -x /usr/local/bin/sb.sh ] || ! grep -q -- '--add-config' /usr/local/bin/sb.sh; then
                echo "下载安装脚本..."
                curl -fsSL --max-time 20 -H "Accept: application/vnd.github.raw" "https://api.github.com/repos/${DEPLOY_REPO}/contents/sb.sh" -o /usr/local/bin/sb.sh || {
                    echo "下载失败，请检查网络。"
                    pause
                    continue
                }
                chmod +x /usr/local/bin/sb.sh
            fi
            sh /usr/local/bin/sb.sh --add-config
            pause
            ;;

        2)
            edit_config
            pause
            ;;

        3)
            delete_config
            pause
            ;;

        4)
            show_links
            pause
            ;;

        5)
            service_status
            pause
            ;;

        6)
            sh "$BASE/block-cn.sh" menu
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
            if [ ! -x /usr/local/bin/sb.sh ] || ! grep -q -- '--cert' /usr/local/bin/sb.sh; then
                echo "下载安装脚本..."
                curl -fsSL --max-time 20 -H "Accept: application/vnd.github.raw" "https://api.github.com/repos/${DEPLOY_REPO}/contents/sb.sh" -o /usr/local/bin/sb.sh || {
                    echo "下载失败，请检查网络。"
                    pause
                    continue
                }
                chmod +x /usr/local/bin/sb.sh
            fi
            sh /usr/local/bin/sb.sh --cert

            # 重新加载证书配置（可能已切换证书目录 / 改了自签域名）
            load_cert_source

            pause
            ;;

        8)
            switch_kernel
            pause
            ;;

        9)
            update_script
            pause
            ;;

        10)
            echo
            if ask_yes_no "确认卸载？"; then
                service_stop 2>/dev/null || true
                rm -f /usr/local/bin/sing-box
                rm -f /usr/local/bin/lsb
                rm -f /usr/local/bin/singbox
                rm -f /usr/local/bin/sb
                rm -f /usr/local/bin/sb.sh
                rm -f /usr/local/bin/install-singbox.sh
                rm -f /usr/local/bin/sing-box-edit-config
                rm -f /usr/local/bin/sing-box-manager
                rm -rf "$BASE"

                if command -v systemctl >/dev/null 2>&1; then
                    systemctl disable sing-box sing-box-sub 2>/dev/null || true
                    rm -f /etc/systemd/system/sing-box.service
                    rm -f /etc/systemd/system/sing-box-sub.service
                    systemctl daemon-reload
                else
                    rm -f /etc/init.d/sing-box
                    crontab -l 2>/dev/null | grep -v 'GOMEMLIMIT' | grep -v 'pgrep' | grep -v 'serve-subscription' | crontab - 2>/dev/null || true
                fi

                exit 0
            fi
            ;;

        11)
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

# 证书来源（与主脚本共用 cert-source.conf / cert-name）
CERT_DIR="$BASE/cert"
CERT_DEFAULT_SNI="www.bing.com"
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

for FILE in "$BASE/inbounds"/*.json; do

    [ -f "$FILE" ] || continue

    TYPE="$(jq -r '.type' "$FILE")"
    TAG="$(jq -r '.tag' "$FILE")"
    PORT="$(jq -r '.listen_port' "$FILE")"

    case "$TAG" in
        xhttp) NAME="xhttp" ;;
        snell) NAME="snell" ;;
        anytls) NAME="anytls" ;;
        hysteria2) NAME="hysteria2" ;;
        *) NAME="$TAG" ;;
    esac

    REMARK="${COUNTRY}-${NAME}"

    case "$TYPE" in

    vless)

        UUID="$(jq -r '.users[0].uuid' "$FILE")"

        if jq -e '.tls.reality.enabled == true' "$FILE" >/dev/null 2>&1; then

            SNI="$(jq -r '.tls.server_name' "$FILE")"
            SID="$(jq -r '.tls.reality.short_id[0]' "$FILE")"
            XHTTP_PATH="$(jq -r '.transport.path' "$FILE")"
            XHTTP_MODE="$(jq -r '.transport.mode // "auto"' "$FILE")"

            INFOFILE="$BASE/info/$TAG"

            PBK=""

            if [ -f "$INFOFILE" ]; then
                PBK="$(sed -n 's/^PUBLIC_KEY=//p' "$INFOFILE")"
            fi

            if [ "$(jq -r '.transport.type // empty' "$FILE")" = "xhttp" ]; then

                PATH_ENC="$(printf '%s' "$XHTTP_PATH" | sed 's|/|%2F|g; s|?|%3F|g; s|&|%26|g; s|=|%3D|g')"
                EXTRA_JSON="$(jq -cn \
                    --arg mode "$XHTTP_MODE" \
                    '{
                      mode: $mode,
                      x_padding_bytes: "100-1000",
                      x_padding_obfs_mode: true,
                      x_padding_key: "x_padding",
                      x_padding_header: "X-Cache",
                      x_padding_placement: "header",
                      x_padding_method: "tokenish"
                    }')"
                EXTRA_ENC="$(printf '%s' "$EXTRA_JSON" | base64 | tr -d '\r\n=' | tr '+/' '-_')"

                printf '%s\n' \
                    "vless://${UUID}@${HOST}:${PORT}?encryption=none&security=reality&sni=${SNI}&fp=chrome&pbk=${PBK}&sid=${SID}&type=xhttp&host=${SNI}&path=${PATH_ENC}&mode=${XHTTP_MODE}&x_padding_bytes=100-1000&alpn=h2&extra=${EXTRA_ENC}#${REMARK}" \
                    > "$LINK_DIR/$TAG.txt"

            else

                printf '%s\n' \
                    "vless://${UUID}@${HOST}:${PORT}?encryption=none&security=reality&sni=${SNI}&fp=chrome&pbk=${PBK}&sid=${SID}&type=tcp&headerType=none#${REMARK}" \
                    > "$LINK_DIR/$TAG.txt"
            fi
        fi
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
  "mode": "$SNELL_MODE"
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

        printf '%s\n' \
            "hysteria2://${PASSWORD_ENC}@${HOST}:${PORT}/?sni=${SNI}${TLS_INSECURE_TAIL}${OBFS_QUERY}#${REMARK}" \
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

detect_country() {

    COUNTRY=""

    echo
    echo "=========================================="
    echo " 出口国家检测"
    echo "=========================================="
    echo

    COUNTRY="$(
        curl -fsSL --max-time 5 https://ipinfo.io/json 2>/dev/null |
        jq -r '.country // empty' 2>/dev/null
    )"

    if [ -z "$COUNTRY" ]; then

        COUNTRY="$(
            curl -fsSL --max-time 5 https://ipwho.is/ 2>/dev/null |
            jq -r '.country_code // empty' 2>/dev/null
        )"
    fi

    if [ -z "$COUNTRY" ]; then

        COUNTRY="$(
            curl -fsSL --max-time 5 https://ifconfig.co/json 2>/dev/null |
            jq -r '.country_iso_code // empty' 2>/dev/null
        )"
    fi

    if [ -z "$COUNTRY" ]; then

        COUNTRY="$(
            curl -fsSL --max-time 5 https://api.country.is/ 2>/dev/null
        )"
    fi

    COUNTRY="$(printf '%s' "$COUNTRY" | tr -cd 'A-Za-z' | tr 'a-z' 'A-Z')"

    if [ -z "$COUNTRY" ]; then

        echo "[!] 自动识别失败，请手动输入出口国家简称。"
        printf "出口国家简称 [US]: "
        read COUNTRY_INPUT

        [ -n "$COUNTRY_INPUT" ] && COUNTRY="$COUNTRY_INPUT"

        COUNTRY="$(printf '%s' "$COUNTRY" | tr 'a-z' 'A-Z')"
    fi

    [ -n "$COUNTRY" ] || COUNTRY="US"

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
    printf '%b\n' "  内核: ${C_CYAN}sing-box-extended-lite${C_RESET}（支持 XHTTP / Snell v6）"
    printf '%b\n' "  协议: XHTTP / Snell v6 / AnyTLS / Hysteria2"
    printf '%b\n' "  订阅: ${C_CYAN}Clash/Mihomo、v2ray${C_RESET}"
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
    echo "备注格式：出口国家简称-协议名，如 DE-xhttp、US-snell、SG-hysteria2"
    echo

    detect_country

    printf 'COUNTRY=%s\n' "$COUNTRY" > "$INFO"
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

    if ask_yes_no_yes "开启回国流量屏蔽"; then
        if sh "$BASE/block-cn.sh" on; then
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

    printf '%b\n' "  内核: ${C_CYAN}sing-box-extended-lite${C_RESET}  |  国家: ${C_CYAN}${COUNTRY}${C_RESET}"
    printf '%b\n' "  证书: ${C_CYAN}${CERT_SNI}${C_RESET}  |  回国流量屏蔽: ${BLOCK_UI}"
    printf '%b\n' "  协议: ${C_CYAN}XHTTP / Snell v6 / AnyTLS / Hysteria2${C_RESET}"
    echo
    echo "  正在安装全部四个协议..."
    echo

    run_selection 5 || exit 1

    if ! ls "$INBOUND_DIR"/*.json >/dev/null 2>&1; then
        echo
        echo "没有生成协议配置，安装中止。"
        exit 1
    fi

    rebuild_config || exit 1

    start_service

    "$BASE/generate-links.sh"

    ui_title "安装完成"

    echo
    echo "节点信息（客户端导入）："
    echo

    for FILE in "$LINK_DIR"/*.txt; do

        [ -f "$FILE" ] || continue

        echo "----- $(basename "$FILE") -----"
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
        ensure_default_dns
        if ls "$INBOUND_DIR"/*.json >/dev/null 2>&1; then
            rebuild_config && start_service
        fi
        if [ -x "$BASE/generate-links.sh" ]; then
            "$BASE/generate-links.sh" >/dev/null 2>&1 || true
        fi
        start_subscription_server
        printf '%s\n' "$SCRIPT_VERSION" > "$BASE/script-version"
        rm -f "$BASE/update-hint" "$BASE/.last-update-check"

        if [ -f "$BASE/route.json" ] && sh "$BASE/block-cn.sh" update >/dev/null 2>&1; then
            echo "回国流量屏蔽规则集已更新（重启服务后生效）。"
        fi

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

    clear 2>/dev/null || true

    if [ -x "$BIN" ] && [ -x /usr/local/bin/sb ]; then

        echo "检测到已经安装 sing-box。"
        echo
        echo "直接进入管理面板..."
        sleep 1

        /usr/local/bin/sb
        exit $?
    fi

    initial_setup
}

main "$@"
