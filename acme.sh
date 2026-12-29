#!/bin/sh
# ==========================================================
# sing-box 真实证书工具
#
# 运行前会清理脚本中的作者标识、个人链接、字符横幅和旧证书路径，
# 证书保存到 /etc/sing-box/acme/fullchain.pem 与 privkey.pem。
# ==========================================================
set -eu

SCRIPT_VERSION="2026.12.26.12"
BASE="${SB_BASE:-/etc/sing-box}"
ACME_DIR="${ACME_CERT_DIR:-$BASE/acme}"
UPSTREAM_OWNER="$(printf '\171\157\156\147\147\145\153\153\153')"
NAME_PAIR="$(printf '\171\147')"
# 固定到已审阅的上游提交（2026-12-08，含 ec-384 默认密钥改动），
# 不再跟随浮动的 main 分支直接执行；升级时更新此提交号并重新审阅。
UPSTREAM_REF="${ACME_UPSTREAM_REF:-bf19937200bf45625a84dfa4c0748be6b401a059}"
ACME_URL="${ACME_URL:-https://raw.githubusercontent.com/${UPSTREAM_OWNER}/acme-${NAME_PAIR}/${UPSTREAM_REF}/acme.sh}"

die() { echo "[!] $*" >&2; exit 1; }
command_exists() { command -v "$1" >/dev/null 2>&1; }

[ "$(id -u)" = "0" ] || die "请用 root 运行。"

if ! command_exists bash; then
    echo "[+] 安装 bash..."
    if [ -f /etc/alpine-release ]; then
        apk add --no-cache bash >/dev/null 2>&1 || true
    elif command_exists apt-get; then
        DEBIAN_FRONTEND=noninteractive apt-get update >/dev/null 2>&1 || true
        DEBIAN_FRONTEND=noninteractive apt-get install -y bash >/dev/null 2>&1 || true
    fi
fi
command_exists bash || die "未找到 bash。"

TMP="$(mktemp -d 2>/dev/null || printf '/tmp/sb-cert.%s' "$$")"
RAW="$TMP/acme-upstream.sh"
CLEAN="$TMP/acme-clean.sh"
KEEP_TMP=0
trap 'if [ "${KEEP_TMP:-0}" = "1" ]; then echo "[!] 申请前备份保留在：$TMP" >&2; else rm -rf "$TMP" 2>/dev/null || true; fi' EXIT

mkdir -p "$TMP" "$ACME_DIR"

echo "[+] 下载证书申请脚本..."

if command_exists curl; then
    curl -fsSL --max-time 60 --max-filesize 2097152 "$ACME_URL" -o "$RAW" || die "下载失败：$ACME_URL"
elif command_exists wget; then
    wget -q --timeout=60 -O "$RAW" "$ACME_URL" || die "下载失败：$ACME_URL"
else
    die "需要 curl 或 wget。"
fi

_RAW_SIZE="$(wc -c < "$RAW" 2>/dev/null | tr -d ' ')"
case "$_RAW_SIZE" in ''|*[!0-9]*) _RAW_SIZE=0 ;; esac
if [ "$_RAW_SIZE" -le 0 ] || [ "$_RAW_SIZE" -gt 2097152 ]; then
    die "下载的申请脚本大小不合法（${_RAW_SIZE:-未知} 字节）。"
fi

# 运行前把脚本里的作者标识、个人链接、字符横幅和旧证书目录替换干净。
AUTHOR_HANDLE="$(printf '\171\147\153\153\153')"
ALT_NAME="$(printf '\101\162\147\157\163\142\170')"
BRAND_WORD="$(printf '\347\224\254\345\223\245')"
OLD_DIR="$(printf '/root/%sca' "$AUTHOR_HANDLE")"
ART_ONE="$(printf '\342\226\221')"
ART_TWO="$(printf '\342\226\210')"
UPDATE_MARK="ac${NAME_PAIR}_update"
BRANDED_NAME="Acme-${NAME_PAIR}"

awk \
    -v old="$OLD_DIR" \
    -v out="$ACME_DIR" \
    -v brand="$BRAND_WORD" \
    -v handle="$AUTHOR_HANDLE" \
    -v owner="$UPSTREAM_OWNER" \
    -v alt="$ALT_NAME" \
    -v art1="$ART_ONE" \
    -v art2="$ART_TWO" \
    -v marker="$UPDATE_MARK" \
    -v branded="$BRANDED_NAME" \
    -v base="$BASE" '
    {
        line = $0
        gsub(old, out, line)
        gsub(/cert\.crt/, "fullchain.pem", line)
        gsub(/private\.key/, "privkey.pem", line)
        gsub(marker, out "/.installed", line)
        gsub(branded, "ACME", line)
        # 内层 acme.sh 客户端固定发布版并关闭自动升级，避免架空包装器的
        # 固定提交（上游默认跟 master + --auto-upgrade）。
        gsub(/acmesh-official\/acme\.sh\/master/, "acmesh-official/acme.sh/3.1.8", line)
        gsub(/Neilpang\/acme\.sh\/master/, "acmesh-official/acme.sh/3.1.8", line)
        gsub(/get\.acme\.sh/, "raw.githubusercontent.com/acmesh-official/acme.sh/3.1.8/acme.sh", line)
        gsub(/--auto-upgrade/, "", line)
        # 80 端口占用时上游 kill -9 全部进程过于粗暴，改为 TERM
        gsub(/kill -9/, "kill", line)
        if (line ~ /--install-cert/ && line !~ /--reloadcmd/) {
            # reloadcmd 按实际 BASE 路径生成；systemd 优先，Alpine/无
            # systemd 时写维护锁后杀旧进程并拉起。GOMEMLIMIT/OOM adj
            # 运行时读 gomemlimit/oom-score 落盘，不烘焙固定值；
            # \$(...) 在生成行中转义 $，保存 reloadcmd 时不展开，
            # 续期执行时才求值（$$/pgrep 同理）。
            line = line " --reloadcmd \"if [ -d " base "/.global-operation.lock ]; then date +%s > " base "/.cert-pin-dirty; exit 0; fi; if command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet sing-box; then systemctl restart sing-box; sleep 2; echo \\$(cat " base "/oom-score 2>/dev/null || echo 800) > /proc/\\$(pgrep -f ^/usr/local/bin/sing-box | head -1)/oom_score_adj 2>/dev/null; elif pgrep -f ^/usr/local/bin/sing-box >/dev/null 2>&1; then printf %s \\$\\$ > " base "/.maintenance; kill \\$(pgrep -f ^/usr/local/bin/sing-box) 2>/dev/null; sleep 1; GOMEMLIMIT=\\$(cat " base "/gomemlimit 2>/dev/null || echo 24MiB) nohup /usr/local/bin/sing-box run -c " base "/config.json >/dev/null 2>&1 & sleep 2; echo \\$(cat " base "/oom-score 2>/dev/null || echo 800) > /proc/\\$(pgrep -f ^/usr/local/bin/sing-box | head -1)/oom_score_adj 2>/dev/null; rm -f " base "/.maintenance; fi; if pgrep -f ^/usr/local/bin/sing-box >/dev/null 2>&1 && [ -x " base "/generate-links.sh ]; then if " base "/generate-links.sh >/dev/null 2>&1; then rm -f " base "/.cert-pin-dirty " base "/.cert-pin-dirty.state; else date +%s > " base "/.cert-pin-dirty; rm -f " base "/.cert-pin-dirty.state; fi; else date +%s > " base "/.cert-pin-dirty; rm -f " base "/.cert-pin-dirty.state; fi\""
        }
        low = tolower(line)
        if (index(line, art1) > 0 ||
            index(line, art2) > 0 ||
            index(line, brand) > 0 ||
            index(low, handle) > 0 ||
            index(low, owner) > 0 ||
            index(low, alt) > 0) {
            print ":"
        } else {
            print line
        }
    }' "$RAW" > "$CLEAN"

if grep -Fq "$BRAND_WORD" "$CLEAN" ||
   grep -Fqi "$AUTHOR_HANDLE" "$CLEAN" ||
   grep -Fqi "$UPSTREAM_OWNER" "$CLEAN" ||
   grep -Fqi "$ALT_NAME" "$CLEAN"; then
    die "脚本清理不完整，已中止。"
fi

bash -n "$CLEAN" || die "证书脚本语法检查失败，已中止。"

# 上游脚本每次申请会 rm -rf ~/.acme.sh 重装、失败时删证书目录；
# 运行前备份现有证书与 ~/.acme.sh，失败原样恢复，避免现有节点
# 指向已删的 fullchain.pem 导致下次重启全断。
BACKUP="$TMP/backup"
mkdir -p "$BACKUP" || die "无法创建申请前备份目录。"

backup_path() {
    _BP_SRC="$1"
    _BP_NAME="$2"
    if [ -d "$_BP_SRC" ]; then
        if ! cp -a "$_BP_SRC" "$BACKUP/$_BP_NAME" 2>/dev/null; then
            die "备份失败：$_BP_SRC（已中止，旧证书未改动）。"
        fi
    elif ! : > "$BACKUP/$_BP_NAME.absent"; then
        die "无法记录备份状态：$_BP_SRC"
    fi
}

backup_path "$ACME_DIR" acme-dir
backup_path "$HOME/.acme.sh" dot-acme

restore_dir() {
    _RD_DST="$1"
    _RD_NAME="$2"
    if [ -d "$BACKUP/$_RD_NAME" ]; then
        _RD_STAGE="${_RD_DST}.sb-restore.$$"
        _RD_OLD="${_RD_DST}.sb-old.$$"
        if ! rm -rf "$_RD_STAGE" "$_RD_OLD" 2>/dev/null; then return 1; fi
        if ! cp -a "$BACKUP/$_RD_NAME" "$_RD_STAGE" 2>/dev/null; then
            rm -rf "$_RD_STAGE" 2>/dev/null || true
            return 1
        fi
        if [ -e "$_RD_DST" ] && ! mv "$_RD_DST" "$_RD_OLD" 2>/dev/null; then
            rm -rf "$_RD_STAGE" 2>/dev/null || true
            return 1
        fi
        if ! mv "$_RD_STAGE" "$_RD_DST" 2>/dev/null; then
            rm -rf "$_RD_DST" 2>/dev/null || true
            if [ -e "$_RD_OLD" ]; then mv "$_RD_OLD" "$_RD_DST" 2>/dev/null || true; fi
            rm -rf "$_RD_STAGE" 2>/dev/null || true
            return 1
        fi
        rm -rf "$_RD_OLD" 2>/dev/null || true
    elif [ -f "$BACKUP/$_RD_NAME.absent" ]; then
        if ! rm -rf "$_RD_DST" 2>/dev/null; then return 1; fi
    fi
    return 0
}

restore_backup() {
    _RB_FAIL=0
    restore_dir "$ACME_DIR" acme-dir || _RB_FAIL=1
    restore_dir "$HOME/.acme.sh" dot-acme || _RB_FAIL=1
    if [ "$_RB_FAIL" != "0" ]; then
        KEEP_TMP=1
        echo "[!] 恢复申请前证书失败，备份保留在：$BACKUP" >&2
        return 1
    fi
    echo "[!] 已恢复申请前的证书与 acme 状态，现有节点不受影响。" >&2
    return 0
}

restore_then_die() {
    _RTD_MSG="$1"
    if restore_backup; then
        die "$_RTD_MSG（已恢复旧证书）"
    else
        die "$_RTD_MSG（旧证书恢复失败，备份保留在 $BACKUP）"
    fi
}
trap 'restore_backup; exit 130' INT
trap 'restore_backup; exit 143' TERM

cert_pair_valid() {
    command_exists openssl || return 1
    openssl x509 -in "$ACME_DIR/fullchain.pem" -noout -subject >/dev/null 2>&1 || return 1
    openssl pkey -in "$ACME_DIR/privkey.pem" -noout >/dev/null 2>&1 || return 1
    openssl x509 -in "$ACME_DIR/fullchain.pem" -noout -checkend 0 >/dev/null 2>&1 || return 1
    _ACME_CPUB="$(openssl x509 -in "$ACME_DIR/fullchain.pem" -noout -pubkey 2>/dev/null |
        openssl dgst -sha256 2>/dev/null | sed 's/.*= //')"
    _ACME_KPUB="$(openssl pkey -in "$ACME_DIR/privkey.pem" -pubout 2>/dev/null |
        openssl dgst -sha256 2>/dev/null | sed 's/.*= //')"
    [ -n "$_ACME_CPUB" ] && [ "$_ACME_CPUB" = "$_ACME_KPUB" ]
}

# 记录申请前证书指纹：上游失败但旧证书残留时不再误报成功（.50）
cert_hash() {
    if command_exists sha256sum; then
        sha256sum "$1" 2>/dev/null | awk '{print $1}'
    elif command_exists openssl; then
        openssl dgst -sha256 "$1" 2>/dev/null | sed 's/.*= //'
    else
        echo "[!] 无 sha256sum/openssl，无法比对证书指纹。" >&2
        return 1
    fi
}
OLD_CERT_HASH=""
if [ -s "$ACME_DIR/fullchain.pem" ]; then
    OLD_CERT_HASH="$(cert_hash "$ACME_DIR/fullchain.pem" || true)"
fi

echo "[+] 运行证书申请脚本（已清理脚本中的作者标识）..."
ACME_RC=0
( cd "$TMP" && bash "$CLEAN" ) || ACME_RC=$?
[ "$ACME_RC" -eq 0 ] || echo "[!] 证书脚本返回非零（$ACME_RC），检查证书文件。"

if [ ! -s "$ACME_DIR/fullchain.pem" ] || [ ! -s "$ACME_DIR/privkey.pem" ]; then
    restore_then_die "未生成证书文件：$ACME_DIR/fullchain.pem / privkey.pem"
fi
NEW_CERT_HASH="$(cert_hash "$ACME_DIR/fullchain.pem" || true)"
if [ "$ACME_RC" -ne 0 ] && [ -n "$OLD_CERT_HASH" ] && [ "$NEW_CERT_HASH" = "$OLD_CERT_HASH" ]; then
    restore_then_die "证书申请失败且证书未更新（仍是旧证书）"
fi
if [ "$ACME_RC" -ne 0 ]; then
    echo "[!] 警告：证书脚本返回非零但证书文件已变化，后续配对/有效期校验通过才继续。" >&2
fi
if ! cert_pair_valid; then
    restore_then_die "新证书校验失败（证书/私钥不配对或已过期）"
fi

echo "[+] 证书文件已生成：$ACME_DIR"

[ "${SB_CERT_FROM_MENU:-0}" = "1" ] && exit 0

APPLIED=""
if [ -x /usr/local/bin/sb.sh ] &&
   grep -q -- '--set-cert-dir' /usr/local/bin/sb.sh 2>/dev/null; then
    echo "[+] 应用证书到现有节点..."
    if sh /usr/local/bin/sb.sh --set-cert-dir "$ACME_DIR"; then
        APPLIED=1
    fi
elif [ -f "$(dirname "$0")/sb.sh" ] &&
     grep -q -- '--set-cert-dir' "$(dirname "$0")/sb.sh" 2>/dev/null; then
    echo "[+] 应用证书到现有节点..."
    if sh "$(dirname "$0")/sb.sh" --set-cert-dir "$ACME_DIR"; then
        APPLIED=1
    fi
fi

if [ -z "$APPLIED" ]; then
    echo
    echo "证书已就绪，但未找到可调用的 /usr/local/bin/sb.sh。"
    echo "可在管理面板执行 6 → 2，证书目录填：$ACME_DIR"
    echo "或运行：sh sb.sh --set-cert-dir $ACME_DIR"
fi
