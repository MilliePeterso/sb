#!/bin/sh

# Lightweight entry. Install by downloading first, verifying non-empty and
# syntax, then executing (see README); do not pipe into sh.
# Linux limits a single argv string to about 128 KiB, so the full script lives in sb-core.sh.
# Compatibility markers for older installed managers:
# --install --auto-install --add-config --update-components --cert --set-cert-dir --refresh-script
# Keep SCRIPT_VERSION in sync with sb-core.sh for older manager update checks.
SCRIPT_VERSION="2027.01.01.100"

if [ "$(id -u)" != "0" ]; then
    echo "请使用 root 运行。" >&2
    exit 1
fi
_CORE_URL="${SB_CORE_URL:-https://github.com/MilliePeterso/sb/raw/main/sb-core.sh}"
_TMP=""

cleanup() {
    [ -n "$_TMP" ] && rm -f "$_TMP"
    return 0
}
trap cleanup 0

if command -v mktemp >/dev/null 2>&1; then
    _TMP="$(mktemp "${TMPDIR:-/tmp}/sb-core.XXXXXX")" || {
        echo "无法创建临时文件。" >&2
        exit 1
    }
else
    _TMP="${TMPDIR:-/tmp}/sb-core.$$"
    (umask 077 && : > "$_TMP") 2>/dev/null || {
        echo "无法创建临时文件。" >&2
        exit 1
    }
fi

case "$_CORE_URL" in
    *\?*) _CORE_REQ="$_CORE_URL" ;;
    *) _CORE_REQ="${_CORE_URL}?$(date +%s 2>/dev/null)" ;;
esac

_DL_OK=0
if command -v wget >/dev/null 2>&1; then
    wget -q -T 60 -O "$_TMP" "$_CORE_REQ" && _DL_OK=1
fi
if [ "$_DL_OK" -eq 0 ] && command -v curl >/dev/null 2>&1; then
    curl -fsSL --max-time 60 --max-filesize 2097152 "$_CORE_REQ" -o "$_TMP" && _DL_OK=1
fi
if [ "$_DL_OK" -eq 0 ]; then
    echo "下载完整脚本失败（需要可用的 wget 或 curl）。" >&2
    exit 1
fi

_TMP_SIZE="$(wc -c < "$_TMP" 2>/dev/null | tr -d ' ')"
case "$_TMP_SIZE" in ''|*[!0-9]*) _TMP_SIZE=0 ;; esac
if [ "$_TMP_SIZE" -gt 2097152 ]; then
    echo "完整脚本超过大小上限，已拒绝。" >&2
    exit 1
fi
if [ ! -s "$_TMP" ] || ! sh -n "$_TMP" || ! grep -q '^# SB_CORE_SCRIPT$' "$_TMP"; then
    echo "完整脚本下载或校验失败。" >&2
    exit 1
fi

# 入口与完整脚本的 SCRIPT_VERSION 按约定保持同步；不一致通常是 CDN 缓存
# 尚未刷新或仓库推送未完成，拒绝运行错配组合，避免旧入口配新 core 出问题。
# 自定义 SB_CORE_URL 时不强制（允许指向自维护的 core）。
if [ -z "${SB_CORE_URL:-}" ]; then
    _CORE_SV="$(sed -n 's/^SCRIPT_VERSION="\([^"]*\)".*/\1/p' "$_TMP" 2>/dev/null | head -n 1)"
    if [ -z "$_CORE_SV" ]; then
        echo "完整脚本版本为空，已拒绝运行。" >&2
        exit 1
    fi
    if [ "$_CORE_SV" != "$SCRIPT_VERSION" ]; then
        echo "脚本版本不一致：入口 $SCRIPT_VERSION，完整脚本 $_CORE_SV。" >&2
        echo "多为缓存未刷新，请稍后重新运行安装命令。" >&2
        exit 1
    fi
fi

sh "$_TMP" "$@"
_RC=$?

if [ "$_RC" -eq 0 ] && [ -x /usr/local/bin/sing-box-manager ]; then
    if [ ! -f /usr/local/bin/sb.sh ] || ! grep -q '^# SB_CORE_SCRIPT$' /usr/local/bin/sb.sh 2>/dev/null; then
        _INST="/usr/local/bin/sb.sh.new.$$"
        if cp -f "$_TMP" "$_INST" 2>/dev/null && chmod 755 "$_INST" 2>/dev/null && mv -f "$_INST" /usr/local/bin/sb.sh 2>/dev/null; then
            :
        else
            rm -f "$_INST" 2>/dev/null || true
        fi
    fi
fi

exit "$_RC"
