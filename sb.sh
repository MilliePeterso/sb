#!/bin/sh

# Lightweight entry for:
#   SB_AUTO_INSTALL=1 sh -c "$(wget -qO- 'https://github.com/MilliePeterso/sb/raw/main/sb.sh?v=2026.12.22.39')"
# Linux limits a single argv string to about 128 KiB, so the full script lives in sb-core.sh.
# Compatibility markers for older installed managers:
# --install --auto-install --add-config --update-components --cert --set-cert-dir --refresh-script
# Keep SCRIPT_VERSION in sync with sb-core.sh for older manager update checks.
SCRIPT_VERSION="2026.12.22.39"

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
    wget -qO "$_TMP" "$_CORE_REQ" && _DL_OK=1
fi
if [ "$_DL_OK" -eq 0 ] && command -v curl >/dev/null 2>&1; then
    curl -fsSL "$_CORE_REQ" -o "$_TMP" && _DL_OK=1
fi
if [ "$_DL_OK" -eq 0 ]; then
    echo "下载完整脚本失败（需要可用的 wget 或 curl）。" >&2
    exit 1
fi

if [ ! -s "$_TMP" ] || ! sh -n "$_TMP" || ! grep -q '^# SB_CORE_SCRIPT$' "$_TMP"; then
    echo "完整脚本下载或校验失败。" >&2
    exit 1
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
