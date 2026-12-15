#!/usr/bin/env bash
# Pull the SD-card logs written by the warm-boot LineageOS session after the
# phone has returned to stock Android and adb is available.
#
# Usage: warmboot/pull-logs.sh [destination-dir]
# Env:   SD_LOG_DIR=/storage/<uuid>/haret-lineage  (auto-detected if unset)
set -euo pipefail
WB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=env.sh
source "$WB_DIR/env.sh"

case "${1:-}" in
    -h|--help) sed -n '2,10p' "$0"; exit 0 ;;
esac
DEST="${1:-$WB_OUT/logs/$(date +%Y%m%d-%H%M%S)}"
mkdir -p "$DEST"

if ! $ADB get-state 2>/dev/null | tr -d '\r' | grep -qx device; then
    echo "pull-logs.sh: no adb device (wait for stock Android boot)" >&2
    exit 1
fi

SD="${SD_LOG_DIR:-}"
if [ -z "$SD" ]; then
    SD="$($ADB shell 'ls -d /storage/*/haret-lineage 2>/dev/null | head -n 1' 2>/dev/null | tr -d '\r' || true)"
fi
if [ -z "$SD" ]; then
    echo "pull-logs.sh: /storage/*/haret-lineage not found on the phone" >&2
    exit 1
fi
echo "[pull-logs] source: $SD"
echo "[pull-logs] destination: $DEST"

for f in logcat.txt kmsg.txt input.log hb.log diag.txt diag2.txt dmesg.txt ledtest.txt; do
    if $ADB shell "[ -f '$SD/$f' ]" 2>/dev/null; then
        $ADB pull "$SD/$f" "$DEST/$f" >/dev/null 2>&1 || true
    fi
done
ls -lh "$DEST"
