#!/usr/bin/env bash
# Wait for the stock Android boot and obtain the transient KGSL root shell on
# 127.0.0.1:$PORT (forwarded over adb). This uses tools/kgsl-a64-rootscan.c
# (CVE-2021-1905) and requires an unlocked/user-friendly stock device with USB
# debugging authorized.
#
# Usage: warmboot/root-window.sh [options]
#   --no-wait-boot       do not wait for adb + sys.boot_completed=1
#   --settle SEC         settle delay after boot_completed (default 45)
#   --timeout SEC        seconds to wait for the root shell (default 240)
#   --start HEX          scan start (default 0x90000000)
#   --end HEX            scan end   (default 0xB0000000)
set -euo pipefail
WB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=env.sh
source "$WB_DIR/env.sh"

WAIT_BOOT=1
SETTLE=45
ROOT_TIMEOUT=240
START=0x90000000
END=0xB0000000

while [ $# -gt 0 ]; do
    case "$1" in
        --no-wait-boot) WAIT_BOOT=0; shift ;;
        --settle) SETTLE="${2:?}"; shift 2 ;;
        --timeout) ROOT_TIMEOUT="${2:?}"; shift 2 ;;
        --start) START="${2:?}"; shift 2 ;;
        --end) END="${2:?}"; shift 2 ;;
        -h|--help) sed -n '2,17p' "$0"; exit 0 ;;
        *) echo "root-window.sh: unknown argument: $1" >&2; exit 2 ;;
    esac
done

KONE="$REPO_ROOT/tools/kone.py"
[ -f "$KONE" ] || { echo "root-window.sh: missing $KONE" >&2; exit 1; }

# Reuse an existing root window if it is already alive.
if timeout 5 python3 "$KONE" --port "$PORT" --check >/dev/null 2>&1; then
    echo "[root-window] root shell already available on 127.0.0.1:$PORT"
    exit 0
fi

if [ "$WAIT_BOOT" = 1 ]; then
    echo "[root-window] waiting for stock Android (adb device + boot_completed=1)..."
    ok=0
    for i in $(seq 1 ${WAIT_BOOT_TIMEOUT:-300}); do
        st="$($ADB get-state 2>/dev/null | tr -d '\r' || true)"
        if [ "$st" = "device" ]; then
            bc="$($ADB shell getprop sys.boot_completed 2>/dev/null | tr -d '\r' || true)"
            if [ "$bc" = "1" ]; then ok=1; break; fi
        fi
        sleep 2
    done
    if [ "$ok" != 1 ]; then
        echo "root-window.sh: phone not in stock Android boot_completed=1 state" >&2
        echo "  (if the phone is in LineageOS/fastboot, reboot it to stock first)" >&2
        exit 1
    fi
    if [ "$SETTLE" -gt 0 ]; then
        echo "[root-window] settling ${SETTLE}s..."
        sleep "$SETTLE"
    fi
fi

BIN="$WB_OUT/kgsl-a64-rootscan"
if [ ! -f "$BIN" ]; then
    BIN="$WB_DIR/prebuilt/kgsl-a64-rootscan"
fi
[ -f "$BIN" ] || { echo "root-window.sh: rootscan binary missing" >&2; exit 1; }

echo "[root-window] pushing $BIN"
$ADB push "$BIN" /data/local/tmp/kgsl-a64-rootscan >/dev/null
$ADB shell "chmod 755 /data/local/tmp/kgsl-a64-rootscan" >/dev/null

echo "[root-window] starting physical scan $START..$END"
$ADB shell "rm -f /data/local/tmp/rootscan.out; nohup env ALIAS=1 START=$START END=$END /data/local/tmp/kgsl-a64-rootscan > /data/local/tmp/rootscan.out 2>&1 &" >/dev/null

$ADB forward "tcp:$PORT" "tcp:$PORT" >/dev/null

echo "[root-window] waiting for root shell (timeout ${ROOT_TIMEOUT}s)..."
deadline=$((SECONDS + ROOT_TIMEOUT))
while [ "$SECONDS" -lt "$deadline" ]; do
    if timeout 6 python3 "$KONE" --port "$PORT" --check >/dev/null 2>&1; then
        echo "[root-window] ROOT READY on 127.0.0.1:$PORT ($(date +%T))"
        exit 0
    fi
    if $ADB shell "grep -aq '\[PARK\]\|task not found\|in-place patch failed' /data/local/tmp/rootscan.out" 2>/dev/null; then
        echo "root-window.sh: scan ended without a root shell; last output:" >&2
        $ADB shell "tail -n 20 /data/local/tmp/rootscan.out" 2>/dev/null || true
        exit 2
    fi
    sleep 2
done

echo "root-window.sh: timed out waiting for the root shell; last scan output:" >&2
$ADB shell "tail -n 30 /data/local/tmp/rootscan.out" 2>/dev/null || true
exit 3
