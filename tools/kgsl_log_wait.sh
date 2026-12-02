#!/usr/bin/env bash
# Wait for the KEYone to finish any panic-reboot, then dump the exploit log.
# Usage: bash tools/kgsl_log_wait.sh [log-path]
set -u
LOG=${1:-/data/local/tmp/kread3.log}

printf '[*] waiting for device...\n'
adb wait-for-device || { echo "[-] no device; if the phone is hung, hold Power ~10 s"; exit 1; }
adb shell 'i=0; while [ "$(getprop sys.boot_completed)" != 1 ] && [ $i -lt 90 ]; do sleep 2; i=$((i+1)); done; echo booted' || true

printf '[*] %s:\n' "$LOG"
adb shell "cat '$LOG'" 2>&1 | tail -40
