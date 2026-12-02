#!/bin/bash
# Run the on-device root toolkit through the live root window.
# Usage: keyone-tools.sh info
#        keyone-tools.sh dump boot
#        keyone-tools.sh cat devinfo 64
#        keyone-tools.sh sh 'id; getprop ro.boot.flash.locked'
set -u
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
PORT=${KONE_PORT:-4444}
adb forward "tcp:$PORT" "tcp:$PORT" >/dev/null 2>&1 || true
ARGS=""
for a in "$@"; do ARGS="$ARGS $(printf '%q' "$a")"; done
# Executing a script on /data is blocked after root, so feed it on stdin.
exec python3 "$ROOT/tools/kone.py" --port "$PORT" \
  "sh -s$ARGS < /data/local/tmp/root_tools.sh"
