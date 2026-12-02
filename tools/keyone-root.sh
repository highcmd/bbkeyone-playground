#!/bin/bash
# Foreground: keep cycling until a GhostLock root window, then give an
# interactive uid=0 line shell. Extra args pass to keyone-rootd.sh.
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
LOG=${KONE_LOG:-/tmp/keyone-rootd.log}
exec bash "$ROOT/tools/keyone-rootd.sh" --interactive --log "$LOG" "$@"
