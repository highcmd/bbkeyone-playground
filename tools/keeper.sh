#!/bin/bash
# Unattended 5h keeper: restarts the KGSL scanner loop, the post-ROOT daemon
# and periodically pulls any chunks that appear.
D=/home/dev/.claude/jobs/149abd58/tmp
K=/home/dev/deeps/keyone-re
mkdir -p "$D/bbss"
while [ ! -f "$D/STOP" ]; do
  pgrep -f 'post_root[.]sh' >/dev/null 2>&1 || setsid "$D/post_root.sh" >/dev/null 2>&1 < /dev/null &
  ( cd "$K" && MAXTRY=200 TIMEOUT=60 bash tools/kgsl_auto.sh >>/tmp/kgsl_auto.log 2>&1 )
  sleep 5
  if timeout 8 adb shell 'test -f /data/local/tmp/b34.bin' 2>/dev/null; then
    for s in 34 42 50 58 66 74 82 90 98 106 114 122 130 138 146 154 162 170 178 186 194 202 8151; do
      [ -f "$D/bbss/b$s.bin" ] && continue
      timeout 8 adb pull /data/local/tmp/b$s.bin "$D/bbss/b$s.bin" >/dev/null 2>&1
    done
    timeout 8 adb pull /data/local/tmp/gpt_check.bin "$D/bbss/gpt_check.bin" >/dev/null 2>&1
    timeout 8 adb shell 'tail -n 30 /data/local/tmp/mmc_fast.log' >> "$D/fast_logs.txt" 2>&1
  fi
  if [ "$(ls "$D"/bbss/b*.bin 2>/dev/null | wc -l)" -ge 23 ]; then
    echo "$(date +%H:%M) ALL CHUNKS PULLED" >> "$D/keeper.log"
  fi
done
