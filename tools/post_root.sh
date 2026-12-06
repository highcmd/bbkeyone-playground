#!/bin/bash
# Wait for a NEW "ROOT on try" line in kgsl_auto.log, then use the root shell
# immediately: one MMC reader, wait for seq_done, pull the chunks.
set -u
D=/home/dev/.claude/jobs/149abd58/tmp
K=/home/dev/deeps/keyone-re/tools/kone.py
LOG=/tmp/rootscan.console
R=/tmp/kgsl_auto.log
mkdir -p "$D/bbss"
start=$(wc -l < "$R")
echo "$(date +%H:%M:%S) waiting for ROOT (from line $start)" >> "$D/post_root.log"
for i in $(seq 1 1500); do
  if tail -n +"$((start+1))" "$R" 2>/dev/null | grep -q "ROOT on try"; then
    echo "$(date +%H:%M:%S) ROOT line seen" >> "$D/post_root.log"
    break
  fi
  sleep 1
done
adb forward tcp:4444 tcp:4444 >/dev/null 2>&1
ok=0
for i in $(seq 1 40); do
  adb forward tcp:4444 tcp:4444 >/dev/null 2>&1
  if timeout 6 python3 "$K" --port 4444 'id' 2>/dev/null | grep -q "uid=0"; then ok=1; break; fi
  sleep 1
done
echo "$(date +%H:%M:%S) root shell ok=$ok" >> "$D/post_root.log"
if [ "$ok" != 1 ]; then exit 1; fi
timeout 25 adb push /home/dev/deeps/keyone-re-artifacts/mmc/mmc_fast /data/local/tmp/mmc_fast >/dev/null 2>&1
SEC=$(cat "$D/next_sec" 2>/dev/null || echo 34)
timeout 10 python3 "$K" --port 4444 'for p in $(pgrep -f "/data/local/tmp/mmc_"); do kill $p; done; cd /data/local/tmp; rm -f mmc_fast.log gpt_check.bin seq_done b34.bin; echo $SEC > target_sector; echo 1 > target_chunks; echo 0 > target_chunks2; (setsid ./mmc_fast > mmc_fast.log 2>&1 &); sleep 3; cat mmc_fast.log; echo READER_GO' >> "$D/post_root.log" 2>&1
for _t in 1 2 3 4 5 6 7 8; do
  sleep 5
  [ -f "$D/bbss/b$SEC.bin" ] && break
  timeout 10 python3 "$K" --port 4444 "base64 -w0 /data/local/tmp/b$SEC.bin 2>/dev/null" > "$D/b64.txt" 2>/dev/null
  if [ -s "$D/b64.txt" ]; then base64 -d "$D/b64.txt" > "$D/bbss/b$SEC.bin" 2>/dev/null; [ -s "$D/bbss/b$SEC.bin" ] && { echo "$(date +%H:%M:%S) fetched b$SEC EARLY" >> "$D/post_root.log"; break; }; fi
done
for i in $(seq 1 90); do
  if adb shell 'test -f /data/local/tmp/seq_done' 2>/dev/null; then echo "$(date +%H:%M:%S) seq_done" >> "$D/post_root.log"; break; fi
  if adb shell 'test -f /data/local/tmp/b34.bin' 2>/dev/null; then echo "$(date +%H:%M:%S) b34 present" >> "$D/post_root.log"; fi
  sleep 2
done
adb shell 'tail -n 40 /data/local/tmp/mmc_fast.log' >> "$D/post_root.log" 2>&1
for sec in 34 42 50 58 66 74 82 90 98 106 114 122 130 138 146 154 162 170 178 186 194 202 8151; do
  adb pull /data/local/tmp/b$sec.bin "$D/bbss/b$sec.bin" >/dev/null 2>&1
done
adb pull /data/local/tmp/gpt_check.bin "$D/bbss/gpt_check.bin" >/dev/null 2>&1


if [ ! -f "$D/bbss/b$SEC.bin" ]; then
  timeout 12 python3 "$K" --port 4444 "base64 -w0 /data/local/tmp/b$SEC.bin 2>/dev/null" > "$D/b64.txt" 2>/dev/null
  if [ -s "$D/b64.txt" ]; then base64 -d "$D/b64.txt" > "$D/bbss/b$SEC.bin" 2>/dev/null; echo "$(date +%H:%M:%S) fetched b$SEC via root shell" >> "$D/post_root.log"; fi
fi
if adb shell "test -f /data/local/tmp/b$SEC.bin" 2>/dev/null; then
  case "$SEC" in
    8151) echo done > "$D/next_sec" ;;
    *) NEXT=$((SEC+8)); [ "$NEXT" -gt 202 ] && NEXT=8151; echo "$NEXT" > "$D/next_sec" ;;
  esac
fi
echo "$(date +%H:%M:%S) pulled: $(ls "$D"/bbss/b*.bin 2>/dev/null | wc -l) chunks" >> "$D/post_root.log"
