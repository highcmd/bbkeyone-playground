#!/bin/bash
# Overnight unattended driver: fresh boot -> stage1 -> up to 4 stage2 attempts
# -> K/M matrix fuzz -> collect logs -> repeat. Handles adb stale servers and
# USB wedges that have a host-side fix; logs everything to /tmp/night.log.
cd /home/dev/deeps/keyone-re || exit 1
exec >>/tmp/night.log 2>&1
mkdir -p /tmp/night_streams
echo "=== night driver start $(date)"
adb_wait() { # seconds
  local secs=$1
  local n=$((secs / 5))
  local i
  for i in $(seq 1 "$n"); do timeout 5 adb get-state >/dev/null 2>&1 && return 0; sleep 5; done
  return 1
}
adb_recover() {
  pkill -f 'adb.*fork-server' 2>/dev/null
  sleep 1
  if lsusb 2>/dev/null | grep -q 0fca; then bash tools/usbreset_0fca.sh >/dev/null 2>&1; fi
  sleep 3
}
for n in $(seq 1 100000); do
  echo "--- iter $n $(date)"
  if ! adb_wait 150; then
    echo "adb down; recovering"
    adb_recover
    if ! adb_wait 300; then echo "NO_ADB; waiting 5 min"; sleep 300; continue; fi
  fi
  # fresh boot
  timeout 20 adb reboot 2>/dev/null || { echo "REBOOT_CMD_STALLED"; adb_recover; }
  sleep 8
  booted=0
  for i in $(seq 1 90); do
    bc=$(timeout 8 adb shell getprop sys.boot_completed 2>/dev/null | tr -d '\r')
    up=$(timeout 8 adb shell cut -d. -f1 /proc/uptime 2>/dev/null | tr -d '\r')
    if [ "$bc" = "1" ] && [ -n "$up" ] && [ "$up" -lt 150 ] 2>/dev/null; then booted=1; break; fi
    if [ $((i % 10)) -eq 0 ]; then adb_recover; fi
    sleep 5
  done
  if [ "$booted" != 1 ]; then echo "BOOT_WAIT_FAILED"; sleep 180; continue; fi
  echo "booted fresh at uptime=$up"
  PORT=$((7770 + n % 20))
  UPTIME_MIN=150 LOAD_MAX=6 GATE_MAX=20 HOG_MB=256 PORT=$PORT \
    S2_BINS="ghostlock-capA ghostlock-capA ghostlock-capA ghostlock-capA ghostlock-capA ghostlock-rootsh2" \
    timeout 1200 bash tools/race_fuzz.sh > "/tmp/night_iter_$n.log" 2>&1
  rc=$?
  echo "iter $n race_fuzz rc=$rc"
  # collect on-device fuzz logs
  if timeout 60 adb get-state >/dev/null 2>&1; then
    timeout 20 adb shell 'ls /data/local/tmp/fuzz_*.txt 2>/dev/null' 2>/dev/null | tr -d '\r' | while read f; do
      [ -n "$f" ] || continue
      base=$(basename "$f")
      timeout 60 adb pull "$f" "/tmp/night_${n}_${base}" >/dev/null 2>&1 && echo "pulled $base" || echo "PULL_TIMEOUT $base"
    done
  fi
  cp -f /tmp/fuzz_stream_*.log /tmp/night_streams/ 2>/dev/null
  # if a fuzz log was pulled, summarize it
  latest=$(ls -t /tmp/night_${n}_fuzz_*.txt 2>/dev/null | head -1)
  if [ -n "$latest" ]; then
    python3 tools/fuzz_analyze.py "$latest" > "/tmp/night_${n}_summary.txt" 2>&1
    echo "summary: $(head -2 "$latest" | tail -1)"
  fi
  sleep 10
done
echo "=== night driver end $(date)"
