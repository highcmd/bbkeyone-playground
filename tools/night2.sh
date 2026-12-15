#!/bin/bash
# night2.sh -- unattended write of bbss_insecure=true into the KEYone HWI.
#
# Loop: ensure the device is up and /data healthy -> stage tools -> win a
# GhostLock window (kgsl_auto) -> run mmc_wr2 (plain CMD24, pre-image guard,
# rollback, verified restore) -> after OK, win another window and re-read
# the HWI sector to confirm persistence. Stops on RESTORE FAILED/ROLLBACK
# FAILED or at the cutoff. Never uses the RPMB ioctl path.
set -u
BASE=/home/dev/deeps/keyone-re
MMC=/home/dev/deeps/keyone-re-artifacts/mmc
OUT=$MMC/out
VOUT=$OUT/verify
LOG=/tmp/night2.log
CUTOFF=${CUTOFF:-0800}
mkdir -p "$OUT" "$VOUT"
say(){ echo "$(date '+%F %T') $*" >>"$LOG"; echo "$*"; }
mins(){ echo $((10#$(date +%H)*60 + 10#$(date +%M))); }
DEADLINE=$(date -d "today ${CUTOFF:0:2}:${CUTOFF:2:2}" +%s 2>/dev/null)
NOW=$(date +%s)
if [ -z "${DEADLINE:-}" ] || [ "$DEADLINE" -le "$NOW" ]; then
  DEADLINE=$(date -d "tomorrow ${CUTOFF:0:2}:${CUTOFF:2:2}" +%s)
fi
say "deadline: $(date -d @$DEADLINE '+%F %T')"

wait_boot(){
  timeout 300 adb wait-for-device >/dev/null 2>&1
  timeout 240 adb shell 'i=0; while [ "$(getprop sys.boot_completed)" != 1 ] && [ $i -lt 100 ]; do sleep 2; i=$((i+1)); done; getprop sys.boot_completed' 2>/dev/null | tr -d '\r'
}
data_ok(){ timeout 12 adb shell 'ls /data/local/tmp >/dev/null 2>&1' >/dev/null 2>&1; }
stage(){
  adb push "$MMC/mmc_fast2" /data/local/tmp/mmc_fast2 >/dev/null 2>&1 || return 1
  adb push "$MMC/mmc_wr2"   /data/local/tmp/mmc_wr2   >/dev/null 2>&1 || return 1
  adb push "$OUT/wr_orig.bin" /data/local/tmp/wr_orig.bin >/dev/null 2>&1 || return 1
  adb push "$OUT/wr_new.bin"  /data/local/tmp/wr_new.bin  >/dev/null 2>&1 || return 1
  return 0
}
recover(){
  say "recovery: attempting reboot via root shell (if alive)"
  adb forward tcp:4444 tcp:4444 >/dev/null 2>&1
  timeout 6 python3 "$BASE/tools/kone.py" --port 4444 \
    'echo 1 > /proc/sys/kernel/sysrq; echo b > /proc/sysrq-trigger' >/dev/null 2>&1 || true
  local i b
  for i in 1 2 3 4 5 6; do
    timeout 120 adb wait-for-device >/dev/null 2>&1
    b=$(wait_boot)
    say "recovery: wait $i boot_completed=${b:-none}"
    if [ "$b" = 1 ] && data_ok; then return 0; fi
    sleep 15
  done
  return 1
}
await_device(){
  local b
  say "awaiting a usable device until the deadline"
  while [ "$(date +%s)" -lt "$DEADLINE" ]; do
    timeout 300 adb wait-for-device >/dev/null 2>&1
    b=$(wait_boot)
    if [ "$b" = 1 ] && data_ok; then say "device usable again"; return 0; fi
    sleep 20
  done
  return 1
}
# run_cycle <driver-script> [VAR=val ...] -> driver exit code, or 111 if no ROOT
run_cycle(){
  local drv=$1; shift
  local start; start=$(wc -l < /tmp/kgsl_auto.log 2>/dev/null || echo 0)
  (
    cd "$BASE" || exit 1
    for kv in "$@"; do export "$kv"; done
    exec bash "tools/$drv"
  ) > "/tmp/${drv}.out" 2>&1 &
  local p=$!
  ( cd "$BASE" && MAXTRY=25 TIMEOUT=150 bash tools/kgsl_auto.sh >> /tmp/kgsl_auto.log 2>&1 )
  if tail -n +"$((start+1))" /tmp/kgsl_auto.log 2>/dev/null | grep -q "ROOT on try"; then
    wait "$p"; return $?
  fi
  kill "$p" 2>/dev/null; wait "$p" 2>/dev/null
  return 111
}

say "night2 start (cutoff=$CUTOFF)"
phase=write
while [ "$(date +%s)" -lt "$DEADLINE" ]; do
  if ! data_ok; then
    b=$(wait_boot)
    if [ "$b" != 1 ] || ! data_ok; then
      recover || await_device || { say "deadline without a usable device; stopping"; break; }
    fi
  fi
  stage || { say "stage failed"; recover || break; continue; }

  if [ "$phase" = write ]; then
    say "cycle: WRITE"
    run_cycle post_root_wr.sh; rc=$?
    say "writer rc=$rc"
    case "$rc" in
      0)  say "WRITE OK (verified in-window)"; phase=verify ;;
      2)  say "write rolled back to original (retry next cycle)" ;;
      3)  say "ROLLBACK FAILED -- stopping; original may need rewrite"; break ;;
      5)  say "RESTORE FAILED -- stopping; physical power cycle required"; break ;;
      111) say "no ROOT window this cycle" ;;
      *)  say "no result (rc=$rc)" ;;
    esac
  else
    say "cycle: VERIFY READ"
    run_cycle post_root2.sh PLAN=plain OUT="$VOUT"; rc=$?
    say "verify driver rc=$rc"
    if [ "$rc" = 0 ] && [ -s "$VOUT/bootlun_8151.bin" ]; then
      if head -c 512 "$VOUT/bootlun_8151.bin" | cmp -s - "$OUT/wr_new.bin"; then
        say "SUCCESS: on-card HWI sector 8151 == patched image (chksum 0x4a69b618)"
        say "Phone left booted in Android. Next: fastboot boot twrp_mfi.img"
        break
      fi
      say "verify read differs from patched image; retrying"
    fi
  fi
  data_ok || recover || await_device || { say "deadline without a usable device; stopping"; break; }
done
say "night2 end (phase=$phase)"
