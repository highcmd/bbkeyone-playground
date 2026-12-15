#!/bin/bash
# post_root_wr.sh -- write the patched HWI sector (8151) inside a GhostLock
# window using mmc_wr2 (plain CMD24; the RPMB ioctl path is forbidden: it
# disables CMDQ and wedges later f2fs I/O).
#
# Inputs must be pre-staged on /data/local/tmp: mmc_wr2, wr_orig.bin,
# wr_new.bin. The writer logs to /dev (tmpfs), writes /data only after a
# verified restore, and guards the write with a pre-image read.
#
# Exit: 0 write verified, 2 rollback ok, 3 rollback failed,
#       4 no result, 5 RESTORE FAILED (power cycle needed), 1 setup error.
set -u
K=/home/dev/deeps/keyone-re/tools/kone.py
MMC=/home/dev/deeps/keyone-re-artifacts/mmc
R=/tmp/kgsl_auto.log
LOG=/tmp/post_root_wr.log
OUT=${OUT:-$MMC/out}
WAIT=${WAIT:-150}
mkdir -p "$OUT"
say(){ echo "$(date +%H:%M:%S) $*" >>"$LOG"; }
say "post_root_wr start (out=$OUT)"

start=$(wc -l < "$R" 2>/dev/null || echo 0)
say "waiting for ROOT after line $start"
got=0
for i in $(seq 1 14400); do
  if tail -n +"$((start+1))" "$R" 2>/dev/null | grep -q "ROOT on try"; then got=1; break; fi
  sleep 1
done
say "root line seen=$got"
[ "$got" = 1 ] || exit 1

adb forward tcp:4444 tcp:4444 >/dev/null 2>&1
ok=0
for i in $(seq 1 40); do
  adb forward tcp:4444 tcp:4444 >/dev/null 2>&1
  if timeout 6 python3 "$K" --port 4444 'id' 2>/dev/null | grep -q "uid=0"; then ok=1; break; fi
  sleep 1
done
say "root shell ok=$ok"
[ "$ok" = 1 ] || { say "no root shell"; exit 1; }

timeout 10 python3 "$K" --port 4444 'grep -E "^CapEff" /proc/self/status' >>"$LOG" 2>&1

# Pre-check the staged inputs through the root shell (pre-switch, /data read).
timeout 10 python3 "$K" --port 4444 'ls -l /data/local/tmp/mmc_wr2 /data/local/tmp/wr_orig.bin /data/local/tmp/wr_new.bin' >>"$LOG" 2>&1

timeout 25 python3 "$K" --port 4444 '
  for p in $(pgrep -f mmc_wr2); do kill $p 2>/dev/null; done
  cp /data/local/tmp/mmc_wr2 /dev/mmc_wr2 && chmod 755 /dev/mmc_wr2
  rm -f /dev/mmc_wr2.done /dev/wr2.log
  rm -f /data/local/tmp/mmc_wr2.done /data/local/tmp/hwi_readback.bin
  sync
  cd /dev
  setsid /dev/mmc_wr2 >/dev/wr2.log 2>&1 </dev/null &
  echo WRITER_LAUNCHED' >>"$LOG" 2>&1

done_ok=0
for i in $(seq 1 "$WAIT"); do
  sleep 2
  if timeout 6 python3 "$K" --port 4444 'test -f /dev/mmc_wr2.done && echo DONE' 2>/dev/null | grep -q DONE; then
    done_ok=1; break
  fi
done
say "dev marker seen=$done_ok"
timeout 15 python3 "$K" --port 4444 'cat /dev/wr2.log' > "$OUT/wr2.log" 2>/dev/null
say "tmpfs log bytes=$(wc -c < "$OUT/wr2.log" 2>/dev/null || echo 0)"

if grep -q "RESTORE FAILED" "$OUT/wr2.log" 2>/dev/null; then
  say "RESTORE FAILED -- stop, power cycle needed; not touching /data"
  exit 5
fi

have_data=0
if adb shell 'test -f /data/local/tmp/mmc_wr2.done' 2>/dev/null; then have_data=1; fi
say "data marker=$have_data"
if [ "$done_ok" = 0 ] && [ "$have_data" = 0 ]; then
  say "no completion marker; aborting"
  exit 4
fi

adb pull /data/local/tmp/mmc_wr2.done "$OUT/mmc_wr2.done" >/dev/null 2>&1
adb pull /data/local/tmp/hwi_readback.bin "$OUT/hwi_readback.bin" >/dev/null 2>&1
st=$(tr -d '\r\n' < "$OUT/mmc_wr2.done" 2>/dev/null || true)
say "writer status: ${st:-none}"
case "$st" in
  OK)
    NEW=${NEW:-$OUT/wr_new.bin}
    [ -s "$NEW" ] || NEW=$MMC/out/wr_new.bin
    if cmp -s "$OUT/hwi_readback.bin" "$NEW"; then
      say "write verified: readback == wr_new"
      exit 0
    fi
    say "readback differs from wr_new"
    exit 4 ;;
  ROLLBACK_OK)   exit 2 ;;
  ROLLBACK_FAIL) exit 3 ;;
  *)             exit 4 ;;
esac
