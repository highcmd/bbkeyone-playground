#!/bin/bash
# post_root2.sh -- run mmc_fast2 (boot-LUN reader) inside a GhostLock window.
#
# Safety: reader logs to /dev (tmpfs); it writes /data only after access is
# verified back to 0. We poll /dev, never /data, while the window may be
# open. If the root shell dies (reboot) we fall back to the /data marker:
# its existence is itself proof the reader restored access first.
#
# PLAN=plain is the safe mode; RPMB mode poisoned the CMDQ in sdhci-msm
# (cmd error -5 + ADMA error dump, later /data hang) and is opt-in only.
set -u
K=/home/dev/deeps/keyone-re/tools/kone.py
MMC=/home/dev/deeps/keyone-re-artifacts/mmc
R=/tmp/kgsl_auto.log
LOG=/tmp/post_root2.log
OUT=${OUT:-$MMC/out}
PLAN=${PLAN:-plain}
WAIT=${WAIT:-150}
mkdir -p "$OUT"
say(){ echo "$(date +%H:%M:%S) $*" >>"$LOG"; }
say "post_root2 start (plan=$PLAN out=$OUT)"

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

# Pre-window staging (card still on user access): plan + reader.
printf '%s\n' "$PLAN" > /tmp/mmc2_plan
adb push /tmp/mmc2_plan /data/local/tmp/mmc2_plan >/dev/null 2>&1
adb push "$MMC/mmc_fast2" /data/local/tmp/mmc_fast2 >/dev/null 2>&1

timeout 25 python3 "$K" --port 4444 '
  for p in $(pgrep -f mmc_fast2); do kill $p 2>/dev/null; done
  cp /data/local/tmp/mmc_fast2 /dev/mmc_fast2 && chmod 755 /dev/mmc_fast2
  rm -f /dev/mmc2.done /dev/mmc2.log
  rm -f /data/local/tmp/bootlun_0.bin /data/local/tmp/bootlun_34.bin /data/local/tmp/bootlun_8151.bin /data/local/tmp/mmc2.okmap /data/local/tmp/mmc2.done
  sync
  cd /dev
  setsid /dev/mmc_fast2 >/dev/mmc2.log 2>&1 </dev/null &
  echo READER_LAUNCHED' >>"$LOG" 2>&1

done_ok=0
for i in $(seq 1 "$WAIT"); do
  sleep 2
  if timeout 6 python3 "$K" --port 4444 'test -f /dev/mmc2.done && echo DONE' 2>/dev/null | grep -q DONE; then
    done_ok=1; break
  fi
done
say "dev marker seen=$done_ok"
timeout 15 python3 "$K" --port 4444 'cat /dev/mmc2.log' > "$OUT/mmc2.log" 2>/dev/null
say "tmpfs log bytes=$(wc -c < "$OUT/mmc2.log" 2>/dev/null || echo 0)"

if grep -q "RESTORE FAILED" "$OUT/mmc2.log" 2>/dev/null; then
  say "RESTORE FAILED -- stop, power cycle needed; not touching /data"
  exit 5
fi

# Fallback: the /data marker only exists after a verified restore.
have_data=0
if adb shell 'test -f /data/local/tmp/mmc2.done' 2>/dev/null; then have_data=1; fi
say "data marker=$have_data"
if [ "$done_ok" = 0 ] && [ "$have_data" = 0 ]; then
  say "no completion marker; aborting"
  exit 4
fi

for f in bootlun_0.bin bootlun_34.bin bootlun_8151.bin mmc2.okmap mmc2.done; do
  adb pull "/data/local/tmp/$f" "$OUT/$f" >/dev/null 2>&1 || say "pull $f failed"
done
if [ -s "$OUT/mmc2.okmap" ] && [ -s "$OUT/bootlun_34.bin" ]; then
  say "post_root2 complete"
  exit 0
fi
say "pull incomplete"
exit 3
