#!/bin/bash
# Safe fpctzapp session: settle -> stage1 (permissive) -> arm qsee3
# --wait-signal $QSEE_MODE -> stage2 root window -> pull fpc_*.txt.
# No keymaster fuzz phases; the qsee3 fpc mode runs only fpc_real_probe
# (safe allowlist; hfpc_fuzz must NOT be present for the first session).
cd /home/dev/deeps/keyone-re || exit 1
UPTIME_MIN=${UPTIME_MIN:-150}
QSEE_MODE=${QSEE_MODE:---fpc}
GATE_MAX=${GATE_MAX:-20}
echo "=== fpc_session start $(date) uptime_min=$UPTIME_MIN gate=$GATE_MAX ==="
timeout 120 adb wait-for-device || { echo NO_DEVICE; exit 2; }

adb push tools/qsee_client /data/local/tmp/qsee3 >/dev/null || echo PUSH_QSEE_FAIL
adb push tools/wait_mem.sh /data/local/tmp/wait_mem.sh >/dev/null || echo PUSH_MEM_FAIL
adb push exploits/root-key1/bin/ghostlock-selinux /data/local/tmp/ghostlock-selinux >/dev/null || echo PUSH_SELINUX_FAIL
adb push exploits/root-key1/bin/ghostlock-rootsh /data/local/tmp/ghostlock-rootsh >/dev/null || echo PUSH_ROOTSH_FAIL
adb push exploits/root-key1/bin/ghostlock-rootsh2 /data/local/tmp/ghostlock-rootsh2 >/dev/null || echo PUSH_ROOTSH2_FAIL
adb push exploits/root-key1/bin/ghostlock-capA /data/local/tmp/ghostlock-capA >/dev/null || echo PUSH_CAPA_FAIL
timeout 30 adb shell 'chmod 755 /data/local/tmp/qsee3 /data/local/tmp/ghostlock-selinux /data/local/tmp/ghostlock-rootsh /data/local/tmp/ghostlock-rootsh2 /data/local/tmp/ghostlock-capA; chmod 644 /data/local/tmp/wait_mem.sh'
timeout 120 adb shell 'i=0; while [ $i -lt 110 ]; do [ "$(getprop sys.boot_completed)" = 1 ] && break; sleep 1; i=$((i+1)); done; getprop sys.boot_completed'
timeout 30 adb shell 'touch /data/local/tmp/hfpc_on; rm -f /data/local/tmp/ghost_written /data/local/tmp/fpc_client.log /data/local/tmp/client_pid /data/local/tmp/fpc_*.txt /data/local/tmp/root_go /data/local/tmp/selinux.log; sync'

echo "--- settle (uptime >= $UPTIME_MIN) ---"
timeout 300 adb shell "i=0; while [ \$i -lt 300 ]; do u=\$(cut -d. -f1 /proc/uptime); [ \$u -ge $UPTIME_MIN ] && break; sleep 1; i=\$((i+1)); done; cat /proc/uptime"
echo "--- gate ---"
timeout 400 adb shell "sh /data/local/tmp/wait_mem.sh 45000 $GATE_MAX" 2>&1 | tail -3

echo "--- stage1 ---"
GW=""; GE=""; LOST=0; WON=0
S1MAX=${S1_MAX:-5}
for S1 in $(seq 1 "$S1MAX"); do
  timeout 30 adb shell 'nohup /data/local/tmp/ghostlock-selinux > /data/local/tmp/selinux.log 2>&1 &'
  for i in $(seq 1 30); do
    st=$(timeout 6 adb get-state 2>/dev/null | tr -d '\r')
    if [ "$st" != "device" ]; then
      sleep 3
      st=$(timeout 8 adb get-state 2>/dev/null | tr -d '\r')
      if [ "$st" != "device" ]; then LOST=1; break; fi
    fi
    GW=$(timeout 6 adb shell '[ -f /data/local/tmp/ghost_written ] && echo yes' 2>/dev/null | tr -d '\r')
    GE=$(timeout 6 adb shell getenforce 2>/dev/null | tr -d '\r')
    [ "$GW" = "yes" ] && [ "$GE" = "Permissive" ] && { WON=1; break; }
    if [ $((i % 3)) -eq 0 ]; then
      alive=$(timeout 6 adb shell "pidof ghostlock-selinux 2>/dev/null | wc -l" 2>/dev/null | tr -d '\r')
      [ "$alive" = "0" ] && { echo ">> selinux exploit exited without win (launch $S1)"; break; }
    fi
    sleep 2
  done
  [ "$LOST" = "1" ] && break
  [ "$WON" = "1" ] && break
  timeout 10 adb shell 'pkill -f ghostlock-selinux 2>/dev/null; true' >/dev/null 2>&1
  sleep 2
done
echo ">>>> GE=[$GE] GW=[$GW] lost=$LOST won=$WON"
if [ "$LOST" = "1" ]; then echo STAGE1_REBOOT; exit 5; fi
if [ "$WON" != "1" ]; then
  echo NO_WIN
  timeout 20 adb shell "pkill -f /data/local/tmp/qsee3 2>/dev/null; true" >/dev/null 2>&1
  exit 3
fi

echo "--- arm fpc client ---"
timeout 30 adb shell "nohup env LD_LIBRARY_PATH=/vendor/lib64:/system/lib64 /data/local/tmp/qsee3 --wait-signal $QSEE_MODE > /data/local/tmp/fpc_client.log 2>&1 &"
timeout 20 adb shell 'i=0; while [ $i -lt 50 ]; do [ -s /data/local/tmp/client_pid ] && break; sleep 0.2; i=$((i+1)); done; echo armed'

echo "--- stage2 ---"
S2_OK=0
for BIN in ghostlock-capA ghostlock-rootsh2; do
  adb shell "cd /data/local/tmp && rm -f root_go; nohup ./$BIN > /data/local/tmp/$BIN.log 2>&1 &" >/dev/null 2>&1
  echo ">> launched $BIN"
  for i in $(seq 1 75); do
    st=$(timeout 6 adb get-state 2>/dev/null | tr -d '\r')
    if [ "$st" != "device" ]; then sleep 3; st=$(timeout 8 adb get-state 2>/dev/null | tr -d '\r'); [ "$st" = "device" ] || { echo ">> device lost"; break; }; fi
    r=$(timeout 6 adb shell 'grep -q "signal setuid ok=1" /data/local/tmp/fpc_client.log 2>/dev/null && echo yes' 2>/dev/null | tr -d '\r')
    [ "$r" = "yes" ] && { S2_OK=1; break; }
    if [ $((i % 3)) -eq 0 ]; then
      alive=$(timeout 6 adb shell "pidof $BIN 2>/dev/null | wc -l" 2>/dev/null | tr -d '\r')
      [ "$alive" = "0" ] && { echo ">> $BIN exited without root"; break; }
    fi
    sleep 2
  done
  [ "$S2_OK" = 1 ] && break
done
echo ">>>> STAGE2_OK=$S2_OK"

if [ "$S2_OK" = 1 ]; then
  echo "--- wait fpc log ---"
  for i in $(seq 1 60); do
    n=$(timeout 6 adb shell 'ls /data/local/tmp/fpc_*.txt 2>/dev/null | wc -l' 2>/dev/null | tr -d '\r')
    [ -n "$n" ] && [ "$n" -ge 1 ] && break
    sleep 2
  done
fi
timeout 20 adb shell 'ls -l /data/local/tmp/fpc_*.txt /data/local/tmp/fpc_client.log 2>/dev/null' | tr -d '\r'
timeout 20 adb shell 'ls /data/local/tmp/fpc_*.txt 2>/dev/null' | tr -d '\r' | while read f; do [ -n "$f" ] && timeout 60 adb pull "$f" "/tmp/$(basename "$f")" >/dev/null 2>&1; done
timeout 30 adb pull /data/local/tmp/fpc_client.log /tmp/fpc_client.log >/dev/null 2>&1
echo "=== host fpc logs ==="
ls -l /tmp/fpc_*.txt /tmp/fpc_client.log 2>/dev/null
echo "=== fpc_session end $(date) ==="
if ls /tmp/fpc_[0-9]*.txt >/dev/null 2>&1 || ls /tmp/fpc_inj_[0-9]*.txt >/dev/null 2>&1 || ls /tmp/fpc_enr_[0-9]*.txt >/dev/null 2>&1; then exit 0; fi
exit 6
