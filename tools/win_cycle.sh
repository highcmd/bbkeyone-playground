#!/bin/bash
# Cycle: boot -> memory gate -> stage1; on Permissive arm the pre-started
# QSEECom client, run stage2 (no post-root dump), retry stage2 once in-boot.
cd /home/dev/deeps/keyone-re || exit 1
echo "=== cycle start $(date) ==="
timeout 300 adb wait-for-device || { echo PRE_NO_DEVICE; exit 2; }
adb push exploits/root-key1/bin/ghostlock-capA /data/local/tmp/ghostlock-capA >/dev/null || echo PUSH_A_FAIL
adb push exploits/root-key1/bin/ghostlock-capB /data/local/tmp/ghostlock-capB >/dev/null || echo PUSH_B_FAIL
adb push tools/qsee_client /data/local/tmp/qsee3 >/dev/null || echo PUSH_QSEE_FAIL
adb push tools/wait_mem.sh /data/local/tmp/wait_mem.sh >/dev/null || echo PUSH_MEM_FAIL
adb push pull/payload_devinfo.bin /data/local/tmp/payload.bin >/dev/null || echo PUSH_PAYLOAD_FAIL
adb push pull/payload_template.bin /data/local/tmp/payload2.bin >/dev/null || echo PUSH_PAYLOAD2_FAIL
adb push pull/payload_template.bin /data/local/tmp/payload2.bin >/dev/null || echo PUSH_PAYLOAD2_FAIL
adb push pull/payload_template.bin /data/local/tmp/payload2.bin >/dev/null || echo PUSH_PAYLOAD2_FAIL
adb push pull/payload_template.bin /data/local/tmp/payload2.bin >/dev/null || echo PUSH_PAYLOAD2_FAIL
adb push pull/payload_template.bin /data/local/tmp/payload2.bin >/dev/null || echo PUSH_PAYLOAD2_FAIL
adb push pull/payload_template.bin /data/local/tmp/payload2.bin >/dev/null || echo PUSH_PAYLOAD2_FAIL
adb push pull/payload_template.bin /data/local/tmp/payload2.bin >/dev/null || echo PUSH_PAYLOAD2_FAIL
adb shell 'chmod 755 /data/local/tmp/ghostlock-capA /data/local/tmp/ghostlock-capB /data/local/tmp/qsee3; chmod 644 /data/local/tmp/wait_mem.sh /data/local/tmp/payload.bin /data/local/tmp/payload2.bin /data/local/tmp/payload2.bin /data/local/tmp/payload2.bin /data/local/tmp/payload2.bin /data/local/tmp/payload2.bin /data/local/tmp/payload2.bin /data/local/tmp/payload2.bin; ls -l /data/local/tmp/ghostlock-capA /data/local/tmp/ghostlock-capB /data/local/tmp/qsee3 /data/local/tmp/payload.bin'
adb reboot
timeout 300 adb wait-for-device || { echo POST_NO_DEVICE; exit 2; }
timeout 90 adb shell 'for i in $(seq 1 60); do [ "$(getprop sys.boot_completed)" = 1 ] && break; sleep 1; done; getprop sys.boot_completed'
adb shell 'rm -f /data/local/tmp/ghost_written /data/local/tmp/selinux.log /data/local/tmp/client_pid /data/local/tmp/client.log /data/local/tmp/client2.log /data/local/tmp/kmsg.log /data/local/tmp/root_go /data/local/tmp/walk1_done /data/local/tmp/.cap_a /data/local/tmp/.cap_b /data/local/tmp/.ghostlock_t; sync'
echo "--- gate ---"
timeout 330 adb shell 'sh /data/local/tmp/wait_mem.sh 45000 100' 2>&1 | tail -6
echo "--- stage1 ---"
adb shell 'nohup /data/local/tmp/ghostlock-selinux > /data/local/tmp/selinux.log 2>&1 &'
timeout 95 adb shell 'for i in $(seq 1 60); do [ -f /data/local/tmp/ghost_written ] && break; sleep 1; done; getenforce' 2>&1 | tail -2
GE=$(timeout 25 adb shell getenforce 2>/dev/null | tr -d '\r')
echo ">>>> GE=[$GE]"
if [ "$GE" != "Permissive" ]; then echo NO_WIN; exit 3; fi

arm_client() {   # $1 = device log path
  adb shell "rm -f /data/local/tmp/client_pid; nohup env LD_LIBRARY_PATH=/vendor/lib64:/system/lib64 /data/local/tmp/qsee3 --wait-signal --ta-wait 0 --path /firmware/image --name keymaster --start-size 65536 --km-write --km-inline --dev /data/local/tmp/payload.bin --dev2 /data/local/tmp/payload2.bin --dev2 /data/local/tmp/payload2.bin --dev2 /data/local/tmp/payload2.bin --dev2 /data/local/tmp/payload2.bin --dev2 /data/local/tmp/payload2.bin --dev2 /data/local/tmp/payload2.bin --dev2 /data/local/tmp/payload2.bin > '$1' 2>&1 &"
  timeout 20 adb shell 'for i in $(seq 1 50); do [ -s /data/local/tmp/client_pid ] && break; sleep 0.2; done; echo -n pid=; cat /data/local/tmp/client_pid 2>&1; echo'
}

echo "--- stage2 attempt A (.cap_a, no ROOT_DUMP) ---"
arm_client /data/local/tmp/client.log
timeout 220 adb shell 'cd /data/local/tmp && ./ghostlock-capA' 2>&1 | tail -10
timeout 45 adb shell 'for i in $(seq 1 32); do grep -q "T204-milestone4" /data/local/tmp/client.log 2>/dev/null && break; grep -q "inline skipped" /data/local/tmp/client.log 2>/dev/null && break; grep -q "start(keymaster" /data/local/tmp/client.log 2>/dev/null && break; sleep 1; done; sleep 3; grep -E "signal setuid|entering start_app|start try|start\(keymaster|qsecom|ion snapshot|new ion|A-invalid-cmd|C1-pad|C2-pad|C3-pad|C4-pad|T204|T200|inline skipped|resp\[" /data/local/tmp/client.log' 2>&1
if adb shell 'grep -q "start(keymaster" /data/local/tmp/client.log' 2>/dev/null; then
  echo STAGE2_START_A
elif adb shell 'grep -q "signal setuid ok=1" /data/local/tmp/client.log' 2>/dev/null; then
  echo STAGE2_WIN_A
elif [ "$(adb get-state 2>/dev/null)" != "device" ]; then
  echo STAGE2_CRASH_A
else
  echo "--- stage2 attempt B (.cap_b) ---"
  adb shell 'rm -f /data/local/tmp/client_pid'
  arm_client /data/local/tmp/client2.log
  timeout 220 adb shell 'cd /data/local/tmp && ./ghostlock-capB' 2>&1 | tail -10
  timeout 45 adb shell 'for i in $(seq 1 32); do grep -q "T204-milestone4" /data/local/tmp/client2.log 2>/dev/null && break; grep -q "inline skipped" /data/local/tmp/client2.log 2>/dev/null && break; grep -q "start(keymaster" /data/local/tmp/client2.log 2>/dev/null && break; sleep 1; done; sleep 3; grep -E "signal setuid|entering start_app|start try|start\(keymaster|qsecom|ion snapshot|new ion|A-invalid-cmd|C1-pad|C2-pad|C3-pad|C4-pad|T204|T200|inline skipped|resp\[" /data/local/tmp/client2.log' 2>&1
  if adb shell 'grep -q "start(keymaster" /data/local/tmp/client2.log' 2>/dev/null; then echo STAGE2_START_B
  elif adb shell 'grep -q "signal setuid ok=1" /data/local/tmp/client2.log' 2>/dev/null; then echo STAGE2_WIN_B
  else echo STAGE2_MISS; fi
fi
echo "--- client log A ---"
timeout 30 adb shell 'cat /data/local/tmp/client.log 2>/dev/null' 2>&1 | tail -30
echo "--- client log B ---"
timeout 30 adb shell 'cat /data/local/tmp/client2.log 2>/dev/null' 2>&1 | tail -30
echo "--- kmsg tail ---"
timeout 30 adb shell 'tail -40 /data/local/tmp/kmsg.log 2>/dev/null' 2>&1
echo "--- logcat qsee ---"
timeout 30 adb shell 'logcat -d 2>/dev/null | grep -iE "QSEECOMAPI|Loading image|ION mem|already loaded|not loaded|devinfo|keymaster" | tail -40' 2>&1
echo "=== cycle end $(date) ==="
