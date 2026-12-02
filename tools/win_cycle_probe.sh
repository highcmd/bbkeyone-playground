#!/bin/bash
# Probe cycle: boot -> gate -> stage1; on Permissive, pre-start TWO QSEECom
# probe clients (default apps lksecapp and blackberry) that poll setuid, then
# run the capable stage 2. Both clients fingerprint commands 0x200..0x20f.
cd /home/dev/deeps/keyone-re || exit 1
APP1=${APP1:-lksecapp}
APP2=${APP2:-blackberry}
echo "=== probe cycle start $(date) apps=$APP1,$APP2 ==="
timeout 300 adb wait-for-device || { echo PRE_NO_DEVICE; exit 2; }
adb push tools/qsee_client /data/local/tmp/qsee3 >/dev/null || echo PUSH_QSEE_FAIL
adb push tools/wait_mem.sh /data/local/tmp/wait_mem.sh >/dev/null || echo PUSH_MEM_FAIL
adb push exploits/root-key1/bin/ghostlock-capA /data/local/tmp/ghostlock-capA >/dev/null || echo PUSH_A_FAIL
adb push exploits/root-key1/bin/ghostlock-capB /data/local/tmp/ghostlock-capB >/dev/null || echo PUSH_B_FAIL
adb shell 'chmod 755 /data/local/tmp/qsee3 /data/local/tmp/ghostlock-capA /data/local/tmp/ghostlock-capB; chmod 644 /data/local/tmp/wait_mem.sh'
adb reboot
timeout 300 adb wait-for-device || { echo POST_NO_DEVICE; exit 2; }
timeout 90 adb shell 'i=0; while [ $i -lt 60 ]; do [ "$(getprop sys.boot_completed)" = 1 ] && break; sleep 1; i=$((i+1)); done'
adb shell 'rm -f /data/local/tmp/ghost_written /data/local/tmp/selinux.log /data/local/tmp/client_lk.log /data/local/tmp/client_bb.log /data/local/tmp/client_pid /data/local/tmp/.cap_a /data/local/tmp/.cap_b /data/local/tmp/.ghostlock_t /data/local/tmp/.rootsh /data/local/tmp/rootshell_up; sync'
echo "--- gate ---"
timeout 330 adb shell 'sh /data/local/tmp/wait_mem.sh 45000 100' 2>&1 | tail -4
echo "--- stage1 ---"
adb shell 'nohup /data/local/tmp/ghostlock-selinux > /data/local/tmp/selinux.log 2>&1 &'
timeout 95 adb shell 'i=0; while [ $i -lt 60 ]; do [ -f /data/local/tmp/ghost_written ] && break; sleep 1; i=$((i+1)); done; getenforce' 2>&1 | tail -2
GE=$(timeout 25 adb shell getenforce 2>/dev/null | tr -d '\r')
echo ">>>> GE=[$GE]"
[ "$GE" = "Permissive" ] || { echo NO_WIN; exit 3; }

arm(){ # $1 app  $2 log
  adb shell "nohup env LD_LIBRARY_PATH=/vendor/lib64:/system/lib64 /data/local/tmp/qsee3 --wait-signal --ta-wait 0 --path /firmware/image --name $1 --start-size 65536 --km-fingerprint > $2 2>&1 &"
}
echo "--- arm probes ---"
arm "$APP1" /data/local/tmp/client_lk.log
sleep 1
arm "$APP2" /data/local/tmp/client_bb.log
timeout 20 adb shell 'i=0; while [ $i -lt 50 ]; do [ -s /data/local/tmp/client_pid ] && break; sleep 0.2; i=$((i+1)); done; echo armed'
echo "--- stage2 capable ---"
timeout 230 adb shell 'cd /data/local/tmp && ./ghostlock-capA' 2>&1 | tail -8
timeout 50 adb shell 'sleep 20; echo "=== lk"; grep -aE "signal setuid|entering start_app|start try|start\\(|FP[0-9a-f]{3}|resp\\[" /data/local/tmp/client_lk.log 2>/dev/null; echo "=== bb"; grep -aE "signal setuid|entering start_app|start try|start\\(|FP[0-9a-f]{3}|resp\\[" /data/local/tmp/client_bb.log 2>/dev/null' 2>&1
echo "=== probe cycle end $(date) ==="
