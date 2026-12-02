#!/bin/bash
# Loader probe cycle: boot -> gate -> stage1; arm a QSEECom client that calls
# start_app(path,name) (userspace TA loader), then run the capable stage 2.
cd /home/dev/deeps/keyone-re || exit 1
APP=${APP:-lksecapp}
APATH=${APATH:-/data/local/tmp}
echo "=== load cycle start $(date) app=$APP path=$APATH ==="
timeout 300 adb wait-for-device || { echo PRE_NO_DEVICE; exit 2; }
adb push tools/qsee_client /data/local/tmp/qsee3 >/dev/null || echo PUSH_QSEE_FAIL
adb push tools/wait_mem.sh /data/local/tmp/wait_mem.sh >/dev/null || echo PUSH_MEM_FAIL
adb push exploits/root-key1/bin/ghostlock-capA /data/local/tmp/ghostlock-capA >/dev/null || echo PUSH_A_FAIL
adb push tz-research/artifacts/extracted/lksecapp_dev.elf /data/local/tmp/lksecapp.mdt >/dev/null 2>&1 || true
adb push autoloader_abt975/target/product/bbry_qc8953/qcbc/MBNs/keymaster.signed.mbn /data/local/tmp/keymaster.mdt >/dev/null 2>&1 || true
adb shell 'chmod 755 /data/local/tmp/qsee3 /data/local/tmp/ghostlock-capA; chmod 644 /data/local/tmp/wait_mem.sh /data/local/tmp/lksecapp.mdt /data/local/tmp/keymaster.mdt 2>/dev/null'
adb reboot
timeout 300 adb wait-for-device || { echo POST_NO_DEVICE; exit 2; }
timeout 90 adb shell 'i=0; while [ $i -lt 60 ]; do [ "$(getprop sys.boot_completed)" = 1 ] && break; sleep 1; i=$((i+1)); done'
adb shell 'rm -f /data/local/tmp/ghost_written /data/local/tmp/selinux.log /data/local/tmp/client.log /data/local/tmp/client_pid /data/local/tmp/.cap_a /data/local/tmp/.ghostlock_t; sync'
echo "--- gate ---"
timeout 330 adb shell 'sh /data/local/tmp/wait_mem.sh 45000 100' 2>&1 | tail -4
echo "--- stage1 ---"
adb shell 'nohup /data/local/tmp/ghostlock-selinux > /data/local/tmp/selinux.log 2>&1 &'
timeout 95 adb shell 'i=0; while [ $i -lt 60 ]; do [ -f /data/local/tmp/ghost_written ] && break; sleep 1; i=$((i+1)); done; getenforce' 2>&1 | tail -2
GE=$(timeout 25 adb shell getenforce 2>/dev/null | tr -d '\r')
echo ">>>> GE=[$GE]"
[ "$GE" = "Permissive" ] || { echo NO_WIN; exit 3; }
echo "--- arm loader client ($APP @ $APATH) ---"
adb shell "rm -f /data/local/tmp/client_pid; nohup env LD_LIBRARY_PATH=/vendor/lib64:/system/lib64 /data/local/tmp/qsee3 --wait-signal --ta-wait 0 --path $APATH --name $APP --start-size 65536 > /data/local/tmp/client.log 2>&1 &"
timeout 20 adb shell 'i=0; while [ $i -lt 50 ]; do [ -s /data/local/tmp/client_pid ] && break; sleep 0.2; i=$((i+1)); done; echo armed'
echo "--- stage2 capable ---"
timeout 230 adb shell 'cd /data/local/tmp && ./ghostlock-capA' 2>&1 | tail -6
timeout 80 adb shell 'sleep 15; echo "=== client"; grep -aE "signal setuid|entering start_app|start try|start\\(|send cmd|TA wait" /data/local/tmp/client.log; echo "=== logcat"; logcat -d 2>/dev/null | grep -iE "QSEECOMAPI|Loading image|ION mem|already loaded|not loaded|app_load|start_app" | tail -30' 2>&1
echo "=== load cycle end $(date) ==="
