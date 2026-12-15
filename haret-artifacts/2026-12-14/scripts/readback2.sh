#!/bin/bash
# Read back the 21:13 sanity-jump markers once a root window exists.
cd /home/dev/deeps/keyone-re
adb forward tcp:4444 tcp:4444 >/dev/null 2>&1
for i in $(seq 1 40); do timeout 4 python3 tools/kone.py --check >/dev/null 2>&1 && break; sleep 1; done
echo "=== markers 0x9FF00000 (markers + per-MB source sums, 816B) ==="
timeout 25 python3 tools/kone.py --timeout 20 'rmmod prd 2>/dev/null; /system/bin/insmod /data/local/tmp/prd.ko pa=0x9FF00000 len=2208; dmesg | grep "prd:" ' 2>&1 | tail -150
echo "=== trampoline 0xA00F0000 (688B) ==="
timeout 25 python3 tools/kone.py --timeout 20 'rmmod prd 2>/dev/null; /system/bin/insmod /data/local/tmp/prd.ko pa=0xA00F0000 len=688; dmesg | grep "prd:" ' 2>&1 | tail -46
echo "=== console 0x9FF80000 (128B) ==="
timeout 25 python3 tools/kone.py --timeout 20 'rmmod prd 2>/dev/null; /system/bin/insmod /data/local/tmp/prd.ko pa=0x9FF80000 len=128; dmesg | grep "prd:" ' 2>&1 | tail -12
echo "=== /cache ==="
timeout 15 python3 tools/kone.py --timeout 10 'ls -la /cache/ 2>/dev/null; echo HAret:; cat /cache/HAret_OK 2>/dev/null; echo log:; cat /cache/test.log 2>/dev/null | tail -40' 2>&1 | tail -50
echo "=== done $(date +%T)"
