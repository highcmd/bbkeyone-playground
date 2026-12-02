#!/bin/bash
# Second phase on an already-Permissive, pre-client-armed device.
cd /home/dev/deeps/keyone-re || exit 1
echo "=== stage2 start $(date) ==="
timeout 300 adb shell 'cd /data/local/tmp && ./ghostlock-dump' 2>&1 | tail -30
echo "--- client ---"
timeout 90 adb shell 'sleep 30; cat /data/local/tmp/client.log 2>&1; echo "--- state:"; getenforce' 2>&1
echo "--- qseecom logcat ---"
timeout 30 adb shell 'logcat -d 2>/dev/null | grep -iE "QSEECOMAPI|QSEECom|Loading image|start_app|app_load|ION mem" | tail -40' 2>&1
echo "=== stage2 end $(date) ==="
