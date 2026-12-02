#!/usr/bin/env bash
# Read-only TEE / bootloader recon through the running root shell.
# Commands are streamed over the listener socket (no device-side script,
# because BlackBerry BIDE/LSM returns EPERM for exec from /data).
# Usage (one line): bash /home/dev/deeps/keyone-re/tools/probe_tee.sh
# Output: /tmp/tee.out
set -u
OUT=/tmp/tee.out
{
  echo 'echo "== id =="; id'
  echo 'echo "== script file perms =="; ls -l /data/local/tmp/tee_probe.sh 2>&1; cat /data/local/tmp/tee_probe.sh 2>&1 | head -2'
  echo 'echo "== cmdline =="; cat /proc/cmdline 2>&1'
  echo 'echo "== props =="; getprop | grep -iE "boot|verity|verif|lock|tee|qsee|secure|vbmeta|wlv" | head -80'
  echo 'echo "== firmware dirs =="; for d in /firmware/image /system/vendor/firmware /vendor/firmware /system/etc/firmware; do echo "-- $d"; ls -l "$d" 2>/dev/null | head -60; done'
  echo 'echo "== dmesg =="; dmesg 2>/dev/null | grep -iE "qsee|trustzone|tz |secure|keymaster|cmnlib|authboot" | tail -60'
  echo 'echo "== devices =="; ls -l /dev/qseecom /dev/ion /dev/kgsl-3d0 2>&1'
  echo 'echo "== done =="'
  echo 'exit'
} | adb shell 'toybox nc 127.0.0.1 4444' > "$OUT" 2>&1
echo "wrote $OUT"
