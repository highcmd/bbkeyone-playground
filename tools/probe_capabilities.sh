#!/usr/bin/env bash
# Collect capability / research facts for the TEE-vs-degoogle decision.
# Usage (one line, from a terminal or with the "!" prefix):
#   bash /home/dev/deeps/keyone-re/tools/probe_capabilities.sh
# Results land in /tmp/probe.out.
set -u
OUT=/tmp/probe.out
{
  echo "== date =="; date
  echo "== getenforce =="; adb shell getenforce
  echo "== uname =="; adb shell uname -a
  echo "== config =="
  adb shell 'zcat /proc/config.gz 2>/dev/null | grep -E "CONFIG_MODULE_SIG|CONFIG_MODVERSIONS|CONFIG_MODULE_UNLOAD|CONFIG_KEXEC|CONFIG_SECURITY_SELINUX|CONFIG_DM_VERITY|CONFIG_ANDROID_VERITY|CONFIG_MODULES"'
  echo "== modules_disabled =="; adb shell cat /proc/sys/kernel/modules_disabled 2>&1
  echo "== cmdline =="; adb shell cat /proc/cmdline 2>&1
  echo "== devices =="; adb shell 'ls -l /dev/qseecom /dev/ion /dev/kgsl-3d0 2>&1'
  echo "== partitions =="; adb shell 'ls -l /dev/block/bootdevice/by-name 2>&1 | head -40'
  echo "== mounts =="; adb shell 'mount 2>/dev/null | grep -E "system|vendor|data|verity"'
  echo "== kgsl procs =="; adb shell 'ps -A -o USER,PID,NAME 2>/dev/null | grep kgsl'
  echo "== proof =="; adb shell 'cat /data/local/tmp/root_proof 2>&1'
  echo "== root_id =="; adb shell 'cat /data/local/tmp/root_id.txt 2>&1'
  echo "== nc =="
  adb shell 'which nc 2>&1; echo "---"; echo id | toybox nc 127.0.0.1 4444 2>&1 | head -5'
} > "$OUT" 2>&1
echo "wrote $OUT"
