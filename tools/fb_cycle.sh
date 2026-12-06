#!/bin/bash
# Every ~10 min: adb reboot bootloader -> fastboot reboot -> wait adb.
D=/home/dev/.claude/jobs/149abd58/tmp
L=$D/fb_cycle.log
while [ ! -f "$D/STOP" ]; do
  sleep 600
  [ -f "$D/STOP" ] && break
  if timeout 8 adb devices 2>/dev/null | grep -q "device$"; then
    echo "$(date +%H:%M:%S) bootloader round-trip" >> "$L"
    timeout 20 adb reboot bootloader >/dev/null 2>&1
    for i in $(seq 1 30); do timeout 5 fastboot devices 2>/dev/null | grep -q fastboot && break; sleep 2; done
    timeout 15 fastboot reboot >/dev/null 2>&1
    echo "$(date +%H:%M:%S) rebooted to Android" >> "$L"
  fi
done
