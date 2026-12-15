#!/bin/bash
# Get a sig-patched root window and read the markers + console.
cd /home/dev/deeps/keyone-re || exit 1
for a in $(seq 1 10); do
  echo "=== read attempt $a $(date +%T)"
  ok=0
  for i in $(seq 1 150); do
    [ "$(timeout 4 adb shell getprop sys.boot_completed 2>/dev/null | tr -d '\r')" = 1 ] && { ok=1; break; }
    sleep 2
  done
  if [ $ok = 0 ]; then echo "no boot"; sleep 10; continue; fi
  sleep 60
  adb push /tmp/kgsl-a64-rootscan /data/local/tmp/ >/dev/null 2>&1
  adb shell 'nohup env ALIAS=1 START=0x90000000 END=0xB0000000 /data/local/tmp/kgsl-a64-rootscan > /data/local/tmp/exp.out 2>&1 &'
  adb forward tcp:4444 tcp:4444 >/dev/null 2>&1
  got=0
  for i in $(seq 1 120); do
    if timeout 4 python3 tools/kone.py --check >/dev/null 2>&1; then got=1; break; fi
    sleep 4
  done
  if [ $got = 1 ]; then
    PRO=$(timeout 6 adb shell 'grep "prologue=" /data/local/tmp/exp.out | tail -1' 2>/dev/null | tr -d '\r')
    echo "prologue: $PRO"
    case "$PRO" in
      *a9b67bfd*)
        echo "READBACK $(date +%T)"
        bash /tmp/readback2.sh
        bash /tmp/dump_console.sh
        exit 0
        ;;
      *) echo "bad window, rebooting $(date +%T)" ;;
    esac
  else
    echo "no root, rebooting $(date +%T)"
  fi
  adb reboot bootloader 2>/dev/null; sleep 8; timeout 20 fastboot reboot >/dev/null 2>&1
  sleep 15
done
echo "GAVE UP $(date +%T)"
exit 2
