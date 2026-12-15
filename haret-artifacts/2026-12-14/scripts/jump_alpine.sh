#!/bin/bash
cd /home/dev/deeps/keyone-re || exit 1
for a in $(seq 1 10); do
  echo "=== attempt $a $(date +%T)"
  ok=0
  for i in $(seq 1 150); do
    [ "$(timeout 4 adb shell getprop sys.boot_completed 2>/dev/null | tr -d '\r')" = 1 ] && { ok=1; break; }
    sleep 2
  done
  if [ $ok = 0 ]; then echo "no boot $(date +%T)"; sleep 10; continue; fi
  echo "boot ok $(date +%T)"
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
        echo "SIG-PATCH OK $(date +%T)"
        adb push kernel/abY299/arch/arm64/boot/Image /data/local/tmp/haret/Image 2>&1 | tail -1
        adb push /tmp/haret/alpine/t2a.dtb /data/local/tmp/haret/t2.dtb 2>&1 | tail -1
        adb push /tmp/st3mod/st3_sig.ko /data/local/tmp/st3.ko 2>&1 | tail -1
        adb push /tmp/haret/alpine-initramfs.cpio.gz /data/local/tmp/haret/initrd.gz 2>&1 | tail -1
        timeout 20 python3 tools/kone.py --timeout 15 'rmmod prw 2>/dev/null; /system/bin/insmod /data/local/tmp/prw.ko pa=0x9FF00000 len=2208; dmesg | grep prw: | tail -1' 2>&1 | tail -1
        timeout 20 python3 tools/kone.py --timeout 15 'rmmod prw 2>/dev/null; /system/bin/insmod /data/local/tmp/prw.ko pa=0xA00F0000 len=688; dmesg | grep prw: | tail -1' 2>&1 | tail -1
        timeout 40 python3 tools/kone.py --timeout 30 'sync; echo 3 > /proc/sys/vm/drop_caches; for i in 1 2 3 4 5 6 7; do echo 0 > /sys/devices/system/cpu/cpu$i/online 2>/dev/null; done' 2>&1 | tail -1
        echo "JUMP $(date +%T)"
        timeout 40 python3 tools/kone.py --timeout 30 'rmmod st3 2>/dev/null; /system/bin/insmod /data/local/tmp/st3.ko dry=0 2>&1; echo rc=$?; dmesg | grep -iE "st3|module" | tail -3' 2>&1 | tail -6
        echo "END $(date +%T)"
        exit 0
        ;;
      *)
        echo "bad window, rebooting $(date +%T)"
        ;;
    esac
  else
    echo "no root, rebooting $(date +%T)"
  fi
  adb reboot 2>/dev/null
  sleep 15
done
echo "GAVE UP $(date +%T)"
exit 2
