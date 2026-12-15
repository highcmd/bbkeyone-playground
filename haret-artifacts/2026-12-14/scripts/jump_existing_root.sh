#!/bin/bash
# Use an ALREADY OPEN root window (kone.py) to push and jump. No boot/exploit dance.
set -u
cd /home/dev/deeps/keyone-re || exit 1
DTB=${1:-/tmp/haret/alpine/t2a2.dtb}
INITRD=${2:-/tmp/haret/alpine-initramfs2.cpio.gz}
if ! timeout 6 python3 tools/kone.py --check >/dev/null 2>&1; then
  echo "NO-ROOT-WINDOW"; exit 1
fi
adb push kernel/abY299/arch/arm64/boot/Image /data/local/tmp/haret/Image 2>&1 | tail -1
adb push "$DTB" /data/local/tmp/haret/t2.dtb 2>&1 | tail -1
adb push /tmp/st3mod/st3_sig.ko /data/local/tmp/st3.ko 2>&1 | tail -1
adb push "$INITRD" /data/local/tmp/haret/initrd.gz 2>&1 | tail -1
timeout 20 python3 tools/kone.py --timeout 15 'rmmod prw 2>/dev/null; /system/bin/insmod /data/local/tmp/prw.ko pa=0x9FF00000 len=2208; dmesg | grep prw: | tail -1' 2>&1 | tail -1
timeout 20 python3 tools/kone.py --timeout 15 'rmmod prw 2>/dev/null; /system/bin/insmod /data/local/tmp/prw.ko pa=0xA00F0000 len=688; dmesg | grep prw: | tail -1' 2>&1 | tail -1
timeout 40 python3 tools/kone.py --timeout 30 'sync; echo 3 > /proc/sys/vm/drop_caches; for i in 1 2 3 4 5 6 7; do echo 0 > /sys/devices/system/cpu/cpu$i/online 2>/dev/null; done' 2>&1 | tail -1
echo "JUMP $(date +%T)"
timeout 40 python3 tools/kone.py --timeout 30 'rmmod st3 2>/dev/null; /system/bin/insmod /data/local/tmp/st3.ko dry=0 2>&1; echo rc=$?; dmesg | grep -iE "st3|module" | tail -3' 2>&1 | tail -6
echo "END $(date +%T)"
