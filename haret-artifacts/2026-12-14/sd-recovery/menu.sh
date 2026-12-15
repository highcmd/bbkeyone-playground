#!/bin/sh
PATH=/bin:/sbin:/usr/bin:/usr/sbin
export PATH
clear 2>/dev/null
while true; do
  echo "=============================================="
  echo "  HARET SD RECOVERY  (eMMC disabled in DTB)"
  echo "  SD card mounted at /sdcard"
  echo "=============================================="
  echo "  1) Shell (sh -i)"
  echo "  2) List SD root (/sdcard)"
  echo "  3) Partitions + free space"
  echo "  4) Copy on SD: cp -a /sdcard/<src> /sdcard/<dst>"
  echo "  5) Reboot"
  echo "  6) Clear screen"
  printf "Choice: "
  read c
  echo
  case "$c" in
    1) sh -i ;;
    2) ls -la /sdcard 2>&1 | head -40; printf "\nPress Enter..."; read x ;;
    3) cat /proc/partitions 2>&1; echo; df -h /sdcard 2>&1; printf "\nPress Enter..."; read x ;;
    4) printf "src (relative to /sdcard): "; read a; printf "dst (relative to /sdcard): "; read b; if [ -n "$a" ] && [ -n "$b" ]; then if cp -a "/sdcard/$a" "/sdcard/$b" 2>&1; then echo "COPIED OK"; else echo "COPY FAILED"; fi; else echo "cancelled"; fi; printf "\nPress Enter..."; read x ;;
    5) sync; echo "rebooting..."; sleep 1; reboot -f ;;
    6) clear 2>/dev/null ;;
    *) echo "unknown choice"; sleep 1 ;;
  esac
  clear 2>/dev/null
done
