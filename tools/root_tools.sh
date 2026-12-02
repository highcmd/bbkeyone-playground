#!/system/bin/sh
# On-device root toolkit. Run from the transient root shell with:
#   sh /data/local/tmp/root_tools.sh <cmd> [args]
# Uses system binaries only (exec of /data is blocked after root).
D=/dev/block/bootdevice/by-name
case "$1" in
  id) id ;;
  info)
    getprop ro.build.fingerprint; getprop ro.boot.flash.locked
    getenforce; uptime; uname -a; cat /proc/version
    ;;
  dump)
    [ -n "$2" ] || { echo "usage: $0 dump <partition>"; exit 2; }
    dd if="$D/$2" of="/data/local/tmp/$2.img" bs=4096 2>&1
    sync; ls -l "/data/local/tmp/$2.img"
    ;;
  cat)
    [ -n "$2" ] || { echo "usage: $0 cat <partition> [bytes]"; exit 2; }
    dd if="$D/$2" bs=1 count="${3:-4096}" 2>/dev/null | od -An -tx1 | head -64
    ;;
  mounts) mount ;;
  dmesg) dmesg | tail -n "${2:-50}" ;;
  ls) ls -l "${2:-/data/local/tmp}" ;;
  sh) shift; exec /system/bin/sh -c "$*" ;;
  *)
    echo "usage: $0 {id|info|dump <part>|cat <part> [n]|mounts|dmesg [n]|ls <path>|sh '<cmd>'}"
    ;;
esac
