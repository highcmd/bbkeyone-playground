#!/bin/bash
# LineageOS 15.1 build for bbb100.
# Usage: scripts/build.sh <logname> [targets...]   (default target: bacon)
L="$(cd "$(dirname "$0")/.." && pwd)"
source $L/env.sh
export HOME=$L/host/home   # Jack server keeps ~/.jack-server + ~/.jack-settings: keep them inside the workspace
$L/scripts/fix-host.sh >/dev/null
cd $L/src
source build/envsetup.sh >/dev/null
lunch lineage_bbb100-userdebug >/dev/null || { echo "lunch failed"; exit 1; }
LOG=$L/logs/$1.log; shift
start=$(date +%s)
m -j16 "${@:-bacon}" > $LOG 2>&1
rc=$?
echo "=== rc=$rc elapsed=$(( $(date +%s)-start ))s" >> $LOG
exit $rc
