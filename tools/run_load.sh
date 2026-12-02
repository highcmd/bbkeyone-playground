#!/bin/bash
# Run loader-probe cycles until the client reaches start_app; then stop.
cd /home/dev/deeps/keyone-re || exit 1
MAX=${1:-6}
for i in $(seq 1 "$MAX"); do
  echo "########## LOAD ITER $i $(date) ##########"
  bash tools/win_cycle_load.sh > "/tmp/load_$i.log" 2>&1
  echo "load iter $i rc=$?"
  timeout 200 adb wait-for-device >/dev/null 2>&1
  adb shell 'cat /data/local/tmp/client.log 2>/dev/null' > "/tmp/load_client_$i.log" 2>&1
  grep -aE ">>>> GE|signal setuid|entering start_app|start try|start\(|Loading image|already loaded|not loaded|ION mem|send cmd" "/tmp/load_$i.log" | tail -25
  if grep -qaE "start\(|start try" "/tmp/load_$i.log"; then echo LOAD_PROBE_DONE; break; fi
done
echo "########## LOAD DRIVER DONE $(date) ##########"
tail -60 "/tmp/load_$i.log" 2>/dev/null
