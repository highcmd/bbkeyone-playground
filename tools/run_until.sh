#!/bin/bash
# Repeatedly run win_cycle.sh. After each cycle (even one whose device
# rebooted), wait for the device and inspect the persisted client log.
# Stop when the 0x203 write send ran (C-cmd203-write) or, failing that,
# when the client at least entered start_app.
cd /home/dev/deeps/keyone-re || exit 1
MAX=${1:-6}
for i in $(seq 1 "$MAX"); do
  echo "########## ITER $i $(date) ##########"
  bash tools/win_cycle.sh > "/tmp/iter_$i.log" 2>&1
  echo "iter $i rc=$?"
  timeout 200 adb wait-for-device >/dev/null 2>&1 || { echo NO_DEVICE_POST; continue; }
  adb shell 'cat /data/local/tmp/client.log 2>/dev/null; echo "--- client2:"; cat /data/local/tmp/client2.log 2>/dev/null' > "/tmp/client_$i.log" 2>&1
  echo "---- client$i summary ----"
  grep -aE "signal setuid|TA wait|entering start_app|start try|start\(keymaster|km-write payload|A-invalid-cmd|B-cmd203|C-cmd203|resp\[|send cmd" "/tmp/client_$i.log" | tail -40
  if grep -qa "C-cmd203-write" "/tmp/client_$i.log"; then echo "FOUND_C"; break; fi
  if grep -qa "entering start_app" "/tmp/client_$i.log"; then echo "FOUND_START"; break; fi
done
echo "########## DRIVER DONE $(date) ##########"
echo "---- final client log ----"
cat "/tmp/client_$i.log" 2>/dev/null | tail -80
