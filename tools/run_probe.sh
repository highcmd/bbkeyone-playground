#!/bin/bash
# Run probe cycles until the fingerprint probes execute (root window won),
# then stop and dump the client logs.
cd /home/dev/deeps/keyone-re || exit 1
MAX=${1:-8}
for i in $(seq 1 "$MAX"); do
  echo "########## PROBE ITER $i $(date) ##########"
  bash tools/win_cycle_probe.sh > "/tmp/probe_$i.log" 2>&1
  echo "probe iter $i rc=$?"
  timeout 200 adb wait-for-device >/dev/null 2>&1
  adb shell 'cat /data/local/tmp/client_lk.log 2>/dev/null; echo "---BB---"; cat /data/local/tmp/client_bb.log 2>/dev/null' > "/tmp/probe_clients_$i.log" 2>&1
  grep -aE ">>>> GE|signal setuid|entering start_app|start try|start\(|FP[0-9a-f]{3}|resp\[" "/tmp/probe_clients_$i.log" | tail -50
  if grep -qa "FP20f-len0" "/tmp/probe_clients_$i.log"; then
    echo "PROBES_DONE"
    break
  fi
done
echo "########## PROBE DRIVER DONE $(date) ##########"
tail -120 "/tmp/probe_clients_$i.log" 2>/dev/null
