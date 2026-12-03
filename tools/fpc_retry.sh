#!/bin/bash
# Retry loop around fpc_session.sh: the GhostLock exploit is stochastic
# and often panics/reboots. After each reboot the device sits at the FBE
# lock screen until the owner unlocks it; adb wait-for-device blocks
# until then, so the loop resumes automatically.
cd /home/dev/deeps/keyone-re || exit 1
MAX=${MAX:-12}
rm -f /tmp/fpc_[0-9]*.txt /tmp/fpc_inj_[0-9]*.txt /tmp/fpc_enr_[0-9]*.txt /tmp/fpc_client.log
for i in $(seq 1 "$MAX"); do
  echo "=== fpc attempt $i/$MAX $(date) ==="
  bash tools/fpc_session.sh
  rc=$?
  echo "attempt $i rc=$rc"
  if ls /tmp/fpc_[0-9]*.txt >/dev/null 2>&1 || ls /tmp/fpc_inj_[0-9]*.txt >/dev/null 2>&1 || ls /tmp/fpc_enr_[0-9]*.txt >/dev/null 2>&1; then echo FPC_OK; exit 0; fi
  # Fresh boot for the next attempt: once the boot is in the PathTrust
  # compromised state, /data exec is blocked for everything, stage1/2
  # cannot run, and a failed attempt does not always panic. Reboot
  # explicitly and wait for a working adb shell (no lock on this unit).
  timeout 15 adb reboot >/dev/null 2>&1 || true
  for _w in $(seq 1 140); do
    if adb shell 'echo ok' 2>/dev/null | grep -q ok; then break; fi
    sleep 3
  done
  sleep 3
done
echo FPC_GAVE_UP
exit 4
