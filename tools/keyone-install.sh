#!/bin/bash
# Push the persistent on-device root tooling to /data/local/tmp.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
T=/data/local/tmp
adb wait-for-device
for f in \
  "$ROOT/exploits/root-key1/bin/ghostlock-selinux" \
  "$ROOT/exploits/root-key1/bin/ghostlock-rootsh" \
  "$ROOT/exploits/root-key1/bin/ghostlock-rootsh2" \
  "$ROOT/tools/wait_mem.sh" \
  "$ROOT/tools/blog_dump.sh" \
  "$ROOT/tools/root_tools.sh"; do
  adb push "$f" "$T/" >/dev/null
done
adb push "$ROOT/tools/qsee_client" "$T/qsee3" >/dev/null
adb push "$ROOT/exploits/root-key1/bin/ghostlock-capA" "$T/ghostlock-capA" >/dev/null
adb push "$ROOT/exploits/root-key1/bin/ghostlock-capB" "$T/ghostlock-capB" >/dev/null
adb shell "chmod 755 $T/ghostlock-selinux $T/ghostlock-rootsh $T/ghostlock-rootsh2 $T/ghostlock-capA $T/ghostlock-capB $T/qsee3 $T/blog_dump.sh; chmod 644 $T/wait_mem.sh $T/root_tools.sh"
echo "installed root tooling in $T"
