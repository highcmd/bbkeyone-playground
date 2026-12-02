#!/usr/bin/env bash
# Check whether the rooted shell (uid 0) can exec binaries from /data, and
# gather BIDE/crypto facts. Output: /tmp/test_exec_data.out
set -u
OUT=/tmp/test_exec_data.out
{
  echo 'echo "== id =="; id'
  echo 'echo "== bide dev =="; ls -l /dev/bide 2>&1; ls -lZ /dev/bide 2>&1'
  echo 'echo "== exec test (copy toybox to /data) =="'
  echo 'cp /system/bin/toybox /data/local/tmp/tb 2>&1; chmod 755 /data/local/tmp/tb; ls -lZ /data/local/tmp/tb 2>&1'
  echo '/data/local/tmp/tb --version 2>&1; echo "exec_rc=$?"'
  echo 'echo "== sha512sum available? =="; toybox 2>/dev/null | tr " " "\n" | grep -x sha512sum; toybox --long 2>/dev/null | tr " " "\n" | grep -x sha512sum'
  echo 'echo "== crypto user api =="; zcat /proc/config.gz 2>/dev/null | grep -E "CONFIG_CRYPTO_USER_API|CONFIG_CRYPTO_SHA512"'
  echo 'echo "== selinux =="; getenforce'
  echo 'exit'
} | adb shell 'toybox nc 127.0.0.1 4444' > "$OUT" 2>&1
echo "wrote $OUT"
