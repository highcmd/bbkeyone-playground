#!/usr/bin/env bash
# Resolve the BIDE driver's static `ctx` (bide_tz.c) so its nonce_data_t
# {session[64], counter} can be read through the KGSL physical R/W primitive.
# Usage (one line): bash /home/dev/deeps/keyone-re/tools/find_bide_ctx.sh
# Output: /tmp/bide_ctx.out
set -u
OUT=/tmp/bide_ctx.out
{
  echo "== date =="; date
  echo "== vmlinux =="
  ls -l /tmp/kone/vmlinux.elf /tmp/kone/Image 2>&1
  echo "-- nm bide/nonce symbols --"
  nm -n /tmp/kone/vmlinux.elf 2>/dev/null | grep -iE 'tz_gen_nonce_hash|tz_call|nonce_hash|bide_tz' | head -40
  echo "-- readelf local symbols named ctx --"
  readelf -sW /tmp/kone/vmlinux.elf 2>/dev/null | grep -iwE 'ctx' | head -40
  echo "== device kallsyms (via root shell) =="
  { echo 'echo "== kallsyms tz_gen_nonce =="; grep -iE "tz_gen_nonce" /proc/kallsyms | head -10'
    echo 'echo "== kallsyms ctx =="; grep -w ctx /proc/kallsyms | head -30'
    echo 'echo "== kallsyms tz_call/bide =="; grep -iE "tz_call|bide" /proc/kallsyms | head -30'
    echo 'echo "== kptr_restrict =="; cat /proc/sys/kernel/kptr_restrict 2>&1'
    echo 'exit'; } | adb shell 'toybox nc 127.0.0.1 4444'
} > "$OUT" 2>&1
echo "wrote $OUT"
