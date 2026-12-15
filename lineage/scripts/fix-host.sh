#!/bin/bash
# Host-compat fixups for building LineageOS 15.1 on Debian 13 (glibc 2.41, gcc 14) without root.
# Idempotent; re-run after every `repo sync` (it resets prebuilts). build.sh calls it.
set -e
L="$(cd "$(dirname "$0")/.." && pwd)"
S=$L/src
# 1) prebuilt scripts that hard-code #!/usr/bin/python (absent on this host; python2 is in host/py2).
#    Covers the gcc toolchains and the clang wrappers (clang/clang++ are python scripts around clang.real).
for f in $(grep -rl '^#!/usr/bin/python$' $S/prebuilts/gcc/linux-x86 $S/prebuilts/clang/host/linux-x86 $S/prebuilts/misc/linux-x86 2>/dev/null); do
  sed -i '1s|^#!/usr/bin/python$|#!/usr/bin/env python|' "$f"; echo "fixed shebang: $f"
done
# 2) old prebuilt LLVM tools (llvm-as, clang-tidy, ...) link libncurses.so.5 / libtinfo.so.5;
#    the host only has the .so.6 ABI, which is compatible for the terminfo calls they make.
#    env.sh puts $L/host/lib on LD_LIBRARY_PATH.
mkdir -p $L/host/lib
for n in ncurses tinfo; do
  ln -sfn /lib/x86_64-linux-gnu/lib$n.so.6 $L/host/lib/lib$n.so.5
done
# 3) chromium-webview prebuilts are git-lfs: repo sync leaves 1xx-byte pointer files -> fetch the real APKs
for d in $S/external/chromium-webview/prebuilt/arm $S/external/chromium-webview/prebuilt/arm64; do
  if [ -f $d/webview.apk ] && [ $(stat -c %s $d/webview.apk) -lt 4096 ]; then
    (cd $d && git lfs install --local >/dev/null && git lfs pull) && echo "lfs pulled: $d"
  fi
done
