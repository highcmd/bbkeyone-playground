#!/bin/bash
# Standalone kernel build for bbb100 (LineageOS 15.1). Usage: scripts/build-kernel.sh <logname>
L="$(cd "$(dirname "$0")/.." && pwd)"
source $L/env.sh
K=$L/src/kernel/blackberry/msm8953
O=$L/out/kernel-15.1
TC=$L/src/prebuilts/gcc/linux-x86/aarch64/aarch64-linux-android-4.9/bin
export PATH=$TC:$PATH ARCH=arm64 SUBARCH=arm64 CROSS_COMPILE=aarch64-linux-android-
LOG=$L/logs/$1.log
mkdir -p $O
{ make -C $K O=$O lineage_bbb100_defconfig && make -C $K O=$O -j16 Image.gz-dtb; } > $LOG 2>&1
rc=$?; echo "=== rc=$rc" >> $LOG; exit $rc
