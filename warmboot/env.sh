#!/usr/bin/env bash
# Shared paths for the KEYone warm-boot toolkit. Source this file.
# Every path can be overridden from the environment before sourcing.

WB_DIR="${WB_DIR:-$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)}"
REPO_ROOT="${REPO_ROOT:-$(cd "$WB_DIR/.." && pwd)}"
LINEAGE_DIR="${LINEAGE_DIR:-$REPO_ROOT/lineage}"
WB_OUT="${WB_OUT:-$WB_DIR/out}"

KERNEL_SRC="${KERNEL_SRC:-$LINEAGE_DIR/src/kernel/blackberry/msm8953}"
KERNEL_OUT="${KERNEL_OUT:-$LINEAGE_DIR/out/kernel-15.1}"
KERNEL_IMAGE="${KERNEL_IMAGE:-$KERNEL_OUT/arch/arm64/boot/Image}"

ADB="${ADB:-adb}"
PORT="${PORT:-4444}"
