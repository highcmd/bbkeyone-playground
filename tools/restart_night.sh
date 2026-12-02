#!/usr/bin/env bash
# Restart the overnight driver without the pkill self-match trap.
# Safe to run from any shell: this script's own cmdline never contains
# the literal "kgsl_night.sh" before the kill happens.
set -u
cd "$(dirname "$0")/.." || exit 1
pkill -9 -f 'kgs[l]_night\.sh' 2>/dev/null
pkill -9 -f 'kgs[l]-a64-night' 2>/dev/null
sleep 1
exec bash tools/kgsl_night.sh
