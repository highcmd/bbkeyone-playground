# fpctzapp first device session — runbook (2026-12-03)

Safe-first session for the TA fuzzing project. The harness has been
patched to the recovered dispatcher map: only the safe command
allowlist is sent; all destructive IDs are removed. The gated fuzz
tests (`hfpc_fuzz`) are a second phase and need owner approval.

## Prerequisites

- Phone booted to Android, unlocked, USB debugging on, adb authorized.
- Root window via the established KGSL/GhostLock flow, with SELinux
  permissive and PathTrust off (prior sessions; see
  `keyone-ghostlock-root` / `keyone-kgsl-pteforge` memory and
  `tools/keyone-install.sh`, `tools/kgsl_auto.sh`).
- The patched harness `tools/qsee_client` (built 2026-12-03, safe
  allowlist) is pushed to the device.

## Session steps

1. `adb devices` — confirm the device.
2. `adb push tools/qsee_client /data/local/tmp/qsee3`
   `adb shell chmod 755 /data/local/tmp/qsee3`
3. Safe phase markers:
   `adb shell 'touch /data/local/tmp/hfpc_on'`
   Do **not** create `/data/local/tmp/hfpc_fuzz` yet.
4. Start `qsee3` in the root window using the established flow. The
   binary waits for the trigger's root_go marker and then runs the
   probes; output goes to `/data/local/tmp/fuzz_<pid>.txt`.
5. Pull the log:
   `adb shell 'ls -t /data/local/tmp/fuzz_*.txt | head -1'`
   `adb pull <that file>`.
6. Expected safe output (from the dispatcher map):
   - `freal start rc=0` and a valid handle;
   - `fsafe g=12 s=0` -> rc 0, in-band status unchanged;
   - `fsafe g=9 s=4` -> build string at ION+0x10;
   - `fsafe g=6 s=3` -> sensor info at +0xc/+0xd;
   - `fsafe g=11 s=11` -> u64 db id at +0x10;
   - `fsafe g=11 s=8` -> count at +0xc (0 if no enrolled templates);
   - `fsafe g=11 s=6` -> rc -1 (unknown sub oracle);
   - `fsafe g=127 s=0` -> rc -10 (invalid group oracle);
   - `fbuild`, `fchal` lines as previously observed.
   Any TA timeout, rc anomaly, or liveness loss: stop, reboot, and
   report the log.
7. Second phase only with explicit owner approval:
   `adb shell 'touch /data/local/tmp/hfpc_fuzz'`
   This enables the count-bound probes for (0xb,8) and the
   declared-length trust test (`fdecl`: sbuf[0] values 8, 0x28,
   0x1000, 0x100000, 0xffffffff on the safe handlers). Run one
   campaign per boot; watch for TA death or divergent statuses.
   The declared-length test deliberately probes the missing
   cross-check between `sbuf[0]` and the real ION allocation — it can
   crash the TA (DoS), which a reboot recovers.
8. Do not send: (0xb,0/1/2/3/4/5/7/9/10), group 0x2 (fs), groups
   0x5/0xa (sensor), group 0x8 (navigation). These are stateful or
   destructive.

## Recovery

- TA/TZ crash: cold reboot reloads TZ; no persistent state is written
  by the safe probes.
- If the fingerprint service wedges: reboot; the TA reloads with the
  service.
- If qseecomd wedges: reboot.

## Results handling

Record every line in `tz-research/notes/ta-fuzz-<date>.md`:
command, rc, in-band status, count/length, latency, TA liveness,
and any crash. Only a demonstrated memory-corruption/write primitive
advances the RPMB 2012 plan, which is owner-approval-gated.
