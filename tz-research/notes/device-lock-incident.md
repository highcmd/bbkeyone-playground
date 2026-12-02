# Device lock incident (2026-11-23 19:00) and safe-probing rules

Timeline (all times CET, 2026-11-23):
- 18:50 the keymaster command-ID probe sweep ran as root and sent every ID in
  `0..0x20`, `0x100..0x120`, `0x200..0x210`, `0x1000..0x1010`,
  `0x10000..0x10010` with a 16-byte zero request (`{cmd,0,0}`), including
  **0x10e DELETE_ALL_KEYS**.
- 18:51 the phone was rebooted for the next experiment.
- On that boot Android showed a BlackBerry-style **device password prompt with
  "attempts 1/10"** (user had not set a password and did not know one).
- 19:25 recovered by entering fastboot via the bootloader menu and flashing the
  official ABT975 `userdata.img` + `cache.img` (vendor fastboot 0.0.0-ABT975,
  AuthBoot accepted the signed images without a device password). The phone
  then booted to the Android setup wizard; the lock was cleared.

Per the keymaster legacy-handler RE (`notes/keymaster-legacy.md`):
- `0x77c` is a one-time storage/secure-state bring-up gate, not a payload
  validator; its `(cmd>>1)==0x101` test only selects the error-status slot.
- `0x10d DELETE_KEY` and `0x10e DELETE_ALL_KEYS` are 0x77c-gated, and
  **0x10e performs a persistent zero-write to the keymaster storage
  partition** (`0x15a78` -> `0x15570(part=2, zero_buf, 0x3000, 0)`).

Hypotheses for the lock (unproven, ranked):
1. The 0x10e probe zeroed the keymaster storage partition, breaking the
   keymaster/FBE key material; the next boot required a credential and showed
   the secure-startup/BlackBerry password UI.
2. BlackBerry BIDE tamper response (repeated root sessions, SELinux
   permissive, capable bypass, TA probing) enforced a device-password policy
   at boot; the policy state lived in /data and was cleared by the wipe.
3. A combination of both.

Operational rules for future sessions:
- **Never send 0x10e (DELETE_ALL_KEYS) or 0x10d (DELETE_KEY)**, and do not
  sweep the whole legacy ID space blindly; destructive handlers are
  indistinguishable from safe ones in a zeroed-request sweep.
- Exclude 0x201/0x202/0x203/0x206 (fuse-gated persistent writes) and 0x207
  (version/policy globals) from broad mutation.
- The only keymaster persistent-storage writer reachable from the legacy set
  is 0x10e; other 0x15570 callers are not reachable from legacy handlers.
- After any rooted session, assume the next boot may demand a password:
  reboot directly to the bootloader menu, enter fastboot, and flash the
  official ABT975 userdata.img + cache.img before booting Android, avoiding
  the password prompt (and its 10-attempt wipe counter) entirely.
- Fastboot flash of the official userdata/cache images was accepted without a
  device password (AuthBoot type-1 gate did not block), so this recovery is
  reliable on this unit as long as fastboot is reachable via hardware keys.

Artifacts: the sweep output `/tmp/probe_9001.txt` (keymaster only; the
"blackberry" start failed with ENOENT because /firmware/image/blackberry.mdt
is absent). The extended sweep in the 19:35 combo run also covered
`0x460..0x470`, `0x7d0..0x7d8`, and the `blackber` app name.

## Second lock and TA hang (2026-11-23 19:35–19:59)

The 19:35 combo run (extended probe sweep + the first, pointer-layout fuzz,
both from the pre-fix client) behaved as follows:
- Stage 1 and stage 2 succeeded in the same boot; the probe (client P)
  completed (including 0x10e with a zero request); the old fuzz (client F)
  started.
- During client F the whole Android UI froze: the screen stayed up (one user
  report: landscape, charging indicator, vibration on touch) but system_server
  /qseecom stopped responding and `adb shell` timed out. The kernel was alive
  (input vibration), the TEE/qseecom path was not.
- A hard reset booted Android straight to the same BlackBerry password prompt
  ("attempts 1/10"); `/data` was unavailable (secure start-up), so adb never
  exposed and the fuzz log (`/data/local/tmp/fuzz_<pid>.txt`) could not be
  pulled. It was lost to the recovery wipe.

Recovery: `fastboot continue` booted to the lock; Power+Volume Down to the
bootloader menu, then vendor fastboot `flash userdata` + `flash cache` (signed
ABT975 images, accepted without a device password) restored the setup wizard.

Cause assessment: the old probe and the old fuzz both sent 0x10e
DELETE_ALL_KEYS. Per `keymaster-legacy.md` its handler performs a persistent
zero-write to the keymaster partition (0x15570 part=2). That matches both the
boot-time keymaster/FBE lock and the storage-path hang. The earlier 18:50
incident had the same 0x10e exposure.

Fixes applied to `tools/qsee_client.c`:
- probe sweep skips 0x10d, 0x10e, 0x207;
- fuzz uses inline structural payloads (no pointer field), targets only
  0x101-0x106/0x108/0x109/0x10b/0x10c/0x10f/0x111-0x113/0x1001-0x1004,
  never sends 0x10d/0x10e or the 0x2xx write commands, checks keymaster
  liveness every 32 sends, and aborts on transport failure.

Operational cost: each lockout requires a physical bootloader-menu entry and
a full data wipe. Future sessions should also be short and single-purpose so
the fuzz log is small and the exposure window is bounded.

## Control: exploit-only reboot does not lock (2026-11-23 20:23)

The 20:23 fuzz-session attempt never sent any TA command: stage 1 (the
ghostlock-selinux exploit) crashed the kernel at system load ~11.8, the phone
rebooted, and adb came back normally (`adb device`, Enforcing, Android at the
home screen) with **no password prompt**. This is a control run:
- root/exploit activity alone (stage 1) does **not** produce the lock;
- both lock incidents were preceded in the same boot by keymaster TA probes
  that included 0x10e DELETE_ALL_KEYS (and the second by a TA/SCM hang).

Therefore the leading hypothesis is now the persistent keymaster-storage
zero-write from 0x10e (breaking the keymaster/FBE state for the next boot),
not a generic BIDE tamper response to rooting. The safe client excludes 0x10d,
0x10e and 0x207; the probe and fuzzer now skip them.

Also observed: the exploit's stage-1 crash at load average ~11.8 (user setup
activity). Successful runs started at load ~1-5, so the runners now wait for
`/proc/loadavg` 1-minute load < 6 (LOAD_MAX) before stage 1.

## Exploit precondition: order-3 Unmovable list (U3), 2026-11-23 21:28

The capA groomer has a safety gate before the trigger:
`[*] pre-drain: U3=7 sends=11` then
`[!] order-3 Unmovable list not empty (U3=7), aborting before trigger`.
When U3 != 0 it exits without touching the pi tree (no crash). The recent
stage-2 "crashes" split into:
- U3 != 0: safe abort, no root. The runner previously waited the full
  150 s window; it now detects the exploit process exit and retries.
- U3 == 0 but the reclaim/timing still off: proceeds and crashes at the
  requeue (the earlier failure mode).
The successful sessions (20:43, 20:47, 21:10, 21:18) passed the U3 gate on
fresh boots. In-boot retries of capA are cheap because aborts exit quickly;
race_fuzz now supports a list of stage-2 attempts and detects early exits.
