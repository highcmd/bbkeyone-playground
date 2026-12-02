# HANDOFF — KEYone TEE research (start a fresh session here)

Device: user's own BlackBerry KEYone BBB100-2 (ABT975, Android 8.1, MSM8953).
Goal: LineageOS/persistent root; bootloader unlock is the gate.

## Running now (no LLM needed)

`bash tools/run_night.sh` is running (check: `pgrep -af run_night`). It reboots
the phone every ~4 min, wins a transient root window via
ghostlock-selinux + ghostlock-capA (about 1 boot in 2), then runs
`/data/local/tmp/qsee3 --wait-signal --fuzz` which:
- keymaster TA: 0x109 oracle, structured passes, full cmd matrix, keymaster ID
  sweep 0x114..0x1ff (new), fault phase DISABLED (FUZZ_NOFAULT=1)
- fpctzapp TA: real ION transport queries (template id, finger count, sensor
  info, 2 enrol challenges, build info, hw-auth) + cmd sweeps 0..0x30 / 0xb
- blackber TA: BIDE storage read (1131) + ID sweep
Logs: /tmp/night.log, /tmp/night_iter_<n>.log, pulled logs
/tmp/night_<n>_fuzz_*.txt. Markers on device: /data/local/tmp/hfpc_on,
/data/local/tmp/hbb_on (v0 markers removed).

Check status cheaply:
  tail -20 /tmp/night.log; grep -E "race_fuzz rc=" /tmp/night.log | tail -8

## Established results (do not redo)

- fpctzapp transport cracked: request header {u32 ion_size, u32 phys} via
  QSEECom_send_modified_cmd (ifd offset 4), real packet in ION buffer
  (+0 cmd/param, +8 status, +0xc count/id, +0x10 data). See
  ta-survey-fingerprint.md.
- blackber/BIDE: kernel source drivers/bide/tzbb_protocol_public.h; HLOS
  cmds 2000-2005, 1131 read, 1132 update-sensor. 1131 returns sensor DB.
- keymaster: 0x109 accepts the authentic 0x350 blob and IGNORES +0xc/+0x10.
  Legacy v0 (cmds 1-4) reachable via a direct /dev/qseecom client (LOAD_APP
  with app_arch=ELFCLASS32 + SET_MEM_PARAM); cmd1 hangs the TA forever,
  cmd3/4 gated by the 0x21418 blob validator with -4 unless a genuine
  0x644 old keyblob is supplied (v0 import/generate share that gate).
- Unlock: AuthBoot whitelist byte-identical 2017/2018/2019 autoloaders
  (ABG366 checked), lock-only since launch, RTAS factory mode needs
  stmtokenservice.rim.net tokens. ABT975 LK fastboot image parsers: the
  2017 integer-overflow bugs are all patched; remaining issues are OOB
  reads only. No fastboot->LK RAM write.
- Nightly driver hardening: timeouts on all adb calls, faster stage1 gate
  (proceed on ghost_written), GE retries, transient adb-loss tolerance.

## Open leads

1. TEE memory corruption: blackber BIDE nonce-gated parsers (2003 nonce +
   SHA512 -> 2002/2005 with valid nonce) — gated by /data/local/tmp/hbide_on
   in the client; risk: desyncs kernel BIDE session until reboot, do not
   touch 1132 (DB write). FPC deep parsers need enrolment/auth context.
2. Different LK bug class (command dispatch/logic), not image parsers.
3. Keymaster vendored 0x1001-0x1004 handlers (0x77c validator format unknown).

Key memory files: ~/.claude/projects/-home-dev-deeps/memory/
(keyone-unlock-blocked, keyone-keymaster-hal, keyone-fpc-ta,
keyone-blackber-bide, keyone-ghostlock-root).
Research notes: tz-research/notes/ (ta-survey*, keymaster-legacy,
authboot-survey, night-2026-11-26).

## Update 2026-11-27 02:45

- Fuse trust anchor decoded and independently verified: OEM_PK_HASH rows
  0xA41E0..0xA4200 = SHA-256 of the BlackBerry production "BB Root CA
  (secure)" DER (6ee34c87...0a5fc663). The test-CA-fused shortcut is dead.
  RAW address 0xA0148 hangs the fuse RPC; CORR twin 0xA4148 is now probed
  (control 0xA4140; target last in the list).
- BIDE stage 2 is enabled on the device marker /data/local/tmp/hbide_on:
  2003 -> nonce, nonce_hash = SHA-512({session[64], counter u64 LE}),
  then 2002 and 2005 with zeroed key material (read-only parsers). Watch
  stream lines "== bbn", "== bbsd", "== bbvk". 2003 desyncs the kernel BIDE
  session until reboot (fine in the disposable window).
- BIDE parser surface CLOSED from HLOS (2026-11-27): 2003 returns 143; the
  kernel secures the channel once at boot (tz_init_kernel) and the TA
  refuses a re-init; the nonce is kernel-only and the window has CapEff=0.
- Fuse row 9 (0xA0148 / CORR 0xA4148) hangs the TEE RPC in both banks -
  special/protected row, not a key. Probe now excludes it (control 0xA4140 only).
- Keymaster 0x10b unchecked K/M closed 2026-11-28: OOB read confirmed
  (mapped to at least one page past the sbuf; page-crossing fault at
  K=0x80000000/M=0x20 is a DoS), but the imported material is TA-wrapped
  and never returned (A/B differential: payload opaque, export -32).
