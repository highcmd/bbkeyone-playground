# Hypotheses and experiments (ranked)

Each hypothesis lists the concrete first experiment, expected observations, and
risk. All are read-only until explicitly noted.

## H1 — lksecapp exposes a privileged RPMB/device-info command reachable from HLOS
- Why: lksecapp is an RPMB-service TA with its own fuse/milestone checks; the
  LK's `tz_init_apps` starts an RPMB-listener app; QSEECom app starts by name
  are not authenticated beyond the app's own checks.
- Experiment: in a root window, start `lksecapp` (and `blackberry`) via
  QSEECom; fingerprint commands `0x200..0x20f` with `len=0` and with a padded
  page-aligned buffer; compare statuses to keymaster. Static: reverse
  lksecapp's dispatcher and RPMB handlers.
- Expected: `start_app("lksecapp")` rc; distinct status codes; possibly a
  reader/writer for the device-info record with different gating.
- Risk: low (unknown commands with invalid lengths; no writes unless a command
  validates and acts).

## H2 — Memory-safety bug in a TA reachable from HLOS (keymaster/lksecapp/cmnlib/blackber)
- Why: cmnlib is shared by TAs; lksecapp parses RPMB buffers; keymaster parses
  HPKE/keymaster messages; root can call QSEECom with arbitrary buffers.
- Experiment: static audit of command dispatch and length checks in
  keymaster_dev.elf, lksecapp_dev.elf, cmnlib_dev.elf/cmnlib64; fuzz only in a
  root window with crash monitoring.
- Expected: unchecked memcpy/length/index into shared buffers; TA crash (BIDE
  report / reboot) is a signal.
- Risk: medium (TA crash can reboot the device; no persistent damage expected).

## H3 — The SW-fuse check reads a state that can be influenced
- Why: the gate calls TZ syscall 0xFFFFFFF7; "SW fuse" may be a QFPROM bit
  (OTP) or a TZ-managed software state tied to keymaster version/provisioning.
- Experiment: reverse the TZ handler for 0xFFFFFFF7 in `tz_dev.elf`; identify
  the fuse ID and storage. Check whether another TA command (milestone/BIDE)
  can change the same state.
- Expected: QFPROM read path (one-way) vs a RAM/secure-storage flag
  (potentially writable via another interface).
- Risk: low (read-only analysis).

## H4 — AuthBoot/LK flaw (whitelist bypass, fastboot parser, or state transition)
- Why: the LK implements AuthBoot's whitelist and the device-info write; a
  parser bug or a whitelisted privileged command could invoke
  `write_device_info_rpmb` from the bootloader context.
- Experiment: map AuthBoot and the fastboot command table in the 2017 aboot
  (has symbols) and the ABT975 aboot; enumerate whitelisted commands; audit
  string/parameter handling.
- Expected: fixed-length buffers and an explicit whitelist; a bypass would be
  a parser overflow or a command not actually gated.
- Risk: low to analyze; exercising candidate malformed commands on-device is
  medium.

## H5 — BIDE kernel driver / QSEECom kernel interfaces
- Why: the BIDE driver is a kernel QSEECom client for the `blackber` app; its
  ioctls/netlink and the qseecom listener interfaces (RPMB/SSD) may allow
  crafted TZ requests or shared-buffer manipulation from a root process.
- Experiment: audit `drivers/bide` ioctls and the qseecom listener/SEND paths;
  look for raw command/buffer paths or memory-safety issues; test only
  read-like ioctls.
- Expected: fixed BIDE command set with nonce/hash checks; possibly an
  information leak or a way to influence TZ state.
- Risk: medium.

## H6 — PBL/Sahara/Firehose (EDL) path
- Why: PBL exposes EDL; the firehose programmer is signed; secure boot fuses
  gate image auth.
- Experiment: static analysis of the FOTA firehose programmer and Sahara
  protocol; research known msm8953 PBL/Sahara downgrade/auth flaws; do **not**
  enter EDL without a recoverability plan.
- Expected: signature enforcement by PBL; no software bypass.
- Risk: high (EDL/firehose mistakes can brick).

## H7 — Boot-state manipulation via a signed, whitelisted factory path
- Why: the LK contains factory-mode and BIDE-wipe commands; AuthBoot may allow
  a subset.
- Experiment: enumerate the whitelist and factory-mode transitions; assess
  whether any transition changes verification or the device-info gate.
- Expected: tightly restricted; state changes may wipe data.
- Risk: medium/high (state-changing commands).

## Next runtime experiment (when a root window is live)

1. `start_app("lksecapp", 65536)` and `start_app("blackberry", 65536)`; log rc.
2. If started: send `cmd 0x200..0x20f` with `len=0` and with a padded
   page-aligned template; log statuses/responses.
3. Dump any readable response payloads into `/data/local/tmp` and pull.

## H8 — RPMB listener observation (added after kernel survey)
- Why: the keymaster TA may read the device-info record at app start over the
  RPMB service; RPMB data blocks are MAC-protected but not necessarily
  encrypted, and the listener sees the raw frames.
- Experiment: in a root window, stop qseecomd and register `RPMB_SERVICE`
  (0x2000) as a QSEECom listener; trigger TP/TA RPMB activity; log frames.
- Expected: observable RPMB read/write frames (addresses, data, MACs); the
  device-info record only if a TA requests it at runtime.
- Risk: medium (breaks RPMB consumers until reboot; no persistent damage).

## Prioritized next experiments (after AuthBoot survey)

1. **HLOS TA surface (low risk):** start `lksecapp`/`blackberry` from a root
   window and fingerprint 0x200-0x20f (running); try keymaster `0x202` as a
   possible device-info read; test lksecapp `0x203`.
2. **LK fuse-gate test (medium risk):** via fastboot (type-1 `flash:`) send a
   crafted meta image (magic 0xCE1AD63C) to trigger the LK's keymaster 0x203
   write; observe whether the LK client is also fuse-blocked (panic) or can
   write. Recoverable by reboot; no partition writes needed beyond the target
   image (use `cache` or a scratch partition).
3. **Fastboot recon (low risk):** `getvar` type-0 commands (is-password-set,
   bootmode, authboot_api_ver) to confirm the type-1 model on this unit.
4. **Parser audit/fuzz (high risk, later):** sparse/meta/download length
   handling in the RWX LK; only behind a recovery plan (full partition
   backups, scratch targets).
5. **TZ-side fuse bypass (pending tz-survey):** understand syscall
   0xFFFFFFF7 and whether a TZ/TA bug or another app can satisfy/bypass it.

## H9 — Failed boot-time device-info read leaves the template (+0x10=1), then a write commits unlock
- Why: the LK's `device` .data template ships with +0x10 = 1; a successful
  RPMB read replaces it with the persisted (locked) record. If the read fails
  or the record is rejected, the in-memory struct may remain unlocked.
  Any `write_device_info` call then persists that state.
- Reachable write: `cmd_flash_meta_img` (magic 0xCE1AD63C) is type-1
  (device-password only) and calls `write_device_info`; it sets +0x60/+0xa0
  strings but not +0x10.
- Experiment: (a) determine the read path and its failure handling (agent
  follow-up); (b) craft a meta image to invoke the LK's `0x203` write and see
  whether the LK client is also fuse-blocked (panic) or writes; (c) test whether
  a type-1 partition write (devinfo/misc) can make the read fail.
- Risk: medium (fastboot meta parse + possible LK panic); target a scratch
  partition, full backups first.

## H10 — Fastboot-mode device-info write is not milestone-gated (lead path)
- Evidence: fuse 1 is the per-boot `HLOS_BL_MILESTONE_FUSE` implemented as a TEE
  BSS bitmask (0x8661c03c) that syscall F6 (cmd 0x204) *sets*. The LK's only
  0x204 sender is inside `target_uninit` (2017 0x8f600954), and its sole caller
  is in `boot_linux` (0x8f629d68). While the LK sits in **fastboot mode**, the
  milestone has not been called, so keymaster 0x201/0x202/0x203/0x206 should
  pass the gate.
- The LK's in-memory `device` struct is the eMMC devinfo record or the .data
  template; both have +0x10 = 1 (unlocked). A fastboot-side
  `write_device_info` (reachable type-1 via cmd_flash_meta_img, magic
  0xCE1AD63C) would then commit +0x10 = 1 to the KM/QSEE storage record.
- Required facts: (a) meta-image format (agent crafting); (b) device-info read
  source/timing in the ABT975 LK; (c) type-1 fastboot availability on this unit
  (device password); (d) TA load source and image auth (partition vs embedded,
  test vs production chain).
- Experiment: `fastboot getvar` recon, then flash a crafted meta image to a
  scratch partition, observe OK vs panic, then reboot and check the unlock
  state. Recovery: reflash the scratch partition and keymaster partition from
  the pulled backups.
- Risk: medium — bootloader panic/reset possible; fastboot remains available;
  no fuse changes.

## H10 status: CONFIRMED (fastboot meta bypass), device userspace stalled
- The keymaster 0x203 write succeeded in fastboot (no -15, no panic).
- Current device state: Android MTP gadget (0fca:8041), adb absent; needs
  physical fastboot (Power+Volume Down ~30 s) for further repair. Next repair
  attempt: meta write with version "ABT975"; then re-test Android boot.
  Fallback: official BBB100-2 autoloader (signed reflash).
