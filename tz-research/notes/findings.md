# Verified findings

## Device / firmware

- Build: `blackberry/bbb100emea/bbb100:8.1.0/OPM1.171019.026/ABT975:user/release-keys`
- Kernel 3.18.71-perf-g0f5ce2e; msm8953; secure boot on (`ro.boot.flash.locked=1`,
  verified boot green); AuthBoot whitelist blocks `fastboot oem unlock`.
- `tz.img` (p5) and `aboot.img` (p7) are byte-identical to the FOTA
  `qcbc/tz.mbn` and `emmc_appsboot.mbn` in their used prefix; the partition
  images are zero-padded to 2 MiB.

## TEE apps and partitions

- TA partitions: keymaster `mmcblk0p13`, lksecapp `p14`, cmnlib `p15`,
  cmnlib64 `p16`. Runtime firmware TAs in `/firmware/image` (cmnlib, securemm,
  mdtp, isdbtmm, fpctzapp, goodixfp, alipay, mba, ...).
- App manifests (strings in the TA images):
  - device keymaster: `n=keymaster;p=b:9aa408f709` (226,008 B, ELF32)
  - device lksecapp: `n=lksecapp;p=b:9aa408f709` (57,352 B, ELF32)
  - aboot-embedded blackber: `m=x;n=blackber;p=b:9ba618ff2d701` (127,200 B)
  - aboot-embedded keymaster: `n=keymaster;p=b:9aa408f709;s=ff00` (226,008 B)
- The device keymaster TA and the aboot-embedded keymaster TA are **different
  builds** (205,692 differing bytes despite equal size) but both contain
  `km_check_is_sw_fuse_blown failed or fuse already blown`.
- `lksecapp` strings: `lksecapp Init`, `Error while trying to read
  TZ_LKSECAPP_MILESTONE_FUSE`, `lksecapp App shutdown`, `Invalid seek`,
  `RPMB buffer invalid`, `RPMB buffer length less than min. Len: %u`, and a
  Qualcomm **test attestation certificate chain** (`SecTools Test User`,
  `Generated Test Attestation CA`, `qctdevattest.crl`, fields `SW_ID`,
  `HW_ID`, `OEM_ID`, `MODEL_ID`, `DEBUG=2`, `APP_ID=0x1887`).

## HLOS → QSEECom

From the transient root shell (pre-started client, capable hook list emptied):

- `QSEECom_start_app(path, "keymaster", 65536)` returns 0; the app is already
  loaded. `0x200` returns a version/info structure; `0x204` milestone returns 0.
- `0x203` (device-info/RPMB write) returns `-15` (`0xfffffff1`) for every
  request shape: ptr = 0, 0x1000, qsecom physical (found via ION debugfs
  snapshot at 0xeb460000), page-aligned physical; payloads = factory eMMC
  record and bootloader `device` template; send buffers inline/padded/page
  aligned.

## keymaster 0x203 handler (RE, aboot-embedded build)

- Dispatch: `cmd >= 0x200` → `sub r0,#0x200; cmp #7; tbb` jump table for
  `0x200..0x207` (dispatcher at TA VA 0x10ce/0x1116; table at 0x118e).
- `0x203` → handler VA 0x13128. Before touching ptr/len it calls 0x15edc,
  which wraps TZ syscall `0xFFFFFFF7` (thunk 0x2539c) with arg 1 and an output
  byte. Proceed only if `rc==0 && flag==0`; otherwise log
  `"km_check_is_sw_fuse_blown failed or fuse already blown"` and return -15.
- `0x204` handler at 0x15e84 calls TZ syscall `0xFFFFFFF6` (arg 1) and returns
  0 on success (verified from HLOS).
- `0x200` handler writes a 20-byte info structure (values 1,0,1,0xa,...).
- `0x201` and `0x206` are gated by the same `0x15edc` fuse check.
- The gate conflates "syscall failed" and "fuse blown", but the control
  commands prove TZ syscalls work from the HLOS-invoked TA, so the fuse state
  is the operative denial.

## Consequence

The device-info/unlock RPMB record cannot be written from the HLOS on this
retail unit. Bootloader unlock requires a path below the HLOS: TZ/TA code
execution, a privileged TA command that skips the gate, an AuthBoot/LK flaw,
or an early-boot (PBL/Sahara) path. See `hypotheses.md`.

## AuthBoot / LK survey (summary; full report in authboot-survey.md)

- Fastboot whitelist: 38 exact-match entries, byte-identical in 2017 and
  ABT975 builds. `oem unlock`, `flashing unlock*`, `oem device-info`,
  `off-mode-charge`, `select-display-panel`, `preflash` are registered but not
  whitelisted -> always denied before their handlers run.
- `set_device_unlock` is lock-only: a 0->1 transition returns
  "oem unlock is not allowed"; `unlocking critical` is unsupported. Two
  independent barriers (whitelist + handler).
- Type-1 commands (`flash:`, `erase:`, `download:`, `oem set-product-mode`,
  `oem led:` ...) require only the device-password handshake; the official
  flashall skips pcauthtool on a no-password unit, so they are expected to work
  unauthenticated.
- Partition permission ignores everything except `phyboot*`/`debug_token`;
  boot/aboot/tz/devinfo are flashable once the command-level check passes.
  Secure boot still authenticates boot images at load.
- LK device-info write: `write_device_info_rpmb` -> keymaster TA cmd 0x203
  (same request as HLOS) and `_panic`s on a negative result. The LK client is
  identity-less, so the fuse gate is expected to block it too (to be tested).
- `cmd_flash_meta_img` (magic 0xCE1AD63C) is type-1 reachable and writes
  attacker-controlled, 64-byte-bounded strings into device+0x60/+0xa0 before
  calling write_device_info; it cannot change +0x10.
- Boot verification: AuthBoot ECDSA P-521; on failure it continues only in
  FACTORY_MODE (bootmode 0), which is set only by `oem set-factory-mode`
  (RTAS perm 0x1004) or a direct write of RPMB record 2012. The
  "unlocked => skip verification" string is dead.
- The LK is a single RWX PT_LOAD; whitelist tables and code share it. A
  bootloader memory-write primitive would allow patching, but requires a
  parser bug (sparse/meta/download paths).

## H10 CONFIRMED — fastboot-mode milestone bypass works

- The "SW fuse" is the per-boot `HLOS_BL_MILESTONE_FUSE` bit in TEE RAM
  (0x8661c03c), zero at TZ boot, set only by keymaster `0x204` (syscall F6).
  The LK sends `0x204` only from `target_uninit` inside `boot_linux`; fastboot
  mode runs with the bit clear.
- A type-1 fastboot meta-image flash (no device password) reaches
  `write_device_info` -> keymaster `0x203`. Flashing the crafted null meta
  image to `cache` returned **OKAY** and the device did not panic: the TA gate
  passed and the LK template `device` struct (+0x10 = 1, unlocked) was written
  to the keymaster/QSEE storage record. This is a working bypass of the
  milestone gate from fastboot.
- Device effect: after `fastboot continue`, Android's USB gadget (0fca:8041,
  MTP + BlackBerry interface) enumerated but adb never came up; the HLOS
  kernel/init are up but userspace did not expose the shell. Likely the
  modified keymaster device-state record (version field set to "-META-TEST",
  unlock=1) is inconsistent with what keymaster/FBE expects, stalling userspace.
- Recovery: physical Power+Volume Down (~30 s) enters fastboot (BlackBerry
  autoloader instructions). In fastboot, re-run the meta write with version
  "ABT975" (so +0xa0 = "-ABT975"), or reflash/repair, or use the official
  BlackBerry autoloader. Boot/recovery images and partitions are otherwise
  intact (only a 1-byte cache write and the KM record were affected).

## Outcome (recovery)

- After the fastboot meta write (+0x10=1 record), Android's kernel/init came up
  but userspace stalled (MTP gadget, no adb). Flashing the official ABT975
  `userdata.img` + `cache.img` and rebooting restored a working Android
  (factory reset; user data erased as agreed). The phone is stable.
- `ro.boot.flash.locked` is back/remaining `1`; verified boot unchanged. The
  device-info record write does NOT alter the boot chain's lock/verification
  state at boot: AuthBoot still verifies HLOS images and the LK's
  "unlocked => skip verification" string is dead. The meta bypass is a real
  gate bypass but not a practical bootloader unlock.
- Remaining leads unchanged: RTAS pcauthtool auth (factory-mode/securewipe),
  AuthBoot/debug-token path, TZ test-CA TA loading (needs SecTools test key),
  QSEE_Dynamic loader double-fetch, PBL/Sahara.

## RTAS/pcauthtool lead — requires RIMNET credentials

`pcauthtool` (official ABT975 host tool) requires BlackBerry RIMNET RTAS
credentials (`-u <rtas_user> -r <rtas_pass>`; avecommon.lua prompts "use your
RIMNET credentials"). Without them, the RTAS-protected commands
(`oem set-factory-mode`, `oem securewipe`, `oem bootlog`) return
"authboot command permission denied". This closes the factory-mode path for a
credential-less attacker; `-b` only bypasses the launch check for commands
that do not require RTAS.
