# Backup bootchain AAK171 — device-confirmed (2026-12-05)

## What the device reports

Android properties (read-only, no root):
- `ro.boot.binfo.primary_bc_ver = ABT975`
- `ro.boot.binfo.backup_bc_ver  = AAK171`  (Aug 2017 era)
- `ro.boot.binfo.model = BBB100-2`, variant `emea`, `svnumber=30`,
  `pcb_rev=9`, `pop_rev=1`, `bootcount=3541`, `bbss_insecure=false`,
  `bbss_wp_type=permanent`, `bsis_type=bsis_lite`, `builtby=JDM`.
- `ro.boot.flash.locked=1`, `ro.boot.veritymode=enforcing`.

Primary fastboot getvars (ABT975 LK):
`security=enabled`, `is-password-set=no`, `hlos_unsigned.tkn=disabled`,
`hlos_signature.tkn=NONE`, `bootmode=PRODUCT_MODE`, `product=MSM8953`,
`device=bbb100`, `variant=emea`, `version=0.5`.

## Device LK support for the backup chain (ABT975 binary strings)

ABT975 `emmc_appsboot.mbn` contains:
- `BlackBerry Backup BootLoader Menu`
- `Backup bootchain: booting to fastboot mode`
- `Backup BC`, `backup_bc_ver`, `back_up_bootchain`, `backup_bootchain`,
  `LK Backup`, ` Backup Version: `
- `continue not supported in backup bootchain`
- `/bootselect`, `Unable to locate /bootselect partition`,
  `partition /bootselect doesn't exist`, `mmc read failure /bootselect %d`,
  `Signature: 0x%08x or version: 0x%08x mismatched of /bootselect`
- `Bootchain does not pass blocklist check. Fuse Ct=%d, Blocklist=%d`
- `Bootchain fuse validation disabled in blocklist`
- `Insecure bootchain detected. Skipping fuse verification check`
- `HLOS/bootchain blocked`, `Attempting to switch mode to FACTORY MODE...`
- BCB vocabulary: `update-bootchain`, `update-backup-bootchain`,
  `update-pri-bootchain`, `update-pri-backup-bootchain`, `Primary BC:`,
  `Reading BC update from '%s'`, `Source partition name is invalid`.

The AAO autoloader (`avecommon.lua`, `wait_for_bbry_bootchain`) prints:
"Please reboot into the backup bootchain to continue loading
(POWER + VOLUME_UP) to reboot into the backup bootchain ...".

The device GPT (gpt_both0.bin, 56 entries) and the live
`fastboot getvar partition-size:` show **no** `bootselect` partition
(`bootselect`, `phyboot0/1`, `boot0hwi` all resolve empty).
`/proc/partitions` shows only `mmcblk0pN`; boot LUNs are not named there.
Conclusion: the backup chain and `/bootselect` live outside the user GPT
(most likely eMMC boot0/boot1 LUNs, matching the `phyboot*` names in the
AuthBoot partition table).

## Live confirmation (device, 2026-12-05)

The owner powered the phone with **POWER + VOLUME_UP** (coil whine noted,
normal for this mode). The device enumerated as fastboot `0fca:8040` and:

```
$ fastboot continue
Resuming boot   FAILED (remote: 'continue not supported in backup bootchain')
```

This is the decisive mode marker from the ABT975 LK strings → **the device
is running the backup bootchain's LK (2017-era AAK171), not the primary**.

Fingerprint getvars in backup mode are identical to primary
(`version 0.5`, `security enabled`, `is-password-set no`,
`hlos_unsigned.tkn disabled`, `bootmode PRODUCT_MODE`), so getvars alone do
not distinguish the builds.

Direct attempt at the goal in backup mode:

```
$ fastboot oem set-factory-mode
FAILED (remote: 'authboot command permission denied')
```

So the backup LK also gates the factory handler (same whitelist policy as
AAO/ABT975: `oem set-factory-mode` type 6). It does not give a free
factory-mode write.

## Static: set_bootmode callers in the 2017 LK (AAO, with symbols)

`readelf -s` + BL/BLX xref scan of `/tmp/aao_aboot.mbn`:

| callee | VA | callers |
|---|---|---|
| `set_bootmode` | 0x8f64ad40 | `aboot_init` (0x8f62e384), `cmd_oem_set_product_mode` (0x8f632cec), `cmd_oem_set_factory_mode` (0x8f632d88) |
| `factorymode_fastboot` | 0x8f64abb4 | `print_info` (0x8f6320d0) |
| `set_bootmode_count` | 0x8f64a89c | `decrement_bootmode_count`, `set_bootmode` |
| `update_bootmode_type` | 0x8f64a958 | `get_bootmode`, `set_bootmode` |

Only the product (1,0) and factory (0,0) handlers pass a host-visible
mode; the factory handler is type 6. `print_info` is behind RTAS 0x1006.
No other caller was found in the 2017 LK — so factory mode still requires
either RTAS 0x1004 or code execution that calls `set_bootmode(0,0)`.

## Next steps (autonomous)

1. Dump the eMMC boot LUNs (`/dev/block/mmcblk0boot0/1`), `devinfo` and
   `/proc/cmdline` via a GhostLock root window; identify the AAK171
   XBL/LK/TZ image layout and the `/bootselect` record.
2. If the backup LK/TZ images are in the boot LUNs, check whether the
   backup XBL authenticates its ABL (2017 chain) — a modified backup LK
   would give arbitrary code execution in the boot environment, enough to
   call `set_bootmode(0,0)` (RPMB record 2012 = FACTORY_MODE).
3. Re-enter the backup chain with POWER + VOLUME_UP (confirmed working) to
   test any crafted image. The primary chain (ABT975) remains intact and
   is the fallback.

## Primary aboot swap test — FAILED (device rejected the image)

Executed 2026-12-05 from the *backup chain* fastboot (official recovery role):

```
$ fastboot flash aboot /tmp/aao_aboot_factory.mbn
Warning: skip copying aboot image avb footer (aboot partition size: 0, aboot image size: 1949815).
Sending 'aboot' (1904 KB)  OKAY [  0.107s]
Writing 'aboot'        OKAY [  0.092s]
```

`/tmp/aao_aboot_factory.mbn` = AAO548 `emmc_appsboot.mbn` (hashesless, 3 phdrs) with a
single 4-byte patch: `cmd_oem_set_product_mode` at 0x8f632ce4 `mov r0,#1`
(`01 00 a0 e3`) -> `mov r0,#0` (`00 00 a0 e3`), so the whitelisted type-1
command `oem set-product-mode` calls `set_bootmode(0,0)` (FACTORY_MODE).

After `fastboot reboot`, the device produced **no USB enumeration for 117 s**
(no 0fca PID, no fastboot, no adb) and the owner reported the **white LED
blinks 3 times at even intervals** — a boot-error indication. Conclusion:
the ABT975/2019 XBL does **not** boot the hashless AAO LK on this device.
This is consistent with the 2019 aboot carrying a Qualcomm v3 hash segment
at 0x1000 (SHA-256 of its LOAD segment). The XBL SHA-256 verifier logic is
byte-for-byte equivalent between the 2017 and 2019 XBLs (same memcmp of the
0x20-byte hash, same fatal handler 0x72), and neither XBL embeds the ABL
hash; so the difference is in the loader/enforcement decision, or the LK
itself failed early in the 2019 boot environment.

Recovery (in progress): power-cycle, POWER+VOLUME_UP into the backup
bootchain, then reflash the stock ABT975 aboot:

```
fastboot flash aboot autoloader_abt975/target/product/bbry_qc8953/emmc_appsboot.mbn
```

The stock ABT975 image is 1,784,576 B (signed v3 LK). The backup chain
itself is stored in eMMC physical partition 1 (`BackupBC`, 8150 sectors,
plus `HWI`, 8 sectors) and the LK's `write_phyboot` refuses updates when
`bbss_wp_type=permanent`, so it is not writable through the LK.

### What this rules out / what remains

- Ruled out: dropping a hashless (stock or patched) 2017 LK onto the
  ABT975 primary chain under the 2019 XBL.
- Remaining primary-chain route: flash a **complete** AAO 2017 bootchain
  (sbl1 + rpm + tz + devcfg + aboot) so that the 2017 XBL itself loads the
  2017 LK. PBL anti-rollback is the open question, but the backup chain
  (AAK171, Aug 2017) boots under the current fuses, so the floor is at
  most AAK171; AAO548 (Sep 2017) is newer and should pass. This is
  recoverable only if the backup chain stays reachable from a bad primary
  XBL (unproven).
- Remaining non-flash route: a pre-auth code-exec in the always-reachable
  2017 backup LK (fastboot/authboot surface), then patch `set_bootmode`
  in RAM / call it directly.
- EDL: the official ABT975 firehose programmer is in the package; entry
  method still unproven (`cable_dload_check` = USB D+ to GND at boot).


## Recovery VERIFIED (2026-12-05)

With the patched hashless AAO LK in the primary `aboot` partition (the XBL
refusing to boot it: 3-blink white LED, no USB), the owner power-cycled and
held POWER+VOLUME_UP. The device enumerated as **0fca:8040 fastboot in the
backup bootchain** (`fastboot continue` -> "continue not supported in backup
bootchain"), i.e. the 2019 XBL reads the key combo **before** handing over to
the (invalid) primary ABL. The stock ABT975 aboot was then flashed back from
the backup chain:

```
fastboot flash aboot autoloader_abt975/.../emmc_appsboot.mbn   OKAY
```

After `fastboot reboot` the primary chain came back: Android `ABT975`,
`sys.boot_completed=1`. Two important facts:

- The backup-chain recovery works even with a **bad primary ABL** (the combo
  is handled pre-ABL by the XBL).
- The primary `aboot` partition is writable from the backup chain (the
  `bbss_wp_type=permanent` property does not block GPT-partition writes; it
  concerns the boot LUN / BBSS storage).

## Forensics in progress

GhostLock root dump (`boot0`, `boot1`, `devinfo`, `sbl1`, `tz`, `aboot`,
`blog`, `rcause`, `fsg`, `nvuser`, `/proc/cmdline`) is running to:
1. read the 2019 XBL's saved boot log (`blog`/`rcause`) from the failed boot
   to distinguish "XBL auth rejection" from "AAO LK crash";
2. extract the backup bootchain container (`BackupBC` in eMMC physical
   partition 1) and check whether the AAK171 LK is hashless (so a patched
   backup LK could run under the 2017 backup XBL) and whether the container
   carries external hashes;
3. confirm the primary XBL version (sbl1 dump vs the ABT975 sbl1_signed.mbn).

## Bootloader log forensics (blog partition dump, GhostLock root)

GhostLock root (won on cycle 2) dumped `sbl1`, `tz`, `aboot`, `devinfo`,
`blog` (1 MB), `fsg`, `nvuser`, `rcause` and `/proc/cmdline`. The eMMC boot
LUNs are **not exposed** in Android (`/dev/block/mmcblk0boot*` absent), so
the BackupBC container can only be read/written through EDL/firehose.

Findings from `blog.img`:

- `sbl1.img` is byte-identical to `autoloader_abt975/.../sbl1_signed.mbn`
  for the whole 373,920-byte image -> the primary XBL is ABT975 (2019).
- XBL log lines: `Loading PRIMARY SBL` / `Authenticating SBL` /
  `Sig info: ec_agent, 20190328.100103, APBC`.
- Backup-chain boot lines: `Backup boot key combo active` ->
  `Loading BACKUP SBL` -> `Authenticating SBL` ->
  `Sig info: ec_agent, 20170317.203341, APBC`. The **primary 2019 XBL
  loads and authenticates the 2017 backup SBL** (APBC signature); the
  backup chain is not PBL-selected.
- LK fastboot device log (from an earlier session):
  `reboot_mode=0x77665500` -> `Saved-Hard_reboot mode:0x10` ->
  `BCB command: "bootonce-bootloader"` -> `fastboot_init()`.
- `reboot_device` (2017 LK 0x8f6251c4) sets PMIC scratch reg `0x88e`
  bit `0x10` when the reason is `0x77665500`; `check_dvdd_hard_reboot_mode`
  (0x8f625164) reads it back in `aboot_init`; `r7 == 0x10` sets the fastboot
  flag (0x8f62e164-0x8f62e184) before `fastboot_init` (0x8f62f544).
- The failed aboot-swap boot produced **3 evenly spaced LED blinks**. Per
  the LED error encoder (`report_error`/`roll_error_blink_code`,
  popcount of the code), 3 blinks = code `0x7` = the LK path
  `report_error(7)` ("No sig partition found"), whereas the XBL SHA auth
  failure `0x72` would be 4 blinks. This indicates the 2019 XBL **did boot
  the hashless AAO LK**, and the LK failed at its own boot image/signature
  partition lookup (2017 LK environment vs 2019 boot chain).
- The reason `fastboot reboot-bootloader` from the 2019 LK did not get the
  2017 AAO LK into fastboot is attributed to the reboot-reason/BCB path
  being consumed/cleared before 2017-LK parsing.

## Next route (in progress)

Write the patched AAO LK to the primary `aboot` partition from **Android
root** (`dd` in a GhostLock window; aboot is a normal GPT partition and
writable by uid 0 + permissive SELinux), then issue `adb reboot bootloader`
from Android so the Android init writes the standard IMEM reboot reason and
the `bootonce-bootloader` BCB that the 2017 LK parses -> the AAO LK should
enter fastboot. Then `fastboot oem set-product-mode` runs the patched
handler (`mov r0,#1` -> `mov r0,#0` at the 2017 LK's 0x8f632ce4) and calls
`set_bootmode(0,0)` -> RPMB record 2012 = FACTORY_MODE.

Recovery if it fails: POWER+VOLUME_UP -> backup chain -> `fastboot flash
aboot <stock ABT975>` (verified twice today).

## Patched native ABT975 LK test (hash segment updated) — 3 blinks again

`/tmp/abt975_aboot_factory.mbn` = stock ABT975 LK with `cmd_oem_set_product_mode`
patched (`01 00 a0 e3` -> `00 00 a0 e3` at file 0x3f6f8, the `mov r0,#1` before
the single BL to `set_bootmode`) **and** the v3 hash-segment LOAD hash at file
0x1088 recomputed to the patched LOAD SHA-256 (verified consistent:
`dba213e5...`). Flashed to `aboot` from the primary fastboot, then
`fastboot reboot-bootloader`.

Result: no USB for 120 s and the white LED blinked **3 times** again — the same
as the AAO LK test. The XBL SHA auth failure code (0x72, four one-bits) would
give 4 blinks, so either the blink-count reading is unreliable or the LK ran
and failed later.

Key trigger finding: a bootloader reboot requested **from the LK**
(`fastboot reboot-bootloader` -> `reboot_device(0x77665500)` -> PMIC scratch
0x88e bit 0x10) does not reliably re-enter fastboot, while the earlier logged
successful fastboot entry (`reboot_mode=0x77665500` -> `Saved-Hard_reboot
mode:0x10` -> BCB `bootonce-bootloader` -> `fastboot_init`) came from an
**Android-initiated** reboot (`adb reboot bootloader`), which writes the IMEM
reboot reason / BCB that the LK parses. The XBL's `cable_dload_check`/pwr_mode
handling plausibly clears the PMIC scratch channel.

## Planned next test (after recovery)

1. Restore stock ABT975 aboot (backup chain, proven).
2. Boot Android, win a GhostLock window, `dd` the **patched ABT975**
   (`/tmp/abt975_aboot_factory.mbn`) over `/dev/block/bootdevice/by-name/aboot`.
3. From Android issue `adb reboot bootloader` (reliable IMEM reason/BCB).
4. The XBL loads the patched native LK; it should enter fastboot via the
   Android trigger. Then `fastboot oem set-product-mode` executes the patched
   handler with the native 2019 environment (the H10 0x203 write path already
   proven valid there) -> `set_bootmode(0,0)` -> RPMB 2012 FACTORY_MODE.

This avoids the 2017/2019 environment mismatch of the AAO route and the
LK-initiated reboot channel that the XBL appears to clear.

## TWRP attempt and the recovery-in-boot design (2026-12-05)

The owner's goal is TWRP/LineageOS, not the stock Android. Tested:

1. `fastboot flash recovery twrp-3.2.1-0-keyone.img` (25,532 KB sent; OKAY).
2. `adb reboot recovery` -> the device showed the **AOSP recovery "lying robot /
   Error!"** screen (no USB) instead of TWRP, and subsequent boots re-entered
   AOSP recovery (the misc BCB `boot-recovery` is not cleared because the
   recovery does not run to completion).

Offline findings:

- The ABT975 package's `boot.img` and `recovery.img` are **byte-identical**
  (sha256 `3f29787b924d...`), i.e. KEYone uses a recovery-in-boot image
  layout: the recovery ramdisk is in the same image as the normal boot.
- The stock ramdisk (gzip, 1,488,386 B -> 3,461,632 B) contains `recovery`
  and `init` but no TWRP. The TWRP image is a valid boot image (kernel
  18,717,601 B, ramdisk 7,421,436 B -> 18,907,136 B gzip, contains `TWRP`/
  `teamwin`) but uses **page size 4096** while the stock image uses 2048.
- The LK has `app/aboot/recovery.c`, `Recovery command: %d %s`,
  `ERROR: Cannot read recovery_header`, `ERROR: No recovery partition
  found`, `Keystore verification failed! Continuing anyways...` and
  `Device is unlocked! Skipping verification...`.

Interpretation: the recovery boot path expects the BlackBerry/stock
recovery-header layout; the raw TWRP recovery image is not booted there and
the LK falls back to the AOSP recovery ramdisk (from the boot partition),
hence the observed error screen and the boot-left-in-recovery loop.

Next plan (owner-approved direction: TWRP is success):
- Flash TWRP to the **boot** partition (recovery-in-boot target) and let the
  normal boot path load it; the H10 finding that the device-info template
  ships unlocked=1 makes `Device is unlocked! Skipping verification...` a
  real possibility for `verify_hlos_image`, which would allow the unsigned
  TWRP to boot.
- Recovery if it fails: POWER+VOLUME_UP -> backup chain -> restore the stock
  `boot.img` from the ABT975 package (the image is identical to recovery.img).
- The stuck AOSP-recovery loop is cleared by `Reboot system now` in the AOSP
  recovery menu (Power+VolumeUp on the robot screen) which clears the BCB.

## TWRP / custom recovery verification — closed (2026-12-05)

Owner goal restated: TWRP / LineageOS; stock Android need not boot.

Four image variants were flashed and tested; all were rejected by the LK
(fastboot revert / AOSP error):

1. `twrp-3.2.1-0-keyone.img` -> `recovery` partition (page 4096,
   second=0). `adb reboot recovery` showed the AOSP recovery "robot/Error"
   and the device looped into recovery.
2. The same TWRP image -> `boot` partition. Rejected.
3. Repack A: stock ABT975 kernel (21,950,539 B) + stock normal ramdisk
   (1,488,386 B) + TWRP ramdisk (7,421,436 B) in the `second` field,
   page 2048 (`/tmp/twrp_second_stockkernel.img`), flashed to boot and
   recovery. `fastboot continue` returned OKAY but no Android / no recovery;
   the device reverted to fastboot.
4. Repack B: byte-identical to the stock `boot.img` except the `second`
   data region replaced by the TWRP ramdisk + zero padding to the exact
   stock size (9,044,616 B); header and file size unchanged
   (`/tmp/twrp_second_padded.img`). Rejected the same way.

Conclusions:
- The ABT975/2019 LK verifies the **entire** boot/recovery image against
  the BlackBerry ECC-512/APBI token in `bootsig`/`recoverysig`; any byte
  change (even only the `second` data) fails and the LK reverts to fastboot.
- The KEYone uses a recovery-in-boot layout (`boot.img` and `recovery.img`
  in the ABT975 package are byte-identical; the `second` blob is the 14.7 MB
  AOSP recovery cpio: init, recovery.fstab, res/images/error_text.png, ...).
- Compiling TWRP for Android 8.1 does not address the wall: the image is
  unsigned regardless of the Android version. TWRP/LineageOS require the
  AuthBoot verification bypass, i.e. the same LK/TEE code-exec or the
  RPMB `set_bootmode(0,0)` FACTORY_MODE lever as the unlock goal.
- The device was restored to stock boot/recovery and Android ABT975
  (`sys.boot_completed=1`) after each test.

Remaining avenues: pre-auth LK code-exec in the always-reachable 2017
backup chain (then call `set_bootmode(0,0)` / patch the verifier), a TEE
code-exec, or a vendor-signed artifact (unlock token) which is unavailable.

## Insecure-mode bypass of HLOS verification (2026-12-05) — the EDL lever

Static proof from the 2017 LK (symbols) and the ABT975 XBL:

- `verify_hlos_image` (2017 0x8f6538bc) starts with `bbry_is_secure`; when the
  device is insecure it logs **"Ignoring auth failure on insecure device"**
  (VA 0x8f6e0c54) and returns success, **skipping the boot/recovery image
  signature check**. A second bypass string exists:
  "Debug token hlos_unsigned is active. Skipping image verification failure."
  (the `hlos_unsigned.tkn` is currently "disabled").
- `bbry_is_secure` (0x8f654bc4) returns 1 only when the global at
  `0x8f79402c?/0x8f794024` (base 0x8f79400c + 0x18) is 0; 1 => insecure.
- `bbry_target_hwi_init` (0x8f654438) reads the BSI key **`bbss_insecure`**
  (string 0x8f6dae5c) and compares its value with **"true"**
  (0x8f6df4f4); on a match it sets the insecure global to 1
  (0x8f6544a8-0x8f6544b0).
- The ABT975 XBL has the same check: at 0x8020518 it reads the BSI key
  `bbss_insecure`, compares it with "true" (strcmp at 0x8020528), logs
  "bbry_is_insecure: TRUE" (0x8020558) and sets its insecure flag.
- The BSI is built from the **HWI** text (4 KiB at eMMC physical partition 1,
  sector 8151, after BackupBC): keys include `product`, `variant`,
  `pcb_rev`, `pop_rev`, `bsis_type` (`bsis_disabled`/`bsis_gv`/`bsis_lite`/
  `bsis_pka`), `pcb_name`, `pop_name`, `chksum` and more. The HWI integrity
  is an **FNV-1a** checksum (seed 0x811c9dc5; parser 0x8f63a520, compare at
  0x8f63a91c, error strings "chksum in HWI (0x%x) does not match calculated
  value (0x%x)", "Data after chksum") — a recomputable checksum, not a
  signature.

Consequence: if the HWI (or the BBSS-derived BSI) can be made to expose
`bbss_insecure=true` (e.g. by adding the key or setting `bsis_type=
bsis_disabled` and fixing the chksum), both the XBL and the LK go insecure,
`verify_hlos_image` skips the signature check, and an unsigned TWRP /
LineageOS boot image would boot.

The HWI lives in the eMMC boot LUN, which Android does not expose
(`/dev/block/mmcblk0boot*` absent) and the LK refuses to rewrite
(`bbss_wp_type=permanent`). The only access path is **EDL (9008)** with
`qdl` + the official ABT975 firehose programmer; `qdl` supports reading
physical partition 1 (FIREHOSE READ). XMLs prepared in `tools/edl_recovery/`
(`read_backupbc_hwi.xml`, `write_hwi.xml`).

Next: EDL entry via the USB D+ -> GND cable (`cable_dload_check`), dump
`hwi_read.bin`, identify the exact key set and FNV coverage, craft
`hwi_new.bin` with `bbss_insecure=true` (or `bsis_type=bsis_disabled`) and a
recomputed chksum, write it back, then flash/boot TWRP.

## BSI device-info keys (from the LK cmdline in `blog.img`)

The LK builds the kernel cmdline from the boot secure info; the blog contains:

```
androidboot.binfo.hwid=0xf24098b2  dtsid=0xf24098b2 rev=0x00090100
androidboot.binfo.name=bbb100emea  product=bbb100 variant=emea subvariant=
androidboot.binfo.bsis_type=bsis_lite
androidboot.binfo.bbss_insecure=false
androidboot.binfo.bbss_wp_type=permanent
androidboot.binfo.backup_bc_ver=AAK171  primary_bc_ver=ABT975
androidboot.binfo.pcb_name=PCB-61876-001-1  pop_name=POP-63134-001-1
androidboot.binfo.pcb_rev=9  pop_rev=1  model=BBB100-2 ...
```

So `bbss_insecure` is a BSI key consumed by the XBL (0x8020518: strcmp with
"true" -> "bbry_is_insecure: TRUE" + insecure flag) and by the LK
(`bbry_target_hwi_init` 0x8f654438 -> insecure global -> `verify_hlos_image`
skips verification). The BSI is assembled from the HWI text in the boot LUN
plus the BBSS counters; the HWI's own integrity is only the FNV-1a `chksum`.

The vtnvfs file list in the LK log also shows the debug-token slots
(`dbg_console.tkn`, `adb_mode.tkn`, `system_dbg.tkn`, `pathtrust_mode.tkn`,
`selinux_mode.tkn`, `hlos_unsigned.tkn`, `ddt.tkn`, `sw_rollback.tkn`) all
"not found" and read through a *verified read* (`dbg_token_read failed
verified read (-5)`), i.e. the tokens are signed and cannot be forged.

The exact raw HWI text (key set + chksum coverage) still requires the EDL
read of physical partition 1 sector 8151.

## EDL entry via cable_dload — XBL charger-type findings (2026-12-05)

Live XBL log (blog partition, boot with the owner's modified D+→GND cable
plugged into the PC):

```
1468092: USB D+ check, Start
1469970: usb:: cdp
1470003: USB D+ check, End
```

i.e. the phone detected the PC's **CDP** port, not a dload signature.
XBL strings for the charger-type dispatch (function at 0x8041630):
`usb:: cdp` (return 1), `usb:: dcp` (0), `usb:: other_chg_port` (0),
`usb:: sdp` (1), `usb:: invalid_chg` (0); types >= 5 -> 0. The
`usb:force_eDL` string is at XBL VA 0x8041154 (log at 0x804113a, along
with a PMIC/USB register write: [r7+0xc0]=0x10, clear bit in [r7+0xc4],
set bit0 in [r7+0xb4], log code 0xde/0xdf).

Kernel-side `adb reboot edl` / `edload` / `emmc_dload` all perform a normal
restart (the msm-pm.c "secure EDLOAD" path via SCM is not triggered by those
reason strings; the LK reboot-reason table has no EDL entry: 0x77665500 =
fastboot, 0x77665502 = recovery, 0x77665503 = alarm, etc.).

Conclusion: the D+→GND cable must present a non-host charger signature
(`other_chg_port`/`invalid_chg`) at the XBL's D+ check (~1.4 s after XBL
start). Plugging into a **dumb USB charger** with D+ grounded (D− not driven
by a host) should produce it; then the phone should force EDL, and the cable
can be moved to the PC for Sahara/qdl enumeration.

## EDL cable works: XBL forced dload five times (2026-12-05)

`blog4.img` (root dump) contains **five `usb:force_eDL` log entries**, each
after `usb:: sdp` inside the XBL `USB D+ check` window, e.g.:

```
1496567: USB D+ check, Start
1498454: usb:: sdp
1561991: usb:force_eDL
1562000: USB D+ check, End
1562013: DDR Frequency, 844 MHz
1562038: Saving logs
```

The XBL log ends at `Saving logs` and **no LK log follows for those boots**
(the next log entry belongs to the next power-on's BBSS), which means the
XBL took the dload path (Sahara) instead of jumping to the LK. So the
owner's D+→GND cable did trigger EDL; the Sahara simply could not enumerate
on the host because the D+ short was still engaged when the dload USB stack
initialised.

Fix: after the XBL forces dload, **open the D+ short and re-cycle VBUS**
(unplug/replug the PC end) so Sahara initialises USB with a functional D+;
the host should then see `05c6:9008` and `qdl` can upload the ABT975
firehose programmer and read physical partition 1 (HWI).

The force_eDL condition is the inconsistency between the PMIC charger type
(`usb:: sdp`, a host/PC) and the direct D+ line check inside
`cable_dload_check` (0x8042e7c): a hard-grounded D+ with a host-like PMIC
type selects the dload path. The tight timing is avoided by the
open-then-replug sequence rather than manual release timing.

## EDL tooling status (2026-12-05)

Host is fully prepared:
- `qdl 1.0+git20250319` (Debian) with read support; official ABT975 firehose
  programmer `autoloader_abt975/.../qcbc/fh/prog_emmc_firehose_8953_ddr.mbn`;
  XMLs in `tools/edl_recovery/` (read BackupBC+HWI; write HWI).
- `python3-serial` and `mpremote 1.29.0` installed for Pico control/file copy.

Pico EDL trigger prepared in `tools/pico_edl/`:
- `main.py`: Pico-only auto trigger - GP2 taps the phone-side D+, waits for
  the phone PHY to raise D+, shorts D+ to GND for 50 ms, releases, repeats.
- `edl.py` + `host_sweep.py`: VBUS-switched (variant A) and self-timed sniff
  (`run_sniff`) variants with parameter sweeps.
- Wiring: GP2 <-> phone-side D+ (PC-side D+ still connected), GND common;
  VBUS/D- unchanged; Pico on its own USB port.

Manual cable attempts already proved the XBL takes the dload path
(`usb:force_eDL` x5, no LK log after), so the remaining issue is only the
Sahara USB initialisation with a functional D+ -> the Pico's anchored
short/release is expected to solve it.

## BCB / device-info audit (root-dumped perm partition, 2026-12-05)

The LK's recovery boot message (BCB) is stored in the **vtnvfs `perm`
partition** as the `bootcontrolblock` record, not in the misc GPT partition:
`_emmc_recovery_init` (0x8f630048) allocates 0x440 bytes and calls
`emmc_get_recovery_msg` (0x8f62f8bc), which mounts `perm` and reads the
`bootcontrolblock` value (the dump `perm.img` shows the record at 0x1e30:
"bootcontrolblock" + "bootonce-bootloader"). Android writes the standard
misc BCB; the LK syncs/uses the vtnvfs copy (vtnvfs validate_and_copy errors
appear in the blog).

BCB command vocabulary decoded from `_emmc_recovery_init`:
- `boot-recovery` -> boot_into_recovery flag
- `update-radio`, `update-bootchain`, `update-backup-bootchain`,
  `update-pri-bootchain`, `update-pri-backup-bootchain` (bootchain update
  containers with magic 0x7AB0007C primary / 0x779D7ECE backup)
- `reset-device-info` (0x8f6d8d00) -> `reset_device_info` (0x8f62c414):
  sets device+0x14 = 0 and rewrites the device-info record
- `root-detect` (0x8f6d8d14) -> `set_device_root` (0x8f62c468):
  sets device+0x14 = 1 and rewrites the record
- `bootonce-bootloader` -> clears the BCB and reboots to fastboot

Device-info record (`device` object, 0x8f793c54, 228 B; template in the
image): magic `ANDROID-BOOT!`, +0x10 = 1, +0x1c = 1, +0xe0 = 1, others 0.
Field +0x14 is the **root flag** toggled by the BCB commands above; it is
NOT the unlock flag and does not affect HLOS verification. The writer is
`write_device_info` (0x8f62bdc4) -> secure path keymaster cmd **0x203**
(`write_device_info_rpmb` 0x8f62551c) or, when secure boot is disabled,
`write_device_info_flash`/`_mmc` (0x8f62b17c / 0x8f62af70).

Conclusion: the BCB store is not an unlock path. The insecure-mode lever
(BSI `bbss_insecure`) and/or the AuthBoot token verification remain the
targets; the EDL/Pico HWI edit is still the plan.

## Write-protection semantics in the ABT975 LK (2026-12-05, static)

Disassembly of `autoloader_abt975/.../emmc_appsboot.mbn` (LOAD file 0xa000 ->
VA 0x8f600000; note: ABT975 LK has five phdrs and LOAD at 0xa000, unlike the
2017 AAO LK at 0x8000 — do not reuse lkdis.py's offset for ABT975):

- `bbry_target_hwi_init` body at 0x8f657080 reads BSI keys via
  `get_bsi` (0x8f63cfb4) and:
  - `bbss_insecure`: strcmp with `"true"` (0x8f6e2884). Match sets
    insecure=1 at [0x8f798f9c+0x18] (=0x8f798fb4). Missing key -> calls
    `bsi_update("bbss_insecure","false",6)` (0x8f63d000); on failure logs
    "Unable to update bsi bbss_insecure" (0x8f6e4510).
  - `bbss_wp_type` (0x8f6de084): `"permanent"` -> mode 0 at
    [0x8f798f9c+0x1c], `"power-on"` -> 1, `"none"` (0x8f6d0e84) -> 2;
    anything else logs "unknown BBSS WP type from BSI (%s)" (0x8f6e4540).
- `write_phyboot` (0x8f636208) refuses the bootchain update **purely on the
  HWI string**: get_bsi("bbss_wp_type"); if strcmp(value,"permanent")==0 it
  logs "Can't update perm WP device!" (0x8f6deb94) and fails. There is no
  hardware query in this path.
- `bsi_update` (0x8f63d000) is a tail call through the function pointer at
  0x8f7cbd94 (0x8f673bc8), i.e. BSI tags can be *written* by the LK (the
  boot flow itself writes `bbss_insecure=false` when the tag is absent). The
  BSI store is therefore not read-only; `validate_bsis_seed` exists next to
  the HWI helpers.
- HWI parser is at 0x8f63d054 (not the 2017 0x8f63a520); the FNV-1a seed
  0x811c9dc5 is materialised at 0x8f63d0b4, confirming the checksum scheme
  in the ABT975 build too. Partition names used by the HWI/phyboot code:
  `phyboot0`, `phyboot0hwi`, `phyboothwi`, `phyboot1`, `phyboot1hwi`;
  errors `HWI partition not found` (0x8f6deb38), `Invalid HWI Image`.
- LK also has a user-area write-protect applier: "Write protect group %d
  (%d partitions) : 0x%llx - 0x%llx" / "FAILED to apply write protect ..."
  (0x8f6e48b4/0x8f6e48f0) calling the mmc primitive at 0x8f610114 with LBA
  ranges. That protects GPT partition groups, not the boot LUN.

Open risk for the EDL plan: the HWI/BackupBC live on eMMC LUN 1 (boot
partition, 8150+8 sectors = the whole ~4 MiB boot LUN). `bbss_wp_type=
permanent` is *declared text* in the HWI, but if the factory also set the
eMMC `B_PERM_WP_EN` bit, writes to sector 8151 will fail inside the eMMC
controller regardless of EDL (the official signed programmer cannot override
permanent boot-area WP). The LK's own refusal is software-only.

Test to run in the first EDL session (needs the Pico trigger): after the
HWI read, write back the **identical 4096 bytes** (`write_hwi.xml` with the
read dump as `hwi_new.bin`). If the firehose ack is OK, boot-LUN writes are
possible and the insecure edit can proceed; if it errors on the write, the
boot LUN is permanently protected and the HWI edit is dead — fall back to
the BSI-store path (LK `bsi_update` / BSI seed) or another lever.

## eMMC boot-area WP: OFF (EXT_CSD read, 2026-12-05)

`/sys/kernel/debug/mmc0/mmc0:0001/ext_csd` (readable in the permissive window)
decoded:

- byte[177] BOOT_WP        = 0x00  -> no B_PWR_WP_EN, no B_PERM_WP_EN
- byte[178] BOOT_WP_STATUS = 0x00  -> boot partitions not write-protected
- byte[179] PARTITION_CONFIG = 0x08 -> BOOT_PARTITION_ENABLE=1 (boot1),
  PARTITION_ACCESS=0 (user area)
- byte[166] WR_REL_PARAM = 0x14, byte[167] WR_REL_SET = 0x1f (power-fail
  reliability only), EXT_CSD_REV = 0x08 (eMMC 5.1)

Conclusion: the backup bootchain LUN (LUN 1, BackupBC 8150 sectors + HWI at
8151) is **not hardware write-protected**. `bbss_wp_type=permanent` is only
a declared HWI string used by LK's software refusal in `write_phyboot`; it
does not reflect an eMMC WP bit. Therefore an EDL/firehose write of the HWI
is physically possible. (The remaining gate is entering EDL, i.e. the Pico
D+ trigger.)

## Factory mode: RPMB-backed, blocked by AuthBoot (2026-12-05)

- Boot mode files `BOOT_MODE_TYPE`/`BOOT_MODE_CTR` are not in the `perm`
  vtnvfs image; LK logs "Unknown mode read from RPMB" -> the store is RPMB,
  read/written through the LK's SCM/vtnvfs layer.
- `read_boot_mode_type` (0x8f64d578) accepts "FACTORY_MODE"/"PRODUCT_MODE";
  `get_boot_mode` (0x8f64d664) returns 0=factory, 1=product, 2=expired
  factory (count==0 plus a check), -1=unknown.
- `oem set-factory-mode` handler (0x8f635770) -> `set_boot_mode(0,0)`
  (0x8f64d960): writes CTR=100, TYPE=FACTORY_MODE to RPMB and reboots to
  fastboot (0x77665500). Product->factory triggers a "Factory transition
  wipe" (metadata/nvuser; string "Skipping Factory transistion wipe" exists
  for the no-wipe path). `oem set-product-mode` is the reverse (CTR=0).
- Verification bypass exists in the boot path: after `verify_hlos_image`
  fails, if `get_boot_mode()==0` the LK logs **"Device is in factory mode
  continuing..."** (0x8f6d9b7c) and keeps booting; image type classification
  (0x8f6578c4) then rejects only SFI images ("SFI image booting disabled in
  factory mode", blink code 0x7f), while images whose cmdline lacks
  `androidboot.imagetype=sfi` are MFI and allowed.
- The stock boot.img cmdline (header offset 0x40) contains
  `androidboot.imagetype=sfi`; a TWRP repack must change it to `=mfi`
  (`tmp/twrp_mfi.img` prepared: stock kernel + TWRP second, marker patched).
- BLOCKED: AuthBoot. The compiled OEM permission table gives
  `oem set-factory-mode` auth type 6 (RTAS/server-signed) and
  `oem set-product-mode` type 1 (device password; no password set, so
  allowed). In fastboot:
  - `oem set-factory-mode` -> FAILED "authboot command permission denied"
  - `oem set-product-mode` -> SUCCESS (wrote PRODUCT_MODE/CTR=0)
  - `oem device-info`/`mmcinfo`/`gptinfo`/`read:` -> denied (types 8/3)
  - `fastboot boot` -> "unknown command" (not implemented)
  - `fastboot flash boot stock.img` -> hangs the LK (auth handshake);
    recovered with a USB port reset (`usbreset 001/053`)
- The phyboot partitions (`phyboot0`, `phyboot0hwi`, `phyboothwi`,
  `phyboot1`, `phyboot1hwi`) are NOT in the fastboot partition table
  (`getvar partition-size:...` empty), so no fastboot HWI read/write path.

Side observation: before the reboot the unit was in SELinux Permissive (a
leftover from an earlier exploit session); in that window the `shell` user
could open raw block devices and root-owned files despite 0600 modes (DAC
bypass), which allowed the EXT_CSD read, `ssd`/`perm`/`blog` dumps and
read/write opens. After `fastboot reboot` SELinux is Enforcing again and
those accesses are not generally available without re-winning root.

Next: with the boot LUN confirmed writable, the Pico/EDL session can read the
HWI, probe a same-bytes write, then set `bbss_insecure=true` and boot
`twrp_mfi.img` in PRODUCT mode (the insecure path does not need factory mode).
Alternative if EDL stays unavailable: win full root (KGSL), remount mmcblk0
filesystems read-only, and issue the CMD6 PARTITION_ACCESS switch + CMD17/24
to LUN1 sector 8151 from a helper (race-sensitive, EDL strongly preferred).

## ABT975 verify_hlos_image: insecure bypass covers ALL failures (2026-12-05)

Static proof that `bbss_insecure=true` makes the 2019 LK accept any unsigned
HLOS image (product mode, factory mode not needed):

- `verify_hlos_image` = **0x8f656494** (called once from the boot flow at
  0x8f62ca2c with the image buffer and the token buffer at 0x8f7c5c00).
- Token header check at 0x8f6564a8: first dword compared with
  **0x0EF50B53**. The stock `sig/boot.img.sig` begins with `53 0b f5 0e`
  (type ADBI), so the header matches and the token is parsed.
- The ECDSA/ECC verify is 0x8f6563a8; any failure path logs e.g.
  "Image verify failed" (0x8f6e3e84), "Invalid key ID" (0x8f6e3e74),
  "Signature not found!" (0x8f6e3e40) and then **jumps to the common
  failure exit 0x8f6564dc**.
- 0x8f6564dc first calls `is_secure` = **0x8f6577e4**, which reads the
  insecure flag at **0x8f798fb4** (set by `bbry_target_hwi_init`
  0x8f657080 from BSI `bbss_insecure=="true"`; 1 = insecure) and returns
  `1 - flag` (0 = insecure, 1 = secure).
  - insecure (returns 0): logs **"Ignoring auth failure on insecure
    device"** (0x8f6e3fdc) and returns **1 = verification success**.
    This is the same common exit for token-magic mismatch, ECC failure and
    key-ID errors, i.e. it covers the case where the stock bootsig token
    is still present but does not match the flashed image.
  - secure (returns 1): checks the signed `hlos_unsigned.tkn` debug token
    (0x8f63ee04); if active logs "Debug token hlos_unsigned is active.
    Skipping image verification" (0x8f6e4008) and returns 1; otherwise
    blinks the rollback code and returns 0.
- Caller: on success (r0=1) it skips the factory-mode check and continues
  booting (0x8f62ca5c). On failure it requires `get_boot_mode()==0`
  (factory) else fails (0x8f62d140; EXPIRED FACTORY blinks 0xf).
- Image classification (factory-mode-only gate) is
  `bbry_set_image_type` 0x8f6578c4 -> flag 0x8f7cc9ac (1 = MFI); stock
  boot.img cmdline carries `androidboot.imagetype=sfi`.

Consequence: the EDL HWI edit (`bbss_insecure=true`, recomputed FNV-1a
chksum) is sufficient to boot an unsigned TWRP/LineageOS image in PRODUCT
mode with the stock bootsig token still in place; neither the factory-mode
RPMB state nor the AuthBoot fastboot whitelist is involved.

Additional AuthBoot observations from the live fastboot session: the
compiled OEM permission table assigns `oem set-factory-mode` auth type 6
(denied: "authboot command permission denied"), while
`oem set-product-mode` (type 1, no device password set) succeeds;
`fastboot boot` is "unknown command"; `fastboot flash boot` hangs on the
auth handshake (recovered by a USB port reset). The phyboot/HWI partitions
are not exposed via `getvar partition-size`, so there is no fastboot path
to the HWI.

## BBSS partition vs HWI text — EDL decision point (2026-12-05, static)

Further static analysis of the ABT975 LK shows the bootchain container
carries its own inner GPT with a partition named **BBSS**, in addition to
`phyboot0/phyboot0hwi/phyboothwi/phyboot1/phyboot1hwi`:

- `write_phyboot` (0x8f636208, the bootchain update path) parses the
  container GPT (128-byte entries, name at entry+0x38 compared as UTF-16)
  and looks for the BBSS partition; on miss it logs **"Unable to find BBSS
  partition"** (0x8f6ded38). It copies 0x19a8 bytes from the BBSS partition
  (start_lba * sector_size + 0x1000) and processes them.
- The LK also has HWI text parsing (0x8f63d054, FNV-1a seed 0x811c9dc5)
  and a BSI merge path: the HWI loader parses the text, reads BSI keys
  `product`/`variant`, then commits/validates via 0x8f65c8f8 -> 0x8f65cc70.
- `bsi_init` (0x8f657050 region) consumes the BSI table populated from the
  HWI text and, for `bbss_insecure` specifically, **writes "false" into the
  BSI store when the key is missing** (bsi_update at 0x8f65725c). This is
  only correct if the HWI text normally carries `bbss_insecure`.
- Open question: whether the effective `bbss_insecure` the LK reads comes
  from the HWI text (edit works) or from the BBSS partition / SMEM
  (SMEM_ID_VENDOR1 error string exists) or from a value the 2019 XBL
  derives itself. The XBL contains the `bbss_insecure` key but no FNV-1a
  seed, so it cannot parse the checksummed HWI text the same way — it must
  use another source (BBSS binary or SMEM).
- The autoloader's `oem switch-bootchain:<slot>` / `getvar bootchain-slots`
  feature is NOT present in the ABT975 LK (no such strings), so slot
  switching is not available on this build.

EDL session rule: after reading the HWI text, **verify that the text
actually contains `bbss_insecure=false`**. If it does, the planned edit
(add/replace with `bbss_insecure=true`, recompute FNV) is valid. If it does
not, do not write the HWI: dump the inner GPT, locate the BBSS partition,
and analyse its 0x19a8-byte record before deciding where to patch.

## CORRECTION: the 2019 XBL parses the FNV-1a HWI text too (Thumb) and
## feeds the LK via SMEM 0x87 (2026-12-05)

The previous note said the XBL had no FNV-1a parser; that was wrong because
the XBL's main code is **Thumb-2**, while the scans were run in ARM mode.
Re-scanned in Thumb:

- `0x8033dc4` is the XBL's FNV-1a line hasher: literal pool holds
  **0x811c9dc5** (offset basis, literal at 0x8033eb0) and
  **0x01000193** (prime, literal at 0x8033eb8). Loop:
  `h = h * 0x01000193 ^ byte`; lines are capped at 0x7f/0x80 bytes and a
  line starting with '/' (0x2f) takes a special path. This is the same
  checksum family as the LK's `hwi_parse` (0x8f63d054, ARM, seed at
  0x8f63d0b4).
- The XBL insecure check (Thumb) is `0x8020518`: `get_bsi("bbss_insecure")`
  -> `0x80270f0` (thunk over the BSI table at global 0x805b84c) -> strcmp
  with "true" -> log "bbry_is_insecure: TRUE" and set the XBL insecure
  byte.
- The LK's `bbry_target_hwi_init` = **0x8f657058**: first it calls
  `smem_get` id **0x87** (`bl 0x8f6048b8`) with the output at sp+8; on
  failure it logs "ERROR: Failed to read SMEM_ID_VENDOR1" (0x8f6e44d0). On
  success it parses the SMEM BSI blob via 0x8f63cf68 and then reads the BSI
  keys (`bbss_insecure`, `bbss_wp_type`, ...). The LK text parser
  (`hwi_parse`) is used by the bootchain container install/update path
  (0x8f635e94, called from 0x8f62f1ac), not by the normal boot read.

So the data flow is: **HWI text -> XBL FNV-1a parser -> BSI blob -> SMEM
item 0x87 -> LK bsi_init -> `bbss_insecure` -> insecure flag -> HLOS
verify skip (and the XBL's own insecure flag).** Editing the HWI text with
a recomputed FNV chksum therefore flips both stages consistently; the
BBSS GPT partition is for counters/anti-rollback/update bookkeeping, not
the source of `bbss_insecure`. The only remaining check at EDL time is to
confirm the read HWI text literally contains `bbss_insecure=false`.

### Refinement of the XBL FNV finding (2026-12-05)

The XBL FNV-1a hasher (0x8033dc4, Thumb) is used by a generic BSI
key/value hash-table API, not only by a text checksum:

- hasher inputs a string pointer via a context ([ctx] = text, output
  [ctx+4] = length, [ctx+8] = hash); it stops at NUL or 0x80 bytes and
  treats a line starting with '/' (0x2f) specially (Thumb
  0x8033dd4/0x8033e2e).
- table insert/find: 0x8032f60 with a bucket table at ctx+0x47c
  (bucket index from the hash at [entry+8]).
- "BSI tag" wrapper 0x8049880 validates a context magic **0xc001100c**
  before adding tags; it is called from 8 sites, including 0x8020b96
  (next to the insecure check) and the parser cluster 0x8049xxx.
- That the XBL actually parses the HWI *text* is supported by the BBSS
  boot log line "bsis_type = bsis_lite" (SBL stage); the HWI text is the
  only known source of `bsis_type`. The exact line-splitting and whether
  the XBL enforces the `chksum` line were not fully decoded (the strings
  "HWI"/"hwi"/"chksum" and the 8151-sector constants are not present as
  ASCII/UTF-16/immediates in the XBL; the layout is likely descriptor- or
  index-based).

Consequence for the patch convention: use the LK's verified FNV-1a over
key+value (seed 0x811c9dc5, prime 0x01000193) — it is the only checksum
whose semantics we fully decoded, and the factory file must satisfy the
LK parser. **Validate it on the real read:** run
`python3 tools/hwi_tool.py check hwi_read.bin`; if the factory chksum does
not match, stop and re-derive the algorithm from the actual file before
writing anything.

## Boot order correction: the AAK171 stage in boot-LUN1 runs first and
## reads the HWI text (2026-12-05, from the BBSS boot logs)

Re-reading the `bbsslog_*.txt` entries in the blog dump in order gives the
real early-boot sequence (every boot, not only backup-key-combo boots):

```
AAK171  (bbsslog: "Version: AAK171", "Secure")
  PON/POFF reasons, "MMC init", "Boot partition: 1"
  product = bbb100
  variant = emea
  pcb_rev = 9 / pop_rev = 1
  bsis_type = bsis_lite
  pcb_name = PCB-61876-001-1 / pop_name = POP-63134-001-1
  (vtnvfs perm.bin bootcontrolblock reads)
  BBSS bootcount / boottime
  Loading PRIMARY SBL
  Authenticating SBL
  Sig info: ec_agent, 20190328.100103, APBC   <- authenticates ABT975
```

Interpretation: the PBL loads the first BlackBerry stage from the eMMC
**boot LUN 1** — this is the AAK171 "backup SBL"/BBSS stage living in the
BackupBC container (hence `backup_bc_ver=AAK171`). That stage reads the
HWI text (`Boot partition: 1`, then prints the exact HWI key/value lines),
builds the BSI blob, and then loads/authenticates the primary SBL
(ABT975, sig ec_agent 20190328, APBC) from the `sbl1` partition. The
primary ABT975 XBL receives the BSI via SMEM (LK `bbry_target_hwi_init`
reads SMEM item 0x87), so `bbss_insecure` originates from the HWI text
read in the AAK171 stage.

Consequences:
- The physical HWI text at LUN 1 sector 8151 **is** the runtime source of
  product/variant/bsis_type/bbss_insecure for the whole chain; the EDL
  write target is correct.
- The HWI text is integrity-protected only by the FNV-1a chksum (the
  container partitions themselves are not re-hashed for this data
  partition), so the edit is viable.
- The FNV convention must match the AAK171 stage's parser (2017 family,
  same as the AAO LK `hwi_parse`); validate against the real read with
  `hwi_tool.py check` before writing.
- The strings "Loading PRIMARY SBL"/"Backup boot key combo active" are in
  the AAK171 stage inside boot LUN 1, not in the ABT975 `sbl1_signed.mbn`
  (which explains their absence from the firmware files).

## `/bootselect`: an inner-container boot-selector read by the LK (2026-12-05)

The ABT975 LK reads a partition named **bootselect** in the normal boot path
(strings at 0x8f6d97f0..0x8f6d98a0: "bootselect", "Unable to locate
/bootselect partition", "partition /bootselect doesn't exist", "mmc read
failure /bootselect %d", "Signature: 0x%08x or version: 0x%08x mismatched
of /bootselect").

- Function 0x8f62c540: partition lookup by name (0x8f6075d0, merged LK
  partition table at 0x8f791054/0x8f797954), size via 0x8f607894, mmc read
  into an aligned buffer (0x8f61094c).
- Header: [0] magic **0x6c655342 ("BSel" as LE bytes)**, [4] version
  **0x00010001**; mismatch logs the signature/version error.
- Flags: [0xc] is a signed word; if negative and bit 0x40000000 is clear,
  the LK sets global **0x8f7cb528 = 1** and frees the buffer. That global
  gates an early aboot-init block (0x8f600860: with the MFI flag == 0 and
  the global == 0 the code skips an early step). Fields [0x10]/[0x14] are
  also parsed (the [+0x14]==1 path was seen at 0x8f62ce54).
- bootselect is not in either factory user-area GPT (56 entries in the
  ABT975 and AAO gpt_main0.bin; no bootselect). It must be one of the
  inner-GPT partitions of the boot-LUN container (same table as
  phyboot0/phyboot0hwi/phyboothwi/phyboot1/phyboot1hwi/BBSS/debug_token),
  hence read/writable only via the boot LUN.

EDL checklist addition: after the full LUN1 read, dump and decode the
bootselect partition (magic BSel/version 0x00010001 and flag words). If a
flag selects a service/factory/download mode, it may be an alternative to
(or complement of) the `bbss_insecure=true` HWI patch. Do not touch it in
the first session unless the HWI path fails.

## bsis_type is validated but not a second insecure lever (2026-12-05)

Static check of the `bsis_type` consumer in the ABT975 LK:

- 0x8f63d3a4: `get_bsi("bsis_type")` then strcmp against the four allowed
  values at 0x8f6e22f4 ("bsis_disabled"), 0x8f6e2304 ("bsis_lite"),
  0x8f6e2310 ("bsis_pka"), 0x8f6e231c ("bsis_gv"). Any other value hits
  the error path at 0x8f63d6c0 ("'%s' is not a valid value for bsis_type!").
- All four valid values take the same continuation (0x8f63d410), which
  only chooses a return status from another field at [sp+0xc]; no path
  maps bsis_type to the insecure flag.
- The insecure flag used by `verify_hlos_image` remains the single
  `bbss_insecure` BSI key (checked in the common failure exit 0x8f6564dc),
  and the XBL checks the same `bbss_insecure` key. Setting
  `bsis_type=bsis_disabled` in the HWI is therefore not a substitute
  lever on this build (it only has to remain one of the four valid
  values).
- Adjacent serializer 0x8f63d900 copies a fixed-ordered BSI key set into
  the blob (bsis_type, bbss_insecure, bbss_wp_type, product, variant,
  pcb/pop data, ...), matching the `androidboot.binfo.*` cmdline order;
  this supports the assumption that `bbss_insecure` is a normal HWI/BSI
  key and not computed from bsis_type.

Conclusion: keep the EDL payload as `bbss_insecure=true` (+ FNV). The
`bsis_type` edit is optional and not expected to change security.

## BCB bootchain-update shortcut is gated by the same wp_type string (2026-12-05)

Traced the LK's BCB `update-*bootchain` handlers (0x8f6329fc region):

- The BCB message (0x800-byte buffer, read via 0x8f63224c) is compared
  against "boot-recovery"/"update-bootchain"/"update-backup-bootchain"/
  "update-pri-bootchain"/... at 0x8f632ae4..0x8f632b54; a recognized
  update command sets global 0x8f7cb528=1 and logs "Updating bootchain".
- Payload at +0x40 is a partition name (length <= 0x24); the handler
  looks it up (0x8f6075d0), reads the container from it via mmc
  (0x8f61094c), and checks the first word against **0x07AB007C** or
  **0x779D7ECE** (the bootchain-container magics).
- It then calls `write_phyboot` (0x8f636208) at **0x8f632f80** (and from
  the other update path at 0x8f62f314). `write_phyboot` refuses when
  `bbss_wp_type == "permanent"` ("Can't update perm WP device!").
- Therefore the BCB update route cannot write the HWI/bootchain on this
  unit: it is gated by the exact same HWI value we would have to change
  via EDL. There is no independent Android-side shortcut through BCB.

Conclusion: all software write paths into boot-LUN1 (fastboot flash,
BCB update-*, bootchain updater) funnel through the HWI `bbss_wp_type`
gate; EDL (which bypasses the LK entirely) remains the only route.

## MFI cmdline marker is NOT an AuthBoot bypass in product mode (2026-12-05)

Follow-up to the factory-mode analysis, to prevent a wasted device test:
setting `androidboot.imagetype=mfi` in the boot image changes the image
type (bbry_set_image_type 0x8f6578c4 -> flag 0x8f7cc9ac) and, on the NV
check path, lets a secure device proceed with "NV Signature verification
failed, proceeding with boot anyways" (0x8f62d0a0: is_secure -> if MFI,
0x8f62d0d4 log and continue). But that path returns to 0x8f62c9d4, which
still executes the HLOS token verification:

- 0x8f62ca1c..0x8f62ca2c: bl 0x8f656494 (verify_hlos_image) with the
  stock bootsig token; a mismatched unsigned image fails the ECC check at
  0x8f6563a8.
- The common failure exit 0x8f6564dc checks is_secure; in product mode
  (secure, no hlos_unsigned token) it blinks the rollback code and
  returns 0.
- The caller then requires factory mode (get_boot_mode()==0) at
  0x8f62ca44; otherwise it fails at 0x8f62d140.

So MFI helps only inside factory mode (SFI-vs-MFI classification), and
the insecure flag is what bypasses the token failure. Do not flash an
MFI-only TWRP image in product mode expecting it to boot: the token check
still fails. The order of levers is: `bbss_insecure=true` (or the signed
`hlos_unsigned` token) -> then any unsigned image boots.

## Software EDL via IMEM dload_type — tested and disabled on MP build (2026-12-05)

Live experiment (GhostLock root, SELinux permissive, uid 0):

- Kernel advertises `/sys/kernel/dload/emmc_dload` (CONFIG_MSM_DLOAD_MODE=y):
  writing 1 stores **EMMC_DLOAD_TYPE = 0x2** into IMEM 0x18
  (qcom,msm-imem-dload-type; DT node present).
- Window 1: BEFORE=0, WRITE_OK, AFTER=1 (root, permissive), then
  `adb reboot`. The device booted Android normally; the EDL catcher saw
  no 05c6:9008 for 120 s.
- Window 2: BEFORE=**0** (the boot chain had cleared the flag during the
  previous boot), set to 1 again, then `echo b > /proc/sysrq-trigger`
  (minimal restart). Again no EDL; device booted Android.
- Kernel source: `msm-poweroff.c` comment "Task: 6316803, disable
  download mode on MP branch" with `static int download_mode = 0;`.
  The `edl` reboot path needs `qcom,msm-imem-emergency_download_mode`,
  which is absent from the msm8953 DT (only dload-type/restart_reason/
  boot_stats/pil exist), so `adb reboot edl` can never work here.
- XBL has boot_dload.c and "device need reset by qsee, don't clear dload
  flag!" — the flag is consumed/cleared, but production firmware does not
  enter Sahara from it.

Conclusion: software EDL entry (IMEM dload_type, SCM edload, reboot edl)
is disabled on this production build. The D+ -> GND cable path
(`cable_dload_check`, `usb:force_eDL`) with a timed short release (Pico)
remains the only way into EDL. This also means a cold power-on would not
help: the MP download-mode disable is the gate, not the reset type.

## RPMB atomic boot-LUN HWI access — new EDL-free path (2026-12-05, in flight)

Goal: read/write the HWI (LUN1 sector 8151) without EDL by using the
Qualcomm `MMC_IOC_RPMB_CMD` batch, which runs 3 commands under one host
claim (atomic partition switch):

1. CMD6 SWITCH: EXT_CSD[179] PARTITION_ACCESS=boot1 (preserving the
   BOOT_PARTITION_ENABLE bits read from a CMD8 EXT_CSD dump);
2. CMD18 (read) or CMD25 (write) at sector 8151, 8x512 B;
3. CMD6 SWITCH back to ACCESS=RPMB (matching the kernel's part_curr, so the
   driver re-syncs on the next user-area I/O and no block I/O interleaves).

Requirements: the RPMB ioctl path checks `capable(CAP_SYS_RAWIO)` and that
the opened bdev is the RPMB area (`/dev/block/mmcblk0rpmb`).

PathTrust exec rule (from `security/pathtrust/hooks.c`
`pathtrust_bprm_set_creds`): exec from a mount without MNT_TRUSTED is
denied when `is_root(cred) || has_banned_caps() || is_forbidden_sid()`,
if `pathtrust_enforce` is set. A plain shell (uid 2000, no caps) is
allowed; after the GhostLock stage-2 empties the capable hook chain,
capability checks appear satisfied for every process, so the same exec
policy then blocks /data exec (observed: even the kit binaries stop
executing after a window).

Workaround implemented: **start the helper before the window and keep it
running**. It retries open/ioctl until the capable bypass is active, then
performs the atomic batch. Built freestanding aarch64 static-PIE binaries
(syscalls only, no libc): `mmc_wait` (read -> /data/local/tmp/hwi_read.bin)
and `mmc_wait_write` (write from /data/local/tmp/hwi_new.bin, success
marker /data/local/tmp/hwi_written). ioctl numbers: major 179,
sizeof(mmc_ioc_cmd)=72, sizeof(mmc_ioc_rpmb)=216.

Verified live:
- In a GhostLock window, the shell can open `/dev/block/mmcblk0rpmb`
  (0600 root) despite the DAC mode; and the freestanding helper executes
  pre-window (log "wait: start" at 10:03:48).
- Orchestration round 1 (reboot -> start helper -> `rootd --no-reboot`)
  then made the device disappear from adb and enumerate as 0fca:8041
  (no adb, no fastboot) for minutes; a USB port reset did not recover it.
  The device likely crashed during the exploit and needs a physical power
  cycle. Whether the window opened and the batch ran is unknown; check
  /data/local/tmp/mmc_wait.log and hwi_read.bin when it returns.

Next: when the device is back, retry with a launcher that restarts the
helper after each boot while rootd cycles (reboot mode) so the helper
survives rootd's reboots; if the batch succeeds, validate the HWI with
`tools/hwi_tool.py check` before crafting the insecure write.

## EDL-free boot-LUN read: first success, then batch-transition EIO (2026-12-05)

- The atomic RPMB batch works from a GhostLock window: a single 8-sector
  read at LUN1 sector 8151 succeeded (batch rc=0, resp=0x0900), but that
  physical HWI region is **empty on this unit** (4094 zero bytes + one 0x01
  byte at 0x1FD), so the real HWI must live in an inner-GPT partition of
  the bootchain container (phyboothwi), which requires reading the whole
  boot LUN.
- A full-LUN reader (64 batches x 64 KB) crashed the device twice right
  after stage 2. Switching to the proven 4 KB batch size revealed the real
  issue: **the first batch (sectors 0-7) succeeds, the second batch
  (sector 8) returns -EIO**, every retry. The likely cause is the
  boot1->RPMB restore at the end of each batch (the driver's final CMD13
  status poll in RPMB mode, or a card state issue after repeated
  boot<->RPMB transitions).
- Workaround under test: end each batch by restoring PARTITION_ACCESS to
  the **user area (0)** instead of RPMB. Between batches the card is then
  in a valid user-area state (safe for normal I/O), and the driver's next
  part_switch re-syncs its cached state. Helpers are wired into the kit's
  wait_mem.sh so they always start pre-window (exec from /data is allowed
  before GhostLock empties the capable hook).
- The boot-LUN reader writes /data/local/tmp/lun1.bin (4 MiB) and
  /data/local/tmp/lun1_done; a host watcher pulls and verifies the size.
  Once the inner GPT is parsed, the HWI partition and its exact sector are
  identified for the insecure patch (same atomic batch, CMD25).

### Further results: large transfers crash, 4 KB multi-batch unstable

- 8-block/4 KB RPMB batches are the only stable size: a single 4 KB read
  succeeded (HWI@8151, empty), and the device stayed up across windows.
- **16 KB and 64 KB batches reliably take the device offline right after
  stage 2** (kernel crash in the MMC/ioctl path); do not use them.
- Multi-batch 4 KB reads fail on the second batch (EIO with RPMB-restore,
  hang with user-restore). The transition between partitions across
  ioctl calls is the blocker; the batch-pause idea did not help. A
  single-command (`MMC_IOC_CMD`, no RPMB status poll) design was designed
  but not yet tested before the loop was stopped for device stability.
- Current robust conclusion: EDL (D+ cable with timed release / Pico) is
  the reliable way to read the inner-GPT HWI and write the insecure
  patch; the software MMC path needs a redesigned access method and
  carries crash risk.

### Root cause of the "empty HWI" and batch failures: malformed CMD6

The `swarg()` helper used by all of our MMC batches encoded the EXT_CSD
index in the wrong bit field: `(179u<<8)` instead of `(179u<<16)`
(JEDEC CMD6: access bits [31:26], index=0b11 [25:24], EXT_CSD index
[23:16], value [15:8]). The card therefore **silently rejected every
PARTITION_ACCESS switch** (the driver checks only host/data errors, not
R1 status bits), and every batch actually read the **RPMB area**:
- sector 0 and sector 8151 produced the identical content
  (sha256 5ff528ed...: 99.8% zeros, one 0x01 at 0x1FD) — not the
  physical HWI;
- repeated bogus switches + RPMB reads explain the second-batch
  EIO/hangs and the 16 KB/64 KB crashes.
Fix: index field = 179<<16. The one-shot reader was rebuilt with the
correct switch argument; the next window reads container sector 0, which
should expose the inner GPT ("EFI PART" at offset 0x200) and the
partition table (phyboot*/BBSS/bootselect/HWI) for the real HWI location.

## Inner GPT parsed — the real HWI is the "hwi" partition at LBA 8151 (2026-12-05)

With the corrected CMD6 and single-command (`MMC_IOC_CMD`) reads, sector 0
now returns the container GPT (sha a2f21424..., "EFI PART" at 0x200):

```
partition  LBA range        sectors
hwi        8151..8158       8          <- the HWI text (4 KiB)
padr1      8150..8150       1
bbss        34..206         173        <- BBSS data
sblr       207..902         696        <- backup SBL
devcfgr    903..979         77
tzr        980..3962        2983
rpmr       3963..4303       341
abootr     4304..8059       3756       <- backup aboot
```

So the physical HWI@8151 **is** the HWI partition; the previous
"empty/zeros" content was the RPMB area returned because the malformed
CMD6 switch never happened. The single-command sequence
(CMD8 -> CMD6 boot1 -> CMD18 -> CMD6 user, no RPMB status polls) reads
the boot LUN reliably; target sector is taken from
/data/local/tmp/target_sector and one 4 KB chunk is read per window.

Next: read sector 8151 (the actual HWI text), validate with hwi_tool,
patch bbss_insecure=true, and write it back with the same single-command
sequence (CMD25).

## Final EDL-free runbook (read HWI -> patch -> write)

Helpers (aarch64 static-PIE, sources in
`/home/dev/deeps/keyone-re-artifacts/mmc/`):
- `mmc_one` (read): target sector from `/data/local/tmp/target_sector`,
  one single-command sequence per GhostLock window:
  CMD8 -> CMD6(PARTITION_ACCESS=boot1) -> CMD18 8x512 -> CMD6(user),
  writes `/data/local/tmp/chunk.bin` + `chunk_done`.
- `mmc_wr` (write): input `/data/local/tmp/hwi_new.bin` (4096 B), same
  sequence with CMD25 (write), marker `hwi_written`.
Both are started pre-window by `tools/wait_mem.sh` (patched in this repo
to start the helper after the memory gate), so they survive until the
GhostLock capable window and need no adb at the critical moment.

Steps once adb is back:
1. `echo 8151 > /data/local/tmp/target_sector`; run one GhostLock window
   (`keyone-rootd.sh --once`); `watch_chunk.sh` pulls `chunk.bin`.
2. `python3 tools/hwi_tool.py check chunk.bin` -> real HWI text + FNV
   convention; `hwi_tool.py set chunk.bin hwi_new.bin bbss_insecure=true`
   (refuses if the convention is unknown).
3. Push `mmc_wr` as `/data/local/tmp/mmc_one`, push `hwi_new.bin`, point
   `wait_mem.sh` at it, run another GhostLock window; marker
   `hwi_written` confirms the eMMC write.
4. Boot an unsigned TWRP (`twrp_mfi.img` in keyone-re-artifacts);
   expect `bbry_is_insecure: TRUE` / "Ignoring auth failure on insecure
   device" and TWRP to start.

Caveats: the target phone currently has adbd stuck "offline" after many
exploit cycles (physical reboot needed); host xHCI 0000:67:00.4 wedges on
re-enumeration (watchdog script in the job tmp; not required for the
on-device helper, only for adb).

## Pico GP2 tap audit + the proven manual EDL sequence (2026-12-05, eve)

Pico wired GP2 -> phone-side "green" wire (user-confirmed direct), GND
common; `main.py` (HOLD_MS swept 50 -> 65 -> 300 ms) never produced
`05c6:9008`. Decisive test: while the phone was enumerated (0fca:803a
mass-storage), GP2 was driven low for 2 s from the Pico. The device did
NOT drop off the bus -- a hard short on the live D+ always kills HS
enumeration, so **the GP2 tap is not on the phone<->PC D+ net** (nonstandard
cable colour, series element, or the wrong point). The Pico alone cannot
present the `force_eDL` signature on this wiring. The Pico was left with a
neutral `main.py` (GP2 Hi-Z) so it cannot disturb adb/exploit cycles.

What is proven to work (blog4.img, five boots): with D+ hard-grounded at
power-on and the cable in the PC, XBL logs `usb:: sdp` then
`usb:force_eDL`, saves logs and never jumps to LK. Sahara then cannot
enumerate because D+ is still held low. Correct sequence:

1. Apply the D+->GND short (known-good modified cable / jumper).
2. Power the phone on with the cable in the PC (short already applied).
3. Wait ~4 s (XBL D+ check at ~1.5 s; force_eDL at ~1.56 s).
4. Open the short.
5. Unplug/re-plug the PC end of the cable to re-cycle VBUS so the dload
   USB stack re-initialises with a functional D+.
6. `05c6:9008` should enumerate; run `qdl` with the ABT975 programmer.

Do not hold the short across step 5 (Sahara enumeration needs a live D+).

## New range reader: mmc_seq (CMD6 encoding corrected) (2026-12-05, eve)

The persisted `mmc_one_s.c` / `mmc_wr_s.c` still carried the bad CMD6
argument (index 179 at bit 8); only `mmc_one.c` had the fix. New
`mmc_seq.c` (started pre-window as `/data/local/tmp/mmc_one`) reads a
configurable range of 4 KiB chunks with the correct
`swarg = (3<<26)|(3<<24)|(179<<16)|(val<<8)`, always reads LUN1 sector 0
as a GPT control (`gpt_check.bin`), and is resumable via per-chunk
`.done` markers (`b<sec>.bin`, `b<sec>.done`, `seq_done`). Range from
`target_sector` / `target_chunks`; first run 34 + 22 chunks for `bbss`.
`mmc_wr_s.c` had the same latent bug and was rebuilt with the fix.

Instrumentation added after the first window: `mmc_seq` now prints the
return code of every `CMD6 boot1`, `CMD18` and `CMD6 user`, and waits
200 ms after the switch; host wrapper `tools/blog_dump.sh` (started by
`wait_mem.sh` next to `mmc_one`) dumps the `blog` GPT partition once the
capable window is active, so the XBL `USB D+ check` log can be read after
an EDL attempt without a separate session.

## Manual D+ short vs Pico: electrical result (2026-12-05, later)

Whether the short reaches the phone is now answered: while the phone was
enumerated (`0fca:803a`, charging USB), the owner's **manual** D+->GND
short dropped it off the bus and it re-enumerated afterwards (observed
live twice). The Pico did the same experiment for 2 s with **no** effect
(see above), so the Pico's GP2 tap is mis-wired; the manual short on the
exposed green/black wires is electrically effective.

EDL still did not trigger, across: (a) short applied before plugging the
cable with the short held 5 s; (b) held until the charging icon appeared
(~10-15 s); (c) short held, normal boot forced with POWER, release ~5 s
after the logo, then VBUS re-plug. Every attempt ended in Android/charger
mode (803a/8041; one power-key boot reached Android 8041). Possible
causes, in order: the phone did not actually re-run XBL with the short
asserted (unplugging from charger mode does not always power off before
re-plugging; a power-key boot starts XBL before the hand can settle), or
the `cable_dload_check` path is only taken when the short is present from
PBL onward (the blog4 cable was permanently shorted).
Next diagnostic: dump `blog` after an attempt and look for
`USB D+ check` / `usb:: sdp` / `usb:force_eDL` in the newest BBSS entry.

## XBL BSI provenance (2026-12-05, static)

`tz-research/artifacts/device/tzresearch/sbl1.img` (ELF32 ARM, 7 phdrs,
entry 0x80091c0): strings for the BSI keys are **absent** except
`bbss_insecure` (file 0x1EFEC, VA ~0x8020xx); there is no
`bsis_type`/`pcb_name`/`hwi`/`BackupBC` string. So XBL does not build the
BSI from the HWI text - it consumes a prebuilt BSI blob (built before XBL
loads, i.e. by PBL from the boot-LUN HWI) and only tests the
`bbss_insecure` flag. This supports editing the HWI text in the boot LUN:
both XBL and LK would see the flipped flag.

The FNV-1a pair (seed 0x811c9dc5, prime 0x01000193) in the XBL image is
the **vtnvfs** hasher (`%s:vtnvfs:%s:%s(%d):filename %s too long`
strings follow the literal pool at file 0x3295C), not the HWI parser.

## HWI checksum convention confirmed statically (2026-12-05)

The LK HWI text parser is the function at 0x8f63d068 (ARM; text pointer in
r1, length in r2, `cmp r2,#0x1000`/`bcs` -> "Data after chksum" when the
text exceeds 4096 B). Its error strings live at 0x8f6e20cc..0x8f6e2324
("Found chksum", "Failed to parse chksum value '%s'", "chksum in HWI
(0x%x) does not match calculated value (0x%x)", "Data after chksum",
"Unexpected char ..."), reached by movw/movt, at e.g. 0x8f63d6a4
(movw r0,#0x2224; movt r0,#0x8f6e).

Checksum core:

```
8f63d0ac  movw r3,#0x9dc5 ; movt r3,#0x811c      ; h = 0x811c9dc5
8f63d0b8  str  r3,[ip]                           ; parser state = {u32 h}
8f63d290..2bc  ldr r1,[ip] ; mul r1,r0,r1 ; eor r1,r3,r1 ; str r1,[ip]
               (r0 = 0x01000193 via movw #0x193/movt #0x100, byte from r4)
8f63d2c0..2f8  same loop over the bytes at r6
```

i.e. **h = (h * 0x01000193) ^ byte** for every byte of the *key*, then
every byte of the *value*, with no separator and no EOL, seed
0x811c9dc5 - exactly the `kv` convention in `tools/hwi_tool.py`. The
`chksum` line itself is skipped before hashing (the "Found chksum"
branch). Text is NUL-terminated and must not exceed 0x1000 bytes.

The parser's special-key table is at 0x8f6e20cc: `product`, `variant`,
`pcb_rev`, `pop_rev`, `bsis_type` (last field of each 8-byte entry is a
numeric-conversion flag 0/0/1/1/0). `bsis_type` values are validated
against `bsis_disabled`/`bsis_lite`/`bsis_pka`/`bsis_gv` (0x8f6e22f4/2304/
2310/231c), but **`bsis_type` is not consulted for the insecure state**:
`bbry_target_hwi_init` (0x8f657080) looks up only `bbss_insecure`
(0x8f6de064) and compares it with `"true"` (0x8f6e2884); on a match it
writes 1 to 0x8f798fb4 (the global read by `is_secure`/`verify_hlos_image`).
`bbss_wp_type` (0x8f6de084) is mapped to 0/1/2 (compared with 0x8f6dede8,
0x8f6e4534, 0x8f6d0e84). So the only LK-side lever in the BSI is
`bbss_insecure=true`; setting `bsis_type=bsis_disabled` does not help.

## Correction: the "empty hwi@8151" read predates the CMD6 fix (2026-12-05)

`hwi_read.bin` (pulled 12:25) was produced with the **bad** CMD6 argument
(index 179 at bits 8) - the fix landed only at 13:22-13:38. That read
therefore read the USER LUN at sector 8151 (empty user data), not boot1.
The conclusion "hwi@8151 is empty on this unit" is invalid: the real HWI
text at boot1 sector 8151 has not been read yet with a correct switch.
`mmc_seq` now reads both ranges in one window: `target_sector=34`,
`target_chunks=22` (`bbss`), plus `target_sector2=8151`,
`target_chunks2=1` (the 4 KiB `hwi` partition).

## blog dump from a live window + the real D+ ordering (2026-12-05)

With a working stage1+stage2 window (permissive + capable, `dd` is a
trusted /system binary, so PathTrust does not block it even though exec
from /data is blocked) the `blog` partition was dumped (1 MiB,
`/data/local/tmp/blog.bin`, pulled to the job tmp and analysed).

Newest XBL records (all `normal reboot`):

```
A: USB D+ check, Start 950645
   USB D+ check, End   952505          <- no usb:: line at all
B: USB D+ check, Start 920970
   usb:: sdp           922854
   USB D+ check, End   922893          <- sdp latched, no force_eDL
C: USB D+ check, Start
   USB D+ check, End                   <- no usb:: line
```

`usb:force_eDL` occurs exactly once in the whole ring (offset 0xFA01, the
old blog4 boot). Interpretation: the BC1.2/PMIC port type (`usb:: sdp`)
is latched during the check, and a D+ hard short **present before VBUS**
prevents the SDP classification (records A/C: short applied before
power-on -> no sdp -> no EDL). The blog4 boot had `sdp` at +1.9 ms and
`force_eDL` at +65 ms, so the short must be applied **after** the SDP
latch and still be low at the +65 ms decision - i.e. the D+ short has to
start a few ms into `USB D+ check` (the phone's own D+ rise) and last
~100 ms, not from power-on.

Manual sequence that matches this: power the phone with the cable but
**no short** (let BC1.2 see SDP), then apply the short ~1.0-1.4 s after
power-on and hold it for ~150 ms (through the 1.53 s decision), release,
then re-cycle VBUS. The Pico's rise-anchored trigger is the right shape
(release after ~100-150 ms, not 300 ms) but its GP2 tap must be moved to
the wires the owner shorts by hand - the current tap has no electrical
effect.

Non-boot-LUN partitions were checked for the HWI/BSI text with this
window (`dd` + grep): `devinfo` (1 MiB), `config` (32 KiB) and `perm`
(256 KiB) contain no `bbss_insecure`/`bsis_type`/`hwi` strings, so the
text really only lives in the boot LUN (`hwi` at 8151 / `bbss`).

## Capable-only window is not enough for block access (2026-12-05)

Cycle 3 won stage2 (`ghostlock-rootsh2`) on a boot where stage1 had been
lost to a reboot: uid 0 shell, but SELinux Enforcing and shell SID.
Result: `setenforce 0` fails (Invalid argument), `dd` of
/dev/block/bootdevice/by-name/blog is EACCES, and the pre-started
`mmc_one` never gets past `open()` of the rpmb node (SELinux file access
is independent of the emptied `capable` hook). PathTrust also blocks
`exec` of /data binaries for the capable-tainted creds ("nohup: exec
/data/local/tmp/ghostlock-selinux: Operation not permitted"), so stage 1
cannot be run afterwards. A usable window needs **stage 1 (permissive) and
stage 2 (capable) on the same boot**.

## KGSL root window + boot-LUN read attempts (2026-12-05, night)

The KGSL scanner (`tools/kgsl_auto.sh`) works once the memory gate runs
before each scan: without `wait_mem.sh 45000 100` every try dies at
"orphan not E page0 (pre-free)" / "early death", with the gate the scan
completes and ROOT lands (~1 in 2 tries). On success the console shows:

```
[X] selinux_enforcing now=0 (permissive)
[P] pathtrust_enforce now=0 (root exec from /data)
[S] root shell 127.0.0.1:4444
```

`adb forward tcp:4444 tcp:4444` + `tools/kone.py --port 4444` gives a
uid=0 shell (gid 2000) with permissive + PathTrust off. Physical windows
where the cred was found: 0x7ec60000 (bbss run) and 0x81e9de00 (later
boot); the scanner is resumed near those windows via /tmp/rootscan_state.
The window lives only ~1-2 min (the phone reboots), so the post-ROOT
action is automated (`post_root.sh`: forward, single reader, pull).

Boot-LUN read result with `mmc_fast` (single CMD6, then CMD18s):
`cfg=0x0B` (PARTITION_ACCESS=3 already), the FIRST `CMD18` (LUN1
sector 0) returns rc=0, every following `CMD18` returns **-110
(ETIMEDOUT) immediately**, and the restore CMD6 also fails, leaving
access=3. So exactly one read per window/boot succeeds - likely a driver
state issue with the rpmb char device after the first request. Next
iteration: per-chunk reopen/retry plus POST /sys/block/<dev>/device/reset
or an mmc re-init between reads; also pull `gpt_check.bin` from the first
successful read to verify it really is the LUN1 container GPT.

Note: PARTITION_ACCESS=3 at open means the card was left in boot1 access
mode (the restore never succeeds); the kernel's user-partition I/O during
that time is a corruption risk for the backup bootchain - keep windows
short.

### 2026-12-05 18:20 — card left in a non-user PARTITION_ACCESS state

After the mmc_fast run whose restore CMD6 failed twice (-110), the phone
still answers `adb shell echo` but every command that touches the user
filesystem (redirects, push, cat >) hangs: the eMMC is still in the
non-user access mode (EXT_CSD[179]&7 == 3) and user-FS I/O goes to the
wrong area until the card is re-initialised. Any further /data writes in
this state risk corrupting the boot LUN. Recovery: a physical power-off
(the eMMC resets PARTITION_ACCESS at power-up). Do NOT issue more
filesystem writes before that. Next reader iteration must (a) verify
EXT_CSD[179]&7 == 0 (user) BEFORE switching, (b) switch to boot1, read
ONE 4 KiB chunk, switch back immediately, and (c) verify access == 0
before the next chunk - abort the run if the restore does not verify.

### 2026-12-05 18:54 — ROOT landed, reader launch missed the reboot

Phase-8 try 1 (0x90000000) reached ROOT; post_root.sh got a working root
shell (ok=1) and issued READER_GO, but the phone rebooted immediately:
adb went offline ("No such device") and mmc_fast.log was absent after
recovery, i.e. the setsid launch never created the log. The window once
again outlived the action by only seconds. Next iteration: (a) start the
reader as the FIRST root-shell command (before the kone `id` check), and
(b) capture the log via the root shell itself (cat), so a reboot in the
middle still leaves the log text on the host.

### 2026-12-05 19:14 — ROOT CAUSE: rpmb node forces PARTITION_ACCESS=3 (RPMB)

`cfg=0x0B` at open is NOT boot1: the kernel's RPMB driver sets
EXT_CSD[179] PARTITION_ACCESS=3 (RPMB) when `/dev/block/mmcblk0rpmb` is
opened, so every read through that node hits the RPMB area, and the first
CMD18 is the only request the rpmb path serves before later ones return
-110. The boot-LUN reads must use **/dev/block/mmcblk0** (the block
device, standard mmc_blk_ioctl used by mmc-utils): CMD8 -> CMD6 boot1
(R1B) -> CMD18 chunks -> CMD6 user(0). mmc_fast.c was switched to
mmcblk0 (built 18:14/19:14) but the window rebooted before the push; push
it first thing next window and run it from the root shell.

### 2026-12-05 19:24 — mmcblk0 path WORKS (CMD6 boot1 rc=0, access=1)

First run of mmc_fast through /dev/block/mmcblk0: cfg=0x08 (user),
`CMD6 boot1 R1B rc=0`, `access now=1`, `CMD18 gpt rc=...` (capture cut
by the usual post-ROOT reboot). The boot-LUN switch and read path is
therefore correct on mmcblk0; the rpmb node was the blocker all along.
Next: after adb returns, list /data/local/tmp/b*.bin and gpt_check.bin
(chunks persist across the reboot), then patch bbss_insecure=true with
hwi_tool and write with the CMD25 variant (same mmcblk0 fd/sequence).

### 2026-12-05 19:35 — mandatory restore-verify before a reader may exit

The successful mmcblk0 run left the card in access=1 because the window
ended (root-shell children killed / phone state change) before the
restore ran; the user-FS then hung again until a power cycle. Rule for
every future reader: after the reads, loop the CMD6 user(0) restore until
CMD8 shows EXT_CSD[179]&7 == 0, print `RESTORE access=<n>` after each
attempt, and do not exit on failure (keep the process alive retrying);
run the reader only from the root shell with the window freshly won.

### 2026-12-06 02:00 — only the FIRST CMD18 per window works: read 1 chunk/window

Observed repeatedly through /dev/block/mmcblk0: after the CMD6 boot1
switch, the first CMD18 returns 0 and every later one returns -110
(fast, not a real timeout). Plan for the next session: one chunk per
ROOT window.
1. mmc_fast: make the target chunk the FIRST CMD18 (skip/pospone the
   gpt control read - e.g. only read it if /data/local/tmp/do_gpt exists).
2. post_root.sh: keep $D/next_sec (start 34, list 34..202 step 8 + 8151);
   before starting the reader write it to /data/local/tmp/target_sector
   and target_chunks=1; after the pull, advance to the next missing
   sector. Resume markers b<sec>.done already support this.
3. Verify restore access==0 after every run (restore loop already in).
Expect ~1 chunk per successful ROOT (~1 in 2 KGSL tries), so ~46 cycles
for the full 23-chunk set; the keeper/supervisor/cron already automate
the cycle, so this runs unattended overnight.

### 2026-12-06 11:24 — clean switch confirmed, pull lost to adb wedge

Window at 11:24:30: cfg=0x08 (user), CMD6 boot1 R1B rc=0, access=1,
gpt skipped (guard), reader moved on to the target chunk (sector 34)
with the 1500 ms settle. The result and the pull were lost because
adbd wedged again right after the window (adb shell/empty output,
tmp/bbss empty, next_sec stayed 34). Next iteration idea: instead of an
adb pull after the window, have post_root fetch the chunk through the
ROOT SHELL itself while the window is alive (e.g. `base64 -w0 bNN.bin`
via kone and decode on the host), so the data does not depend on adbd
surviving the window.

### 2026-12-06 13:50 — the "green" wire is NOT the phone's active D+

Multimeter: GP2 <-> green is continuous, and with GP2 forced LOW the
green wire sits at ~0 V (hard short verified electrically). Yet the
phone stayed enumerated (fast 0.1 s USB polling during a 3 s LOW, no
drop). So the green conductor in this cable is not in the phone's active
data path (PC-side stub / wrong wire / non-standard USB-C cable). The
earlier 116->117 re-enumeration was the supervisor's usbreset, not a
short effect. EDL therefore requires shorting D+ at the PHONE USB-C end
(A6/B6) or on a verified breakout, and re-testing with the 2 s LOW ->
phone must disappear from USB. The whole Pico trigger is correct; only
the tap point is wrong.

### 2026-12-06 14:22 — GPIO direct low (26 ohm) is too weak; relay/N-MOSFET needed

With the corrected Pico tap (multimeter: GND<->GP2 = 26 ohm in LOW,
GP2<->green = 2 ohm) the phone STILL stayed enumerated during a forced
LOW, while the owner's hand short (~0 ohm) drops it every time. So the
RP2040 output impedance (~26 ohm) does not kill the HS link. Solution in
progress: a relay module driven from GP2 (COM->D+, NO->GND, contact
~m ohm) or an N-MOSFET/NPN. Timing stays 8 ms after the D+ rise,
~150 ms hold (relay close ~5-10 ms still lands before the +65 ms
force_eDL decision).

### 2026-12-06 15:55 — CMD6 rc=0 but access readback 0

Window at 15:55:40: cfg=0x08, `CMD6 boot1 R1B rc=0`, then CMD8 shows
`access now=0` (expected 1 after the switch; the 19:23 run read back 1).
So a zero rc from the switch is not proof of the access change; the
reader must ABORT the chunk when `access != 1` (otherwise it reads the
user LUN). Next iteration: after CMD6, loop CMD8 until access==1 (retry
the switch up to N times); skip the chunk if it never becomes 1.

### 2026-12-06 16:36 — switch retry needed (try1 succeeds), but CMD18 still -110

Fresh bootloader boot, window 16:36:28, guarded reader:
cfg=0x08; `switch try 0 rc=0 access=0` (first CMD6 no-op);
`switch try 1 rc=0 access=1` (retry works); gpt skipped; then
`CMD18 sec=34 rc=-110 t=0`. So PARTITION_ACCESS=1 IS achievable with a
retry, yet the first data CMD18 still times out. Next things to try:
(a) longer settle after the successful switch (2-3 s); (b) one bare CMD8
then CMD18 1-block (512 B) probe before the 8-block read; (c) reopen the
fd ONCE more after the successful switch. The reader already retries
with reopen up to 3 times; capture the full log next window (the root
shell cat is cut at 3 s).

### 2026-12-06 20:25 — ABT975 fastboot whitelist audit: no unauth path to BBSS

Subagent static audit (LK ABT975, image LOAD 0xa000 -> 0x8f600000):

- Whitelist 38 entries at 0x8f6e0ed0; policy 0x8f63a4a4. Type 1 (= no
  password handshake only -> effectively unauthenticated here):
  flash:/erase:/download:, oem enable-usb-reset, oem led:/setled:,
  oem erase-ddr-training-primary/backup, oem parthash:,
  oem set-product-mode.
- write_phyboot 0x8f636208 has exactly two callers: (a) flash:phyboot via
  cmd_flash 0x8f6304ac -> cmd_flash_mmc 0x8f62fd68 -> dispatcher
  0x8f62efb4; the phyboot names are table type 3 -> RTAS 0x1001, and
  write_phyboot itself rejects any name except exact "phyboot";
  (b) the boot-time BCB updater 0x8f6329fc (update-*bootchain BCBs from
  misc; misc is type 10 -> RTAS 0x1008 in product mode).
- The bbss_wp_type=="permanent" refusal (0x8f636260) happens BEFORE the
  partition switch/mmc_write, so even a permitted caller cannot write.
- Only type-1 boot-partition writer: oem erase-ddr-training-backup
  (0x8f635654 -> erase_boot_partition 0x8f61148c, access 2) - the spare
  boot LUN, NOT the BBSS LUN (access 1). Boot-area DoS only.
- The HWI writer 0x8f635e9c is dead code (zero xrefs).

Verdict: no unauthenticated fastboot/BCB path writes physical partition 1
/ BBSS. The KGSL-root + /dev/block/mmcblk0 route (proven: CMD6 boot1
rc=0, access=1) and EDL remain the only LUN1 accesses.
